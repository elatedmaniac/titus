use std::{
    convert::Infallible,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::Empty;
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Version, body::Incoming, header::HeaderValue,
    service::service_fn, upgrade::Upgraded,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use sha1::{Digest, Sha1};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep, sleep_until, timeout, timeout_at},
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Body = Empty<Bytes>;
const MAX_HEADERS: usize = 16 * 1024;
const REQUEST_HEADERS: [&str; 5] = [
    "origin",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-protocol",
    "sec-websocket-extensions",
];
const RESPONSE_HEADERS: [&str; 3] = [
    "sec-websocket-accept",
    "sec-websocket-protocol",
    "sec-websocket-extensions",
];

/// How the authorizer is reached: over TLS, verified against one CA file, as the name in
/// its address (docs/encryption.md). The running service has no other way; the plaintext
/// variant exists only in test builds, for the suite's loopback authorizer.
pub enum Transport {
    Tls(tokio_rustls::TlsConnector, ServerName<'static>),
    #[cfg(test)]
    Plain,
}

impl Transport {
    /// TLS 1.3, trusting the certificates in `ca` and nothing else, for the host of
    /// `authorizer` (`host:port`).
    pub fn verified(ca: &std::path::Path, authorizer: &str) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_file_iter(ca)? {
            roots.add(certificate?)?;
        }
        if roots.is_empty() {
            return Err("no certificate in the CA file".into());
        }
        let config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
                .with_no_client_auth();
        let host = authorizer
            .rsplit_once(':')
            .map_or(authorizer, |(host, _)| host);
        Ok(Self::Tls(
            tokio_rustls::TlsConnector::from(Arc::new(config)),
            ServerName::try_from(host.to_owned())?,
        ))
    }
}

pub struct Guard {
    pub authorizer: String,
    pub transport: Transport,
    /// Path on the authorizer, e.g. `/dashboard-auth/dev` (204 + X-Access-Expires = allow).
    pub auth_path: String,
    pub upstream: String,
    /// Identity headers the fronting proxy sets from its own verified auth
    /// response; forwarded to the upstream unchanged, everything else dropped.
    pub forward: Vec<hyper::header::HeaderName>,
    pub host: String,
    pub interval: Duration,
    pub lifetime: Duration,
    pub auth_timeout: Duration,
    pub handshake_timeout: Duration,
    pub slots: Arc<Semaphore>,
}

async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopped| *stopped).await;
}

struct Driver(JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        None
    } else {
        Some(value)
    }
}

fn token(headers: &HeaderMap, name: &str, expected: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.to_str().is_ok_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(expected))
        })
    })
}

fn response(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Empty::new());
    *response.status_mut() = status;
    response
}

pub(crate) fn accept(key: &str) -> String {
    // SHA-1 is required by the WebSocket handshake, not used for authorization.
    STANDARD.encode(Sha1::digest(format!(
        "{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    )))
}

fn credentials(headers: &HeaderMap) -> Result<HeaderMap> {
    let mut selected = HeaderMap::new();
    if headers.contains_key("cf-access-jwt-assertion") {
        let value = single(headers, "cf-access-jwt-assertion").ok_or("ambiguous assertion")?;
        selected.insert("cf-access-jwt-assertion", HeaderValue::from_str(value)?);
    }
    for header in headers.get_all("cookie") {
        for cookie in header.to_str()?.split(';') {
            let Some((name, value)) = cookie.trim().split_once('=') else {
                continue;
            };
            if name == "CF_Authorization" {
                selected.insert(
                    "cookie",
                    HeaderValue::from_str(&format!("CF_Authorization={value}"))?,
                );
                return Ok(selected);
            }
        }
    }
    Ok(selected)
}

async fn connect(address: &str) -> Result<(hyper::client::conn::http1::SendRequest<Body>, Driver)> {
    handshake(TcpStream::connect(address).await?).await
}

async fn handshake<S>(socket: S) -> Result<(hyper::client::conn::http1::SendRequest<Body>, Driver)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(MAX_HEADERS)
        .handshake(TokioIo::new(socket))
        .await?;
    let driver = Driver(tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    }));
    Ok((sender, driver))
}

impl Guard {
    fn valid(&self, request: &Request<Incoming>) -> bool {
        let headers = request.headers();
        request.method() == Method::GET
            && request.version() == Version::HTTP_11
            && single(headers, "host") == Some(self.host.as_str())
            && single(headers, "origin") == Some(format!("https://{}", self.host).as_str())
            && single(headers, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
            && token(headers, "connection", "upgrade")
            && single(headers, "sec-websocket-version") == Some("13")
            && single(headers, "sec-websocket-key")
                .is_some_and(|key| STANDARD.decode(key).is_ok_and(|key| key.len() == 16))
            && !headers.contains_key("transfer-encoding")
            && (!headers.contains_key("content-length")
                || single(headers, "content-length") == Some("0"))
            && request.uri().scheme().is_none()
            && request.uri().authority().is_none()
    }

    pub(crate) async fn authorized(&self, credentials: &HeaderMap) -> Result<Instant> {
        timeout(self.auth_timeout, async {
            let socket = TcpStream::connect(&self.authorizer).await?;
            let (mut sender, _driver) = match &self.transport {
                Transport::Tls(connector, name) => {
                    handshake(connector.connect(name.clone(), socket).await?).await?
                }
                #[cfg(test)]
                Transport::Plain => handshake(socket).await?,
            };
            let mut request = Request::builder()
                .uri(self.auth_path.as_str())
                .body(Empty::new())?;
            *request.headers_mut() = credentials.clone();
            request
                .headers_mut()
                .insert("host", HeaderValue::from_str(&self.authorizer)?);
            let response = sender.send_request(request).await?;
            if response.status() != StatusCode::NO_CONTENT {
                return Err("authorization denied".into());
            }
            let expires: u64 = single(response.headers(), "x-access-expires")
                .ok_or("missing verified expiry")?
                .parse()?;
            let wall_deadline = UNIX_EPOCH
                .checked_add(Duration::from_secs(expires))
                .ok_or("invalid expiry")?;
            let remaining = wall_deadline.duration_since(SystemTime::now())?;
            if remaining.is_zero() {
                return Err("expired authorization".into());
            }
            Instant::now()
                .checked_add(remaining)
                .ok_or_else(|| "invalid expiry".into())
        })
        .await?
    }

    async fn upstream(&self, request: &Request<Incoming>) -> Result<(Upgraded, HeaderMap)> {
        let (mut sender, _driver) =
            timeout(Duration::from_secs(3), connect(&self.upstream)).await??;
        timeout(self.handshake_timeout, async {
            let mut forward = Request::builder()
                .uri(request.uri().clone())
                .header("host", &self.host)
                .header("upgrade", "websocket")
                .header("connection", "Upgrade")
                .body(Empty::new())?;
            for name in REQUEST_HEADERS {
                if let Some(value) = request.headers().get(name) {
                    forward.headers_mut().insert(name, value.clone());
                }
            }
            for name in &self.forward {
                if let Some(value) = single(request.headers(), name.as_str()) {
                    forward
                        .headers_mut()
                        .insert(name.clone(), HeaderValue::from_str(value)?);
                }
            }
            let mut response = sender.send_request(forward).await?;
            let key = single(request.headers(), "sec-websocket-key").ok_or("missing key")?;
            if response.status() != StatusCode::SWITCHING_PROTOCOLS
                || !single(response.headers(), "upgrade")
                    .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
                || !token(response.headers(), "connection", "upgrade")
                || single(response.headers(), "sec-websocket-accept") != Some(accept(key).as_str())
            {
                return Err("invalid upstream handshake".into());
            }
            let mut headers = HeaderMap::new();
            for name in RESPONSE_HEADERS {
                if let Some(value) = response.headers().get(name) {
                    headers.insert(name, value.clone());
                }
            }
            Ok((hyper::upgrade::on(&mut response).await?, headers))
        })
        .await?
    }

    async fn handle(
        self: Arc<Self>,
        mut request: Request<Incoming>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Response<Body> {
        if !self.valid(&request) {
            return response(StatusCode::FORBIDDEN);
        }
        let Ok(permit) = Arc::clone(&self.slots).try_acquire_owned() else {
            return response(StatusCode::SERVICE_UNAVAILABLE);
        };
        let Ok(credentials) = credentials(request.headers()) else {
            return response(StatusCode::UNAUTHORIZED);
        };
        let lifetime = Instant::now() + self.lifetime;
        let expiry = match timeout_at(lifetime, self.authorized(&credentials)).await {
            Ok(Ok(expiry)) => expiry.min(lifetime),
            _ => return response(StatusCode::UNAUTHORIZED),
        };
        let (upstream, headers) = match timeout_at(expiry, self.upstream(&request)).await {
            Ok(Ok(result)) => result,
            _ => return response(StatusCode::BAD_GATEWAY),
        };
        let upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            let _permit = permit;
            let session = async {
                let client = upgrade.await?;
                self.relay(TokioIo::new(client), TokioIo::new(upstream), credentials)
                    .await
            };
            tokio::select! {
                biased;
                _ = stopped(&mut shutdown) => {},
                _ = sleep_until(expiry) => {},
                _ = session => {},
            }
        });
        let mut response = response(StatusCode::SWITCHING_PROTOCOLS);
        *response.headers_mut() = headers;
        response
            .headers_mut()
            .insert("upgrade", HeaderValue::from_static("websocket"));
        response
            .headers_mut()
            .insert("connection", HeaderValue::from_static("Upgrade"));
        response
    }

    async fn recheck(&self, credentials: &HeaderMap) -> Result<()> {
        loop {
            sleep(self.interval).await;
            self.authorized(credentials).await?;
        }
    }

    async fn relay<C, U>(
        &self,
        mut client: C,
        mut upstream: U,
        credentials: HeaderMap,
    ) -> Result<()>
    where
        C: AsyncRead + AsyncWrite + Unpin,
        U: AsyncRead + AsyncWrite + Unpin,
    {
        let (mut client_read, mut client_write) = tokio::io::split(&mut client);
        let (mut upstream_read, mut upstream_write) = tokio::io::split(&mut upstream);
        // End both directions as soon as either peer closes, including half-close.
        tokio::select! {
            result = self.recheck(&credentials) => result,
            result = tokio::io::copy(&mut client_read, &mut upstream_write) => result.map(|_| ()).map_err(Into::into),
            result = tokio::io::copy(&mut upstream_read, &mut client_write) => result.map(|_| ()).map_err(Into::into),
        }
    }

    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = stopped(&mut shutdown) => break,
                Some(_) = connections.join_next(), if !connections.is_empty() => {},
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    let guard = Arc::clone(&self);
                    let mut stop = shutdown.clone();
                    let connection_stop = stop.clone();
                    connections.spawn(async move {
                        let service = service_fn(move |request| {
                            let guard = Arc::clone(&guard);
                            let stop = connection_stop.clone();
                            async move { Ok::<_, Infallible>(guard.handle(request, stop).await) }
                        });
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder.max_buf_size(MAX_HEADERS).timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(5)).keep_alive(false);
                        tokio::select! {
                            _ = stopped(&mut stop) => {},
                            _ = builder.serve_connection(TokioIo::new(stream), service).with_upgrades() => {},
                        }
                    });
                }
            }
        }
        connections.shutdown().await;
        Ok(())
    }
}
