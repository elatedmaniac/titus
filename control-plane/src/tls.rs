//! TLS for this binary's listeners (docs/encryption.md): the certificate the project's
//! issuer wrote for the service, TLS 1.3 and nothing older, and no plaintext beside it.
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

/// Where docker-compose.yml mounts the issuer's certificate and key for this service.
pub const CERTIFICATE: &str = "/tls/cert.pem";
pub const KEY: &str = "/tls/key.pem";

/// How long a connection may take to finish its handshake before it is dropped.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// Handshakes in progress at once, per listener. At the limit no new connection is taken
/// from the kernel's queue until one finishes or times out.
const PENDING: usize = 256;

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// The server side of every listener: this certificate chain and key, TLS 1.3 only, no
/// client certificate asked for (callers prove themselves with tokens, inside the session).
pub fn server(certificate: &Path, key: &Path) -> Result<Arc<ServerConfig>, Failure> {
    let chain = CertificateDer::pem_file_iter(certificate)?.collect::<Result<Vec<_>, _>>()?;
    if chain.is_empty() {
        return Err("no certificate in the certificate file".into());
    }
    let key = PrivateKeyDer::from_pem_file(key)?;
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// A TCP listener whose connections reach the router only after a TLS handshake. A
/// connection that does not complete one (plaintext, an older protocol, silence) is closed
/// without a byte of HTTP read from it. Handshakes run beside each other, so a peer that
/// stalls delays nobody else.
pub struct Listener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    pending: JoinSet<Option<(TlsStream<TcpStream>, SocketAddr)>>,
}

impl Listener {
    pub async fn bind(address: &str, config: Arc<ServerConfig>) -> io::Result<Self> {
        Ok(Self {
            tcp: TcpListener::bind(address).await?,
            acceptor: TlsAcceptor::from(config),
            pending: JoinSet::new(),
        })
    }
}

impl axum::serve::Listener for Listener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                accepted = self.tcp.accept(), if self.pending.len() < PENDING => match accepted {
                    Ok((stream, peer)) => {
                        let acceptor = self.acceptor.clone();
                        self.pending.spawn(async move {
                            let session = tokio::time::timeout(HANDSHAKE, acceptor.accept(stream));
                            Some((session.await.ok()?.ok()?, peer))
                        });
                    }
                    // Out of descriptors, or the peer already gone: not a reason to stop serving.
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
                Some(finished) = self.pending.join_next() => {
                    if let Ok(Some(ready)) = finished {
                        return ready;
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

// The listener against real clients, with certificates made for the test: what it serves
// and what it turns away. The refusals of older protocols are tried with the `openssl`
// command, which can still speak them.
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use std::io::{Read, Write};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU32, Ordering};

    const NAME: &str = "data-broker";
    static NEXT: AtomicU32 = AtomicU32::new(0);

    fn openssl(dir: &Path, args: &[&str]) -> bool {
        Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("the openssl command")
            .success()
    }

    /// A directory holding a CA `ca.crt` and `leaf.pem`/`leaf.key` it signed for `NAME` and,
    /// as the issuer does for this service, for the loopback address.
    fn issued() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "control-plane-tls-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let curve = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        let mut args = vec!["req", "-x509", "-days", "2", "-subj", "/CN=test CA"];
        args.extend(curve);
        args.extend(["-addext", "basicConstraints=critical,CA:TRUE"]);
        args.extend(["-keyout", "ca.key", "-out", "ca.crt"]);
        assert!(openssl(&dir, &args));
        std::fs::write(
            dir.join("san"),
            format!("subjectAltName=DNS:{NAME},IP:127.0.0.1\n"),
        )
        .unwrap();
        let mut args = vec![
            "req", "-subj", "/CN=leaf", "-keyout", "leaf.key", "-out", "leaf.csr",
        ];
        args.extend(curve);
        assert!(openssl(&dir, &args));
        let mut args = vec!["x509", "-req", "-in", "leaf.csr", "-days", "2"];
        args.extend(["-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial"]);
        args.extend(["-extfile", "san", "-out", "leaf.pem"]);
        assert!(openssl(&dir, &args));
        dir
    }

    /// The listener on a free loopback port, serving one route.
    async fn serving(dir: &Path) -> SocketAddr {
        let config = server(&dir.join("leaf.pem"), &dir.join("leaf.key")).unwrap();
        let listener = Listener::bind("127.0.0.1:0", config).await.unwrap();
        let address = axum::serve::Listener::local_addr(&listener).unwrap();
        let app = Router::new().route("/healthz", get(|| async { "ok" }));
        tokio::spawn(async move { axum::serve(listener, app).await });
        address
    }

    async fn status(dir: &Path, ca: &str, address: SocketAddr) -> Result<u16, reqwest::Error> {
        let client = broker_authn::tls::client(&dir.join(ca))
            .unwrap()
            .resolve(NAME, address)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("https://{NAME}:{}/healthz", address.port());
        Ok(client.get(url).send().await?.status().as_u16())
    }

    /// `openssl s_client` completing a handshake with the listener under one protocol flag.
    async fn handshake(dir: &Path, address: SocketAddr, protocol: &'static str) -> bool {
        let (dir, connect) = (dir.to_path_buf(), address.to_string());
        tokio::task::spawn_blocking(move || {
            let mut args = vec!["s_client", "-connect", &connect, "-CAfile", "ca.crt"];
            args.extend(["-verify_return_error", "-verify_hostname", NAME, protocol]);
            openssl(&dir, &args)
        })
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_verified_tls_1_3_request_is_served() {
        let dir = issued();
        let address = serving(&dir).await;
        assert_eq!(status(&dir, "ca.crt", address).await.unwrap(), 200);
        assert!(handshake(&dir, address, "-tls1_3").await);
    }

    // The broker in this process asks the provisioner at https://127.0.0.1:8120.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_loopback_address_on_the_certificate_verifies() {
        let dir = issued();
        let address = serving(&dir).await;
        let client = broker_authn::tls::client(&dir.join("ca.crt"))
            .unwrap()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("https://127.0.0.1:{}/healthz", address.port());
        assert_eq!(client.get(url).send().await.unwrap().status().as_u16(), 200);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tls_1_2_is_refused() {
        let dir = issued();
        let address = serving(&dir).await;
        assert!(!handshake(&dir, address, "-tls1_2").await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn plaintext_http_gets_no_answer() {
        let dir = issued();
        let address = serving(&dir).await;
        let answer = tokio::task::spawn_blocking(move || {
            let mut socket = std::net::TcpStream::connect(address).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: data-broker\r\n\r\n")
                .unwrap();
            let mut answer = Vec::new();
            let _ = socket.read_to_end(&mut answer);
            answer
        })
        .await
        .unwrap();
        assert!(!answer.windows(4).any(|part| part == b"HTTP"), "{answer:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_trusting_another_ca_refuses_the_listener() {
        let (dir, other) = (issued(), issued());
        let address = serving(&dir).await;
        std::fs::copy(other.join("ca.crt"), dir.join("other.crt")).unwrap();
        assert!(status(&dir, "other.crt", address).await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_silent_connection_does_not_hold_up_the_next() {
        let dir = issued();
        let address = serving(&dir).await;
        // Connected, and never sending a ClientHello.
        let _silent = std::net::TcpStream::connect(address).unwrap();
        assert_eq!(status(&dir, "ca.crt", address).await.unwrap(), 200);
    }

    #[test]
    fn a_missing_or_empty_certificate_is_an_error() {
        let dir = issued();
        assert!(server(&dir.join("absent.pem"), &dir.join("leaf.key")).is_err());
        std::fs::write(dir.join("empty.pem"), "").unwrap();
        assert!(server(&dir.join("empty.pem"), &dir.join("leaf.key")).is_err());
        assert!(server(&dir.join("leaf.pem"), &dir.join("absent.key")).is_err());
    }
}
