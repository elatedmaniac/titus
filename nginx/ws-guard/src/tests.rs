use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};

use crate::guard::{Guard, Transport, accept};

const HOST: &str = "neo4j.example.com";
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

#[derive(Default)]
struct State {
    code: AtomicUsize,
    db_closed: AtomicUsize,
    calls: AtomicUsize,
    stall_after: AtomicUsize,
    expiry: Mutex<String>,
    requests: Mutex<Vec<String>>,
    db_response: Mutex<String>,
    early_bytes: Mutex<Vec<u8>>,
}

struct Fixture {
    address: SocketAddr,
    state: Arc<State>,
    guard: Arc<Guard>,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn headers(socket: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    timeout(Duration::from_secs(2), async {
        loop {
            let byte = socket.read_u8().await.unwrap();
            bytes.push(byte);
            if bytes.ends_with(b"\r\n\r\n") {
                break;
            }
            assert!(bytes.len() < 32 * 1024);
        }
    })
    .await
    .unwrap();
    String::from_utf8(bytes).unwrap()
}

fn fields(headers: &str) -> HashMap<String, String> {
    headers
        .split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .collect()
}

async fn endpoint(listener: TcpListener, state: Arc<State>, database: bool) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept() => {
                let (mut socket, _) = accepted.unwrap();
                let state = Arc::clone(&state);
                tasks.spawn(async move {
                    let request = headers(&mut socket).await;
                    state.requests.lock().unwrap().push(request.clone());
                    if !database {
                        let call = state.calls.fetch_add(1, Ordering::SeqCst) + 1;
                        if call > state.stall_after.load(Ordering::SeqCst) {
                            let mut bytes = [0; 1];
                            let _ = socket.read(&mut bytes).await;
                            return;
                        }
                        let code = state.code.load(Ordering::SeqCst);
                        let expiry = state.expiry.lock().unwrap().clone();
                        let expiry = if expiry.is_empty() { String::new() } else { format!("X-Access-Expires: {expiry}\r\n") };
                        let response = format!("HTTP/1.1 {code} Test\r\n{expiry}Content-Length: 0\r\nLocation: /bypass\r\n\r\n");
                        let _ = socket.write_all(response.as_bytes()).await;
                        return;
                    }
                    let key = fields(&request)["sec-websocket-key"].clone();
                    let replacement = state.db_response.lock().unwrap().clone();
                    if replacement == "stall" {
                        let mut byte = [0];
                        let _ = socket.read(&mut byte).await;
                        return;
                    }
                    let response = if replacement.is_empty() {
                        format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: bolt\r\nSet-Cookie: secret=db\r\nX-Access-Expires: 9999999999\r\n\r\n", accept(&key))
                    } else { replacement };
                    let mut bytes = response.into_bytes();
                    bytes.extend_from_slice(&state.early_bytes.lock().unwrap());
                    if socket.write_all(&bytes).await.is_ok() {
                        let (mut read, mut write) = socket.split();
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    }
                    state.db_closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        }
    }
}

impl Fixture {
    async fn new(lifetime: Duration, interval: Duration) -> Self {
        let state = Arc::new(State::default());
        state.code.store(204, Ordering::SeqCst);
        state.stall_after.store(usize::MAX, Ordering::SeqCst);
        *state.expiry.lock().unwrap() = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600)
            .to_string();
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let db = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let guard = Arc::new(Guard {
            authorizer: auth.local_addr().unwrap().to_string(),
            transport: Transport::Plain,
            auth_path: "/dashboard-auth/neo4j".into(),
            upstream: db.local_addr().unwrap().to_string(),
            forward: vec![hyper::header::HeaderName::from_static("x-auth-email")],
            host: HOST.into(),
            interval,
            lifetime,
            auth_timeout: Duration::from_millis(100),
            handshake_timeout: Duration::from_millis(100),
            slots: Arc::new(Semaphore::new(2)),
        });
        let (stop, shutdown) = watch::channel(false);
        let server = Arc::clone(&guard);
        let tasks = vec![
            tokio::spawn(endpoint(auth, Arc::clone(&state), false)),
            tokio::spawn(endpoint(db, Arc::clone(&state), true)),
            tokio::spawn(async move {
                server.serve(listener, shutdown).await.unwrap();
            }),
        ];
        Self {
            address,
            state,
            guard,
            stop,
            tasks,
        }
    }

    async fn standard() -> Self {
        Self::new(Duration::from_secs(5), Duration::from_millis(30)).await
    }

    async fn connect(&self, request: &str, extra: &[u8]) -> (TcpStream, String) {
        let mut socket = TcpStream::connect(self.address).await.unwrap();
        let mut bytes = request.as_bytes().to_vec();
        bytes.extend_from_slice(extra);
        socket.write_all(&bytes).await.unwrap();
        let response = headers(&mut socket).await;
        (socket, response)
    }
}

fn request() -> String {
    format!(
        "GET / HTTP/1.1\r\nHost: {HOST}\r\nOrigin: https://{HOST}\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: bolt\r\nCf-Access-Jwt-Assertion: test-assertion\r\nCookie: CF_Authorization=test-cookie; unrelated=private\r\nAuthorization: secret-native-header\r\nX-Access-Expires: 9999999999\r\nX-Auth-Email: owner@example.com\r\nX-Auth-Role: Admin\r\n\r\n"
    )
}

async fn closed(socket: &mut TcpStream, limit: Duration) {
    let mut byte = [0; 1];
    match timeout(limit, socket.read(&mut byte)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("socket did not close: {other:?}"),
    }
}

#[test]
fn websocket_accept_matches_rfc_example() {
    assert_eq!(accept(KEY), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

#[tokio::test]
async fn duplex_credentials_and_buffered_upgrade_bytes() {
    let fixture = Fixture::standard().await;
    *fixture.state.early_bytes.lock().unwrap() = b"upstream-first".to_vec();
    let (mut socket, response) = fixture.connect(&request(), b"client-first").await;
    assert!(response.starts_with("HTTP/1.1 101"));
    let response = fields(&response);
    assert_eq!(response["sec-websocket-protocol"], "bolt");
    assert!(!response.contains_key("set-cookie") && !response.contains_key("x-access-expires"));
    let mut initial = vec![0; b"upstream-firstclient-first".len()];
    timeout(Duration::from_secs(1), socket.read_exact(&mut initial))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(initial, b"upstream-firstclient-first");
    let payload = vec![b'x'; 65536];
    socket.write_all(&payload).await.unwrap();
    let mut echoed = vec![0; payload.len()];
    timeout(Duration::from_secs(1), socket.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    let requests = fixture.state.requests.lock().unwrap();
    let auth = fields(
        requests
            .iter()
            .find(|r| r.starts_with("GET /dashboard-auth/neo4j "))
            .unwrap(),
    );
    assert_eq!(auth["cf-access-jwt-assertion"], "test-assertion");
    assert_eq!(auth["cookie"], "CF_Authorization=test-cookie");
    assert!(!auth.contains_key("authorization") && !auth.contains_key("x-access-expires"));
    let db = fields(requests.iter().find(|r| r.starts_with("GET / ")).unwrap());
    for name in [
        "cookie",
        "authorization",
        "cf-access-jwt-assertion",
        "x-access-expires",
    ] {
        assert!(!db.contains_key(name), "{name} leaked");
    }
    // Only allow-listed proxy identity headers reach the upstream.
    assert_eq!(db["x-auth-email"], "owner@example.com");
    assert!(!db.contains_key("x-auth-role"), "unlisted header leaked");
    assert!(!auth.contains_key("x-auth-email"));
}

#[tokio::test]
async fn invalid_handshakes_rejected_before_authorization() {
    let fixture = Fixture::standard().await;
    for invalid in [
        request().replace(
            &format!("Origin: https://{HOST}"),
            "Origin: https://evil.example",
        ),
        request().replace(&format!("Origin: https://{HOST}\r\n"), ""),
        request().replace(&format!("Host: {HOST}"), "Host: evil.example"),
        request().replace("GET /", "POST /"),
        request().replace(KEY, "AAAA"),
        request().replace("Version: 13", "Version: 12"),
        request().replace("Upgrade: websocket", "Upgrade: h2c"),
        request().replace("keep-alive, Upgrade", "keep-alive"),
        request().replace("HTTP/1.1", "HTTP/1.0"),
        request().replace("\r\n\r\n", "\r\nContent-Length: 1\r\n\r\n"),
        request().replace("\r\n\r\n", "\r\nOrigin: https://evil.example\r\n\r\n"),
    ] {
        let (_, response) = fixture.connect(&invalid, b"").await;
        assert_eq!(
            response.split_whitespace().nth(1),
            Some("403"),
            "{response}"
        );
    }
    assert_eq!(fixture.state.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn initial_denials_redirects_errors_and_missing_expiry_fail_closed() {
    let fixture = Fixture::standard().await;
    for code in [200, 302, 401, 403, 500] {
        fixture.state.code.store(code, Ordering::SeqCst);
        let (_, response) = fixture.connect(&request(), b"").await;
        assert!(response.starts_with("HTTP/1.1 401"));
    }
    fixture.state.code.store(204, Ordering::SeqCst);
    for expiry in ["", "0", "bad", "-1", "18446744073709551615"] {
        *fixture.state.expiry.lock().unwrap() = expiry.into();
        let (_, response) = fixture.connect(&request(), b"").await;
        assert!(response.starts_with("HTTP/1.1 401"));
    }
    assert!(
        fixture
            .state
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.starts_with("GET /dashboard-auth/neo4j "))
    );
    assert_eq!(fixture.state.calls.load(Ordering::SeqCst), 10);
}

#[tokio::test]
async fn revocation_and_authorizer_outage_close_active_sockets() {
    for code in [401, 403, 500] {
        let fixture = Fixture::standard().await;
        let (mut socket, response) = fixture.connect(&request(), b"").await;
        assert!(response.starts_with("HTTP/1.1 101"));
        fixture.state.code.store(code, Ordering::SeqCst);
        closed(&mut socket, Duration::from_millis(700)).await;
        assert!(fixture.state.calls.load(Ordering::SeqCst) >= 2);
    }
}

#[tokio::test]
async fn timeout_fails_both_initial_and_periodic_authorization() {
    for allowed_calls in [0, 1] {
        let fixture = Fixture::standard().await;
        fixture
            .state
            .stall_after
            .store(allowed_calls, Ordering::SeqCst);
        let (mut socket, response) = fixture.connect(&request(), b"").await;
        if allowed_calls == 0 {
            assert!(response.starts_with("HTTP/1.1 401"));
        } else {
            assert!(response.starts_with("HTTP/1.1 101"));
            closed(&mut socket, Duration::from_millis(700)).await;
        }
    }
}

#[tokio::test]
async fn absolute_lifetime_survives_successful_rechecks() {
    let fixture = Fixture::new(Duration::from_millis(180), Duration::from_millis(30)).await;
    let (mut socket, response) = fixture.connect(&request(), b"").await;
    assert!(response.starts_with("HTTP/1.1 101"));
    closed(&mut socket, Duration::from_millis(700)).await;
    assert!(fixture.state.calls.load(Ordering::SeqCst) >= 2);
}

#[tokio::test]
async fn verified_expiry_closes_without_waiting_for_recheck() {
    let fixture = Fixture::new(Duration::from_secs(3600), Duration::from_secs(3600)).await;
    // Avoid crossing the next second during the handshake on slow builders.
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 2;
    *fixture.state.expiry.lock().unwrap() = expiry.to_string();
    let (mut socket, response) = fixture.connect(&request(), b"").await;
    assert!(response.starts_with("HTTP/1.1 101"));
    closed(&mut socket, Duration::from_millis(2500)).await;
    assert_eq!(fixture.state.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn invalid_upstream_handshake_is_not_relayed() {
    let fixture = Fixture::standard().await;
    for invalid in [
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into(),
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: forged\r\n\r\n".into(),
        format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", accept(KEY)),
    ] {
        *fixture.state.db_response.lock().unwrap() = invalid;
        let (_, response) = fixture.connect(&request(), b"").await;
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    }
}

#[tokio::test]
async fn concurrency_limit_releases_slots_on_disconnect_and_shutdown() {
    let fixture = Fixture::standard().await;
    let (first, response) = fixture.connect(&request(), b"").await;
    assert!(response.starts_with("HTTP/1.1 101"));
    let (mut second, response) = fixture.connect(&request(), b"").await;
    assert!(response.starts_with("HTTP/1.1 101"));
    let (_, response) = fixture.connect(&request(), b"").await;
    assert!(response.starts_with("HTTP/1.1 503"));
    drop(first);
    timeout(Duration::from_secs(1), async {
        while fixture.guard.slots.available_permits() == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let (mut third, response) = fixture.connect(&request(), b"").await;
    assert!(response.starts_with("HTTP/1.1 101"));
    fixture.stop.send(true).unwrap();
    closed(&mut second, Duration::from_millis(700)).await;
    closed(&mut third, Duration::from_millis(700)).await;
}

#[tokio::test]
async fn client_half_close_terminates_both_sides() {
    let fixture = Fixture::standard().await;
    let (mut socket, response) = fixture.connect(&request(), b"").await;
    assert!(response.starts_with("HTTP/1.1 101"));
    socket.shutdown().await.unwrap();
    closed(&mut socket, Duration::from_millis(700)).await;
    timeout(Duration::from_secs(1), async {
        while fixture.state.db_closed.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn oversized_headers_and_stalled_upstream_fail_closed() {
    let fixture = Fixture::standard().await;
    let huge = request().replace(
        "\r\n\r\n",
        &format!("\r\nX-Padding: {}\r\n\r\n", "x".repeat(20 * 1024)),
    );
    let (_, response) = fixture.connect(&huge, b"").await;
    assert!(response.starts_with("HTTP/1.1 431"), "{response}");
    assert_eq!(fixture.state.calls.load(Ordering::SeqCst), 0);
    *fixture.state.db_response.lock().unwrap() = "stall".into();
    let (_, response) = fixture.connect(&request(), b"").await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
}

// The authorizer over TLS, as the running guard reaches it: a real TLS listener with
// certificates made for the test by the `openssl` command.
mod authorizer_tls {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicU32;

    const NAME: &str = "discord-link";
    static NEXT: AtomicU32 = AtomicU32::new(0);

    fn openssl(dir: &Path, args: &[&str]) {
        let status = Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("the openssl command");
        assert!(status.success(), "openssl {args:?}");
    }

    /// A directory holding a CA `ca.crt` and `leaf.pem`/`leaf.key` it signed for `name`.
    fn issued(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ws-guard-tls-test-{}-{}",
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
        openssl(&dir, &args);
        std::fs::write(dir.join("san"), format!("subjectAltName=DNS:{name}\n")).unwrap();
        let mut args = vec![
            "req", "-subj", "/CN=leaf", "-keyout", "leaf.key", "-out", "leaf.csr",
        ];
        args.extend(curve);
        openssl(&dir, &args);
        let mut args = vec!["x509", "-req", "-in", "leaf.csr", "-days", "2"];
        args.extend(["-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial"]);
        args.extend(["-extfile", "san", "-out", "leaf.pem"]);
        openssl(&dir, &args);
        dir
    }

    /// An authorizer on a free loopback port that allows every request, over TLS with the
    /// certificate in `dir`.
    async fn authorizer(dir: &Path) -> SocketAddr {
        let chain = CertificateDer::pem_file_iter(dir.join("leaf.pem"))
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.join("leaf.key")).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut session) = acceptor.accept(socket).await else {
                        return;
                    };
                    let mut request = [0; 1024];
                    let _ = session.read(&mut request).await;
                    let answer = "HTTP/1.1 204 No Content\r\nX-Access-Expires: 9999999999\r\n\r\n";
                    let _ = session.write_all(answer.as_bytes()).await;
                    let _ = session.shutdown().await;
                });
            }
        });
        address
    }

    /// A guard whose authorizer is at `address`, dialled as `name` and verified under `ca`.
    fn guard(address: SocketAddr, name: &str, ca: &Path) -> Guard {
        let transport = Transport::verified(ca, &format!("{name}:{}", address.port())).unwrap();
        Guard {
            authorizer: address.to_string(),
            transport,
            auth_path: "/dashboard-auth/dev".into(),
            upstream: "127.0.0.1:1".into(),
            forward: Vec::new(),
            host: HOST.into(),
            interval: Duration::from_secs(1),
            lifetime: Duration::from_secs(5),
            auth_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(1),
            slots: Arc::new(Semaphore::new(1)),
        }
    }

    #[tokio::test]
    async fn an_authorizer_with_a_certificate_from_the_ca_for_its_name_is_asked() {
        let dir = issued(NAME);
        let address = authorizer(&dir).await;
        let guard = guard(address, NAME, &dir.join("ca.crt"));
        assert!(guard.authorized(&hyper::HeaderMap::new()).await.is_ok());
    }

    #[tokio::test]
    async fn an_authorizer_under_another_ca_is_not_believed() {
        let (dir, other) = (issued(NAME), issued(NAME));
        let address = authorizer(&dir).await;
        let guard = guard(address, NAME, &other.join("ca.crt"));
        assert!(guard.authorized(&hyper::HeaderMap::new()).await.is_err());
    }

    #[tokio::test]
    async fn an_authorizer_with_a_certificate_for_another_name_is_not_believed() {
        let dir = issued("some-other-service");
        let address = authorizer(&dir).await;
        let guard = guard(address, NAME, &dir.join("ca.crt"));
        assert!(guard.authorized(&hyper::HeaderMap::new()).await.is_err());
    }

    #[tokio::test]
    async fn a_plaintext_authorizer_is_not_believed() {
        let dir = issued(NAME);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let answer = "HTTP/1.1 204 No Content\r\nX-Access-Expires: 9999999999\r\n\r\n";
                let _ = socket.write_all(answer.as_bytes()).await;
            }
        });
        let guard = guard(address, NAME, &dir.join("ca.crt"));
        assert!(guard.authorized(&hyper::HeaderMap::new()).await.is_err());
    }

    #[test]
    fn a_missing_or_empty_ca_file_is_an_error() {
        let dir = issued(NAME);
        assert!(Transport::verified(&dir.join("absent.crt"), "discord-link:8110").is_err());
        std::fs::write(dir.join("empty.crt"), "").unwrap();
        assert!(Transport::verified(&dir.join("empty.crt"), "discord-link:8110").is_err());
    }
}
