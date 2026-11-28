//! The inference container's only program besides llama-server.
//!
//! `run`: refuse to start without an API key, build llama-server's arguments from the
//! LLAMA_* environment (the same contract the old shell entrypoint had) and exec it.
//! `health`: GET /health on the local server over TLS and exit 0 on HTTP 200.
//!
//! The server answers only over TLS (docs/encryption.md): `run` always hands it the
//! certificate and key the project's issuer wrote to /tls and the OpenSSL settings that
//! leave TLS 1.3 as the only protocol, and refuses to start without any of the three.
//! There is no setting that starts it in plaintext. `health` is a client like the others:
//! it verifies the certificate and the name against the project CA, so an expired or
//! foreign certificate shows as an unhealthy container.
//!
//! Static, no shell, no HTTP client library: the final image is `scratch` plus the
//! server and its libraries, so there is nothing in it that could reach a network on
//! the model's behalf. The TLS library is used by `health` alone, towards 127.0.0.1.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use std::env;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{exit, Command};
use std::sync::Arc;
use std::time::Duration;

/// The issuer's certificate and key for this service (the `tls-llama-cpp` volume).
const CERTIFICATE: &str = "/tls/cert.pem";
const KEY: &str = "/tls/key.pem";
/// The project CA every client verifies against (the `ca-pub` volume).
const CA: &str = "/certs/ca.crt";
/// Shipped in the image. llama-server has no flag for the protocol version and its HTTP
/// library allows TLS 1.2, so the floor is set where OpenSSL reads its defaults.
const OPENSSL_CONF: &str = "/etc/llama/openssl.cnf";
/// The name in the certificate, which is the name clients dial.
const NAME: &str = "llama-cpp";

fn var(name: &str, default: &str) -> String {
    env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn run() -> ! {
    let key = var("LLAMA_API_KEY", "");
    if key.is_empty() {
        eprintln!(
            "LLAMA_API_KEY is required: inference is otherwise open to every container on \
             llm-net. Generate one with: pass generate strands/VLLM_API_KEY 48"
        );
        exit(1);
    }
    for path in [CERTIFICATE, KEY, OPENSSL_CONF] {
        if let Err(e) = File::open(path) {
            eprintln!(
                "{path}: {e}. llama-server serves TLS only and there is no plaintext start: \
                 the certificate and key come from tls-issuer (docs/encryption.md)"
            );
            exit(1);
        }
    }
    let mut args: Vec<String> = vec![
        "-m".into(),
        var("LLAMA_MODEL", "/model.gguf"),
        "--host".into(),
        "0.0.0.0".into(),
        "--port".into(),
        var("LLAMA_PORT", "8000"),
        "--alias".into(),
        var("LLAMA_MODEL_NAME", "model"),
        "-ngl".into(),
        var("LLAMA_NGL", "99"),
        "-c".into(),
        var("LLAMA_CTX", "40960"),
        "-np".into(),
        var("LLAMA_PARALLEL", "1"),
        "--cache-type-k".into(),
        var("LLAMA_CACHE_K", "q8_0"),
        "--cache-type-v".into(),
        var("LLAMA_CACHE_V", "q8_0"),
        // Reuse matching KV chunks (>= N tokens) after an earlier part of the prompt changed.
        // 0 = off. Qwen3.8's hybrid-attention memory cannot shift, so the server disables it
        // ("cache_reuse is not supported by this context", 2026-10-31); set it for a model
        // with a plain KV cache.
        "--cache-reuse".into(),
        var("LLAMA_CACHE_REUSE", "0"),
        "-fa".into(),
        "on".into(),
        "--jinja".into(),
        "--metrics".into(),
        "--api-key".into(),
        key,
        "--ssl-cert-file".into(),
        CERTIFICATE.into(),
        "--ssl-key-file".into(),
        KEY.into(),
        "--temp".into(),
        var("LLAMA_TEMP", "0.6"),
        "--top-p".into(),
        var("LLAMA_TOP_P", "0.95"),
        "--top-k".into(),
        var("LLAMA_TOP_K", "20"),
    ];
    // Free-form experiment flags ("--cpu-moe"), split on whitespace as a shell would.
    args.extend(
        var("LLAMA_EXTRA_ARGS", "")
            .split_whitespace()
            .map(String::from),
    );
    let err = Command::new("/app/llama-server")
        .args(&args)
        .env("OPENSSL_CONF", OPENSSL_CONF)
        .exec();
    eprintln!("exec /app/llama-server failed: {err}");
    exit(1);
}

/// A client that trusts the certificates in `ca` and nothing else, over TLS 1.3 only.
fn verifier(ca: &Path) -> Result<ClientConfig, String> {
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(ca).map_err(|e| format!("{e:?}"))? {
        roots
            .add(certificate.map_err(|e| format!("{e:?}"))?)
            .map_err(|e| e.to_string())?;
    }
    if roots.is_empty() {
        return Err("no certificate in the CA file".into());
    }
    Ok(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// GET /health from the server at `addr`, which must present a certificate for `name` that
/// verifies under `ca`. Ok(true) on HTTP 200; any TLS failure is an error.
fn probe(addr: SocketAddr, name: &str, ca: &Path) -> Result<bool, String> {
    let config = verifier(ca).map_err(|e| format!("{}: {e}", ca.display()))?;
    let server = ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
    let mut session = ClientConnection::new(Arc::new(config), server).map_err(|e| e.to_string())?;
    let io = |e: std::io::Error| e.to_string();
    let mut socket = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(io)?;
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(io)?;
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(io)?;
    let mut stream = rustls::Stream::new(&mut session, &mut socket);
    stream
        .write_all(format!("GET /health HTTP/1.0\r\nHost: {name}\r\n\r\n").as_bytes())
        .map_err(io)?;
    let mut status = [0u8; 12];
    stream.read_exact(&mut status).map_err(io)?;
    Ok(&status == b"HTTP/1.1 200" || &status == b"HTTP/1.0 200")
}

fn health() -> ! {
    let port = var("LLAMA_PORT", "8000");
    let Ok(addr) = format!("127.0.0.1:{port}").parse() else {
        eprintln!("health: LLAMA_PORT is not a port");
        exit(1)
    };
    match probe(addr, NAME, Path::new(CA)) {
        Ok(true) => exit(0),
        Ok(false) => exit(1),
        Err(e) => {
            eprintln!("health: {e}");
            exit(1)
        }
    }
}

fn main() {
    match env::args().nth(1).as_deref() {
        Some("run") => run(),
        Some("health") => health(),
        _ => {
            eprintln!("usage: llama-launch run|health");
            exit(2)
        }
    }
}

#[cfg(test)]
mod tests {
    //! `probe` against real TLS servers (`openssl s_server`) with certificates made for the
    //! test: what the healthcheck accepts and what it turns away.
    use super::*;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::process::{Child, Stdio};
    use std::sync::atomic::{AtomicU32, Ordering};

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

    /// A CA `<ca>.crt` in `dir`, and `<leaf>.pem`/`<leaf>.key` it signed for the DNS name `san`.
    fn issue(dir: &Path, ca: &str, leaf: &str, san: &str) {
        if !dir.join(format!("{ca}.crt")).exists() {
            openssl(
                dir,
                &[
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-nodes",
                    "-days",
                    "2",
                    "-subj",
                    "/CN=test CA",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-keyout",
                    &format!("{ca}.key"),
                    "-out",
                    &format!("{ca}.crt"),
                ],
            );
        }
        std::fs::write(dir.join("san"), format!("subjectAltName=DNS:{san}\n")).unwrap();
        openssl(
            dir,
            &[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-subj",
                "/CN=leaf",
                "-keyout",
                &format!("{leaf}.key"),
                "-out",
                "leaf.csr",
            ],
        );
        openssl(
            dir,
            &[
                "x509",
                "-req",
                "-in",
                "leaf.csr",
                "-CA",
                &format!("{ca}.crt"),
                "-CAkey",
                &format!("{ca}.key"),
                "-CAcreateserial",
                "-days",
                "2",
                "-extfile",
                "san",
                "-out",
                &format!("{leaf}.pem"),
            ],
        );
    }

    fn workdir() -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "llama-launch-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct Server(Child, SocketAddr);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// `openssl s_server` answering any GET with a 200 page, on a free loopback port.
    fn serve(dir: &Path, leaf: &str, extra: &[&str]) -> Server {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let child = Command::new("openssl")
            .args(["s_server", "-accept", &addr.to_string(), "-www", "-quiet"])
            .args([
                "-cert",
                &format!("{leaf}.pem"),
                "-key",
                &format!("{leaf}.key"),
            ])
            .args(extra)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("openssl s_server");
        let server = Server(child, addr);
        for _ in 0..100 {
            if TcpStream::connect(addr).is_ok() {
                return server;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("openssl s_server did not start listening");
    }

    #[test]
    fn a_certificate_from_the_ca_for_the_name_is_healthy() {
        let dir = workdir();
        issue(&dir, "ca", "leaf", NAME);
        let server = serve(&dir, "leaf", &[]);
        assert_eq!(probe(server.1, NAME, &dir.join("ca.crt")), Ok(true));
    }

    #[test]
    fn another_ca_is_refused() {
        let dir = workdir();
        issue(&dir, "ca", "leaf", NAME);
        issue(&dir, "other", "unused", NAME);
        let server = serve(&dir, "leaf", &[]);
        let refused = probe(server.1, NAME, &dir.join("other.crt")).unwrap_err();
        assert!(
            refused.contains("UnknownIssuer") || refused.contains("BadSignature"),
            "{refused}"
        );
    }

    #[test]
    fn a_certificate_for_another_name_is_refused() {
        let dir = workdir();
        issue(&dir, "ca", "leaf", "some-other-service");
        let server = serve(&dir, "leaf", &[]);
        let refused = probe(server.1, NAME, &dir.join("ca.crt")).unwrap_err();
        assert!(refused.contains("not valid for name"), "{refused}");
    }

    #[test]
    fn a_server_that_offers_only_tls_1_2_is_refused() {
        let dir = workdir();
        issue(&dir, "ca", "leaf", NAME);
        let server = serve(&dir, "leaf", &["-tls1_2"]);
        assert!(probe(server.1, NAME, &dir.join("ca.crt")).is_err());
    }

    #[test]
    fn a_plaintext_server_is_refused() {
        let dir = workdir();
        issue(&dir, "ca", "leaf", NAME);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let _ = stream.unwrap().write_all(b"HTTP/1.0 200 OK\r\n\r\n");
            }
        });
        assert!(probe(addr, NAME, &dir.join("ca.crt")).is_err());
    }

    #[test]
    fn a_missing_or_empty_ca_file_is_an_error() {
        let dir = workdir();
        assert!(verifier(&dir.join("absent.crt")).is_err());
        std::fs::write(dir.join("empty.crt"), "").unwrap();
        assert!(verifier(&dir.join("empty.crt")).is_err());
    }
}
