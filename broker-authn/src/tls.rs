//! Clients for the project's own TLS servers (docs/encryption.md).
use std::{io::Read, path::Path};

/// The project CA as every verifier mounts it: the only authority those servers'
/// certificates may come from.
pub const CA: &str = "/certs/ca.crt";

/// A client for servers under the project CA alone: HTTPS or nothing, TLS 1.3, and a
/// certificate for the dialled name that verifies under the certificates in `ca`. The public
/// authorities this binary ships with are not trusted for it.
pub fn client(ca: &Path) -> Result<reqwest::ClientBuilder, Box<dyn std::error::Error>> {
    let mut pem = Vec::new();
    std::fs::File::open(ca)?.take(65537).read_to_end(&mut pem)?;
    if pem.len() > 65536 {
        return Err("CA file too large".into());
    }
    let authorities = reqwest::Certificate::from_pem_bundle(&pem)?;
    if authorities.is_empty() {
        return Err("no certificate in the CA file".into());
    }
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .tls_built_in_root_certs(false);
    for authority in authorities {
        builder = builder.add_root_certificate(authority);
    }
    Ok(builder)
}

// `client` against real TLS servers (`openssl s_server`) with certificates made for the
// test: what a client of the project's servers accepts and turns away.
#[cfg(test)]
mod tests {
    use super::client;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    const NAME: &str = "llama-cpp";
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

    /// A CA `<ca>.crt` in `dir`, and `<leaf>.pem`/`<leaf>.key` it signed for `san`.
    fn issue(dir: &Path, ca: &str, leaf: &str, san: &str) {
        let (ca_key, ca_crt) = (format!("{ca}.key"), format!("{ca}.crt"));
        let (key, pem) = (format!("{leaf}.key"), format!("{leaf}.pem"));
        let curve = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        if !dir.join(&ca_crt).exists() {
            let mut args = vec!["req", "-x509", "-days", "2", "-subj", "/CN=test CA"];
            args.extend(curve);
            args.extend(["-addext", "basicConstraints=critical,CA:TRUE"]);
            args.extend(["-keyout", &ca_key, "-out", &ca_crt]);
            openssl(dir, &args);
        }
        std::fs::write(dir.join("san"), format!("subjectAltName=DNS:{san}\n")).unwrap();
        let mut args = vec![
            "req", "-subj", "/CN=leaf", "-keyout", &key, "-out", "leaf.csr",
        ];
        args.extend(curve);
        openssl(dir, &args);
        let mut args = vec!["x509", "-req", "-in", "leaf.csr", "-days", "2"];
        args.extend(["-CA", &ca_crt, "-CAkey", &ca_key, "-CAcreateserial"]);
        args.extend(["-extfile", "san", "-out", &pem]);
        openssl(dir, &args);
    }

    fn workdir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "broker-authn-test-{}-{}",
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
            .args(["-cert", &format!("{leaf}.pem")])
            .args(["-key", &format!("{leaf}.key")])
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

    /// GET over `client`, with the server's name resolved to `addr`.
    async fn get(ca: &Path, addr: SocketAddr, url: &str) -> Result<u16, reqwest::Error> {
        let client = client(ca)
            .unwrap()
            .resolve(NAME, addr)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        Ok(client.get(url).send().await?.status().as_u16())
    }

    fn https(addr: SocketAddr) -> String {
        format!("https://{NAME}:{}/health", addr.port())
    }

    #[tokio::test]
    async fn a_certificate_from_the_ca_for_the_name_is_accepted() {
        let dir = workdir();
        issue(&dir, "ca", "leaf", NAME);
        let server = serve(&dir, "leaf", &[]);
        let status = get(&dir.join("ca.crt"), server.1, &https(server.1)).await;
        assert_eq!(status.unwrap(), 200);
    }

    #[tokio::test]
    async fn another_ca_is_refused() {
        let dir = workdir();
        issue(&dir, "ca", "leaf", NAME);
        issue(&dir, "other", "unused", NAME);
        let server = serve(&dir, "leaf", &[]);
        let refused = get(&dir.join("other.crt"), server.1, &https(server.1)).await;
        assert!(refused.unwrap_err().is_connect());
    }

    #[tokio::test]
    async fn a_certificate_for_another_name_is_refused() {
        let dir = workdir();
        issue(&dir, "ca", "leaf", "some-other-service");
        let server = serve(&dir, "leaf", &[]);
        let refused = get(&dir.join("ca.crt"), server.1, &https(server.1)).await;
        assert!(refused.unwrap_err().is_connect());
    }

    #[tokio::test]
    async fn a_server_that_offers_only_tls_1_2_is_refused() {
        let dir = workdir();
        issue(&dir, "ca", "leaf", NAME);
        let server = serve(&dir, "leaf", &["-tls1_2"]);
        let refused = get(&dir.join("ca.crt"), server.1, &https(server.1)).await;
        assert!(refused.unwrap_err().is_connect());
    }

    #[tokio::test]
    async fn a_plaintext_address_is_refused_before_anything_is_sent() {
        let dir = workdir();
        issue(&dir, "ca", "leaf", NAME);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{NAME}:{}/health", addr.port());
        let refused = get(&dir.join("ca.crt"), addr, &url).await.unwrap_err();
        assert!(refused.is_builder(), "{refused:?}");
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err(), "nothing may have connected");
    }

    #[tokio::test]
    async fn a_plaintext_server_is_refused() {
        let dir = workdir();
        issue(&dir, "ca", "leaf", NAME);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::Write;
            for stream in listener.incoming() {
                let _ = stream.unwrap().write_all(b"HTTP/1.0 200 OK\r\n\r\n");
            }
        });
        let refused = get(&dir.join("ca.crt"), addr, &https(addr)).await;
        assert!(refused.unwrap_err().is_connect());
    }

    #[test]
    fn a_missing_or_empty_ca_file_builds_no_client() {
        let dir = workdir();
        assert!(client(&dir.join("absent.crt")).is_err());
        std::fs::write(dir.join("empty.crt"), "").unwrap();
        assert!(client(&dir.join("empty.crt")).is_err());
    }
}
