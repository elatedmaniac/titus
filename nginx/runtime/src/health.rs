use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use crate::Result;

const MAX_HEADERS: usize = 16 * 1024;

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| "healthcheck deadline exceeded".into())
}

fn request(
    address: SocketAddr,
    path: &str,
    identity: Option<bool>,
    deadline: Instant,
) -> Result<String> {
    let mut stream =
        TcpStream::connect_timeout(&address, remaining(deadline)?.min(Duration::from_secs(1)))?;
    stream.set_write_timeout(Some(remaining(deadline)?))?;
    // The dashboard server_name: the image sets it from the same build argument that
    // fills nginx.conf (nginx/Dockerfile).
    let dashboard =
        std::env::var("NGINX_HEALTH_HOST").unwrap_or_else(|_| "dashboards.example.com".to_owned());
    let host = if identity.is_some() {
        dashboard.as_str()
    } else {
        "localhost"
    };
    let forged = if identity == Some(true) {
        "Cf-Access-Authenticated-User-Email: owner@example.com\r\nX-Auth-Email: owner@example.com\r\n"
    } else {
        ""
    };
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\n{forged}Connection: close\r\n\r\n"
    )?;
    let mut response = Vec::new();
    let mut buffer = [0; 1024];
    loop {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let size = stream.read(&mut buffer)?;
        if size == 0 {
            return Err("incomplete HTTP headers".into());
        }
        response.extend_from_slice(&buffer[..size]);
        if let Some(end) = response.windows(4).position(|window| window == b"\r\n\r\n") {
            if end + 4 > MAX_HEADERS {
                return Err("HTTP headers too large".into());
            }
            return Ok(std::str::from_utf8(&response[..end])?.to_owned());
        }
        if response.len() >= MAX_HEADERS {
            return Err("HTTP headers too large".into());
        }
    }
}

fn validate(headers: &str, denial: bool) -> Result<()> {
    let mut lines = headers.split("\r\n");
    let mut status = lines.next().unwrap_or_default().split_whitespace();
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err("invalid HTTP status line".into());
    }
    let code = status.next().ok_or("missing HTTP status")?;
    if !(if denial {
        matches!(code, "401" | "403")
    } else {
        code == "200"
    }) {
        return Err(format!("unexpected HTTP status {code}").into());
    }
    let mut no_store = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or("invalid HTTP header")?;
        if name.eq_ignore_ascii_case("Cache-Control") {
            no_store |= value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("no-store"));
        }
    }
    if denial && !no_store {
        return Err("denial lacks Cache-Control: no-store".into());
    }
    Ok(())
}

pub fn check(address: SocketAddr) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(8);
    validate(&request(address, "/healthz", None, deadline)?, false)?;
    for path in [
        "/",
        "/artifacts",
        "/artifacts/",
        "/artifacts/__selftest_absent.html",
    ] {
        for forged in [false, true] {
            let headers = request(address, path, Some(forged), deadline)?;
            validate(&headers, true)
                .map_err(|error| format!("{path} (forged={forged}): {error}"))?;
        }
    }
    Ok(())
}

/// The WebSocket guard answers any non-upgrade request with 403 before it
/// touches its authorizer, so a 403 proves the listener is alive without
/// needing credentials or a reachable Grafana.
pub fn guard(address: SocketAddr) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let headers = request(address, "/", None, deadline)?;
    let mut status = headers
        .split("\r\n")
        .next()
        .unwrap_or_default()
        .split_whitespace();
    match (status.next(), status.next()) {
        (Some("HTTP/1.1"), Some("403")) => Ok(()),
        _ => Err("ws-guard did not refuse a non-upgrade request".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    #[test]
    fn rejects_success_redirects_and_uncacheable_header_lookalikes() {
        for response in [
            "HTTP/1.1 200 OK\r\nCache-Control: no-store",
            "HTTP/1.1 302 Found\r\nCache-Control: no-store",
            "HTTP/1.1 403 Forbidden\r\nCache-Control: no-store-invalid",
            "HTTP/1.1 403 Forbidden\r\nX-Cache-Control: no-store",
            "HTTP/1.1 403 Forbidden",
        ] {
            assert!(validate(response, true).is_err());
        }
        assert!(
            validate(
                "HTTP/1.1 401 Unauthorized\r\ncache-control: private, NO-STORE",
                true
            )
            .is_ok()
        );
    }

    #[test]
    fn probes_all_paths_with_absent_and_forged_identity() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for index in 0..9 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    bytes.push(byte[0]);
                }
                let request = String::from_utf8(bytes).unwrap();
                assert_eq!(
                    request.contains("X-Auth-Email:"),
                    index != 0 && index % 2 == 0
                );
                let response = if index == 0 {
                    "HTTP/1.1 200 OK\r\n\r\n"
                } else {
                    "HTTP/1.1 403 Forbidden\r\nCache-Control: no-store\r\n\r\n"
                };
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        check(address).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn refuses_oversized_headers_and_stalled_response() {
        for oversized in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                if oversized {
                    let _ = stream.write_all(&vec![b'a'; MAX_HEADERS + 1024]);
                } else {
                    thread::sleep(Duration::from_millis(200));
                }
            });
            assert!(
                request(
                    address,
                    "/",
                    None,
                    Instant::now() + Duration::from_millis(100)
                )
                .is_err()
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn guard_probe_requires_a_refusal() {
        for (response, ok) in [
            ("HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n", true),
            ("HTTP/1.1 101 Switching Protocols\r\n\r\n", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut byte = [0];
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).unwrap();
                    bytes.push(byte[0]);
                }
                stream.write_all(response.as_bytes()).unwrap();
            });
            assert_eq!(guard(address).is_ok(), ok);
            server.join().unwrap();
        }
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        assert!(guard(closed).is_err());
    }
}
