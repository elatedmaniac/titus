//! Bounded HTTP/CONNECT egress with one DNS resolution and numeric-IP dialing.
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, lookup_host},
    sync::Semaphore,
    time::timeout,
};

const HEADER_LIMIT: usize = 32768;
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "destination or request denied",
    )
}

fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let n = u32::from(ip);
            // Deliberately conservative special-use exclusions (including documentation).
            ![
                (0x00000000, 8),
                (0x0a000000, 8),
                (0x64400000, 10),
                (0x7f000000, 8),
                (0xa9fe0000, 16),
                (0xac100000, 12),
                (0xc0000000, 24),
                (0xc0000200, 24),
                (0xc0586300, 24),
                (0xc0a80000, 16),
                (0xc6120000, 15),
                (0xc6336400, 24),
                (0xcb007100, 24),
                (0xe0000000, 4),
                (0xf0000000, 4),
            ]
            .iter()
            .any(|&(base, bits)| n >> (32 - bits) == base >> (32 - bits))
        }
        IpAddr::V6(ip) => {
            let n = u128::from(ip);
            // Only global unicast 2000::/3; exclude special-use and transition blocks.
            (n >> 125 == 1)
                && ![
                    (0x2001u128 << 112, 23),
                    (0x20010db8u128 << 96, 32),
                    (0x2002u128 << 112, 16),
                    (0x3fff_u128 << 112, 20),
                ]
                .iter()
                .any(|&(base, bits)| n >> (128 - bits) == base >> (128 - bits))
        }
    }
}

fn pinned_address(addresses: &[SocketAddr]) -> io::Result<SocketAddr> {
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|a| !public_address(a.ip()) || !matches!(a.port(), 80 | 443))
    {
        return Err(denied());
    }
    Ok(addresses[0])
}

#[derive(Debug)]
struct Destination {
    host: String,
    port: u16,
    request: Option<Vec<u8>>,
}
fn parse(raw: &[u8]) -> io::Result<Destination> {
    if raw.len() > HEADER_LIMIT {
        return Err(denied());
    }
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut request = httparse::Request::new(&mut headers);
    if !request.parse(raw).map_err(|_| denied())?.is_complete() {
        return Err(denied());
    }
    let method = request.method.ok_or_else(denied)?;
    let target = request.path.ok_or_else(denied)?;
    if target
        .bytes()
        .any(|b| b <= 32 || b >= 127 || matches!(b, b'#' | b'\\'))
    {
        return Err(denied());
    }
    let (authority, path, tunnel) = if method == "CONNECT" {
        (target, "", true)
    } else {
        if !matches!(method, "GET" | "HEAD") {
            return Err(denied());
        }
        let rest = target.strip_prefix("http://").ok_or_else(denied)?;
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        (authority, path, false)
    };
    if authority.is_empty() || authority.contains(['@', '%', '/', '?']) {
        return Err(denied());
    }
    let parsed: http::uri::Authority = authority.parse().map_err(|_| denied())?;
    let host = parsed.host().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err(denied());
    }
    let port = match parsed.port() {
        Some(p) => p.as_u16(),
        None if tunnel || authority.ends_with(':') => return Err(denied()),
        None => 80,
    };
    if !matches!(port, 80 | 443) || tunnel && port != 443 {
        return Err(denied());
    }
    // Validate framing before DNS/network I/O, even for CONNECT.
    for header in request.headers.iter() {
        if ["content-length", "transfer-encoding", "upgrade"]
            .iter()
            .any(|n| header.name.eq_ignore_ascii_case(n))
        {
            return Err(denied());
        }
    }
    let outbound = if tunnel {
        None
    } else {
        let path = if path.is_empty() {
            "/".to_owned()
        } else if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_owned()
        };
        let mut output = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
        let mut connection_headers = Vec::new();
        for h in request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("connection"))
        {
            let value = std::str::from_utf8(h.value).map_err(|_| denied())?;
            connection_headers.extend(value.split(',').map(|s| s.trim().to_ascii_lowercase()));
        }
        for h in request.headers.iter() {
            let name = h.name.to_ascii_lowercase();
            if [
                "host",
                "connection",
                "proxy-connection",
                "proxy-authorization",
                "proxy-authenticate",
                "keep-alive",
                "te",
                "trailer",
            ]
            .contains(&name.as_str())
                || connection_headers.contains(&name)
            {
                continue;
            }
            output.extend_from_slice(h.name.as_bytes());
            output.extend_from_slice(b": ");
            output.extend_from_slice(h.value);
            output.extend_from_slice(b"\r\n");
        }
        output.extend_from_slice(b"Connection: close\r\n\r\n");
        Some(output)
    };
    Ok(Destination {
        host: host.to_owned(),
        port,
        request: outbound,
    })
}

async fn read_header(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(4096);
    // Peek then consume only the header: early TLS bytes after CONNECT stay in socket.
    let mut buffer = [0u8; 4096];
    loop {
        let n = stream.peek(&mut buffer).await?;
        if n == 0 {
            return Err(denied());
        }
        let previous = raw.len();
        raw.extend_from_slice(&buffer[..n]);
        if let Some(end) = raw.windows(4).position(|s| s == b"\r\n\r\n") {
            let length = end + 4;
            if length > HEADER_LIMIT {
                return Err(denied());
            }
            stream.read_exact(&mut buffer[..length - previous]).await?;
            raw.truncate(length);
            return Ok(raw);
        }
        if raw.len() >= HEADER_LIMIT {
            return Err(denied());
        }
        stream.read_exact(&mut buffer[..n]).await?;
    }
}
async fn pipe<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut r: R, mut w: W) -> io::Result<()> {
    let mut buf = [0; 65536];
    loop {
        let n = timeout(Duration::from_secs(45), r.read(&mut buf)).await??;
        if n == 0 {
            return Ok(());
        }
        timeout(Duration::from_secs(45), w.write_all(&buf[..n])).await??;
    }
}
async fn relay(
    mut client: TcpStream,
    mut remote: TcpStream,
    request: Option<Vec<u8>>,
) -> io::Result<()> {
    if let Some(request) = request {
        remote.write_all(&request).await?;
        pipe(remote, client).await
    } else {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let (cr, cw) = client.split();
        let (rr, rw) = remote.split();
        tokio::select! { r=pipe(cr,rw)=>r, r=pipe(rr,cw)=>r }
    }
}
async fn handle(mut client: TcpStream) {
    let setup = async {
        let raw = timeout(Duration::from_secs(10), read_header(&mut client)).await??;
        let dest = parse(&raw)?;
        let remote = timeout(Duration::from_secs(10), async {
            let addresses: Vec<_> = lookup_host((dest.host.as_str(), dest.port))
                .await?
                .collect();
            TcpStream::connect(pinned_address(&addresses)?).await
        })
        .await??;
        Ok::<_, io::Error>((remote, dest.request))
    }
    .await;
    match setup {
        Ok((remote, request)) => {
            let _ = timeout(Duration::from_secs(120), relay(client, remote, request)).await;
        }
        Err(_) => {
            let _ = timeout(
                Duration::from_secs(2),
                client.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ),
            )
            .await;
        }
    }
}
fn main() -> io::Result<()> {
    // Resolver work uses Tokio's blocking pool. Bound it below the container's
    // 32-task limit even when all 128 connection slots are resolving names.
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .enable_all()
        .build()?
        .block_on(run())
}
async fn run() -> io::Result<()> {
    let bind = std::env::var("PROXY_BIND").unwrap_or_else(|_| "172.26.0.2".into());
    let listener = TcpListener::bind((bind.as_str(), 3128)).await?;
    let slots = Arc::new(Semaphore::new(128));
    loop {
        let (socket, _) = listener.accept().await?;
        // Drop overload immediately; no unbounded queue of accepted sockets/tasks.
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            handle(socket).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_special_use_addresses() {
        for s in [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "192.0.2.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "2002:7f00:1::",
            "64:ff9b::7f00:1",
            "2001:db8::1",
            "3fff::1",
        ] {
            assert!(!public_address(s.parse().unwrap()), "{s}");
        }
        for s in ["1.1.1.1", "8.8.8.8", "2606:4700::1111"] {
            assert!(public_address(s.parse().unwrap()), "{s}");
        }
    }
    #[test]
    fn mixed_dns_is_rejected_and_numeric_first_is_retained() {
        let public = "1.1.1.1:443".parse().unwrap();
        let private = "127.0.0.1:443".parse().unwrap();
        assert_eq!(pinned_address(&[public]).unwrap(), public);
        assert!(pinned_address(&[public, private]).is_err());
        assert!(pinned_address(&[]).is_err());
    }
    #[test]
    fn rejects_ambiguous_targets_and_bodies() {
        for request in [
            "POST http://example.com/ HTTP/1.1\r\n\r\n",
            "GET http://x/#frag HTTP/1.1\r\n\r\n",
            "GET http://u:p@x/ HTTP/1.1\r\n\r\n",
            "GET http://x/ HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
            "CONNECT x:80 HTTP/1.1\r\n\r\n",
            "CONNECT x:443/x HTTP/1.1\r\n\r\n",
            "CONNECT x:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET http://x\\y/ HTTP/1.1\r\n\r\n",
            "GET http://x/ HTTP/1.1\r\n Bad: x\r\n\r\n",
        ] {
            assert!(parse(request.as_bytes()).is_err(), "{request}");
        }
    }
    #[test]
    fn rewrites_host_and_strips_proxy_and_connection_headers() {
        let d=parse(b"GET http://example.com/a?q=1 HTTP/1.1\r\nHost: private\r\nProxy-Authorization: secret\r\nConnection: X-Remove\r\nX-Remove: hidden\r\nAccept: */*\r\n\r\n").unwrap();
        assert_eq!(
            d.request.unwrap(),
            b"GET /a?q=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
    }
    #[tokio::test]
    async fn fragmented_header_preserves_early_tunnel_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut c = TcpStream::connect(address).await.unwrap();
            c.write_all(b"CONNECT x:443 HTTP/1.1\r\n\r").await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            c.write_all(b"\nTLS").await.unwrap();
        });
        let (mut s, _) = listener.accept().await.unwrap();
        let raw = read_header(&mut s).await.unwrap();
        assert!(parse(&raw).unwrap().request.is_none());
        let mut tail = [0; 3];
        s.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"TLS");
        client.await.unwrap();
    }
    #[tokio::test]
    async fn tunnel_relays_both_directions() {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(a.local_addr().unwrap()).await.unwrap();
        let (proxy, _) = a.accept().await.unwrap();
        let remote = TcpStream::connect(b.local_addr().unwrap()).await.unwrap();
        let (mut server, _) = b.accept().await.unwrap();
        let task = tokio::spawn(relay(proxy, remote, None));
        let mut header = [0; 39];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(&header, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.write_all(b"pong").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        drop(client);
        task.await.unwrap().unwrap();
    }
}

#[cfg(test)]
mod streaming_tests {
    use super::*;
    #[tokio::test]
    async fn plain_http_forwards_one_request_and_streams_large_response() {
        let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(inbound.local_addr().unwrap())
            .await
            .unwrap();
        let (proxy, _) = inbound.accept().await.unwrap();
        let remote = TcpStream::connect(outbound.local_addr().unwrap())
            .await
            .unwrap();
        let (mut origin, _) = outbound.accept().await.unwrap();
        let request = parse(b"GET http://example.com/a HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap()
            .request
            .unwrap();
        let expected = request.clone();
        let task = tokio::spawn(relay(proxy, remote, Some(request)));
        client
            .write_all(b"POST /admin HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let server = tokio::spawn(async move {
            let mut request = vec![0; expected.len()];
            origin.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected);
            let mut unexpected = [0; 1];
            assert!(
                timeout(Duration::from_millis(50), origin.read(&mut unexpected))
                    .await
                    .is_err()
            );
            origin
                .write_all(&vec![b'x'; 2 * 1024 * 1024])
                .await
                .unwrap();
        });
        let mut response = Vec::new();
        // The proxy closes a plaintext socket with unread pipelined bytes; TCP may reset.
        let _ = client.read_to_end(&mut response).await;
        server.await.unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(response, vec![b'x'; 2 * 1024 * 1024]);
    }
    #[tokio::test]
    async fn rejects_fragmented_oversized_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(async move { read_header(&mut server).await });
        client
            .write_all(b"GET http://example.com/ HTTP/1.1\r\nX: ")
            .await
            .unwrap();
        for _ in 0..40 {
            if client.write_all(&[b'a'; 1024]).await.is_err() {
                break;
            }
        }
        assert!(task.await.unwrap().is_err());
    }
}
