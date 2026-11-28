//! Read-only Docker gateway. Identity is network membership, not a public HTTP API.
mod policy;

use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Request, Response, StatusCode,
    body::{Frame, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use hyperlocal::{UnixConnector, Uri as UnixUri};
use std::{convert::Infallible, io, sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};

static PROJECTIONS: Semaphore = Semaphore::const_new(2);
const MAX_JSON: usize = 8 * 1024 * 1024;
const READ_IDLE: Duration = Duration::from_secs(30);
const REQUEST_DEADLINE: Duration = Duration::from_secs(40);
const CONNECTION_LIFETIME: Duration = Duration::from_secs(300);
type Body = UnsyncBoxBody<Bytes, io::Error>;
type Docker = Client<UnixConnector, Empty<Bytes>>;

fn full(data: impl Into<Bytes>) -> Body {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}
fn error(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(full("Docker gateway request failed\n"));
    *response.status_mut() = status;
    response
}
async fn collect(mut body: Incoming) -> Result<BytesMut, ()> {
    let mut data = BytesMut::new();
    while let Some(frame) = timeout(READ_IDLE, body.frame()).await.map_err(|_| ())? {
        let frame = frame.map_err(|_| ())?;
        if let Ok(chunk) = frame.into_data() {
            if chunk.len() > MAX_JSON - data.len() {
                return Err(());
            }
            data.extend_from_slice(&chunk);
        }
    }
    Ok(data)
}
async fn forward(request: Request<Incoming>, client: Docker, socket: Arc<str>) -> Response<Body> {
    let Ok(approved) = policy::authorize(request.method(), request.uri(), request.headers()) else {
        return error(StatusCode::FORBIDDEN);
    };
    let head = request.method() == hyper::Method::HEAD;
    // Rebuild everything: no caller-controlled authority, headers, method or body.
    let upstream = Request::get(UnixUri::new(socket.as_ref(), &approved.target)).body(Empty::new());
    let Ok(upstream) = upstream else {
        return error(StatusCode::BAD_GATEWAY);
    };
    let Ok(Ok(response)) = timeout(Duration::from_secs(10), client.request(upstream)).await else {
        return error(StatusCode::BAD_GATEWAY);
    };
    let status = response.status();
    // Docker errors can echo commands/paths. Never relay their bodies or headers.
    if status != StatusCode::OK {
        return error(if status.is_client_error() || status.is_server_error() {
            status
        } else {
            StatusCode::BAD_GATEWAY
        });
    }
    if approved.kind != policy::Kind::Stream {
        // Bound concurrent JSON allocation separately from cheap streaming connections.
        let Ok(_permit) = PROJECTIONS.acquire().await else {
            return error(StatusCode::SERVICE_UNAVAILABLE);
        };
        let Ok(data) = collect(response.into_body()).await else {
            return error(StatusCode::BAD_GATEWAY);
        };
        let Ok(data) = policy::project(approved.kind, &data) else {
            return error(StatusCode::BAD_GATEWAY);
        };
        let length = data.len();
        let mut result = Response::new(if head { full("") } else { full(data) });
        result.headers_mut().insert(
            "content-type",
            hyper::header::HeaderValue::from_static("application/json"),
        );
        if let Ok(value) = length.to_string().parse() {
            result.headers_mut().insert("content-length", value);
        }
        return result;
    }
    let (parts, mut upstream) = response.into_parts();
    let body = if head {
        full("")
    } else {
        let stream = async_stream::try_stream! {
            loop {
                let frame = timeout(READ_IDLE, upstream.frame()).await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream idle"))?;
                let Some(frame) = frame else { break; };
                let frame = frame.map_err(|_| io::Error::other("upstream stream failed"))?;
                // Upstream trailers are not in the public header vocabulary.
                if let Ok(data) = frame.into_data() { yield Frame::data(data); }
            }
        };
        StreamBody::new(stream).boxed_unsync()
    };
    let mut result = Response::new(body);
    for name in [
        "content-type",
        "api-version",
        "docker-experimental",
        "ostype",
    ] {
        if let Some(value) = parts.headers.get(name) {
            result.headers_mut().insert(name, value.clone());
        }
    }
    result
}

// `http::Uri` discards fragments, and parser buffer sizing is not a strict
// total-header limit. Bound the complete unconsumed header block before Hyper
// normalizes it. Hyper still owns all HTTP parsing and request framing.
async fn raw_headers_safe(stream: &TcpStream) -> bool {
    let mut buffer = [0u8; 32768];
    timeout(Duration::from_secs(10), async {
        loop {
            let Ok(n) = stream.peek(&mut buffer).await else {
                return false;
            };
            if n == 0 {
                return false;
            }
            if let Some(end) = buffer[..n].windows(2).position(|pair| pair == b"\r\n") {
                if end > 8190 || buffer[..end].contains(&b'#') {
                    return false;
                }
                if buffer[..n].windows(4).any(|part| part == b"\r\n\r\n") {
                    return true;
                }
            } else if n >= 8192 {
                return false;
            }
            if n == buffer.len() {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or(false)
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Configuration is process-owned; no request can select another socket.
    let socket: Arc<str> = std::env::var("DOCKER_SOCKET")
        .unwrap_or_else(|_| "/var/run/docker.sock".into())
        .into();
    let listen = std::env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:2375".into());
    let listener = TcpListener::bind(listen).await?;
    let client: Docker = Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(32)
        .build(UnixConnector);
    let slots = Arc::new(Semaphore::new(128));
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        let accepted = tokio::select! {
            connection = listener.accept() => connection?,
            _ = terminate.recv() => break,
            _ = tokio::signal::ctrl_c() => break,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let client = client.clone();
        let socket = socket.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut stream = accepted.0;
            if !raw_headers_safe(&stream).await {
                let _ = timeout(Duration::from_secs(1), stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")).await;
                return;
            }
            let service = service_fn(move |request| {
                let client = client.clone();
                let socket = socket.clone();
                async move {
                    let response = timeout(REQUEST_DEADLINE, forward(request, client, socket))
                        .await
                        .unwrap_or_else(|_| error(StatusCode::GATEWAY_TIMEOUT));
                    Ok::<_, Infallible>(response)
                }
            });
            // One request per connection matches the previous HTTP/1.0 gateway.
            // Absolute lifetime also bounds clients that stop reading log output.
            let mut builder = http1::Builder::new();
            builder
                .keep_alive(false)
                .max_headers(64)
                .max_buf_size(32768)
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10));
            let _ = timeout(
                CONNECTION_LIFETIME,
                builder.serve_connection(TokioIo::new(stream), service),
            )
            .await;
        });
    }
    Ok(())
}
