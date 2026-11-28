//! Fixed-destination streaming inference with online identity authorization.
use crate::{production::secret, runtime::Failure, strict};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    response::Response,
    routing::{get, post},
};
use futures_util::stream;
use serde_json::{Value, json};
use std::{io::Read, path::Path, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

/// Longest one streamed completion may run; must match the identity service's inference
/// token lifetime (`identity_inference::LIFETIME`), which the stream guard also enforces.
const WINDOW: Duration = Duration::from_secs(900);

/// The inference server. It answers over TLS only (docs/encryption.md), and this gateway
/// is where its API key is sent, so the address is fixed and so is what verifies it.
const BACKEND: &str = "https://llama-cpp:8000";
/// The project CA: the only authority the backend's certificate may come from.
const BACKEND_CA: &str = "/certs/ca.crt";
/// The identity service: a listener of the process this gateway runs in (`control-plane`
/// binds both), asked over loopback so that no token or key set crosses a container network.
const IDENTITY: &str = "http://127.0.0.1:8110";

/// A client for the backend alone: HTTPS or nothing, TLS 1.3, and a certificate for the
/// dialled name that verifies under the certificates in `ca`. The public authorities this
/// binary ships with are not trusted for it.
fn backend(ca: &Path) -> Result<reqwest::ClientBuilder, Box<dyn std::error::Error>> {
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

struct Gateway {
    client: reqwest::Client,
    backend: reqwest::Client,
    model: String,
    budget: Arc<Semaphore>,
}

pub fn router() -> Result<Router, Box<dyn std::error::Error>> {
    let Ok(model) = std::env::var("INFERENCE_MODEL") else {
        return Ok(Router::new());
    };
    if model.is_empty() || model.len() > 256 {
        return Err("invalid inference model".into());
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .build()?;
    // A missing or unreadable CA stops the start: there is no unverified way to the backend.
    let backend = backend(Path::new(BACKEND_CA))?
        .connect_timeout(Duration::from_secs(5))
        .build()?;
    Ok(Router::new()
        .route("/v1/models", get(models))
        .route("/v1/chat/completions", post(invoke))
        .with_state(Arc::new(Gateway {
            client,
            backend,
            model,
            budget: Arc::new(Semaphore::new(2)),
        })))
}

fn credential(request: &Request) -> Result<String, Failure> {
    let value = request
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .filter(|h| h.starts_with("Bearer ") && h.len() <= 8192)
        .ok_or(Failure(401, "inference_credential_required"))?;
    Ok(value.into())
}

impl Gateway {
    async fn authorize(&self, token: &str, operation: &str) -> Result<Value, Failure> {
        let response = self
            .client
            .post(format!("{IDENTITY}/oauth/inference/authorize"))
            .header("Authorization", token)
            .json(&json!({"operation":operation,"model":self.model}))
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|_| Failure(503, "inference_authority_unavailable"))?;
        if response.status().as_u16() != 200 {
            return Err(Failure(
                if response.status().is_client_error() {
                    403
                } else {
                    503
                },
                "inference_authorization_refused",
            ));
        }
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Failure(503, "inference_authority_unavailable"))?
        {
            if bytes.len() + chunk.len() > 4096 {
                return Err(Failure(503, "invalid_inference_authority"));
            }
            bytes.extend(chunk);
        }
        let value =
            strict::parse(&bytes).map_err(|_| Failure(503, "invalid_inference_authority"))?;
        if value["active"] != true
            || value["model"] != self.model
            || value["expires_at"]
                .as_u64()
                .is_none_or(|v| v <= jsonwebtoken::get_current_timestamp())
            || value["max_tokens"]
                .as_u64()
                .is_none_or(|v| v == 0 || v > 32768)
        {
            return Err(Failure(403, "inference_authorization_refused"));
        }
        Ok(value)
    }
}

async fn models(
    State(gateway): State<Arc<Gateway>>,
    request: Request,
) -> Result<Json<Value>, Failure> {
    gateway
        .authorize(&credential(&request)?, "model.list")
        .await?;
    Ok(Json(
        json!({"object":"list","data":[{"id":gateway.model,"object":"model","owned_by":"titus"}]}),
    ))
}

fn validate(body: &Value, model: &str, limit: u64) -> Result<(), Failure> {
    let object = body
        .as_object()
        .ok_or(Failure(400, "invalid_inference_request"))?;
    let allowed = [
        "model",
        "messages",
        "max_tokens",
        "max_completion_tokens",
        "stream",
        "stream_options",
        "temperature",
        "top_p",
        "stop",
        "seed",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "response_format",
        "presence_penalty",
        "frequency_penalty",
        "chat_template_kwargs",
    ];
    if object.keys().any(|k| !allowed.contains(&k.as_str()))
        || body["model"] != model
        || body["messages"]
            .as_array()
            .is_none_or(|m| m.is_empty() || m.len() > 1024)
        || object.get("stream").is_some_and(|v| !v.is_boolean())
    {
        return Err(Failure(400, "invalid_inference_request"));
    }
    for message in body["messages"]
        .as_array()
        .ok_or(Failure(400, "invalid_messages"))?
    {
        let message = message
            .as_object()
            .ok_or(Failure(400, "invalid_messages"))?;
        if message.keys().any(|k| {
            !["role", "content", "name", "tool_calls", "tool_call_id"].contains(&k.as_str())
        }) || !matches!(
            message.get("role").and_then(Value::as_str),
            Some("system" | "developer" | "user" | "assistant" | "tool")
        ) {
            return Err(Failure(400, "invalid_messages"));
        }
        if let Some(content) = message.get("content") {
            let text_only = content.is_string()
                || content.is_null()
                || content.as_array().is_some_and(|parts| {
                    parts.iter().all(|p| {
                        p.as_object().is_some_and(|p| {
                            p.len() == 2
                                && p.get("type") == Some(&json!("text"))
                                && p.get("text").is_some_and(Value::is_string)
                        })
                    })
                });
            if !text_only {
                return Err(Failure(400, "text_only_inference"));
            }
        }
    }
    if object.get("chat_template_kwargs").is_some_and(|v| {
        v.as_object().is_none_or(|v| {
            v.len() != 1 || !v.get("enable_thinking").is_some_and(Value::is_boolean)
        })
    }) || external_schema_reference(body)
    {
        return Err(Failure(400, "unsupported_inference_options"));
    }
    let maximum = object
        .get("max_tokens")
        .or(object.get("max_completion_tokens"))
        .and_then(Value::as_u64)
        .ok_or(Failure(400, "explicit_token_limit_required"))?;
    if maximum == 0
        || maximum > limit
        || (object.contains_key("max_tokens") && object.contains_key("max_completion_tokens"))
    {
        return Err(Failure(400, "inference_token_limit_exceeded"));
    }
    Ok(())
}

fn external_schema_reference(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, value)| {
            (key == "$ref"
                && value
                    .as_str()
                    .is_none_or(|s| s != "#" && !s.starts_with("#/")))
                || external_schema_reference(value)
        }),
        Value::Array(items) => items.iter().any(external_schema_reference),
        _ => false,
    }
}

async fn invoke(
    State(gateway): State<Arc<Gateway>>,
    request: Request,
) -> Result<Response, Failure> {
    let token = credential(&request)?;
    let permit = gateway
        .budget
        .clone()
        .try_acquire_owned()
        .map_err(|_| Failure(429, "inference_busy"))?;
    let bytes = tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(request.into_body(), 2 * 1024 * 1024),
    )
    .await
    .map_err(|_| Failure(408, "inference_body_timeout"))?
    .map_err(|_| Failure(413, "inference_body_too_large"))?;
    let body = strict::parse(&bytes).map_err(|_| Failure(400, "invalid_inference_json"))?;
    let authorization = gateway.authorize(&token, "model.invoke").await?;
    validate(
        &body,
        &gateway.model,
        authorization["max_tokens"].as_u64().unwrap_or(0),
    )?;
    let backend_key = secret("/run/inference/backend-key")?;
    if backend_key.len() < 16 {
        return Err(Failure(503, "inference_backend_not_configured"));
    }
    let expires = authorization["expires_at"].as_u64().unwrap_or(0);
    let started = tokio::time::Instant::now();
    let mut checked = started;
    let upstream = gateway
        .backend
        .post(format!("{BACKEND}/v1/chat/completions"))
        .bearer_auth(backend_key)
        .json(&body)
        .timeout(WINDOW)
        .send();
    tokio::pin!(upstream);
    let mut response = loop {
        guard(&gateway, &token, expires, started, &mut checked)
            .await
            .map_err(|_| Failure(403, "inference_authorization_ended"))?;
        tokio::select! {
            response = &mut upstream => { break response.map_err(|_|Failure(502,"inference_backend_unavailable"))?; }
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    };
    if !response.status().is_success() {
        return Err(Failure(502, "inference_backend_refused"));
    }
    let is_stream = body["stream"] == true;
    let (sender, receiver) = tokio::sync::mpsc::channel(2);
    tokio::spawn(async move {
        let _permit = permit;
        let mut total = 0;
        let result: Result<(), std::io::Error> = async {
            loop {
                guard(&gateway, &token, expires, started, &mut checked).await?;
                let chunk = tokio::select! {
                    () = sender.closed() => { return Ok(()); }
                    () = tokio::time::sleep(Duration::from_secs(1)) => { continue; }
                    chunk = response.chunk() => { chunk.map_err(|_|std::io::Error::other("inference stream ended"))? }
                };
                let Some(chunk) = chunk else { return Ok(()); };
                total += chunk.len();
                if total > 8*1024*1024 { return Err(std::io::Error::other("inference output limit")); }
                let send = sender.send(Ok(chunk));
                tokio::pin!(send);
                loop {
                    guard(&gateway, &token, expires, started, &mut checked).await?;
                    tokio::select! {
                        result = &mut send => { if result.is_err() { return Ok(()); } break; }
                        () = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
            }
        }.await;
        // Release the backend and budget even if the client stops consuming forever.
        drop(response);
        drop(_permit);
        if let Err(error) = result {
            let _ = tokio::time::timeout(Duration::from_secs(1), sender.send(Err(error))).await;
        }
    });
    let output = stream::unfold(receiver, |mut receiver| async {
        receiver.recv().await.map(|item| (item, receiver))
    });
    Response::builder()
        .header(
            "Content-Type",
            if is_stream {
                "text/event-stream"
            } else {
                "application/json"
            },
        )
        .header("Cache-Control", "no-store")
        .body(Body::from_stream(output))
        .map_err(|_| Failure(500, "inference_response_failed"))
}

async fn guard(
    gateway: &Gateway,
    token: &str,
    expires: u64,
    started: tokio::time::Instant,
    checked: &mut tokio::time::Instant,
) -> Result<(), std::io::Error> {
    if jsonwebtoken::get_current_timestamp() >= expires || started.elapsed() >= WINDOW {
        return Err(std::io::Error::other("inference authorization expired"));
    }
    if checked.elapsed() >= Duration::from_secs(30) {
        gateway
            .authorize(token, "model.invoke")
            .await
            .map_err(|_| std::io::Error::other("inference authorization ended"))?;
        *checked = tokio::time::Instant::now();
    }
    Ok(())
}

pub async fn ready() -> Result<(), Failure> {
    if std::env::var("INFERENCE_MODEL").is_err() {
        return Ok(());
    }
    if secret("/run/inference/backend-key")?.len() < 16 {
        return Err(Failure(503, "inference_backend_not_configured"));
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|_| Failure(503, "inference_unavailable"))?;
    let backend = backend(Path::new(BACKEND_CA))
        .and_then(|builder| Ok(builder.timeout(Duration::from_secs(2)).build()?))
        .map_err(|_| Failure(503, "inference_unavailable"))?;
    for (client, url) in [
        (&client, format!("{IDENTITY}/oauth/inference/jwks")),
        (&backend, format!("{BACKEND}/health")),
    ] {
        client
            .get(url)
            .send()
            .await
            .map_err(|_| Failure(503, "inference_unavailable"))?
            .error_for_status()
            .map_err(|_| Failure(503, "inference_unavailable"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn limits_and_routing() {
        let good = json!({"model":"test","messages":[{"role":"user","content":"hi"}],"max_tokens":20,"stream":true});
        assert!(validate(&good, "test", 20).is_ok());
        for bad in [
            json!({"model":"other","messages":[{}],"max_tokens":20}),
            json!({"model":"test","messages":[{}],"max_tokens":21}),
            json!({"model":"test","messages":[{}],"max_tokens":20,"url":"http://example.com"}),
            json!({"model":"test","messages":[{}]}),
        ] {
            assert!(validate(&bad, "test", 20).is_err());
        }
    }

    // `backend` against real TLS servers (`openssl s_server`) with certificates made for
    // the test: what the gateway's way to the inference server accepts and turns away.
    mod backend_tls {
        use super::super::backend;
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

        /// GET over the gateway's backend client, with the backend's name resolved to `addr`.
        async fn get(ca: &Path, addr: SocketAddr, url: &str) -> Result<u16, reqwest::Error> {
            let client = backend(ca)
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
            assert!(backend(&dir.join("absent.crt")).is_err());
            std::fs::write(dir.join("empty.crt"), "").unwrap();
            assert!(backend(&dir.join("empty.crt")).is_err());
        }
    }
}
