//! The inference container's only program besides llama-server.
//!
//! `run`: refuse to start without an API key, build llama-server's arguments from the
//! LLAMA_* environment (the same contract the old shell entrypoint had) and exec it.
//! `health`: GET /health on the local server and exit 0 on HTTP 200.
//!
//! Static, no shell, no HTTP client library: the final image is `scratch` plus the
//! server and its libraries, so there is nothing in it that could reach a network on
//! the model's behalf.

use std::env;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::process::{exit, Command};
use std::time::Duration;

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
    let err = Command::new("/app/llama-server").args(&args).exec();
    eprintln!("exec /app/llama-server failed: {err}");
    exit(1);
}

fn health() -> ! {
    let port = var("LLAMA_PORT", "8000");
    let addr = format!("127.0.0.1:{port}");
    let ok = (|| -> std::io::Result<bool> {
        let mut s = TcpStream::connect_timeout(
            &addr
                .parse()
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?,
            Duration::from_secs(5),
        )?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.write_all(b"GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf)?;
        Ok(buf.starts_with(b"HTTP/1.1 200") || buf.starts_with(b"HTTP/1.0 200"))
    })();
    match ok {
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
