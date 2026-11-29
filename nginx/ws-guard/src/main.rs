mod guard;
#[cfg(test)]
mod tests;

use std::{process::ExitCode, sync::Arc, time::Duration};

use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::{Semaphore, watch},
};

use guard::{Guard, Result, Transport};
use hyper::header::HeaderName;

/// Configuration comes from the environment; defaults are the live Grafana
/// Live route on the dashboard host (nginx/nginx.conf).
fn setting(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

async fn run() -> Result<()> {
    let forward = setting("WS_GUARD_FORWARD", "x-auth-email,x-auth-role")
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(HeaderName::try_from)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let authorizer = setting("WS_GUARD_AUTHORIZER", "discord-link:8110");
    // The project CA as the nginx container mounts it. Without it the guard does not start.
    let ca = setting("WS_GUARD_CA", "/etc/nginx/ca/ca.crt");
    let guard = Arc::new(Guard {
        transport: Transport::verified(std::path::Path::new(&ca), &authorizer)?,
        authorizer,
        auth_path: setting("WS_GUARD_AUTH_PATH", "/dashboard-auth/dev"),
        upstream: setting("WS_GUARD_UPSTREAM", "grafana:3000"),
        forward,
        host: setting("WS_GUARD_HOST", "dashboards.example.com"),
        interval: Duration::from_secs(25),
        lifetime: Duration::from_secs(3600),
        auth_timeout: Duration::from_secs(3),
        handshake_timeout: Duration::from_secs(5),
        slots: Arc::new(Semaphore::new(128)),
    });
    let listener = TcpListener::bind(setting("WS_GUARD_LISTEN", "127.0.0.1:8082")).await?;
    let (stop, shutdown) = watch::channel(false);
    let server = guard.serve(listener, shutdown);
    tokio::pin!(server);
    tokio::select! {
        result = &mut server => result,
        _ = terminate.recv() => { let _ = stop.send(true); server.await },
        _ = interrupt.recv() => { let _ = stop.send(true); server.await },
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    if run().await.is_err() {
        eprintln!("WebSocket guard listener failed");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
