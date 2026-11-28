use axum::{Json, Router, routing::get};
use tokio::sync::watch;
/// The TLS side of a listener: the certificate the issuer wrote for this service
/// (docs/encryption.md). Without it there is no listener; nothing falls back to plaintext.
fn tls() -> Result<std::sync::Arc<rustls::ServerConfig>, Box<dyn std::error::Error>> {
    use titus_control_plane::tls::{CERTIFICATE, KEY, server};
    server(std::path::Path::new(CERTIFICATE), std::path::Path::new(KEY))
        .map_err(|error| format!("TLS certificate {CERTIFICATE} with {KEY}: {error}").into())
}

async fn stopping(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some("--print-routes") {
        println!(
            "{}",
            serde_json::to_string_pretty(&titus_control_plane::describe::describe())?
        );
        return Ok(());
    }
    if let Some(code) = titus_control_plane::identity_cli::run(std::env::args().skip(1).collect()) {
        std::process::exit(code);
    }
    if std::env::args().nth(1).as_deref() == Some("ticket-export") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(titus_control_plane::ticket::export_command(&args));
    }
    // The PostgreSQL client blocks, so these two run on a thread of their own.
    for (name, command) in [
        (
            "ticket-pg-migrate",
            titus_control_plane::ticket::pg_migrate_command as fn(&[String]) -> i32,
        ),
        (
            "ticket-pg-import",
            titus_control_plane::ticket::pg_import_command,
        ),
    ] {
        if std::env::args().nth(1).as_deref() == Some(name) {
            let args: Vec<String> = std::env::args().skip(2).collect();
            let code = std::thread::spawn(move || command(&args)).join();
            std::process::exit(code.unwrap_or(1));
        }
    }
    if std::env::args().nth(1).as_deref() == Some("ticket-turns") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(titus_control_plane::ticket::turns_command(&args));
    }
    if std::env::args().nth(1).as_deref() == Some("ds-supervisor") {
        let supervisor = titus_control_plane::session_supervisor::Supervisor::open()
            .map_err(|_| "native DS initialization failed")?;
        let (shutdown, rx) = watch::channel(false);
        let reaper = tokio::spawn(supervisor.clone().run_reaper(rx.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:8100").await?;
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        axum::serve(
            listener,
            titus_control_plane::session_supervisor::router(supervisor),
        )
        .with_graceful_shutdown(async move {
            tokio::select! {_ = terminate.recv()=>{},_ = tokio::signal::ctrl_c()=>{}}
            let _ = shutdown.send(true);
        })
        .await?;
        reaper.await?.map_err(|_| "native DS reaper failed")?;
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        // The broker and the data-science API answer over TLS only (docs/encryption.md);
        // the certificate names this loopback address.
        let verified = || {
            broker_authn::tls::client(std::path::Path::new(broker_authn::tls::CA))
                .map(|builder| builder.timeout(std::time::Duration::from_secs(5)))
        };
        verified()?
            .build()?
            .get("https://127.0.0.1:8113/graphs-readyz")
            .send()
            .await?
            .error_for_status()?;
        if titus_control_plane::identity_cli::identity_enabled() {
            reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_secs(5))
                .build()?
                .get("http://127.0.0.1:8110/healthz")
                .send()
                .await?
                .error_for_status()?;
        }
        if std::env::var("CONTROL_NATIVE_DS").as_deref() == Ok("true") {
            verified()?
                .build()?
                .get("https://127.0.0.1:8100/healthz")
                .send()
                .await?
                .error_for_status()?;
        }
        if let Ok(path) = std::env::var("CONTROL_SANDBOX_SOCKET") {
            reqwest::Client::builder()
                .unix_socket(path)
                .no_proxy()
                .timeout(std::time::Duration::from_secs(5))
                .build()?
                .get("http://local/healthz")
                .send()
                .await?
                .error_for_status()?;
        }
        return Ok(());
    }
    if std::env::var("GRAPH_RESOLVER_URL").is_err() {
        return Err("managed graph resolver required".into());
    }
    let (shutdown, rx) = watch::channel(false);
    let native = std::env::var("CONTROL_NATIVE_PROVISIONER").as_deref() == Ok("true");
    let mut app = broker_authn::managed_graph::application()?;
    let mut servers = tokio::task::JoinSet::new();
    let identity = if titus_control_plane::identity_cli::identity_enabled() {
        let identity = titus_control_plane::identity::Identity::initialize().await?;
        servers.spawn(identity.clone().worker(rx.clone()));
        let listener = tokio::net::TcpListener::bind("0.0.0.0:8110").await?;
        let router = titus_control_plane::identity::router(identity.clone());
        let rx = rx.clone();
        servers.spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(stopping(rx))
                .await
                .map_err(|_| "identity transport failed")
        });
        Some(identity)
    } else {
        None
    };

    if native {
        let graphs = titus_control_plane::graph_provisioner::Graphs::open()
            .map_err(|_| "native graph provisioner initialization failed")?;
        let collections = titus_control_plane::collection_provisioner::Collections::open()
            .map_err(|_| "native collection provisioner initialization failed")?;
        if std::env::var("CONTROL_RESOURCE_API").as_deref() == Ok("true") {
            let (resources, executor) =
                titus_control_plane::execution::service(graphs.clone(), collections.clone())
                    .map_err(|_| "resource catalog/executor initialization failed")?;
            app = app.merge(resources);
            // Work items share the catalog listener and its workload-plus-grant auth.
            if std::env::var("CONTROL_TICKET_API").as_deref() == Ok("true") {
                let (tickets, upkeep) = titus_control_plane::ticket::api::service()
                    .map_err(|_| "work item store initialization failed")?;
                app = app.merge(tickets);
                // Hourly and shutdown chain anchors, plus the dashboard gauges.
                servers.spawn(upkeep.run(rx.clone()));
            }
            servers.spawn(executor.run(rx.clone()));
        }
        let graph_router = titus_control_plane::graph_provisioner::router(graphs);
        app = app.merge(graph_router.clone());
        let provisioner = graph_router
            .merge(titus_control_plane::collection_provisioner::router(
                collections,
            ))
            .merge(titus_control_plane::metrics::router())
            .merge(Router::new().route(
                "/healthz",
                get(|| async { Json(serde_json::json!({"status":"ok"})) }),
            ));
        let listener = titus_control_plane::tls::Listener::bind("0.0.0.0:8120", tls()?).await?;
        let rx = rx.clone();
        servers.spawn(async move {
            axum::serve(listener, provisioner)
                .with_graceful_shutdown(stopping(rx))
                .await
                .map_err(|_| "provisioner transport failed")
        });
    } else {
        app = app.merge(titus_control_plane::live_graph::router()?);
    }
    let sandbox = if std::env::var("CONTROL_SANDBOX_SOCKET").is_ok()
        || std::env::var("CONTROL_NATIVE_DS").as_deref() == Ok("true")
    {
        Some(
            sandbox_broker::Service::open()
                .await
                .map_err(|_| "sandbox broker initialization failed")?,
        )
    } else {
        None
    };
    // Compatibility socket for the legacy supervisor; dropped with ds-kernel.
    if let (Ok(path), Some(service)) = (std::env::var("CONTROL_SANDBOX_SOCKET"), sandbox.clone()) {
        let rx = rx.clone();
        servers.spawn(async move {
            sandbox_broker::serve_unix(&service, std::path::Path::new(&path), stopping(rx))
                .await
                .map_err(|_| "sandbox service failed")
        });
    }
    if std::env::var("CONTROL_NATIVE_DS").as_deref() == Ok("true") {
        let supervisor =
            titus_control_plane::session_supervisor::Supervisor::open_with(sandbox.clone())
                .map_err(|_| "native DS initialization failed")?;
        let router = titus_control_plane::session_supervisor::router(supervisor.clone());
        let listener = titus_control_plane::tls::Listener::bind("0.0.0.0:8100", tls()?).await?;
        servers.spawn(supervisor.run_reaper(rx.clone()));
        let rx = rx.clone();
        servers.spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(stopping(rx))
                .await
                .map_err(|_| "DS transport failed")
        });
    }
    let listener = titus_control_plane::tls::Listener::bind("0.0.0.0:8113", tls()?).await?;
    servers.spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(stopping(rx))
            .await
            .map_err(|_| "gateway transport failed")
    });
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let outcome = tokio::select! {
        _=tokio::signal::ctrl_c()=>Ok(()),
        _=terminate.recv()=>Ok(()),
        exit=servers.join_next()=>match exit{Some(Ok(Err(error)))=>Err(error),_=>Err("control-plane service exited unexpectedly")},
    };
    let _ = shutdown.send(true);
    while let Some(exit) = servers.join_next().await {
        if !matches!(exit, Ok(Ok(()))) {
            return Err("control-plane shutdown failed".into());
        }
    }
    if let Some(service) = sandbox {
        service.close().await;
    }
    drop(identity);
    outcome.map_err(Into::into)
}
