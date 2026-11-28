#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mode = std::env::var("BROKER_MODE").unwrap_or_else(|_| "managed-graphs".into());
    if !matches!(mode.as_str(), "managed-graphs" | "oauth-fixture") {
        return Err("unknown broker mode".into());
    }
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(5))
            .build()?;
        client
            .get(if mode == "managed-graphs" {
                "http://127.0.0.1:8113/graphs-readyz"
            } else {
                "http://127.0.0.1:8113/readyz"
            })
            .send()
            .await?
            .error_for_status()?;
        return Ok(());
    }
    if mode == "managed-graphs" {
        return broker_authn::managed_graph::serve("0.0.0.0:8113".parse()?).await;
    }
    let config =
        std::env::var("BROKER_CONFIG").unwrap_or_else(|_| "/etc/broker/config.json".into());
    broker_authn::runtime::serve_at(&config, "0.0.0.0:8113".parse()?, true).await
}
