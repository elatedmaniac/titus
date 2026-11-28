#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = std::env::var("POC_CONFIG")?;
    let port = std::env::var("POC_PORT")?.parse()?;
    broker_authn::runtime::serve(&config, port).await
}
