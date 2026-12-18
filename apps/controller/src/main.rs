use clap::Parser;
use rustgate_controller::config::Config;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn".into()))
        .json()
        .init();
    let args: Vec<String> = std::env::args().collect();
    // `rustgate-controller openapi <path>` writes the OpenAPI document without a database.
    if args.get(1).map(String::as_str) == Some("openapi") {
        let doc = rustgate_controller::openapi().to_pretty_json()?;
        match args.get(2) {
            Some(p) => std::fs::write(p, doc + "\n")?,
            None => println!("{doc}"),
        }
        return Ok(());
    }
    rustgate_controller::run(Config::parse()).await
}
