use clap::Parser;
use rustgate_controller::config::Config;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    rustgate_pqtls::install_default();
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
    // `rustgate-controller healthcheck [addr]` exits 0 when /readyz answers 200.
    if args.get(1).map(String::as_str) == Some("healthcheck") {
        let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:8088");
        std::process::exit(if probe(addr, "/readyz") { 0 } else { 1 });
    }
    // `rustgate-controller bootstrap-admin --username NAME [--display-name NAME] [--console ADDR]`
    // reads the password from stdin and calls the loopback-only bootstrap endpoint, for
    // deployments where the console is reached through a container port (not loopback).
    if args.get(1).map(String::as_str) == Some("bootstrap-admin") {
        return bootstrap_admin(&args[2..]);
    }
    rustgate_controller::run(Config::parse()).await
}

fn bootstrap_admin(args: &[String]) -> anyhow::Result<()> {
    use std::io::{Read, Write};
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let username = flag("--username").ok_or_else(|| anyhow::anyhow!("--username is required"))?;
    let display = flag("--display-name").unwrap_or_else(|| username.clone());
    let addr = flag("--console").unwrap_or_else(|| "127.0.0.1:8088".into());
    let mut password = String::new();
    std::io::stdin().read_to_string(&mut password)?;
    let password = password.trim_end_matches(['\r', '\n']);
    let body = serde_json::json!({"username": username, "display_name": display, "password": password}).to_string();
    let mut s = std::net::TcpStream::connect(&addr)?;
    write!(
        s,
        "POST /api/v1/bootstrap HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    let mut resp = String::new();
    s.read_to_string(&mut resp)?;
    let status = resp.get(9..12).unwrap_or("000");
    let payload = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    if status == "201" {
        println!("administrator {username} created");
        Ok(())
    } else {
        anyhow::bail!("bootstrap failed ({status}): {payload}")
    }
}

/// Container health probe without extra tools: plain HTTP/1.0 GET, success on status 200.
fn probe(addr: &str, path: &str) -> bool {
    use std::io::{Read, Write};
    let Ok(sock) = addr.parse::<std::net::SocketAddr>() else { return false };
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&sock, std::time::Duration::from_secs(2)) else { return false };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    if s.write_all(format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 32];
    let n = s.read(&mut buf).unwrap_or(0);
    std::str::from_utf8(&buf[..n]).map(|l| l.starts_with("HTTP/1.") && l.get(8..13) == Some(" 200 ")).unwrap_or(false)
}
