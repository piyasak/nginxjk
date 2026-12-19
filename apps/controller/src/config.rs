//! Controller configuration (environment variables or flags).

use std::path::PathBuf;

use clap::Parser;

#[derive(Parser, Debug, Clone)]
#[command(name = "rustgate-controller", about = "RustGate controller")]
pub struct Config {
    #[arg(long, env = "RUSTGATE_DATABASE_URL")]
    pub database_url: String,
    /// Console + REST API listener. Loopback in development, private TLS endpoint in deployment.
    #[arg(long, env = "RUSTGATE_LISTEN", default_value = "127.0.0.1:8088")]
    pub listen: String,
    /// Mutual-TLS listener for agents and collectors.
    #[arg(long, env = "RUSTGATE_AGENT_LISTEN", default_value = "127.0.0.1:8443")]
    pub agent_listen: String,
    /// DNS names / IPs placed in the agent listener certificate.
    #[arg(long, env = "RUSTGATE_AGENT_SERVER_NAMES", default_value = "localhost,127.0.0.1", value_delimiter = ',')]
    pub agent_server_names: Vec<String>,
    /// File holding the 32-byte master key (hex) used to encrypt stored secrets.
    #[arg(long, env = "RUSTGATE_MASTER_KEY_FILE")]
    pub master_key_file: PathBuf,
    /// Default gateway: proxy admin URL.
    #[arg(long, env = "RUSTGATE_PROXY_ADMIN_URL", default_value = "http://127.0.0.1:9180")]
    pub proxy_admin_url: String,
    /// CA (PEM) that signed the proxy admin certificate. Required for an `https://` admin
    /// URL; the link then uses TLS 1.3 with X25519MLKEM768 only (D-020).
    #[arg(long, env = "RUSTGATE_PROXY_ADMIN_CA_FILE")]
    pub proxy_admin_ca_file: Option<PathBuf>,
    /// Permit a plain-HTTP admin URL to a non-loopback proxy (not recommended: the admin
    /// token and private keys would cross the network unencrypted).
    #[arg(long, env = "RUSTGATE_ALLOW_PLAINTEXT_PROXY_ADMIN", default_value_t = false, action = clap::ArgAction::Set)]
    pub allow_plaintext_proxy_admin: bool,
    /// ACME directory for automatic HTTPS: `letsencrypt`, `letsencrypt-staging` or an
    /// https:// directory URL. Unset: automatic HTTPS is off and nothing contacts a CA.
    #[arg(long, env = "RUSTGATE_ACME_DIRECTORY")]
    pub acme_directory: Option<String>,
    /// Extra root CA (PEM) trusted for the ACME directory (private or test CA).
    #[arg(long, env = "RUSTGATE_ACME_CA_FILE")]
    pub acme_ca_file: Option<PathBuf>,
    /// Default gateway: file with the proxy admin token.
    #[arg(long, env = "RUSTGATE_PROXY_ADMIN_TOKEN_FILE")]
    pub proxy_admin_token_file: PathBuf,
    /// Built frontend assets served at `/`.
    #[arg(long, env = "RUSTGATE_STATIC_DIR")]
    pub static_dir: Option<PathBuf>,
    /// `pilot` (default) or `demo`. Demo enables simulated inputs, clearly labelled.
    #[arg(long, env = "RUSTGATE_PROFILE", default_value = "pilot")]
    pub profile: String,
    /// Set the Secure attribute on cookies (disable only for plain-HTTP local development).
    #[arg(long, env = "RUSTGATE_COOKIE_SECURE", default_value_t = true, action = clap::ArgAction::Set)]
    pub cookie_secure: bool,
    /// Hosts webhook URLs may point at (comma separated). Empty means none allowed.
    #[arg(long, env = "RUSTGATE_WEBHOOK_ALLOWLIST", default_value = "", value_delimiter = ',')]
    pub webhook_allowlist: Vec<String>,
    /// Extra CA bundle trusted for webhook HTTPS (private CA).
    #[arg(long, env = "RUSTGATE_WEBHOOK_CA_FILE")]
    pub webhook_ca_file: Option<PathBuf>,
    /// Allow first-administrator bootstrap from non-loopback addresses (not recommended).
    #[arg(long, env = "RUSTGATE_ALLOW_REMOTE_BOOTSTRAP", default_value_t = false, action = clap::ArgAction::Set)]
    pub allow_remote_bootstrap: bool,
    /// Interval for polling proxy status, seconds.
    #[arg(long, env = "RUSTGATE_PROXY_POLL_SECS", default_value_t = 5)]
    pub proxy_poll_secs: u64,
    /// Seconds without a successful inventory sync before a cluster is stale.
    #[arg(long, env = "RUSTGATE_STALE_AFTER_SECS", default_value_t = 90)]
    pub stale_after_secs: i64,
    /// Seconds to wait for scaling convergence before reporting partial.
    #[arg(long, env = "RUSTGATE_CONVERGENCE_SECS", default_value_t = 120)]
    pub convergence_secs: i64,
    /// Default gateway name created on first start.
    #[arg(long, env = "RUSTGATE_GATEWAY_NAME", default_value = "default")]
    pub gateway_name: String,
}

impl Config {
    pub fn demo(&self) -> bool {
        self.profile == "demo"
    }
}
