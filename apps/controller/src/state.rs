//! Shared application state.

use std::sync::Arc;

use rustgate_rules::RuleConfig;
use serde::Serialize;
use sqlx::PgPool;
use tokio::sync::{broadcast, Notify};

use crate::clock::Clock;
use crate::config::Config;
use crate::crypto::SecretStore;
use crate::services::gateway_client::GatewayClient;
use crate::services::notifier::Notifier;
use crate::services::pki::Pki;

/// Invalidation message pushed over SSE. Contains no secrets, only what changed.
#[derive(Debug, Clone, Serialize)]
pub struct StreamEvent {
    pub topic: String,
    pub id: Option<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub cfg: Arc<Config>,
    pub clock: Arc<dyn Clock>,
    pub secrets: Arc<dyn SecretStore>,
    pub gateway_client: Arc<dyn GatewayClient>,
    pub notifier: Arc<dyn Notifier>,
    pub pki: Arc<Pki>,
    pub rules: Arc<RuleConfig>,
    pub stream: broadcast::Sender<StreamEvent>,
    pub job_wakeup: Arc<Notify>,
}

impl AppState {
    pub fn publish(&self, topic: &str, id: Option<String>) {
        let _ = self.stream.send(StreamEvent {
            topic: topic.to_string(),
            id,
        });
    }
}
