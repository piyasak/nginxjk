//! Append-only audit trail of allowed, denied, succeeded and failed actions.

use serde_json::Value;
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::error::current_request_id;

pub struct Audit<'a> {
    pub actor: Option<Uuid>,
    pub actor_name: Option<&'a str>,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: Option<String>,
    pub scope: Value,
    pub result: &'a str,
    pub payload_digest: Option<String>,
    pub details: Value,
}

impl<'a> Audit<'a> {
    pub fn new(action: &'a str, resource_type: &'a str, result: &'a str) -> Self {
        Self {
            actor: None,
            actor_name: None,
            action,
            resource_type,
            resource_id: None,
            scope: Value::Object(Default::default()),
            result,
            payload_digest: None,
            details: Value::Object(Default::default()),
        }
    }
    pub fn actor(mut self, id: Uuid, name: &'a str) -> Self {
        self.actor = Some(id);
        self.actor_name = Some(name);
        self
    }
    pub fn resource(mut self, id: impl ToString) -> Self {
        self.resource_id = Some(id.to_string());
        self
    }
    pub fn digest(mut self, d: impl Into<String>) -> Self {
        self.payload_digest = Some(d.into());
        self
    }
    pub fn details(mut self, d: Value) -> Self {
        self.details = rustgate_domain::redact::redact_json(&d);
        self
    }
    pub fn scope(mut self, s: Value) -> Self {
        self.scope = s;
        self
    }

    pub async fn write<'e, E: PgExecutor<'e>>(self, exec: E) -> sqlx::Result<()> {
        sqlx::query(
            "INSERT INTO audit_log (actor, actor_name, action, resource_type, resource_id, scope, result, request_id, payload_digest, details)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(self.actor)
        .bind(self.actor_name)
        .bind(self.action)
        .bind(self.resource_type)
        .bind(self.resource_id)
        .bind(self.scope)
        .bind(self.result)
        .bind(current_request_id())
        .bind(self.payload_digest)
        .bind(self.details)
        .execute(exec)
        .await?;
        Ok(())
    }
}
