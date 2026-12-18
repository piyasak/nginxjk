//! Idempotency-Key handling for operations: replay the stored response for a repeated
//! key with identical content; 409 when the same key carries different content.

use axum::http::{HeaderMap, StatusCode};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};

pub fn key_from(headers: &HeaderMap) -> ApiResult<Option<String>> {
    match headers.get("idempotency-key").and_then(|v| v.to_str().ok()) {
        None => Ok(None),
        Some(k) if !k.is_empty() && k.len() <= 200 && k.chars().all(|c| c.is_ascii_graphic()) => Ok(Some(k.to_string())),
        Some(_) => Err(ApiError::invalid("Idempotency-Key", "must be 1-200 printable ASCII characters")),
    }
}

pub fn require_key(headers: &HeaderMap) -> ApiResult<String> {
    key_from(headers)?
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "idempotency_key_required", "Idempotency-Key header is required"))
}

/// Returns a previously stored response for the key, or None if the key is new.
pub async fn lookup(db: &PgPool, user: Uuid, key: &str, digest: &str) -> ApiResult<Option<(StatusCode, Value)>> {
    let row: Option<(String, i32, Value)> =
        sqlx::query_as("SELECT request_digest, response_status, response_body FROM idempotency_keys WHERE user_id = $1 AND key = $2")
            .bind(user)
            .bind(key)
            .fetch_optional(db)
            .await?;
    match row {
        None => Ok(None),
        Some((d, _, _)) if d != digest => {
            Err(ApiError::conflict("idempotency_key_reused", "This Idempotency-Key was already used with different content"))
        }
        Some((_, s, body)) => Ok(Some((StatusCode::from_u16(s as u16).unwrap_or(StatusCode::OK), body))),
    }
}

pub async fn store<'e, E: sqlx::PgExecutor<'e>>(
    db: E,
    user: Uuid,
    key: &str,
    digest: &str,
    status: StatusCode,
    body: &Value,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO idempotency_keys (user_id, key, request_digest, response_status, response_body) VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (user_id, key) DO NOTHING",
    )
    .bind(user)
    .bind(key)
    .bind(digest)
    .bind(status.as_u16() as i32)
    .bind(body)
    .execute(db)
    .await?;
    Ok(())
}
