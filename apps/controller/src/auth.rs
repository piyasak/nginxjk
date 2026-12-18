//! Session authentication, CSRF protection and scope-aware authorization.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::Method;
use axum_extra::extract::CookieJar;
use rustgate_domain::roles::{is_allowed, Grant, Permission, ResourceScope, Role, Scope};
use serde_json::json;
use uuid::Uuid;

use crate::audit::Audit;
use crate::crypto::{constant_time_eq, token_hash};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub const SESSION_COOKIE: &str = "rg_session";
pub const CSRF_COOKIE: &str = "rg_csrf";
pub const CSRF_HEADER: &str = "x-csrf-token";
pub const IDLE_TIMEOUT_MINUTES: i64 = 30;
pub const ABSOLUTE_SESSION_HOURS: i64 = 12;

#[derive(Debug, Clone)]
pub struct Principal {
    pub user_id: Uuid,
    pub username: String,
    pub display_name: String,
    pub session_id: Uuid,
    pub grants: Vec<Grant>,
}

impl Principal {
    pub fn allowed(&self, perm: Permission, scope: &ResourceScope) -> bool {
        is_allowed(&self.grants, perm, scope)
    }

    /// Cluster IDs the principal may read events for. `None` means all (global grant).
    pub fn event_clusters(&self) -> Option<Vec<Uuid>> {
        let relevant = self
            .grants
            .iter()
            .filter(|g| rustgate_domain::roles::role_permissions(g.role).contains(&Permission::ReadEvents));
        let mut out = vec![];
        for g in relevant {
            match g.scope {
                Scope::Global => return None,
                Scope::Cluster(c) => out.push(c),
                _ => {}
            }
        }
        Some(out)
    }
}

pub async fn load_grants(db: &sqlx::PgPool, user: Uuid) -> sqlx::Result<Vec<Grant>> {
    let rows: Vec<(String, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT role, scope_type, scope_id FROM role_grants
         WHERE user_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(user)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(r, t, id)| Some(Grant { role: Role::parse(&r)?, scope: Scope::from_parts(&t, id)? }))
        .collect())
}

impl FromRequestParts<AppState> for Principal {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let token = jar.get(SESSION_COOKIE).map(|c| c.value().to_string()).ok_or_else(ApiError::unauthorized)?;
        let now = state.clock.now();
        let row: Option<(Uuid, Uuid, String, String, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
            "SELECT s.id, u.id, u.username, u.display_name, s.csrf_token, s.last_seen_at
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > $2 AND u.disabled_at IS NULL",
        )
        .bind(token_hash(&token))
        .bind(now)
        .fetch_optional(&state.db)
        .await?;
        let Some((session_id, user_id, username, display_name, csrf, last_seen)) = row else {
            return Err(ApiError::unauthorized());
        };
        if now - last_seen > chrono::Duration::minutes(IDLE_TIMEOUT_MINUTES) {
            sqlx::query("UPDATE sessions SET revoked_at = $2 WHERE id = $1").bind(session_id).bind(now).execute(&state.db).await?;
            return Err(ApiError::new(axum::http::StatusCode::UNAUTHORIZED, "session_expired", "Session expired after inactivity"));
        }
        let unsafe_method = !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
        if unsafe_method {
            let presented = parts.headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");
            if presented.is_empty() || !constant_time_eq(presented, &csrf) {
                return Err(ApiError::new(axum::http::StatusCode::FORBIDDEN, "csrf_failed", "Missing or invalid CSRF token"));
            }
        }
        if now - last_seen > chrono::Duration::seconds(30) {
            sqlx::query("UPDATE sessions SET last_seen_at = $2 WHERE id = $1").bind(session_id).bind(now).execute(&state.db).await?;
        }
        let grants = load_grants(&state.db, user_id).await?;
        Ok(Principal {
            user_id,
            username,
            display_name,
            session_id,
            grants,
        })
    }
}

/// Enforce a permission on a resource scope. Denials are audited. If the denial cannot
/// be audited the request still fails closed.
pub async fn authorize(
    state: &AppState,
    p: &Principal,
    perm: Permission,
    scope: ResourceScope,
    action: &str,
    resource_type: &str,
    resource_id: Option<String>,
) -> ApiResult<()> {
    if p.allowed(perm, &scope) {
        return Ok(());
    }
    let mut a = Audit::new(action, resource_type, "denied")
        .actor(p.user_id, &p.username)
        .details(json!({"permission": perm}))
        .scope(json!({"cluster_id": scope.cluster_id, "gateway_id": scope.gateway_id, "service_id": scope.service_id}));
    if let Some(r) = resource_id {
        a = a.resource(r);
    }
    if let Err(e) = a.write(&state.db).await {
        tracing::error!(error = %e, "failed to audit denied action");
    }
    Err(ApiError::forbidden())
}

/// Require a permission that does not depend on a specific resource.
pub async fn authorize_global(state: &AppState, p: &Principal, perm: Permission, action: &str, resource_type: &str) -> ApiResult<()> {
    authorize(state, p, perm, ResourceScope::global(), action, resource_type, None).await
}

/// Parse a strong ETag / If-Match value of the form `"<version>"`.
pub fn if_match(headers: &axum::http::HeaderMap) -> ApiResult<i64> {
    let v = headers.get("if-match").and_then(|v| v.to_str().ok()).ok_or_else(ApiError::precondition_required)?;
    v.trim().trim_start_matches("W/").trim_matches('"').parse::<i64>().map_err(|_| ApiError::invalid("If-Match", "must be a quoted version number"))
}
