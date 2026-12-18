//! Session login/logout and one-time local bootstrap of the first administrator.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, SameSite};
use axum_extra::extract::CookieJar;
use rustgate_domain::roles::{has_anywhere, Permission, Role};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::audit::Audit;
use crate::auth::{load_grants, Principal, ABSOLUTE_SESSION_HOURS, CSRF_COOKIE, SESSION_COOKIE};
use crate::crypto::{dummy_verify, hash_password, random_token, token_hash, verify_password};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(login, logout, me))
        .routes(routes!(bootstrap_status, bootstrap))
}

pub const MIN_PASSWORD_LEN: usize = 12;
const MAX_FAILURES_PER_USER: i64 = 5;
const MAX_FAILURES_PER_SOURCE: i64 = 20;

#[derive(Deserialize, ToSchema)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize, ToSchema)]
pub struct GrantView {
    pub role: String,
    pub scope_type: String,
    pub scope_id: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
pub struct Me {
    pub user_id: Uuid,
    pub username: String,
    pub display_name: String,
    pub grants: Vec<GrantView>,
    /// Permissions held in at least one scope (used to hide unavailable UI actions).
    pub permissions: Vec<String>,
    pub csrf_token: String,
    pub profile: String,
}

const ALL_PERMISSIONS: [Permission; 21] = [
    Permission::ViewHealth,
    Permission::ViewRoutes,
    Permission::SaveRouteDraft,
    Permission::SimulateRoute,
    Permission::ProbePool,
    Permission::ProposePublish,
    Permission::ManageCertificates,
    Permission::ScaleService,
    Permission::RequestDrain,
    Permission::UpdateService,
    Permission::ApproveChange,
    Permission::ExecuteChange,
    Permission::ViewInventory,
    Permission::ReadEvents,
    Permission::ManageIncidents,
    Permission::ViewIncidents,
    Permission::ViewAudit,
    Permission::ManageAccounts,
    Permission::ManageAllowlists,
    Permission::ManageSystem,
    Permission::EnrollAgents,
];

async fn me_for(state: &AppState, user_id: Uuid, username: String, display_name: String, csrf: String) -> ApiResult<Me> {
    let grants = load_grants(&state.db, user_id).await?;
    let permissions = ALL_PERMISSIONS
        .iter()
        .filter(|p| has_anywhere(&grants, **p))
        .map(|p| serde_json::to_value(p).unwrap().as_str().unwrap().to_string())
        .collect();
    Ok(Me {
        user_id,
        username,
        display_name,
        grants: grants
            .iter()
            .map(|g| GrantView {
                role: g.role.as_str().into(),
                scope_type: g.scope.type_str().into(),
                scope_id: g.scope.id(),
            })
            .collect(),
        permissions,
        csrf_token: csrf,
        profile: state.cfg.profile.clone(),
    })
}

fn session_cookies(state: &AppState, jar: CookieJar, token: String, csrf: String) -> CookieJar {
    let secure = state.cfg.cookie_secure;
    let s = Cookie::build((SESSION_COOKIE, token))
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Strict)
        .path("/")
        .build();
    let c = Cookie::build((CSRF_COOKIE, csrf)).http_only(false).secure(secure).same_site(SameSite::Strict).path("/").build();
    jar.add(s).add(c)
}

#[utoipa::path(post, path = "/api/v1/session", tag = "session", request_body = LoginRequest,
    responses((status = 201, body = Me), (status = 401, body = crate::error::ErrorBody), (status = 429, body = crate::error::ErrorBody)))]
pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    let source = peer.ip().to_string();
    let username = req.username.trim().to_ascii_lowercase();
    let now = state.clock.now();
    let (user_failures, source_failures): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE username = $1), COUNT(*) FILTER (WHERE source_ip = $2)
         FROM login_attempts WHERE NOT success AND at > $3 - interval '15 minutes'",
    )
    .bind(&username)
    .bind(&source)
    .bind(now)
    .fetch_one(&state.db)
    .await?;
    let record_failure = |reason: &'static str| {
        let state = state.clone();
        let username = username.clone();
        let source = source.clone();
        async move {
            sqlx::query("INSERT INTO login_attempts (username, source_ip, success) VALUES ($1,$2,false)")
                .bind(&username)
                .bind(&source)
                .execute(&state.db)
                .await?;
            Audit::new("session.login", "session", "failed")
                .details(json!({"username": username, "source_ip": source, "reason": reason}))
                .write(&state.db)
                .await?;
            Ok::<(), sqlx::Error>(())
        }
    };
    if user_failures >= MAX_FAILURES_PER_USER || source_failures >= MAX_FAILURES_PER_SOURCE {
        record_failure("throttled").await?;
        let mut e = ApiError::new(StatusCode::TOO_MANY_REQUESTS, "login_throttled", "Too many failed sign-in attempts; try again later").into_response();
        e.headers_mut().insert("retry-after", axum::http::HeaderValue::from_static("900"));
        return Ok(e);
    }
    let row: Option<(Uuid, String, String, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as("SELECT id, display_name, password_hash, disabled_at FROM users WHERE username = $1")
            .bind(&username)
            .fetch_optional(&state.db)
            .await?;
    let user = match row {
        Some((id, dn, hash, None)) => {
            let pw = req.password.clone();
            let ok = tokio::task::spawn_blocking(move || verify_password(&pw, &hash)).await.unwrap_or(false);
            if ok {
                Some((id, dn))
            } else {
                None
            }
        }
        _ => {
            let pw = req.password.clone();
            let _ = tokio::task::spawn_blocking(move || dummy_verify(&pw)).await;
            None
        }
    };
    let Some((user_id, display_name)) = user else {
        record_failure("invalid_credentials").await?;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid_credentials", "Invalid username or password"));
    };
    let token = random_token(32);
    let csrf = random_token(24);
    let session_id = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO sessions (id, user_id, token_hash, csrf_token, expires_at, source_ip, last_seen_at) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(session_id)
        .bind(user_id)
        .bind(token_hash(&token))
        .bind(&csrf)
        .bind(now + chrono::Duration::hours(ABSOLUTE_SESSION_HOURS))
        .bind(&source)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO login_attempts (username, source_ip, success) VALUES ($1,$2,true)")
        .bind(&username)
        .bind(&source)
        .execute(&mut *tx)
        .await?;
    Audit::new("session.login", "session", "succeeded")
        .actor(user_id, &username)
        .resource(session_id)
        .details(json!({"source_ip": source}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    let me = me_for(&state, user_id, username, display_name, csrf.clone()).await?;
    let jar = session_cookies(&state, jar, token, csrf);
    Ok((StatusCode::CREATED, jar, Json(me)).into_response())
}

#[utoipa::path(delete, path = "/api/v1/session", tag = "session", responses((status = 204)))]
pub async fn logout(State(state): State<AppState>, p: Principal, jar: CookieJar) -> ApiResult<Response> {
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1").bind(p.session_id).execute(&mut *tx).await?;
    Audit::new("session.logout", "session", "succeeded").actor(p.user_id, &p.username).resource(p.session_id).write(&mut *tx).await?;
    tx.commit().await?;
    let jar = jar.remove(Cookie::build(SESSION_COOKIE).path("/")).remove(Cookie::build(CSRF_COOKIE).path("/"));
    Ok((StatusCode::NO_CONTENT, jar).into_response())
}

#[utoipa::path(get, path = "/api/v1/session", tag = "session", responses((status = 200, body = Me), (status = 401, body = crate::error::ErrorBody)))]
pub async fn me(State(state): State<AppState>, p: Principal) -> ApiResult<Json<Me>> {
    let (csrf,): (String,) = sqlx::query_as("SELECT csrf_token FROM sessions WHERE id = $1").bind(p.session_id).fetch_one(&state.db).await?;
    Ok(Json(me_for(&state, p.user_id, p.username, p.display_name, csrf).await?))
}

#[derive(Serialize, ToSchema)]
pub struct BootstrapStatus {
    pub available: bool,
}

pub async fn bootstrap_available(state: &AppState) -> ApiResult<bool> {
    let (done, users): (bool, i64) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM system_state WHERE key = 'bootstrap_completed'), (SELECT COUNT(*) FROM users)",
    )
    .fetch_one(&state.db)
    .await?;
    Ok(!done && users == 0)
}

#[utoipa::path(get, path = "/api/v1/bootstrap", tag = "session", responses((status = 200, body = BootstrapStatus)))]
pub async fn bootstrap_status(State(state): State<AppState>) -> ApiResult<Json<BootstrapStatus>> {
    Ok(Json(BootstrapStatus {
        available: bootstrap_available(&state).await?,
    }))
}

#[derive(Deserialize, ToSchema)]
pub struct BootstrapRequest {
    pub username: String,
    pub display_name: String,
    pub password: String,
}

pub fn validate_new_user(username: &str, password: &str) -> ApiResult<()> {
    let mut errors = vec![];
    let valid_name = (3..=64).contains(&username.len())
        && username.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c));
    if !valid_name {
        errors.push(crate::error::FieldError {
            field: "username".into(),
            message: "3-64 lowercase letters, digits, '.', '_' or '-'".into(),
        });
    }
    if password.chars().count() < MIN_PASSWORD_LEN {
        errors.push(crate::error::FieldError {
            field: "password".into(),
            message: format!("at least {MIN_PASSWORD_LEN} characters"),
        });
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ApiError::invalid_many(errors))
    }
}

/// Create the first administrator exactly once. Afterwards bootstrap is disabled.
pub async fn do_bootstrap(state: &AppState, req: &BootstrapRequest) -> ApiResult<Uuid> {
    let username = req.username.trim().to_ascii_lowercase();
    validate_new_user(&username, &req.password)?;
    let pw = req.password.clone();
    let hash = tokio::task::spawn_blocking(move || hash_password(&pw)).await.map_err(|_| ApiError::internal())??;
    let mut tx = state.db.begin().await?;
    let claimed = sqlx::query("INSERT INTO system_state (key, value) VALUES ('bootstrap_completed', $1) ON CONFLICT (key) DO NOTHING")
        .bind(json!({"at": state.clock.now(), "username": username}))
        .execute(&mut *tx)
        .await?;
    let (users,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users").fetch_one(&mut *tx).await?;
    if claimed.rows_affected() == 0 || users > 0 {
        return Err(ApiError::conflict("bootstrap_disabled", "Bootstrap has already been completed"));
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, username, display_name, password_hash) VALUES ($1,$2,$3,$4)")
        .bind(id)
        .bind(&username)
        .bind(req.display_name.trim())
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO role_grants (id, user_id, role, scope_type) VALUES ($1,$2,$3,'global')")
        .bind(Uuid::new_v4())
        .bind(id)
        .bind(Role::Administrator.as_str())
        .execute(&mut *tx)
        .await?;
    Audit::new("system.bootstrap", "user", "succeeded").actor(id, &username).resource(id).write(&mut *tx).await?;
    tx.commit().await?;
    Ok(id)
}

#[utoipa::path(post, path = "/api/v1/bootstrap", tag = "session", request_body = BootstrapRequest,
    responses((status = 201), (status = 403, body = crate::error::ErrorBody), (status = 409, body = crate::error::ErrorBody)))]
pub async fn bootstrap(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    _headers: HeaderMap,
    Json(req): Json<BootstrapRequest>,
) -> ApiResult<Response> {
    if !peer.ip().is_loopback() && !state.cfg.allow_remote_bootstrap {
        Audit::new("system.bootstrap", "user", "denied")
            .details(json!({"source_ip": peer.ip().to_string(), "reason": "non-loopback"}))
            .write(&state.db)
            .await?;
        return Err(ApiError::new(StatusCode::FORBIDDEN, "bootstrap_local_only", "Bootstrap is only allowed from the local machine"));
    }
    let id = do_bootstrap(&state, &req).await?;
    Ok((StatusCode::CREATED, Json(json!({"user_id": id}))).into_response())
}
