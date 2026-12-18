//! Account and scope-grant administration (administrators only).

use axum::extract::{Path, State};
use axum::response::Response;
use axum::Json;
use rustgate_domain::roles::{Permission, Role, Scope};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::created;
use crate::api::session::validate_new_user;
use crate::audit::Audit;
use crate::auth::{authorize_global, Principal};
use crate::crypto::hash_password;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_users, create_user))
        .routes(routes!(add_grant))
        .routes(routes!(revoke_grant))
        .routes(routes!(disable_user))
}

#[derive(Serialize, ToSchema)]
pub struct GrantRow {
    pub id: Uuid,
    pub role: String,
    pub scope_type: String,
    pub scope_id: Option<Uuid>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Serialize, ToSchema)]
pub struct UserView {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub disabled: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub grants: Vec<GrantRow>,
}

#[derive(Deserialize, ToSchema, Clone)]
pub struct GrantRequest {
    pub role: String,
    pub scope_type: String,
    pub scope_id: Option<Uuid>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateUser {
    pub username: String,
    pub display_name: String,
    pub password: String,
    #[serde(default)]
    pub grants: Vec<GrantRequest>,
}

fn parse_grant(g: &GrantRequest) -> ApiResult<(Role, Scope)> {
    let role = Role::parse(&g.role).ok_or_else(|| ApiError::invalid("role", "unknown role"))?;
    let scope = Scope::from_parts(&g.scope_type, g.scope_id).ok_or_else(|| ApiError::invalid("scope", "scope_type must be global or cluster/gateway/service with scope_id"))?;
    Ok((role, scope))
}

#[utoipa::path(get, path = "/api/v1/users", tag = "users", responses((status = 200, body = Vec<UserView>)))]
pub async fn list_users(State(state): State<AppState>, p: Principal) -> ApiResult<Json<Vec<UserView>>> {
    authorize_global(&state, &p, Permission::ManageAccounts, "users.list", "user").await?;
    let users: Vec<(Uuid, String, String, Option<chrono::DateTime<chrono::Utc>>, chrono::DateTime<chrono::Utc>)> =
        sqlx::query_as("SELECT id, username, display_name, disabled_at, created_at FROM users ORDER BY username")
            .fetch_all(&state.db)
            .await?;
    let grants: Vec<(Uuid, Uuid, String, String, Option<Uuid>, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
        "SELECT id, user_id, role, scope_type, scope_id, expires_at FROM role_grants WHERE revoked_at IS NULL ORDER BY created_at",
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        users
            .into_iter()
            .map(|(id, username, display_name, disabled, created_at)| UserView {
                id,
                username,
                display_name,
                disabled: disabled.is_some(),
                created_at,
                grants: grants
                    .iter()
                    .filter(|g| g.1 == id)
                    .map(|g| GrantRow {
                        id: g.0,
                        role: g.2.clone(),
                        scope_type: g.3.clone(),
                        scope_id: g.4,
                        expires_at: g.5,
                    })
                    .collect(),
            })
            .collect(),
    ))
}

#[utoipa::path(post, path = "/api/v1/users", tag = "users", request_body = CreateUser, responses((status = 201)))]
pub async fn create_user(State(state): State<AppState>, p: Principal, Json(req): Json<CreateUser>) -> ApiResult<Response> {
    authorize_global(&state, &p, Permission::ManageAccounts, "users.create", "user").await?;
    let username = req.username.trim().to_ascii_lowercase();
    validate_new_user(&username, &req.password)?;
    let grants: Vec<(Role, Scope)> = req.grants.iter().map(parse_grant).collect::<ApiResult<_>>()?;
    let pw = req.password.clone();
    let hash = tokio::task::spawn_blocking(move || hash_password(&pw)).await.map_err(|_| ApiError::internal())??;
    let id = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO users (id, username, display_name, password_hash) VALUES ($1,$2,$3,$4)")
        .bind(id)
        .bind(&username)
        .bind(req.display_name.trim())
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    for (role, scope) in &grants {
        sqlx::query("INSERT INTO role_grants (id, user_id, role, scope_type, scope_id, granted_by) VALUES ($1,$2,$3,$4,$5,$6)")
            .bind(Uuid::new_v4())
            .bind(id)
            .bind(role.as_str())
            .bind(scope.type_str())
            .bind(scope.id())
            .bind(p.user_id)
            .execute(&mut *tx)
            .await?;
    }
    Audit::new("users.create", "user", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(id)
        .details(json!({"username": username, "grants": grants.iter().map(|(r, s)| json!({"role": r, "scope": s})).collect::<Vec<_>>()}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(created(json!({"id": id, "username": username})))
}

#[utoipa::path(post, path = "/api/v1/users/{id}/grants", tag = "users", request_body = GrantRequest,
    params(("id" = Uuid, Path)), responses((status = 201)))]
pub async fn add_grant(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>, Json(req): Json<GrantRequest>) -> ApiResult<Response> {
    authorize_global(&state, &p, Permission::ManageAccounts, "users.grant", "role_grant").await?;
    let (role, scope) = parse_grant(&req)?;
    let gid = Uuid::new_v4();
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO role_grants (id, user_id, role, scope_type, scope_id, expires_at, granted_by) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(gid)
        .bind(id)
        .bind(role.as_str())
        .bind(scope.type_str())
        .bind(scope.id())
        .bind(req.expires_at)
        .bind(p.user_id)
        .execute(&mut *tx)
        .await?;
    Audit::new("users.grant", "role_grant", "succeeded")
        .actor(p.user_id, &p.username)
        .resource(gid)
        .details(json!({"user_id": id, "role": role, "scope": scope}))
        .write(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(created(json!({"id": gid})))
}

#[utoipa::path(delete, path = "/api/v1/users/{id}/grants/{grant_id}", tag = "users",
    params(("id" = Uuid, Path), ("grant_id" = Uuid, Path)), responses((status = 200)))]
pub async fn revoke_grant(State(state): State<AppState>, p: Principal, Path((id, grant_id)): Path<(Uuid, Uuid)>) -> ApiResult<Json<serde_json::Value>> {
    authorize_global(&state, &p, Permission::ManageAccounts, "users.revoke_grant", "role_grant").await?;
    let mut tx = state.db.begin().await?;
    let r = sqlx::query("UPDATE role_grants SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL")
        .bind(grant_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::not_found("grant"));
    }
    Audit::new("users.revoke_grant", "role_grant", "succeeded").actor(p.user_id, &p.username).resource(grant_id).write(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({"revoked": grant_id})))
}

#[utoipa::path(post, path = "/api/v1/users/{id}/disable", tag = "users", params(("id" = Uuid, Path)), responses((status = 200)))]
pub async fn disable_user(State(state): State<AppState>, p: Principal, Path(id): Path<Uuid>) -> ApiResult<Json<serde_json::Value>> {
    authorize_global(&state, &p, Permission::ManageAccounts, "users.disable", "user").await?;
    if id == p.user_id {
        return Err(ApiError::conflict("self_disable", "You cannot disable your own account"));
    }
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE users SET disabled_at = now(), version = version + 1 WHERE id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL").bind(id).execute(&mut *tx).await?;
    Audit::new("users.disable", "user", "succeeded").actor(p.user_id, &p.username).resource(id).write(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({"disabled": id})))
}
