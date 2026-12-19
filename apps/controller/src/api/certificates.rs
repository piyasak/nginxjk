//! Certificate upload and rotation (PX-03). Responses carry metadata only; private keys
//! are encrypted at rest and never returned, exported or logged.

use axum::extract::{Multipart, Query, State};
use axum::response::Response;
use axum::Json;
use rustgate_domain::cert::{expiry_alert_level, validate_upload, CertError, CertInfo};
use rustgate_domain::roles::{Permission, ResourceScope};
use serde::Serialize;
use serde_json::json;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::api::created;
use crate::api::routes::{gateway_or_default, ListQuery};
use crate::audit::Audit;
use crate::auth::{authorize, Principal};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_certificates, upload_certificate))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct CertificateView {
    pub id: Uuid,
    pub gateway_id: Uuid,
    pub name: String,
    /// `upload` or `acme` (issued and renewed automatically).
    pub source: String,
    pub version: i64,
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub fingerprint_sha256: String,
    pub not_before: chrono::DateTime<chrono::Utc>,
    pub not_after: chrono::DateTime<chrono::Utc>,
    #[sqlx(skip)]
    pub expiry_alert_days: Option<u32>,
    #[sqlx(skip)]
    pub routes: Vec<String>,
}

#[utoipa::path(get, path = "/api/v1/certificates", tag = "certificates", params(ListQuery), responses((status = 200, body = Vec<CertificateView>)))]
pub async fn list_certificates(
    State(state): State<AppState>,
    p: Principal,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<CertificateView>>> {
    let gw = gateway_or_default(&state, q.gateway_id).await?;
    authorize(&state, &p, Permission::ViewRoutes, ResourceScope::gateway(gw.id), "certificates.list", "certificate", None).await?;
    let mut rows: Vec<CertificateView> = sqlx::query_as(
        "SELECT c.id, c.gateway_id, c.name, c.source, v.version, v.subject, v.issuer, v.sans, v.fingerprint_sha256, v.not_before, v.not_after
         FROM certificates c JOIN certificate_versions v ON v.certificate_id = c.id AND v.version = c.current_version
         WHERE c.gateway_id = $1 AND c.archived_at IS NULL ORDER BY c.name",
    )
    .bind(gw.id)
    .fetch_all(&state.db)
    .await?;
    let now = state.clock.now();
    for r in &mut rows {
        r.expiry_alert_days = expiry_alert_level(r.not_after, now);
        r.routes = sqlx::query_as::<_, (String,)>("SELECT host || prefix FROM routes WHERE certificate_id = $1 AND archived_at IS NULL")
            .bind(r.id)
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .map(|x| x.0)
            .collect();
    }
    Ok(Json(rows))
}

#[derive(ToSchema)]
#[allow(dead_code)]
pub struct CertificateUpload {
    /// Display name.
    name: String,
    /// Existing certificate to rotate (creates a new version).
    certificate_id: Option<String>,
    /// PEM certificate chain (leaf first).
    #[schema(format = Binary)]
    certificate: String,
    /// PEM private key. Stored encrypted; never returned.
    #[schema(format = Binary)]
    private_key: String,
    /// Comma-separated hosts the certificate must cover.
    hosts: Option<String>,
    gateway_id: Option<String>,
}

const MAX_PEM: usize = 64 * 1024;

#[utoipa::path(post, path = "/api/v1/certificates", tag = "certificates",
    request_body(content = CertificateUpload, content_type = "multipart/form-data"),
    responses((status = 201, body = CertificateView), (status = 422, body = crate::error::ErrorBody)))]
pub async fn upload_certificate(State(state): State<AppState>, p: Principal, mut mp: Multipart) -> ApiResult<Response> {
    let mut name = None;
    let mut cert_id: Option<Uuid> = None;
    let mut cert = None;
    let mut key = None;
    let mut hosts: Vec<String> = vec![];
    let mut gateway_id = None;
    while let Some(field) = mp.next_field().await.map_err(|_| ApiError::invalid("multipart", "malformed form"))? {
        let fname = field.name().unwrap_or_default().to_string();
        let bytes = field.bytes().await.map_err(|_| ApiError::invalid(&fname, "unreadable"))?;
        if bytes.len() > MAX_PEM {
            return Err(ApiError::invalid(&fname, "too large"));
        }
        let text = String::from_utf8(bytes.to_vec()).map_err(|_| ApiError::invalid(&fname, "must be UTF-8 PEM"))?;
        match fname.as_str() {
            "name" => name = Some(text.trim().to_string()),
            "certificate_id" if !text.trim().is_empty() => {
                cert_id = Some(text.trim().parse().map_err(|_| ApiError::invalid("certificate_id", "invalid id"))?)
            }
            "certificate" => cert = Some(text),
            "private_key" => key = Some(text),
            "hosts" => hosts = text.split(',').map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty()).collect(),
            "gateway_id" if !text.trim().is_empty() => {
                gateway_id = Some(text.trim().parse().map_err(|_| ApiError::invalid("gateway_id", "invalid id"))?)
            }
            _ => {}
        }
    }
    let gw = gateway_or_default(&state, gateway_id).await?;
    authorize(
        &state,
        &p,
        Permission::ManageCertificates,
        ResourceScope::gateway(gw.id),
        "certificates.upload",
        "certificate",
        cert_id.map(|c| c.to_string()),
    )
    .await?;
    let cert = cert.ok_or_else(|| ApiError::invalid("certificate", "required"))?;
    let key = key.ok_or_else(|| ApiError::invalid("private_key", "required"))?;
    if let Some(cid) = cert_id {
        let used: Vec<(String,)> = sqlx::query_as("SELECT host FROM routes WHERE certificate_id = $1 AND archived_at IS NULL")
            .bind(cid)
            .fetch_all(&state.db)
            .await?;
        hosts.extend(used.into_iter().map(|h| h.0));
    }
    hosts.sort();
    hosts.dedup();
    let info = validate_upload(&cert, &key, state.clock.now(), &hosts).map_err(|e| match e {
        CertError::InvalidKey | CertError::KeyMismatch => ApiError::invalid("private_key", e.to_string()),
        CertError::HostNotCovered(_) => ApiError::invalid("hosts", e.to_string()),
        _ => ApiError::invalid("certificate", e.to_string()),
    })?;
    let action = if cert_id.is_some() { "certificates.rotate" } else { "certificates.upload" };
    let (id, _) = store_version(
        &state,
        NewVersion {
            gateway_id: gw.id,
            certificate_id: cert_id,
            name,
            info: &info,
            cert_pem: &cert,
            key_pem: &key,
            source: "upload",
            acme_hosts: None,
            actor: Some((p.user_id, &p.username)),
            action,
        },
    )
    .await?;
    let view: CertificateView = sqlx::query_as(
        "SELECT c.id, c.gateway_id, c.name, c.source, v.version, v.subject, v.issuer, v.sans, v.fingerprint_sha256, v.not_before, v.not_after
         FROM certificates c JOIN certificate_versions v ON v.certificate_id = c.id AND v.version = c.current_version WHERE c.id = $1",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await?;
    Ok(created(view))
}

/// A validated certificate version to store. The key is encrypted before the metadata
/// transaction; the response never contains it.
pub(crate) struct NewVersion<'a> {
    pub gateway_id: Uuid,
    /// Existing certificate to rotate; `None` creates a certificate.
    pub certificate_id: Option<Uuid>,
    pub name: Option<String>,
    pub info: &'a CertInfo,
    pub cert_pem: &'a str,
    pub key_pem: &'a str,
    pub source: &'a str,
    pub acme_hosts: Option<&'a [String]>,
    /// `None` for the controller itself (automatic renewal).
    pub actor: Option<(Uuid, &'a str)>,
    pub action: &'a str,
}

pub(crate) async fn store_version(state: &AppState, v: NewVersion<'_>) -> ApiResult<(Uuid, i64)> {
    let secret_id = state.secrets.put("certificate_key", v.key_pem.as_bytes()).await?;
    let mut tx = state.db.begin().await?;
    let (id, version) = match v.certificate_id {
        Some(cid) => {
            let row: Option<(i64,)> = sqlx::query_as(
                "UPDATE certificates SET current_version = current_version + 1, version = version + 1
                 WHERE id = $1 AND gateway_id = $2 AND archived_at IS NULL RETURNING current_version",
            )
            .bind(cid)
            .bind(v.gateway_id)
            .fetch_optional(&mut *tx)
            .await?;
            (cid, row.ok_or_else(|| ApiError::not_found("certificate"))?.0)
        }
        None => {
            let id = Uuid::new_v4();
            let display = v
                .name
                .clone()
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| v.info.sans.first().cloned().unwrap_or_else(|| "certificate".into()));
            sqlx::query("INSERT INTO certificates (id, gateway_id, name, current_version, source, acme_hosts) VALUES ($1,$2,$3,1,$4,$5)")
                .bind(id)
                .bind(v.gateway_id)
                .bind(display)
                .bind(v.source)
                .bind(v.acme_hosts)
                .execute(&mut *tx)
                .await?;
            (id, 1)
        }
    };
    sqlx::query(
        "INSERT INTO certificate_versions (id, certificate_id, version, subject, issuer, sans, fingerprint_sha256, not_before, not_after, cert_pem, key_secret_id, created_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(Uuid::new_v4())
    .bind(id)
    .bind(version)
    .bind(&v.info.subject)
    .bind(&v.info.issuer)
    .bind(&v.info.sans)
    .bind(&v.info.fingerprint_sha256)
    .bind(v.info.not_before)
    .bind(v.info.not_after)
    .bind(v.cert_pem)
    .bind(secret_id)
    .bind(v.actor.map(|a| a.0))
    .execute(&mut *tx)
    .await?;
    let mut audit = Audit::new(v.action, "certificate", "succeeded").resource(id).details(json!({
        "version": version,
        "source": v.source,
        "fingerprint": v.info.fingerprint_sha256,
        "sans": v.info.sans,
        "not_after": v.info.not_after,
    }));
    if let Some((uid, name)) = v.actor {
        audit = audit.actor(uid, name);
    }
    audit.scope(json!({"gateway_id": v.gateway_id})).write(&mut *tx).await?;
    tx.commit().await?;
    state.publish("certificates", Some(id.to_string()));
    Ok((id, version))
}
