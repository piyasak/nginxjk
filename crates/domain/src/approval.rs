//! Two-person change control (section 2, PX-06, SW-03/04/06).

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::digest::digest_of;

pub const APPROVAL_TTL_MINUTES: i64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Publish,
    Rollback,
    Scale,
    Drain,
    NodeActivate,
    Activate,
    ServiceUpdate,
    ServiceRollback,
}

impl ChangeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChangeKind::Publish => "publish",
            ChangeKind::Rollback => "rollback",
            ChangeKind::Scale => "scale",
            ChangeKind::Drain => "drain",
            ChangeKind::NodeActivate => "node_activate",
            ChangeKind::Activate => "activate",
            ChangeKind::ServiceUpdate => "service_update",
            ChangeKind::ServiceRollback => "service_rollback",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [
            ChangeKind::Publish,
            ChangeKind::Rollback,
            ChangeKind::Scale,
            ChangeKind::Drain,
            ChangeKind::NodeActivate,
            ChangeKind::Activate,
            ChangeKind::ServiceUpdate,
            ChangeKind::ServiceRollback,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    Development,
    Production,
}

impl Environment {
    pub fn as_str(&self) -> &'static str {
        match self {
            Environment::Development => "development",
            Environment::Production => "production",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "development" => Some(Self::Development),
            "production" => Some(Self::Production),
            _ => None,
        }
    }
}

/// Drain and production activation always need an independent approver. Other
/// mutations need one in production.
pub fn requires_approval(kind: ChangeKind, env: Environment) -> bool {
    match kind {
        ChangeKind::Drain | ChangeKind::Activate => true,
        _ => env == Environment::Production,
    }
}

/// Digest that binds an approval to operation, resource, exact payload and base version.
pub fn change_digest(kind: ChangeKind, resource: &str, payload: &Value, base_version: i64) -> String {
    digest_of(&serde_json::json!({
        "kind": kind.as_str(),
        "resource": resource,
        "payload": payload,
        "base_version": base_version,
    }))
}

#[derive(Debug, Clone)]
pub struct ChangeFacts {
    pub id: Uuid,
    pub kind: ChangeKind,
    pub requester: Uuid,
    pub digest: String,
    pub base_version: i64,
    pub environment: Environment,
}

#[derive(Debug, Clone)]
pub struct ApprovalFacts {
    pub approver: Uuid,
    pub digest: String,
    pub base_version: i64,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ApprovalError {
    #[error("the requester cannot approve their own change")]
    SelfApproval,
    #[error("approval digest does not match the change")]
    DigestMismatch,
    #[error("an independent approval is required")]
    Missing,
    #[error("the approval has expired")]
    Expired,
    #[error("the resource changed since the change was proposed (drift)")]
    Drift,
}

pub fn approval_expiry(now: DateTime<Utc>) -> DateTime<Utc> {
    now + Duration::minutes(APPROVAL_TTL_MINUTES)
}

/// Validate an approval request before storing it.
pub fn check_approve(change: &ChangeFacts, approver: Uuid, presented_digest: &str) -> Result<(), ApprovalError> {
    if approver == change.requester {
        return Err(ApprovalError::SelfApproval);
    }
    if presented_digest != change.digest {
        return Err(ApprovalError::DigestMismatch);
    }
    Ok(())
}

/// Validate immediately before execution. `current_base_version` is re-read from the
/// live resource so any drift invalidates the approval.
pub fn check_execute(
    change: &ChangeFacts,
    approvals: &[ApprovalFacts],
    now: DateTime<Utc>,
    current_base_version: i64,
) -> Result<(), ApprovalError> {
    if current_base_version != change.base_version {
        return Err(ApprovalError::Drift);
    }
    if !requires_approval(change.kind, change.environment) {
        return Ok(());
    }
    let mut saw_expired = false;
    for a in approvals {
        if a.revoked || a.approver == change.requester {
            continue;
        }
        if a.digest != change.digest || a.base_version != change.base_version {
            continue;
        }
        if a.expires_at <= now {
            saw_expired = true;
            continue;
        }
        return Ok(());
    }
    if saw_expired {
        Err(ApprovalError::Expired)
    } else {
        Err(ApprovalError::Missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn change(env: Environment, kind: ChangeKind) -> ChangeFacts {
        ChangeFacts {
            id: Uuid::new_v4(),
            kind,
            requester: Uuid::from_u128(1),
            digest: change_digest(kind, "r", &json!({"a":1}), 4),
            base_version: 4,
            environment: env,
        }
    }

    fn approval(c: &ChangeFacts, who: u128, expires: DateTime<Utc>) -> ApprovalFacts {
        ApprovalFacts {
            approver: Uuid::from_u128(who),
            digest: c.digest.clone(),
            base_version: c.base_version,
            expires_at: expires,
            revoked: false,
        }
    }

    #[test]
    fn drain_always_requires_approval() {
        assert!(requires_approval(ChangeKind::Drain, Environment::Development));
        assert!(!requires_approval(ChangeKind::Scale, Environment::Development));
        assert!(requires_approval(ChangeKind::Scale, Environment::Production));
        assert!(requires_approval(ChangeKind::Publish, Environment::Production));
    }

    #[test]
    fn self_approval_rejected() {
        let c = change(Environment::Production, ChangeKind::Publish);
        assert_eq!(check_approve(&c, c.requester, &c.digest), Err(ApprovalError::SelfApproval));
        assert_eq!(check_approve(&c, Uuid::from_u128(2), "x"), Err(ApprovalError::DigestMismatch));
        assert!(check_approve(&c, Uuid::from_u128(2), &c.digest).is_ok());
    }

    #[test]
    fn approval_expires_after_15_minutes() {
        let now = Utc::now();
        let c = change(Environment::Production, ChangeKind::Publish);
        let a = approval(&c, 2, approval_expiry(now));
        assert!(check_execute(&c, std::slice::from_ref(&a), now + Duration::minutes(14), 4).is_ok());
        assert_eq!(
            check_execute(&c, &[a], now + Duration::minutes(15), 4),
            Err(ApprovalError::Expired)
        );
    }

    #[test]
    fn drift_invalidates_approval() {
        let now = Utc::now();
        let c = change(Environment::Production, ChangeKind::Publish);
        let a = approval(&c, 2, approval_expiry(now));
        assert_eq!(check_execute(&c, &[a], now, 5), Err(ApprovalError::Drift));
    }

    #[test]
    fn requester_approval_does_not_count() {
        let now = Utc::now();
        let c = change(Environment::Production, ChangeKind::Publish);
        let a = approval(&c, 1, approval_expiry(now));
        assert_eq!(check_execute(&c, &[a], now, 4), Err(ApprovalError::Missing));
    }

    #[test]
    fn digest_binds_payload_and_base() {
        let a = change_digest(ChangeKind::Scale, "svc", &json!({"replicas": 3}), 1);
        assert_ne!(a, change_digest(ChangeKind::Scale, "svc", &json!({"replicas": 4}), 1));
        assert_ne!(a, change_digest(ChangeKind::Scale, "svc", &json!({"replicas": 3}), 2));
        assert_ne!(a, change_digest(ChangeKind::Drain, "svc", &json!({"replicas": 3}), 1));
    }

    #[test]
    fn development_changes_execute_without_approval() {
        let c = change(Environment::Development, ChangeKind::Publish);
        assert!(check_execute(&c, &[], Utc::now(), 4).is_ok());
    }
}
