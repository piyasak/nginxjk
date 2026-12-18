//! Role-based, scope-aware authorization (section 2). Deny by default; roles are additive
//! within their assigned scope.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Developer,
    Operator,
    Analyst,
    Administrator,
}

impl Role {
    pub const ALL: [Role; 5] = [
        Role::Viewer,
        Role::Developer,
        Role::Operator,
        Role::Analyst,
        Role::Administrator,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Developer => "developer",
            Role::Operator => "operator",
            Role::Analyst => "analyst",
            Role::Administrator => "administrator",
        }
    }

    pub fn parse(s: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|r| r.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    ViewHealth,
    ViewRoutes,
    SaveRouteDraft,
    SimulateRoute,
    ProbePool,
    ProposePublish,
    ManageCertificates,
    ScaleService,
    RequestDrain,
    UpdateService,
    ApproveChange,
    ExecuteChange,
    ViewInventory,
    ReadEvents,
    ManageIncidents,
    ViewIncidents,
    ViewAudit,
    ManageAccounts,
    ManageAllowlists,
    ManageSystem,
    EnrollAgents,
}

/// Permissions granted by each role (before scope is considered).
pub fn role_permissions(role: Role) -> &'static [Permission] {
    use Permission::*;
    match role {
        Role::Viewer => &[ViewHealth, ViewInventory],
        Role::Developer => &[
            ViewHealth,
            ViewInventory,
            ViewRoutes,
            SaveRouteDraft,
            SimulateRoute,
            ProbePool,
        ],
        Role::Operator => &[
            ViewHealth,
            ViewInventory,
            ViewRoutes,
            SaveRouteDraft,
            SimulateRoute,
            ProbePool,
            ProposePublish,
            ManageCertificates,
            ScaleService,
            RequestDrain,
            UpdateService,
            ApproveChange,
            ExecuteChange,
            ViewIncidents,
        ],
        Role::Analyst => &[
            ViewHealth,
            ViewInventory,
            ReadEvents,
            ManageIncidents,
            ViewIncidents,
            ViewAudit,
        ],
        Role::Administrator => &[
            ViewHealth,
            ViewInventory,
            ViewRoutes,
            SaveRouteDraft,
            SimulateRoute,
            ProbePool,
            ProposePublish,
            ManageCertificates,
            ScaleService,
            RequestDrain,
            UpdateService,
            ApproveChange,
            ExecuteChange,
            ReadEvents,
            ManageIncidents,
            ViewIncidents,
            ViewAudit,
            ManageAccounts,
            ManageAllowlists,
            ManageSystem,
            EnrollAgents,
        ],
    }
}

/// Permissions that only make sense globally (account and system administration).
pub fn is_global_only(p: Permission) -> bool {
    matches!(
        p,
        Permission::ManageAccounts
            | Permission::ManageAllowlists
            | Permission::ManageSystem
            | Permission::EnrollAgents
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum Scope {
    Global,
    Cluster(Uuid),
    Gateway(Uuid),
    Service(Uuid),
}

impl Scope {
    pub fn type_str(&self) -> &'static str {
        match self {
            Scope::Global => "global",
            Scope::Cluster(_) => "cluster",
            Scope::Gateway(_) => "gateway",
            Scope::Service(_) => "service",
        }
    }
    pub fn id(&self) -> Option<Uuid> {
        match self {
            Scope::Global => None,
            Scope::Cluster(i) | Scope::Gateway(i) | Scope::Service(i) => Some(*i),
        }
    }
    pub fn from_parts(t: &str, id: Option<Uuid>) -> Option<Scope> {
        match (t, id) {
            ("global", _) => Some(Scope::Global),
            ("cluster", Some(i)) => Some(Scope::Cluster(i)),
            ("gateway", Some(i)) => Some(Scope::Gateway(i)),
            ("service", Some(i)) => Some(Scope::Service(i)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub role: Role,
    pub scope: Scope,
}

/// The scope of a resource being accessed. `None` fields are unknown or not applicable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceScope {
    pub cluster_id: Option<Uuid>,
    pub gateway_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
}

impl ResourceScope {
    pub fn global() -> Self {
        Self::default()
    }
    pub fn gateway(id: Uuid) -> Self {
        Self {
            gateway_id: Some(id),
            ..Self::default()
        }
    }
    pub fn cluster(id: Uuid) -> Self {
        Self {
            cluster_id: Some(id),
            ..Self::default()
        }
    }
    pub fn service(cluster: Uuid, service: Uuid) -> Self {
        Self {
            cluster_id: Some(cluster),
            service_id: Some(service),
            gateway_id: None,
        }
    }
}

fn scope_covers(scope: &Scope, res: &ResourceScope) -> bool {
    match scope {
        Scope::Global => true,
        Scope::Cluster(c) => res.cluster_id == Some(*c),
        Scope::Gateway(g) => res.gateway_id == Some(*g),
        Scope::Service(s) => res.service_id == Some(*s),
    }
}

/// Decide whether any grant permits `perm` on `res`.
pub fn is_allowed(grants: &[Grant], perm: Permission, res: &ResourceScope) -> bool {
    grants.iter().any(|g| {
        role_permissions(g.role).contains(&perm)
            && if is_global_only(perm) {
                g.scope == Scope::Global
            } else {
                scope_covers(&g.scope, res)
            }
    })
}

/// Whether the user holds `perm` anywhere (used to show or hide navigation and actions;
/// the API still checks the concrete resource scope).
pub fn has_anywhere(grants: &[Grant], perm: Permission) -> bool {
    grants
        .iter()
        .any(|g| role_permissions(g.role).contains(&perm) && (!is_global_only(perm) || g.scope == Scope::Global))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(role: Role, scope: Scope) -> Grant {
        Grant { role, scope }
    }

    #[test]
    fn deny_by_default() {
        assert!(!is_allowed(&[], Permission::ViewHealth, &ResourceScope::global()));
    }

    #[test]
    fn analyst_cannot_scale() {
        let grants = [g(Role::Analyst, Scope::Global)];
        let c = Uuid::new_v4();
        let s = Uuid::new_v4();
        assert!(!is_allowed(&grants, Permission::ScaleService, &ResourceScope::service(c, s)));
        assert!(is_allowed(&grants, Permission::ManageIncidents, &ResourceScope::cluster(c)));
    }

    #[test]
    fn viewer_cannot_read_raw_events_or_change_settings() {
        let grants = [g(Role::Viewer, Scope::Global)];
        assert!(!is_allowed(&grants, Permission::ReadEvents, &ResourceScope::global()));
        assert!(!is_allowed(&grants, Permission::SaveRouteDraft, &ResourceScope::global()));
        assert!(is_allowed(&grants, Permission::ViewHealth, &ResourceScope::global()));
    }

    #[test]
    fn developer_cannot_publish_or_scale() {
        let grants = [g(Role::Developer, Scope::Global)];
        assert!(!is_allowed(&grants, Permission::ProposePublish, &ResourceScope::global()));
        assert!(!is_allowed(&grants, Permission::ScaleService, &ResourceScope::global()));
        assert!(is_allowed(&grants, Permission::SaveRouteDraft, &ResourceScope::global()));
    }

    #[test]
    fn scoped_grants_do_not_leak() {
        let c1 = Uuid::new_v4();
        let c2 = Uuid::new_v4();
        let grants = [g(Role::Operator, Scope::Cluster(c1))];
        assert!(is_allowed(&grants, Permission::ScaleService, &ResourceScope::cluster(c1)));
        assert!(!is_allowed(&grants, Permission::ScaleService, &ResourceScope::cluster(c2)));
    }

    #[test]
    fn only_global_admin_manages_accounts() {
        let c = Uuid::new_v4();
        let scoped = [g(Role::Administrator, Scope::Cluster(c))];
        assert!(!is_allowed(&scoped, Permission::ManageAccounts, &ResourceScope::cluster(c)));
        let global = [g(Role::Administrator, Scope::Global)];
        assert!(is_allowed(&global, Permission::ManageAccounts, &ResourceScope::global()));
        let op = [g(Role::Operator, Scope::Global)];
        assert!(!is_allowed(&op, Permission::ManageAccounts, &ResourceScope::global()));
    }
}
