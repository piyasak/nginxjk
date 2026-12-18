//! Incident workflow state machine (SOC-04). Transitions are enforced server-side.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentState {
    New,
    Triaged,
    Investigating,
    Resolved,
    Closed,
}

impl IncidentState {
    pub fn as_str(&self) -> &'static str {
        match self {
            IncidentState::New => "new",
            IncidentState::Triaged => "triaged",
            IncidentState::Investigating => "investigating",
            IncidentState::Resolved => "resolved",
            IncidentState::Closed => "closed",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "new" => Some(Self::New),
            "triaged" => Some(Self::Triaged),
            "investigating" => Some(Self::Investigating),
            "resolved" => Some(Self::Resolved),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TransitionError {
    #[error("transition from {from} to {to} is not allowed")]
    NotAllowed { from: &'static str, to: &'static str },
    #[error("a resolution reason is required")]
    ReasonRequired,
}

/// Validate a transition. `reason` is required when resolving and when closing a
/// triaged incident as a documented false positive.
pub fn check_transition(
    from: IncidentState,
    to: IncidentState,
    reason: Option<&str>,
) -> Result<(), TransitionError> {
    use IncidentState::*;
    let allowed = matches!(
        (from, to),
        (New, Triaged)
            | (Triaged, Investigating)
            | (Investigating, Resolved)
            | (Resolved, Closed)
            | (Triaged, Closed)
            | (Closed, Investigating)
            | (Resolved, Investigating)
    );
    if !allowed {
        return Err(TransitionError::NotAllowed {
            from: from.as_str(),
            to: to.as_str(),
        });
    }
    let needs_reason = matches!((from, to), (Investigating, Resolved) | (Triaged, Closed));
    if needs_reason && reason.map(str::trim).unwrap_or("").is_empty() {
        return Err(TransitionError::ReasonRequired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use IncidentState::*;

    #[test]
    fn soc04_happy_path() {
        assert!(check_transition(New, Triaged, None).is_ok());
        assert!(check_transition(Triaged, Investigating, None).is_ok());
        assert!(check_transition(Investigating, Resolved, Some("patched")).is_ok());
        assert!(check_transition(Resolved, Closed, None).is_ok());
    }

    #[test]
    fn soc04_resolution_requires_reason() {
        assert_eq!(
            check_transition(Investigating, Resolved, Some("  ")),
            Err(TransitionError::ReasonRequired)
        );
        assert_eq!(check_transition(Triaged, Closed, None), Err(TransitionError::ReasonRequired));
        assert!(check_transition(Triaged, Closed, Some("false positive")).is_ok());
    }

    #[test]
    fn soc04_reopen_and_invalid_transitions() {
        assert!(check_transition(Closed, Investigating, None).is_ok());
        assert!(check_transition(New, Resolved, Some("x")).is_err());
        assert!(check_transition(New, Closed, Some("x")).is_err());
        assert!(check_transition(Closed, New, None).is_err());
    }
}
