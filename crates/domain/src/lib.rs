//! Pure RustGate domain logic shared by the controller, proxy, agent and collector.
//!
//! Nothing in this crate performs I/O. Every function is deterministic so it can be
//! covered by fast unit tests that map to PRD requirement IDs.

pub mod approval;
pub mod cert;
pub mod digest;
pub mod host;
pub mod incident;
pub mod netpolicy;
pub mod path;
pub mod policy;
pub mod ratelimit;
pub mod redact;
pub mod roles;
pub mod routing;
pub mod swarm;
