//! Import nginx reverse-proxy configuration into RustGate drafts.
//!
//! [`analyze`] parses untrusted configuration text (no file reads, no DNS) and returns an
//! [`ImportPlan`]: for every server name and location, the inbound request, the RustGate
//! route and pool it becomes, its TLS settings, and every other directive with what
//! happens to it. Nothing is created here; the controller applies a reviewed plan as
//! drafts that still go through revision, approval and publish.

pub mod analyze;
pub mod parse;

pub use analyze::{
    analyze, analyze_with, Effect, ImportPlan, Inbound, Listen, Mapping, Outbound, PolicyPlan, PoolPlan, RouteDraft, ServerPlan, Setting,
    Status, Summary, TlsInfo,
};
pub use parse::{Limits, ParseError};
