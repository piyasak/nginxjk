//! Upstream destination policy (PX-02 / PX-05 network safety).
//!
//! Checked at connection time against the *resolved* address so DNS cannot be used to
//! reach a forbidden destination; the selected address is then pinned for the connection.

use std::net::IpAddr;

use ipnet::IpNet;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DestinationError {
    #[error("destination {0} is a cloud metadata endpoint")]
    Metadata(IpAddr),
    #[error("destination {0} is link-local")]
    LinkLocal(IpAddr),
    #[error("destination {0} is unspecified, broadcast or multicast")]
    Unroutable(IpAddr),
    #[error("destination {0} is a management endpoint")]
    Management(IpAddr),
    #[error("destination {0} is loopback and not in an approved network")]
    Loopback(IpAddr),
    #[error("destination {0} is private and not in an approved network")]
    PrivateNotApproved(IpAddr),
}

impl DestinationError {
    /// True when an administrator can fix this by approving the network; the other
    /// kinds (metadata, link-local, management, unroutable) are never allowed.
    pub fn approvable(&self) -> bool {
        matches!(self, DestinationError::Loopback(_) | DestinationError::PrivateNotApproved(_))
    }
}

const METADATA: &[&str] = &["169.254.169.254", "100.100.100.200", "fd00:ec2::254"];

fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || {
                // 100.64.0.0/10 carrier-grade NAT
                let o = v4.octets();
                o[0] == 100 && (o[1] & 0xc0) == 64
            }
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn is_link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn is_unroutable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    }
}

/// Decide whether the proxy may connect to `ip`.
pub fn check_destination(ip: IpAddr, approved: &[IpNet], management: &[IpNet]) -> Result<(), DestinationError> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    if METADATA.iter().any(|m| m.parse::<IpAddr>().ok() == Some(ip)) {
        return Err(DestinationError::Metadata(ip));
    }
    if is_link_local(&ip) {
        return Err(DestinationError::LinkLocal(ip));
    }
    if is_unroutable(&ip) {
        return Err(DestinationError::Unroutable(ip));
    }
    if management.iter().any(|n| n.contains(&ip)) {
        return Err(DestinationError::Management(ip));
    }
    let in_approved = approved.iter().any(|n| n.contains(&ip));
    if ip.is_loopback() && !in_approved {
        return Err(DestinationError::Loopback(ip));
    }
    if is_private(&ip) && !in_approved {
        return Err(DestinationError::PrivateNotApproved(ip));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(v: &[&str]) -> Vec<IpNet> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn px02_blocks_metadata_even_when_approved() {
        let ip = "169.254.169.254".parse().unwrap();
        assert!(matches!(check_destination(ip, &n(&["169.254.0.0/16"]), &[]), Err(DestinationError::Metadata(_))));
    }

    #[test]
    fn px02_private_requires_approved_network() {
        let ip: IpAddr = "10.0.5.4".parse().unwrap();
        assert!(check_destination(ip, &[], &[]).is_err());
        assert!(check_destination(ip, &n(&["10.0.0.0/16"]), &[]).is_ok());
        let mapped: IpAddr = "::ffff:10.0.5.4".parse().unwrap();
        assert!(check_destination(mapped, &[], &[]).is_err());
    }

    #[test]
    fn ux01_only_loopback_and_private_refusals_are_approvable() {
        let e = |s: &str, m: &[&str]| check_destination(s.parse().unwrap(), &[], &n(m)).unwrap_err();
        assert!(e("127.0.0.1", &[]).approvable());
        assert!(e("10.1.2.3", &[]).approvable());
        assert!(!e("169.254.169.254", &[]).approvable());
        assert!(!e("fe80::1", &[]).approvable());
        assert!(!e("0.0.0.0", &[]).approvable());
        assert!(!e("10.9.9.9", &["10.9.9.0/24"]).approvable());
    }

    #[test]
    fn px02_loopback_and_management_blocked() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(check_destination(lo, &[], &[]).is_err());
        assert!(check_destination(lo, &n(&["127.0.0.0/8"]), &n(&["127.0.0.1/32"])).is_err());
        assert!(check_destination(lo, &n(&["127.0.0.0/8"]), &[]).is_ok());
        assert!(check_destination("fe80::1".parse().unwrap(), &[], &[]).is_err());
        assert!(check_destination("0.0.0.0".parse().unwrap(), &[], &[]).is_err());
    }

    #[test]
    fn public_destinations_allowed() {
        assert!(check_destination("93.184.216.34".parse().unwrap(), &[], &[]).is_ok());
    }
}
