//! Client identity and source CIDR policy (PX-04).

use std::net::IpAddr;

use ipnet::IpNet;

/// Determine the client address. Forwarded headers are honoured only when the direct
/// peer is a configured trusted proxy; the chain is walked right-to-left and stops at
/// the first untrusted hop, so a forged left-most entry cannot change identity.
pub fn resolve_client_ip(peer: IpAddr, xff: Option<&str>, trusted: &[IpNet]) -> IpAddr {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|n| n.contains(ip));
    if !is_trusted(&peer) {
        return peer;
    }
    let Some(xff) = xff else {
        return peer;
    };
    let mut client = peer;
    for hop in xff.rsplit(',') {
        let hop = hop.trim();
        let Ok(ip) = hop.parse::<IpAddr>() else {
            // malformed entry: stop trusting the remainder of the chain
            break;
        };
        client = ip;
        if !is_trusted(&ip) {
            break;
        }
    }
    client
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrDecision {
    Allow,
    Deny,
}

/// Deny rules win. When an allow list is configured the client must match it.
pub fn evaluate_cidr(client: IpAddr, allow: &[IpNet], deny: &[IpNet]) -> CidrDecision {
    if deny.iter().any(|n| n.contains(&client)) {
        return CidrDecision::Deny;
    }
    if !allow.is_empty() && !allow.iter().any(|n| n.contains(&client)) {
        return CidrDecision::Deny;
    }
    CidrDecision::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(v: &[&str]) -> Vec<IpNet> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn px04_forged_header_from_untrusted_client_is_ignored() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        let ip = resolve_client_ip(peer, Some("10.0.0.1"), &nets(&["192.168.0.0/16"]));
        assert_eq!(ip, peer);
    }

    #[test]
    fn px04_trusted_proxy_chain_is_walked_right_to_left() {
        let peer: IpAddr = "192.168.1.1".parse().unwrap();
        let trusted = nets(&["192.168.0.0/16"]);
        // attacker prepends a forged entry; the real client is the right-most untrusted
        let ip = resolve_client_ip(peer, Some("1.1.1.1, 198.51.100.7, 192.168.1.2"), &trusted);
        assert_eq!(ip, "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn px04_cidr_rules() {
        let c: IpAddr = "10.1.2.3".parse().unwrap();
        assert_eq!(evaluate_cidr(c, &[], &[]), CidrDecision::Allow);
        assert_eq!(evaluate_cidr(c, &nets(&["10.0.0.0/8"]), &[]), CidrDecision::Allow);
        assert_eq!(evaluate_cidr(c, &nets(&["192.168.0.0/16"]), &[]), CidrDecision::Deny);
        assert_eq!(
            evaluate_cidr(c, &nets(&["10.0.0.0/8"]), &nets(&["10.1.0.0/16"])),
            CidrDecision::Deny
        );
    }
}
