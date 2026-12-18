//! Host validation and normalization (PX-01: exact lowercase host match).

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HostError {
    #[error("host is empty")]
    Empty,
    #[error("host is too long")]
    TooLong,
    #[error("host contains an invalid label")]
    InvalidLabel,
    #[error("host port is invalid")]
    InvalidPort,
}

/// Normalize a configured route host: lowercase DNS name, no port, no trailing dot.
pub fn normalize_route_host(raw: &str) -> Result<String, HostError> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    validate_dns_name(&host)?;
    Ok(host)
}

/// Parse a request `Host` header (or `:authority`) into a normalized host name.
///
/// Accepts an optional numeric port. IP literals are accepted syntactically (so they
/// produce a 404 for an unknown host rather than a 400), but anything else that is not a
/// well-formed DNS name is rejected as malformed.
pub fn parse_request_host(raw: &str) -> Result<String, HostError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(HostError::Empty);
    }
    if let Some(rest) = raw.strip_prefix('[') {
        // IPv6 literal
        let end = rest.find(']').ok_or(HostError::InvalidLabel)?;
        let ip = &rest[..end];
        ip.parse::<std::net::Ipv6Addr>()
            .map_err(|_| HostError::InvalidLabel)?;
        let after = &rest[end + 1..];
        if !after.is_empty() {
            let port = after.strip_prefix(':').ok_or(HostError::InvalidPort)?;
            validate_port(port)?;
        }
        return Ok(format!("[{}]", ip.to_ascii_lowercase()));
    }
    let (name, port) = match raw.rsplit_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (raw, None),
    };
    if let Some(p) = port {
        validate_port(p)?;
    }
    let host = name.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(host);
    }
    validate_dns_name(&host)?;
    Ok(host)
}

fn validate_port(p: &str) -> Result<(), HostError> {
    if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HostError::InvalidPort);
    }
    match p.parse::<u32>() {
        Ok(n) if (1..=65535).contains(&n) => Ok(()),
        _ => Err(HostError::InvalidPort),
    }
}

fn validate_dns_name(host: &str) -> Result<(), HostError> {
    if host.is_empty() {
        return Err(HostError::Empty);
    }
    if host.len() > 253 {
        return Err(HostError::TooLong);
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(HostError::InvalidLabel);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(HostError::InvalidLabel);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(HostError::InvalidLabel);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn px01_route_host_is_lowercased() {
        assert_eq!(
            normalize_route_host("Grafana.Example.TEST.").unwrap(),
            "grafana.example.test"
        );
    }

    #[test]
    fn px01_rejects_malformed_hosts() {
        for bad in ["", "a..b", "-a.test", "a_b.test", "a b", "exa mple", "ü.test"] {
            assert!(normalize_route_host(bad).is_err(), "{bad}");
        }
        for bad in ["a.test:0", "a.test:99999", "a.test:x", "[::1", "a.test:"] {
            assert!(parse_request_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn request_host_strips_port() {
        assert_eq!(parse_request_host("API.test:8080").unwrap(), "api.test");
        assert_eq!(parse_request_host("10.0.0.1:80").unwrap(), "10.0.0.1");
        assert_eq!(parse_request_host("[::1]:443").unwrap(), "[::1]");
    }
}
