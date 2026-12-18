//! Request path and route prefix validation (PX-01, request hardening).

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathError {
    #[error("path must start with '/'")]
    NotAbsolute,
    #[error("path contains an encoded separator or control byte")]
    EncodedSeparator,
    #[error("path contains a traversal segment")]
    Traversal,
    #[error("path contains an empty segment")]
    EmptySegment,
    #[error("path contains invalid characters")]
    InvalidCharacter,
    #[error("prefix must not contain a query string")]
    Query,
}

/// Validate an incoming request path (without query). Rejects ambiguous encodings before
/// route matching: encoded `/`, `\`, `.`, NUL and `%` itself, literal backslashes,
/// `.`/`..` segments and empty interior segments.
pub fn validate_request_path(path: &str) -> Result<(), PathError> {
    if !path.starts_with('/') {
        return Err(PathError::NotAbsolute);
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let hex = path.get(i + 1..i + 3).ok_or(PathError::InvalidCharacter)?;
            let v = u8::from_str_radix(hex, 16).map_err(|_| PathError::InvalidCharacter)?;
            // encoded separators, dots, percent and control bytes are ambiguous
            if v == b'/' || v == b'\\' || v == b'.' || v == b'%' || v < 0x20 || v == 0x7f {
                return Err(PathError::EncodedSeparator);
            }
            i += 3;
            continue;
        }
        if b == b'\\' || b < 0x20 || b == 0x7f || b == b'#' || b == b' ' {
            return Err(PathError::InvalidCharacter);
        }
        i += 1;
    }
    let inner = &path[1..];
    if inner.is_empty() {
        return Ok(());
    }
    let segments: Vec<&str> = inner.split('/').collect();
    let last = segments.len() - 1;
    for (idx, seg) in segments.iter().enumerate() {
        if *seg == "." || *seg == ".." {
            return Err(PathError::Traversal);
        }
        if seg.is_empty() && idx != last {
            return Err(PathError::EmptySegment);
        }
    }
    Ok(())
}

/// Normalize a configured route prefix: absolute, no trailing slash (except root), no
/// query, valid segments.
pub fn normalize_prefix(raw: &str) -> Result<String, PathError> {
    let raw = raw.trim();
    if raw.contains('?') {
        return Err(PathError::Query);
    }
    validate_request_path(raw)?;
    if raw.contains('%') {
        // keep configured prefixes unambiguous: literal characters only
        return Err(PathError::InvalidCharacter);
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

/// Segment-aware prefix match: `/api` matches `/api` and `/api/orders`, never `/apiary`.
pub fn prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    match path.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// Number of segments in a normalized prefix; used to order longest-prefix matching.
pub fn segment_count(prefix: &str) -> usize {
    if prefix == "/" {
        0
    } else {
        prefix.matches('/').count()
    }
}

/// Strip a matched prefix from a path, keeping the result absolute.
pub fn strip_prefix(prefix: &str, path: &str) -> String {
    if prefix == "/" {
        return path.to_string();
    }
    match path.strip_prefix(prefix) {
        Some("") => "/".to_string(),
        Some(rest) if rest.starts_with('/') => rest.to_string(),
        _ => path.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn px01_segment_aware_prefix() {
        assert!(prefix_matches("/api", "/api/orders"));
        assert!(prefix_matches("/api", "/api"));
        assert!(!prefix_matches("/api", "/apiary"));
        assert!(prefix_matches("/", "/apiary"));
    }

    #[test]
    fn rejects_ambiguous_paths() {
        for bad in [
            "/a/%2e%2e/b",
            "/a%2fb",
            "/a%2Fb",
            "/a%5cb",
            "/a/../b",
            "/a/./b",
            "/a\\b",
            "/a//b",
            "/%00",
            "/%",
            "/%zz",
            "/%2",
            "relative",
            "/a/%25",
        ] {
            assert!(validate_request_path(bad).is_err(), "{bad}");
        }
        for good in ["/", "/a", "/a/", "/api/orders", "/caf%C3%A9", "/a-b_c~d"] {
            assert!(validate_request_path(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn normalizes_prefix() {
        assert_eq!(normalize_prefix("/api/").unwrap(), "/api");
        assert_eq!(normalize_prefix("/").unwrap(), "/");
        assert_eq!(normalize_prefix("///").unwrap_err(), PathError::EmptySegment);
        assert!(normalize_prefix("/a?b").is_err());
        assert!(normalize_prefix("api").is_err());
    }

    #[test]
    fn px01_strip_prefix_keeps_absolute_path() {
        assert_eq!(strip_prefix("/api", "/api/orders"), "/orders");
        assert_eq!(strip_prefix("/api", "/api"), "/");
        assert_eq!(strip_prefix("/", "/x"), "/x");
    }
}
