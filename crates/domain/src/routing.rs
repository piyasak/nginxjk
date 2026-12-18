//! Route index: exact host + longest segment-aware prefix (PX-01).

use std::collections::HashMap;

use crate::path::{prefix_matches, segment_count};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteMatch {
    /// No route is configured for the host: respond 404.
    UnknownHost,
    /// The host exists but no prefix matches the path: respond 404.
    NoPrefix,
    /// Index of the matched route in the caller's route list.
    Route(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateRoute {
    pub host: String,
    pub prefix: String,
    pub first: usize,
    pub second: usize,
}

/// Immutable lookup structure built from normalized `(host, prefix)` pairs.
#[derive(Debug, Clone, Default)]
pub struct RouteIndex {
    by_host: HashMap<String, Vec<(String, usize)>>,
}

impl RouteIndex {
    /// Build an index. Host and prefix must already be normalized. Duplicate
    /// normalized pairs are rejected.
    pub fn build<'a, I>(entries: I) -> Result<Self, DuplicateRoute>
    where
        I: IntoIterator<Item = (&'a str, &'a str, usize)>,
    {
        let mut by_host: HashMap<String, Vec<(String, usize)>> = HashMap::new();
        for (host, prefix, idx) in entries {
            let list = by_host.entry(host.to_string()).or_default();
            if let Some((_, first)) = list.iter().find(|(p, _)| p == prefix) {
                return Err(DuplicateRoute {
                    host: host.to_string(),
                    prefix: prefix.to_string(),
                    first: *first,
                    second: idx,
                });
            }
            list.push((prefix.to_string(), idx));
        }
        for list in by_host.values_mut() {
            list.sort_by(|a, b| {
                segment_count(&b.0)
                    .cmp(&segment_count(&a.0))
                    .then(b.0.len().cmp(&a.0.len()))
            });
        }
        Ok(Self { by_host })
    }

    pub fn lookup(&self, host: &str, path: &str) -> RouteMatch {
        let Some(list) = self.by_host.get(host) else {
            return RouteMatch::UnknownHost;
        };
        for (prefix, idx) in list {
            if prefix_matches(prefix, path) {
                return RouteMatch::Route(*idx);
            }
        }
        RouteMatch::NoPrefix
    }

    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        self.by_host.keys().map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idx() -> RouteIndex {
        RouteIndex::build([
            ("shop.test", "/", 0),
            ("shop.test", "/api", 1),
            ("shop.test", "/api/v2", 2),
        ])
        .unwrap()
    }

    #[test]
    fn px01_longest_prefix_wins() {
        let i = idx();
        assert_eq!(i.lookup("shop.test", "/api/orders"), RouteMatch::Route(1));
        assert_eq!(i.lookup("shop.test", "/api/v2/x"), RouteMatch::Route(2));
        assert_eq!(i.lookup("shop.test", "/apiary"), RouteMatch::Route(0));
        assert_eq!(i.lookup("shop.test", "/"), RouteMatch::Route(0));
    }

    #[test]
    fn px01_unknown_host_is_not_found() {
        assert_eq!(idx().lookup("other.test", "/"), RouteMatch::UnknownHost);
        let only_api = RouteIndex::build([("a.test", "/api", 0)]).unwrap();
        assert_eq!(only_api.lookup("a.test", "/apiary"), RouteMatch::NoPrefix);
    }

    #[test]
    fn px01_rejects_duplicate_pairs() {
        let err = RouteIndex::build([("a.test", "/x", 0), ("a.test", "/x", 3)]).unwrap_err();
        assert_eq!(err.first, 0);
        assert_eq!(err.second, 3);
    }
}
