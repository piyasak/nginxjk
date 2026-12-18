//! Redaction applied before persistence (identity gate, SOC-01, SOC-05).
//!
//! Telemetry, log messages, labels and imported YAML are untrusted. Redaction removes
//! tokens, cookies, keys, query values and secret-looking environment values.

use serde_json::Value;

pub const REDACTED: &str = "[REDACTED]";

const SECRET_KEYS: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "privatekey",
    "key_pem",
    "client_secret",
    "access_key",
    "session",
    "credential",
    "x-api-key",
];

/// True when an object key names secret material.
pub fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    SECRET_KEYS.iter().any(|s| k == *s || k.contains(s))
}

/// Redact query values from a URL or path: `/a?x=1&y=2` -> `/a?x=[REDACTED]&y=[REDACTED]`.
pub fn redact_query(url: &str) -> String {
    match url.split_once('?') {
        None => url.to_string(),
        Some((base, q)) => {
            let parts: Vec<String> = q
                .split('&')
                .map(|kv| match kv.split_once('=') {
                    Some((k, _)) => format!("{k}={REDACTED}"),
                    None => kv.to_string(),
                })
                .collect();
            format!("{base}?{}", parts.join("&"))
        }
    }
}

/// Redact free text: bearer tokens, PEM blocks, `KEY=value` environment secrets,
/// cookies and URL query strings.
pub fn redact_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    // PEM blocks
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        match after.find("-----END ") {
            Some(end_idx) => {
                let tail = &after[end_idx + 9..];
                let close = tail.find("-----").map(|i| i + 5).unwrap_or(tail.len());
                out.push_str(REDACTED);
                rest = &tail[close..];
            }
            None => {
                out.push_str(REDACTED);
                rest = "";
            }
        }
    }
    out.push_str(rest);

    let tokens: Vec<String> = out
        .split(' ')
        .map(|w| redact_word(w))
        .collect::<Vec<_>>();
    let mut joined = tokens.join(" ");
    // "Bearer <token>" / "Basic <token>"
    for scheme in ["Bearer ", "bearer ", "Basic ", "basic "] {
        let mut result = String::new();
        let mut s = joined.as_str();
        while let Some(i) = s.find(scheme) {
            result.push_str(&s[..i + scheme.len()]);
            let after = &s[i + scheme.len()..];
            let end = after
                .find(|c: char| c.is_whitespace() || c == '"' || c == ',')
                .unwrap_or(after.len());
            result.push_str(REDACTED);
            s = &after[end..];
        }
        result.push_str(s);
        joined = result;
    }
    joined
}

fn redact_word(w: &str) -> String {
    if w.contains("://") || w.starts_with('/') {
        return redact_query(w);
    }
    if let Some((k, v)) = w.split_once('=') {
        if !v.is_empty() && is_secret_key(k.trim_start_matches(['"', '\'', '-'])) {
            return format!("{k}={REDACTED}");
        }
    }
    if let Some((k, v)) = w.split_once(':') {
        if !v.is_empty() && is_secret_key(k.trim_matches(['"', '\''])) && !k.is_empty() {
            return format!("{k}:{REDACTED}");
        }
    }
    w.to_string()
}

/// Recursively redact a JSON document: secret keys are replaced entirely, strings are
/// passed through [`redact_text`].
pub fn redact_json(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                if is_secret_key(k) {
                    out.insert(k.clone(), Value::String(REDACTED.into()));
                } else if k.eq_ignore_ascii_case("env") || k.eq_ignore_ascii_case("environment") {
                    out.insert(k.clone(), redact_env(val));
                } else {
                    out.insert(k.clone(), redact_json(val));
                }
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(redact_json).collect()),
        Value::String(s) => Value::String(redact_text(s)),
        other => other.clone(),
    }
}

/// Environment lists (`["A=1", "PASSWORD=x"]`) keep names but drop every value.
fn redact_env(v: &Value) -> Value {
    match v {
        Value::Array(a) => Value::Array(
            a.iter()
                .map(|e| match e.as_str().and_then(|s| s.split_once('=')) {
                    Some((k, _)) => Value::String(format!("{k}={REDACTED}")),
                    None => redact_json(e),
                })
                .collect(),
        ),
        Value::Object(m) => Value::Object(
            m.keys()
                .map(|k| (k.clone(), Value::String(REDACTED.into())))
                .collect(),
        ),
        other => redact_json(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_query_values() {
        assert_eq!(
            redact_query("/login?user=a&token=b"),
            "/login?user=[REDACTED]&token=[REDACTED]"
        );
    }

    #[test]
    fn redacts_text_secrets() {
        let s = redact_text("curl -H Authorization: Bearer abc.def PASSWORD=hunter2 https://x/y?k=v");
        assert!(!s.contains("abc.def"), "{s}");
        assert!(!s.contains("hunter2"), "{s}");
        assert!(!s.contains("k=v"), "{s}");
        let pem = "key -----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY----- done";
        let r = redact_text(pem);
        assert!(!r.contains("MIIB") && r.ends_with("done"), "{r}");
    }

    #[test]
    fn redacts_json_secrets_and_env() {
        let v = json!({
            "headers": {"Cookie": "sid=1", "accept": "x"},
            "env": ["DB_PASSWORD=pw", "MODE=prod"],
            "nested": [{"api_key": "k"}],
            "cmd": "sh -c 'echo token=abc'"
        });
        let r = redact_json(&v);
        let s = r.to_string();
        assert!(!s.contains("sid=1"));
        assert!(!s.contains("=pw"));
        assert!(!s.contains("=prod"));
        assert!(!s.contains("\"k\""));
        assert!(!s.contains("abc"), "{s}");
        assert!(s.contains("accept"));
    }
}
