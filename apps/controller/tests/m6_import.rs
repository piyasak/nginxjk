//! IM-01: import an nginx configuration, review the in→out map, create drafts,
//! publish them and serve real traffic through the proxy.

mod common;

use common::*;
use serde_json::{json, Value};

fn find<'a>(plan: &'a Value, host: &str, location: &str) -> &'a Value {
    plan["servers"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["mappings"].as_array().unwrap())
        .find(|m| m["route"]["host"] == host && m["inbound"]["location"] == location)
        .unwrap_or_else(|| panic!("no mapping {host} {location} in {plan}"))
}

#[tokio::test]
async fn im01_nginx_import_creates_drafts_that_publish_and_serve() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    let a = backend("alpha").await;
    let b = backend("beta").await;
    let config = format!(
        "upstream app_pool {{ server {a}; server {b} backup; }}
         server {{
           listen 80;
           server_name shop.example.test;
           client_max_body_size 5m;
           location / {{ proxy_pass http://app_pool; }}
           location /api/ {{ proxy_pass http://{b}/; allow 127.0.0.0/8; deny all; }}
           location ~ \\.php$ {{ fastcgi_pass unix:/run/php.sock; }}
           location /admin/ {{ auth_basic \"staff\"; auth_basic_user_file /etc/nginx/htpasswd; proxy_pass http://{a}; }}
           location /legacy {{ add_header X-Old 1; proxy_pass http://{a}; proxy_set_header Authorization \"Bearer s3cr3t-value\"; }}
         }}
         server {{ listen 443 ssl; server_name secure.example.test; ssl_certificate /etc/ssl/secure.pem; ssl_certificate_key /etc/ssl/secure.key;
                  location / {{ proxy_pass http://{a}; }} }}",
        a = a.addr,
        b = b.addr
    );

    // Viewers can't import; the denial is audited like every other write.
    let viewer = admin.create_user(&env, "viewer1", "viewer").await;
    let denied = viewer.post("/api/v1/imports/nginx/analyze", json!({"config": config})).await;
    assert_eq!(denied.status, 403, "{}", denied.body);

    // Syntax errors come back with the line number.
    let bad = admin.post("/api/v1/imports/nginx/analyze", json!({"config": "server {\n listen 80\n}"})).await;
    assert_eq!(bad.status, 422);
    assert!(bad.body["field_errors"][0]["message"].as_str().unwrap().contains("line 3"), "{}", bad.body);

    // Analyze: read-only, nothing created yet.
    let plan = admin.post("/api/v1/imports/nginx/analyze", json!({"config": config})).await.ok(200).body;
    assert!(admin.get("/api/v1/routes").await.body.as_array().unwrap().is_empty());
    assert_eq!(plan["summary"]["mappings"], 6, "{plan}");
    let root = find(&plan, "shop.example.test", "/");
    assert_eq!(root["outbound"]["targets"], json!([a.addr.to_string()]), "backup target is left out");
    // loopback isn't approved yet: the map says so before anything is published
    assert_eq!(root["status"], "attention");
    assert!(root["warnings"].to_string().contains("Gateway networks"), "{root}");
    let php = find(&plan, "shop.example.test", "~ \\.php$");
    assert_eq!(php["status"], "blocked");
    // nginx asked for a login here; RustGate can't, so the row is blocked, not just flagged
    let protected = find(&plan, "shop.example.test", "/admin/");
    assert_eq!(protected["status"], "blocked", "{protected}");
    assert!(protected["blockers"].to_string().contains("auth_basic"), "{protected}");
    let legacy = find(&plan, "shop.example.test", "/legacy");
    assert!(!plan.to_string().contains("s3cr3t-value"), "secrets from imported config are redacted");
    assert!(legacy["settings"].to_string().contains("not_migrated"));
    let secure = find(&plan, "secure.example.test", "/");
    assert_eq!(secure["inbound"]["scheme"], "https");
    assert!(secure["warnings"].to_string().contains("No certificate for secure.example.test"), "{secure}");

    // With networks approved and a certificate uploaded, the map updates.
    admin.allow_loopback_upstreams().await;
    let (cert, key) = self_signed(&["secure.example.test"]);
    admin.upload_certificate("secure", &cert, &key, "secure.example.test", None).await.ok(201);
    let plan = admin.post("/api/v1/imports/nginx/analyze", json!({"config": config})).await.ok(200).body;
    assert_eq!(find(&plan, "shop.example.test", "/")["status"], "ready", "{plan}");
    assert_eq!(find(&plan, "secure.example.test", "/")["tls"]["certificate_name"], "secure");
    let api = find(&plan, "shop.example.test", "/api/");
    assert_eq!(api["route"]["strip_prefix"], true);
    let digest = plan["digest"].as_str().unwrap().to_string();

    // Apply refuses blocked rows, unknown keys and an edited file.
    let r = admin.post("/api/v1/imports/nginx/apply", json!({"config": config, "digest": digest, "mappings": [php["key"]]})).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(r.body["code"], "import_blocked");
    let r = admin.post("/api/v1/imports/nginx/apply", json!({"config": config, "digest": digest, "mappings": [protected["key"]]})).await;
    assert_eq!(r.status, 409, "an authenticated location must not become an open route: {}", r.body);
    assert_eq!(r.body["code"], "import_blocked");
    let r = admin
        .post("/api/v1/imports/nginx/apply", json!({"config": format!("{config}\n# edited"), "digest": digest, "mappings": [root["key"]]}))
        .await;
    assert_eq!(r.body["code"], "import_changed", "{}", r.body);
    let r = admin.post("/api/v1/imports/nginx/apply", json!({"config": config, "digest": digest, "mappings": ["nope"]})).await;
    assert_eq!(r.status, 422);
    assert!(admin.get("/api/v1/routes").await.body.as_array().unwrap().is_empty(), "failed applies create nothing");

    let keys: Vec<Value> = ["/", "/api/"]
        .iter()
        .map(|l| find(&plan, "shop.example.test", l)["key"].clone())
        .chain([find(&plan, "secure.example.test", "/")["key"].clone()])
        .collect();
    let applied =
        admin.post("/api/v1/imports/nginx/apply", json!({"config": config, "digest": digest, "mappings": keys})).await.ok(201).body;
    assert_eq!(applied["routes"].as_array().unwrap().len(), 3);
    // app_pool (5 MiB body), the /api target, and alpha again for the secure server (default body size)
    assert_eq!(applied["pools"].as_array().unwrap().len(), 3, "{applied}");
    assert_eq!(applied["policies"].as_array().unwrap().len(), 1);
    let routes = admin.get("/api/v1/routes").await.body;
    let api_route = routes.as_array().unwrap().iter().find(|r| r["prefix"] == "/api").unwrap();
    assert_eq!(api_route["strip_prefix"], true);
    assert!(api_route["policy_id"].is_string());
    let secure_route = routes.as_array().unwrap().iter().find(|r| r["host"] == "secure.example.test").unwrap();
    assert!(secure_route["certificate_id"].is_string());
    let pools = admin.get("/api/v1/pools").await.body;
    let app_pool = pools.as_array().unwrap().iter().find(|p| p["name"] == "app_pool").unwrap();
    assert_eq!(app_pool["max_body_bytes"], 5 * 1024 * 1024);

    // Importing the same file again: the rows now conflict with the routes just created.
    let again = admin.post("/api/v1/imports/nginx/analyze", json!({"config": config})).await.ok(200).body;
    assert_eq!(find(&again, "shop.example.test", "/")["status"], "blocked");
    assert!(again["pools"].to_string().contains("app_pool-2"), "existing pool names are not reused");

    // Drafts go through the normal publish path and serve real traffic.
    let (_rev, job) = admin.publish_current().await;
    assert_eq!(job["status"], "succeeded", "job: {job}");
    let (status, body) = env.proxy.get("shop.example.test", "/").await;
    assert_eq!((status, body["backend"].as_str()), (200, Some("alpha")));
    let (status, body) = env.proxy.get("shop.example.test", "/api/orders").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["backend"], "beta");
    assert_eq!(body["uri"], "/orders", "prefix stripped as proxy_pass http://b/ did");

    // Audit trail records the import with the file digest, never the file.
    let audit = admin.get("/api/v1/audit?limit=200").await.body.to_string();
    assert!(audit.contains("imports.nginx.apply"));
    assert!(audit.contains(&digest));
    assert!(!audit.contains("s3cr3t-value"));
}
