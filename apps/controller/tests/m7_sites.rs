//! WS-01: the Websites API used by the beginner wizard and the site map. A site is
//! saved as ordinary drafts and goes live through revision → change → execute, so it is
//! served by the real proxy with every existing control in place.

mod common;

use common::*;
use serde_json::{json, Value};

fn issue_codes(v: &Value) -> Vec<String> {
    v["issues"].as_array().unwrap().iter().map(|i| i["code"].as_str().unwrap().to_string()).collect()
}

async fn site(api: &Api, host: &str) -> Value {
    api.get(&format!("/api/v1/sites/{host}")).await.ok(200).body
}

async fn put(api: &Api, body: Value) -> Resp {
    api.send(reqwest::Method::PUT, "/api/v1/sites", Some(body), &[]).await
}

#[tokio::test]
async fn ws01_site_wizard_saves_drafts_that_go_live_and_edit_safely() {
    let Some(env) = start("pilot").await else { return };
    let admin = Api::bootstrap(&env).await;
    let dev = admin.create_user(&env, "dev1", "developer").await;
    let viewer = admin.create_user(&env, "viewer1", "viewer").await;
    let a = backend("alpha").await;
    let b = backend("beta").await;
    let host = "shop.example.test";
    let wizard = json!({
        "host": format!("https://Shop.Example.test/"),
        "paths": [
            {"prefix": "/", "servers": [format!("http://{}", a.addr)]},
            {"prefix": "/api/", "servers": [b.addr.to_string()], "strip_prefix": true},
        ]
    });

    // Viewers can't read or write sites; the denial is audited.
    assert_eq!(viewer.post("/api/v1/sites/check", wizard.clone()).await.status, 403);
    assert_eq!(put(&viewer, wizard.clone()).await.status, 403);

    // Check is read-only: it explains in codes what an administrator must approve.
    let chk = dev.post("/api/v1/sites/check", wizard.clone()).await.ok(200).body;
    assert_eq!(chk["ok"], true, "{chk}");
    assert_eq!(chk["host"], host);
    assert_eq!(chk["exists"], false);
    let codes = issue_codes(&chk);
    assert_eq!(codes, vec!["server_needs_approval", "server_needs_approval"], "{chk}");
    assert_eq!(chk["issues"][0]["params"]["network"], "127.0.0.1/32");
    assert_eq!(chk["issues"][1]["field"], "paths[1].servers[0]");
    assert_eq!(chk["paths"][1]["prefix"], "/api");
    assert_eq!(chk["paths"][1]["servers"][0], format!("http://{}", b.addr));
    assert!(dev.get("/api/v1/routes").await.body.as_array().unwrap().is_empty(), "check writes nothing");

    // Bad input comes back as coded issues with field paths (Thai/English in the console).
    let bad = dev
        .post(
            "/api/v1/sites/check",
            json!({"host": "shop.example.test/cart", "https_only": true,
                   "paths": [{"prefix": "/", "servers": ["http://10.0.0.1:80/app"]}, {"prefix": "/", "servers": ["169.254.169.254:80"]}]}),
        )
        .await
        .ok(200)
        .body;
    assert_eq!(bad["ok"], false);
    assert_eq!(
        issue_codes(&bad),
        vec!["host_has_path", "https_needs_certificate", "server_has_path", "prefix_duplicate", "server_forbidden"],
        "{bad}"
    );

    // Save: drafts only. Servers become pools named after the site.
    let saved = put(&dev, wizard.clone()).await.ok(200).body;
    assert_eq!(saved["summary"]["routes_created"], 2, "{saved}");
    assert_eq!(saved["summary"]["pools_created"], 2);
    assert_eq!(issue_codes(&saved), vec!["server_needs_approval", "server_needs_approval"]);
    let s = &saved["site"];
    assert_eq!(s["host"], host);
    assert_eq!(s["status"], "draft");
    assert_eq!(s["paths"][0]["pool_name"], "site-shop.example.test");
    assert_eq!(s["paths"][1]["pool_name"], "site-shop.example.test-2");
    assert_eq!(s["paths"][1]["strip_prefix"], true);
    assert_eq!(s["paths"][0]["network_warnings"][0]["suggested_network"], "127.0.0.1/32");

    // The wizard can't silently overwrite an existing site.
    let again = put(&dev, wizard.clone()).await;
    assert_eq!(again.status, 422, "{}", again.body);
    assert_eq!(again.body["code"], "site_invalid");
    assert!(again.body["details"]["issues"].to_string().contains("site_exists"));

    // A developer can't go live; an administrator approves the network and publishes.
    admin.allow_loopback_upstreams().await;
    let gw = admin.get("/api/v1/gateways").await.ok(200).body[0].clone();
    let rev = dev.post("/api/v1/revisions", json!({"expected_active_revision": gw["active_revision"]})).await;
    if rev.status == 201 {
        assert_eq!(dev.post("/api/v1/changes", json!({"kind": "publish", "revision_id": rev.body["id"]})).await.status, 403);
    } else {
        assert_eq!(rev.status, 403, "{}", rev.body);
    }
    let (_, job) = admin.publish_current().await;
    assert_eq!(job["status"], "succeeded", "{job}");
    let (st, body) = env.proxy.get(host, "/").await;
    assert_eq!((st, body["backend"].as_str()), (200, Some("alpha")));
    let (st, body) = env.proxy.get(host, "/api/orders").await;
    assert_eq!((st, body["backend"].as_str(), body["uri"].as_str()), (200, Some("beta"), Some("/orders")));
    let s = site(&dev, host).await;
    assert_eq!(s["status"], "live", "{s}");
    assert!(s["paths"][0]["network_warnings"].as_array().unwrap().is_empty());

    // Edit: /api now goes to the same server as /, so the pool is reused and the
    // site's unused pool is archived. A stale digest is refused.
    let digest = s["digest"].as_str().unwrap().to_string();
    let edit = json!({
        "host": host,
        "base_digest": digest,
        "paths": [
            {"route_id": s["paths"][0]["route_id"], "prefix": "/", "servers": [a.addr.to_string()]},
            {"route_id": s["paths"][1]["route_id"], "prefix": "/api", "servers": [format!("http://{}", a.addr)]},
            {"prefix": "/ws", "servers": [b.addr.to_string()], "websocket": true},
        ]
    });
    let saved = put(&dev, edit.clone()).await.ok(200).body;
    assert_eq!(saved["summary"]["routes_updated"], 2, "{saved}");
    assert_eq!(saved["summary"]["routes_created"], 1);
    assert_eq!(saved["summary"]["pools_archived"], 1, "/api's old pool is unused now");
    assert_eq!(saved["summary"]["pools_created"], 1, "/ws gets a pool");
    let s = &saved["site"];
    assert_eq!(s["status"], "changed");
    assert_eq!(s["paths"][0]["pool_id"], s["paths"][1]["pool_id"]);
    assert_eq!(s["paths"][2]["prefix"], "/ws");
    let stale = put(&dev, edit).await;
    assert_eq!((stale.status, stale.body["code"].as_str()), (409, Some("site_changed")), "{}", stale.body);
    // Still served from the live revision until the next go-live.
    assert_eq!(env.proxy.get(host, "/api/x").await.1["backend"], "beta");

    // Swapping two paths' prefixes works within one save (unique index is per statement).
    let s = site(&dev, host).await;
    let swap = json!({
        "host": host,
        "base_digest": s["digest"],
        "paths": [
            {"route_id": s["paths"][1]["route_id"], "prefix": "/", "servers": [a.addr.to_string()]},
            {"route_id": s["paths"][0]["route_id"], "prefix": "/api", "servers": [a.addr.to_string()]},
            {"route_id": s["paths"][2]["route_id"], "prefix": "/ws", "servers": [b.addr.to_string()], "websocket": true},
        ]
    });
    put(&dev, swap).await.ok(200);

    // HTTPS: a certificate for another name is refused; the right one with HTTPS-only redirects.
    let (wrong, wrong_key) = self_signed(&["other.example.test"]);
    let wrong_id = admin.upload_certificate("other", &wrong, &wrong_key, "other.example.test", None).await.ok(201).id();
    let (cert, key) = self_signed(&[host]);
    let cert_id = admin.upload_certificate("shop", &cert, &key, host, None).await.ok(201).id();
    let s = site(&dev, host).await;
    let paths: Vec<Value> = s["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| json!({"route_id": p["route_id"], "prefix": p["prefix"], "servers": p["servers"], "websocket": p["websocket"]}))
        .collect();
    let mut https = json!({"host": host, "base_digest": s["digest"], "https_only": true, "certificate_id": wrong_id, "paths": paths});
    let r = put(&dev, https.clone()).await;
    assert_eq!(r.status, 422);
    assert!(r.body["details"]["issues"].to_string().contains("certificate_wrong_host"), "{}", r.body);
    https["certificate_id"] = json!(cert_id);
    let saved = put(&dev, https).await.ok(200).body;
    assert_eq!(saved["site"]["https_only"], true);
    assert_eq!(saved["site"]["certificate"]["covers_host"], true);
    let (_, job) = admin.publish_current().await;
    assert_eq!(job["status"], "succeeded", "{job}");
    let r = http().get(format!("http://{}/", env.proxy.http)).header("host", host).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 308);
    assert_eq!(site(&dev, host).await["status"], "live");

    // Rename keeps the routes; the old name stops existing.
    let s = site(&dev, host).await;
    let paths: Vec<Value> = s["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| json!({"route_id": p["route_id"], "prefix": p["prefix"], "servers": p["servers"]}))
        .collect();
    let renamed =
        put(&dev, json!({"host": "store.example.test", "original_host": host, "base_digest": s["digest"], "paths": paths})).await.ok(200);
    assert_eq!(renamed.body["site"]["paths"][0]["route_id"], s["paths"][0]["route_id"]);
    assert_eq!(dev.get(&format!("/api/v1/sites/{host}")).await.status, 404);

    // Delete archives the site; it stays listed as a pending removal until go-live.
    let s = site(&dev, "store.example.test").await;
    let del = dev.send(reqwest::Method::DELETE, "/api/v1/sites?host=store.example.test&digest=stale", None, &[]).await;
    assert_eq!(del.status, 409);
    let url = format!("/api/v1/sites?host=store.example.test&digest={}", s["digest"].as_str().unwrap());
    assert_eq!(dev.send(reqwest::Method::DELETE, &url, None, &[]).await.status, 204);
    let list = dev.get("/api/v1/sites").await.ok(200).body;
    assert!(list["sites"].as_array().unwrap().is_empty(), "{list}");
    assert_eq!(list["pending_removals"], json!([host]), "the live revision still serves the old name");
    assert_eq!(list["environment"], "development");
    let pools = dev.get("/api/v1/pools").await.ok(200).body;
    assert!(pools.as_array().unwrap().is_empty(), "site pools are archived with the site: {pools}");

    // Every write is in the audit log.
    let actions: Vec<(String, String)> =
        sqlx::query_as("SELECT action, result FROM audit_log WHERE resource_type = 'site' ORDER BY at, action")
            .fetch_all(&env.state.db)
            .await
            .unwrap();
    let count = |a: &str, r: &str| actions.iter().filter(|(x, y)| x == a && y == r).count();
    assert_eq!(count("sites.apply", "succeeded"), 5, "{actions:?}");
    assert_eq!(count("sites.delete", "succeeded"), 1);
    assert!(count("sites.apply", "denied") >= 1 && count("sites.check", "denied") >= 1, "{actions:?}");
}
