//! Server tests. Those that store rows need DATABASE_URL and print SKIPPED
//! without it; auth and config checks run without a database.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::time::Duration;
use tamperlog::{ExportCheck, KeyRing};
use tamperlog_server::{Config, app, migrate};
use tower::ServiceExt;
use zeroize::Zeroizing;

const TOKEN: &str = "test-token-0123456789abcdef0123456789";

fn keys() -> KeyRing {
    KeyRing::new().with_key(1, vec![0x42; 32]).unwrap()
}

fn config() -> Config {
    Config {
        token: Some(Zeroizing::new(TOKEN.to_string())),
        ..Config::default()
    }
}

fn lazy_pool() -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://nobody@127.0.0.1:1/none")
        .unwrap()
}

async fn db(test: &str) -> Option<sqlx::PgPool> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        println!("SKIPPED {test}: DATABASE_URL is not set");
        return None;
    };
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    tamperlog::PgStore::from_pool(pool.clone(), KeyRing::new())
        .unwrap()
        .migrate()
        .await
        .unwrap();
    migrate(&pool).await.unwrap();
    Some(pool)
}

fn chain(test: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{test}-{nanos}")
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    headers: &[(&str, &str)],
) -> (StatusCode, Vec<u8>, axum::http::HeaderMap) {
    let mut req = Request::builder().method(method).uri(uri);
    req = req.header("authorization", format!("Bearer {TOKEN}"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, bytes, headers)
}

fn json_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn event(i: u64) -> Value {
    json!({
        "event_type": "invoice.paid",
        "actor": "user:7",
        "action": "pay",
        "payload": { "invoice": i, "amount_cents": 1999 }
    })
}

#[tokio::test]
async fn auth_is_required_and_checked() {
    let app = app(&config(), lazy_pool(), keys()).unwrap();
    for auth in [None, Some("Bearer wrong"), Some("Basic abc"), Some(TOKEN)] {
        let mut req = Request::builder().uri("/v1/chains/c/tip");
        if let Some(a) = auth {
            req = req.header("authorization", a);
        }
        let res = app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{auth:?}");
        assert_eq!(res.headers()["www-authenticate"], "Bearer");
    }
    // The right token gets past auth (and then fails on the missing database).
    let (status, _, _) = call(&app, "GET", "/v1/chains/c/tip", None, &[]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    // Health needs no token.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn refuses_unsafe_configs() {
    let loopback = SocketAddr::from(([127, 0, 0, 1], 8080));
    let public = SocketAddr::from(([0, 0, 0, 0], 8080));
    let no_token = |bind, insecure| Config {
        bind,
        insecure_no_auth: insecure,
        ..Config::default()
    };
    assert!(no_token(loopback, false).check().is_err());
    assert!(no_token(public, true).check().is_err());
    assert!(no_token(loopback, true).check().is_ok());
    let short = Config {
        token: Some(Zeroizing::new("short".into())),
        ..Config::default()
    };
    assert!(short.check().is_err());
    assert!(config().check().is_ok());
    assert!(
        app(&config(), lazy_pool(), KeyRing::new()).is_err(),
        "unkeyed"
    );
    assert!(!format!("{:?}", config()).contains(TOKEN), "token in Debug");
}

#[tokio::test]
async fn insecure_mode_skips_auth_on_loopback() {
    let c = Config {
        insecure_no_auth: true,
        ..Config::default()
    };
    let app = app(&c, lazy_pool(), keys()).unwrap();
    let res = app
        .oneshot(
            Request::builder()
                .uri("/v1/chains/c/tip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn round_trip() {
    let Some(pool) = db("round_trip").await else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("tamperlog-server-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let anchors = dir.join("anchors.jsonl");
    let _ = std::fs::remove_file(&anchors);
    let c = Config {
        anchor_file: Some(anchors.clone()),
        ..config()
    };
    let app = app(&c, pool, keys()).unwrap();
    let id = chain("round-trip");
    let base = format!("/v1/chains/{id}");

    let (s, b, _) = call(&app, "POST", &format!("{base}/events"), Some(event(1)), &[]).await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
    assert_eq!(json_of(&b)["row_id"], 1);
    let batch = json!({ "events": [event(2), event(3), event(4)] });
    let (s, b, _) = call(&app, "POST", &format!("{base}/events"), Some(batch), &[]).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(json_of(&b)["records"][2]["row_id"], 4);

    let (s, b, _) = call(
        &app,
        "GET",
        &format!("{base}/records?after=1&limit=2"),
        None,
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let page = json_of(&b);
    assert_eq!(page["records"].as_array().unwrap().len(), 2);
    assert_eq!(page["next_after"], 3);
    let (_, b, _) = call(&app, "GET", &format!("{base}/records?after=3"), None, &[]).await;
    assert_eq!(json_of(&b)["next_after"], Value::Null);
    let (_, b, _) = call(&app, "GET", &format!("{base}/tip"), None, &[]).await;
    assert_eq!(json_of(&b)["record"]["row_id"], 4);

    let (s, b, _) = call(&app, "POST", &format!("{base}/anchor"), None, &[]).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    assert_eq!(json_of(&b)["written"], 1);

    let (s, b, _) = call(&app, "GET", &format!("{base}/verify"), None, &[]).await;
    assert_eq!(s, StatusCode::OK);
    let v = json_of(&b);
    assert_eq!(v["result"], "ok", "{v}");
    assert_eq!(v["checked"], 4);

    let (s, b, h) = call(&app, "GET", &format!("{base}/export"), None, &[]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["content-type"], "application/x-ndjson");
    let anchors = tamperlog::Anchor::read_file(&anchors).unwrap();
    let report = ExportCheck::new(keys()).anchors(anchors).run(b.as_slice());
    assert!(report.is_ok(), "{report}");

    // Bad input is a 400 with a code, not a stored row.
    let bad = json!({ "event_type": "Bad", "actor": "u", "action": "x" });
    let (s, b, _) = call(&app, "POST", &format!("{base}/events"), Some(bad), &[]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(json_of(&b)["error"]["code"], "invalid_event");
    let float =
        json!({ "event_type": "a.b", "actor": "u", "action": "x", "payload": { "f": 1.5 } });
    let (s, _, _) = call(&app, "POST", &format!("{base}/events"), Some(float), &[]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(&app, "GET", "/v1/chains/bad%7Cid/tip", None, &[]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, b, _) = call(&app, "GET", &format!("{base}/tip"), None, &[]).await;
    assert_eq!(json_of(&b)["record"]["row_id"], 4);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn limits() {
    let Some(pool) = db("limits").await else {
        return;
    };
    let c = Config {
        max_body_bytes: 2048,
        max_batch: 3,
        request_timeout: Duration::from_millis(300),
        ..config()
    };
    let app = app(&c, pool.clone(), keys()).unwrap();
    let id = chain("limits");
    let base = format!("/v1/chains/{id}");

    let big = json!({ "event_type": "a.b", "actor": "u", "action": "x", "payload": { "s": "x".repeat(4096) } });
    let (s, _, _) = call(&app, "POST", &format!("{base}/events"), Some(big), &[]).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);

    let four = json!({ "events": [event(1), event(2), event(3), event(4)] });
    let (s, b, _) = call(&app, "POST", &format!("{base}/events"), Some(four), &[]).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(json_of(&b)["error"]["code"], "batch_too_large");

    let (s, _, _) = call(
        &app,
        "GET",
        &format!("{base}/records?limit=1001"),
        None,
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Hold the chain lock in another transaction: the append waits and the
    // request runs out of time instead of hanging.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('tamperlog'), hashtext($1))")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let (s, _, _) = call(&app, "POST", &format!("{base}/events"), Some(event(1)), &[]).await;
    assert_eq!(s, StatusCode::REQUEST_TIMEOUT);
    tx.rollback().await.unwrap();

    // After the lock is free the chain takes appends again. The timed-out
    // request's database session was still waiting for the lock, so it gets
    // the lock next and holds it until its dropped connection is cleaned up.
    // That can take longer than 300 ms on a busy machine, so this append uses
    // the default request timeout.
    let normal = app_with_timeout(&c, pool, Config::default().request_timeout);
    let (s, b, _) = call(
        &normal,
        "POST",
        &format!("{base}/events"),
        Some(event(1)),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&b));
}

fn app_with_timeout(c: &Config, pool: sqlx::PgPool, request_timeout: Duration) -> Router {
    let c = Config {
        request_timeout,
        token: c.token.clone(),
        anchor_file: c.anchor_file.clone(),
        ..Config::default()
    };
    app(&c, pool, keys()).unwrap()
}

#[tokio::test]
async fn idempotency_key() {
    let Some(pool) = db("idempotency_key").await else {
        return;
    };
    let app = app(&config(), pool, keys()).unwrap();
    let id = chain("idem");
    let url = format!("/v1/chains/{id}/events");
    let key = [("idempotency-key", "order-42-paid")];

    let (s1, b1, h1) = call(&app, "POST", &url, Some(event(1)), &key).await;
    assert_eq!(s1, StatusCode::CREATED);
    assert!(h1.get("idempotent-replayed").is_none());
    let (s2, b2, h2) = call(&app, "POST", &url, Some(event(1)), &key).await;
    assert_eq!(s2, StatusCode::CREATED);
    assert_eq!(h2["idempotent-replayed"], "true");
    assert_eq!(json_of(&b1), json_of(&b2));

    // The same JSON with other key order and spacing is the same request.
    let req = Request::builder()
        .method("POST")
        .uri(&url)
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("idempotency-key", "order-42-paid")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{ "payload": {"amount_cents": 1999, "invoice": 1}, "action": "pay",
                 "actor": "user:7", "event_type": "invoice.paid" }"#,
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    assert_eq!(res.headers()["idempotent-replayed"], "true");

    let (s, b, _) = call(&app, "POST", &url, Some(event(2)), &key).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(json_of(&b)["error"]["code"], "idempotency_key_reused");

    // Concurrent requests with one key store one row.
    let other = [("idempotency-key", "order-43-paid")];
    let mut handles = Vec::new();
    for _ in 0..6 {
        let (app, url) = (app.clone(), url.clone());
        handles.push(tokio::spawn(async move {
            call(&app, "POST", &url, Some(event(3)), &other).await.0
        }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap(), StatusCode::CREATED);
    }
    let (_, b, _) = call(&app, "GET", &format!("/v1/chains/{id}/tip"), None, &[]).await;
    assert_eq!(json_of(&b)["record"]["row_id"], 2);
    let (_, b, _) = call(&app, "GET", &format!("/v1/chains/{id}/verify"), None, &[]).await;
    assert_eq!(json_of(&b)["result"], "ok");
}

#[tokio::test]
async fn anchors_unreadable() {
    // The anchors file is read before the database, so no database is needed.
    let dir = std::env::temp_dir().join(format!("tamperlog-anchors-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let garbage = dir.join("anchors.jsonl");
    std::fs::write(
        &garbage,
        "{\"format\":\"tamperlog.anchors\",\"version\":1}\nnot json\n",
    )
    .unwrap();
    let no_header = dir.join("no-header.jsonl");
    std::fs::write(&no_header, "").unwrap();
    let a_directory = dir.join("sub");
    std::fs::create_dir_all(&a_directory).unwrap();

    for path in [garbage, no_header, a_directory] {
        let c = Config {
            anchor_file: Some(path.clone()),
            ..config()
        };
        let app = app(&c, lazy_pool(), keys()).unwrap();
        let (s, b, _) = call(&app, "GET", "/v1/chains/billing/verify", None, &[]).await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{}", path.display());
        let e = json_of(&b);
        assert_eq!(e["error"]["code"], "anchors_unreadable", "{e}");
        let message = e["error"]["message"].as_str().unwrap();
        assert!(
            message.starts_with("the anchors file cannot be read or parsed: "),
            "{message}"
        );
        assert!(
            !message.contains(dir.to_str().unwrap()),
            "no server paths: {message}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn verify_reports_anchor_count() {
    let Some(pool) = db("verify_reports_anchor_count").await else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("tamperlog-anchor-count-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let anchors = dir.join("anchors.jsonl");
    let _ = std::fs::remove_file(&anchors);
    let id = chain("anchor-count");
    let other = chain("anchor-count-other");
    let verify = |app: Router, id: String| async move {
        let (s, b, _) = call(&app, "GET", &format!("/v1/chains/{id}/verify"), None, &[]).await;
        assert_eq!(s, StatusCode::OK);
        let text = String::from_utf8(b).unwrap();
        // The count is the last member, after the --json report members.
        assert!(
            text.contains(r#","anchors":"#) && text.ends_with('}'),
            "{text}"
        );
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["result"], "ok", "{v}");
        v["anchors"].as_u64().unwrap()
    };

    // No anchors file configured.
    let bare = app(&config(), pool.clone(), keys()).unwrap();
    call(
        &bare,
        "POST",
        &format!("/v1/chains/{id}/events"),
        Some(event(1)),
        &[],
    )
    .await;
    assert_eq!(verify(bare, id.clone()).await, 0);

    // Configured, but the file does not exist yet.
    let c = Config {
        anchor_file: Some(anchors.clone()),
        ..config()
    };
    let app = app(&c, pool, keys()).unwrap();
    assert_eq!(verify(app.clone(), id.clone()).await, 0);

    // Two anchors for this chain, one for another chain.
    for (chain_id, n) in [(&id, 2), (&id, 3), (&other, 1)] {
        let base = format!("/v1/chains/{chain_id}");
        call(&app, "POST", &format!("{base}/events"), Some(event(n)), &[]).await;
        let (s, _, _) = call(&app, "POST", &format!("{base}/anchor"), None, &[]).await;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(verify(app.clone(), id).await, 2);
    assert_eq!(verify(app, other).await, 1);
    std::fs::remove_dir_all(&dir).unwrap();
}
