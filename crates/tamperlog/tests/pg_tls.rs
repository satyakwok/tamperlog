//! PgStore against a Postgres that accepts only TLS. Needs TLS_DATABASE_URL,
//! as printed by tests/tls-postgres.sh, and prints SKIPPED without it.
//!
//! With feature tls-rustls or tls-native-tls, the store connects, appends and
//! verifies. Without either, connecting fails with a database error. That
//! check runs only with TAMPERLOG_TEST_NO_TLS=1 and `-p tamperlog`: in a
//! workspace build, cargo merges in the sqlx TLS feature the server enables.
#![cfg(feature = "postgres")]

use tamperlog::{KeyRing, PgStore};

fn url(test: &str) -> Option<String> {
    let url = std::env::var("TLS_DATABASE_URL").ok();
    if url.is_none() {
        println!("SKIPPED {test}: TLS_DATABASE_URL is not set");
    }
    url
}

fn keys() -> KeyRing {
    KeyRing::new().with_key(1, vec![7; 32]).unwrap()
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native-tls"))]
#[tokio::test]
async fn connects_over_tls() {
    use tamperlog::{Action, Actor, ChainId, Event, EventType};
    let Some(url) = url("connects_over_tls") else {
        return;
    };
    let store = PgStore::connect(&url, keys())
        .await
        .expect("TLS connection");
    store.migrate().await.unwrap();
    let chain = ChainId::new(format!("tls-{}", std::process::id())).unwrap();
    let event = Event::builder(chain.clone(), EventType::new("tls.checked").unwrap())
        .actor(Actor::new("test").unwrap())
        .action(Action::new("check").unwrap())
        .build()
        .unwrap();
    store.append(&event).await.unwrap();
    assert!(store.verify(&chain, []).await.unwrap().is_ok());
}

#[cfg(not(any(feature = "tls-rustls", feature = "tls-native-tls")))]
#[tokio::test]
async fn without_a_tls_feature_connecting_fails() {
    if std::env::var("TAMPERLOG_TEST_NO_TLS").as_deref() != Ok("1") {
        println!("SKIPPED without_a_tls_feature_connecting_fails: set TAMPERLOG_TEST_NO_TLS=1");
        return;
    }
    let Some(url) = url("without_a_tls_feature_connecting_fails") else {
        return;
    };
    let err = PgStore::connect(&url, keys())
        .await
        .expect_err("no TLS support");
    assert_eq!(err.kind(), tamperlog::ErrorKind::Database);
    println!("without a TLS feature: {err}");
}
