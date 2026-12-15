//! `tamperlog-server`: see the crate README.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;
use tamperlog::KeyRing;
use tamperlog_server::{Config, app, migrate};
use zeroize::Zeroizing;

const USAGE: &str = "usage: tamperlog-server [--bind <addr:port>] [--insecure-no-auth]
                        [--max-body-bytes <n>] [--max-batch <n>] [--request-timeout-secs <n>]

environment:
  DATABASE_URL           Postgres connection string (required)
  TAMPERLOG_KEYS         key spec \"1:<64 hex chars>[,2:<hex>...]\" (required)
  TAMPERLOG_TOKEN        bearer token clients must send, 32+ characters (required
                         unless --insecure-no-auth on a loopback address)
  TAMPERLOG_ANCHOR_FILE  anchors file for POST .../anchor and GET .../verify
  TAMPERLOG_BIND         same as --bind (default 127.0.0.1:8080)

The server has no TLS: put it behind a reverse proxy that terminates TLS.";

fn parse(args: Vec<String>) -> Result<Option<Config>, String> {
    let mut c = Config::default();
    if let Ok(b) = std::env::var("TAMPERLOG_BIND") {
        c.bind = b
            .parse()
            .map_err(|_| format!("TAMPERLOG_BIND: bad address {b:?}"))?;
    }
    let mut it = args.into_iter();
    while let Some(flag) = it.next() {
        let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
        match flag.as_str() {
            "-h" | "--help" => return Ok(None),
            "--version" | "-V" => {
                println!("tamperlog-server {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--insecure-no-auth" => c.insecure_no_auth = true,
            "--bind" => {
                let v = value("--bind")?;
                c.bind = v
                    .parse()
                    .map_err(|_| format!("--bind: bad address {v:?}"))?;
            }
            "--max-body-bytes" => c.max_body_bytes = number(&value("--max-body-bytes")?)?,
            "--max-batch" => c.max_batch = number(&value("--max-batch")?)?,
            "--request-timeout-secs" => {
                c.request_timeout =
                    Duration::from_secs(number(&value("--request-timeout-secs")?)? as u64);
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
    }
    c.token = std::env::var("TAMPERLOG_TOKEN")
        .ok()
        .filter(|t| !t.is_empty())
        .map(Zeroizing::new);
    c.anchor_file = std::env::var_os("TAMPERLOG_ANCHOR_FILE").map(Into::into);
    Ok(Some(c))
}

fn number(s: &str) -> Result<usize, String> {
    s.parse().map_err(|_| format!("{s:?} is not a number"))
}

async fn run(config: Config) -> Result<(), String> {
    config.check()?;
    let url = Zeroizing::new(std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is not set")?);
    let spec =
        Zeroizing::new(std::env::var("TAMPERLOG_KEYS").map_err(|_| "TAMPERLOG_KEYS is not set")?);
    let keys = KeyRing::parse(&spec).map_err(|e| format!("TAMPERLOG_KEYS: {e}"))?;
    let pool = sqlx::PgPool::connect(&url)
        .await
        .map_err(|e| format!("cannot connect to the database: {e}"))?;
    let store =
        tamperlog::PgStore::from_pool(pool.clone(), KeyRing::new()).map_err(|e| e.to_string())?;
    store
        .migrate()
        .await
        .map_err(|e| format!("migration failed: {e}"))?;
    migrate(&pool)
        .await
        .map_err(|e| format!("migration failed: {e}"))?;
    let bind: SocketAddr = config.bind;
    let router = app(&config, pool, keys)?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("cannot listen on {bind}: {e}"))?;
    if config.token.is_none() {
        eprintln!("warning: authentication is off (--insecure-no-auth)");
    }
    eprintln!("tamperlog-server listening on http://{bind}");
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown())
        .await
        .map_err(|e| e.to_string())
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let config = match parse(std::env::args().skip(1).collect()) {
        Ok(Some(c)) => c,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("{USAGE}\n\nerror: {e}");
            return ExitCode::from(3);
        }
    };
    match run(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(3)
        }
    }
}
