//! Lokoon auth-service: the identity provider (OIDC/OAuth2, MFA, passkeys, brokering, admin and
//! account APIs) that replaced Keycloak (ADR 0006).

mod account;
mod admin;
mod broker;
mod catalog;
mod claims;
mod config;
mod crypto;
mod flow;
mod import;
mod mail;
mod oidc;
mod pages;
mod passkey;
mod store;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::Config;
use crate::crypto::KeyRing;
use crate::oidc::AppState;

const CORS_SUFFIXES: &[&str] = &[
    "/protocol/openid-connect/token",
    "/protocol/openid-connect/userinfo",
    "/protocol/openid-connect/revoke",
    "/protocol/openid-connect/logout",
    "/protocol/openid-connect/certs",
    "/.well-known/openid-configuration",
];

/// CORS only for origins registered on a client of that realm, only where browsers call directly.
/// Records the caller's address in `oidc::CLIENT_IP` (overwriting anything the client sent): the TCP
/// peer, or the gateway's `X-Real-IP` when the peer is a private/loopback address (our own proxy,
/// which resolves the real client from trusted hops). Direct clients can't spoof it.
async fn client_ip(
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    let via_proxy = match peer.ip() {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    };
    let forwarded = req
        .headers()
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok());
    let ip = match forwarded {
        Some(ip) if via_proxy => ip,
        _ => peer.ip(),
    };
    if let Ok(v) = HeaderValue::from_str(&ip.to_string()) {
        req.headers_mut().insert(oidc::CLIENT_IP, v);
    }
    next.run(req).await
}

async fn cors(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|o| o.to_str().ok())
        .map(String::from);
    let realm = path
        .strip_prefix("/realms/")
        .and_then(|r| r.split('/').next())
        .map(String::from);
    let mut allowed = None;
    if let (Some(o), Some(realm)) = (origin, realm) {
        if CORS_SUFFIXES.iter().any(|s| path.ends_with(s)) {
            let ok: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM clients WHERE realm = $1 AND enabled AND $2 = ANY(web_origins))")
                .bind(&realm).bind(&o).fetch_one(&st.pool).await.unwrap_or(false);
            allowed = ok.then_some(o);
        }
    }
    let mut resp = if req.method() == Method::OPTIONS && allowed.is_some() {
        let mut r = StatusCode::NO_CONTENT.into_response();
        let h = r.headers_mut();
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Authorization, Content-Type"),
        );
        h.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
        r
    } else {
        next.run(req).await
    };
    if let Some(o) = allowed.and_then(|o| HeaderValue::from_str(&o).ok()) {
        resp.headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
        resp.headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    resp
}

async fn ready(State(st): State<Arc<AppState>>) -> Response {
    match sqlx::query("SELECT 1").execute(&st.pool).await {
        Ok(_) => Json(json!({ "status": "ok" })).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "unavailable" })),
        )
            .into_response(),
    }
}

/// `lokoon-auth-service healthcheck` for the container HEALTHCHECK (no curl in the image).
async fn healthcheck(port: u16) -> Result<()> {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    s.write_all(b"GET /health/ready HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut buf = String::new();
    s.read_to_string(&mut buf).await?;
    anyhow::ensure!(
        buf.starts_with("HTTP/1.0 200") || buf.starts_with("HTTP/1.1 200"),
        "not ready"
    );
    Ok(())
}

fn webauthn(cfg: &Config) -> Result<webauthn_rs::Webauthn> {
    let origin = url::Url::parse(&cfg.public_url)?;
    let rp_id = cfg.rp_id();
    let mut b = webauthn_rs::WebauthnBuilder::new(&rp_id, &origin)?.rp_name("Lokoon");
    for extra in std::env::var("WEBAUTHN_EXTRA_ORIGINS")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.trim().is_empty())
    {
        b = b.append_allowed_origin(&url::Url::parse(extra.trim())?);
    }
    Ok(b.build()?)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cfg = Config::from_env()?;
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("healthcheck") {
        return healthcheck(cfg.port).await;
    }

    let pool = PgPoolOptions::new()
        .max_connections(20)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&cfg.database_url)
        .await
        .context("connecting to Postgres")?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("running migrations")?;

    // Replicas starting together must not each generate a signing key or double-seed.
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(7243106)")
        .execute(&mut *tx)
        .await?;
    catalog::seed(&mut tx, &cfg)
        .await
        .context("seeding realms, clients and roles")?;
    broker::seed(&mut tx, &cfg)
        .await
        .context("seeding identity providers")?;
    let keys = KeyRing::load(&mut tx, &cfg.secret_key)
        .await
        .context("loading signing keys")?;
    tx.commit().await?;

    if args.get(1).map(String::as_str) == Some("import-keycloak") {
        let source = args
            .get(2)
            .context("usage: lokoon-auth-service import-keycloak <keycloak-db-url> [realm]")?;
        let realm = args.get(3).cloned().unwrap_or_else(|| cfg.realm.clone());
        return import::run(&pool, &cfg, source, &realm).await;
    }

    tokio::spawn(purge_expired(pool.clone()));

    let port = cfg.port;
    let state = Arc::new(AppState {
        webauthn: webauthn(&cfg)?,
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?,
        cfg,
        pool,
        keys,
    });
    let app = Router::new()
        .route(
            "/health/live",
            get(|| async { Json(json!({ "status": "ok" })) }),
        )
        .route("/health/ready", get(ready))
        // Prometheus text format. Internal only: the gateway 404s /metrics, ingress never routes it.
        .route(
            "/metrics",
            get(|| async {
                use std::sync::atomic::Ordering::Relaxed;
                let (ok, bad) = (oidc::LOGIN_SUCCESS.load(Relaxed), oidc::LOGIN_FAILURE.load(Relaxed));
                (
                    [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
                    format!(
                        concat!(
                            "# HELP lokoon_auth_login_attempts_total Interactive login attempts by outcome.\n",
                            "# TYPE lokoon_auth_login_attempts_total counter\n",
                            "lokoon_auth_login_attempts_total{{outcome=\"success\"}} {}\n",
                            "lokoon_auth_login_attempts_total{{outcome=\"failure\"}} {}\n",
                        ),
                        ok, bad
                    ),
                )
            }),
        )
        .merge(oidc::router())
        .merge(flow::router())
        .merge(passkey::router())
        .merge(account::router())
        .merge(broker::router())
        .merge(admin::router())
        .layer(middleware::from_fn_with_state(state.clone(), cors))
        .layer(middleware::from_fn(client_ip))
        // Covers slow request bodies too: extractors run inside next.run.
        .layer(middleware::from_fn(|req, next: middleware::Next| async {
            tokio::time::timeout(Duration::from_secs(30), next.run(req))
                .await
                .unwrap_or_else(|_| axum::http::StatusCode::REQUEST_TIMEOUT.into_response())
        }))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    tracing::info!("auth-service listening on :{port}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

/// Hourly (first run at start) delete of expired codes, tokens and sessions. Safe on every
/// replica: plain DELETEs. A session is kept while a live refresh token (offline) still uses it.
async fn purge_expired(pool: sqlx::PgPool) {
    const SQL: [&str; 4] = [
        "DELETE FROM auth_codes WHERE expires_at < now()",
        "DELETE FROM used_action_tokens WHERE expires_at < now()",
        "DELETE FROM refresh_tokens WHERE expires_at < now()",
        "DELETE FROM sessions s WHERE (s.expires_at < now() OR s.revoked)
           AND NOT EXISTS (SELECT 1 FROM refresh_tokens r
                           WHERE r.session_id = s.id AND r.expires_at > now() AND NOT r.revoked)",
    ];
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        let mut n = 0;
        for q in SQL {
            match sqlx::query(q).execute(&pool).await {
                Ok(r) => n += r.rows_affected(),
                Err(e) => tracing::warn!("purge failed: {e}"),
            }
        }
        tracing::info!("purged {n} expired rows");
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.ok();
}
