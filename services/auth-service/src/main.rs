//! Lokoon auth-service: the identity provider (OIDC/OAuth2 token endpoint for apps' own sign-in
//! forms, MFA, passkeys, admin and account APIs), ADR 0006 and ADR 0007.

mod account;
mod admin;
mod catalog;
mod claims;
mod config;
mod crypto;
mod events;
mod flow;
mod mail;
mod oidc;
mod pages;
mod passkey;
mod phone;
mod social;
mod store;
mod usernames;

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
    "/login-actions/forgot-password",
    "/login-actions/phone-code",
    "/login-actions/sign-in-options",
    "/login-actions/register",
    "/login-actions/passkey",
    "/login-actions/social",
];

/// Records the caller's address in `oidc::CLIENT_IP` (overwriting anything the client sent): the TCP
/// peer, or the proxy's `X-Real-IP` when the peer is a trusted proxy (`TRUSTED_PROXIES`, default:
/// private/loopback ranges). Direct clients can't spoof it.
async fn client_ip(
    State(st): State<Arc<AppState>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    let via_proxy = if st.cfg.trusted_proxies.is_empty() {
        match peer.ip() {
            std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
            std::net::IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        }
    } else {
        st.cfg
            .trusted_proxies
            .iter()
            .any(|n| config::in_cidr(peer.ip(), *n))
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

pub const BUCKET_INTERACTIVE: u8 = 0;
pub const BUCKET_TOKEN: u8 = 1;
/// Password sign-ins on the token endpoint: the login page's budget, not the token budget.
pub const BUCKET_PASSWORD: u8 = 2;
/// Per target, not per IP: sign-in codes per phone number, reset mails per account.
pub const BUCKET_PHONE: u8 = 3;

/// Fixed one-minute window per (client IP, bucket). Some(seconds to wait) when over `limit`.
// ponytail: per-replica memory, so the effective limit is N x replicas; move to Redis/Postgres
// if exact cluster-wide limits matter.
pub fn over_limit(ip: &str, bucket: u8, limit: u32) -> Option<u64> {
    use std::collections::HashMap;
    use std::sync::Mutex;
    type Counts = HashMap<(String, u8), u32>;
    static WINDOW: Mutex<(u64, Option<Counts>)> = Mutex::new((0, None));
    if limit == 0 {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let minute = now / 60;
    let mut w = WINDOW.lock().unwrap_or_else(|e| e.into_inner());
    if w.0 != minute {
        *w = (minute, Some(HashMap::new()));
    }
    let n =
        w.1.get_or_insert_with(HashMap::new)
            .entry((ip.to_string(), bucket))
            .or_insert(0);
    *n += 1;
    (*n > limit).then_some(60 - now % 60)
}

pub fn too_many_requests(retry_after: u64) -> Response {
    let mut r = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({ "error": "rate_limited", "error_description": "Too many requests" })),
    )
        .into_response();
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
    // The middleware never reads the body, so hyper drops the connection after this response.
    // Say so: a proxy that reuses it anyway (Traefik did) turns the 429 into 500/502s.
    r.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    r
}

/// 429 + Retry-After when a client IP exceeds its bucket's per-minute budget.
async fn rate_limit(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let token = [
        "/protocol/openid-connect/token",
        "/protocol/openid-connect/token/introspect",
        "/protocol/openid-connect/revoke",
    ]
    .iter()
    .any(|s| path.ends_with(s));
    let interactive = (req.method() == Method::POST && path.contains("/login-actions/"))
        || path.ends_with("/username-available");
    let (bucket, limit) = match (token, interactive) {
        (true, _) => (BUCKET_TOKEN, st.cfg.rate_limit_token),
        (_, true) => (BUCKET_INTERACTIVE, st.cfg.rate_limit_interactive),
        _ => (0, 0),
    };
    let ip = req
        .headers()
        .get(oidc::CLIENT_IP)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if let Some(wait) = over_limit(ip, bucket, limit) {
        return too_many_requests(wait);
    }
    next.run(req).await
}

/// nosniff everywhere; HSTS when served over https (pages set their own CSP/XFO).
async fn security_headers(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if st.cfg.public_url.starts_with("https://") {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    r
}

/// CORS only for origins registered on a client of that realm, only where browsers call directly.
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
    let mut b = webauthn_rs::WebauthnBuilder::new(&rp_id, &origin)
        .with_context(|| {
            format!(
                "WEBAUTHN_RP_ID {rp_id} must be AUTH_PUBLIC_URL's host or a parent domain of it"
            )
        })?
        .rp_name("Lokoon");
    // The apps whose own forms create and use passkeys (WEBAUTHN_EXTRA_ORIGINS: the old name).
    for var in ["WEBAUTHN_ORIGINS", "WEBAUTHN_EXTRA_ORIGINS"] {
        for o in std::env::var(var)
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
        {
            if !o.is_empty() {
                b = b.append_allowed_origin(
                    &url::Url::parse(o).with_context(|| format!("{var}: {o}"))?,
                );
            }
        }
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
    pages::env(); // compile templates (and AUTH_THEME_DIR overrides) now, not on first request
    if !phone::ready(&cfg) {
        tracing::warn!("SMS_PROVIDERS is empty: phone sign-in, sign-up and texted codes are off");
    } else if cfg
        .sms_providers
        .iter()
        .all(|p| p.daily_limit == 0 && p.monthly_limit == 0)
    {
        tracing::info!(
            "no SMS provider has a daily or monthly limit: spend is capped only by rate limits"
        );
    }

    // Wait for Postgres (pod start order, failover) instead of exiting: a crash loop backs off up
    // to 5 min in Kubernetes, which would keep us down long after the database is back.
    let mut attempt = 1;
    let pool = loop {
        match PgPoolOptions::new()
            .max_connections(cfg.db_max_connections)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&cfg.database_url)
            .await
        {
            Ok(pool) => break pool,
            Err(e) if attempt < 30 => {
                tracing::warn!("Postgres not reachable yet (attempt {attempt}/30): {e}");
                attempt += 1;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => return Err(e).context("connecting to Postgres"),
        }
    };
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
    let keys = KeyRing::load(&mut tx, &cfg.secret_key, cfg.key_rotation_days)
        .await
        .context("loading signing keys")?;
    tx.commit().await?;

    tokio::spawn(purge_expired(pool.clone(), cfg.events_retention_days));

    let port = cfg.port;
    let state = Arc::new(AppState {
        webauthn: webauthn(&cfg)?,
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?,
        cfg,
        pool,
        keys: std::sync::RwLock::new(Arc::new(keys)),
    });
    tokio::spawn(reload_keys(state.clone()));
    tokio::spawn(events::dispatch(state.clone()));
    tokio::spawn(usernames::maintain(state.pool.clone()));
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
                let (sent, fallbacks, undelivered) = (
                    phone::SENT.load(Relaxed),
                    phone::FALLBACKS.load(Relaxed),
                    phone::UNDELIVERED.load(Relaxed),
                );
                (
                    [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
                    format!(
                        concat!(
                            "# HELP lokoon_auth_login_attempts_total Interactive login attempts by outcome.\n",
                            "# TYPE lokoon_auth_login_attempts_total counter\n",
                            "lokoon_auth_login_attempts_total{{outcome=\"success\"}} {}\n",
                            "lokoon_auth_login_attempts_total{{outcome=\"failure\"}} {}\n",
                            "# HELP lokoon_auth_sms_total Texted codes: sent, handed to the next provider, or undelivered.\n",
                            "# TYPE lokoon_auth_sms_total counter\n",
                            "lokoon_auth_sms_total{{outcome=\"sent\"}} {}\n",
                            "lokoon_auth_sms_total{{outcome=\"fallback\"}} {}\n",
                            "lokoon_auth_sms_total{{outcome=\"undelivered\"}} {}\n",
                        ),
                        ok, bad, sent, fallbacks, undelivered
                    ),
                )
            }),
        )
        .merge(oidc::router())
        .merge(flow::router())
        .merge(passkey::router())
        .merge(social::router())
        .merge(account::router())
        .merge(usernames::router())
        .merge(admin::router())
        .layer(middleware::from_fn_with_state(state.clone(), cors))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
        .layer(middleware::from_fn_with_state(state.clone(), client_ip))
        .layer(middleware::from_fn_with_state(state.clone(), security_headers))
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

/// Hourly (first run at start) delete of expired action tokens, refresh tokens and sessions. Safe on every
/// replica: plain DELETEs. A session is kept while a live refresh token (offline) still uses it.
async fn purge_expired(pool: sqlx::PgPool, retention_days: i64) {
    let events = format!(
        "DELETE FROM auth_events WHERE delivered_at IS NOT NULL AND created_at < now() - interval '{retention_days} days'"
    );
    let sql: [&str; 4] = [
        &events,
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
        for q in sql {
            match sqlx::query(q).execute(&pool).await {
                Ok(r) => n += r.rows_affected(),
                Err(e) => tracing::warn!("purge failed: {e}"),
            }
        }
        tracing::info!("purged {n} expired rows");
    }
}

/// Every minute: rotate if due (under the seeding lock), and pick up keys another replica made.
async fn reload_keys(st: Arc<AppState>) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.tick().await;
    loop {
        tick.tick().await;
        let res: Result<()> = async {
            let mut tx = st.pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(7243106)")
                .execute(&mut *tx)
                .await?;
            let mut kids = KeyRing::kids(&mut tx).await?;
            kids.sort();
            let mut have: Vec<String> = st.keys().public_der.keys().cloned().collect();
            have.sort();
            let due: bool = sqlx::query_scalar(
                "SELECT $1 > 0 AND NOT EXISTS (SELECT 1 FROM signing_keys WHERE active AND created_at >= now() - make_interval(days => $1::int))",
            )
            .bind(st.cfg.key_rotation_days)
            .fetch_one(&mut *tx)
            .await?;
            if due || kids != have {
                let keys = KeyRing::load(&mut tx, &st.cfg.secret_key, st.cfg.key_rotation_days).await?;
                tracing::info!("signing keys reloaded; active kid {}", keys.kid);
                *st.keys.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(keys);
            }
            tx.commit().await?;
            Ok(())
        }
        .await;
        if let Err(e) = res {
            tracing::warn!("key reload failed: {e}");
        }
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
