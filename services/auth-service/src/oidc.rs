//! OIDC/OAuth2 endpoints at OIDC paths under /realms/{realm}, plus shared plumbing.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::claims::{access_claims, grant_scopes, is_mfa, scope_claim, user_claims, AccessParams};
use crate::config::Config;
use crate::crypto::{at_hash, ct_eq, new_token, pkce_matches, sha256_hex, KeyRing};
use crate::pages::message;
use crate::store::{self, Client, Realm, Session, User};

pub const SESSION_COOKIE: &str = "LOKOON_SESSION";

pub struct AppState {
    pub cfg: Config,
    pub pool: PgPool,
    /// Swapped by `main::reload_keys` after a rotation (any replica).
    pub keys: std::sync::RwLock<Arc<KeyRing>>,
    pub webauthn: webauthn_rs::Webauthn,
    pub http: reqwest::Client,
}
impl AppState {
    pub fn keys(&self) -> Arc<KeyRing> {
        self.keys.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}
pub type St = State<Arc<AppState>>;
pub type Params = HashMap<String, String>;

// ---------- plumbing ----------

pub struct AppError(anyhow::Error);
impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(e: E) -> Self {
        AppError(e.into())
    }
}
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        // Pool exhaustion is overload, not a bug: 503 + Retry-After lets load balancers and
        // clients back off and retry (another replica may have capacity).
        if matches!(self.0.downcast_ref(), Some(sqlx::Error::PoolTimedOut)) {
            tracing::warn!("overloaded: database pool exhausted");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "1")],
                "Temporarily overloaded, retry shortly",
            )
                .into_response();
        }
        tracing::error!("internal error: {:#}", self.0);
        (StatusCode::INTERNAL_SERVER_ERROR, "Internal error").into_response()
    }
}

#[cfg(test)]
#[test]
fn pool_exhaustion_is_503() {
    let r = AppError::from(sqlx::Error::PoolTimedOut).into_response();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.headers()[header::RETRY_AFTER], "1");
    let r = AppError::from(anyhow::anyhow!("boom")).into_response();
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
}
pub type R = Result<Response, AppError>;

pub fn no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

pub fn oauth_error(error: &str, description: &str, status: StatusCode) -> Response {
    no_store(
        (
            status,
            Json(json!({ "error": error, "error_description": description })),
        )
            .into_response(),
    )
}

/// Relative and http(s) locations: a plain redirect. App schemes (`lokoon://…`, `com.example:/…`):
/// an interstitial that navigates with a `Refresh` header and offers a button, because Custom Tabs,
/// WebViews and some browsers drop a server redirect to an external protocol that doesn't follow a
/// fresh user gesture (typically after an OTP or passkey step), leaving the user stuck.
pub fn redirect(status: StatusCode, location: &str) -> Response {
    if app_scheme(location) {
        return crate::pages::app_redirect(location);
    }
    (status, [(header::LOCATION, location.to_string())]).into_response()
}

const UNSAFE_SCHEMES: [&str; 4] = ["javascript", "data", "vbscript", "file"];

fn app_scheme(uri: &str) -> bool {
    url::Url::parse(uri).is_ok_and(|u| {
        !matches!(u.scheme(), "http" | "https") && !UNSAFE_SCHEMES.contains(&u.scheme())
    })
}

/// RFC 8252 §7.3: a loopback redirect registered without a port matches any port, because native
/// apps bind an ephemeral one. Returns `uri` with the port removed when that rule applies.
fn loopback_any_port(uri: &str, pattern: &str) -> Option<String> {
    let (u, p) = (url::Url::parse(uri).ok()?, url::Url::parse(pattern).ok()?);
    let loopback = |h: Option<&str>| matches!(h, Some("127.0.0.1" | "[::1]" | "localhost"));
    if u.scheme() != "http" || p.scheme() != "http" || !loopback(u.host_str()) || p.port().is_some()
    {
        return None;
    }
    let mut u = u;
    u.set_port(None).ok()?;
    Some(u.to_string())
}

pub fn with_params(uri: &str, params: &[(&str, Option<&str>)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        if let Some(v) = v {
            ser.append_pair(k, v);
        }
    }
    format!(
        "{uri}{}{}",
        if uri.contains('?') { '&' } else { '?' },
        ser.finish()
    )
}

pub fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "Realm does not exist" })),
    )
        .into_response()
}

pub fn p<'a>(params: &'a Params, key: &str) -> &'a str {
    params.get(key).map(String::as_str).unwrap_or("")
}

/// Exact match, or a trailing '*' prefix match. Fragments are never allowed.
pub fn uri_allowed(uri: &str, patterns: &[String]) -> bool {
    let scheme = uri.split(':').next().unwrap_or("").to_ascii_lowercase();
    !uri.is_empty()
        && !uri.contains('#')
        && !UNSAFE_SCHEMES.contains(&scheme.as_str())
        && patterns.iter().any(|p| {
            let matches = |uri: &str| {
                uri == p
                    || (p.ends_with('*') && uri.starts_with(&p[..p.len() - 1]))
                    // "https://app/*" also matches the bare "https://app".
                    || p.strip_suffix("/*") == Some(uri)
            };
            matches(uri) || loopback_any_port(uri, p).is_some_and(|u| matches(&u))
        })
}

pub fn cookie(
    cfg: &Config,
    realm: &str,
    name: &'static str,
    value: String,
    max_age: Option<i64>,
) -> Cookie<'static> {
    let mut c = Cookie::build((name, value))
        .http_only(true)
        .secure(cfg.secure_cookies())
        .same_site(SameSite::Lax)
        .path(cfg.cookie_path(realm));
    if let Some(secs) = max_age {
        c = c.max_age(time::Duration::seconds(secs));
    }
    c.build()
}

pub fn removal(cfg: &Config, realm: &str, name: &'static str) -> Cookie<'static> {
    Cookie::build(name).path(cfg.cookie_path(realm)).build()
}

pub async fn load_realm(st: &AppState, name: &str) -> anyhow::Result<Option<Realm>> {
    let mut conn = st.pool.acquire().await?;
    store::get_realm(&mut conn, name).await
}

/// Whether an enabled realm exists, cached 30 s per replica: JWKS and discovery are the hottest
/// public endpoints and must not cost a DB round trip each (a disabled realm's JWKS 404s within 30 s).
type RealmCache = std::sync::Mutex<Option<HashMap<String, (std::time::Instant, bool)>>>;
static REALM_CACHE: RealmCache = std::sync::Mutex::new(None);

/// Drop a realm from this replica's cache (Admin API changed it; other replicas follow within 30 s).
pub fn forget_realm(name: &str) {
    if let Some(c) = REALM_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        c.remove(name);
    }
}

pub async fn realm_exists(st: &AppState, name: &str) -> anyhow::Result<bool> {
    use std::time::{Duration as StdDuration, Instant};
    const CACHE: &RealmCache = &REALM_CACHE;
    if let Some(&(at, ok)) = CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new)
        .get(name)
    {
        if at.elapsed() < StdDuration::from_secs(30) {
            return Ok(ok);
        }
    }
    let ok = load_realm(st, name).await?.is_some();
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let c = c.get_or_insert_with(HashMap::new);
    if c.len() > 10_000 {
        c.clear(); // unknown-realm probes can't grow it without bound
    }
    c.insert(name.to_string(), (Instant::now(), ok));
    Ok(ok)
}

pub async fn touch_session(conn: &mut PgConnection, id: Uuid) -> anyhow::Result<()> {
    sqlx::query("UPDATE sessions SET last_seen = now() WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

pub fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() > 7 && v[..7].eq_ignore_ascii_case("bearer "))
        .map(|v| v[7..].trim().to_string())
}

/// Login outcome counters for `/metrics` (password and second-factor failures; completed logins).
pub static LOGIN_SUCCESS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static LOGIN_FAILURE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn count(c: &std::sync::atomic::AtomicU64) {
    c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Internal header set by the `client_ip` middleware in main.rs (never trusted from the client).
pub const CLIENT_IP: &str = "x-lokoon-client-ip";

pub fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get(CLIENT_IP)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

async fn authenticate_client(
    conn: &mut PgConnection,
    realm: &str,
    headers: &HeaderMap,
    form: &Params,
) -> anyhow::Result<Result<Client, Response>> {
    let invalid = || {
        oauth_error(
            "invalid_client",
            "Invalid client credentials",
            StatusCode::UNAUTHORIZED,
        )
    };
    let mut client_id = form.get("client_id").cloned();
    let mut secret = form.get("client_secret").cloned();
    if let Some(basic) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() > 6 && v[..6].eq_ignore_ascii_case("basic "))
    {
        let decoded = STANDARD
            .decode(basic[6..].trim())
            .ok()
            .and_then(|b| String::from_utf8(b).ok());
        let Some((id, sec)) = decoded.as_deref().and_then(|d| d.split_once(':')) else {
            return Ok(Err(invalid()));
        };
        client_id = Some(percent_decode_str(id).decode_utf8_lossy().into_owned());
        secret = Some(percent_decode_str(sec).decode_utf8_lossy().into_owned());
    }
    let Some(client) = store::get_client(conn, realm, client_id.as_deref().unwrap_or(""))
        .await?
        .filter(|c| c.enabled)
    else {
        return Ok(Err(invalid()));
    };
    if !client.public {
        let ok = match (&secret, &client.secret_hash) {
            (Some(s), Some(h)) if !s.is_empty() => ct_eq(&sha256_hex(s), h),
            _ => false,
        };
        if !ok {
            return Ok(Err(invalid()));
        }
    }
    Ok(Ok(client))
}

/// The OAuth request a login flow will answer.
pub struct CodeRequest<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub state: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub code_challenge: Option<&'a str>,
    pub scope: &'a str,
}

/// Stores a one-time code and returns the client redirect URL carrying it.
pub async fn issue_code(
    conn: &mut PgConnection,
    cfg: &Config,
    sess: &Session,
    r: &CodeRequest<'_>,
) -> anyhow::Result<String> {
    let code = new_token();
    sqlx::query(
        "INSERT INTO auth_codes (code_hash, client_id, redirect_uri, user_id, session_id, nonce,
            code_challenge, scope, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(sha256_hex(&code))
    .bind(r.client_id)
    .bind(r.redirect_uri)
    .bind(sess.user_id)
    .bind(sess.id)
    .bind(r.nonce)
    .bind(r.code_challenge)
    .bind(r.scope)
    .bind(Utc::now() + Duration::seconds(cfg.auth_code_ttl))
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE sessions SET last_seen = now(),
           clients = CASE WHEN $2 = ANY(clients) THEN clients ELSE array_append(clients, $2) END
         WHERE id = $1",
    )
    .bind(sess.id)
    .bind(r.client_id)
    .execute(conn)
    .await?;
    let sid = sess.id.to_string();
    let iss = cfg.issuer(&sess.realm);
    Ok(with_params(
        r.redirect_uri,
        &[
            ("code", Some(&code)),
            ("state", r.state),
            ("session_state", Some(&sid)),
            ("iss", Some(&iss)),
        ],
    ))
}

/// Creates a browser session, or upgrades the current one for the same user (step-up).
pub async fn open_session(
    st: &AppState,
    conn: &mut PgConnection,
    jar: CookieJar,
    headers: &HeaderMap,
    user: &User,
    amr: &[String],
    remember: bool,
) -> anyhow::Result<(CookieJar, Session)> {
    let realm = user.realm.as_str();
    let mfa = is_mfa(amr);
    if let Some(c) = jar.get(SESSION_COOKIE) {
        let current = store::session_by_cookie(conn, realm, c.value()).await?;
        if let Some((s, _)) = store::active_session(conn, &st.cfg, current).await? {
            if s.user_id == user.id {
                let s: Session = sqlx::query_as(
                    "UPDATE sessions SET amr = ARRAY(SELECT DISTINCT unnest(amr || $2::text[])),
                       auth_time = now(), last_seen = now(),
                       mfa_time = CASE WHEN $3 THEN now() ELSE mfa_time END
                     WHERE id = $1 RETURNING *",
                )
                .bind(s.id)
                .bind(amr)
                .bind(mfa)
                .fetch_one(&mut *conn)
                .await?;
                return Ok((jar, s));
            }
            store::revoke_session(conn, s.id).await?;
        }
    }
    let token = new_token();
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let s: Session = sqlx::query_as(
        "INSERT INTO sessions (id, realm, token_hash, user_id, amr, mfa_time, expires_at, ip, user_agent)
         VALUES ($1,$2,$3,$4,$5, CASE WHEN $6 THEN now() END, $7,$8,$9) RETURNING *",
    )
    .bind(Uuid::new_v4()).bind(realm).bind(sha256_hex(&token)).bind(user.id).bind(amr).bind(mfa)
    .bind(Utc::now() + Duration::seconds(st.cfg.sso_max_ttl))
    .bind(client_ip(headers))
    .bind(ua.chars().take(512).collect::<String>())
    .fetch_one(&mut *conn)
    .await?;
    let jar = jar.add(cookie(
        &st.cfg,
        realm,
        SESSION_COOKIE,
        token,
        remember.then_some(st.cfg.sso_max_ttl),
    ));
    Ok((jar, s))
}

// ---------- discovery & keys ----------

async fn discovery(State(st): St, Path(realm): Path<String>) -> R {
    if !realm_exists(&st, &realm).await? {
        return Ok(not_found());
    }
    let iss = st.cfg.issuer(&realm);
    let base = format!("{iss}/protocol/openid-connect");
    Ok(Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{base}/auth"),
        "token_endpoint": format!("{base}/token"),
        "userinfo_endpoint": format!("{base}/userinfo"),
        "end_session_endpoint": format!("{base}/logout"),
        "revocation_endpoint": format!("{base}/revoke"),
        "introspection_endpoint": format!("{base}/token/introspect"),
        "introspection_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "jwks_uri": format!("{base}/certs"),
        "registration_endpoint": format!("{base}/registrations"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials", "password"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "email", "phone", "offline_access"],
        "acr_values_supported": ["1", "2", "mfa"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "acr", "amr", "sid", "mfa_at",
            "preferred_username", "name", "given_name", "family_name", "email", "email_verified"],
        "authorization_response_iss_parameter_supported": true,
        "backchannel_logout_supported": false,
    }))
    .into_response())
}

async fn certs(State(st): St, Path(realm): Path<String>) -> R {
    if !realm_exists(&st, &realm).await? {
        return Ok(not_found());
    }
    Ok((
        [(header::CACHE_CONTROL, "public, max-age=300")],
        Json(st.keys().jwks.clone()),
    )
        .into_response())
}

// ---------- token endpoint ----------

struct Issue<'a> {
    client: &'a Client,
    user: &'a User,
    scopes: Vec<String>,
    session: Option<&'a Session>,
    nonce: Option<String>,
    family: Option<Uuid>,
    offline: bool,
}

async fn token_response(st: &AppState, conn: &mut PgConnection, i: Issue<'_>) -> R {
    let issuer = st.cfg.issuer(&i.client.realm);
    let claims = access_claims(
        conn,
        AccessParams {
            issuer: &issuer,
            ttl: crate::claims::access_ttl(i.client, st.cfg.access_token_ttl),
            user: i.user,
            client: i.client,
            scopes: &i.scopes,
            session: i.session,
        },
    )
    .await?;
    let access = st.keys().sign(&Value::Object(claims.clone()))?;
    let mut body = json!({
        "access_token": access, "expires_in": crate::claims::access_ttl(i.client, st.cfg.access_token_ttl), "token_type": "Bearer",
        "not-before-policy": 0, "scope": scope_claim(&i.scopes),
    });
    if let Some(sess) = i.session {
        let now = Utc::now();
        let expires = if i.offline {
            now + Duration::seconds(st.cfg.offline_idle_ttl)
        } else {
            (now + Duration::seconds(st.cfg.sso_idle_ttl)).min(sess.expires_at)
        };
        let refresh = new_token();
        sqlx::query(
            "INSERT INTO refresh_tokens (token_hash, family_id, client_id, user_id, session_id, scope,
                nonce, offline, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        )
        .bind(sha256_hex(&refresh)).bind(i.family.unwrap_or_else(Uuid::new_v4))
        .bind(&i.client.client_id).bind(i.user.id).bind(sess.id).bind(i.scopes.join(" "))
        .bind(&i.nonce).bind(i.offline).bind(expires)
        .execute(&mut *conn).await?;
        body["refresh_token"] = json!(refresh);
        body["refresh_expires_in"] = json!(if i.offline {
            0
        } else {
            (expires - now).num_seconds()
        });
        body["session_state"] = json!(sess.id.to_string());
        if i.scopes.iter().any(|s| s == "openid") {
            let mut id = user_claims(conn, i.user, &i.scopes, i.client).await?;
            id.remove("allowed-origins");
            for k in [
                "iss",
                "iat",
                "exp",
                "sid",
                "auth_time",
                "acr",
                "amr",
                "mfa_at",
            ] {
                if let Some(v) = claims.get(k) {
                    id.insert(k.into(), v.clone());
                }
            }
            id.insert("aud".into(), json!(i.client.client_id));
            id.insert("azp".into(), json!(i.client.client_id));
            id.insert("typ".into(), json!("ID"));
            id.insert("jti".into(), json!(new_token()));
            id.insert("at_hash".into(), json!(at_hash(&access)));
            if let Some(n) = &i.nonce {
                id.insert("nonce".into(), json!(n));
            }
            body["id_token"] = json!(st.keys().sign(&Value::Object(id))?);
        }
    }
    Ok(no_store(Json(body).into_response()))
}

/// Theft response (code replay, refresh-token reuse): end the whole session, not only its refresh
/// tokens. The `iam.session.revoked` event makes every service reject the session's access tokens
/// within about a second instead of honouring them until they expire.
async fn revoke_session(conn: &mut PgConnection, session: Uuid) -> anyhow::Result<()> {
    sqlx::query("UPDATE refresh_tokens SET revoked = TRUE WHERE session_id = $1")
        .bind(session)
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE sessions SET revoked = TRUE WHERE id = $1 AND NOT revoked")
        .bind(session)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn revoke_family(conn: &mut PgConnection, family: Uuid) -> anyhow::Result<()> {
    sqlx::query("UPDATE refresh_tokens SET revoked = TRUE WHERE family_id = $1")
        .bind(family)
        .execute(conn)
        .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct CodeRow {
    client_id: String,
    redirect_uri: String,
    session_id: Uuid,
    nonce: Option<String>,
    code_challenge: Option<String>,
    scope: String,
    expires_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct RefreshRow {
    family_id: Uuid,
    client_id: String,
    user_id: Uuid,
    session_id: Uuid,
    scope: String,
    nonce: Option<String>,
    offline: bool,
    expires_at: DateTime<Utc>,
    revoked: bool,
}

async fn token(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Form(f): Form<Params>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    if store::get_realm(&mut conn, &realm).await?.is_none() {
        return Ok(not_found());
    }
    let client = match authenticate_client(&mut conn, &realm, &headers, &f).await? {
        Ok(c) => c,
        Err(resp) => {
            let id = p(&f, "client_id");
            if !id.is_empty() {
                crate::events::record(
                    &mut conn,
                    &realm,
                    crate::events::CLIENT_LOGIN_FAILED,
                    None,
                    Some(id),
                    &client_ip(&headers),
                    json!({ "grant_type": p(&f, "grant_type") }),
                )
                .await?;
            }
            return Ok(resp);
        }
    };
    let bad = |d: &str| Ok(oauth_error("invalid_grant", d, StatusCode::BAD_REQUEST));
    let now = Utc::now();

    match p(&f, "grant_type") {
        "authorization_code" => {
            let hash = sha256_hex(p(&f, "code"));
            let code: Option<CodeRow> =
                sqlx::query_as("SELECT * FROM auth_codes WHERE code_hash = $1")
                    .bind(&hash)
                    .fetch_optional(&mut *conn)
                    .await?;
            let Some(code) = code.filter(|c| c.client_id == client.client_id && c.expires_at > now)
            else {
                return bad("Code not valid");
            };
            let claimed =
                sqlx::query("UPDATE auth_codes SET used = TRUE WHERE code_hash = $1 AND NOT used")
                    .bind(&hash)
                    .execute(&mut *conn)
                    .await?;
            if claimed.rows_affected() != 1 {
                // Replay: kill everything issued from this login.
                revoke_session(&mut conn, code.session_id).await?;
                return bad("Code already used");
            }
            if p(&f, "redirect_uri") != code.redirect_uri {
                return bad("Incorrect redirect_uri");
            }
            match &code.code_challenge {
                Some(ch) if !pkce_matches(p(&f, "code_verifier"), ch) => {
                    return bad("PKCE verification failed");
                }
                // PKCE downgrade (RFC 9700 §2.1.1): a verifier for a code issued without a challenge.
                None if !p(&f, "code_verifier").is_empty() => {
                    return bad("code_verifier sent for a code issued without PKCE");
                }
                _ => {}
            }
            let sess = store::get_session(&mut conn, code.session_id)
                .await?
                .filter(|s| s.realm == realm);
            let Some((sess, user)) = store::active_session(&mut conn, &st.cfg, sess).await? else {
                return bad("Session not active");
            };
            let scopes = grant_scopes(&client, &code.scope);
            let offline = scopes.iter().any(|s| s == "offline_access");
            token_response(
                &st,
                &mut conn,
                Issue {
                    client: &client,
                    user: &user,
                    scopes,
                    session: Some(&sess),
                    nonce: code.nonce,
                    family: None,
                    offline,
                },
            )
            .await
        }
        "refresh_token" => {
            let hash = sha256_hex(p(&f, "refresh_token"));
            let rt: Option<RefreshRow> =
                sqlx::query_as("SELECT * FROM refresh_tokens WHERE token_hash = $1")
                    .bind(&hash)
                    .fetch_optional(&mut *conn)
                    .await?;
            let Some(rt) = rt.filter(|r| r.client_id == client.client_id) else {
                return bad("Invalid refresh token");
            };
            if rt.revoked || rt.expires_at < now {
                return bad("Refresh token expired or revoked");
            }
            let claimed = sqlx::query(
                "UPDATE refresh_tokens SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL")
                .bind(&hash).execute(&mut *conn).await?;
            if claimed.rows_affected() != 1 {
                // Reuse of a rotated token: assume theft.
                revoke_family(&mut conn, rt.family_id).await?;
                revoke_session(&mut conn, rt.session_id).await?;
                crate::events::token_reuse(
                    &mut conn,
                    &realm,
                    rt.user_id,
                    &client.client_id,
                    &client_ip(&headers),
                )
                .await?;
                return bad("Refresh token already used");
            }
            let sess = store::get_session(&mut conn, rt.session_id)
                .await?
                .filter(|s| s.realm == realm);
            let (sess, user) = if rt.offline {
                let user = store::get_user(&mut conn, &realm, rt.user_id)
                    .await?
                    .filter(|u| u.enabled);
                match (sess, user) {
                    (Some(s), Some(u)) => (s, u),
                    _ => return bad("User disabled"),
                }
            } else {
                let Some(found) = store::active_session(&mut conn, &st.cfg, sess).await? else {
                    return bad("Session not active");
                };
                touch_session(&mut conn, rt.session_id).await?;
                found
            };
            token_response(
                &st,
                &mut conn,
                Issue {
                    client: &client,
                    user: &user,
                    scopes: rt.scope.split(' ').map(String::from).collect(),
                    session: Some(&sess),
                    nonce: rt.nonce,
                    family: Some(rt.family_id),
                    offline: rt.offline,
                },
            )
            .await
        }
        "client_credentials" => {
            if client.public || !client.service_accounts {
                return Ok(oauth_error(
                    "unauthorized_client",
                    "Client not enabled to retrieve service account",
                    StatusCode::BAD_REQUEST,
                ));
            }
            let user: Option<User> = sqlx::query_as(
                "SELECT * FROM users WHERE realm = $1 AND service_account_client_id = $2",
            )
            .bind(&realm)
            .bind(&client.client_id)
            .fetch_optional(&mut *conn)
            .await?;
            let Some(user) = user.filter(|u| u.enabled) else {
                return Ok(oauth_error(
                    "invalid_client",
                    "Service account disabled",
                    StatusCode::UNAUTHORIZED,
                ));
            };
            crate::events::record(
                &mut conn,
                &realm,
                crate::events::CLIENT_LOGIN,
                Some(user.id),
                Some(&client.client_id),
                &client_ip(&headers),
                json!({}),
            )
            .await?;
            let scopes = grant_scopes(&client, p(&f, "scope"));
            token_response(
                &st,
                &mut conn,
                Issue {
                    client: &client,
                    user: &user,
                    scopes,
                    session: None,
                    nonce: None,
                    family: None,
                    offline: false,
                },
            )
            .await
        }
        // The app's own sign-in form; interactive (standard-flow) clients only.
        "password" => {
            if !client.standard_flow {
                return Ok(oauth_error(
                    "unauthorized_client",
                    "Client not enabled for password sign-in",
                    StatusCode::BAD_REQUEST,
                ));
            }
            let ip = client_ip(&headers);
            let limit = st.cfg.rate_limit_interactive;
            if let Some(wait) = crate::over_limit(&ip, crate::BUCKET_PASSWORD, limit) {
                return Ok(crate::too_many_requests(wait));
            }
            let Some(realm_row) = store::get_realm(&mut conn, &realm).await? else {
                return Ok(not_found());
            };
            let (user, amr) = match crate::flow::password_login(
                &st,
                &mut conn,
                &realm_row,
                &client.client_id,
                &headers,
                &f,
            )
            .await?
            {
                Ok(ok) => ok,
                Err(resp) => return Ok(resp),
            };
            let (_, sess) = open_session(
                &st,
                &mut conn,
                CookieJar::new(),
                &headers,
                &user,
                &amr,
                false,
            )
            .await?;
            sqlx::query("UPDATE sessions SET clients = array_append(clients, $2) WHERE id = $1")
                .bind(sess.id)
                .bind(&client.client_id)
                .execute(&mut *conn)
                .await?;
            let scopes = grant_scopes(&client, p(&f, "scope"));
            let offline = scopes.iter().any(|s| s == "offline_access");
            token_response(
                &st,
                &mut conn,
                Issue {
                    client: &client,
                    user: &user,
                    scopes,
                    session: Some(&sess),
                    nonce: None,
                    family: None,
                    offline,
                },
            )
            .await
        }
        other => Ok(oauth_error(
            "unsupported_grant_type",
            &format!("Unsupported grant_type: {other}"),
            StatusCode::BAD_REQUEST,
        )),
    }
}

// ---------- userinfo, logout, revoke ----------

/// Validates a bearer access token issued by `realm` and returns (claims, user).
pub async fn bearer_user(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &str,
    headers: &HeaderMap,
) -> anyhow::Result<Option<(Value, User)>> {
    match bearer(headers) {
        Some(t) => token_user(st, conn, realm, &t).await,
        None => Ok(None),
    }
}

/// A live access token: valid signature/exp, enabled user, session not revoked.
async fn token_user(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &str,
    token: &str,
) -> anyhow::Result<Option<(Value, User)>> {
    let Some(claims) = st.keys().verify(token, &st.cfg.issuer(realm), true) else {
        return Ok(None);
    };
    if claims["typ"] != "Bearer" {
        return Ok(None);
    }
    let Some(id) = claims["sub"].as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
        return Ok(None);
    };
    let Some(user) = store::get_user(conn, realm, id)
        .await?
        .filter(|u| u.enabled)
    else {
        return Ok(None);
    };
    if let Some(sid) = claims["sid"].as_str().and_then(|s| Uuid::parse_str(s).ok()) {
        let sess = store::get_session(conn, sid).await?;
        if store::active_session(conn, &st.cfg, sess).await?.is_none() {
            return Ok(None);
        }
    }
    Ok(Some((claims, user)))
}

pub fn invalid_token() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, r#"Bearer error="invalid_token""#)],
        Json(json!({ "error": "invalid_token" })),
    )
        .into_response()
}

async fn userinfo(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let Some((claims, user)) = bearer_user(&st, &mut conn, &realm, &headers).await? else {
        return Ok(invalid_token());
    };
    let Some(client) =
        store::get_client(&mut conn, &realm, claims["azp"].as_str().unwrap_or("")).await?
    else {
        return Ok(invalid_token());
    };
    let mut scopes = client.default_scopes.clone();
    scopes.extend(
        claims["scope"]
            .as_str()
            .unwrap_or("")
            .split_whitespace()
            .map(String::from),
    );
    let mut out = user_claims(&mut conn, &user, &scopes, &client).await?;
    out.remove("allowed-origins");
    Ok(no_store(Json(Value::Object(out)).into_response()))
}

async fn logout_impl(st: &AppState, realm: &str, jar: CookieJar, params: Params) -> R {
    let mut conn = st.pool.acquire().await?;
    if store::get_realm(&mut conn, realm).await?.is_none() {
        return Ok(not_found());
    }
    let redirect_to = params
        .get("post_logout_redirect_uri")
        .filter(|s| !s.is_empty());
    let mut client_id = params.get("client_id").cloned();
    let mut hint_sid = None;
    if let Some(hint) = params.get("id_token_hint").filter(|s| !s.is_empty()) {
        let Some(claims) = st.keys().verify(hint, &st.cfg.issuer(realm), false) else {
            return Ok(message(
                "We are sorry...",
                "Invalid parameter: id_token_hint",
                StatusCode::BAD_REQUEST,
            ));
        };
        client_id = client_id.or_else(|| claims["azp"].as_str().map(String::from));
        hint_sid = claims["sid"].as_str().and_then(|s| Uuid::parse_str(s).ok());
    }
    if let Some(uri) = redirect_to {
        let client =
            store::get_client(&mut conn, realm, client_id.as_deref().unwrap_or("")).await?;
        if !client.is_some_and(|c| uri_allowed(uri, &c.post_logout_uris)) {
            return Ok(message(
                "We are sorry...",
                "Invalid redirect uri",
                StatusCode::BAD_REQUEST,
            ));
        }
    }
    let mut sess = None;
    if let Some(c) = jar.get(SESSION_COOKIE) {
        sess = store::session_by_cookie(&mut conn, realm, c.value()).await?;
    }
    if sess.is_none() {
        if let Some(sid) = hint_sid {
            sess = store::get_session(&mut conn, sid)
                .await?
                .filter(|s| s.realm == realm);
        }
    }
    if let Some(s) = sess {
        store::revoke_session(&mut conn, s.id).await?;
    }
    let resp = match redirect_to {
        Some(uri) => redirect(
            StatusCode::FOUND,
            &with_params(uri, &[("state", params.get("state").map(String::as_str))]),
        ),
        None => message(
            "You are logged out",
            "You can close this window.",
            StatusCode::OK,
        ),
    };
    Ok((jar.remove(removal(&st.cfg, realm, SESSION_COOKIE)), resp).into_response())
}

async fn logout_get(
    State(st): St,
    Path(realm): Path<String>,
    jar: CookieJar,
    Query(q): Query<Params>,
) -> R {
    logout_impl(&st, &realm, jar, q).await
}

async fn logout_post(
    State(st): St,
    Path(realm): Path<String>,
    jar: CookieJar,
    Query(mut q): Query<Params>,
    Form(f): Form<Params>,
) -> R {
    q.extend(f);
    logout_impl(&st, &realm, jar, q).await
}

async fn revoke(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Form(f): Form<Params>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let client = match authenticate_client(&mut conn, &realm, &headers, &f).await? {
        Ok(c) => c,
        Err(resp) => return Ok(resp),
    };
    let rt: Option<(Uuid, String)> =
        sqlx::query_as("SELECT family_id, client_id FROM refresh_tokens WHERE token_hash = $1")
            .bind(sha256_hex(p(&f, "token")))
            .fetch_optional(&mut *conn)
            .await?;
    if let Some((family, owner)) = rt {
        if owner == client.client_id {
            revoke_family(&mut conn, family).await?;
        }
    }
    // Access tokens are short-lived JWTs; RFC 7009 says respond 200 either way.
    Ok(no_store(StatusCode::OK.into_response()))
}

/// RFC 7662. Confidential clients only; refresh tokens are visible only to the client they
/// were issued to. Unlike local JWT validation this sees logouts and disabled users at once.
async fn introspect(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Form(f): Form<Params>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let client = match authenticate_client(&mut conn, &realm, &headers, &f).await? {
        Ok(c) if !c.public => c,
        Ok(_) => {
            return Ok(oauth_error(
                "invalid_client",
                "Public clients cannot introspect",
                StatusCode::UNAUTHORIZED,
            ))
        }
        Err(resp) => return Ok(resp),
    };
    let token = p(&f, "token");
    let inactive = || Ok(no_store(Json(json!({ "active": false })).into_response()));
    if p(&f, "token_type_hint") != "refresh_token" {
        if let Some((mut claims, _)) = token_user(&st, &mut conn, &realm, token).await? {
            claims["active"] = json!(true);
            claims["client_id"] = claims["azp"].clone();
            claims["token_type"] = json!("Bearer");
            claims["username"] = claims["preferred_username"].clone();
            return Ok(no_store(Json(claims).into_response()));
        }
    }
    let rt: Option<RefreshRow> =
        sqlx::query_as("SELECT * FROM refresh_tokens WHERE token_hash = $1 AND used_at IS NULL")
            .bind(sha256_hex(token))
            .fetch_optional(&mut *conn)
            .await?;
    match rt.filter(|r| r.client_id == client.client_id && !r.revoked && r.expires_at > Utc::now())
    {
        Some(r) => Ok(no_store(
            Json(json!({
                "active": true, "client_id": r.client_id, "sub": r.user_id.to_string(),
                "scope": r.scope, "exp": r.expires_at.timestamp(), "sid": r.session_id.to_string(),
                "token_type": if r.offline { "Offline" } else { "Refresh" },
                "iss": st.cfg.issuer(&realm),
            }))
            .into_response(),
        )),
        None => inactive(),
    }
}

pub fn router() -> Router<Arc<AppState>> {
    let oidc = "/realms/{realm}/protocol/openid-connect";
    Router::new()
        .route(
            "/realms/{realm}/.well-known/openid-configuration",
            get(discovery),
        )
        .route(&format!("{oidc}/certs"), get(certs))
        .route(&format!("{oidc}/token"), post(token))
        .route(&format!("{oidc}/userinfo"), get(userinfo).post(userinfo))
        .route(&format!("{oidc}/logout"), get(logout_get).post(logout_post))
        .route(&format!("{oidc}/revoke"), post(revoke))
        .route(&format!("{oidc}/token/introspect"), post(introspect))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_and_exact_matching() {
        let pats = vec![
            "http://localhost:3101/*".to_string(),
            "lokoon://auth/logout".to_string(),
        ];
        assert!(uri_allowed("http://localhost:3101/bye", &pats));
        assert!(uri_allowed("http://localhost:3101", &pats));
        assert!(!uri_allowed("http://localhost:31010", &pats));
        assert!(!uri_allowed("http://localhost:3101.evil.com/", &pats));
        assert!(!uri_allowed("lokoon://auth/logout2", &pats));
        assert!(!uri_allowed("http://localhost:3101/x#frag", &pats));
        assert!(!uri_allowed("", &pats));
    }

    #[test]
    fn native_app_redirects() {
        let pats = vec![
            "http://127.0.0.1/callback".to_string(),
            "http://localhost:3101/cb".to_string(),
            "javascript:*".to_string(),
        ];
        // RFC 8252: any port for a loopback pattern registered without one...
        assert!(uri_allowed("http://127.0.0.1:53123/callback", &pats));
        assert!(uri_allowed("http://127.0.0.1/callback", &pats));
        assert!(!uri_allowed("http://127.0.0.1:53123/other", &pats));
        assert!(!uri_allowed("https://127.0.0.1:53123/callback", &pats));
        assert!(!uri_allowed("http://127.0.0.2:53123/callback", &pats));
        // ...but a registered port stays exact.
        assert!(!uri_allowed("http://localhost:9999/cb", &pats));
        // Script schemes are refused even if someone registered them.
        assert!(!uri_allowed("javascript:alert(1)", &pats));
        assert!(app_scheme("lokoon://auth/callback?code=x"));
        assert!(app_scheme("com.lokoon.app:/oauth2redirect"));
        assert!(!app_scheme("https://app.example/cb"));
        assert!(!app_scheme("/realms/lokoon/account"));
        assert!(!app_scheme("javascript:alert(1)"));
    }

    #[test]
    fn params_appended() {
        assert_eq!(
            with_params(
                "https://a/cb?x=1",
                &[("code", Some("a b")), ("state", None)]
            ),
            "https://a/cb?x=1&code=a+b"
        );
    }
}
