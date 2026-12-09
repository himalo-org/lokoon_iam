//! OIDC Admin REST subset at /admin/realms/... — what iam-management-api, the
//! migration engine and the ops scripts call.
//!
//! Permissions follow auth-service: realm-management client roles in the target realm, or the realm role
//! `admin` in `master` (platform admin: every realm, realm creation).

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};
use sqlx::{PgConnection, Postgres, QueryBuilder};
use uuid::Uuid;

use crate::broker::{get_idp, idp_rep, upsert_idp, Idp};
use crate::catalog::{ensure_realm, ensure_service_account, BASE, MASTER, REALM_MGMT};
use crate::crypto::{self, new_token, sha256_hex};
use crate::flow::{send_actions_email, send_verify_email, ACTIONS};
use crate::oidc::{bearer, p, uri_allowed, AppState, Params, St, R};
use crate::store::{self, Client, Realm, User};

// ---------- auth ----------

pub struct Caller {
    all: bool,
    perms: HashSet<String>,
}

impl Caller {
    fn can(&self, perm: &str) -> bool {
        self.all || self.perms.contains(perm)
    }
}

fn err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "errorMessage": msg, "error": msg }))).into_response()
}
fn forbidden() -> Response {
    err(StatusCode::FORBIDDEN, "HTTP 403 Forbidden")
}
fn not_found(what: &str) -> Response {
    err(StatusCode::NOT_FOUND, &format!("{what} not found"))
}
fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}
fn created(st: &AppState, path: &str) -> Response {
    (
        StatusCode::CREATED,
        [(
            header::LOCATION,
            format!("{}/admin/realms/{path}", st.cfg.public_url),
        )],
    )
        .into_response()
}

/// Realm name from the token's `iss` (unverified; the signature check that follows uses it).
fn token_realm(st: &AppState, token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    let iss = claims["iss"].as_str()?;
    iss.strip_prefix(&format!("{}/realms/", st.cfg.public_url))
        .map(String::from)
}

async fn caller(
    st: &AppState,
    conn: &mut PgConnection,
    headers: &HeaderMap,
    target: &str,
) -> anyhow::Result<Result<Caller, Response>> {
    let unauthorized = || err(StatusCode::UNAUTHORIZED, "HTTP 401 Unauthorized");
    let Some(token) = bearer(headers) else {
        return Ok(Err(unauthorized()));
    };
    let Some(realm) = token_realm(st, &token).filter(|r| r == target || r == MASTER) else {
        return Ok(Err(unauthorized()));
    };
    let Some(claims) = st
        .keys()
        .verify(&token, &st.cfg.issuer(&realm), true)
        .filter(|c| c["typ"] == "Bearer")
    else {
        return Ok(Err(unauthorized()));
    };
    let Some(user_id) = claims["sub"].as_str().and_then(|s| Uuid::parse_str(s).ok()) else {
        return Ok(Err(unauthorized()));
    };
    if store::get_user(conn, &realm, user_id)
        .await?
        .filter(|u| u.enabled)
        .is_none()
    {
        return Ok(Err(unauthorized()));
    }
    if let Some(sid) = claims["sid"].as_str().and_then(|s| Uuid::parse_str(s).ok()) {
        let sess = store::get_session(conn, sid).await?;
        if store::active_session(conn, &st.cfg, sess).await?.is_none() {
            return Ok(Err(unauthorized()));
        }
    }
    let roles = store::user_roles(conn, user_id).await?;
    if realm == MASTER {
        let admin = roles.iter().any(|(c, r)| c.is_none() && r == "admin");
        return Ok(if admin {
            Ok(Caller {
                all: true,
                perms: HashSet::new(),
            })
        } else {
            Err(forbidden())
        });
    }
    let mut perms = HashSet::new();
    let mut all = false;
    for (c, r) in roles {
        if c.as_deref() != Some(REALM_MGMT) {
            continue;
        }
        match r.as_str() {
            "realm-admin" => all = true,
            "manage-users" => {
                perms.insert("manage-users".into());
                perms.insert("view-users".into());
            }
            "view-users" | "query-users" => {
                perms.insert("view-users".into());
            }
            "manage-clients" => {
                perms.insert("manage-clients".into());
                perms.insert("view-clients".into());
            }
            "view-clients" | "query-clients" => {
                perms.insert("view-clients".into());
            }
            "manage-realm" => {
                perms.insert("manage-realm".into());
                perms.insert("view-realm".into());
            }
            "view-realm" => {
                perms.insert("view-realm".into());
            }
            "view-events" | "manage-events" => {
                perms.insert("view-events".into());
            }
            _ => {}
        }
    }
    if !all && perms.is_empty() {
        return Ok(Err(forbidden()));
    }
    Ok(Ok(Caller { all, perms }))
}

/// Opens a connection, checks the realm exists and the caller holds `perm` there.
macro_rules! guard {
    ($st:expr, $headers:expr, $realm:expr, $perm:expr) => {{
        let mut conn = $st.pool.acquire().await?;
        let c = match caller(&$st, &mut conn, &$headers, &$realm).await? {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        if !c.can($perm) {
            return Ok(forbidden());
        }
        if store::get_realm(&mut conn, &$realm).await?.is_none() {
            return Ok(not_found("Realm"));
        }
        (conn, c)
    }};
}

/// `guard!` as a function, for handlers outside this module.
pub async fn authorize(
    st: &AppState,
    headers: &HeaderMap,
    realm: &str,
    perm: &str,
) -> anyhow::Result<Result<sqlx::pool::PoolConnection<sqlx::Postgres>, Response>> {
    let mut conn = st.pool.acquire().await?;
    let c = match caller(st, &mut conn, headers, realm).await? {
        Ok(c) => c,
        Err(r) => return Ok(Err(r)),
    };
    if !c.can(perm) {
        return Ok(Err(forbidden()));
    }
    if store::get_realm(&mut conn, realm).await?.is_none() {
        return Ok(Err(not_found("Realm")));
    }
    Ok(Ok(conn))
}

// ---------- representations ----------

fn realm_rep(st: &AppState, r: &Realm) -> Value {
    json!({
        "id": r.name, "realm": r.name, "displayName": r.display_name, "enabled": r.enabled,
        "registrationAllowed": r.registration_allowed, "verifyEmail": r.verify_email,
        "resetPasswordAllowed": r.reset_password_allowed, "loginWithEmailAllowed": true,
        "phoneLoginAllowed": r.phone_login, "phoneRegistrationAllowed": r.phone_registration,
        "smsSecondFactorAllowed": r.sms_mfa,
        "duplicateEmailsAllowed": false, "rememberMe": true, "editUsernameAllowed": false,
        "accessTokenLifespan": st.cfg.access_token_ttl, "ssoSessionIdleTimeout": st.cfg.sso_idle_ttl,
        "ssoSessionMaxLifespan": st.cfg.sso_max_ttl, "offlineSessionIdleTimeout": st.cfg.offline_idle_ttl,
        "bruteForceProtected": true, "failureFactor": st.cfg.login_max_failures,
        "passwordPolicy": format!("length(12) and maxLength(128) and upperCase(1) and lowerCase(1) and digits(1) \
            and specialChars(1) and notUsername(undefined) and notEmail(undefined) and passwordHistory({})",
            st.cfg.password_history),
    })
}

fn role_rep(id: Uuid, name: &str, desc: &str, client: Option<&str>, container: &str) -> Value {
    json!({ "id": id, "name": name, "description": desc, "composite": false,
            "clientRole": client.is_some(), "containerId": container })
}

fn client_rep(c: &Client) -> Value {
    let mut attrs = c.attributes.as_object().cloned().unwrap_or_default();
    attrs.insert(
        "post.logout.redirect.uris".into(),
        json!(c.post_logout_uris.join("##")),
    );
    if c.public {
        attrs.insert("pkce.code.challenge.method".into(), json!("S256")); // always enforced
    }
    json!({
        "id": c.id, "clientId": c.client_id, "name": c.name, "description": c.description, "enabled": c.enabled,
        "publicClient": c.public, "standardFlowEnabled": c.standard_flow, "serviceAccountsEnabled": c.service_accounts,
        "implicitFlowEnabled": false, "directAccessGrantsEnabled": false, "bearerOnly": false,
        "protocol": "openid-connect", "clientAuthenticatorType": "client-secret",
        "redirectUris": c.redirect_uris, "webOrigins": c.web_origins, "attributes": attrs,
        "defaultClientScopes": c.default_scopes, "optionalClientScopes": c.optional_scopes,
    })
}

async fn user_json(conn: &mut PgConnection, u: &User) -> anyhow::Result<Value> {
    let otp = store::credentials(conn, u.id)
        .await?
        .iter()
        .any(|c| c.kind == store::OTP);
    Ok(store::user_rep(u, otp))
}

fn strings(v: &Value) -> Option<Vec<String>> {
    v.as_array().map(|a| {
        a.iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect()
    })
}

/// auth-service attributes are multi-valued: normalise scalars to one-element lists.
fn attrs(v: &Value) -> Value {
    let Some(obj) = v.as_object() else {
        return json!({});
    };
    Value::Object(
        obj.iter()
            .map(|(k, v)| {
                let list = match v {
                    Value::Array(_) => v.clone(),
                    Value::Null => json!([]),
                    Value::String(_) => json!([v]),
                    other => json!([other.to_string()]),
                };
                (k.clone(), list)
            })
            .collect::<Map<_, _>>(),
    )
}

// ---------- realms ----------

async fn list_realms(State(st): St, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let realms: Vec<Realm> = sqlx::query_as("SELECT * FROM realms ORDER BY name")
        .fetch_all(&mut *conn)
        .await?;
    let mut out = Vec::new();
    for r in realms {
        if caller(&st, &mut conn, &headers, &r.name).await?.is_ok() {
            out.push(realm_rep(&st, &r));
        }
    }
    if out.is_empty() && bearer(&headers).is_none() {
        return Ok(err(StatusCode::UNAUTHORIZED, "HTTP 401 Unauthorized"));
    }
    Ok(Json(out).into_response())
}

fn valid_realm_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

async fn create_realm(State(st): St, headers: HeaderMap, Json(b): Json<Value>) -> R {
    let mut conn = st.pool.acquire().await?;
    // Only the platform admin (master realm) creates realms.
    match caller(&st, &mut conn, &headers, MASTER).await? {
        Ok(c) if c.all => {}
        Ok(_) => return Ok(forbidden()),
        Err(r) => return Ok(r),
    }
    let name = b["realm"].as_str().unwrap_or("");
    if !valid_realm_name(name) {
        return Ok(err(StatusCode::BAD_REQUEST, "Invalid realm name"));
    }
    if store::get_realm(&mut conn, name).await?.is_some() {
        return Ok(err(
            StatusCode::CONFLICT,
            &format!("Conflict detected. See logs for details: realm {name} exists"),
        ));
    }
    let mut tx = st.pool.begin().await?;
    ensure_realm(
        &mut tx,
        &st.cfg,
        name,
        b["displayName"].as_str().unwrap_or(name),
        b["registrationAllowed"].as_bool().unwrap_or(false),
    )
    .await?;
    sqlx::query("UPDATE realms SET enabled = $2, verify_email = $3, reset_password_allowed = $4, phone_login = $5,
                 phone_registration = $6, sms_mfa = $7 WHERE name = $1")
        .bind(name).bind(b["enabled"].as_bool().unwrap_or(true)).bind(b["verifyEmail"].as_bool().unwrap_or(true))
        .bind(b["resetPasswordAllowed"].as_bool().unwrap_or(true))
        .bind(b["phoneLoginAllowed"].as_bool().unwrap_or(false))
        .bind(b["phoneRegistrationAllowed"].as_bool().unwrap_or(false))
        .bind(b["smsSecondFactorAllowed"].as_bool().unwrap_or(false)).execute(&mut *tx).await?;
    tx.commit().await?;
    crate::oidc::forget_realm(name);
    Ok(created(&st, name))
}

async fn get_realm(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let exists: Option<Realm> = sqlx::query_as("SELECT * FROM realms WHERE name = $1")
        .bind(&realm)
        .fetch_optional(&mut *conn)
        .await?;
    // A caller who could administer the realm learns it's missing; anyone else gets 401/403 first.
    let target = if exists.is_some() {
        realm.as_str()
    } else {
        MASTER
    };
    match caller(&st, &mut conn, &headers, target).await? {
        Ok(_) => {}
        Err(r) => return Ok(r),
    }
    Ok(match exists {
        Some(r) => Json(realm_rep(&st, &r)).into_response(),
        None => not_found("Realm"),
    })
}

async fn update_realm(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-realm");
    sqlx::query(
        "UPDATE realms SET display_name = COALESCE($2, display_name), enabled = COALESCE($3, enabled),
            registration_allowed = COALESCE($4, registration_allowed), verify_email = COALESCE($5, verify_email),
            reset_password_allowed = COALESCE($6, reset_password_allowed), phone_login = COALESCE($7, phone_login),
            phone_registration = COALESCE($8, phone_registration), sms_mfa = COALESCE($9, sms_mfa) WHERE name = $1")
        .bind(&realm).bind(b["displayName"].as_str()).bind(b["enabled"].as_bool())
        .bind(b["registrationAllowed"].as_bool()).bind(b["verifyEmail"].as_bool())
        .bind(b["resetPasswordAllowed"].as_bool()).bind(b["phoneLoginAllowed"].as_bool())
        .bind(b["phoneRegistrationAllowed"].as_bool()).bind(b["smsSecondFactorAllowed"].as_bool())
        .execute(&mut *conn).await?;
    crate::oidc::forget_realm(&realm);
    Ok(no_content())
}

async fn delete_realm(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    match caller(&st, &mut conn, &headers, MASTER).await? {
        Ok(c) if c.all => {}
        Ok(_) => return Ok(forbidden()),
        Err(r) => return Ok(r),
    }
    if realm == MASTER || realm == st.cfg.realm {
        return Ok(err(StatusCode::BAD_REQUEST, "This realm can't be deleted"));
    }
    let r = sqlx::query("DELETE FROM realms WHERE name = $1")
        .bind(&realm)
        .execute(&mut *conn)
        .await?;
    crate::oidc::forget_realm(&realm);
    Ok(if r.rows_affected() == 1 {
        no_content()
    } else {
        not_found("Realm")
    })
}

async fn keys(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let (_conn, _) = guard!(st, headers, realm, "view-realm");
    let list: Vec<Value> = st.keys().jwks["keys"].as_array().cloned().unwrap_or_default().iter().map(|k| json!({
        "kid": k["kid"], "type": "RSA", "algorithm": "RS256", "use": "SIG", "providerPriority": 100,
        "status": if k["kid"] == json!(st.keys().kid) { "ACTIVE" } else { "PASSIVE" },
        "publicKey": st.keys().public_der.get(k["kid"].as_str().unwrap_or("")).cloned(),
    })).collect();
    Ok(Json(json!({ "active": { "RS256": st.keys().kid }, "keys": list })).into_response())
}

// ---------- users ----------

async fn list_users(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Query(q): Query<Params>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-users");
    let mut qb = users_filter("SELECT * FROM users", &realm, &q);
    let first: i64 = p(&q, "first").parse().unwrap_or(0);
    let max: i64 = p(&q, "max").parse().unwrap_or(100).clamp(0, 1000);
    qb.push(" ORDER BY username OFFSET ")
        .push_bind(first)
        .push(" LIMIT ")
        .push_bind(max);
    let users: Vec<User> = qb.build_query_as().fetch_all(&mut *conn).await?;
    let mut out = Vec::new();
    for u in &users {
        out.push(user_json(&mut conn, u).await?);
    }
    Ok(Json(out).into_response())
}

async fn count_users(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Query(q): Query<Params>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-users");
    let n: i64 = users_filter("SELECT count(*) FROM users", &realm, &q)
        .build_query_scalar()
        .fetch_one(&mut *conn)
        .await?;
    Ok(Json(n).into_response())
}

/// auth-service query params. `email`/`username` match exactly (case-insensitive) so callers that take
/// the first hit can't pick a lookalike; `search` is the fuzzy one.
fn users_filter<'a>(select: &str, realm: &'a str, q: &'a Params) -> QueryBuilder<'a, Postgres> {
    let mut qb = QueryBuilder::new(select);
    qb.push(" WHERE service_account_client_id IS NULL AND realm = ")
        .push_bind(realm);
    for (param, col) in [("email", "email"), ("username", "username")] {
        if let Some(v) = q.get(param).filter(|v| !v.is_empty()) {
            qb.push(format!(" AND lower({col}) = "))
                .push_bind(v.to_lowercase());
        }
    }
    for (param, col) in [("firstName", "first_name"), ("lastName", "last_name")] {
        if let Some(v) = q.get(param).filter(|v| !v.is_empty()) {
            qb.push(format!(" AND {col} ILIKE "))
                .push_bind(format!("%{}%", v.replace('%', "\\%")));
        }
    }
    if let Some(v) = q.get("search").filter(|v| !v.is_empty() && *v != "*") {
        let pat = format!("%{}%", v.trim_matches('*').replace('%', "\\%"));
        qb.push(" AND (username ILIKE ")
            .push_bind(pat.clone())
            .push(" OR email ILIKE ")
            .push_bind(pat.clone())
            .push(" OR first_name ILIKE ")
            .push_bind(pat.clone())
            .push(" OR last_name ILIKE ")
            .push_bind(pat)
            .push(" OR id::text = ")
            .push_bind(v.clone())
            .push(")");
    }
    if let Some(v) = q.get("enabled").filter(|v| !v.is_empty()) {
        qb.push(" AND enabled = ").push_bind(v == "true");
    }
    if let Some(v) = q.get("q").filter(|v| !v.is_empty()) {
        for pair in v.split_whitespace() {
            if let Some((k, val)) = pair.split_once(':') {
                qb.push(" AND attributes->")
                    .push_bind(k.to_string())
                    .push(" ? ")
                    .push_bind(val.to_string());
            }
        }
    }
    qb
}

async fn load_user(conn: &mut PgConnection, realm: &str, id: &str) -> anyhow::Result<Option<User>> {
    let Ok(id) = Uuid::parse_str(id) else {
        return Ok(None);
    };
    store::get_user(conn, realm, id).await
}

macro_rules! user_or_404 {
    ($conn:expr, $realm:expr, $id:expr) => {
        match load_user(&mut $conn, &$realm, &$id).await? {
            Some(u) => u,
            None => return Ok(not_found("User")),
        }
    };
}

fn bad_actions(actions: &[String]) -> bool {
    actions.iter().any(|a| !ACTIONS.contains(&a.as_str()))
}

async fn create_user(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    let username = b["username"]
        .as_str()
        .or(b["email"].as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if username.is_empty() || username.len() > 255 {
        return Ok(err(StatusCode::BAD_REQUEST, "User name is missing"));
    }
    let email = b["email"]
        .as_str()
        .map(|e| e.trim().to_lowercase())
        .filter(|e| !e.is_empty());
    if email
        .as_deref()
        .is_some_and(|e| !e.contains('@') || e.contains(char::is_whitespace))
    {
        return Ok(err(StatusCode::BAD_REQUEST, "Invalid email address"));
    }
    let actions = strings(&b["requiredActions"]).unwrap_or_default();
    if bad_actions(&actions) {
        return Ok(err(StatusCode::BAD_REQUEST, "Unknown required action"));
    }
    let password = b["credentials"]
        .as_array()
        .and_then(|cs| cs.iter().find(|c| c["type"] == "password").cloned());
    if let Some(pw) = password.as_ref().and_then(|c| c["value"].as_str()) {
        let errors = crypto::policy_errors(
            pw,
            st.cfg.password_min_length,
            &username,
            email.as_deref().unwrap_or(""),
        );
        if let Some(e) = errors.first() {
            return Ok(err(
                StatusCode::BAD_REQUEST,
                &format!("Password policy not met: {e}"),
            ));
        }
    }
    let id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO users (id, realm, username, email, email_verified, first_name, last_name, enabled, attributes,
                            required_actions)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING")
        .bind(id).bind(&realm).bind(&username).bind(&email).bind(b["emailVerified"].as_bool().unwrap_or(false))
        .bind(b["firstName"].as_str().unwrap_or("")).bind(b["lastName"].as_str().unwrap_or(""))
        .bind(b["enabled"].as_bool().unwrap_or(true)).bind(attrs(&b["attributes"])).bind(&actions)
        .execute(&mut *conn).await?;
    if inserted.rows_affected() == 0 {
        return Ok(err(
            StatusCode::CONFLICT,
            "User exists with same username or email",
        ));
    }
    let roles: Vec<(Option<&str>, &str)> = crate::catalog::DEFAULT_USER_ROLES
        .iter()
        .map(|r| (None, *r))
        .collect();
    store::grant_roles(&mut conn, &realm, id, &roles).await?;
    if let Some(pw) = password {
        let user = store::get_user(&mut conn, &realm, id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("vanished"))?;
        let _ = store::set_password(
            &mut conn,
            &st.cfg,
            &user,
            pw["value"].as_str().unwrap_or(""),
            pw["temporary"].as_bool().unwrap_or(false),
        )
        .await?;
    }
    Ok(created(&st, &format!("{realm}/users/{id}")))
}

async fn get_user(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-users");
    let u = user_or_404!(conn, realm, id);
    Ok(Json(user_json(&mut conn, &u).await?).into_response())
}

async fn update_user(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    let u = user_or_404!(conn, realm, id);
    let email = b["email"].as_str().map(|e| e.trim().to_lowercase());
    let email_changed = email.as_ref().is_some_and(|e| Some(e) != u.email.as_ref());
    let actions = strings(&b["requiredActions"]);
    if actions.as_deref().is_some_and(bad_actions) {
        return Ok(err(StatusCode::BAD_REQUEST, "Unknown required action"));
    }
    let verified = b["emailVerified"]
        .as_bool()
        .or(email_changed.then_some(false));
    let r = sqlx::query(
        "UPDATE users SET email = COALESCE($2, email), email_verified = COALESCE($3, email_verified),
            first_name = COALESCE($4, first_name), last_name = COALESCE($5, last_name),
            enabled = COALESCE($6, enabled), attributes = COALESCE($7, attributes),
            required_actions = COALESCE($8, required_actions),
            failed_logins = CASE WHEN $6 THEN 0 ELSE failed_logins END,
            locked_until = CASE WHEN $6 THEN NULL ELSE locked_until END
         WHERE id = $1")
        .bind(u.id).bind(email.filter(|e| !e.is_empty())).bind(verified).bind(b["firstName"].as_str())
        .bind(b["lastName"].as_str()).bind(b["enabled"].as_bool())
        .bind((!b["attributes"].is_null()).then(|| attrs(&b["attributes"]))).bind(actions)
        .execute(&mut *conn).await;
    if let Err(sqlx::Error::Database(e)) = &r {
        if e.is_unique_violation() {
            return Ok(err(StatusCode::CONFLICT, "User exists with same email"));
        }
    }
    r?;
    if b["enabled"] == json!(false) {
        store::revoke_user(&mut conn, u.id).await?;
    }
    Ok(no_content())
}

async fn delete_user(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    let u = user_or_404!(conn, realm, id);
    if u.service_account_client_id.is_some() {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "Service account users can't be deleted",
        ));
    }
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(u.id)
        .execute(&mut *conn)
        .await?;
    Ok(no_content())
}

async fn reset_password(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    let u = user_or_404!(conn, realm, id);
    let pw = b["value"].as_str().unwrap_or("");
    if let Some(e) = crypto::policy_errors(
        pw,
        st.cfg.password_min_length,
        &u.username,
        u.email.as_deref().unwrap_or(""),
    )
    .first()
    {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            &format!("Password policy not met: {e}"),
        ));
    }
    if let Err(e) = store::set_password(
        &mut conn,
        &st.cfg,
        &u,
        pw,
        b["temporary"].as_bool().unwrap_or(true),
    )
    .await?
    {
        return Ok(err(StatusCode::BAD_REQUEST, e));
    }
    Ok(no_content())
}

async fn user_sessions(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-users");
    let u = user_or_404!(conn, realm, id);
    let sessions: Vec<store::Session> = sqlx::query_as(
        "SELECT * FROM sessions WHERE user_id = $1 AND NOT revoked AND expires_at > now() ORDER BY last_seen DESC")
        .bind(u.id).fetch_all(&mut *conn).await?;
    let ids: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, client_id FROM clients WHERE realm = $1")
            .bind(&realm)
            .fetch_all(&mut *conn)
            .await?;
    let out: Vec<Value> = sessions.iter().filter(|s| store::session_alive(&st.cfg, s)).map(|s| json!({
        "id": s.id, "username": u.username, "userId": u.id, "ipAddress": s.ip,
        "start": s.auth_time.timestamp_millis(), "lastAccess": s.last_seen.timestamp_millis(),
        "rememberMe": false, "amr": s.amr,
        "clients": s.clients.iter().filter_map(|c| ids.iter().find(|(_, cid)| cid == c)
            .map(|(uuid, cid)| (uuid.to_string(), json!(cid)))).collect::<Map<_, _>>(),
    })).collect();
    Ok(Json(out).into_response())
}

async fn logout_user(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    let u = user_or_404!(conn, realm, id);
    store::revoke_user(&mut conn, u.id).await?;
    Ok(no_content())
}

async fn delete_session(
    State(st): St,
    Path((realm, sid)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    match store::get_session(&mut conn, sid)
        .await?
        .filter(|s| s.realm == realm)
    {
        Some(s) => {
            store::revoke_session(&mut conn, s.id).await?;
            Ok(no_content())
        }
        None => Ok(not_found("Session")),
    }
}

async fn user_credentials(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-users");
    let u = user_or_404!(conn, realm, id);
    let mut out: Vec<Value> = Vec::new();
    if u.password_hash.is_some() {
        out.push(json!({ "id": "password", "type": "password", "userLabel": "My password", "priority": 10 }));
    }
    for c in store::credentials(&mut conn, u.id).await? {
        out.push(
            json!({ "id": c.id, "type": c.kind, "userLabel": c.user_label,
                         "createdDate": c.created_at.timestamp_millis() }),
        );
    }
    Ok(Json(out).into_response())
}

async fn delete_credential(
    State(st): St,
    Path((realm, id, cid)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    let u = user_or_404!(conn, realm, id);
    let n = if cid == "password" {
        sqlx::query(
            "UPDATE users SET password_hash = NULL WHERE id = $1 AND password_hash IS NOT NULL",
        )
        .bind(u.id)
        .execute(&mut *conn)
        .await?
        .rows_affected()
    } else {
        let Ok(cid) = Uuid::parse_str(&cid) else {
            return Ok(not_found("Credential"));
        };
        sqlx::query("DELETE FROM credentials WHERE id = $1 AND user_id = $2")
            .bind(cid)
            .bind(u.id)
            .execute(&mut *conn)
            .await?
            .rows_affected()
    };
    Ok(if n == 1 {
        no_content()
    } else {
        not_found("Credential")
    })
}

async fn execute_actions(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
    Query(q): Query<Params>,
    Json(b): Json<Value>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    let u = user_or_404!(conn, realm, id);
    let actions = strings(&b).unwrap_or_default();
    if actions.is_empty() || bad_actions(&actions) {
        return Ok(err(StatusCode::BAD_REQUEST, "Invalid required actions"));
    }
    if u.email.is_none() {
        return Ok(err(StatusCode::BAD_REQUEST, "User email missing"));
    }
    let redirect_uri = q.get("redirect_uri").filter(|r| !r.is_empty());
    if let Some(r) = redirect_uri {
        let client = store::get_client(&mut conn, &realm, p(&q, "client_id")).await?;
        if !client.is_some_and(|c| uri_allowed(r, &c.redirect_uris)) {
            return Ok(err(StatusCode::BAD_REQUEST, "Invalid redirect uri."));
        }
    }
    let lifespan = p(&q, "lifespan")
        .parse()
        .unwrap_or(st.cfg.action_token_ttl)
        .clamp(60, 7 * 86400);
    if let Err(e) = send_actions_email(
        &st,
        &u,
        &actions,
        redirect_uri.map(String::as_str),
        lifespan,
    )
    .await
    {
        tracing::error!("execute-actions-email failed: {e:#}");
        return Ok(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to send execute actions email",
        ));
    }
    Ok(no_content())
}

async fn send_verify(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    let u = user_or_404!(conn, realm, id);
    if u.email.is_none() {
        return Ok(err(StatusCode::BAD_REQUEST, "User email missing"));
    }
    send_verify_email(&st, &u, None).await;
    Ok(no_content())
}

async fn federated(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-users");
    let u = user_or_404!(conn, realm, id);
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT provider, provider_user_id, provider_username FROM federated_identities WHERE user_id = $1")
        .bind(u.id).fetch_all(&mut *conn).await?;
    Ok(Json(
        rows.into_iter()
            .map(|(p, i, n)| json!({ "identityProvider": p, "userId": i, "userName": n }))
            .collect::<Vec<_>>(),
    )
    .into_response())
}

async fn add_federated(
    State(st): St,
    Path((realm, id, provider)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    let u = user_or_404!(conn, realm, id);
    let sub = b["userId"].as_str().unwrap_or("");
    if sub.is_empty() {
        return Ok(err(StatusCode::BAD_REQUEST, "userId is required"));
    }
    let r = sqlx::query(
        "INSERT INTO federated_identities (user_id, realm, provider, provider_user_id, provider_username)
         VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING")
        .bind(u.id).bind(&realm).bind(&provider).bind(sub).bind(b["userName"].as_str().unwrap_or(""))
        .execute(&mut *conn).await?;
    Ok(if r.rows_affected() == 1 {
        no_content()
    } else {
        err(StatusCode::CONFLICT, "User is already linked with provider")
    })
}

async fn remove_federated(
    State(st): St,
    Path((realm, id, provider)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    let u = user_or_404!(conn, realm, id);
    let r = sqlx::query("DELETE FROM federated_identities WHERE user_id = $1 AND provider = $2")
        .bind(u.id)
        .bind(&provider)
        .execute(&mut *conn)
        .await?;
    Ok(if r.rows_affected() == 1 {
        no_content()
    } else {
        not_found("Link")
    })
}

async fn unlock(State(st): St, Path((realm, id)): Path<(String, String)>, headers: HeaderMap) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-users");
    let u = user_or_404!(conn, realm, id);
    sqlx::query("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1")
        .bind(u.id)
        .execute(&mut *conn)
        .await?;
    Ok(no_content())
}

async fn brute_force_status(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-users");
    let u = user_or_404!(conn, realm, id);
    let failures: i32 = sqlx::query_scalar("SELECT failed_logins FROM users WHERE id = $1")
        .bind(u.id)
        .fetch_one(&mut *conn)
        .await?;
    let locked = u.locked_until.is_some_and(|t| t > chrono::Utc::now());
    Ok(Json(json!({ "disabled": locked, "numFailures": failures, "lastFailure": 0, "lastIPFailure": "n/a" })).into_response())
}

// ---------- roles ----------

#[derive(sqlx::FromRow)]
struct RoleRow {
    id: Uuid,
    client_id: Option<String>,
    name: String,
    description: String,
}

async fn roles_of(
    conn: &mut PgConnection,
    realm: &str,
    client: Option<&str>,
) -> anyhow::Result<Vec<RoleRow>> {
    Ok(sqlx::query_as(
        "SELECT id, client_id, name, description FROM roles WHERE realm = $1 AND client_id IS NOT DISTINCT FROM $2
         ORDER BY name")
        .bind(realm).bind(client).fetch_all(conn).await?)
}

async fn client_by_uuid(
    conn: &mut PgConnection,
    realm: &str,
    id: &str,
) -> anyhow::Result<Option<Client>> {
    let Ok(id) = Uuid::parse_str(id) else {
        return Ok(None);
    };
    Ok(
        sqlx::query_as("SELECT * FROM clients WHERE realm = $1 AND id = $2")
            .bind(realm)
            .bind(id)
            .fetch_optional(conn)
            .await?,
    )
}

macro_rules! client_or_404 {
    ($conn:expr, $realm:expr, $id:expr) => {
        match client_by_uuid(&mut $conn, &$realm, &$id).await? {
            Some(c) => c,
            None => return Ok(not_found("Client")),
        }
    };
}

fn role_list(rows: &[RoleRow], realm: &str, container: Option<&Client>) -> Value {
    json!(rows
        .iter()
        .map(|r| role_rep(
            r.id,
            &r.name,
            &r.description,
            r.client_id.as_deref(),
            &container
                .map(|c| c.id.to_string())
                .unwrap_or_else(|| realm.to_string())
        ))
        .collect::<Vec<_>>())
}

async fn list_roles_impl(
    st: &AppState,
    realm: &str,
    headers: &HeaderMap,
    client: Option<String>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-users");
    let c = match &client {
        Some(id) => Some(client_or_404!(conn, realm, id)),
        None => None,
    };
    let rows = roles_of(&mut conn, realm, c.as_ref().map(|c| c.client_id.as_str())).await?;
    Ok(Json(role_list(&rows, realm, c.as_ref())).into_response())
}

async fn create_role_impl(
    st: &AppState,
    realm: &str,
    headers: &HeaderMap,
    client: Option<String>,
    b: Value,
) -> R {
    let perm = if client.is_some() {
        "manage-clients"
    } else {
        "manage-realm"
    };
    let (mut conn, _) = guard!(st, headers, realm, perm);
    let c = match &client {
        Some(id) => Some(client_or_404!(conn, realm, id)),
        None => None,
    };
    let name = b["name"].as_str().unwrap_or("").trim();
    if name.is_empty() || name.len() > 255 {
        return Ok(err(StatusCode::BAD_REQUEST, "Role name is missing"));
    }
    let r = sqlx::query(
        "INSERT INTO roles (id, realm, client_id, name, description) VALUES ($1,$2,$3,$4,$5)
                         ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(realm)
    .bind(c.as_ref().map(|c| &c.client_id))
    .bind(name)
    .bind(b["description"].as_str().unwrap_or(""))
    .execute(&mut *conn)
    .await?;
    if r.rows_affected() == 0 {
        return Ok(err(
            StatusCode::CONFLICT,
            &format!("Role with name {name} already exists"),
        ));
    }
    let path = match &c {
        Some(c) => format!("{realm}/clients/{}/roles/{name}", c.id),
        None => format!("{realm}/roles/{name}"),
    };
    Ok(created(st, &path))
}

async fn role_impl(
    st: &AppState,
    realm: &str,
    headers: &HeaderMap,
    client: Option<String>,
    name: &str,
    op: &str,
    b: Option<Value>,
) -> R {
    let perm = match (op, client.is_some()) {
        ("get" | "users", _) => "view-users",
        (_, true) => "manage-clients",
        _ => "manage-realm",
    };
    let (mut conn, _) = guard!(st, headers, realm, perm);
    let c = match &client {
        Some(id) => Some(client_or_404!(conn, realm, id)),
        None => None,
    };
    let cid = c.as_ref().map(|c| c.client_id.clone());
    let row: Option<RoleRow> = sqlx::query_as(
        "SELECT id, client_id, name, description FROM roles WHERE realm = $1 AND client_id IS NOT DISTINCT FROM $2
         AND name = $3")
        .bind(realm).bind(&cid).bind(name).fetch_optional(&mut *conn).await?;
    let Some(row) = row else {
        return Ok(not_found("Role"));
    };
    let container = c
        .as_ref()
        .map(|c| c.id.to_string())
        .unwrap_or_else(|| realm.to_string());
    match op {
        "get" => Ok(Json(role_rep(
            row.id,
            &row.name,
            &row.description,
            cid.as_deref(),
            &container,
        ))
        .into_response()),
        "put" => {
            let desc = b
                .as_ref()
                .and_then(|b| b["description"].as_str())
                .unwrap_or(&row.description)
                .to_string();
            sqlx::query("UPDATE roles SET description = $2 WHERE id = $1")
                .bind(row.id)
                .bind(desc)
                .execute(&mut *conn)
                .await?;
            Ok(no_content())
        }
        "delete" => {
            let builtin = cid.is_none()
                && (crate::catalog::DEFAULT_USER_ROLES.contains(&name)
                    || st.cfg.mfa_roles.iter().any(|r| r == name));
            if builtin || cid.as_deref() == Some(REALM_MGMT) {
                return Ok(err(
                    StatusCode::BAD_REQUEST,
                    "Built-in roles can't be deleted",
                ));
            }
            sqlx::query("DELETE FROM roles WHERE id = $1")
                .bind(row.id)
                .execute(&mut *conn)
                .await?;
            Ok(no_content())
        }
        _ => {
            let users: Vec<User> = sqlx::query_as(
                "SELECT u.* FROM users u JOIN user_roles ur ON ur.user_id = u.id WHERE ur.role_id = $1 ORDER BY u.username")
                .bind(row.id).fetch_all(&mut *conn).await?;
            let mut out = Vec::new();
            for u in &users {
                out.push(user_json(&mut conn, u).await?);
            }
            Ok(Json(out).into_response())
        }
    }
}

async fn list_roles(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    list_roles_impl(&st, &realm, &headers, None).await
}
async fn create_role(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    create_role_impl(&st, &realm, &headers, None, b).await
}
async fn get_role(
    State(st): St,
    Path((realm, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    role_impl(&st, &realm, &headers, None, &name, "get", None).await
}
async fn put_role(
    State(st): St,
    Path((realm, name)): Path<(String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    role_impl(&st, &realm, &headers, None, &name, "put", Some(b)).await
}
async fn delete_role(
    State(st): St,
    Path((realm, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    role_impl(&st, &realm, &headers, None, &name, "delete", None).await
}
async fn role_users(
    State(st): St,
    Path((realm, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    role_impl(&st, &realm, &headers, None, &name, "users", None).await
}
async fn list_client_roles(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    list_roles_impl(&st, &realm, &headers, Some(id)).await
}
async fn create_client_role(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    create_role_impl(&st, &realm, &headers, Some(id), b).await
}
async fn get_client_role(
    State(st): St,
    Path((realm, id, name)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> R {
    role_impl(&st, &realm, &headers, Some(id), &name, "get", None).await
}
async fn put_client_role(
    State(st): St,
    Path((realm, id, name)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    role_impl(&st, &realm, &headers, Some(id), &name, "put", Some(b)).await
}
async fn delete_client_role(
    State(st): St,
    Path((realm, id, name)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> R {
    role_impl(&st, &realm, &headers, Some(id), &name, "delete", None).await
}
async fn client_role_users(
    State(st): St,
    Path((realm, id, name)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> R {
    role_impl(&st, &realm, &headers, Some(id), &name, "users", None).await
}

// ---------- role mappings ----------

async fn mappings_impl(
    st: &AppState,
    realm: &str,
    headers: &HeaderMap,
    user_id: &str,
    client: Option<String>,
    op: &str,
    body: Option<Value>,
) -> R {
    let perm = if op == "get" {
        "view-users"
    } else {
        "manage-users"
    };
    let (mut conn, caller) = guard!(st, headers, realm, perm);
    let u = user_or_404!(conn, realm, user_id);
    let c = match &client {
        Some(id) => Some(client_or_404!(conn, realm, id)),
        None => None,
    };
    let cid = c.as_ref().map(|c| c.client_id.clone());
    if op == "get" {
        let rows: Vec<RoleRow> = sqlx::query_as(
            "SELECT r.id, r.client_id, r.name, r.description FROM roles r JOIN user_roles ur ON ur.role_id = r.id
             WHERE ur.user_id = $1 AND r.client_id IS NOT DISTINCT FROM $2 ORDER BY r.name")
            .bind(u.id).bind(&cid).fetch_all(&mut *conn).await?;
        return Ok(Json(role_list(&rows, realm, c.as_ref())).into_response());
    }
    // Granting admin-API permissions is itself a realm-admin power.
    if cid.as_deref() == Some(REALM_MGMT) && !caller.all {
        return Ok(forbidden());
    }
    let wanted = body
        .as_ref()
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let available = roles_of(&mut conn, realm, cid.as_deref()).await?;
    let mut ids = Vec::new();
    for w in &wanted {
        let found = available.iter().find(|r| {
            w["id"].as_str().is_some_and(|i| i == r.id.to_string())
                || w["name"].as_str() == Some(&r.name)
        });
        match found {
            Some(r) => ids.push(r.id),
            None => return Ok(not_found("Role")),
        }
    }
    for id in ids {
        let q = if op == "post" {
            "INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING"
        } else {
            "DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2"
        };
        sqlx::query(q)
            .bind(u.id)
            .bind(id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(no_content())
}

async fn all_mappings(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-users");
    let u = user_or_404!(conn, realm, id);
    let rows: Vec<RoleRow> = sqlx::query_as(
        "SELECT r.id, r.client_id, r.name, r.description FROM roles r JOIN user_roles ur ON ur.role_id = r.id
         WHERE ur.user_id = $1 ORDER BY r.client_id NULLS FIRST, r.name")
        .bind(u.id).fetch_all(&mut *conn).await?;
    let clients: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, client_id FROM clients WHERE realm = $1")
            .bind(&realm)
            .fetch_all(&mut *conn)
            .await?;
    let realm_roles: Vec<Value> = rows
        .iter()
        .filter(|r| r.client_id.is_none())
        .map(|r| role_rep(r.id, &r.name, &r.description, None, &realm))
        .collect();
    let mut by_client = Map::new();
    for r in rows.iter().filter(|r| r.client_id.is_some()) {
        let cid = r.client_id.clone().unwrap_or_default();
        let uuid = clients
            .iter()
            .find(|(_, c)| *c == cid)
            .map(|(u, _)| u.to_string())
            .unwrap_or_default();
        let entry = by_client
            .entry(cid.clone())
            .or_insert_with(|| json!({ "id": uuid, "client": cid, "mappings": [] }));
        entry["mappings"]
            .as_array_mut()
            .expect("array")
            .push(role_rep(r.id, &r.name, &r.description, Some(&cid), &uuid));
    }
    let mut out = json!({ "realmMappings": realm_roles });
    if !by_client.is_empty() {
        out["clientMappings"] = Value::Object(by_client);
    }
    Ok(Json(out).into_response())
}

async fn realm_mappings_get(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    mappings_impl(&st, &realm, &headers, &id, None, "get", None).await
}
async fn realm_mappings_post(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    mappings_impl(&st, &realm, &headers, &id, None, "post", Some(b)).await
}
async fn realm_mappings_delete(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    mappings_impl(&st, &realm, &headers, &id, None, "delete", Some(b)).await
}
async fn client_mappings_get(
    State(st): St,
    Path((realm, id, c)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> R {
    mappings_impl(&st, &realm, &headers, &id, Some(c), "get", None).await
}
async fn client_mappings_post(
    State(st): St,
    Path((realm, id, c)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    mappings_impl(&st, &realm, &headers, &id, Some(c), "post", Some(b)).await
}
async fn client_mappings_delete(
    State(st): St,
    Path((realm, id, c)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    mappings_impl(&st, &realm, &headers, &id, Some(c), "delete", Some(b)).await
}

// ---------- clients ----------

fn origin_of(uri: &str) -> Option<String> {
    let u = url::Url::parse(uri.trim_end_matches('*')).ok()?;
    matches!(u.scheme(), "http" | "https").then(|| u.origin().ascii_serialization())
}

/// Resolves the IdP's "+" (= origins of the redirect URIs).
fn expand_origins(origins: Vec<String>, redirects: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for o in origins {
        if o == "+" {
            out.extend(redirects.iter().filter_map(|r| origin_of(r)));
        } else {
            out.push(o.trim_end_matches('/').to_string());
        }
    }
    out.sort();
    out.dedup();
    out
}

fn logout_uris(b: &Value, redirects: &[String]) -> Option<Vec<String>> {
    let raw = b["attributes"]["post.logout.redirect.uris"].as_str()?;
    Some(
        raw.split("##")
            .filter(|s| !s.is_empty())
            .flat_map(|s| {
                if s == "+" {
                    redirects.to_vec()
                } else {
                    vec![s.to_string()]
                }
            })
            .collect(),
    )
}

fn new_secret() -> String {
    new_token()
}

async fn list_clients(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Query(q): Query<Params>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-clients");
    let clients: Vec<Client> = sqlx::query_as(
        "SELECT * FROM clients WHERE realm = $1 AND ($2 = '' OR client_id = $2) ORDER BY client_id",
    )
    .bind(&realm)
    .bind(p(&q, "clientId"))
    .fetch_all(&mut *conn)
    .await?;
    Ok(Json(clients.iter().map(client_rep).collect::<Vec<_>>()).into_response())
}

async fn create_client(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-clients");
    let client_id = b["clientId"].as_str().unwrap_or("").trim();
    if client_id.is_empty() || client_id.len() > 255 {
        return Ok(err(StatusCode::BAD_REQUEST, "clientId is required"));
    }
    let public = b["publicClient"].as_bool().unwrap_or(false);
    let sa = b["serviceAccountsEnabled"].as_bool().unwrap_or(false) && !public;
    let redirects = strings(&b["redirectUris"]).unwrap_or_default();
    if redirects.iter().any(|r| r.contains('#')) {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "Redirect URIs must not contain fragments",
        ));
    }
    let origins = expand_origins(strings(&b["webOrigins"]).unwrap_or_default(), &redirects);
    let logout = logout_uris(&b, &redirects).unwrap_or_default();
    let base: Vec<String> = BASE.iter().map(|s| s.to_string()).collect();
    let secret = (!public).then(|| {
        b["secret"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(new_secret)
    });
    let mut attributes = b["attributes"].as_object().cloned().unwrap_or_default();
    attributes.remove("post.logout.redirect.uris");
    let id = Uuid::new_v4();
    let r = sqlx::query(
        "INSERT INTO clients (id, realm, client_id, name, description, secret_hash, public, standard_flow,
            service_accounts, redirect_uris, web_origins, post_logout_uris, default_scopes, optional_scopes,
            attributes, enabled)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) ON CONFLICT DO NOTHING")
        .bind(id).bind(&realm).bind(client_id).bind(b["name"].as_str().unwrap_or(""))
        .bind(b["description"].as_str().unwrap_or("")).bind(secret.as_deref().map(sha256_hex)).bind(public)
        .bind(b["standardFlowEnabled"].as_bool().unwrap_or(true)).bind(sa).bind(&redirects).bind(&origins)
        .bind(&logout).bind(strings(&b["defaultClientScopes"]).unwrap_or(base))
        .bind(strings(&b["optionalClientScopes"]).unwrap_or_else(|| vec!["offline_access".into()]))
        .bind(Value::Object(attributes)).bind(b["enabled"].as_bool().unwrap_or(true))
        .execute(&mut *conn).await?;
    if r.rows_affected() == 0 {
        return Ok(err(
            StatusCode::CONFLICT,
            &format!("Client {client_id} already exists"),
        ));
    }
    if sa {
        ensure_service_account(&mut conn, &realm, client_id).await?;
    }
    Ok(created(&st, &format!("{realm}/clients/{id}")))
}

async fn get_client(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-clients");
    let c = client_or_404!(conn, realm, id);
    Ok(Json(client_rep(&c)).into_response())
}

async fn update_client(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-clients");
    let c = client_or_404!(conn, realm, id);
    let redirects = strings(&b["redirectUris"]);
    if redirects
        .as_ref()
        .is_some_and(|r| r.iter().any(|u| u.contains('#')))
    {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "Redirect URIs must not contain fragments",
        ));
    }
    let eff = redirects.clone().unwrap_or_else(|| c.redirect_uris.clone());
    let origins = strings(&b["webOrigins"]).map(|o| expand_origins(o, &eff));
    let logout = logout_uris(&b, &eff);
    let public = b["publicClient"].as_bool().unwrap_or(c.public);
    let sa = b["serviceAccountsEnabled"]
        .as_bool()
        .unwrap_or(c.service_accounts)
        && !public;
    let attributes = b["attributes"].as_object().map(|a| {
        let mut merged = c.attributes.as_object().cloned().unwrap_or_default();
        for (k, v) in a {
            if k != "post.logout.redirect.uris" {
                merged.insert(k.clone(), v.clone());
            }
        }
        Value::Object(merged)
    });
    sqlx::query(
        "UPDATE clients SET name = COALESCE($2, name), description = COALESCE($3, description),
            enabled = COALESCE($4, enabled), public = $5, standard_flow = COALESCE($6, standard_flow),
            service_accounts = $7, redirect_uris = COALESCE($8, redirect_uris), web_origins = COALESCE($9, web_origins),
            post_logout_uris = COALESCE($10, post_logout_uris), default_scopes = COALESCE($11, default_scopes),
            optional_scopes = COALESCE($12, optional_scopes), attributes = COALESCE($13, attributes),
            secret_hash = CASE WHEN $5 THEN NULL ELSE COALESCE($14, secret_hash) END
         WHERE id = $1")
        .bind(c.id).bind(b["name"].as_str()).bind(b["description"].as_str()).bind(b["enabled"].as_bool())
        .bind(public).bind(b["standardFlowEnabled"].as_bool()).bind(sa).bind(redirects).bind(origins).bind(logout)
        .bind(strings(&b["defaultClientScopes"])).bind(strings(&b["optionalClientScopes"])).bind(attributes)
        .bind(b["secret"].as_str().filter(|s| !s.is_empty() && *s != "**********").map(sha256_hex))
        .execute(&mut *conn).await?;
    if sa {
        ensure_service_account(&mut conn, &realm, &c.client_id).await?;
    }
    if b["enabled"] == json!(false) {
        sqlx::query(
            "UPDATE refresh_tokens SET revoked = TRUE WHERE client_id = $1 AND session_id IN
                     (SELECT id FROM sessions WHERE realm = $2)",
        )
        .bind(&c.client_id)
        .bind(&realm)
        .execute(&mut *conn)
        .await?;
    }
    Ok(no_content())
}

async fn delete_client(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-clients");
    let c = client_or_404!(conn, realm, id);
    if c.managed {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "Built-in clients are managed in code and can't be deleted",
        ));
    }
    sqlx::query("DELETE FROM users WHERE realm = $1 AND service_account_client_id = $2")
        .bind(&realm)
        .bind(&c.client_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM roles WHERE realm = $1 AND client_id = $2")
        .bind(&realm)
        .bind(&c.client_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM clients WHERE id = $1")
        .bind(c.id)
        .execute(&mut *conn)
        .await?;
    Ok(no_content())
}

async fn rotate_secret(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-clients");
    let c = client_or_404!(conn, realm, id);
    if c.public {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "Public clients have no secret",
        ));
    }
    if c.managed {
        return Ok(err(
            StatusCode::BAD_REQUEST,
            "Built-in client secrets come from AUTH_CLIENT_*_SECRET",
        ));
    }
    let secret = new_secret();
    sqlx::query("UPDATE clients SET secret_hash = $2 WHERE id = $1")
        .bind(c.id)
        .bind(sha256_hex(&secret))
        .execute(&mut *conn)
        .await?;
    Ok(Json(json!({ "type": "secret", "value": secret })).into_response())
}

async fn service_account_user(
    State(st): St,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-clients");
    let c = client_or_404!(conn, realm, id);
    let u: Option<User> =
        sqlx::query_as("SELECT * FROM users WHERE realm = $1 AND service_account_client_id = $2")
            .bind(&realm)
            .bind(&c.client_id)
            .fetch_optional(&mut *conn)
            .await?;
    match u.filter(|_| c.service_accounts) {
        Some(u) => Ok(Json(user_json(&mut conn, &u).await?).into_response()),
        None => Ok(err(
            StatusCode::BAD_REQUEST,
            "Service account not enabled for the client",
        )),
    }
}

// ---------- identity providers ----------

async fn list_idps(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-realm");
    let idps: Vec<Idp> =
        sqlx::query_as("SELECT * FROM identity_providers WHERE realm = $1 ORDER BY alias")
            .bind(&realm)
            .fetch_all(&mut *conn)
            .await?;
    Ok(Json(idps.iter().map(idp_rep).collect::<Vec<_>>()).into_response())
}

async fn save_idp(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &str,
    alias: &str,
    b: &Value,
) -> R {
    let cfgv = &b["config"];
    let r = upsert_idp(
        conn,
        &st.cfg,
        realm,
        alias,
        b["providerId"].as_str().unwrap_or("oidc"),
        b["displayName"].as_str().unwrap_or(alias),
        b["enabled"].as_bool().unwrap_or(true),
        cfgv["clientId"].as_str().unwrap_or(""),
        cfgv["clientSecret"].as_str(),
        cfgv,
        false,
    )
    .await;
    Ok(match r {
        Ok(()) => no_content(),
        Err(e) => err(StatusCode::BAD_REQUEST, &e.to_string()),
    })
}

async fn create_idp(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-realm");
    let alias = b["alias"].as_str().unwrap_or("");
    if !valid_realm_name(alias) {
        return Ok(err(StatusCode::BAD_REQUEST, "Invalid alias"));
    }
    if get_idp(&mut conn, &realm, alias).await?.is_some() {
        return Ok(err(
            StatusCode::CONFLICT,
            "Identity Provider already exists",
        ));
    }
    if b["config"]["clientSecret"]
        .as_str()
        .unwrap_or("")
        .is_empty()
    {
        return Ok(err(StatusCode::BAD_REQUEST, "clientSecret is required"));
    }
    let resp = save_idp(&st, &mut conn, &realm, alias, &b).await?;
    if resp.status() != StatusCode::NO_CONTENT {
        return Ok(resp);
    }
    Ok(created(
        &st,
        &format!("{realm}/identity-provider/instances/{alias}"),
    ))
}

async fn get_idp_h(
    State(st): St,
    Path((realm, alias)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "view-realm");
    Ok(match get_idp(&mut conn, &realm, &alias).await? {
        Some(i) => Json(idp_rep(&i)).into_response(),
        None => not_found("Identity Provider"),
    })
}

async fn update_idp(
    State(st): St,
    Path((realm, alias)): Path<(String, String)>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-realm");
    if get_idp(&mut conn, &realm, &alias).await?.is_none() {
        return Ok(not_found("Identity Provider"));
    }
    save_idp(&st, &mut conn, &realm, &alias, &b).await
}

async fn delete_idp(
    State(st): St,
    Path((realm, alias)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let (mut conn, _) = guard!(st, headers, realm, "manage-realm");
    let r = sqlx::query("DELETE FROM identity_providers WHERE realm = $1 AND alias = $2")
        .bind(&realm)
        .bind(&alias)
        .execute(&mut *conn)
        .await?;
    Ok(if r.rows_affected() == 1 {
        no_content()
    } else {
        not_found("Identity Provider")
    })
}

pub fn router() -> Router<Arc<AppState>> {
    let r = "/admin/realms/{realm}";
    let u = "/admin/realms/{realm}/users/{id}";
    let c = "/admin/realms/{realm}/clients/{id}";
    Router::new()
        .route("/admin/realms", get(list_realms).post(create_realm))
        .route("/admin/realms/{realm}/events", get(crate::events::list))
        .route(r, get(get_realm).put(update_realm).delete(delete_realm))
        .route(&format!("{r}/keys"), get(keys))
        .route(&format!("{r}/users"), get(list_users).post(create_user))
        .route(&format!("{r}/users/count"), get(count_users))
        .route(u, get(get_user).put(update_user).delete(delete_user))
        .route(&format!("{u}/reset-password"), put(reset_password))
        .route(&format!("{u}/sessions"), get(user_sessions))
        .route(&format!("{u}/logout"), post(logout_user))
        .route(&format!("{u}/credentials"), get(user_credentials))
        .route(
            &format!("{u}/credentials/{{cid}}"),
            axum::routing::delete(delete_credential),
        )
        .route(&format!("{u}/execute-actions-email"), put(execute_actions))
        .route(&format!("{u}/send-verify-email"), put(send_verify))
        .route(&format!("{u}/federated-identity"), get(federated))
        .route(
            &format!("{u}/federated-identity/{{provider}}"),
            post(add_federated).delete(remove_federated),
        )
        .route(&format!("{u}/role-mappings"), get(all_mappings))
        .route(
            &format!("{u}/role-mappings/realm"),
            get(realm_mappings_get)
                .post(realm_mappings_post)
                .delete(realm_mappings_delete),
        )
        .route(
            &format!("{u}/role-mappings/realm/composite"),
            get(realm_mappings_get),
        )
        .route(
            &format!("{u}/role-mappings/clients/{{client}}"),
            get(client_mappings_get)
                .post(client_mappings_post)
                .delete(client_mappings_delete),
        )
        .route(
            &format!("{r}/attack-detection/brute-force/users/{{id}}"),
            get(brute_force_status).delete(unlock),
        )
        .route(
            &format!("{r}/sessions/{{sid}}"),
            axum::routing::delete(delete_session),
        )
        .route(&format!("{r}/roles"), get(list_roles).post(create_role))
        .route(
            &format!("{r}/roles/{{name}}"),
            get(get_role).put(put_role).delete(delete_role),
        )
        .route(&format!("{r}/roles/{{name}}/users"), get(role_users))
        .route(
            &format!("{r}/clients"),
            get(list_clients).post(create_client),
        )
        .route(c, get(get_client).put(update_client).delete(delete_client))
        .route(&format!("{c}/client-secret"), post(rotate_secret))
        .route(
            &format!("{c}/service-account-user"),
            get(service_account_user),
        )
        .route(
            &format!("{c}/roles"),
            get(list_client_roles).post(create_client_role),
        )
        .route(
            &format!("{c}/roles/{{name}}"),
            get(get_client_role)
                .put(put_client_role)
                .delete(delete_client_role),
        )
        .route(&format!("{c}/roles/{{name}}/users"), get(client_role_users))
        .route(
            &format!("{r}/identity-provider/instances"),
            get(list_idps).post(create_idp),
        )
        .route(
            &format!("{r}/identity-provider/instances/{{alias}}"),
            get(get_idp_h).put(update_idp).delete(delete_idp),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plus_origins_and_attributes() {
        let r = vec![
            "http://localhost:3101/auth/callback".to_string(),
            "lokoon://cb".to_string(),
        ];
        assert_eq!(
            expand_origins(vec!["+".into()], &r),
            vec!["http://localhost:3101"]
        );
        assert_eq!(
            attrs(&json!({"a": "x", "b": ["y"], "c": null})),
            json!({"a": ["x"], "b": ["y"], "c": []})
        );
        assert!(
            valid_realm_name("tenant-a_1") && !valid_realm_name("../x") && !valid_realm_name("")
        );
    }
}
