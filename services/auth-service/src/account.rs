//! The Account REST API: what a signed-in user manages about their own account (sessions,
//! password, authenticator app, passkeys, phone number, recovery codes). Called with a bearer
//! token from the account portal; there are no server-rendered account pages.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::claims::is_mfa;
use crate::crypto::{self, sha256_hex};
use crate::flow::{change_password, enroll_totp};
use crate::oidc::{bearer_user, invalid_token, no_store, p, AppState, Params, St, R};
use crate::store::{self, Session, User, OTP, PASSKEY, RECOVERY};

/// Clients whose user tokens may call the Account REST API.
const ACCOUNT_API_CLIENTS: &[&str] = &["lokoon-account-portal"];

pub fn browser_label(ua: &str) -> String {
    let browser = ["Edg/", "OPR/", "Firefox/", "Chrome/", "Safari/"]
        .iter()
        .find(|b| ua.contains(*b))
        .map(|b| match *b {
            "Edg/" => "Edge",
            "OPR/" => "Opera",
            other => other.trim_end_matches('/'),
        })
        .unwrap_or("Unknown browser");
    let os = [
        ("Windows", "Windows"),
        ("Android", "Android"),
        ("iPhone", "iOS"),
        ("iPad", "iOS"),
        ("Mac OS X", "macOS"),
        ("Linux", "Linux"),
    ]
    .iter()
    .find(|(k, _)| ua.contains(k))
    .map(|(_, v)| *v)
    .unwrap_or("Unknown OS");
    format!("{browser} on {os}")
}

async fn live_sessions(
    conn: &mut PgConnection,
    st: &AppState,
    user_id: Uuid,
) -> anyhow::Result<Vec<Session>> {
    let all: Vec<Session> = sqlx::query_as(
        "SELECT * FROM sessions WHERE user_id = $1 AND NOT revoked AND expires_at > now() ORDER BY last_seen DESC")
        .bind(user_id).fetch_all(conn).await?;
    Ok(all
        .into_iter()
        .filter(|s| store::session_alive(&st.cfg, s))
        .collect())
}

/// An admin role holder can't remove their last second factor.
async fn can_remove_factor(
    conn: &mut PgConnection,
    st: &AppState,
    user: &User,
    cred_id: Uuid,
) -> anyhow::Result<bool> {
    let creds = store::credentials(conn, user.id).await?;
    let others = creds
        .iter()
        .filter(|c| c.id != cred_id && (c.kind == OTP || c.kind == PASSKEY))
        .count();
    if others > 0 {
        return Ok(true);
    }
    let privileged = store::user_roles(conn, user.id)
        .await?
        .iter()
        .any(|(c, r)| c.is_none() && st.cfg.mfa_roles.contains(r));
    Ok(!privileged)
}

/// Replaces the user's recovery codes; returns the new ones (shown once).
async fn new_recovery_codes(conn: &mut PgConnection, user_id: Uuid) -> anyhow::Result<Vec<String>> {
    let codes = crypto::new_recovery_codes();
    let hashes: Vec<String> = codes
        .iter()
        .map(|c| sha256_hex(&crypto::normalize_recovery_code(c)))
        .collect();
    sqlx::query("DELETE FROM credentials WHERE user_id = $1 AND type = $2")
        .bind(user_id)
        .bind(RECOVERY)
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO credentials (id, user_id, type, user_label, credential_data) VALUES ($1,$2,$3,'Recovery codes',$4)")
        .bind(Uuid::new_v4()).bind(user_id).bind(RECOVERY).bind(json!({ "hashes": hashes }))
        .execute(&mut *conn).await?;
    Ok(codes)
}

// ---------- Account REST API (auth-service shapes) ----------

async fn api_user(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &str,
    headers: &HeaderMap,
) -> anyhow::Result<Option<(Value, User)>> {
    let found = bearer_user(st, conn, realm, headers).await?;
    Ok(found.filter(|(c, u)| {
        u.service_account_client_id.is_none()
            && c["azp"]
                .as_str()
                .is_some_and(|a| ACCOUNT_API_CLIENTS.contains(&a))
    }))
}

macro_rules! api_auth {
    ($st:expr, $conn:expr, $realm:expr, $headers:expr) => {
        match api_user($st, $conn, $realm, $headers).await? {
            Some(x) => x,
            None => return Ok(invalid_token()),
        }
    };
}

async fn profile(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(&st, &mut conn, &realm, &headers);
    Ok(no_store(
        Json(json!({
            "id": u.id, "username": u.username, "email": u.email, "firstName": u.first_name,
            "lastName": u.last_name, "emailVerified": u.email_verified, "attributes": u.attributes,
            "phoneNumber": u.phone_number.as_ref().filter(|_| u.phone_verified), "phoneVerified": u.phone_verified,
        }))
        .into_response(),
    ))
}

fn session_json(s: &Session, current: Option<&str>, clients: &[(String, String)]) -> Value {
    json!({
        "id": s.id, "ipAddress": s.ip, "started": s.auth_time.timestamp(), "lastAccess": s.last_seen.timestamp(),
        "expires": s.expires_at.timestamp(), "browser": browser_label(&s.user_agent),
        "current": current == Some(&s.id.to_string()),
        "clients": s.clients.iter().map(|c| json!({
            "clientId": c, "clientName": clients.iter().find(|(id, _)| id == c).map(|x| &x.1).unwrap_or(c),
            "userConsentRequired": false, "inUse": true, "offlineAccess": false,
        })).collect::<Vec<_>>(),
    })
}

async fn client_names(
    conn: &mut PgConnection,
    realm: &str,
) -> anyhow::Result<Vec<(String, String)>> {
    Ok(sqlx::query_as("SELECT client_id, CASE WHEN name = '' THEN client_id ELSE name END FROM clients WHERE realm = $1")
        .bind(realm).fetch_all(conn).await?)
}

async fn api_sessions(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let (claims, u) = api_auth!(&st, &mut conn, &realm, &headers);
    let names = client_names(&mut conn, &realm).await?;
    let list: Vec<Value> = live_sessions(&mut conn, &st, u.id)
        .await?
        .iter()
        .map(|s| session_json(s, claims["sid"].as_str(), &names))
        .collect();
    Ok(no_store(Json(list).into_response()))
}

async fn api_devices(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let (claims, u) = api_auth!(&st, &mut conn, &realm, &headers);
    let names = client_names(&mut conn, &realm).await?;
    let current = claims["sid"].as_str();
    let devices: Vec<Value> = live_sessions(&mut conn, &st, u.id).await?.iter().map(|s| {
        let label = browser_label(&s.user_agent);
        let (browser, os) = label.split_once(" on ").unwrap_or((&label, ""));
        json!({
            "id": s.id, "os": os, "osVersion": "", "browser": browser, "device": os,
            "lastAccess": s.last_seen.timestamp(), "current": current == Some(&s.id.to_string()),
            "ipAddress": s.ip, "mobile": matches!(os, "Android" | "iOS"),
            "sessions": [session_json(s, current, &names)],
        })
    }).collect();
    Ok(no_store(Json(devices).into_response()))
}

async fn api_delete_sessions(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Query(q): Query<Params>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (claims, u) = api_auth!(&st, &mut conn, &realm, &headers);
    let keep = (p(&q, "current") == "false")
        .then(|| claims["sid"].as_str().and_then(|s| Uuid::parse_str(s).ok()))
        .flatten();
    for s in live_sessions(&mut conn, &st, u.id).await? {
        if Some(s.id) != keep {
            store::revoke_session(&mut conn, s.id).await?;
        }
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn api_delete_session(
    State(st): St,
    Path((realm, id)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(&st, &mut conn, &realm, &headers);
    match store::get_session(&mut conn, id)
        .await?
        .filter(|s| s.user_id == u.id)
    {
        Some(s) => {
            store::revoke_session(&mut conn, s.id).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        None => Ok(StatusCode::NOT_FOUND.into_response()),
    }
}

async fn api_credentials(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(&st, &mut conn, &realm, &headers);
    let creds = store::credentials(&mut conn, u.id).await?;
    let meta = |kind: &str| -> Vec<Value> {
        creds.iter().filter(|c| c.kind == kind).map(|c| json!({ "credential": {
            "id": c.id, "type": c.kind, "userLabel": c.user_label, "createdDate": c.created_at.timestamp_millis(),
        }})).collect()
    };
    let mut out = vec![
        json!({ "type": "password", "category": "basic-authentication", "displayName": "Password",
                "helptext": "Sign in by entering your password.", "removeable": false,
                "updateAction": "UPDATE_PASSWORD", "createAction": "UPDATE_PASSWORD",
                "userCredentialMetadatas": if u.password_hash.is_some() { vec![json!({ "credential": {
                    "id": "password", "type": "password", "userLabel": "My password",
                    "createdDate": u.password_changed_at.map(|t| t.timestamp_millis()) }})] } else { vec![] } }),
        json!({ "type": OTP, "category": "two-factor", "displayName": "Authenticator application",
                "helptext": "Enter a verification code from an authenticator application.", "removeable": true,
                "createAction": "CONFIGURE_TOTP", "userCredentialMetadatas": meta(OTP) }),
        json!({ "type": PASSKEY, "category": "passwordless", "displayName": "Passkey",
                "helptext": "Use your device's screen lock or a security key to sign in.", "removeable": true,
                "createAction": "webauthn-register-passwordless", "userCredentialMetadatas": meta(PASSKEY) }),
    ];
    if creds.iter().any(|c| c.kind == RECOVERY) {
        out.push(
            json!({ "type": RECOVERY, "category": "two-factor", "displayName": "Recovery codes",
                         "removeable": true, "userCredentialMetadatas": meta(RECOVERY) }),
        );
    }
    Ok(no_store(Json(out).into_response()))
}

async fn api_delete_credential(
    State(st): St,
    Path((realm, id)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (claims, u) = api_auth!(&st, &mut conn, &realm, &headers);
    // Removing a factor needs a recent, multi-factor sign-in (stolen-token protection).
    let auth_time = claims["auth_time"].as_i64().unwrap_or(0);
    let amr: Vec<String> = serde_json::from_value(claims["amr"].clone()).unwrap_or_default();
    let has2 = store::has_second_factor(&store::credentials(&mut conn, u.id).await?);
    if Utc::now().timestamp() - auth_time > st.cfg.recent_auth_seconds || (has2 && !is_mfa(&amr)) {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "reauthentication_required" })),
        )
            .into_response());
    }
    if !can_remove_factor(&mut conn, &st, &u, id).await? {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "last_second_factor" })),
        )
            .into_response());
    }
    let r = sqlx::query("DELETE FROM credentials WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(u.id)
        .execute(&mut *conn)
        .await?;
    Ok(if r.rows_affected() == 1 {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
    .into_response())
}

async fn api_applications(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(&st, &mut conn, &realm, &headers);
    let rows: Vec<(String, String, String, Vec<String>, bool, bool)> = sqlx::query_as(
        "SELECT c.client_id, c.name, c.description, c.web_origins,
                EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = $1 AND NOT s.revoked AND s.expires_at > now()
                        AND c.client_id = ANY(s.clients)),
                EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.user_id = $1 AND r.client_id = c.client_id
                        AND r.offline AND NOT r.revoked AND r.expires_at > now())
         FROM clients c WHERE c.realm = $2 AND c.standard_flow AND c.enabled
           AND EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = $1 AND c.client_id = ANY(s.clients))
         ORDER BY c.client_id")
        .bind(u.id).bind(&realm).fetch_all(&mut *conn).await?;
    let out: Vec<Value> = rows.into_iter().map(|(id, name, desc, uris, in_use, offline)| json!({
        "clientId": id, "clientName": if name.is_empty() { id.clone() } else { name }, "description": desc,
        "effectiveUrl": uris.first().map(|u| u.trim_end_matches('*').to_string()),
        "inUse": in_use, "offlineAccess": offline, "userConsentRequired": false,
    })).collect();
    Ok(no_store(Json(out).into_response()))
}

async fn api_revoke_consent(
    State(st): St,
    Path((realm, client_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(&st, &mut conn, &realm, &headers);
    sqlx::query("UPDATE refresh_tokens SET revoked = TRUE WHERE user_id = $1 AND client_id = $2")
        .bind(u.id)
        .bind(&client_id)
        .execute(&mut *conn)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------- sign-in methods from the app (bearer + current password, JSON) ----------

fn api_error(status: StatusCode, error: &str, desc: &str) -> R {
    Ok(no_store(
        (
            status,
            Json(json!({ "error": error, "error_description": desc })),
        )
            .into_response(),
    ))
}

/// Seconds after sign-in during which an account without a password (phone sign-up, social
/// sign-in) may change its sign-in methods: it has no password to confirm with.
const FRESH_SIGN_IN_SECS: i64 = 300;

/// Re-authentication for sign-in method changes: a stolen access token alone can't change them.
/// Wrong guesses count toward the account lockout.
async fn current_password_ok(
    st: &AppState,
    conn: &mut PgConnection,
    claims: &Value,
    u: &User,
    body: &Value,
) -> anyhow::Result<bool> {
    if u.password_hash.is_none() {
        let auth_time = claims["auth_time"].as_i64().unwrap_or(0);
        return Ok(!crate::flow::locked(u)
            && chrono::Utc::now().timestamp() - auth_time <= FRESH_SIGN_IN_SECS);
    }
    let given = body["current_password"].as_str().unwrap_or("");
    let ok = !crate::flow::locked(u)
        && crypto::verify_password_async(u.password_hash.as_deref(), given).await;
    if !ok && !crate::flow::locked(u) {
        crate::flow::record_failure(conn, &st.cfg, u.id).await?;
    }
    Ok(ok)
}

macro_rules! reauth {
    ($st:expr, $conn:expr, $claims:expr, $u:expr, $body:expr) => {
        if !current_password_ok($st, $conn, $claims, $u, $body).await? {
            let desc = if $u.password_hash.is_some() {
                "Current password is incorrect."
            } else {
                "Sign in again, then retry within 5 minutes."
            };
            return api_error(StatusCode::FORBIDDEN, "invalid_password", desc);
        }
    };
}

async fn api_password(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (claims, u) = api_auth!(&st, &mut conn, &realm, &headers);
    reauth!(&st, &mut conn, &claims, &u, &body);
    let new = body["new_password"].as_str().unwrap_or("");
    let errors = change_password(&mut conn, &st.cfg, &u, new, new).await?;
    if !errors.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "password_rejected",
            &errors.join(" "),
        );
    }
    // Other devices must sign in again with the new password.
    let sid = claims["sid"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .unwrap_or_default();
    sqlx::query("UPDATE sessions SET revoked = TRUE WHERE user_id = $1 AND id <> $2")
        .bind(u.id)
        .bind(sid)
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE refresh_tokens SET revoked = TRUE WHERE user_id = $1 AND session_id <> $2")
        .bind(u.id)
        .bind(sid)
        .execute(&mut *conn)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Without `secret`: a fresh secret and its otpauth URI (show as QR). With `secret` + `code`: enroll;
/// the first second factor also returns recovery codes.
async fn api_totp(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (claims, u) = api_auth!(&st, &mut conn, &realm, &headers);
    reauth!(&st, &mut conn, &claims, &u, &body);
    let Some(secret) = body["secret"].as_str().filter(|s| !s.is_empty()) else {
        let secret = crypto::new_totp_secret();
        let account = u.email.clone().unwrap_or(u.username.clone());
        let (uri, qr) = crate::flow::totp_enrollment(&secret, &account);
        return Ok(no_store(
            Json(json!({ "secret": secret, "uri": uri, "qr_svg": qr })).into_response(),
        ));
    };
    let code = body["code"].as_str().unwrap_or("");
    let label = body["label"].as_str().unwrap_or("Authenticator");
    if let Some(err) = enroll_totp(&mut conn, &st.cfg, u.id, secret, code, label).await? {
        return api_error(StatusCode::BAD_REQUEST, "invalid_code", err);
    }
    let has_codes = store::credentials(&mut conn, u.id)
        .await?
        .iter()
        .any(|c| c.kind == RECOVERY);
    let codes = if has_codes {
        vec![]
    } else {
        new_recovery_codes(&mut conn, u.id).await?
    };
    Ok(no_store(
        Json(json!({ "recovery_codes": codes })).into_response(),
    ))
}

/// Sends a code to a new number (current password needed). The number is saved by `phone/verify`.
async fn api_phone(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (claims, u) = api_auth!(&st, &mut conn, &realm, &headers);
    reauth!(&st, &mut conn, &claims, &u, &body);
    let Some(phone) = crate::phone::normalize(&st.cfg, body["phone"].as_str().unwrap_or("")) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_phone",
            "Enter the number in international format, starting with + and the country code.",
        );
    };
    if !crate::phone::ready(&st.cfg) {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "sms_unavailable",
            "Text messages aren't set up on this server.",
        );
    }
    let Some(code) =
        crate::phone::issue(&mut conn, &st.cfg, &realm, &phone, "verify", Some(u.id)).await?
    else {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "A code was sent recently. Wait a minute before asking again.",
        );
    };
    drop(conn);
    let text = crate::phone::code_text(&code);
    if let Err(e) = crate::phone::send(&st.cfg, &st.pool, &st.http, &phone, &text).await {
        tracing::error!("verification SMS not sent: {e:#}");
        return api_error(
            StatusCode::BAD_GATEWAY,
            "sms_unavailable",
            "We couldn't send a text message right now. Try again later.",
        );
    }
    Ok(no_store(
        Json(json!({ "phone": phone, "expires_in": crate::phone::CODE_TTL_MINUTES * 60 }))
            .into_response(),
    ))
}

/// The code from `phone`: saves the number as verified (then usable for sign-in).
async fn api_phone_verify(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(&st, &mut conn, &realm, &headers);
    let phone =
        crate::phone::normalize(&st.cfg, body["phone"].as_str().unwrap_or("")).unwrap_or_default();
    let code = body["code"].as_str().unwrap_or("");
    let checked = crate::phone::check(
        &mut conn,
        &st.cfg,
        &realm,
        &phone,
        "verify",
        Some(u.id),
        code,
    )
    .await?;
    let used = match checked {
        Some((id, Some(uid), true)) if uid == u.id => crate::phone::consume(&mut conn, id).await?,
        _ => false,
    };
    if !used {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_code",
            "That code is wrong or has expired.",
        );
    }
    let saved =
        sqlx::query("UPDATE users SET phone_number = $2, phone_verified = TRUE WHERE id = $1")
            .bind(u.id)
            .bind(&phone)
            .execute(&mut *conn)
            .await;
    match saved {
        Ok(_) => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => api_error(
            StatusCode::CONFLICT,
            "phone_in_use",
            "This number belongs to another account.",
        ),
        Err(e) => Err(e.into()),
    }
}

async fn api_phone_delete(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (claims, u) = api_auth!(&st, &mut conn, &realm, &headers);
    reauth!(&st, &mut conn, &claims, &u, &body);
    if u.password_hash.is_none() && u.phone_verified {
        // ponytail: social-only links aren't counted; set a password first, then remove the number.
        return api_error(
            StatusCode::CONFLICT,
            "phone_needed",
            "This number is how you sign in. Set a password first, then remove it.",
        );
    }
    sqlx::query("UPDATE users SET phone_number = NULL, phone_verified = FALSE WHERE id = $1")
        .bind(u.id)
        .execute(&mut *conn)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn api_recovery_codes(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (claims, u) = api_auth!(&st, &mut conn, &realm, &headers);
    reauth!(&st, &mut conn, &claims, &u, &body);
    let codes = new_recovery_codes(&mut conn, u.id).await?;
    Ok(no_store(
        Json(json!({ "recovery_codes": codes })).into_response(),
    ))
}

/// Adds a passkey from the app (its origin must be in WEBAUTHN_ORIGINS). Without `credential`:
/// the options for navigator.credentials.create() and a `passkey_state` (current password
/// needed). With `passkey_state` + `credential` (+ `label`): saves the passkey.
async fn api_passkey(
    State(st): St,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (claims, u) = api_auth!(&st, &mut conn, &realm, &headers);
    let credential = body["credential"].to_string();
    if body["credential"].is_null() {
        reauth!(&st, &mut conn, &claims, &u, &body);
        let (options, state) = crate::passkey::reg_start(&st, &mut conn, &u).await?;
        return Ok(no_store(
            Json(json!({ "options": options, "passkey_state": state })).into_response(),
        ));
    }
    let state = body["passkey_state"].as_str().unwrap_or("");
    let label = body["label"].as_str().unwrap_or("Passkey");
    let credential = match &body["credential"] {
        Value::String(s) => s.clone(),
        _ => credential,
    };
    match crate::passkey::reg_finish(&st, &mut conn, &u, state, &credential, label).await? {
        Ok(()) => Ok(StatusCode::CREATED.into_response()),
        Err(msg) => api_error(StatusCode::BAD_REQUEST, "invalid_passkey", msg),
    }
}

/// Google, Apple, Microsoft and GitHub: which are set up here, and which this account is linked to
/// (signing in with one whose verified email is the account's links it).
async fn api_linked(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(&st, &mut conn, &realm, &headers);
    let linked: Vec<(String, String)> = sqlx::query_as(
        "SELECT provider, provider_username FROM federated_identities WHERE user_id = $1",
    )
    .bind(u.id)
    .fetch_all(&mut *conn)
    .await?;
    let configured = st.cfg.social.public();
    let out: Vec<Value> = ["google", "apple", "microsoft", "github"]
        .iter()
        .filter(|p| configured.get(**p).is_some() || linked.iter().any(|(l, _)| l == *p))
        .map(|p| {
            let l = linked.iter().find(|(a, _)| a == p);
            json!({ "provider": p, "connected": l.is_some(), "linkedAs": l.map(|x| &x.1) })
        })
        .collect();
    Ok(no_store(Json(out).into_response()))
}

/// Unlinks a provider, unless it's the account's only way to sign in.
async fn api_unlink(
    State(st): St,
    Path((realm, provider)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(&st, &mut conn, &realm, &headers);
    let others: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM federated_identities WHERE user_id = $1 AND provider <> $2",
    )
    .bind(u.id)
    .bind(&provider)
    .fetch_one(&mut *conn)
    .await?;
    let has_passkey = store::credentials(&mut conn, u.id)
        .await?
        .iter()
        .any(|c| c.kind == PASSKEY);
    if !(u.password_hash.is_some() || u.phone_verified || has_passkey || others > 0) {
        return api_error(
            StatusCode::CONFLICT,
            "only_sign_in_method",
            "Add a password or a passkey before unlinking your only way to sign in.",
        );
    }
    sqlx::query("DELETE FROM federated_identities WHERE user_id = $1 AND provider = $2")
        .bind(u.id)
        .bind(&provider)
        .execute(&mut *conn)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub fn router() -> Router<Arc<AppState>> {
    let a = "/realms/{realm}/account";
    Router::new()
        .route(a, get(profile))
        .route(
            &format!("{a}/sessions"),
            get(api_sessions).delete(api_delete_sessions),
        )
        .route(&format!("{a}/sessions/devices"), get(api_devices))
        .route(&format!("{a}/sessions/{{id}}"), delete(api_delete_session))
        .route(&format!("{a}/credentials"), get(api_credentials))
        .route(
            &format!("{a}/credentials/{{id}}"),
            delete(api_delete_credential),
        )
        .route(&format!("{a}/password"), post(api_password))
        .route(&format!("{a}/totp"), post(api_totp))
        .route(&format!("{a}/passkey"), post(api_passkey))
        .route(&format!("{a}/linked-accounts"), get(api_linked))
        .route(
            &format!("{a}/linked-accounts/{{provider}}"),
            delete(api_unlink),
        )
        .route(&format!("{a}/recovery-codes"), post(api_recovery_codes))
        .route(
            &format!("{a}/phone"),
            post(api_phone).delete(api_phone_delete),
        )
        .route(&format!("{a}/phone/verify"), post(api_phone_verify))
        .route(&format!("{a}/applications"), get(api_applications))
        .route(
            &format!("{a}/applications/{{client}}/consent"),
            delete(api_revoke_consent),
        )
}

#[cfg(test)]
mod tests {
    #[test]
    fn browser_labels() {
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36";
        assert_eq!(super::browser_label(ua), "Chrome on Windows");
        assert_eq!(super::browser_label(""), "Unknown browser on Unknown OS");
    }
}
