//! Self-service: the server-rendered security console (/realms/{r}/account, SSO-cookie auth) and the
//! OIDC Account REST API used by the account portal (bearer auth).

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Form, Json, Router};
use axum_extra::extract::cookie::CookieJar;
use chrono::Utc;
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::claims::is_mfa;
use crate::crypto::{self, sha256_hex};
use crate::flow::{
    change_password, enroll_totp, login_for, login_providers, password_page, totp_setup_page,
};
use crate::oidc::{
    bearer_user, invalid_token, no_store, not_found, p, redirect, AppState, Params, St, R,
    SESSION_COOKIE,
};
use crate::pages::{message, render};
use crate::passkey;
use crate::store::{self, Realm, Session, User, OTP, PASSKEY, RECOVERY};

/// Clients whose user tokens may call the Account REST API.
const ACCOUNT_API_CLIENTS: &[&str] = &["account-console", "lokoon-account-portal"];

fn csrf_for(st: &AppState, sid: Uuid) -> String {
    sha256_hex(&format!("{}:account-csrf:{sid}", st.cfg.secret_key))[..32].to_string()
}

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

/// Keeps at least one way to sign in.
async fn can_unlink(conn: &mut PgConnection, user: &User, alias: &str) -> anyhow::Result<bool> {
    let other_links: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM federated_identities WHERE user_id = $1 AND provider <> $2",
    )
    .bind(user.id)
    .bind(alias)
    .fetch_one(&mut *conn)
    .await?;
    let has_passkey = store::credentials(conn, user.id)
        .await?
        .iter()
        .any(|c| c.kind == PASSKEY);
    Ok(user.password_hash.is_some() || other_links > 0 || has_passkey)
}

// ---------- HTML console ----------

struct Ctx {
    realm: Realm,
    sess: Session,
    user: User,
    csrf: String,
    base: String,
}

/// Signed-in console context, or the response that signs the user in first.
async fn console_ctx(
    st: &AppState,
    realm: &str,
    jar: &CookieJar,
    ret: &str,
    recent: bool,
) -> anyhow::Result<Result<Ctx, Response>> {
    let mut conn = st.pool.acquire().await?;
    let Some(realm) = store::get_realm(&mut conn, realm).await? else {
        return Ok(Err(not_found()));
    };
    let sess = match jar.get(SESSION_COOKIE) {
        Some(c) => store::session_by_cookie(&mut conn, &realm.name, c.value()).await?,
        None => None,
    };
    let active = store::active_session(&mut conn, &st.cfg, sess).await?;
    let fresh = active.as_ref().is_some_and(|(s, _)| {
        (Utc::now() - s.auth_time).num_seconds() <= st.cfg.recent_auth_seconds
    });
    match active {
        Some((sess, user)) if !recent || fresh => {
            let csrf = csrf_for(st, sess.id);
            let base = format!("/realms/{}/account/console", realm.name);
            Ok(Ok(Ctx {
                realm,
                sess,
                user,
                csrf,
                base,
            }))
        }
        found => {
            let resp = login_for(st, &mut conn, &realm, jar.clone(), ret, found.is_some()).await;
            Ok(Err(resp.unwrap_or_else(|e| e.into_response())))
        }
    }
}

fn check_csrf(ctx: &Ctx, f: &Params) -> Option<Response> {
    (!crypto::ct_eq(p(f, "csrf"), &ctx.csrf)).then(|| {
        message(
            "We are sorry...",
            "Your session expired. Reload the page and try again.",
            StatusCode::BAD_REQUEST,
        )
    })
}

async fn console(st: &AppState, realm: &str, jar: CookieJar, q: &Params) -> R {
    let ret = format!("/realms/{realm}/account");
    let ctx = match console_ctx(st, realm, &jar, &ret, false).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    let mut conn = st.pool.acquire().await?;
    let creds = store::credentials(&mut conn, ctx.user.id).await?;
    let list = |kind: &str| -> Vec<Value> {
        creds.iter().filter(|c| c.kind == kind).map(|c| json!({
            "id": c.id, "label": c.user_label, "created": c.created_at.format("%Y-%m-%d").to_string(),
        })).collect()
    };
    let recovery_left = creds
        .iter()
        .find(|c| c.kind == RECOVERY)
        .map(|c| c.credential_data["hashes"].as_array().map_or(0, Vec::len));
    let linked: Vec<(String, String)> = sqlx::query_as(
        "SELECT provider, provider_username FROM federated_identities WHERE user_id = $1",
    )
    .bind(ctx.user.id)
    .fetch_all(&mut *conn)
    .await?;
    let providers: Vec<Value> = login_providers(&mut conn, realm).await?.into_iter().map(|(alias, name)| {
        let l = linked.iter().find(|(a, _)| *a == alias);
        json!({ "alias": alias, "name": name, "linked": l.is_some(), "linked_as": l.map(|x| &x.1),
                "link_url": format!("{}/linked/{alias}/link", ctx.base) })
    }).collect();
    let sessions: Vec<Value> = live_sessions(&mut conn, st, ctx.user.id).await?.iter().map(|s| json!({
        "id": s.id, "browser": browser_label(&s.user_agent), "ip": s.ip, "current": s.id == ctx.sess.id,
        "last": s.last_seen.format("%Y-%m-%d %H:%M UTC").to_string(),
    })).collect();
    let info = match p(q, "done") {
        "password" => "Your password has been updated.",
        "totp" => "Authenticator app added.",
        "passkey" => "Passkey added.",
        "removed" => "Removed.",
        "session" => "Session signed out.",
        "unlinked" => "Account unlinked.",
        "linked" => "Account linked.",
        _ => "",
    };
    let error = match p(q, "error") {
        "last-factor" => {
            "Your role requires two-step verification, so you can't remove your last method."
        }
        "last-login" => "You can't unlink your only way to sign in. Set a password first.",
        "link-taken" => "That account is already linked to a different Lokoon user.",
        _ => "",
    };
    let back_url = std::env::var("ACCOUNT_PORTAL_URL").ok();
    Ok(render(
        "account.html",
        StatusCode::OK,
        minijinja::context! {
            title => "Signing in & security", wide => true, user => json!({
                "email": ctx.user.email, "username": ctx.user.username }),
            base => &ctx.base, csrf => &ctx.csrf, info, error, back_url,
            logout_url => format!("/realms/{realm}/protocol/openid-connect/logout"),
            has_password => ctx.user.password_hash.is_some(),
            password_changed => ctx.user.password_changed_at.map(|t| t.format("%Y-%m-%d").to_string()),
            otps => list(OTP), passkeys => list(PASSKEY), recovery_left, providers, sessions,
        },
    ))
}

async fn console_get(
    State(st): St,
    Path(realm): Path<String>,
    jar: CookieJar,
    Query(q): Query<Params>,
    headers: HeaderMap,
) -> R {
    if crate::oidc::bearer(&headers).is_some() {
        return profile(&st, &realm, &headers).await;
    }
    console(&st, &realm, jar, &q).await
}

async fn console_any(
    State(st): St,
    Path((realm, _rest)): Path<(String, String)>,
    jar: CookieJar,
    Query(q): Query<Params>,
) -> R {
    console(&st, &realm, jar, &q).await
}

fn done(realm: &str, what: &str) -> Response {
    redirect(
        StatusCode::SEE_OTHER,
        &format!("/realms/{realm}/account?{what}"),
    )
}

async fn password_get(State(st): St, Path(realm): Path<String>, jar: CookieJar) -> R {
    let ret = format!("/realms/{realm}/account/console/password");
    let ctx = match console_ctx(&st, &realm, &jar, &ret, true).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    Ok(password_page(
        &ret,
        &[],
        "",
        false,
        Some(&ctx.csrf),
        "Change password",
    ))
}

async fn password_post(
    State(st): St,
    Path(realm): Path<String>,
    jar: CookieJar,
    Form(f): Form<Params>,
) -> R {
    let ret = format!("/realms/{realm}/account/console/password");
    let ctx = match console_ctx(&st, &realm, &jar, &ret, true).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    if let Some(r) = check_csrf(&ctx, &f) {
        return Ok(r);
    }
    let mut conn = st.pool.acquire().await?;
    let errors = change_password(
        &mut conn,
        &st.cfg,
        &ctx.user,
        p(&f, "password-new"),
        p(&f, "password-confirm"),
    )
    .await?;
    if !errors.is_empty() {
        return Ok(password_page(
            &ret,
            &errors,
            "",
            false,
            Some(&ctx.csrf),
            "Change password",
        ));
    }
    // Other devices must sign in again with the new password.
    sqlx::query("UPDATE sessions SET revoked = TRUE WHERE user_id = $1 AND id <> $2")
        .bind(ctx.user.id)
        .bind(ctx.sess.id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE refresh_tokens SET revoked = TRUE WHERE user_id = $1 AND session_id <> $2")
        .bind(ctx.user.id)
        .bind(ctx.sess.id)
        .execute(&mut *conn)
        .await?;
    Ok(done(&realm, "done=password"))
}

async fn totp_get(State(st): St, Path(realm): Path<String>, jar: CookieJar) -> R {
    let ret = format!("/realms/{realm}/account/console/totp");
    let ctx = match console_ctx(&st, &realm, &jar, &ret, true).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    let account = ctx.user.email.clone().unwrap_or(ctx.user.username.clone());
    Ok(totp_setup_page(
        &ret,
        &crypto::new_totp_secret(),
        "",
        "",
        Some(&ctx.csrf),
        &account,
    ))
}

async fn totp_post(
    State(st): St,
    Path(realm): Path<String>,
    jar: CookieJar,
    Form(f): Form<Params>,
) -> R {
    let ret = format!("/realms/{realm}/account/console/totp");
    let ctx = match console_ctx(&st, &realm, &jar, &ret, true).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    if let Some(r) = check_csrf(&ctx, &f) {
        return Ok(r);
    }
    let mut conn = st.pool.acquire().await?;
    let secret = p(&f, "totpSecret");
    if let Some(err) = enroll_totp(
        &mut conn,
        &st.cfg,
        ctx.user.id,
        secret,
        p(&f, "totp"),
        p(&f, "userLabel"),
    )
    .await?
    {
        let account = ctx.user.email.clone().unwrap_or(ctx.user.username.clone());
        return Ok(totp_setup_page(
            &ret,
            secret,
            "",
            err,
            Some(&ctx.csrf),
            &account,
        ));
    }
    // First second factor: hand out recovery codes right away.
    let has_codes = store::credentials(&mut conn, ctx.user.id)
        .await?
        .iter()
        .any(|c| c.kind == RECOVERY);
    if !has_codes {
        return recovery_page(&st, &mut conn, &ctx).await;
    }
    Ok(done(&realm, "done=totp"))
}

async fn passkey_get(State(st): St, Path(realm): Path<String>, jar: CookieJar) -> R {
    let ret = format!("/realms/{realm}/account/console/passkey");
    let ctx = match console_ctx(&st, &realm, &jar, &ret, true).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    let mut conn = st.pool.acquire().await?;
    let (opts, state) = passkey::reg_start(&st, &mut conn, &ctx.user).await?;
    let action = format!("{ret}?w={state}");
    Ok(passkey::page(
        "register",
        "Add a passkey",
        "Use your device's screen lock, fingerprint or a security key.",
        &opts,
        &action,
        Some(&ctx.csrf),
        Some(&format!("/realms/{realm}/account")),
        "",
    ))
}

async fn passkey_post(
    State(st): St,
    Path(realm): Path<String>,
    jar: CookieJar,
    Query(q): Query<Params>,
    Form(f): Form<Params>,
) -> R {
    let ret = format!("/realms/{realm}/account/console/passkey");
    let ctx = match console_ctx(&st, &realm, &jar, &ret, true).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    if let Some(r) = check_csrf(&ctx, &f) {
        return Ok(r);
    }
    let mut conn = st.pool.acquire().await?;
    match passkey::reg_finish(
        &st,
        &mut conn,
        &ctx.user,
        p(&q, "w"),
        p(&f, "credential"),
        p(&f, "userLabel"),
    )
    .await?
    {
        Ok(()) => Ok(done(&realm, "done=passkey")),
        Err(msg) => {
            let (opts, state) = passkey::reg_start(&st, &mut conn, &ctx.user).await?;
            Ok(passkey::page(
                "register",
                "Add a passkey",
                "",
                &opts,
                &format!("{ret}?w={state}"),
                Some(&ctx.csrf),
                Some(&format!("/realms/{realm}/account")),
                msg,
            ))
        }
    }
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

async fn recovery_page(st: &AppState, conn: &mut PgConnection, ctx: &Ctx) -> R {
    let codes = new_recovery_codes(conn, ctx.user.id).await?;
    let _ = st;
    Ok(render(
        "recovery.html",
        StatusCode::OK,
        minijinja::context! {
            title => "Recovery codes", codes, csrf => &ctx.csrf,
            action => format!("/realms/{}/account/console/recovery-codes/saved", ctx.realm.name),
        },
    ))
}

async fn recovery_post(
    State(st): St,
    Path(realm): Path<String>,
    jar: CookieJar,
    Form(f): Form<Params>,
) -> R {
    let ret = format!("/realms/{realm}/account");
    let ctx = match console_ctx(&st, &realm, &jar, &ret, true).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    if let Some(r) = check_csrf(&ctx, &f) {
        return Ok(r);
    }
    let mut conn = st.pool.acquire().await?;
    recovery_page(&st, &mut conn, &ctx).await
}

async fn recovery_saved(Path(realm): Path<String>) -> Response {
    done(&realm, "done=totp")
}

async fn credential_delete(
    State(st): St,
    Path((realm, id)): Path<(String, Uuid)>,
    jar: CookieJar,
    Form(f): Form<Params>,
) -> R {
    let ret = format!("/realms/{realm}/account");
    let ctx = match console_ctx(&st, &realm, &jar, &ret, true).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    if let Some(r) = check_csrf(&ctx, &f) {
        return Ok(r);
    }
    let mut conn = st.pool.acquire().await?;
    if !can_remove_factor(&mut conn, &st, &ctx.user, id).await? {
        return Ok(done(&realm, "error=last-factor"));
    }
    sqlx::query("DELETE FROM credentials WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(ctx.user.id)
        .execute(&mut *conn)
        .await?;
    Ok(done(&realm, "done=removed"))
}

async fn session_delete(
    State(st): St,
    Path((realm, id)): Path<(String, Uuid)>,
    jar: CookieJar,
    Form(f): Form<Params>,
) -> R {
    let ret = format!("/realms/{realm}/account");
    let ctx = match console_ctx(&st, &realm, &jar, &ret, false).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    if let Some(r) = check_csrf(&ctx, &f) {
        return Ok(r);
    }
    let mut conn = st.pool.acquire().await?;
    if store::get_session(&mut conn, id)
        .await?
        .is_some_and(|s| s.user_id == ctx.user.id)
    {
        store::revoke_session(&mut conn, id).await?;
    }
    Ok(done(&realm, "done=session"))
}

async fn unlink(
    State(st): St,
    Path((realm, alias)): Path<(String, String)>,
    jar: CookieJar,
    Form(f): Form<Params>,
) -> R {
    let ret = format!("/realms/{realm}/account");
    let ctx = match console_ctx(&st, &realm, &jar, &ret, true).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    if let Some(r) = check_csrf(&ctx, &f) {
        return Ok(r);
    }
    let mut conn = st.pool.acquire().await?;
    if !can_unlink(&mut conn, &ctx.user, &alias).await? {
        return Ok(done(&realm, "error=last-login"));
    }
    sqlx::query("DELETE FROM federated_identities WHERE user_id = $1 AND provider = $2")
        .bind(ctx.user.id)
        .bind(&alias)
        .execute(&mut *conn)
        .await?;
    Ok(done(&realm, "done=unlinked"))
}

async fn link_start(
    State(st): St,
    Path((realm, alias)): Path<(String, String)>,
    jar: CookieJar,
) -> R {
    let ret = format!("/realms/{realm}/account");
    let ctx = match console_ctx(&st, &realm, &jar, &ret, true).await? {
        Ok(c) => c,
        Err(r) => return Ok(r),
    };
    crate::broker::start_link(&st, &realm, &alias, ctx.user.id, jar).await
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

async fn profile(st: &AppState, realm: &str, headers: &HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(st, &mut conn, realm, headers);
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
    let console = format!("{}/account", st.cfg.issuer(&realm));
    let mut out = vec![
        json!({ "type": "password", "category": "basic-authentication", "displayName": "Password",
                "helptext": "Sign in by entering your password.", "removeable": false,
                "updateAction": "UPDATE_PASSWORD", "createAction": format!("{console}/console/password"),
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

async fn api_linked(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(&st, &mut conn, &realm, &headers);
    let linked: Vec<(String, String)> = sqlx::query_as(
        "SELECT provider, provider_username FROM federated_identities WHERE user_id = $1",
    )
    .bind(u.id)
    .fetch_all(&mut *conn)
    .await?;
    let out: Vec<Value> = login_providers(&mut conn, &realm).await?.into_iter().map(|(alias, name)| {
        let l = linked.iter().find(|(a, _)| *a == alias);
        json!({ "providerAlias": alias, "providerName": alias, "displayName": name, "social": true,
                "connected": l.is_some(), "linkedUsername": l.map(|x| &x.1) })
    }).collect();
    Ok(no_store(Json(out).into_response()))
}

async fn api_unlink(
    State(st): St,
    Path((realm, alias)): Path<(String, String)>,
    headers: HeaderMap,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(&st, &mut conn, &realm, &headers);
    if !can_unlink(&mut conn, &u, &alias).await? {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "You can't unlink your only way to sign in" })),
        )
            .into_response());
    }
    sqlx::query("DELETE FROM federated_identities WHERE user_id = $1 AND provider = $2")
        .bind(u.id)
        .bind(&alias)
        .execute(&mut *conn)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn api_applications(State(st): St, Path(realm): Path<String>, headers: HeaderMap) -> R {
    let mut conn = st.pool.acquire().await?;
    let (_, u) = api_auth!(&st, &mut conn, &realm, &headers);
    let rows: Vec<(String, String, String, Vec<String>, bool, bool)> = sqlx::query_as(
        "SELECT c.client_id, c.name, c.description, c.redirect_uris,
                EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = $1 AND NOT s.revoked AND s.expires_at > now()
                        AND c.client_id = ANY(s.clients)),
                EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.user_id = $1 AND r.client_id = c.client_id
                        AND r.offline AND NOT r.revoked AND r.expires_at > now())
         FROM clients c WHERE c.realm = $2 AND c.standard_flow AND c.enabled AND c.client_id <> 'account-console'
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

pub fn router() -> Router<Arc<AppState>> {
    let a = "/realms/{realm}/account";
    let c = "/realms/{realm}/account/console";
    Router::new()
        .route(a, get(console_get))
        .route(&format!("{a}/"), get(console_get))
        .route(&format!("{a}/account-security/{{*rest}}"), get(console_any))
        .route(
            &format!("{c}/password"),
            get(password_get).post(password_post),
        )
        .route(&format!("{c}/totp"), get(totp_get).post(totp_post))
        .route(&format!("{c}/passkey"), get(passkey_get).post(passkey_post))
        .route(&format!("{c}/recovery-codes"), post(recovery_post))
        .route(&format!("{c}/recovery-codes/saved"), post(recovery_saved))
        .route(
            &format!("{c}/credentials/{{id}}/delete"),
            post(credential_delete),
        )
        .route(&format!("{c}/sessions/{{id}}/delete"), post(session_delete))
        .route(&format!("{c}/linked/{{alias}}/unlink"), post(unlink))
        .route(&format!("{c}/linked/{{alias}}/link"), get(link_start))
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
        .route(&format!("{a}/linked-accounts"), get(api_linked))
        .route(
            &format!("{a}/linked-accounts/{{alias}}"),
            delete(api_unlink),
        )
        .route(&format!("{a}/password"), post(api_password))
        .route(&format!("{a}/totp"), post(api_totp))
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
