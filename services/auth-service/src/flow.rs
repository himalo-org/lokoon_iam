//! Interactive browser login: authorization endpoint, password / OTP / recovery-code steps,
//! required actions (UPDATE_PASSWORD, CONFIGURE_TOTP, VERIFY_EMAIL, webauthn-register-passwordless),
//! registration, password reset, magic links and email action tokens.
//!
//! Flow state travels in a sealed (HMAC) blob `s` in the URL, bound to the LOKOON_AUTH cookie so a
//! blob can't be replayed from another browser (login CSRF). Nothing is stored until a session exists.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Form, Router};
use axum_extra::extract::cookie::CookieJar;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::claims::is_mfa;
use crate::config::Config;
use crate::crypto::{self, new_token, sha256_hex};
use crate::mail;
use crate::oidc::{
    cookie, issue_code, not_found, open_session, p, redirect, removal, touch_session, uri_allowed,
    with_params, AppState, CodeRequest, Params, St, R, SESSION_COOKIE,
};
use crate::pages::{confirm, message, message_link, render};
use crate::store::{self, Realm, User, OTP, PASSKEY, RECOVERY};

pub const AUTH_COOKIE: &str = "LOKOON_AUTH";
const FLOW_TTL: i64 = 1800;
const GENERIC_LOGIN_ERROR: &str = "Invalid username or password.";
const TIMED_OUT: (&str, &str) = (
    "Your login attempt timed out",
    "Go back to the application and try again.",
);
pub const MFA_ACR: &[&str] = &["2", "mfa", "aal2", "mfa", "silver", "gold"];
pub const UPDATE_PASSWORD: &str = "UPDATE_PASSWORD";
pub const CONFIGURE_TOTP: &str = "CONFIGURE_TOTP";
pub const VERIFY_EMAIL: &str = "VERIFY_EMAIL";
pub const REGISTER_PASSKEY: &str = "webauthn-register-passwordless";
pub const ACTIONS: &[&str] = &[
    UPDATE_PASSWORD,
    CONFIGURE_TOTP,
    VERIFY_EMAIL,
    REGISTER_PASSKEY,
];

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Flow {
    pub realm: String,
    /// sha256 of the LOKOON_AUTH cookie this flow belongs to.
    pub ck: String,
    // OAuth request answered at the end (None: account console or an email action link).
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub scope: String,
    /// acr_values asked for MFA (step-up).
    pub mfa: bool,
    /// Where to go afterwards when there's no client (account console, action-link redirect).
    pub ret: Option<String>,
    /// false: email action link — perform the actions, don't sign in.
    pub session: bool,
    pub uid: Option<Uuid>,
    pub amr: Vec<String>,
    pub remember: bool,
    /// Actions forced by an email link, in addition to the user's own required actions.
    pub actions: Vec<String>,
    /// Actions finished (or emails sent) in this flow.
    pub done: Vec<String>,
}

// ---------- flow plumbing ----------

pub fn seal_flow(cfg: &Config, f: &Flow) -> String {
    crypto::seal(
        serde_json::to_value(f).expect("serializable"),
        &cfg.secret_key,
        "flow",
        FLOW_TTL,
    )
}

/// Ensures the browser has an auth cookie; returns (jar, cookie hash).
pub fn auth_cookie(cfg: &Config, realm: &str, jar: CookieJar) -> (CookieJar, String) {
    if let Some(c) = jar.get(AUTH_COOKIE).filter(|c| c.value().len() >= 32) {
        let ck = sha256_hex(c.value());
        return (jar, ck);
    }
    let v = new_token();
    let ck = sha256_hex(&v);
    (jar.add(cookie(cfg, realm, AUTH_COOKIE, v, None)), ck)
}

pub fn open_flow(cfg: &Config, realm: &str, jar: &CookieJar, s: &str) -> Result<Flow, Response> {
    let timed_out = || message(TIMED_OUT.0, TIMED_OUT.1, StatusCode::BAD_REQUEST);
    let flow: Flow = crypto::open(s, &cfg.secret_key, "flow")
        .and_then(|v| serde_json::from_value(v).ok())
        .ok_or_else(timed_out)?;
    let bound = jar
        .get(AUTH_COOKIE)
        .is_some_and(|c| crypto::ct_eq(&sha256_hex(c.value()), &flow.ck));
    if flow.realm != realm || !bound {
        return Err(message("We are sorry...",
            "Cookie not found or this sign-in was started in another browser. Go back to the application and try again.",
            StatusCode::BAD_REQUEST));
    }
    Ok(flow)
}

pub fn flow_url(cfg: &Config, f: &Flow, action: &str, extra: &[(&str, Option<&str>)]) -> String {
    let s = seal_flow(cfg, f);
    let mut params = extra.to_vec();
    params.push(("s", Some(&s)));
    with_params(
        &format!("/realms/{}/login-actions/{action}", f.realm),
        &params,
    )
}

async fn has_mfa_role(conn: &mut PgConnection, cfg: &Config, user: &User) -> anyhow::Result<bool> {
    Ok(store::user_roles(conn, user.id)
        .await?
        .iter()
        .any(|(c, r)| c.is_none() && cfg.mfa_roles.contains(r)))
}

fn verify_required(realm: &Realm, user: &User) -> bool {
    realm.verify_email && !user.email_verified && user.email.is_some()
}

#[derive(Serialize)]
struct ProviderLink {
    alias: String,
    name: String,
    url: String,
}

pub async fn login_providers(
    conn: &mut PgConnection,
    realm: &str,
) -> anyhow::Result<Vec<(String, String)>> {
    Ok(sqlx::query_as(
        "SELECT alias, CASE WHEN display_name = '' THEN alias ELSE display_name END
         FROM identity_providers WHERE realm = $1 AND enabled ORDER BY alias",
    )
    .bind(realm)
    .fetch_all(conn)
    .await?)
}

#[allow(clippy::too_many_arguments)]
/// Borrows the caller's connection: acquiring a second one while the caller holds one deadlocks
/// the pool under load (every connection held by a task waiting for another).
async fn login_page(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &Realm,
    jar: CookieJar,
    f: &Flow,
    error: &str,
    info: &str,
    username: &str,
    status: StatusCode,
) -> R {
    let s = seal_flow(&st.cfg, f);
    let base = format!("/realms/{}", realm.name);
    let providers: Vec<ProviderLink> = login_providers(conn, &realm.name)
        .await?
        .into_iter()
        .map(|(alias, name)| ProviderLink {
            url: format!("{base}/broker/{alias}/login?s={s}"),
            alias,
            name,
        })
        .collect();
    let la = |a: &str| format!("{base}/login-actions/{a}?s={s}");
    let page = render(
        "login.html",
        status,
        minijinja::context! {
            title => "Sign in", error, info, username, providers,
            action => la("authenticate"),
            passkey_url => la("passkey"),
            magic_url => la("magic-link"),
            reset_url => realm.reset_password_allowed.then(|| la("reset-credentials")),
            register_url => (realm.registration_allowed && f.client_id.is_some()).then(|| la("registration")),
        },
    );
    Ok((jar, page).into_response())
}

// ---------- authorization endpoint ----------

async fn authorize_impl(
    st: &AppState,
    realm_name: &str,
    q: &Params,
    jar: CookieJar,
    headers: &HeaderMap,
    register: bool,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let Some(realm) = store::get_realm(&mut conn, realm_name).await? else {
        return Ok(not_found());
    };
    let Some(client) = store::get_client(&mut conn, realm_name, p(q, "client_id"))
        .await?
        .filter(|c| c.enabled && c.standard_flow)
    else {
        return Ok(message(
            "We are sorry...",
            "Client not found.",
            StatusCode::BAD_REQUEST,
        ));
    };
    let redirect_uri = p(q, "redirect_uri");
    if !uri_allowed(redirect_uri, &client.redirect_uris) {
        return Ok(message(
            "We are sorry...",
            "Invalid parameter: redirect_uri",
            StatusCode::BAD_REQUEST,
        ));
    }
    let state = q.get("state").map(String::as_str);
    let fail = |error: &str, desc: Option<&str>| {
        Ok(redirect(
            StatusCode::FOUND,
            &with_params(
                redirect_uri,
                &[
                    ("error", Some(error)),
                    ("error_description", desc),
                    ("state", state),
                ],
            ),
        ))
    };
    if p(q, "response_type") != "code" {
        return fail("unsupported_response_type", None);
    }
    let challenge = q.get("code_challenge").filter(|c| !c.is_empty());
    // Public clients always need PKCE; confidential ones opt in with the
    // `pkce.code.challenge.method = S256` client attribute.
    let pkce_required = client.public || client.attributes["pkce.code.challenge.method"] == "S256";
    if (challenge.is_some() || pkce_required)
        && (challenge.is_none() || p(q, "code_challenge_method") != "S256")
    {
        return fail(
            "invalid_request",
            Some("PKCE with code_challenge_method=S256 is required"),
        );
    }
    let mfa = p(q, "acr_values")
        .split_whitespace()
        .any(|a| MFA_ACR.contains(&a));
    let (jar, ck) = auth_cookie(&st.cfg, realm_name, jar);
    let mut flow = Flow {
        realm: realm_name.into(),
        ck,
        client_id: Some(client.client_id.clone()),
        redirect_uri: Some(redirect_uri.into()),
        state: state.map(String::from),
        nonce: q.get("nonce").cloned(),
        code_challenge: challenge.cloned(),
        scope: p(q, "scope").into(),
        mfa,
        session: true,
        ..Default::default()
    };
    let prompt = p(q, "prompt");
    if prompt != "login" && !register {
        if let Some(c) = jar.get(SESSION_COOKIE) {
            let sess = store::session_by_cookie(&mut conn, realm_name, c.value()).await?;
            if let Some((sess, user)) = store::active_session(&mut conn, &st.cfg, sess).await? {
                let too_old = q
                    .get("max_age")
                    .and_then(|m| m.parse::<i64>().ok())
                    .is_some_and(|m| (Utc::now() - sess.auth_time).num_seconds() > m);
                if !too_old {
                    if mfa && !is_mfa(&sess.amr) {
                        // Step-up: only the missing second factor is asked for.
                        flow.uid = Some(user.id);
                        flow.amr = sess.amr.clone();
                        return advance(st, &mut conn, jar, headers, flow).await;
                    }
                    touch_session(&mut conn, sess.id).await?;
                    let location =
                        issue_code(&mut conn, &st.cfg, &sess, &code_request(&flow)).await?;
                    return Ok(redirect(StatusCode::FOUND, &location));
                }
            }
        }
    }
    if prompt == "none" {
        return fail("login_required", None);
    }
    if register && realm.registration_allowed {
        return Ok(register_page(
            &st.cfg,
            jar,
            &flow,
            &[],
            json!({}),
            StatusCode::OK,
        ));
    }
    login_page(
        st,
        &mut conn,
        &realm,
        jar,
        &flow,
        "",
        "",
        "",
        StatusCode::OK,
    )
    .await
}

fn code_request(f: &Flow) -> CodeRequest<'_> {
    CodeRequest {
        client_id: f.client_id.as_deref().unwrap_or(""),
        redirect_uri: f.redirect_uri.as_deref().unwrap_or(""),
        state: f.state.as_deref(),
        nonce: f.nonce.as_deref(),
        code_challenge: f.code_challenge.as_deref(),
        scope: &f.scope,
    }
}

async fn authorize(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
    headers: HeaderMap,
) -> R {
    authorize_impl(&st, &realm, &q, jar, &headers, false).await
}

/// the IdP's registrations endpoint: same parameters as /auth, opens the registration form.
async fn registrations(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
    headers: HeaderMap,
) -> R {
    authorize_impl(&st, &realm, &q, jar, &headers, true).await
}

/// Account console (and other first-party pages): sign in, then return to `ret`.
pub async fn login_for(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &Realm,
    jar: CookieJar,
    ret: &str,
    force: bool,
) -> R {
    let (jar, ck) = auth_cookie(&st.cfg, &realm.name, jar);
    let flow = Flow {
        realm: realm.name.clone(),
        ck,
        ret: Some(ret.into()),
        session: true,
        ..Default::default()
    };
    let heading = if force {
        "Please sign in again to continue"
    } else {
        ""
    };
    login_page(st, conn, realm, jar, &flow, "", heading, "", StatusCode::OK).await
}

// ---------- the state machine ----------

/// Decides the next step for an identified user, or finishes the login.
pub async fn advance(
    st: &AppState,
    conn: &mut PgConnection,
    jar: CookieJar,
    headers: &HeaderMap,
    mut flow: Flow,
) -> R {
    let Some(realm) = store::get_realm(conn, &flow.realm).await? else {
        return Ok(not_found());
    };
    let user = match flow.uid {
        Some(id) => store::get_user(conn, &flow.realm, id).await?,
        None => None,
    };
    let Some(user) = user.filter(|u| u.enabled) else {
        return Ok(message(
            "We are sorry...",
            "Account is disabled, contact your administrator.",
            StatusCode::FORBIDDEN,
        ));
    };
    let creds = store::credentials(conn, user.id).await?;
    if flow.session && !is_mfa(&flow.amr) {
        let needs = flow.mfa
            || store::has_second_factor(&creds)
            || has_mfa_role(conn, &st.cfg, &user).await?;
        if needs {
            if store::has_second_factor(&creds) {
                return Ok(
                    (jar, otp_page(&st.cfg, &flow, &creds, "", StatusCode::OK)).into_response()
                );
            }
            return Ok((
                jar,
                redirect(
                    StatusCode::FOUND,
                    &flow_url(
                        &st.cfg,
                        &flow,
                        "required-action",
                        &[("execution", Some(CONFIGURE_TOTP))],
                    ),
                ),
            )
                .into_response());
        }
    }
    // An action link proves control of the mailbox.
    if !flow.session
        && flow.actions.iter().any(|a| a == VERIFY_EMAIL)
        && !flow.done.iter().any(|a| a == VERIFY_EMAIL)
    {
        sqlx::query("UPDATE users SET email_verified = TRUE, required_actions = array_remove(required_actions, $2) WHERE id = $1")
            .bind(user.id).bind(VERIFY_EMAIL).execute(&mut *conn).await?;
        flow.done.push(VERIFY_EMAIL.into());
    }
    for action in ACTIONS {
        let wanted = user
            .required_actions
            .iter()
            .chain(flow.actions.iter())
            .any(|a| a == action)
            || (*action == VERIFY_EMAIL && flow.session && verify_required(&realm, &user));
        let finished = flow.done.iter().any(|a| a == action)
            || (*action == VERIFY_EMAIL && (user.email_verified || user.email.is_none()));
        if wanted && !finished {
            if *action == VERIFY_EMAIL && !flow.done.iter().any(|a| a == "VERIFY_EMAIL_SENT") {
                send_verify_email(st, &user, Some(&flow)).await;
                flow.done.push("VERIFY_EMAIL_SENT".into());
            }
            let url = flow_url(
                &st.cfg,
                &flow,
                "required-action",
                &[("execution", Some(action))],
            );
            return Ok((jar, redirect(StatusCode::FOUND, &url)).into_response());
        }
    }
    finish(st, conn, jar, headers, &flow, &user).await
}

async fn finish(
    st: &AppState,
    conn: &mut PgConnection,
    jar: CookieJar,
    headers: &HeaderMap,
    flow: &Flow,
    user: &User,
) -> R {
    crate::oidc::count(&crate::oidc::LOGIN_SUCCESS);
    if flow.session {
        crate::events::record(
            conn,
            &flow.realm,
            crate::events::LOGIN,
            Some(user.id),
            flow.client_id.as_deref(),
            &crate::oidc::client_ip(headers),
            serde_json::json!({ "amr": flow.amr }),
        )
        .await?;
    }
    let jar = jar.remove(removal(&st.cfg, &flow.realm, AUTH_COOKIE));
    if !flow.session {
        let resp = match &flow.ret {
            Some(r) => message_link(
                "Your account has been updated",
                "You can continue to the application.",
                r,
                "Back to application",
            ),
            None => message(
                "Your account has been updated",
                "You can close this window.",
                StatusCode::OK,
            ),
        };
        return Ok((jar, resp).into_response());
    }
    let (jar, sess) = open_session(st, conn, jar, headers, user, &flow.amr, flow.remember).await?;
    let location = match &flow.client_id {
        Some(_) => issue_code(conn, &st.cfg, &sess, &code_request(flow)).await?,
        None => flow
            .ret
            .clone()
            .unwrap_or_else(|| format!("/realms/{}/account", flow.realm)),
    };
    Ok((jar, redirect(StatusCode::SEE_OTHER, &location)).into_response())
}

fn otp_page(
    cfg: &Config,
    flow: &Flow,
    creds: &[store::Credential],
    error: &str,
    status: StatusCode,
) -> Response {
    render(
        "otp.html",
        status,
        minijinja::context! {
            title => "Two-step verification", error,
            action => flow_url(cfg, flow, "otp", &[]),
            has_otp => creds.iter().any(|c| c.kind == OTP),
            has_recovery => creds.iter().any(|c| c.kind == RECOVERY),
            passkey_url => creds.iter().any(|c| c.kind == PASSKEY).then(|| flow_url(cfg, flow, "passkey", &[])),
        },
    )
}

// ---------- password step ----------

async fn login_get(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
) -> R {
    let flow = match open_flow(&st.cfg, &realm, &jar, p(&q, "s")) {
        Ok(f) => f,
        Err(r) => return Ok(r),
    };
    let mut conn = st.pool.acquire().await?;
    let Some(realm) = store::get_realm(&mut conn, &realm).await? else {
        return Ok(not_found());
    };
    login_page(
        &st,
        &mut conn,
        &realm,
        jar,
        &flow,
        "",
        "",
        "",
        StatusCode::OK,
    )
    .await
}

/// Counts a failed factor; the lockout itself is never disclosed.
pub async fn record_failure(
    conn: &mut PgConnection,
    cfg: &Config,
    user_id: Uuid,
) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE users SET
           locked_until = CASE WHEN failed_logins + 1 >= $2 THEN $3 ELSE locked_until END,
           failed_logins = CASE WHEN failed_logins + 1 >= $2 THEN 0 ELSE failed_logins + 1 END
         WHERE id = $1",
    )
    .bind(user_id)
    .bind(cfg.login_max_failures)
    .bind(Utc::now() + Duration::seconds(cfg.login_lockout_seconds))
    .execute(conn)
    .await?;
    Ok(())
}

pub fn locked(user: &User) -> bool {
    user.locked_until.is_some_and(|t| t > Utc::now())
}

async fn login_post(
    State(st): St,
    Path(realm_name): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(f): Form<Params>,
) -> R {
    let mut flow = match open_flow(&st.cfg, &realm_name, &jar, p(&q, "s")) {
        Ok(fl) => fl,
        Err(r) => return Ok(r),
    };
    let mut conn = st.pool.acquire().await?;
    let Some(realm) = store::get_realm(&mut conn, &realm_name).await? else {
        return Ok(not_found());
    };
    let username = p(&f, "username");
    let user = store::find_login_user(&mut conn, &realm_name, username).await?;
    let password = p(&f, "password");
    // Don't hold a pooled connection while waiting for (and running) argon2.
    drop(conn);
    let ok = crypto::verify_password_async(
        user.as_ref().and_then(|u| u.password_hash.as_deref()),
        password,
    )
    .await;
    let mut conn = st.pool.acquire().await?;
    let Some(user) = user.filter(|u| ok && !locked(u)) else {
        crate::oidc::count(&crate::oidc::LOGIN_FAILURE);
        let known = store::find_login_user(&mut conn, &realm_name, username)
            .await?
            .map(|u| u.id);
        crate::events::record(
            &mut conn,
            &realm_name,
            crate::events::LOGIN_FAILED,
            known,
            flow.client_id.as_deref(),
            &crate::oidc::client_ip(&headers),
            serde_json::json!({ "reason": "invalid_credentials" }),
        )
        .await?;
        if let Some(u) = store::find_login_user(&mut conn, &realm_name, username)
            .await?
            .filter(|u| !locked(u))
        {
            record_failure(&mut conn, &st.cfg, u.id).await?;
        }
        return login_page(
            &st,
            &mut conn,
            &realm,
            jar,
            &flow,
            GENERIC_LOGIN_ERROR,
            "",
            username,
            StatusCode::UNAUTHORIZED,
        )
        .await;
    };
    if !user.enabled {
        return login_page(
            &st,
            &mut conn,
            &realm,
            jar,
            &flow,
            "Account is disabled, contact your administrator.",
            "",
            username,
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    let stored = user.password_hash.as_deref().unwrap_or("");
    if crypto::needs_rehash(stored) {
        sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
            .bind(user.id)
            .bind(crypto::hash_password_async(password).await)
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1")
        .bind(user.id)
        .execute(&mut *conn)
        .await?;
    if flow.uid.is_some_and(|u| u != user.id) {
        flow.amr.clear();
    }
    flow.uid = Some(user.id);
    flow.amr.push("pwd".into());
    flow.remember = p(&f, "rememberMe") == "on" || p(&f, "remember") == "on";
    advance(&st, &mut conn, jar, &headers, flow).await
}

/// `action_required` answer to the password grant; CONFIGURE_TOTP carries a fresh enrollment.
fn action_required(actions: &[&str], totp: Option<(String, String)>) -> Response {
    bad_request(action_required_body(actions, totp))
}

fn action_required_body(actions: &[&str], totp: Option<(String, String)>) -> Value {
    let mut body = json!({
        "error": "action_required",
        "error_description": "Finish setting up the account before signing in.",
        "required_actions": actions,
    });
    if let Some((secret, account)) = totp {
        let (uri, qr) = totp_enrollment(&secret, &account);
        body["totp_secret"] = json!(secret);
        body["totp_uri"] = json!(uri);
        body["totp_qr_svg"] = json!(qr);
    }
    body
}

fn bad_request(body: Value) -> Response {
    crate::oidc::no_store((StatusCode::BAD_REQUEST, axum::Json(body)).into_response())
}

/// Tells the app it can ask for a texted code instead (`send_phone_code=true`), and to which number.
fn offer_sms(body: &mut Value, phone: &str) {
    let tail: String = phone.chars().skip(phone.len().saturating_sub(2)).collect();
    body["sms_available"] = json!(true);
    body["phone_hint"] = json!(format!("•••• {tail}"));
}

fn mfa_required(desc: &str, sms: bool, phone: &str) -> Response {
    let mut body = json!({ "error": "mfa_required", "error_description": desc });
    if sms {
        offer_sms(&mut body, phone);
    }
    bad_request(body)
}

fn phone_disabled() -> Response {
    crate::oidc::oauth_error(
        "phone_sign_in_disabled",
        "Signing in with a phone number is turned off here.",
        StatusCode::FORBIDDEN,
    )
}

/// The account for a sign-up code: the number verified, the code now its own. None if another
/// request claimed the code or the number first.
async fn create_phone_user(
    conn: &mut PgConnection,
    realm: &str,
    phone: &str,
    code_id: i64,
) -> anyhow::Result<Option<Uuid>> {
    use sqlx::Connection;
    let mut tx = conn.begin().await?;
    let id = Uuid::new_v4();
    // Not the number itself: usernames can be looked up, numbers stay private.
    let username = format!("user-{}", &id.simple().to_string()[..12]);
    sqlx::query(
        "INSERT INTO users (id, realm, username, phone_number, attributes) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(realm)
    .bind(&username)
    .bind(phone)
    .bind(json!({ "global_user_id": [Uuid::new_v4().to_string()] }))
    .execute(&mut *tx)
    .await?;
    let claimed =
        sqlx::query("UPDATE phone_codes SET user_id = $2 WHERE id = $1 AND user_id IS NULL")
            .bind(code_id)
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if claimed != 1 {
        return Ok(None); // rolled back
    }
    let verified = sqlx::query("UPDATE users SET phone_verified = TRUE WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await;
    match verified {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let roles: Vec<(Option<&str>, &str)> = crate::catalog::DEFAULT_USER_ROLES
        .iter()
        .map(|r| (None, *r))
        .collect();
    store::grant_roles(&mut tx, realm, id, &roles).await?;
    tx.commit().await?;
    crate::usernames::remember(realm, &username);
    Ok(Some(id))
}

/// Failed password-grant attempt: metrics, event, lockout counter, generic error.
async fn grant_failure(
    conn: &mut PgConnection,
    (st, realm, client_id, headers): (&AppState, &str, &str, &HeaderMap),
    user: Option<&User>,
    reason: &str,
    desc: &str,
    lockout: bool,
) -> anyhow::Result<Result<(User, Vec<String>), Response>> {
    crate::oidc::count(&crate::oidc::LOGIN_FAILURE);
    let ip = crate::oidc::client_ip(headers);
    crate::events::record(
        conn,
        realm,
        crate::events::LOGIN_FAILED,
        user.map(|u| u.id),
        Some(client_id),
        &ip,
        json!({ "reason": reason }),
    )
    .await?;
    if let Some(u) = user.filter(|u| lockout && !locked(u)) {
        record_failure(conn, &st.cfg, u.id).await?;
    }
    Ok(Err(crate::oidc::oauth_error(
        "invalid_grant",
        desc,
        StatusCode::BAD_REQUEST,
    )))
}

/// The app's own sign-in form (`grant_type=password`): the same checks as the login page
/// (lockout, events, MFA policy, required actions), answered as OAuth errors instead of pages.
/// Ok(Ok((user, amr))) means: issue tokens.
pub async fn password_login(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &Realm,
    client_id: &str,
    headers: &HeaderMap,
    f: &Params,
) -> anyhow::Result<Result<(User, Vec<String>), Response>> {
    use crate::oidc::oauth_error;
    // First factor: the password, or a code texted to the account's verified phone number
    // (or, where the realm allows it, to a new number: that creates the account).
    let by_phone = !p(f, "phone").is_empty();
    if by_phone && !(realm.phone_sign_in() && crate::phone::ready(&st.cfg)) {
        return Ok(Err(phone_disabled()));
    }
    let mut phone_code_id = None;
    let (user, ok) = if by_phone {
        let phone = crate::phone::normalize(&st.cfg, p(f, "phone")).unwrap_or_default();
        let code = p(f, "phone_code");
        match crate::phone::check(conn, &st.cfg, &realm.name, &phone, "login", None, code).await? {
            Some((id, uid, matched)) => {
                phone_code_id = Some(id);
                let uid = match uid {
                    Some(uid) => uid,
                    None if matched && realm.phone_registration => {
                        match create_phone_user(conn, &realm.name, &phone, id).await? {
                            Some(uid) => uid,
                            None => Uuid::nil(), // lost a race for this number: no account
                        }
                    }
                    None => Uuid::nil(),
                };
                // Still this account's verified number (it may have changed since the code was sent).
                let user = store::get_user(conn, &realm.name, uid)
                    .await?
                    .filter(|u| u.phone_verified && u.phone_number.as_deref() == Some(&phone));
                (user, matched)
            }
            None => (None, false),
        }
    } else {
        let user = store::find_login_user(conn, &realm.name, p(f, "username")).await?;
        let ok = crypto::verify_password_async(
            user.as_ref().and_then(|u| u.password_hash.as_deref()),
            p(f, "password"),
        )
        .await;
        (user, ok)
    };
    let Some(u) = user.as_ref().filter(|u| ok && !locked(u)) else {
        let ctx = (st, realm.name.as_str(), client_id, headers);
        return grant_failure(
            conn,
            ctx,
            user.as_ref(),
            "invalid_credentials",
            "Invalid user credentials",
            // Wrong texted codes don't lock the account: anyone who knows the number could, and
            // the code itself already allows only 5 tries.
            !by_phone,
        )
        .await;
    };
    if !u.enabled {
        return Ok(Err(oauth_error(
            "invalid_grant",
            "Account disabled",
            StatusCode::BAD_REQUEST,
        )));
    }
    let refused =
        |error: &str, desc: &str| Ok(Err(oauth_error(error, desc, StatusCode::BAD_REQUEST)));
    if !by_phone && crypto::needs_rehash(u.password_hash.as_deref().unwrap_or("")) {
        sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
            .bind(u.id)
            .bind(crypto::hash_password_async(p(f, "password")).await)
            .execute(&mut *conn)
            .await?;
    }
    // Asked for (and checked) before the second factor, so a one-time code is never used up by a
    // request that can't finish. Applied only after the second factor.
    let new_password = p(f, "new_password");
    let must_change = u.required_actions.iter().any(|a| a == UPDATE_PASSWORD);
    if must_change {
        if new_password.is_empty() {
            return Ok(Err(action_required(&[UPDATE_PASSWORD], None)));
        }
        let email = u.email.as_deref().unwrap_or("");
        let mut errors =
            crypto::policy_errors(new_password, st.cfg.password_min_length, &u.username, email);
        if errors.is_empty() && st.cfg.password_breach_check && crypto::breached(new_password).await
        {
            errors.push(crypto::BREACHED);
        }
        if !errors.is_empty() {
            return refused("password_rejected", &errors.join(" "));
        }
    }
    if verify_required(realm, u) {
        send_verify_email(st, u, None).await;
        return Ok(Err(action_required(&[VERIFY_EMAIL], None)));
    }

    let mut amr = vec![if by_phone { "sms" } else { "pwd" }.to_string()];
    let creds = store::credentials(conn, u.id).await?;
    let has_factor = store::has_second_factor(&creds);
    let wants_mfa = p(f, "acr_values")
        .split_whitespace()
        .any(|a| MFA_ACR.contains(&a));
    let configure = u.required_actions.iter().any(|a| a == CONFIGURE_TOTP);
    let needs_mfa = has_factor || configure || wants_mfa || has_mfa_role(conn, &st.cfg, u).await?;
    // A code texted to the account's verified number, where the realm allows it as the second
    // factor (not after signing in with a texted code: that would be the same factor twice).
    let sms_factor =
        needs_mfa && realm.sms_mfa && crate::phone::ready(&st.cfg) && !by_phone && u.phone_verified;
    if sms_factor {
        let phone = u.phone_number.clone().unwrap_or_default();
        let code = p(f, "phone_code");
        if !code.is_empty() {
            match crate::phone::check(conn, &st.cfg, &realm.name, &phone, "mfa", Some(u.id), code)
                .await?
            {
                Some((id, Some(uid), true)) if uid == u.id => {
                    phone_code_id = Some(id);
                    amr.extend(["sms".to_string(), "mfa".to_string()]);
                }
                _ => {
                    let ctx = (st, realm.name.as_str(), client_id, headers);
                    let desc = "Invalid or expired texted code";
                    return grant_failure(conn, ctx, Some(u), "invalid_second_factor", desc, true)
                        .await;
                }
            }
        } else if p(f, "send_phone_code") == "true" {
            let issued =
                crate::phone::issue(conn, &st.cfg, &realm.name, &phone, "mfa", Some(u.id)).await?;
            let desc = match issued {
                Some(code) => {
                    // Off the request: a slow provider chain mustn't hold this DB connection.
                    let (cfg, pool, http) = (st.cfg.clone(), st.pool.clone(), st.http.clone());
                    let to = phone.clone();
                    tokio::spawn(async move {
                        let text = crate::phone::code_text(&code);
                        if let Err(e) = crate::phone::send(&cfg, &pool, &http, &to, &text).await {
                            tracing::error!("second-factor SMS not sent: {e:#}");
                        }
                    });
                    "We texted a code to your phone."
                }
                None => "A code was texted recently. Wait a minute before asking for another.",
            };
            return Ok(Err(mfa_required(desc, true, &phone)));
        }
    }
    if has_factor && !is_mfa(&amr) {
        let (otp, recovery) = (p(f, "otp"), p(f, "recovery_code"));
        if otp.is_empty() && recovery.is_empty() {
            let phone = u.phone_number.as_deref().unwrap_or("");
            return Ok(Err(mfa_required(
                "Enter the code from your authenticator app or a recovery code.",
                sms_factor,
                phone,
            )));
        }
        let good = if recovery.is_empty() {
            verify_otp(conn, &st.cfg, u.id, otp).await?
        } else {
            verify_recovery(conn, u.id, recovery).await?
        };
        if !good {
            let ctx = (st, realm.name.as_str(), client_id, headers);
            let desc = "Invalid authenticator or recovery code";
            return grant_failure(conn, ctx, Some(u), "invalid_second_factor", desc, true).await;
        }
        amr.push(if recovery.is_empty() { "otp" } else { "mfa" }.into());
    }
    // A pending "set up an authenticator app" still applies after a texted second factor.
    let sms_second = amr.iter().any(|m| m == "sms") && !by_phone;
    if (!is_mfa(&amr) && needs_mfa) || (configure && sms_second) {
        // Enrollment from the app: it shows the QR code, then sends the secret back with the
        // first code (the hosted setup page trusts its hidden secret field the same way).
        let secret = p(f, "totp_secret");
        if secret.is_empty() {
            let secret = crypto::new_totp_secret();
            let account = u.email.clone().unwrap_or(u.username.clone());
            let mut body = action_required_body(&[CONFIGURE_TOTP], Some((secret, account)));
            if sms_factor && !sms_second {
                offer_sms(&mut body, u.phone_number.as_deref().unwrap_or(""));
            }
            return Ok(Err(bad_request(body)));
        }
        let label = "Authenticator";
        if let Some(err) = enroll_totp(conn, &st.cfg, u.id, secret, p(f, "otp"), label).await? {
            return refused("invalid_grant", err);
        }
        amr.push("otp".into());
    }
    if must_change {
        let errors = change_password(conn, &st.cfg, u, new_password, new_password).await?;
        if !errors.is_empty() {
            return refused("password_rejected", &errors.join(" "));
        }
    }
    // Every step passed: the texted code is used up now (and only one request can do that).
    if let Some(id) = phone_code_id {
        if !crate::phone::consume(conn, id).await? {
            return refused("invalid_grant", "Invalid user credentials");
        }
    }
    // Left: actions an app can't do (passkey registration needs the auth-service's origin).
    if u.required_actions.iter().any(|a| a == REGISTER_PASSKEY) {
        return Ok(Err(action_required(&[REGISTER_PASSKEY], None)));
    }
    sqlx::query("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1")
        .bind(u.id)
        .execute(&mut *conn)
        .await?;
    crate::oidc::count(&crate::oidc::LOGIN_SUCCESS);
    crate::events::record(
        conn,
        &realm.name,
        crate::events::LOGIN,
        Some(u.id),
        Some(client_id),
        &crate::oidc::client_ip(headers),
        json!({ "amr": amr }),
    )
    .await?;
    Ok(Ok((u.clone(), amr)))
}

// ---------- second factor ----------

pub async fn verify_otp(
    conn: &mut PgConnection,
    cfg: &Config,
    user_id: Uuid,
    code: &str,
) -> anyhow::Result<bool> {
    for c in store::credentials(conn, user_id)
        .await?
        .into_iter()
        .filter(|c| c.kind == OTP)
    {
        let secret = String::from_utf8(crypto::decrypt(&cfg.secret_key, &c.secret_data)?)?;
        let last = c.credential_data["last_step"].as_u64();
        if let Some(step) = crypto::totp_verify(&secret, code, last) {
            // Atomic: the same code can't be accepted twice by concurrent requests.
            let claimed = sqlx::query(
                "UPDATE credentials SET credential_data = jsonb_set(credential_data, '{last_step}', to_jsonb($2::bigint))
                 WHERE id = $1 AND COALESCE((credential_data->>'last_step')::bigint, -1) < $2",
            )
            .bind(c.id).bind(step as i64).execute(&mut *conn).await?;
            return Ok(claimed.rows_affected() == 1);
        }
    }
    Ok(false)
}

async fn verify_recovery(
    conn: &mut PgConnection,
    user_id: Uuid,
    code: &str,
) -> anyhow::Result<bool> {
    let hash = sha256_hex(&crypto::normalize_recovery_code(code));
    let used = sqlx::query(
        "UPDATE credentials SET credential_data = jsonb_set(credential_data, '{hashes}',
            (credential_data->'hashes') - $2)
         WHERE user_id = $1 AND type = $3 AND credential_data->'hashes' ? $2",
    )
    .bind(user_id)
    .bind(&hash)
    .bind(RECOVERY)
    .execute(&mut *conn)
    .await?;
    Ok(used.rows_affected() == 1)
}

async fn otp_get(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
) -> R {
    let flow = match open_flow(&st.cfg, &realm, &jar, p(&q, "s")) {
        Ok(f) => f,
        Err(r) => return Ok(r),
    };
    let Some(uid) = flow.uid else {
        return Ok(message(TIMED_OUT.0, TIMED_OUT.1, StatusCode::BAD_REQUEST));
    };
    let mut conn = st.pool.acquire().await?;
    let creds = store::credentials(&mut conn, uid).await?;
    Ok(otp_page(&st.cfg, &flow, &creds, "", StatusCode::OK))
}

async fn otp_post(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(f): Form<Params>,
) -> R {
    let mut flow = match open_flow(&st.cfg, &realm, &jar, p(&q, "s")) {
        Ok(fl) => fl,
        Err(r) => return Ok(r),
    };
    let mut conn = st.pool.acquire().await?;
    let user = match flow.uid {
        Some(id) => store::get_user(&mut conn, &realm, id).await?,
        None => None,
    };
    let Some(user) = user else {
        return Ok(message(TIMED_OUT.0, TIMED_OUT.1, StatusCode::BAD_REQUEST));
    };
    let recovery = p(&f, "recoveryCode");
    let ok = !locked(&user)
        && if !recovery.is_empty() {
            verify_recovery(&mut conn, user.id, recovery).await?
        } else {
            verify_otp(&mut conn, &st.cfg, user.id, p(&f, "otp")).await?
        };
    if !ok {
        crate::oidc::count(&crate::oidc::LOGIN_FAILURE);
        crate::events::record(
            &mut conn,
            &realm,
            crate::events::LOGIN_FAILED,
            Some(user.id),
            flow.client_id.as_deref(),
            &crate::oidc::client_ip(&headers),
            serde_json::json!({ "reason": "invalid_second_factor" }),
        )
        .await?;
        if !locked(&user) {
            record_failure(&mut conn, &st.cfg, user.id).await?;
        }
        let creds = store::credentials(&mut conn, user.id).await?;
        let err = if recovery.is_empty() {
            "Invalid authenticator code."
        } else {
            "Invalid recovery code."
        };
        return Ok(otp_page(
            &st.cfg,
            &flow,
            &creds,
            err,
            StatusCode::UNAUTHORIZED,
        ));
    }
    sqlx::query("UPDATE users SET failed_logins = 0 WHERE id = $1")
        .bind(user.id)
        .execute(&mut *conn)
        .await?;
    flow.amr
        .push(if recovery.is_empty() { "otp" } else { "mfa" }.into());
    advance(&st, &mut conn, jar, &headers, flow).await
}

// ---------- required actions ----------

/// otpauth URI and its QR code (SVG) for an authenticator-app enrollment.
pub fn totp_enrollment(secret: &str, account: &str) -> (String, String) {
    let uri = format!(
        "otpauth://totp/Lokoon:{}?secret={}&issuer=Lokoon&algorithm=SHA1&digits=6&period=30",
        percent_encoding::utf8_percent_encode(account, percent_encoding::NON_ALPHANUMERIC),
        crypto::totp_display_key(secret),
    );
    let qr = qrcode::QrCode::new(uri.as_bytes())
        .map(|q| {
            q.render::<qrcode::render::svg::Color>()
                .min_dimensions(180, 180)
                .build()
        })
        .unwrap_or_default();
    (uri, qr)
}

pub fn totp_setup_page(
    action: &str,
    secret: &str,
    reason: &str,
    error: &str,
    csrf: Option<&str>,
    account: &str,
) -> Response {
    let display = crypto::totp_display_key(secret);
    let (_, qr) = totp_enrollment(secret, account);
    let status = if error.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    render(
        "totp_setup.html",
        status,
        minijinja::context! {
            title => "Set up an authenticator app", action, secret, display_key => display, qr_svg => qr, reason,
            error, csrf,
        },
    )
}

/// Validates a TOTP enrollment and stores the credential. Returns an error message on failure.
pub async fn enroll_totp(
    conn: &mut PgConnection,
    cfg: &Config,
    user_id: Uuid,
    secret: &str,
    code: &str,
    label: &str,
) -> anyhow::Result<Option<&'static str>> {
    if secret.len() < 16 || secret.len() > 64 || !secret.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Ok(Some("Invalid setup. Reload the page and try again."));
    }
    let Some(step) = crypto::totp_verify(secret, code, None) else {
        return Ok(Some(
            "Invalid authenticator code. Check the time on your device and try again.",
        ));
    };
    sqlx::query(
        "INSERT INTO credentials (id, user_id, type, user_label, secret_data, credential_data)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(Uuid::new_v4()).bind(user_id).bind(OTP).bind(label.trim().chars().take(64).collect::<String>())
    .bind(crypto::encrypt(&cfg.secret_key, secret.as_bytes())?)
    .bind(json!({ "subType": "totp", "digits": 6, "period": 30, "algorithm": "HmacSHA1", "last_step": step }))
    .execute(&mut *conn).await?;
    store::remove_required_action(conn, user_id, CONFIGURE_TOTP).await?;
    Ok(None)
}

pub fn password_page(
    action: &str,
    errors: &[&str],
    reason: &str,
    ask_current: bool,
    csrf: Option<&str>,
    heading: &str,
) -> Response {
    let status = if errors.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    render(
        "update_password.html",
        status,
        minijinja::context! {
            title => "Update password", action, errors, reason, ask_current, csrf, heading,
        },
    )
}

/// Policy + confirmation + history; sets the password. Returns user-facing errors.
pub async fn change_password(
    conn: &mut PgConnection,
    cfg: &Config,
    user: &User,
    new: &str,
    confirm_pw: &str,
) -> anyhow::Result<Vec<&'static str>> {
    let mut errors = crypto::policy_errors(
        new,
        cfg.password_min_length,
        &user.username,
        user.email.as_deref().unwrap_or(""),
    );
    if errors.is_empty() && cfg.password_breach_check && crypto::breached(new).await {
        errors.push(crypto::BREACHED);
    }
    if new != confirm_pw {
        errors.push("Passwords don't match.");
    }
    if errors.is_empty() {
        if let Err(e) = store::set_password(conn, cfg, user, new, false).await? {
            errors.push(e);
        }
    }
    Ok(errors)
}

async fn required_action(
    st: &AppState,
    realm: &str,
    q: &Params,
    jar: CookieJar,
    headers: &HeaderMap,
    form: Option<Params>,
) -> R {
    let mut flow = match open_flow(&st.cfg, realm, &jar, p(q, "s")) {
        Ok(f) => f,
        Err(r) => return Ok(r),
    };
    let mut conn = st.pool.acquire().await?;
    let user = match flow.uid {
        Some(id) => store::get_user(&mut conn, realm, id).await?,
        None => None,
    };
    let Some(user) = user.filter(|u| u.enabled) else {
        return Ok(message(TIMED_OUT.0, TIMED_OUT.1, StatusCode::BAD_REQUEST));
    };
    let execution = p(q, "execution");
    let action = flow_url(
        &st.cfg,
        &flow,
        "required-action",
        &[("execution", Some(execution))],
    );
    match (execution, form) {
        (UPDATE_PASSWORD, None) => Ok(password_page(
            &action,
            &[],
            "You need to change your password.",
            false,
            None,
            "",
        )),
        (UPDATE_PASSWORD, Some(f)) => {
            let errors = change_password(
                &mut conn,
                &st.cfg,
                &user,
                p(&f, "password-new"),
                p(&f, "password-confirm"),
            )
            .await?;
            if !errors.is_empty() {
                return Ok(password_page(&action, &errors, "", false, None, ""));
            }
            flow.done.push(UPDATE_PASSWORD.into());
            advance(st, &mut conn, jar, headers, flow).await
        }
        (CONFIGURE_TOTP, None) => {
            let reason = "Your account requires two-step verification. Set up an authenticator app to continue.";
            let account = user.email.as_deref().unwrap_or(&user.username);
            Ok(totp_setup_page(
                &action,
                &crypto::new_totp_secret(),
                reason,
                "",
                None,
                account,
            ))
        }
        (CONFIGURE_TOTP, Some(f)) => {
            let secret = p(&f, "totpSecret");
            if let Some(err) = enroll_totp(
                &mut conn,
                &st.cfg,
                user.id,
                secret,
                p(&f, "totp"),
                p(&f, "userLabel"),
            )
            .await?
            {
                let account = user.email.as_deref().unwrap_or(&user.username);
                return Ok(totp_setup_page(&action, secret, "", err, None, account));
            }
            flow.amr.push("otp".into());
            flow.done.push(CONFIGURE_TOTP.into());
            advance(st, &mut conn, jar, headers, flow).await
        }
        (VERIFY_EMAIL, f) => {
            let mut info = "";
            if let Some(f) = f {
                if p(&f, "resend") == "yes" {
                    send_verify_email(st, &user, Some(&flow)).await;
                    info = "We sent you a new email.";
                } else if user.email_verified {
                    return advance(st, &mut conn, jar, headers, flow).await;
                } else {
                    info = "Your email isn't verified yet. Open the link in the email we sent.";
                }
            }
            Ok(render(
                "verify_email.html",
                StatusCode::OK,
                minijinja::context! {
                    title => "Verify your email", action, info, email => user.email,
                },
            ))
        }
        (REGISTER_PASSKEY, f) => {
            // The sealed ceremony state rides in the action URL.
            let f = f.map(|mut f| {
                f.insert("w".into(), p(q, "w").to_string());
                f
            });
            crate::passkey::register_in_flow(st, &mut conn, jar, headers, flow, &user, f).await
        }
        _ => Ok(message(
            "We are sorry...",
            "Unknown action.",
            StatusCode::BAD_REQUEST,
        )),
    }
}

async fn required_action_get(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
    headers: HeaderMap,
) -> R {
    required_action(&st, &realm, &q, jar, &headers, None).await
}

async fn required_action_post(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(f): Form<Params>,
) -> R {
    required_action(&st, &realm, &q, jar, &headers, Some(f)).await
}

// ---------- registration ----------

fn register_page(
    cfg: &Config,
    jar: CookieJar,
    flow: &Flow,
    errors: &[&str],
    form: Value,
    status: StatusCode,
) -> Response {
    let page = render(
        "register.html",
        status,
        minijinja::context! {
            title => "Register", errors, form,
            action => flow_url(cfg, flow, "registration", &[]),
            login_url => flow_url(cfg, flow, "authenticate", &[]),
        },
    );
    (jar, page).into_response()
}

async fn registration_get(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
) -> R {
    let flow = match open_flow(&st.cfg, &realm, &jar, p(&q, "s")) {
        Ok(f) => f,
        Err(r) => return Ok(r),
    };
    Ok(register_page(
        &st.cfg,
        jar,
        &flow,
        &[],
        json!({}),
        StatusCode::OK,
    ))
}

async fn registration_post(
    State(st): St,
    Path(realm_name): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(f): Form<Params>,
) -> R {
    let mut flow = match open_flow(&st.cfg, &realm_name, &jar, p(&q, "s")) {
        Ok(fl) => fl,
        Err(r) => return Ok(r),
    };
    let mut conn = st.pool.acquire().await?;
    let Some(realm) = store::get_realm(&mut conn, &realm_name).await? else {
        return Ok(not_found());
    };
    if !realm.registration_allowed {
        return Ok(message(
            "We are sorry...",
            "Registration not allowed.",
            StatusCode::FORBIDDEN,
        ));
    }
    let (first, last) = first_last(&f);
    let form = json!({
        "email": p(&f, "email").trim().to_lowercase(), "username": p(&f, "username").trim(),
        "first_name": first, "last_name": last,
    });
    let confirm = if f.contains_key("password-confirm") {
        p(&f, "password-confirm")
    } else {
        p(&f, "password_confirm")
    };
    let errors = match register_user(&st, &mut conn, &realm_name, &f, Some(confirm)).await? {
        Ok(id) => {
            flow.uid = Some(id);
            flow.amr = vec!["pwd".into()];
            return advance(&st, &mut conn, jar, &headers, flow).await;
        }
        Err(errors) => errors,
    };
    Ok(register_page(
        &st.cfg,
        jar,
        &flow,
        &errors,
        form,
        StatusCode::BAD_REQUEST,
    ))
}

fn first_last(f: &Params) -> (String, String) {
    let field = |a: &str, b: &str| {
        let v = if f.contains_key(a) { p(f, a) } else { p(f, b) };
        v.trim().chars().take(255).collect::<String>()
    };
    (
        field("firstName", "first_name"),
        field("lastName", "last_name"),
    )
}

/// Sign-up with email and password: the hosted page and apps' own forms (`register_api`) share
/// these rules. Err: what the user must fix.
async fn register_user(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &str,
    f: &Params,
    confirm: Option<&str>,
) -> anyhow::Result<Result<Uuid, Vec<&'static str>>> {
    let email = p(f, "email").trim().to_lowercase();
    let (first, last) = first_last(f);
    let password = p(f, "password");
    let mut errors: Vec<&'static str> = Vec::new();
    if !email.contains('@') || email.len() > 320 || email.contains(char::is_whitespace) {
        errors.push("Enter a valid email address.");
    }
    errors.extend(crypto::policy_errors(
        password,
        st.cfg.password_min_length,
        &email,
        &email,
    ));
    if errors.is_empty() && st.cfg.password_breach_check && crypto::breached(password).await {
        errors.push(crypto::BREACHED);
    }
    if confirm.is_some_and(|c| c != password) {
        errors.push("Passwords don't match.");
    }
    let username = match p(f, "username").trim() {
        "" => email.clone(),
        u => crate::usernames::validate(u).unwrap_or_else(|e| {
            errors.push(e);
            String::new()
        }),
    };
    if !errors.is_empty() {
        return Ok(Err(errors));
    }
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO users (id, realm, username, email, first_name, last_name, password_hash, password_changed_at,
                            attributes)
         VALUES ($1, $2, $3, $8, $4, $5, $6, now(), $7) ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(Uuid::new_v4()).bind(realm).bind(&username).bind(&first).bind(&last)
    .bind(crypto::hash_password_async(password).await)
    .bind(json!({ "global_user_id": [Uuid::new_v4().to_string()] }))
    .bind(&email)
    .fetch_optional(&mut *conn).await?;
    let Some(id) = id else {
        return Ok(Err(vec![if username == email {
            "An account with this email already exists."
        } else {
            "That email or username is already in use."
        }]));
    };
    crate::usernames::remember(realm, &username);
    let roles: Vec<(Option<&str>, &str)> = crate::catalog::DEFAULT_USER_ROLES
        .iter()
        .map(|r| (None, *r))
        .collect();
    store::grant_roles(conn, realm, id, &roles).await?;
    Ok(Ok(id))
}

/// Sign-up from an app's own form (no redirect): `{email, password, username?, firstName?,
/// lastName?}`. 201 `{verify_email}`: when true a verification link was mailed, and signing in
/// answers `action_required` VERIFY_EMAIL until it's opened.
async fn register_api(
    State(st): St,
    Path(realm_name): Path<String>,
    axum::Json(body): axum::Json<Value>,
) -> R {
    use crate::oidc::oauth_error;
    let mut conn = st.pool.acquire().await?;
    let Some(realm) = store::get_realm(&mut conn, &realm_name).await? else {
        return Ok(not_found());
    };
    if !realm.registration_allowed {
        return Ok(oauth_error(
            "registration_disabled",
            "Sign-up is turned off here.",
            StatusCode::FORBIDDEN,
        ));
    }
    let f: Params = ["email", "password", "username", "firstName", "lastName"]
        .iter()
        .filter_map(|k| {
            Some((
                k.to_string(),
                body[*k].as_str()?.chars().take(1024).collect(),
            ))
        })
        .collect();
    let id = match register_user(&st, &mut conn, &realm_name, &f, None).await? {
        Ok(id) => id,
        Err(errors) => {
            let taken = errors.iter().any(|e| e.contains("already"));
            let (code, status) = if taken {
                ("account_exists", StatusCode::CONFLICT)
            } else {
                ("invalid_registration", StatusCode::BAD_REQUEST)
            };
            return Ok(crate::oidc::no_store(
                (status, axum::Json(json!({ "error": code, "error_description": errors.join(" "), "errors": errors })))
                    .into_response(),
            ));
        }
    };
    let verify = realm.verify_email;
    if verify {
        if let Some(user) = store::get_user(&mut conn, &realm_name, id).await? {
            drop(conn);
            tokio::spawn(async move { send_verify_email(&st, &user, None).await });
        }
    }
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({ "verify_email": verify })),
    )
        .into_response())
}

// ---------- email action tokens ----------

pub fn action_link(cfg: &Config, realm: &str, mut claims: Value, ttl: i64) -> String {
    claims["jti"] = json!(new_token());
    claims["realm"] = json!(realm);
    let key = crypto::seal(claims, &cfg.secret_key, "action", ttl);
    format!(
        "{}/realms/{realm}/login-actions/action-token?key={key}",
        cfg.public_url
    )
}

/// Marks a single-use token as consumed; false if it already was.
async fn consume(conn: &mut PgConnection, claims: &Value) -> anyhow::Result<bool> {
    let exp = chrono::DateTime::from_timestamp(claims["exp"].as_i64().unwrap_or(0), 0)
        .unwrap_or_else(Utc::now);
    let r = sqlx::query(
        "INSERT INTO used_action_tokens (jti, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(claims["jti"].as_str().unwrap_or(""))
    .bind(exp)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn send_verify_email(st: &AppState, user: &User, flow: Option<&Flow>) {
    let Some(email) = &user.email else { return };
    let link = action_link(
        &st.cfg,
        &user.realm,
        json!({
            "typ": "verify-email", "uid": user.id, "email": email, "s": flow.map(|f| seal_flow(&st.cfg, f)),
        }),
        st.cfg.action_token_ttl,
    );
    let body = format!("Someone has created a Lokoon account with this email address. If this was you, \
        click the link below to verify your email address.\n\n{link}\n\nThis link expires in {} hours.\n\
        If you didn't create this account, just ignore this message.", st.cfg.action_token_ttl / 3600);
    mail::send_quietly(&st.cfg, email, "Verify email", &body).await;
}

pub async fn send_actions_email(
    st: &AppState,
    user: &User,
    actions: &[String],
    ret: Option<&str>,
    ttl: i64,
) -> anyhow::Result<()> {
    let email = user
        .email
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("user has no email"))?;
    let link = action_link(
        &st.cfg,
        &user.realm,
        json!({
            "typ": "execute-actions", "uid": user.id, "actions": actions, "ret": ret,
        }),
        ttl,
    );
    let body = format!("Your administrator has requested that you update your Lokoon account by performing \
        the following action(s): {}. Click the link below to start.\n\n{link}\n\nThis link expires in {} minutes.\n\
        If you are unaware that your administrator has requested this, just ignore this message.",
        actions.join(", "), ttl / 60);
    mail::send(&st.cfg, email, "Update your account", &body).await
}

async fn action_token(
    st: &AppState,
    realm: &str,
    q: &Params,
    jar: CookieJar,
    headers: &HeaderMap,
    form: Option<Params>,
) -> R {
    let invalid = || {
        message(
            "We are sorry...",
            "This link is invalid or has expired.",
            StatusCode::BAD_REQUEST,
        )
    };
    let key = p(q, "key");
    let Some(claims) =
        crypto::open(key, &st.cfg.secret_key, "action").filter(|c| c["realm"] == realm)
    else {
        return Ok(invalid());
    };
    let mut conn = st.pool.acquire().await?;
    let uid = claims["uid"].as_str().and_then(|u| Uuid::parse_str(u).ok());
    let user = match uid {
        Some(id) => store::get_user(&mut conn, realm, id)
            .await?
            .filter(|u| u.enabled),
        None => None,
    };
    let Some(user) = user else {
        return Ok(invalid());
    };
    let used: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM used_action_tokens WHERE jti = $1)")
            .bind(claims["jti"].as_str().unwrap_or(""))
            .fetch_one(&mut *conn)
            .await?;
    if used {
        return Ok(invalid());
    }
    let here = format!("/realms/{realm}/login-actions/action-token?key={key}");
    let typ = claims["typ"].as_str().unwrap_or("");
    let Some(f) = form else {
        return Ok(match typ {
            "reset-password" => password_page(
                &here,
                &[],
                "Choose a new password.",
                false,
                None,
                "Reset password",
            ),
            "verify-email" => confirm(
                "Verify email",
                &format!(
                    "Confirm that {} is your email address.",
                    user.email.as_deref().unwrap_or("")
                ),
                &here,
                "Confirm",
            ),
            "magic-link" => confirm(
                "Sign in to Lokoon",
                "Continue to sign in with this link.",
                &here,
                "Sign in",
            ),
            "execute-actions" => confirm(
                "Update your account",
                "Your administrator asked you to update your account.",
                &here,
                "Continue",
            ),
            _ => invalid(),
        });
    };
    match typ {
        "reset-password" => {
            // Bound to the password it was issued for: one reset, and void after any change.
            if claims["ph"] != json!(sha256_hex(user.password_hash.as_deref().unwrap_or(""))) {
                return Ok(invalid());
            }
            let errors = change_password(
                &mut conn,
                &st.cfg,
                &user,
                p(&f, "password-new"),
                p(&f, "password-confirm"),
            )
            .await?;
            if !errors.is_empty() {
                return Ok(password_page(
                    &here,
                    &errors,
                    "",
                    false,
                    None,
                    "Reset password",
                ));
            }
            consume(&mut conn, &claims).await?;
            store::revoke_user(&mut conn, user.id).await?;
            let back = claims["s"]
                .as_str()
                .map(|s| format!("/realms/{realm}/login-actions/authenticate?s={s}"));
            Ok(match back {
                Some(b) => message_link(
                    "Your password has been updated",
                    "Sign in with your new password.",
                    &b,
                    "Sign in",
                ),
                None => message(
                    "Your password has been updated",
                    "You can now sign in with your new password.",
                    StatusCode::OK,
                ),
            })
        }
        "verify-email" => {
            if !consume(&mut conn, &claims).await?
                || user.email.as_deref() != claims["email"].as_str()
            {
                return Ok(invalid());
            }
            sqlx::query("UPDATE users SET email_verified = TRUE, required_actions = array_remove(required_actions, $2) WHERE id = $1")
                .bind(user.id).bind(VERIFY_EMAIL).execute(&mut *conn).await?;
            // Same browser as the sign-in: carry on with it.
            if let Some(flow) = claims["s"]
                .as_str()
                .and_then(|s| open_flow(&st.cfg, realm, &jar, s).ok())
            {
                return advance(st, &mut conn, jar, headers, flow).await;
            }
            Ok(message(
                "Your email address has been verified",
                "You can return to the sign-in page and continue.",
                StatusCode::OK,
            ))
        }
        "magic-link" => {
            if !consume(&mut conn, &claims).await? {
                return Ok(invalid());
            }
            let (jar, ck) = auth_cookie(&st.cfg, realm, jar);
            let mut flow: Flow = claims["flow"]
                .as_str()
                .and_then(|s| crypto::open(s, &st.cfg.secret_key, "flow"))
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_else(|| Flow {
                    realm: realm.into(),
                    session: true,
                    ..Default::default()
                });
            flow.ck = ck;
            flow.uid = Some(user.id);
            flow.amr = vec!["email".into()];
            advance(st, &mut conn, jar, headers, flow).await
        }
        "execute-actions" => {
            if !consume(&mut conn, &claims).await? {
                return Ok(invalid());
            }
            let (jar, ck) = auth_cookie(&st.cfg, realm, jar);
            let actions = claims["actions"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let flow = Flow {
                realm: realm.into(),
                ck,
                session: false,
                uid: Some(user.id),
                actions,
                ret: claims["ret"].as_str().map(String::from),
                ..Default::default()
            };
            advance(st, &mut conn, jar, headers, flow).await
        }
        _ => Ok(invalid()),
    }
}

async fn action_token_get(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
    headers: HeaderMap,
) -> R {
    action_token(&st, &realm, &q, jar, &headers, None).await
}

async fn action_token_post(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(f): Form<Params>,
) -> R {
    action_token(&st, &realm, &q, jar, &headers, Some(f)).await
}

// ---------- forgot password & magic link ----------

fn email_form(flow_s: &str, realm: &str, kind: &str, info: &str) -> Response {
    let (heading, text, button, form_id) = if kind == "reset-credentials" {
        ("Forgot your password?", "Enter your email or username and we'll send you instructions to create a new password.",
         "Send reset link", "auth-reset-password-form")
    } else {
        (
            "Sign in with an email link",
            "Enter your email or username and we'll send you a one-time sign-in link.",
            "Send sign-in link",
            "auth-magic-link-form",
        )
    };
    render(
        "email_form.html",
        StatusCode::OK,
        minijinja::context! {
            title => heading, heading, text, button, form_id, info,
            action => format!("/realms/{realm}/login-actions/{kind}?s={flow_s}"),
            login_url => format!("/realms/{realm}/login-actions/authenticate?s={flow_s}"),
        },
    )
}

async fn email_form_get(st: &AppState, realm: &str, q: &Params, jar: &CookieJar, kind: &str) -> R {
    if let Err(r) = open_flow(&st.cfg, realm, jar, p(q, "s")) {
        return Ok(r);
    }
    Ok(email_form(p(q, "s"), realm, kind, ""))
}

/// Mails a 30-minute, single-use reset link (void after any password change).
async fn send_reset_email(st: &AppState, realm: &str, user: &User, email: &str, s: Option<&str>) {
    let link = action_link(
        &st.cfg,
        realm,
        json!({
            "typ": "reset-password", "uid": user.id, "s": s,
            "ph": sha256_hex(user.password_hash.as_deref().unwrap_or("")),
        }),
        1800,
    );
    let body = format!("Someone just requested to change your Lokoon account's credentials. If this was you, \
            click the link below to reset them.\n\n{link}\n\nThis link expires in 30 minutes.\n\
            If you don't want to reset your credentials, just ignore this message and nothing will be changed.");
    mail::send_quietly(&st.cfg, email, "Reset password", &body).await;
}

/// "Forgot password?" from an app's own sign-in form. Same answer whether or not the account exists.
async fn forgot_password_api(
    State(st): St,
    Path(realm_name): Path<String>,
    axum::Json(body): axum::Json<Value>,
) -> R {
    let mut conn = st.pool.acquire().await?;
    let Some(realm) = store::get_realm(&mut conn, &realm_name).await? else {
        return Ok(not_found());
    };
    let username = body["username"].as_str().unwrap_or("");
    // Per account, not per IP: reset mails to one person can't be pumped from many addresses.
    let key = format!("reset:{realm_name}:{}", username.trim().to_lowercase());
    if let Some(wait) = crate::over_limit(&key, crate::BUCKET_PHONE, 3) {
        return Ok(crate::too_many_requests(wait));
    }
    let user = store::find_login_user(&mut conn, &realm_name, username)
        .await?
        .filter(|u| u.enabled && realm.reset_password_allowed);
    drop(conn);
    if let Some((user, email)) = user.and_then(|u| u.email.clone().map(|e| (u, e))) {
        // Off the request path: the answer's timing mustn't reveal that a mail is being sent.
        tokio::spawn(async move { send_reset_email(&st, &realm_name, &user, &email, None).await });
    }
    Ok(StatusCode::ACCEPTED.into_response())
}

async fn send_login_code(st: &AppState, realm: &Realm, phone: &str) -> anyhow::Result<()> {
    let mut conn = st.pool.acquire().await?;
    let owner: Option<(Uuid, bool)> = sqlx::query_as(
        "SELECT id, enabled AND service_account_client_id IS NULL FROM users
         WHERE realm = $1 AND phone_number = $2 AND phone_verified",
    )
    .bind(&realm.name)
    .bind(phone)
    .fetch_optional(&mut *conn)
    .await?;
    // Signs in the number's account, or (where allowed) signs up a number nobody has.
    let user_id = match owner {
        Some((id, true)) if realm.phone_sign_in() => Some(id),
        None if realm.phone_registration => None,
        _ => return Ok(()),
    };
    // One transaction: for sign-up codes, the cap check and the new code are atomic (a per-realm
    // lock), so parallel requests can't all slip under SMS_SIGNUP_PER_HOUR.
    use sqlx::Connection;
    let mut tx = conn.begin().await?;
    if user_id.is_none() && st.cfg.sms_signup_per_hour > 0 {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('phone_signup:' || $1))")
            .bind(&realm.name)
            .execute(&mut *tx)
            .await?;
        // Used sign-up codes belong to an account by now, so only unused ones count.
        let unused: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM phone_codes WHERE realm = $1 AND user_id IS NULL
             AND created_at > now() - interval '1 hour'",
        )
        .bind(&realm.name)
        .fetch_one(&mut *tx)
        .await?;
        if unused >= st.cfg.sms_signup_per_hour {
            tracing::warn!(
                "phone sign-up codes paused in {}: SMS_SIGNUP_PER_HOUR reached",
                realm.name
            );
            return Ok(());
        }
    }
    let issued = crate::phone::issue(&mut tx, &st.cfg, &realm.name, phone, "login", user_id);
    let Some(code) = issued.await? else {
        return Ok(());
    };
    tx.commit().await?;
    drop(conn);
    crate::phone::send(
        &st.cfg,
        &st.pool,
        &st.http,
        phone,
        &crate::phone::code_text(&code),
    )
    .await
}

/// "Text me a code" from an app's sign-in form. Codes go to verified numbers of enabled accounts
/// (and to new numbers where the realm allows phone sign-up); the answer is the same either way,
/// so it never tells whether a number has an account.
async fn phone_code_api(
    State(st): St,
    Path(realm_name): Path<String>,
    axum::Json(body): axum::Json<Value>,
) -> R {
    use crate::oidc::oauth_error;
    let Some(phone) = crate::phone::normalize(&st.cfg, body["phone"].as_str().unwrap_or("")) else {
        return Ok(oauth_error(
            "invalid_phone",
            "Enter the number in international format, starting with + and the country code.",
            StatusCode::BAD_REQUEST,
        ));
    };
    if let Some(wait) = crate::over_limit(&phone, crate::BUCKET_PHONE, 3) {
        return Ok(crate::too_many_requests(wait));
    }
    let mut conn = st.pool.acquire().await?;
    let Some(realm) = store::get_realm(&mut conn, &realm_name).await? else {
        return Ok(not_found());
    };
    drop(conn);
    if !(realm.phone_sign_in() && crate::phone::ready(&st.cfg)) {
        return Ok(phone_disabled());
    }
    // Everything that depends on the number being registered runs after the answer, so neither
    // the response nor its timing tells whether it is.
    tokio::spawn(async move {
        if let Err(e) = send_login_code(&st, &realm, &phone).await {
            tracing::error!("sign-in code SMS not sent: {e:#}");
        }
    });
    Ok(StatusCode::ACCEPTED.into_response())
}

/// What an app's own sign-in form should offer in this realm (the realm's developer chooses).
async fn sign_in_options(State(st): St, Path(realm_name): Path<String>) -> R {
    let mut conn = st.pool.acquire().await?;
    let Some(r) = store::get_realm(&mut conn, &realm_name).await? else {
        return Ok(not_found());
    };
    let sms = crate::phone::ready(&st.cfg);
    Ok(axum::Json(json!({
        "registrationAllowed": r.registration_allowed,
        "resetPasswordAllowed": r.reset_password_allowed,
        "phoneLogin": sms && r.phone_sign_in(),
        "phoneRegistration": sms && r.phone_registration,
        "smsSecondFactor": sms && r.sms_mfa,
    }))
    .into_response())
}

async fn email_form_post(
    st: &AppState,
    realm_name: &str,
    q: &Params,
    jar: &CookieJar,
    f: &Params,
    kind: &str,
) -> R {
    let flow = match open_flow(&st.cfg, realm_name, jar, p(q, "s")) {
        Ok(fl) => fl,
        Err(r) => return Ok(r),
    };
    let mut conn = st.pool.acquire().await?;
    let Some(realm) = store::get_realm(&mut conn, realm_name).await? else {
        return Ok(not_found());
    };
    let user = store::find_login_user(&mut conn, realm_name, p(f, "username"))
        .await?
        .filter(|u| u.enabled);
    if let Some((user, email)) = user.and_then(|u| u.email.clone().map(|e| (u, e))) {
        let s = seal_flow(&st.cfg, &flow);
        if kind == "reset-credentials" && realm.reset_password_allowed {
            send_reset_email(st, realm_name, &user, &email, Some(&s)).await;
        } else if kind == "magic-link" {
            let link = action_link(
                &st.cfg,
                realm_name,
                json!({ "typ": "magic-link", "uid": user.id, "flow": s }),
                600,
            );
            let body = format!("Click the link below to sign in to Lokoon.\n\n{link}\n\n\
                This link expires in 10 minutes and works once. If you didn't ask for it, ignore this message.");
            mail::send_quietly(&st.cfg, &email, "Your sign-in link", &body).await;
        }
    }
    // Same answer whether or not the account exists.
    Ok(email_form(
        p(q, "s"),
        realm_name,
        kind,
        "If an account exists for that address, we've sent you an email.",
    ))
}

async fn reset_get(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
) -> R {
    email_form_get(&st, &realm, &q, &jar, "reset-credentials").await
}
async fn reset_post(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
    Form(f): Form<Params>,
) -> R {
    email_form_post(&st, &realm, &q, &jar, &f, "reset-credentials").await
}
async fn magic_get(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
) -> R {
    email_form_get(&st, &realm, &q, &jar, "magic-link").await
}
async fn magic_post(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    jar: CookieJar,
    Form(f): Form<Params>,
) -> R {
    email_form_post(&st, &realm, &q, &jar, &f, "magic-link").await
}

pub fn router() -> Router<Arc<AppState>> {
    let la = "/realms/{realm}/login-actions";
    Router::new()
        .route(
            "/realms/{realm}/protocol/openid-connect/auth",
            get(authorize),
        )
        .route(
            "/realms/{realm}/protocol/openid-connect/registrations",
            get(registrations),
        )
        .route(
            &format!("{la}/authenticate"),
            get(login_get).post(login_post),
        )
        .route(&format!("{la}/otp"), get(otp_get).post(otp_post))
        .route(
            &format!("{la}/required-action"),
            get(required_action_get).post(required_action_post),
        )
        .route(
            &format!("{la}/registration"),
            get(registration_get).post(registration_post),
        )
        .route(
            &format!("{la}/reset-credentials"),
            get(reset_get).post(reset_post),
        )
        .route(&format!("{la}/magic-link"), get(magic_get).post(magic_post))
        .route(
            &format!("{la}/forgot-password"),
            axum::routing::post(forgot_password_api),
        )
        .route(
            &format!("{la}/phone-code"),
            axum::routing::post(phone_code_api),
        )
        .route(&format!("{la}/sign-in-options"), get(sign_in_options))
        .route(&format!("{la}/register"), axum::routing::post(register_api))
        .route(
            &format!("{la}/action-token"),
            get(action_token_get).post(action_token_post),
        )
}
