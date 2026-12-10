//! Signing in from an app's own form: the password grant's checks (lockout, second factors,
//! required actions), sign-up, "forgot password", texted codes, and the email links (verify
//! address, reset password, actions an admin asked for). There are no hosted sign-in pages and no
//! redirects: apps call these endpoints and show their own screens.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::claims::is_mfa;
use crate::config::Config;
use crate::crypto::{self, new_token, sha256_hex};
use crate::mail;
use crate::oidc::{not_found, p, AppState, Params, St, R};
use crate::pages::{confirm, message, render};
use crate::store::{self, Realm, User, OTP, PASSKEY, RECOVERY};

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

async fn has_mfa_role(conn: &mut PgConnection, cfg: &Config, user: &User) -> anyhow::Result<bool> {
    Ok(store::user_roles(conn, user.id)
        .await?
        .iter()
        .any(|(c, r)| c.is_none() && cfg.mfa_roles.contains(r)))
}

fn verify_required(realm: &Realm, user: &User) -> bool {
    realm.verify_email && !user.email_verified && user.email.is_some()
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

/// `passkey`: the account has one, so the app can offer "Use a passkey" (the passkey grant).
fn mfa_required(desc: &str, sms: bool, phone: &str, passkey: bool) -> Response {
    let mut body = json!({ "error": "mfa_required", "error_description": desc });
    if passkey {
        body["passkey_available"] = json!(true);
    }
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
    social: Option<User>,
) -> anyhow::Result<Result<(User, Vec<String>), Response>> {
    use crate::oidc::oauth_error;
    // First factor: the password, or a code texted to the account's verified phone number
    // (or, where the realm allows it, to a new number: that creates the account), or a provider's
    // verified sign-in (`social`, checked by the caller).
    let fed = social.is_some();
    let by_phone = !fed && !p(f, "phone").is_empty();
    if by_phone && !(realm.phone_sign_in() && crate::phone::ready(&st.cfg)) {
        return Ok(Err(phone_disabled()));
    }
    let mut phone_code_id = None;
    let (user, ok) = if let Some(u) = social {
        (Some(u), true)
    } else if by_phone {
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
            // the code itself already allows only 5 tries. A provider's sign-in can't be wrong here.
            !by_phone && !fed,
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
    if !by_phone && !fed && crypto::needs_rehash(u.password_hash.as_deref().unwrap_or("")) {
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
        send_verify_email(st, u).await;
        return Ok(Err(action_required(&[VERIFY_EMAIL], None)));
    }

    let first = match (fed, by_phone) {
        (true, _) => "fed",
        (_, true) => "sms",
        _ => "pwd",
    };
    let mut amr = vec![first.to_string()];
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
            let passkey = creds.iter().any(|c| c.kind == PASSKEY);
            return Ok(Err(mfa_required(desc, true, &phone, passkey)));
        }
    }
    if has_factor && !is_mfa(&amr) {
        let (otp, recovery) = (p(f, "otp"), p(f, "recovery_code"));
        if otp.is_empty() && recovery.is_empty() {
            let phone = u.phone_number.as_deref().unwrap_or("");
            let has = |kind: &str| creds.iter().any(|c| c.kind == kind);
            let desc = if has(OTP) {
                "Enter the code from your authenticator app or a recovery code."
            } else {
                "Sign in with your passkey, or enter a recovery code."
            };
            return Ok(Err(mfa_required(desc, sms_factor, phone, has(PASSKEY))));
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
        // first code.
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
    // An admin required a passkey: the app creates it (its origin must be in WEBAUTHN_ORIGINS),
    // then sends the answer back like the authenticator-app setup above.
    if u.required_actions.iter().any(|a| a == REGISTER_PASSKEY) {
        let credential = p(f, "passkey_credential");
        if credential.is_empty() {
            let (options, state) = crate::passkey::reg_start(st, conn, u).await?;
            let mut body = action_required_body(&[REGISTER_PASSKEY], None);
            body["passkey_options"] = options;
            body["passkey_state"] = json!(state);
            return Ok(Err(bad_request(body)));
        }
        let label = match p(f, "passkey_label") {
            "" => "Passkey",
            l => l,
        };
        let state = p(f, "passkey_state");
        if let Err(msg) = crate::passkey::reg_finish(st, conn, u, state, credential, label).await? {
            return refused("invalid_grant", msg);
        }
        amr.push("hwk".into());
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
    signed_in(conn, &realm.name, client_id, headers, u, amr).await
}

/// The social grant (Google, Apple, Microsoft, GitHub; see `social`): the provider's verified
/// identity replaces the password, then the password grant's steps run (second factor, required
/// actions). The state is used up only when the sign-in succeeds, so the app can answer a
/// second-factor request by sending everything again.
pub async fn social_login(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &Realm,
    client_id: &str,
    headers: &HeaderMap,
    f: &Params,
) -> anyhow::Result<Result<(User, Vec<String>), Response>> {
    let (user, link) = match crate::social::account(st, conn, realm, f).await? {
        Ok(found) => found,
        Err(resp) => return Ok(Err(resp)),
    };
    let done = password_login(st, conn, realm, client_id, headers, f, Some(user)).await?;
    if done.is_ok() {
        if let Err(resp) =
            crate::social::finish(conn, &realm.name, p(f, "social_state"), link).await?
        {
            return Ok(Err(resp));
        }
    }
    Ok(done)
}

/// Every check passed: reset the failure counter, count and record the sign-in.
async fn signed_in(
    conn: &mut PgConnection,
    realm: &str,
    client_id: &str,
    headers: &HeaderMap,
    u: &User,
    amr: Vec<String>,
) -> anyhow::Result<Result<(User, Vec<String>), Response>> {
    sqlx::query("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1")
        .bind(u.id)
        .execute(&mut *conn)
        .await?;
    crate::oidc::count(&crate::oidc::LOGIN_SUCCESS);
    crate::events::record(
        conn,
        realm,
        crate::events::LOGIN,
        Some(u.id),
        Some(client_id),
        &crate::oidc::client_ip(headers),
        json!({ "amr": amr }),
    )
    .await?;
    Ok(Ok((u.clone(), amr)))
}

/// The passkey grant (`grant_type=urn:lokoon:params:oauth:grant-type:passkey`): `passkey_state`
/// from `POST login-actions/passkey` and the authenticator's answer as `passkey_credential` (JSON).
/// A passkey with user verification is two factors in one (amr `hwk`), so admins need nothing else.
pub async fn passkey_login(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &Realm,
    client_id: &str,
    headers: &HeaderMap,
    f: &Params,
) -> anyhow::Result<Result<(User, Vec<String>), Response>> {
    let found = crate::passkey::verify_sign_in(
        st,
        conn,
        &realm.name,
        p(f, "passkey_state"),
        p(f, "passkey_credential"),
    )
    .await?;
    let Some(u) = found.filter(|u| u.enabled && !locked(u)) else {
        let ctx = (st, realm.name.as_str(), client_id, headers);
        // The passkey itself failed, so whose account it was isn't known: no lockout.
        return grant_failure(
            conn,
            ctx,
            None,
            "invalid_passkey",
            "Passkey not accepted",
            false,
        )
        .await;
    };
    if verify_required(realm, &u) {
        send_verify_email(st, &u).await;
        return Ok(Err(action_required(&[VERIFY_EMAIL], None)));
    }
    if u.required_actions.iter().any(|a| a == UPDATE_PASSWORD) {
        // Choosing the new password needs the old one: sign in with the password once.
        return Ok(Err(action_required(&[UPDATE_PASSWORD], None)));
    }
    signed_in(
        conn,
        &realm.name,
        client_id,
        headers,
        &u,
        vec!["hwk".into()],
    )
    .await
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

fn password_page(action: &str, errors: &[&str], reason: &str, heading: &str) -> Response {
    let status = if errors.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    render(
        "update_password.html",
        status,
        minijinja::context! {
            title => "Update password", action, errors, reason, heading,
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

// ---------- sign-up ----------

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
    let id = match register_user(&st, &mut conn, &realm_name, &f).await? {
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
            tokio::spawn(async move { send_verify_email(&st, &user).await });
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

pub async fn send_verify_email(st: &AppState, user: &User) {
    let Some(email) = &user.email else { return };
    let link = action_link(
        &st.cfg,
        &user.realm,
        json!({
            "typ": "verify-email", "uid": user.id, "email": email,
        }),
        st.cfg.action_token_ttl,
    );
    let note = format!(
        "This link expires in {} hours. If you didn't create this account, you can ignore this email.",
        st.cfg.action_token_ttl / 3600
    );
    let e = mail::Email {
        subject: "Verify your email",
        intro: "Someone created a Lokoon account with this email address. If this was you, \
            confirm your address to finish setting up your account.",
        button: "Verify email",
        link: &link,
        note: &note,
    };
    mail::send_quietly(&st.cfg, email, &e).await;
}

pub async fn send_actions_email(
    st: &AppState,
    user: &User,
    actions: &[String],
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
            "typ": "execute-actions", "uid": user.id, "actions": actions,
        }),
        ttl,
    );
    let intro = format!(
        "Your administrator asked you to update your Lokoon account: {}.",
        actions.join(", ")
    );
    let note = format!(
        "This link expires in {} minutes. If you weren't expecting this, you can ignore this email.",
        ttl / 60
    );
    let e = mail::Email {
        subject: "Update your account",
        intro: &intro,
        button: "Update account",
        link: &link,
        note: &note,
    };
    mail::send(&st.cfg, email, &e).await
}

/// The page an email link opens. It finishes what it can there (verify the address, set a new
/// password) and leaves the rest, such as setting up an authenticator app or a passkey, to the
/// user's next sign-in in an app. Nothing redirects back to an app.
async fn action_token(st: &AppState, realm: &str, q: &Params, form: Option<Params>) -> R {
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
    let actions: Vec<String> = claims["actions"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .filter(|a| ACTIONS.contains(&a.as_str()))
                .collect()
        })
        .unwrap_or_default();
    let new_password = typ == "reset-password"
        || (typ == "execute-actions" && actions.iter().any(|a| a == UPDATE_PASSWORD));
    let Some(f) = form else {
        let reason = if typ == "reset-password" {
            "Choose a new password."
        } else {
            "Your administrator asked you to choose a new password."
        };
        return Ok(match typ {
            _ if new_password => password_page(&here, &[], reason, "Reset password"),
            "verify-email" => confirm(
                "Verify email",
                &format!(
                    "Confirm that {} is your email address.",
                    user.email.as_deref().unwrap_or("")
                ),
                &here,
                "Confirm",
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
        "reset-password" | "execute-actions" => {
            // A reset link is bound to the password it was issued for: one reset, void after any change.
            if typ == "reset-password"
                && claims["ph"] != json!(sha256_hex(user.password_hash.as_deref().unwrap_or("")))
            {
                return Ok(invalid());
            }
            if new_password {
                let (new, again) = (p(&f, "password-new"), p(&f, "password-confirm"));
                let errors = change_password(&mut conn, &st.cfg, &user, new, again).await?;
                if !errors.is_empty() {
                    return Ok(password_page(&here, &errors, "", "Reset password"));
                }
            }
            if !consume(&mut conn, &claims).await? {
                return Ok(invalid());
            }
            if new_password {
                store::revoke_user(&mut conn, user.id).await?;
            }
            if actions.iter().any(|a| a == VERIFY_EMAIL) {
                mark_verified(&mut conn, &user).await?;
            }
            // Set up in an app at the next sign-in (the password grant asks for them).
            let later: Vec<&String> = actions
                .iter()
                .filter(|a| *a == CONFIGURE_TOTP || *a == REGISTER_PASSKEY)
                .collect();
            for a in &later {
                sqlx::query(
                    "UPDATE users SET required_actions = array_append(required_actions, $2)
                     WHERE id = $1 AND NOT ($2 = ANY(required_actions))",
                )
                .bind(user.id)
                .bind(a.as_str())
                .execute(&mut *conn)
                .await?;
            }
            let text = if later.is_empty() {
                "You can now sign in."
            } else {
                "Sign in to the app to finish setting up your account."
            };
            let heading = if new_password {
                "Your password has been updated"
            } else {
                "Your account has been updated"
            };
            Ok(message(heading, text, StatusCode::OK))
        }
        "verify-email" => {
            if !consume(&mut conn, &claims).await?
                || user.email.as_deref() != claims["email"].as_str()
            {
                return Ok(invalid());
            }
            mark_verified(&mut conn, &user).await?;
            Ok(message(
                "Your email address has been verified",
                "Return to the app and sign in.",
                StatusCode::OK,
            ))
        }
        _ => Ok(invalid()),
    }
}

async fn mark_verified(conn: &mut PgConnection, user: &User) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE users SET email_verified = TRUE, required_actions = array_remove(required_actions, $2)
         WHERE id = $1",
    )
    .bind(user.id)
    .bind(VERIFY_EMAIL)
    .execute(conn)
    .await?;
    Ok(())
}

async fn action_token_get(State(st): St, Path(realm): Path<String>, Query(q): Query<Params>) -> R {
    action_token(&st, &realm, &q, None).await
}

async fn action_token_post(
    State(st): St,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
    Form(f): Form<Params>,
) -> R {
    action_token(&st, &realm, &q, Some(f)).await
}

// ---------- forgot password, texted codes, sign-in options ----------

/// Mails a 30-minute, single-use reset link (void after any password change).
async fn send_reset_email(st: &AppState, realm: &str, user: &User, email: &str) {
    let link = action_link(
        &st.cfg,
        realm,
        json!({
            "typ": "reset-password", "uid": user.id,
            "ph": sha256_hex(user.password_hash.as_deref().unwrap_or("")),
        }),
        1800,
    );
    let e = mail::Email {
        subject: "Reset your password",
        intro: "Someone asked to reset the password for your Lokoon account. If this was you, \
            choose a new password below.",
        button: "Reset password",
        link: &link,
        note: "This link expires in 30 minutes and works once. If you didn't ask for this, \
            ignore this email and your password stays the same.",
    };
    mail::send_quietly(&st.cfg, email, &e).await;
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
        tokio::spawn(async move { send_reset_email(&st, &realm_name, &user, &email).await });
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
        // provider -> our client id there; an app shows these buttons.
        "socialProviders": st.cfg.social.public(),
    }))
    .into_response())
}

pub fn router() -> Router<Arc<AppState>> {
    let la = "/realms/{realm}/login-actions";
    Router::new()
        .route(&format!("{la}/forgot-password"), post(forgot_password_api))
        .route(&format!("{la}/phone-code"), post(phone_code_api))
        .route(&format!("{la}/sign-in-options"), get(sign_in_options))
        .route(&format!("{la}/register"), post(register_api))
        .route(
            &format!("{la}/action-token"),
            get(action_token_get).post(action_token_post),
        )
}
