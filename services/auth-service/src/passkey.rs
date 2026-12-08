//! Passkeys (WebAuthn, webauthn-rs): passwordless first factor, second factor, and registration.
//! Ceremony state is sealed (HMAC) into the form action URL; nothing is stored until it succeeds.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Form, Router};
use axum_extra::extract::cookie::CookieJar;
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
};

use crate::crypto;
use crate::flow::{advance, flow_url, open_flow, Flow, REGISTER_PASSKEY};
use crate::oidc::{p, AppState, Params, St, R};
use crate::pages::{message, render, WEBAUTHN_JS};
use crate::store::{self, User, PASSKEY};

const STATE_TTL: i64 = 300;

fn seal<T: serde::Serialize>(st: &AppState, v: &T) -> String {
    crypto::seal(json!({ "v": v }), &st.cfg.secret_key, "webauthn", STATE_TTL)
}

fn unseal<T: serde::de::DeserializeOwned>(st: &AppState, s: &str) -> Option<T> {
    crypto::open(s, &st.cfg.secret_key, "webauthn")
        .and_then(|v| serde_json::from_value(v["v"].clone()).ok())
}

pub async fn passkeys(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> anyhow::Result<Vec<(Uuid, Passkey)>> {
    Ok(store::credentials(conn, user_id)
        .await?
        .into_iter()
        .filter(|c| c.kind == PASSKEY)
        .filter_map(|c| {
            serde_json::from_value(c.credential_data["passkey"].clone())
                .ok()
                .map(|k| (c.id, k))
        })
        .collect())
}

#[allow(clippy::too_many_arguments)]
pub fn page(
    mode: &str,
    heading: &str,
    text: &str,
    options: &Value,
    action: &str,
    csrf: Option<&str>,
    back_url: Option<&str>,
    error: &str,
) -> Response {
    let button = if mode == "register" {
        "Create passkey"
    } else {
        "Use passkey"
    };
    // JSON inside <script type="application/json">: neutralise "</" so it can't close the tag.
    let options = options.to_string().replace("</", "<\\/");
    render(
        "passkey.html",
        if error.is_empty() {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        },
        minijinja::context! { title => heading, heading, text, options, action, csrf, back_url, mode, button, error },
    )
}

/// Registration options + sealed state.
pub async fn reg_start(
    st: &AppState,
    conn: &mut PgConnection,
    user: &User,
) -> anyhow::Result<(Value, String)> {
    let exclude = passkeys(conn, user.id)
        .await?
        .iter()
        .map(|(_, k)| k.cred_id().clone())
        .collect::<Vec<_>>();
    let name = user.email.clone().unwrap_or_else(|| user.username.clone());
    let display = format!("{} {}", user.first_name, user.last_name)
        .trim()
        .to_string();
    let (ccr, state) = st.webauthn.start_passkey_registration(
        user.id,
        &name,
        if display.is_empty() { &name } else { &display },
        Some(exclude),
    )?;
    // Passkeys must be discoverable: "Sign in with a passkey" sends no username, so a non-resident
    // credential (webauthn-rs' default) on a security key could never be found again.
    let mut options = serde_json::to_value(ccr)?;
    if let Some(sel) = options.pointer_mut("/publicKey/authenticatorSelection") {
        sel["residentKey"] = "required".into();
        sel["requireResidentKey"] = true.into();
    }
    Ok((options, seal(st, &state)))
}

/// Verifies the authenticator's answer and stores the passkey. Err(msg) for user-facing failures.
pub async fn reg_finish(
    st: &AppState,
    conn: &mut PgConnection,
    user: &User,
    sealed: &str,
    credential: &str,
    label: &str,
) -> anyhow::Result<Result<(), &'static str>> {
    let Some(state) = unseal::<PasskeyRegistration>(st, sealed) else {
        return Ok(Err("The passkey request expired. Try again."));
    };
    let Ok(reg) = serde_json::from_str::<RegisterPublicKeyCredential>(credential) else {
        return Ok(Err("No passkey was created."));
    };
    let passkey = match st.webauthn.finish_passkey_registration(&reg, &state) {
        Ok(k) => k,
        Err(e) => {
            tracing::info!("passkey registration rejected: {e}");
            return Ok(Err("The passkey could not be verified."));
        }
    };
    sqlx::query("INSERT INTO credentials (id, user_id, type, user_label, credential_data) VALUES ($1,$2,$3,$4,$5)")
        .bind(Uuid::new_v4()).bind(user.id).bind(PASSKEY)
        .bind(label.trim().chars().take(64).collect::<String>())
        .bind(json!({ "passkey": passkey }))
        .execute(&mut *conn).await?;
    store::remove_required_action(conn, user.id, REGISTER_PASSKEY).await?;
    Ok(Ok(()))
}

async fn save_counter(conn: &mut PgConnection, id: Uuid, key: &Passkey) -> anyhow::Result<()> {
    sqlx::query("UPDATE credentials SET credential_data = $2 WHERE id = $1")
        .bind(id)
        .bind(json!({ "passkey": key }))
        .execute(conn)
        .await?;
    Ok(())
}

/// Required action `webauthn-register-passwordless` inside the login flow.
pub async fn register_in_flow(
    st: &AppState,
    conn: &mut PgConnection,
    jar: CookieJar,
    headers: &HeaderMap,
    mut flow: Flow,
    user: &User,
    form: Option<Params>,
) -> R {
    let text = "Your account requires a passkey. Use your device's screen lock, fingerprint or security key.";
    let show = |st: &AppState, opts: &Value, state: &str, flow: &Flow, err: &str| {
        let action = flow_url(
            &st.cfg,
            flow,
            "required-action",
            &[("execution", Some(REGISTER_PASSKEY)), ("w", Some(state))],
        );
        page(
            "register",
            "Create a passkey",
            text,
            opts,
            &action,
            None,
            None,
            err,
        )
    };
    if let Some(f) = form {
        let w = f.get("w").cloned().unwrap_or_default();
        match reg_finish(st, conn, user, &w, p(&f, "credential"), p(&f, "userLabel")).await? {
            Ok(()) => {
                flow.done.push(REGISTER_PASSKEY.into());
                flow.amr.push("hwk".into());
                return advance(st, conn, jar, headers, flow).await;
            }
            Err(msg) => {
                let (opts, state) = reg_start(st, conn, user).await?;
                return Ok(show(st, &opts, &state, &flow, msg));
            }
        }
    }
    let (opts, state) = reg_start(st, conn, user).await?;
    Ok(show(st, &opts, &state, &flow, ""))
}

// ---------- sign-in with a passkey (first or second factor) ----------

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
    let (opts, state) = match flow.uid {
        Some(uid) => {
            let keys: Vec<Passkey> = passkeys(&mut conn, uid)
                .await?
                .into_iter()
                .map(|(_, k)| k)
                .collect();
            if keys.is_empty() {
                return Ok(message(
                    "We are sorry...",
                    "No passkey is registered for this account.",
                    StatusCode::BAD_REQUEST,
                ));
            }
            let (rcr, s) = st.webauthn.start_passkey_authentication(&keys)?;
            (serde_json::to_value(rcr)?, seal(&st, &s))
        }
        None => {
            let (rcr, s) = st.webauthn.start_discoverable_authentication()?;
            (serde_json::to_value(rcr)?, seal(&st, &s))
        }
    };
    let action = flow_url(&st.cfg, &flow, "passkey", &[("w", Some(&state))]);
    let back = flow_url(
        &st.cfg,
        &flow,
        if flow.uid.is_some() {
            "otp"
        } else {
            "authenticate"
        },
        &[],
    );
    Ok(page(
        "authenticate",
        "Sign in with a passkey",
        "Use the passkey saved on this device or your security key.",
        &opts,
        &action,
        None,
        Some(&back),
        "",
    ))
}

async fn login_post(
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
    let fail = || {
        message(
            "We are sorry...",
            "The passkey could not be verified. Go back and try again.",
            StatusCode::UNAUTHORIZED,
        )
    };
    let Ok(cred) = serde_json::from_str::<PublicKeyCredential>(p(&f, "credential")) else {
        return Ok(fail());
    };
    let mut conn = st.pool.acquire().await?;
    let w = p(&q, "w");
    let (uid, result) = match flow.uid {
        Some(uid) => {
            let Some(state) = unseal::<PasskeyAuthentication>(&st, w) else {
                return Ok(fail());
            };
            (
                uid,
                st.webauthn.finish_passkey_authentication(&cred, &state),
            )
        }
        None => {
            let Some(state) = unseal::<DiscoverableAuthentication>(&st, w) else {
                return Ok(fail());
            };
            let Ok((uid, _)) = st.webauthn.identify_discoverable_authentication(&cred) else {
                return Ok(fail());
            };
            let keys = passkeys(&mut conn, uid).await?;
            let dk: Vec<DiscoverableKey> = keys.iter().map(|(_, k)| k.into()).collect();
            (
                uid,
                st.webauthn
                    .finish_discoverable_authentication(&cred, state, &dk),
            )
        }
    };
    let user = store::get_user(&mut conn, &realm, uid)
        .await?
        .filter(|u| u.enabled);
    let (Ok(result), Some(user)) = (result, user) else {
        return Ok(fail());
    };
    for (id, mut key) in passkeys(&mut conn, user.id).await? {
        if key.update_credential(&result).is_some() {
            save_counter(&mut conn, id, &key).await?;
        }
    }
    flow.uid = Some(user.id);
    flow.amr.push("hwk".into());
    advance(&st, &mut conn, jar, &headers, flow).await
}

async fn script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/javascript"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        WEBAUTHN_JS,
    )
        .into_response()
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/realms/{realm}/login-actions/passkey",
            get(login_get).post(login_post),
        )
        .route("/resources/webauthn.js", get(script))
}
