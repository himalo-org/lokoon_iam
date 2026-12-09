//! Passkeys (WebAuthn, webauthn-rs) from apps' own forms. A passkey is bound to the relying-party
//! id (WEBAUTHN_RP_ID, e.g. lokoon.com), so every app on that domain or its subdomains that is
//! listed in WEBAUTHN_ORIGINS can create and use it. Ceremony state is sealed (HMAC) and handed to
//! the app, which sends it back with the authenticator's answer; nothing is stored until then.
//!
//! - Sign in: `POST /realms/{r}/login-actions/passkey` gives the options, then the token endpoint's
//!   passkey grant (`flow::passkey_login`) checks the answer.
//! - Add one: the account API (`POST /realms/{r}/account/passkey`), or the password grant when an
//!   admin requires a passkey.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential,
};

use crate::crypto;
use crate::flow::REGISTER_PASSKEY;
use crate::oidc::{no_store, not_found, AppState, St, R};
use crate::store::{self, User, PASSKEY};

const STATE_TTL: i64 = 300;

/// `owner`: the user a registration is for ("" for sign-in, where the passkey says whose it is).
fn seal<T: serde::Serialize>(st: &AppState, v: &T, owner: &str) -> String {
    let body = json!({ "v": v, "u": owner });
    crypto::seal(body, &st.cfg.secret_key, "webauthn", STATE_TTL)
}

fn unseal<T: serde::de::DeserializeOwned>(st: &AppState, s: &str, owner: &str) -> Option<T> {
    crypto::open(s, &st.cfg.secret_key, "webauthn")
        .filter(|v| v["u"] == owner)
        .and_then(|v| serde_json::from_value(v["v"].clone()).ok())
}

/// A sign-in challenge answers once: many passkeys don't count signatures, so without this a
/// captured (state, answer) pair would sign in again until the state expires.
async fn use_once(conn: &mut PgConnection, sealed: &str) -> anyhow::Result<bool> {
    let r = sqlx::query(
        "INSERT INTO used_action_tokens (jti, expires_at) VALUES ($1, now() + make_interval(secs => $2))
         ON CONFLICT DO NOTHING",
    )
    .bind(format!("webauthn:{}", crypto::sha256_hex(sealed)))
    .bind(STATE_TTL as f64)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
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
    Ok((options, seal(st, &state, &user.id.to_string())))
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
    let owner = user.id.to_string();
    let Some(state) = unseal::<PasskeyRegistration>(st, sealed, &owner) else {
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

/// Options for "Sign in with a passkey" (no username: the passkey says whose it is).
async fn sign_in_options(State(st): St, Path(realm): Path<String>) -> R {
    if !crate::oidc::realm_exists(&st, &realm).await? {
        return Ok(not_found());
    }
    let (options, state) = st.webauthn.start_discoverable_authentication()?;
    Ok(no_store(
        Json(json!({ "options": options, "passkey_state": seal(&st, &state, "") })).into_response(),
    ))
}

/// The passkey grant's check: the user whose passkey answered, or None.
pub async fn verify_sign_in(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &str,
    sealed: &str,
    credential: &str,
) -> anyhow::Result<Option<User>> {
    let (Some(state), Ok(cred)) = (
        unseal::<DiscoverableAuthentication>(st, sealed, ""),
        serde_json::from_str::<PublicKeyCredential>(credential),
    ) else {
        return Ok(None);
    };
    let Ok((uid, _)) = st.webauthn.identify_discoverable_authentication(&cred) else {
        return Ok(None);
    };
    let keys = passkeys(conn, uid).await?;
    let dk: Vec<DiscoverableKey> = keys.iter().map(|(_, k)| k.into()).collect();
    let Ok(result) = st
        .webauthn
        .finish_discoverable_authentication(&cred, state, &dk)
    else {
        return Ok(None);
    };
    if !use_once(conn, sealed).await? {
        return Ok(None);
    }
    let Some(user) = store::get_user(conn, realm, uid).await? else {
        return Ok(None);
    };
    for (id, mut key) in keys {
        if key.update_credential(&result).is_some() {
            save_counter(conn, id, &key).await?;
        }
    }
    Ok(Some(user))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route(
        "/realms/{realm}/login-actions/passkey",
        post(sign_in_options),
    )
}
