//! Row types and shared database helpers.

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::config::Config;

#[derive(sqlx::FromRow, Clone)]
pub struct Realm {
    pub name: String,
    pub display_name: String,
    pub enabled: bool,
    pub registration_allowed: bool,
    pub verify_email: bool,
    pub reset_password_allowed: bool,
    pub phone_login: bool,
    pub phone_registration: bool,
    pub sms_mfa: bool,
}

impl Realm {
    /// Phone sign-in is on. Phone sign-up turns it on too: those accounts have no other way in.
    pub fn phone_sign_in(&self) -> bool {
        self.phone_login || self.phone_registration
    }
}

#[derive(sqlx::FromRow, Clone)]
pub struct User {
    pub id: Uuid,
    pub realm: String,
    pub username: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub first_name: String,
    pub last_name: String,
    pub password_hash: Option<String>,
    pub password_changed_at: Option<DateTime<Utc>>,
    pub enabled: bool,
    pub attributes: Value,
    pub required_actions: Vec<String>,
    pub service_account_client_id: Option<String>,
    pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub phone_number: Option<String>,
    pub phone_verified: bool,
}

impl User {
    /// First value of a multi-valued attribute (also accepts a plain value).
    pub fn attr(&self, key: &str) -> Option<&Value> {
        match self.attributes.get(key)? {
            Value::Array(a) => a.first(),
            Value::Null => None,
            v => Some(v),
        }
    }
}

#[derive(sqlx::FromRow, Clone)]
pub struct Client {
    pub id: Uuid,
    pub realm: String,
    pub client_id: String,
    pub name: String,
    pub description: String,
    pub secret_hash: Option<String>,
    pub public: bool,
    pub standard_flow: bool,
    pub service_accounts: bool,
    pub redirect_uris: Vec<String>,
    pub web_origins: Vec<String>,
    pub post_logout_uris: Vec<String>,
    pub default_scopes: Vec<String>,
    pub optional_scopes: Vec<String>,
    pub attributes: Value,
    pub enabled: bool,
    pub managed: bool,
}

#[derive(sqlx::FromRow, Clone)]
pub struct Session {
    pub id: Uuid,
    pub realm: String,
    pub user_id: Uuid,
    pub amr: Vec<String>,
    pub auth_time: DateTime<Utc>,
    pub mfa_time: Option<DateTime<Utc>>,
    pub last_seen: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub ip: String,
    pub user_agent: String,
    pub clients: Vec<String>,
    pub revoked: bool,
}

#[derive(sqlx::FromRow, Clone)]
pub struct Credential {
    pub id: Uuid,
    #[sqlx(rename = "type")]
    pub kind: String,
    pub user_label: String,
    pub secret_data: String,
    pub credential_data: Value,
    pub created_at: DateTime<Utc>,
}

pub async fn get_realm(conn: &mut PgConnection, name: &str) -> Result<Option<Realm>> {
    Ok(
        sqlx::query_as("SELECT * FROM realms WHERE name = $1 AND enabled")
            .bind(name)
            .fetch_optional(conn)
            .await?,
    )
}

pub async fn get_user(conn: &mut PgConnection, realm: &str, id: Uuid) -> Result<Option<User>> {
    Ok(
        sqlx::query_as("SELECT * FROM users WHERE id = $1 AND realm = $2")
            .bind(id)
            .bind(realm)
            .fetch_optional(conn)
            .await?,
    )
}

pub async fn find_login_user(
    conn: &mut PgConnection,
    realm: &str,
    ident: &str,
) -> Result<Option<User>> {
    Ok(sqlx::query_as(
        "SELECT * FROM users WHERE realm = $1 AND service_account_client_id IS NULL
         AND (lower(username) = $2 OR lower(email) = $2) LIMIT 1",
    )
    .bind(realm)
    .bind(ident.trim().to_lowercase())
    .fetch_optional(conn)
    .await?)
}

pub async fn get_client(
    conn: &mut PgConnection,
    realm: &str,
    client_id: &str,
) -> Result<Option<Client>> {
    Ok(
        sqlx::query_as("SELECT * FROM clients WHERE realm = $1 AND client_id = $2")
            .bind(realm)
            .bind(client_id)
            .fetch_optional(conn)
            .await?,
    )
}

pub async fn get_session(conn: &mut PgConnection, id: Uuid) -> Result<Option<Session>> {
    Ok(sqlx::query_as("SELECT * FROM sessions WHERE id = $1")
        .bind(id)
        .fetch_optional(conn)
        .await?)
}

pub async fn session_by_cookie(
    conn: &mut PgConnection,
    realm: &str,
    cookie: &str,
) -> Result<Option<Session>> {
    Ok(
        sqlx::query_as("SELECT * FROM sessions WHERE token_hash = $1 AND realm = $2")
            .bind(crate::crypto::sha256_hex(cookie))
            .bind(realm)
            .fetch_optional(conn)
            .await?,
    )
}

pub fn session_alive(cfg: &Config, s: &Session) -> bool {
    let now = Utc::now();
    !s.revoked && now < s.expires_at && (now - s.last_seen).num_seconds() <= cfg.sso_idle_ttl
}

/// Session + its (enabled) user, if the session is still alive.
pub async fn active_session(
    conn: &mut PgConnection,
    cfg: &Config,
    sess: Option<Session>,
) -> Result<Option<(Session, User)>> {
    let Some(s) = sess.filter(|s| session_alive(cfg, s)) else {
        return Ok(None);
    };
    let user = get_user(conn, &s.realm, s.user_id)
        .await?
        .filter(|u| u.enabled);
    Ok(user.map(|u| (s, u)))
}

pub async fn revoke_session(conn: &mut PgConnection, id: Uuid) -> Result<()> {
    sqlx::query("UPDATE sessions SET revoked = TRUE WHERE id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE refresh_tokens SET revoked = TRUE WHERE session_id = $1 AND NOT offline")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Logs a user out everywhere (sessions + every refresh token, offline included).
pub async fn revoke_user(conn: &mut PgConnection, user_id: Uuid) -> Result<()> {
    sqlx::query("UPDATE sessions SET revoked = TRUE WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE refresh_tokens SET revoked = TRUE WHERE user_id = $1")
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn credentials(conn: &mut PgConnection, user_id: Uuid) -> Result<Vec<Credential>> {
    Ok(
        sqlx::query_as("SELECT * FROM credentials WHERE user_id = $1 ORDER BY created_at")
            .bind(user_id)
            .fetch_all(conn)
            .await?,
    )
}

pub const OTP: &str = "otp";
pub const PASSKEY: &str = "webauthn-passwordless";
pub const RECOVERY: &str = "recovery-authn-codes";

pub fn has_second_factor(creds: &[Credential]) -> bool {
    creds.iter().any(|c| c.kind == OTP || c.kind == PASSKEY)
}

pub async fn user_roles(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<Vec<(Option<String>, String)>> {
    Ok(sqlx::query_as(
        "SELECT r.client_id, r.name FROM roles r JOIN user_roles ur ON ur.role_id = r.id
         WHERE ur.user_id = $1 ORDER BY r.client_id NULLS FIRST, r.name",
    )
    .bind(user_id)
    .fetch_all(conn)
    .await?)
}

pub async fn grant_roles(
    conn: &mut PgConnection,
    realm: &str,
    user_id: Uuid,
    roles: &[(Option<&str>, &str)],
) -> Result<()> {
    for (client, name) in roles {
        sqlx::query(
            "INSERT INTO user_roles (user_id, role_id)
             SELECT $1, id FROM roles WHERE realm = $2 AND name = $3 AND client_id IS NOT DISTINCT FROM $4
             ON CONFLICT DO NOTHING",
        )
        .bind(user_id)
        .bind(realm)
        .bind(*name)
        .bind(*client)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Sets a new password (checks history), records it, clears UPDATE_PASSWORD (or sets it if temporary).
pub async fn set_password(
    conn: &mut PgConnection,
    cfg: &Config,
    user: &User,
    password: &str,
    temporary: bool,
) -> Result<Result<(), &'static str>> {
    let history: Vec<String> = sqlx::query_scalar(
        "SELECT hash FROM password_history WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2",
    )
    .bind(user.id)
    .bind(cfg.password_history)
    .fetch_all(&mut *conn)
    .await?;
    let mut reused = false;
    for h in user.password_hash.iter().chain(history.iter()) {
        if crate::crypto::verify_password_async(Some(h), password).await {
            reused = true;
            break;
        }
    }
    if reused {
        return Ok(Err(
            "You used this password recently. Choose a different one.",
        ));
    }
    let hash = crate::crypto::hash_password_async(password).await;
    if let Some(old) = &user.password_hash {
        sqlx::query("INSERT INTO password_history (user_id, hash) VALUES ($1, $2)")
            .bind(user.id)
            .bind(old)
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query(
        "UPDATE users SET password_hash = $2, password_changed_at = now(), failed_logins = 0, locked_until = NULL,
           required_actions = CASE WHEN $3 THEN array_append(array_remove(required_actions, 'UPDATE_PASSWORD'), 'UPDATE_PASSWORD')
                                   ELSE array_remove(required_actions, 'UPDATE_PASSWORD') END
         WHERE id = $1",
    )
    .bind(user.id)
    .bind(hash)
    .bind(temporary)
    .execute(conn)
    .await?;
    Ok(Ok(()))
}

pub async fn remove_required_action(
    conn: &mut PgConnection,
    user_id: Uuid,
    action: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE users SET required_actions = array_remove(required_actions, $2) WHERE id = $1",
    )
    .bind(user_id)
    .bind(action)
    .execute(conn)
    .await?;
    Ok(())
}

/// auth-service UserRepresentation.
pub fn user_rep(u: &User, has_otp: bool) -> Value {
    json!({
        "id": u.id, "username": u.username, "email": u.email, "emailVerified": u.email_verified,
        "firstName": u.first_name, "lastName": u.last_name, "enabled": u.enabled,
        "attributes": u.attributes, "requiredActions": u.required_actions,
        "createdTimestamp": u.created_at.timestamp_millis(),
        "serviceAccountClientId": u.service_account_client_id,
        "totp": has_otp,
    })
}
