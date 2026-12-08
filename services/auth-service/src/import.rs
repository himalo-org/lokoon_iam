//! One-off migration from a Keycloak database: `lokoon-auth-service import-keycloak <db-url> [realm]`.
//! User ids are kept (they are the `sub` every service stored). Password hashes (pbkdf2 / argon2) are
//! converted to PHC strings and upgraded on next login; OTP secrets, passkeys, roles, attributes,
//! required actions and federated identities come along. Idempotent: existing users are skipped.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::Config;
use crate::store::OTP;

/// (type, secret_data, credential_data, user_label, created_date)
type KcCredential = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
);

#[derive(sqlx::FromRow)]
struct KcUser {
    id: String,
    username: String,
    email: Option<String>,
    email_verified: bool,
    enabled: bool,
    first_name: Option<String>,
    last_name: Option<String>,
    created_timestamp: Option<i64>,
}

/// Keycloak password credential -> PHC string our verifier understands.
pub fn password_phc(secret_data: &str, credential_data: &str) -> Option<String> {
    let s: Value = serde_json::from_str(secret_data).ok()?;
    let c: Value = serde_json::from_str(credential_data).ok()?;
    let hash = STANDARD.decode(s["value"].as_str()?).ok()?;
    let salt = STANDARD.decode(s["salt"].as_str()?).ok()?;
    let iters = c["hashIterations"].as_i64()?;
    let alg = c["algorithm"].as_str()?;
    if alg.starts_with("pbkdf2") {
        let name = if alg == "pbkdf2" { "pbkdf2" } else { alg };
        return Some(format!(
            "${name}$i={iters}${}${}",
            STANDARD.encode(salt),
            STANDARD.encode(hash)
        ));
    }
    if alg == "argon2" {
        let p = &c["additionalParameters"];
        let first = |k: &str, d: &str| {
            p[k].as_array()
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .unwrap_or(d)
                .to_string()
        };
        let version = if first("version", "1.3") == "1.3" {
            19
        } else {
            16
        };
        return Some(format!(
            "$argon2{}$v={version}$m={},t={iters},p={}${}${}",
            first("type", "id"),
            first("memory", "7168"),
            first("parallelism", "1"),
            STANDARD_NO_PAD.encode(salt),
            STANDARD_NO_PAD.encode(hash)
        ));
    }
    None
}

pub async fn run(pool: &PgPool, cfg: &Config, source_url: &str, realm: &str) -> Result<()> {
    let kc = PgPoolOptions::new()
        .max_connections(2)
        .connect(source_url)
        .await
        .context("connecting to Keycloak DB")?;
    let realm_id: String = sqlx::query_scalar("SELECT id FROM realm WHERE name = $1")
        .bind(realm)
        .fetch_one(&kc)
        .await
        .context("realm not found in Keycloak DB")?;
    let users: Vec<KcUser> = sqlx::query_as(
        "SELECT id, username, email, email_verified, enabled, first_name, last_name, created_timestamp
         FROM user_entity WHERE realm_id = $1 AND service_account_client_link IS NULL ORDER BY username")
        .bind(&realm_id).fetch_all(&kc).await?;
    let (mut imported, mut skipped) = (0, 0);
    for u in users {
        let Ok(id) = Uuid::parse_str(&u.id) else {
            tracing::warn!("skipping {}: id is not a UUID", u.username);
            skipped += 1;
            continue;
        };
        let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let rows: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT name, value FROM user_attribute WHERE user_id = $1")
                .bind(&u.id)
                .fetch_all(&kc)
                .await?;
        for (k, v) in rows {
            attributes.entry(k).or_default().extend(v);
        }
        let actions: Vec<String> = sqlx::query_scalar(
            "SELECT required_action FROM user_required_action WHERE user_id = $1",
        )
        .bind(&u.id)
        .fetch_all(&kc)
        .await?;
        let creds: Vec<KcCredential> = sqlx::query_as(
            "SELECT type, secret_data, credential_data, user_label, created_date FROM credential WHERE user_id = $1")
            .bind(&u.id).fetch_all(&kc).await?;
        let password = creds
            .iter()
            .find(|c| c.0 == "password")
            .and_then(|c| password_phc(c.1.as_deref()?, c.2.as_deref()?));

        let mut tx = pool.begin().await?;
        let created = chrono::DateTime::from_timestamp_millis(u.created_timestamp.unwrap_or(0))
            .unwrap_or_else(chrono::Utc::now);
        let inserted = sqlx::query(
            "INSERT INTO users (id, realm, username, email, email_verified, first_name, last_name, password_hash,
                                enabled, attributes, required_actions, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT DO NOTHING")
            .bind(id).bind(realm).bind(u.username.to_lowercase()).bind(u.email.as_ref().map(|e| e.to_lowercase()))
            .bind(u.email_verified).bind(u.first_name.unwrap_or_default()).bind(u.last_name.unwrap_or_default())
            .bind(&password).bind(u.enabled).bind(json!(attributes)).bind(&actions).bind(created)
            .execute(&mut *tx).await?;
        if inserted.rows_affected() == 0 {
            tracing::info!(
                "skipping {}: already present (same id, username or email)",
                u.username
            );
            skipped += 1;
            continue;
        }
        for (kind, secret, data, label, created) in &creds {
            let created = chrono::DateTime::from_timestamp_millis(created.unwrap_or(0))
                .unwrap_or_else(chrono::Utc::now);
            let label = label.clone().unwrap_or_default();
            if kind == OTP {
                let s: Value = serde_json::from_str(secret.as_deref().unwrap_or("{}"))?;
                let d: Value = serde_json::from_str(data.as_deref().unwrap_or("{}"))?;
                let standard = d["subType"] == "totp"
                    && d["digits"].as_i64().unwrap_or(6) == 6
                    && d["period"].as_i64().unwrap_or(30) == 30
                    && d["algorithm"].as_str().unwrap_or("HmacSHA1") == "HmacSHA1";
                let Some(raw) = s["value"].as_str().filter(|_| standard) else {
                    tracing::warn!(
                        "{}: OTP credential with non-default policy not imported",
                        u.username
                    );
                    continue;
                };
                sqlx::query("INSERT INTO credentials (id, user_id, type, user_label, secret_data, credential_data, created_at)
                             VALUES ($1,$2,$3,$4,$5,$6,$7)")
                    .bind(Uuid::new_v4()).bind(id).bind(OTP).bind(&label)
                    .bind(crate::crypto::encrypt(&cfg.secret_key, raw.as_bytes())?)
                    .bind(json!({ "subType": "totp", "digits": 6, "period": 30, "algorithm": "HmacSHA1" }))
                    .bind(created).execute(&mut *tx).await?;
            } else if kind.starts_with("webauthn") {
                // Keycloak's WebAuthn storage isn't webauthn-rs's: ask the user to register again.
                sqlx::query("UPDATE users SET required_actions = array_append(required_actions, 'webauthn-register-passwordless')
                             WHERE id = $1 AND NOT ('webauthn-register-passwordless' = ANY(required_actions))")
                    .bind(id).execute(&mut *tx).await?;
            }
        }
        let roles: Vec<(String, bool, Option<String>)> = sqlx::query_as(
            "SELECT r.name, r.client_role, c.client_id FROM user_role_mapping m JOIN keycloak_role r ON r.id = m.role_id
             LEFT JOIN client c ON c.id = r.client WHERE m.user_id = $1")
            .bind(&u.id).fetch_all(&kc).await?;
        for (name, client_role, client) in roles {
            if name.starts_with("default-roles-")
                || name == "offline_access"
                || name == "uma_authorization"
            {
                continue;
            }
            let client = if client_role { client } else { None };
            if client_role && client.is_none() {
                continue;
            }
            sqlx::query("INSERT INTO roles (id, realm, client_id, name) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING")
                .bind(Uuid::new_v4()).bind(realm).bind(&client).bind(&name).execute(&mut *tx).await?;
            crate::store::grant_roles(&mut tx, realm, id, &[(client.as_deref(), name.as_str())])
                .await?;
        }
        crate::store::grant_roles(&mut tx, realm, id, &[(None, "user")]).await?;
        let links: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT identity_provider, federated_user_id, federated_username FROM federated_identity WHERE user_id = $1")
            .bind(&u.id).fetch_all(&kc).await?;
        for (provider, sub, name) in links {
            sqlx::query("INSERT INTO federated_identities (user_id, realm, provider, provider_user_id, provider_username)
                         VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING")
                .bind(id).bind(realm).bind(provider).bind(sub).bind(name.unwrap_or_default()).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        imported += 1;
    }
    tracing::info!("Keycloak import into realm {realm}: {imported} imported, {skipped} skipped");
    println!("imported={imported} skipped={skipped}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keycloak_password_formats() {
        let salt = STANDARD.encode(b"0123456789abcdef");
        let hash = STANDARD.encode([7u8; 32]);
        let secret = format!(r#"{{"value":"{hash}","salt":"{salt}","additionalParameters":{{}}}}"#);
        let pb = password_phc(
            &secret,
            r#"{"hashIterations":27500,"algorithm":"pbkdf2-sha256"}"#,
        )
        .unwrap();
        assert!(pb.starts_with("$pbkdf2-sha256$i=27500$"));
        let ar = password_phc(&secret, r#"{"hashIterations":5,"algorithm":"argon2","additionalParameters":
            {"hashLength":["32"],"memory":["7168"],"type":["id"],"version":["1.3"],"parallelism":["1"]}}"#).unwrap();
        assert!(ar.starts_with("$argon2id$v=19$m=7168,t=5,p=1$") && !ar.ends_with('='));
        assert!(argon2::PasswordHash::new(&ar).is_ok());
    }
}
