//! Realms, scopes and Lokoon IAM's own clients, upserted on every start: the account portal, the
//! admin console and the IAM services. Products (Places, Events, ...) are not built in: a developer
//! registers them with an admin account (Admin API / admin console). Every app signs in with its own
//! form; there are no redirects. Browser origins come from AUTH_LOKOON_<CLIENT>_ORIGINS (JSON, comma
//! or '##' list), confidential-client secrets from AUTH_CLIENT_*_SECRET.

use anyhow::{bail, Result};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::config::Config;
use crate::crypto::{hash_password, sha256_hex};
use crate::store::grant_roles;

/// Lokoon IAM's own APIs. A registered product names its APIs in its client's `audiences`
/// attribute instead (claims::audiences).
pub const AUDIENCE_SCOPES: &[(&str, &str)] = &[
    ("aud-users", "lokoon-user-service"),
    ("aud-iam", "lokoon-iam-management-api"),
];
/// Claim-mapper scopes: they shape the token but aren't listed in its `scope` claim.
pub fn is_hidden_scope(s: &str) -> bool {
    matches!(
        s,
        "basic" | "web-origins" | "lokoon-roles" | "lokoon-identity"
    ) || AUDIENCE_SCOPES.iter().any(|(a, _)| *a == s)
}

pub const BASE: &[&str] = &[
    "basic",
    "profile",
    "email",
    "web-origins",
    "lokoon-roles",
    "lokoon-identity",
];
pub const MASTER: &str = "master";
pub const PLATFORM_ADMIN_CLIENT: &str = "lokoon-platform-admin";
pub const REALM_MGMT: &str = "realm-management";
/// Admin-API permissions (the IdP's realm-management client roles).
pub const REALM_MGMT_ROLES: &[&str] = &[
    "realm-admin",
    "view-realm",
    "manage-realm",
    "view-users",
    "query-users",
    "manage-users",
    "query-groups",
    "view-clients",
    "query-clients",
    "manage-clients",
    "view-events",
];
const IAM_API_ADMIN_ROLES: &[&str] = &[
    "view-realm",
    "manage-realm",
    "view-users",
    "query-users",
    "manage-users",
    "query-groups",
    "view-clients",
    "query-clients",
    "manage-clients",
    "view-events",
];
const REALM_ROLES: &[&str] = &[
    "mfa_required",
    "super_admin",
    "platform_admin",
    "security_admin",
    "iam_admin",
    "support_admin",
    "auditor",
    "developer",
    "user",
];
pub const DEFAULT_USER_ROLES: &[&str] = &["user"];
/// Dev browser origins: the app's localhost port, the Compose gateway, and its *.lokoon.local host.
fn dev_origins(port: u16, host: &str) -> Vec<String> {
    vec![
        format!("http://localhost:{port}"),
        "http://localhost:8080".into(),
        format!("https://{host}.lokoon.local"),
    ]
}

struct Spec {
    id: &'static str,
    env: &'static str,
    public: bool,
    sa: bool,
    secret_env: Option<&'static str>,
    scopes: Vec<&'static str>,
    optional: Vec<&'static str>,
    /// Some: an app users sign in to (its own form); the dev browser origins. None: a service.
    origins: Option<Vec<String>>,
}

fn with_base(extra: &[&'static str]) -> Vec<&'static str> {
    BASE.iter().chain(extra).copied().collect()
}

fn specs() -> Vec<Spec> {
    let browser = |id: &'static str,
                   env: &'static str,
                   public: bool,
                   secret_env: Option<&'static str>,
                   scopes: Vec<&'static str>,
                   optional: Vec<&'static str>,
                   origins: Vec<String>| Spec {
        id,
        env,
        public,
        sa: false,
        secret_env,
        scopes,
        optional: optional.into_iter().chain(["phone"]).collect(),
        origins: Some(origins),
    };
    let service = |id: &'static str, secret: &'static str, scopes: &[&'static str]| Spec {
        id,
        env: "",
        public: false,
        sa: true,
        secret_env: Some(secret),
        scopes: ["basic", "lokoon-roles", "lokoon-identity"]
            .iter()
            .chain(scopes)
            .copied()
            .collect(),
        optional: vec![],
        origins: None,
    };
    vec![
        browser(
            "lokoon-admin-web",
            "ADMIN_WEB",
            false,
            Some("AUTH_CLIENT_ADMIN_WEB_SECRET"),
            with_base(&[
                "aud-users",
                "aud-iam",
                "iam:read",
                "iam:write",
                "users:read",
                "users:write",
            ]),
            vec![],
            dev_origins(3102, "admin"),
        ),
        browser(
            "lokoon-account-portal",
            "ACCOUNT_PORTAL",
            true,
            None,
            with_base(&["aud-users", "aud-iam", "users:read", "users:write"]),
            vec![],
            dev_origins(3101, "account"),
        ),
        service(
            "lokoon-user-service",
            "AUTH_CLIENT_USER_SERVICE_SECRET",
            &["aud-users", "users:read", "users:write"],
        ),
        service(
            "lokoon-iam-management-api",
            "AUTH_CLIENT_IAM_MGMT_API_SECRET",
            &[
                "aud-iam",
                "aud-users",
                "iam:read",
                "iam:write",
                "users:read",
            ],
        ),
    ]
}

pub fn parse_url_list(raw: &str) -> Vec<String> {
    let raw = raw.trim();
    if raw.starts_with('[') {
        if let Ok(list) = serde_json::from_str::<Vec<String>>(raw) {
            return list
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    raw.replace("##", ",")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// AUTH_LOKOON_<env>_ORIGINS (or the older _WEB_ORIGINS name), else the dev defaults.
fn env_origins(env: &str, default: &[String]) -> Vec<String> {
    for name in ["ORIGINS", "WEB_ORIGINS"] {
        if let Ok(v) = std::env::var(format!("AUTH_LOKOON_{env}_{name}")) {
            if !v.trim().is_empty() {
                return parse_url_list(&v);
            }
        }
    }
    default.to_vec()
}

/// Production refuses dev-only client URLs (localhost / *.lokoon.local) — same rule as before.
fn check_prod_urls(cfg: &Config, client: &str, urls: &[String]) -> Result<()> {
    if cfg.is_production() {
        if let Some(bad) = urls
            .iter()
            .find(|u| u.contains("localhost") || u.contains(".lokoon.local"))
        {
            bail!("{client}: dev URL {bad} not allowed in production (set AUTH_LOKOON_*_ORIGINS)");
        }
    }
    Ok(())
}

/// Client settings this version no longer reads: redirect URLs, and products that are now
/// registered in the admin console instead of being built in.
fn warn_unused_settings(specs: &[Spec]) {
    let used = |name: &str| {
        specs.iter().any(|s| {
            (!s.env.is_empty() && name.starts_with(&format!("AUTH_LOKOON_{}_", s.env)))
                || s.secret_env == Some(name)
        })
    };
    for (name, _) in std::env::vars() {
        let client_setting = name.starts_with("AUTH_LOKOON_")
            || (name.starts_with("AUTH_CLIENT_") && name.ends_with("_SECRET"));
        let redirect = name.contains("REDIRECT_URIS") || name.contains("POST_LOGOUT_URIS");
        if client_setting && (redirect || !used(&name)) {
            tracing::warn!(
                "{name} is ignored: apps sign in with their own forms (no redirects) and products are registered in the admin console"
            );
        }
    }
}

pub struct ClientUpsert<'a> {
    pub realm: &'a str,
    pub client_id: &'a str,
    pub secret_hash: Option<String>,
    pub public: bool,
    pub standard_flow: bool,
    pub service_accounts: bool,
    pub origins: Vec<String>,
    pub scopes: Vec<String>,
    pub optional: Vec<String>,
}

pub async fn upsert_managed_client(conn: &mut PgConnection, c: ClientUpsert<'_>) -> Result<()> {
    sqlx::query(
        "INSERT INTO clients (id, realm, client_id, name, secret_hash, public, standard_flow, service_accounts,
            web_origins, default_scopes, optional_scopes, managed)
         VALUES ($1,$2,$3,$3,$4,$5,$6,$7,$8,$9,$10,TRUE)
         ON CONFLICT (realm, client_id) DO UPDATE SET secret_hash = EXCLUDED.secret_hash,
            public = EXCLUDED.public, standard_flow = EXCLUDED.standard_flow,
            service_accounts = EXCLUDED.service_accounts, web_origins = EXCLUDED.web_origins,
            default_scopes = EXCLUDED.default_scopes, optional_scopes = EXCLUDED.optional_scopes,
            managed = TRUE",
    )
    .bind(Uuid::new_v4()).bind(c.realm).bind(c.client_id).bind(c.secret_hash).bind(c.public)
    .bind(c.standard_flow).bind(c.service_accounts).bind(c.origins)
    .bind(c.scopes).bind(c.optional)
    .execute(&mut *conn)
    .await?;
    if c.service_accounts {
        ensure_service_account(conn, c.realm, c.client_id).await?;
    }
    Ok(())
}

pub async fn ensure_service_account(
    conn: &mut PgConnection,
    realm: &str,
    client_id: &str,
) -> Result<Uuid> {
    sqlx::query(
        "INSERT INTO users (id, realm, username, service_account_client_id) VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(realm)
    .bind(format!("service-account-{client_id}"))
    .bind(client_id)
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query_scalar(
        "SELECT id FROM users WHERE realm = $1 AND service_account_client_id = $2",
    )
    .bind(realm)
    .bind(client_id)
    .fetch_one(&mut *conn)
    .await?)
}

async fn ensure_role(
    conn: &mut PgConnection,
    realm: &str,
    client: Option<&str>,
    name: &str,
) -> Result<()> {
    sqlx::query("INSERT INTO roles (id, realm, client_id, name) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING")
        .bind(Uuid::new_v4()).bind(realm).bind(client).bind(name)
        .execute(conn).await?;
    Ok(())
}

/// What every realm gets: admin-permission roles, the realm-management client, default role.
pub async fn ensure_realm(
    conn: &mut PgConnection,
    name: &str,
    display: &str,
    registration: bool,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO realms (name, display_name, registration_allowed) VALUES ($1, $2, $3)
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(name)
    .bind(display)
    .bind(registration)
    .execute(&mut *conn)
    .await?;
    for r in REALM_MGMT_ROLES {
        ensure_role(conn, name, Some(REALM_MGMT), r).await?;
    }
    for r in DEFAULT_USER_ROLES {
        ensure_role(conn, name, None, r).await?;
    }
    // Holds the admin-permission roles, like the IdP's; no flows and no secret, so it can't log in.
    upsert_managed_client(
        conn,
        ClientUpsert {
            realm: name,
            client_id: REALM_MGMT,
            secret_hash: None,
            public: false,
            standard_flow: false,
            service_accounts: false,
            origins: vec![],
            scopes: vec![],
            optional: vec![],
        },
    )
    .await
}

/// Idempotent seed. Runs inside the caller's transaction.
pub async fn seed(conn: &mut PgConnection, cfg: &Config) -> Result<()> {
    // master: only the platform-admin service account (cross-realm admin, realm creation).
    ensure_realm(conn, MASTER, "Master", false).await?;
    ensure_role(conn, MASTER, None, "admin").await?;
    match &cfg.platform_admin_secret {
        Some(secret) => {
            upsert_managed_client(
                conn,
                ClientUpsert {
                    realm: MASTER,
                    client_id: PLATFORM_ADMIN_CLIENT,
                    secret_hash: Some(sha256_hex(secret)),
                    public: false,
                    standard_flow: false,
                    service_accounts: true,
                    origins: vec![],
                    scopes: vec!["basic".into(), "lokoon-roles".into()],
                    optional: vec![],
                },
            )
            .await?;
            let sa = ensure_service_account(conn, MASTER, PLATFORM_ADMIN_CLIENT).await?;
            grant_roles(conn, MASTER, sa, &[(None, "admin")]).await?;
        }
        None => {
            sqlx::query("UPDATE clients SET enabled = FALSE WHERE realm = $1 AND client_id = $2")
                .bind(MASTER)
                .bind(PLATFORM_ADMIN_CLIENT)
                .execute(&mut *conn)
                .await?;
        }
    }

    let realm = cfg.realm.as_str();
    ensure_realm(conn, realm, "Lokoon", true).await?;
    for r in REALM_ROLES {
        ensure_role(conn, realm, None, r).await?;
    }

    for s in specs() {
        let secret_hash = match s.secret_env {
            None => None,
            Some(name) => {
                let secret = match std::env::var(name) {
                    Ok(v) if !v.is_empty() => v,
                    _ if cfg.is_production() => bail!("{name} is required in production"),
                    // AUTH_CLIENT_ADMIN_WEB_SECRET -> dev_admin_web_secret_change_me (old dev defaults)
                    _ => format!(
                        "dev_{}_secret_change_me",
                        name["AUTH_CLIENT_".len()..name.len() - "_SECRET".len()].to_lowercase()
                    ),
                };
                if cfg.is_production() && crate::config::is_placeholder(&secret) {
                    bail!("{name} is a dev placeholder");
                }
                Some(sha256_hex(&secret))
            }
        };
        let origins = match &s.origins {
            Some(dev) => env_origins(s.env, dev),
            None => vec![],
        };
        check_prod_urls(cfg, s.id, &origins)?;
        let strs = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        upsert_managed_client(
            conn,
            ClientUpsert {
                realm,
                client_id: s.id,
                secret_hash,
                public: s.public,
                standard_flow: s.origins.is_some(),
                service_accounts: s.sa,
                origins,
                scopes: strs(&s.scopes),
                optional: strs(&s.optional),
            },
        )
        .await?;
    }
    warn_unused_settings(&specs());
    // Least privilege: the IAM API's service account may administer this realm only.
    let sa = ensure_service_account(conn, realm, "lokoon-iam-management-api").await?;
    let roles: Vec<(Option<&str>, &str)> = IAM_API_ADMIN_ROLES
        .iter()
        .map(|r| (Some(REALM_MGMT), *r))
        .collect();
    grant_roles(conn, realm, sa, &roles).await?;

    if !cfg.bootstrap_admin_email.is_empty() && !cfg.bootstrap_admin_password.is_empty() {
        let id = Uuid::new_v4();
        let created = sqlx::query(
            "INSERT INTO users (id, realm, username, email, email_verified, password_hash, password_changed_at)
             VALUES ($1, $2, $3, $3, TRUE, $4, now()) ON CONFLICT DO NOTHING",
        )
        .bind(id).bind(realm).bind(&cfg.bootstrap_admin_email)
        .bind(hash_password(&cfg.bootstrap_admin_password))
        .execute(&mut *conn).await?;
        if created.rows_affected() == 1 {
            grant_roles(
                conn,
                realm,
                id,
                &[
                    (None, "super_admin"),
                    (None, "user"),
                    (Some(REALM_MGMT), "realm-admin"),
                ],
            )
            .await?;
        }
    }
    // Old single-use tokens are useless once expired.
    sqlx::query("DELETE FROM used_action_tokens WHERE expires_at < now()")
        .execute(&mut *conn)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_lists() {
        assert_eq!(parse_url_list(r#"["a", " b "]"#), vec!["a", "b"]);
        assert_eq!(parse_url_list("a, b##c"), vec!["a", "b", "c"]);
        assert!(parse_url_list("  ").is_empty());
    }

    #[test]
    fn dev_secret_names_match_old_defaults() {
        let name = "AUTH_CLIENT_IAM_MGMT_API_SECRET";
        assert_eq!(
            format!(
                "dev_{}_secret_change_me",
                name["AUTH_CLIENT_".len()..name.len() - "_SECRET".len()].to_lowercase()
            ),
            "dev_iam_mgmt_api_secret_change_me"
        );
    }
}
