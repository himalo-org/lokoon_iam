//! Scope resolution and Keycloak-compatible claim building.

use std::collections::BTreeMap;

use anyhow::Result;
use chrono::Utc;
use serde_json::{json, Map, Value};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::catalog::{is_hidden_scope, AUDIENCE_SCOPES};
use crate::crypto::new_token;
use crate::store::{Client, Session, User};

pub const MFA_METHODS: &[&str] = &["otp", "hwk", "mfa"];

pub fn is_mfa(amr: &[String]) -> bool {
    amr.iter().any(|m| MFA_METHODS.contains(&m.as_str()))
}

/// Client default scopes + requested optional scopes; unknown requested scopes are dropped.
pub fn grant_scopes(client: &Client, requested: &str) -> Vec<String> {
    let req: Vec<&str> = requested.split_whitespace().collect();
    let mut out = Vec::new();
    if req.contains(&"openid") {
        out.push("openid".to_string());
    }
    out.extend(client.default_scopes.iter().cloned());
    out.extend(
        client
            .optional_scopes
            .iter()
            .filter(|s| req.contains(&s.as_str()))
            .cloned(),
    );
    out
}

pub fn scope_claim(scopes: &[String]) -> String {
    scopes
        .iter()
        .filter(|s| !is_hidden_scope(s))
        .cloned()
        .collect::<Vec<_>>()
        .join(" ")
}

pub async fn user_roles(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<(Vec<String>, BTreeMap<String, Vec<String>>)> {
    let mut realm = Vec::new();
    let mut by_client: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (client, name) in crate::store::user_roles(conn, user_id).await? {
        match client {
            None => realm.push(name),
            Some(c) => by_client.entry(c).or_default().push(name),
        }
    }
    Ok((realm, by_client))
}

/// Claims shared by access tokens, ID tokens and userinfo, gated by scope like Keycloak.
pub async fn user_claims(
    conn: &mut PgConnection,
    user: &User,
    scopes: &[String],
    client: &Client,
) -> Result<Map<String, Value>> {
    let has = |s: &str| scopes.iter().any(|x| x == s);
    let mut c = Map::new();
    c.insert("sub".into(), json!(user.id.to_string()));
    if has("profile") || user.service_account_client_id.is_some() {
        c.insert("preferred_username".into(), json!(user.username));
        let name = format!("{} {}", user.first_name, user.last_name)
            .trim()
            .to_string();
        if !name.is_empty() {
            c.insert("name".into(), json!(name));
        }
        if !user.first_name.is_empty() {
            c.insert("given_name".into(), json!(user.first_name));
        }
        if !user.last_name.is_empty() {
            c.insert("family_name".into(), json!(user.last_name));
        }
    }
    if let (true, Some(email)) = (has("email"), &user.email) {
        c.insert("email".into(), json!(email));
        c.insert("email_verified".into(), json!(user.email_verified));
    }
    if has("lokoon-roles") {
        let (realm, by_client) = user_roles(conn, user.id).await?;
        c.insert("realm_access".into(), json!({ "roles": realm }));
        if !by_client.is_empty() {
            let ra: Map<String, Value> = by_client
                .into_iter()
                .map(|(k, v)| (k, json!({ "roles": v })))
                .collect();
            c.insert("resource_access".into(), Value::Object(ra));
        }
    }
    if has("lokoon-identity") {
        // Single-valued like the old Keycloak mappers; org_roles stays a list.
        for key in ["global_user_id", "org_id"] {
            if let Some(v) = user.attr(key) {
                c.insert(key.into(), v.clone());
            }
        }
        if let Some(v) = user.attributes.get("org_roles").filter(|v| !v.is_null()) {
            c.insert("org_roles".into(), v.clone());
        }
    }
    if has("web-origins") && !client.web_origins.is_empty() {
        c.insert("allowed-origins".into(), json!(client.web_origins));
    }
    if let Some(cid) = &user.service_account_client_id {
        c.insert("client_id".into(), json!(cid));
    }
    Ok(c)
}

pub struct AccessParams<'a> {
    pub issuer: &'a str,
    pub ttl: i64,
    pub user: &'a User,
    pub client: &'a Client,
    pub scopes: &'a [String],
    pub session: Option<&'a Session>,
}

pub async fn access_claims(
    conn: &mut PgConnection,
    p: AccessParams<'_>,
) -> Result<Map<String, Value>> {
    let now = Utc::now().timestamp();
    let mut c = user_claims(conn, p.user, p.scopes, p.client).await?;
    let mut aud: Vec<&str> = AUDIENCE_SCOPES
        .iter()
        .filter(|(s, _)| p.scopes.iter().any(|x| x == s))
        .map(|(_, a)| *a)
        .collect();
    aud.sort_unstable();
    aud.dedup();
    c.insert("iss".into(), json!(p.issuer));
    c.insert("iat".into(), json!(now));
    c.insert("exp".into(), json!(now + p.ttl));
    c.insert("jti".into(), json!(new_token()));
    c.insert("typ".into(), json!("Bearer"));
    c.insert("azp".into(), json!(p.client.client_id));
    c.insert("scope".into(), json!(scope_claim(p.scopes)));
    if !aud.is_empty() {
        c.insert("aud".into(), json!(aud));
    }
    if let Some(s) = p.session {
        let mfa = is_mfa(&s.amr);
        c.insert("sid".into(), json!(s.id.to_string()));
        c.insert("auth_time".into(), json!(s.auth_time.timestamp()));
        if let Some(t) = s.mfa_time {
            c.insert("mfa_at".into(), json!(t.timestamp()));
        }
        c.insert("amr".into(), json!(s.amr));
        c.insert("acr".into(), json!(if mfa { "2" } else { "1" }));
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> Client {
        Client {
            id: Uuid::nil(),
            realm: "r".into(),
            client_id: "c".into(),
            name: String::new(),
            description: String::new(),
            attributes: json!({}),
            managed: false,
            secret_hash: None,
            public: true,
            standard_flow: true,
            service_accounts: false,
            redirect_uris: vec![],
            web_origins: vec![],
            post_logout_uris: vec![],
            default_scopes: vec!["basic".into(), "profile".into()],
            optional_scopes: vec!["offline_access".into()],
            enabled: true,
        }
    }

    #[test]
    fn scopes_granted_and_hidden() {
        let s = grant_scopes(&client(), "openid offline_access made-up");
        assert_eq!(s, vec!["openid", "basic", "profile", "offline_access"]);
        assert_eq!(scope_claim(&s), "openid profile offline_access");
    }
}
