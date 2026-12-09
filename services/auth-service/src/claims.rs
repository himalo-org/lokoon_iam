//! Scope resolution and OIDC claim building.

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

/// Claims shared by access tokens, ID tokens and userinfo, gated by scope like auth-service.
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
    if let (true, true, Some(phone)) = (has("phone"), user.phone_verified, &user.phone_number) {
        c.insert("phone_number".into(), json!(phone));
        c.insert("phone_number_verified".into(), json!(true));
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
        // Single-valued like the old auth-service mappers; org_roles stays a list.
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
    map_claims(&mut c, user, client);
    Ok(c)
}

/// Claims a client mapper may never set: identity, authorization and token-binding claims.
const RESERVED: &[&str] = &[
    "sub",
    "iss",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "typ",
    "azp",
    "scope",
    "sid",
    "auth_time",
    "acr",
    "amr",
    "mfa_at",
    "nonce",
    "at_hash",
    "realm_access",
    "resource_access",
    "client_id",
    "email",
    "email_verified",
    "phone_number",
    "phone_number_verified",
    "preferred_username",
    "global_user_id",
    "org_id",
    "org_roles",
];

/// Per-client custom claims from client attributes (set via the Admin API):
/// `"claim.<name>": "attr:<user attribute>"` (single value; `attrs:` keeps the list) or
/// `"claim.<name>": "static:<value>"`. Missing attributes are skipped.
fn map_claims(c: &mut Map<String, Value>, user: &User, client: &Client) {
    let Some(attrs) = client.attributes.as_object() else {
        return;
    };
    for (k, v) in attrs {
        let Some(name) = k.strip_prefix("claim.").filter(|n| !n.is_empty()) else {
            continue;
        };
        if RESERVED.contains(&name) {
            continue;
        }
        // Admin API attributes may arrive as ["value"] lists.
        let spec = match v {
            Value::Array(a) => a.first().and_then(Value::as_str),
            v => v.as_str(),
        }
        .unwrap_or("");
        let value = if let Some(a) = spec.strip_prefix("attr:") {
            user.attr(a).cloned()
        } else if let Some(a) = spec.strip_prefix("attrs:") {
            user.attributes.get(a).filter(|v| !v.is_null()).cloned()
        } else {
            spec.strip_prefix("static:").map(|s| json!(s))
        };
        if let Some(value) = value {
            c.insert(name.into(), value);
        }
    }
}

/// `access.token.lifespan` client attribute (seconds, 60..=86400), else the realm default.
pub fn access_ttl(client: &Client, default: i64) -> i64 {
    let v = &client.attributes["access.token.lifespan"];
    let v = match v {
        Value::Array(a) => a.first().unwrap_or(&Value::Null),
        v => v,
    };
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .filter(|t| (60..=86_400).contains(t))
        .unwrap_or(default)
}

/// The APIs a registered app's tokens are for: its `audiences` attribute (client ids), set by an
/// admin. A JSON list, or one string separated by spaces, commas or `##`.
pub fn audiences(client: &Client) -> Vec<String> {
    match &client.attributes["audiences"] {
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .flat_map(|s| crate::catalog::parse_url_list(&s.replace(' ', ",")))
            .collect(),
        Value::String(s) => crate::catalog::parse_url_list(&s.replace(' ', ",")),
        _ => vec![],
    }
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
    let mut aud: Vec<String> = AUDIENCE_SCOPES
        .iter()
        .filter(|(s, _)| p.scopes.iter().any(|x| x == s))
        .map(|(_, a)| a.to_string())
        .chain(audiences(p.client))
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
            web_origins: vec![],
            default_scopes: vec!["basic".into(), "profile".into()],
            optional_scopes: vec!["offline_access".into()],
            enabled: true,
        }
    }

    #[test]
    fn claim_mappers_and_ttl() {
        let mut cl = client();
        cl.attributes = json!({
            "claim.tenant": "attr:tenant", "claim.plan": ["static:pro"], "claim.sub": "static:x",
            "claim.teams": "attrs:teams", "claim.none": "attr:missing", "access.token.lifespan": "900",
        });
        let user = User {
            id: Uuid::nil(),
            realm: "r".into(),
            username: "u".into(),
            email: None,
            email_verified: false,
            first_name: String::new(),
            last_name: String::new(),
            password_hash: None,
            password_changed_at: None,
            enabled: true,
            attributes: json!({ "tenant": ["acme"], "teams": ["a", "b"] }),
            required_actions: vec![],
            service_account_client_id: None,
            locked_until: None,
            phone_number: None,
            phone_verified: false,
            created_at: chrono::Utc::now(),
        };
        let mut c = Map::new();
        c.insert("sub".into(), json!("real"));
        map_claims(&mut c, &user, &cl);
        assert_eq!(c["tenant"], "acme");
        assert_eq!(c["plan"], "pro");
        assert_eq!(c["teams"], json!(["a", "b"]));
        assert_eq!(c["sub"], "real", "reserved claims can't be overridden");
        assert!(!c.contains_key("none"));
        assert_eq!(access_ttl(&cl, 300), 900);
        cl.attributes = json!({ "access.token.lifespan": 5 });
        assert_eq!(access_ttl(&cl, 300), 300, "out of range falls back");
    }

    #[test]
    fn audiences_attribute() {
        let mut cl = client();
        assert!(audiences(&cl).is_empty());
        // The admin API stores attributes as lists; one value may hold several, any separator.
        cl.attributes = json!({ "audiences": ["places-api events-api", "x##y,z"] });
        assert_eq!(
            audiences(&cl),
            vec!["places-api", "events-api", "x", "y", "z"]
        );
        cl.attributes = json!({ "audiences": "solo" });
        assert_eq!(audiences(&cl), vec!["solo"]);
    }

    #[test]
    fn scopes_granted_and_hidden() {
        let s = grant_scopes(&client(), "openid offline_access made-up");
        assert_eq!(s, vec!["openid", "basic", "profile", "offline_access"]);
        assert_eq!(scope_claim(&s), "openid profile offline_access");
    }
}
