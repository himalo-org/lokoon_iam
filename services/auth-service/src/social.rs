//! Social sign-in from the app's own page (ADR 0007): Google, Apple, Microsoft or GitHub opens its
//! own popup or native sheet and hands the app a token; the app sends it on the social grant. The
//! app's page never navigates away.
//!
//! 1. `POST /realms/{realm}/login-actions/social` -> `{nonce, social_state}`. The app gives `nonce`
//!    to the provider (GitHub: as `state`).
//! 2. `grant_type=urn:lokoon:params:oauth:grant-type:social` with `provider`, `social_state` and
//!    `id_token` (Google, Apple, Microsoft) or `code` + `redirect_uri` (GitHub's popup).
//!    GitHub's code isn't bound to the nonce here: the app must check that the callback's `state`
//!    is the one it sent before posting the code (the TypeScript SDK does), or a planted code
//!    signs the user in to someone else's account.
//!
//! The ID token's signature (the provider's JWKS), audience (our client ids), issuer and nonce are
//! checked; `social_state` works once. A known identity signs in its account; a new one with a
//! verified email links the account that has that email, or creates one. Then the password
//! grant's checks run (MFA, required actions), so a provider never skips a second factor.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Context, Result};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::crypto;
use crate::oidc::{not_found, oauth_error, p, AppState, Params, St, R};
use crate::store::{self, Realm, User};

pub const SOCIAL_GRANT: &str = "urn:lokoon:params:oauth:grant-type:social";
const STATE_TTL: i64 = 600;
/// Personal Microsoft accounts: their email addresses are verified by Microsoft.
const MS_CONSUMER_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

/// A provider that answers with an OpenID Connect ID token.
#[derive(Clone, Debug)]
pub struct Oidc {
    /// Our app ids at the provider (web, iOS, Android...): the token's `aud` must be one of them.
    pub client_ids: Vec<String>,
    pub jwks_url: String,
    /// Empty: Microsoft's per-tenant issuer (`https://login.microsoftonline.com/{tid}/v2.0`).
    pub issuer: String,
}

#[derive(Clone, Debug)]
pub struct GitHub {
    pub client_id: String,
    pub client_secret: String,
    pub oauth_url: String,
    pub api_url: String,
}

#[derive(Clone, Debug, Default)]
pub struct Providers {
    pub google: Option<Oidc>,
    pub apple: Option<Oidc>,
    pub microsoft: Option<Oidc>,
    pub github: Option<GitHub>,
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default().trim().to_string()
}

fn list(name: &str) -> Vec<String> {
    env(name)
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// `SOCIAL_<P>_CLIENT_IDS` turns a provider on. The `_JWKS_URL` / `_ISSUER` / GitHub `_URL`
/// overrides exist for tests and are refused in production: a wrong one lets anyone sign in.
pub fn from_env(production: bool) -> Result<Providers> {
    let overridden = |name: &str| -> Result<Option<String>> {
        let v = env(name);
        if v.is_empty() {
            return Ok(None);
        }
        if production {
            bail!("{name} is for tests only and not allowed in production");
        }
        Ok(Some(v))
    };
    let oidc = |p: &str, jwks: &str, issuer: &str| -> Result<Option<Oidc>> {
        let client_ids = list(&format!("SOCIAL_{p}_CLIENT_IDS"));
        let jwks_url = overridden(&format!("SOCIAL_{p}_JWKS_URL"))?.unwrap_or(jwks.into());
        let issuer = overridden(&format!("SOCIAL_{p}_ISSUER"))?.unwrap_or(issuer.into());
        Ok((!client_ids.is_empty()).then_some(Oidc {
            client_ids,
            jwks_url,
            issuer,
        }))
    };
    let github = match env("SOCIAL_GITHUB_CLIENT_ID") {
        id if id.is_empty() => None,
        client_id => {
            let client_secret = env("SOCIAL_GITHUB_CLIENT_SECRET");
            if client_secret.is_empty() {
                bail!("SOCIAL_GITHUB_CLIENT_SECRET is required with SOCIAL_GITHUB_CLIENT_ID");
            }
            Some(GitHub {
                client_id,
                client_secret,
                oauth_url: overridden("SOCIAL_GITHUB_OAUTH_URL")?
                    .unwrap_or("https://github.com".into()),
                api_url: overridden("SOCIAL_GITHUB_API_URL")?
                    .unwrap_or("https://api.github.com".into()),
            })
        }
    };
    Ok(Providers {
        google: oidc(
            "GOOGLE",
            "https://www.googleapis.com/oauth2/v3/certs",
            "https://accounts.google.com",
        )?,
        apple: oidc(
            "APPLE",
            "https://appleid.apple.com/auth/keys",
            "https://appleid.apple.com",
        )?,
        microsoft: oidc(
            "MICROSOFT",
            "https://login.microsoftonline.com/common/discovery/v2.0/keys",
            "",
        )?,
        github,
    })
}

impl Providers {
    fn oidc(&self, provider: &str) -> Option<&Oidc> {
        match provider {
            "google" => self.google.as_ref(),
            "apple" => self.apple.as_ref(),
            "microsoft" => self.microsoft.as_ref(),
            _ => None,
        }
    }

    /// What the apps need to show the buttons: provider -> our (first) client id there.
    pub fn public(&self) -> Value {
        let mut out = serde_json::Map::new();
        for (name, o) in [
            ("google", &self.google),
            ("apple", &self.apple),
            ("microsoft", &self.microsoft),
        ] {
            if let Some(o) = o {
                out.insert(name.into(), json!(o.client_ids[0]));
            }
        }
        if let Some(g) = &self.github {
            out.insert("github".into(), json!(g.client_id));
        }
        Value::Object(out)
    }
}

/// Who the provider says signed in.
#[derive(Debug, PartialEq)]
pub struct Identity {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub first_name: String,
    pub last_name: String,
}

// ---------- ID tokens ----------

type Cache = HashMap<String, (i64, JwkSet)>;
static JWKS: Mutex<Option<Cache>> = Mutex::new(None);

/// The provider's signing key `kid`: cached for an hour, refetched (at most once a minute) when a
/// new key shows up, since providers rotate them.
async fn signing_key(st: &AppState, url: &str, kid: &str) -> Result<Option<DecodingKey>> {
    let now = chrono::Utc::now().timestamp();
    let find = |set: &JwkSet| set.find(kid).and_then(|k| DecodingKey::from_jwk(k).ok());
    {
        let cache = JWKS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, set)) = cache.as_ref().and_then(|c| c.get(url)) {
            let key = find(set);
            if (key.is_some() && now - at < 3600) || (key.is_none() && now - at < 60) {
                return Ok(key);
            }
        }
    }
    let set: JwkSet = st
        .http
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await
        .context("provider JWKS")?;
    let key = find(&set);
    JWKS.lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(url.to_string(), (now, set));
    Ok(key)
}

fn truthy(v: &Value) -> bool {
    v == &json!(true) || v == &json!("true") || v == &json!(1) || v == &json!("1")
}

/// The checks after the signature: issuer, nonce, and what the token says about the person.
fn identity_from_claims(provider: &str, o: &Oidc, c: &Value, nonce: &str) -> Result<Identity> {
    let iss = c["iss"].as_str().unwrap_or("");
    let s = |k: &str| c[k].as_str().unwrap_or("").to_string();
    let issuer_ok = match (provider, o.issuer.as_str()) {
        ("microsoft", "") => {
            !s("tid").is_empty()
                && iss == format!("https://login.microsoftonline.com/{}/v2.0", s("tid"))
        }
        // Google's tokens use both forms.
        ("google", "https://accounts.google.com") => {
            iss == "https://accounts.google.com" || iss == "accounts.google.com"
        }
        (_, expected) => iss == expected,
    };
    if !issuer_ok {
        bail!("wrong issuer {iss}");
    }
    // Apple's native sheet puts the nonce's SHA-256 in the token; the web flows put it as is.
    let got = s("nonce");
    if nonce.is_empty() || (got != nonce && got != crypto::sha256_hex(nonce)) {
        bail!("nonce mismatch");
    }
    if s("sub").is_empty() {
        bail!("no sub");
    }
    let email = c["email"]
        .as_str()
        .map(|e| e.trim().to_lowercase())
        .filter(|e| e.contains('@'));
    let email_verified = email.is_some()
        && match provider {
            // Microsoft's `email` is whatever the tenant admin typed, except for personal accounts,
            // or where Microsoft says the domain owner verified it (optional claim xms_edov).
            "microsoft" => s("tid") == MS_CONSUMER_TENANT || truthy(&c["xms_edov"]),
            _ => truthy(&c["email_verified"]),
        };
    let (mut first, mut last) = (s("given_name"), s("family_name"));
    if first.is_empty() && last.is_empty() {
        let name = s("name");
        let (f, l) = name.split_once(' ').unwrap_or((&name, ""));
        (first, last) = (f.to_string(), l.to_string());
    }
    Ok(Identity {
        sub: s("sub"),
        email,
        email_verified,
        first_name: first,
        last_name: last,
    })
}

async fn verify_id_token(
    st: &AppState,
    provider: &str,
    o: &Oidc,
    token: &str,
    nonce: &str,
) -> Result<Identity> {
    let header = jsonwebtoken::decode_header(token)?;
    if header.alg != Algorithm::RS256 {
        bail!("unexpected alg {:?}", header.alg);
    }
    let kid = header.kid.context("no kid")?;
    let key = signing_key(st, &o.jwks_url, &kid)
        .await?
        .ok_or_else(|| anyhow!("unknown signing key"))?;
    let mut v = Validation::new(Algorithm::RS256);
    v.set_audience(&o.client_ids);
    v.set_required_spec_claims(&["exp", "aud", "iss", "sub"]);
    v.leeway = 60;
    let claims = jsonwebtoken::decode::<Value>(token, &key, &v)?.claims;
    identity_from_claims(provider, o, &claims, nonce)
}

// ---------- GitHub ----------

/// GitHub's popup came back with `code`: trade it (with our secret) for the user and their verified
/// primary email. GitHub checks that `redirect_uri` is the callback registered for our app.
async fn github_identity(
    st: &AppState,
    g: &GitHub,
    code: &str,
    redirect_uri: &str,
) -> Result<Identity> {
    let tok: Value = st
        .http
        .post(format!("{}/login/oauth/access_token", g.oauth_url))
        .header("Accept", "application/json")
        .form(&[
            ("client_id", g.client_id.as_str()),
            ("client_secret", g.client_secret.as_str()),
            ("code", code),
            ("redirect_uri", redirect_uri),
        ])
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let access = tok["access_token"]
        .as_str()
        .context("GitHub refused the code")?;
    let get = |path: &str| {
        st.http
            .get(format!("{}{path}", g.api_url))
            .bearer_auth(access)
            .header("User-Agent", "lokoon-auth-service")
            .header("Accept", "application/vnd.github+json")
            .send()
    };
    let u: Value = get("/user").await?.error_for_status()?.json().await?;
    let emails: Value = get("/user/emails").await?.json().await.unwrap_or(json!([]));
    let primary = emails
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|e| e["primary"] == true && e["verified"] == true)
        })
        .and_then(|e| e["email"].as_str())
        .map(str::to_lowercase);
    let name = u["name"].as_str().unwrap_or("");
    let (first, last) = name.split_once(' ').unwrap_or((name, ""));
    Ok(Identity {
        sub: u["id"]
            .as_i64()
            .map(|i| i.to_string())
            .context("no GitHub user id")?,
        email_verified: primary.is_some(),
        email: primary,
        first_name: first.into(),
        last_name: last.into(),
    })
}

// ---------- the grant ----------

fn refused(error: &str, desc: &str) -> Response {
    oauth_error(error, desc, StatusCode::BAD_REQUEST)
}

fn state_jti(state: &str) -> String {
    format!("social:{}", crypto::sha256_hex(state))
}

/// The nonce bound to this state, if the state is ours, unexpired, for this realm and unused.
async fn open_state(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &str,
    state: &str,
) -> Result<Option<String>> {
    let Some(v) = crypto::open(state, &st.cfg.secret_key, "social").filter(|v| v["r"] == realm)
    else {
        return Ok(None);
    };
    let used: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM used_action_tokens WHERE jti = $1)")
            .bind(state_jti(state))
            .fetch_one(conn)
            .await?;
    Ok((!used).then(|| v["n"].as_str().unwrap_or("").to_string()))
}

/// Uses the state up when the sign-in succeeds; false if another request already did (a replay).
/// Not before: a second factor or required action answers first, and the app sends it all again.
async fn use_state(conn: &mut PgConnection, state: &str) -> Result<bool> {
    let r = sqlx::query(
        "INSERT INTO used_action_tokens (jti, expires_at) VALUES ($1, now() + make_interval(secs => $2))
         ON CONFLICT DO NOTHING",
    )
    .bind(state_jti(state))
    .bind(STATE_TTL as f64)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// A provider identity to link to an existing account once the sign-in has passed every check.
pub struct PendingLink {
    user_id: Uuid,
    provider: String,
    sub: String,
    display: String,
}

/// Ends a successful social sign-in in one transaction: uses up the state (false: a replay) and
/// links the identity to the existing account it matched. Nothing is linked before this point, so
/// a sign-in stopped by MFA, a required action or a replay leaves no link behind.
pub async fn finish(
    conn: &mut PgConnection,
    realm: &str,
    state: &str,
    link: Option<PendingLink>,
) -> Result<std::result::Result<(), Response>> {
    use sqlx::Connection;
    let mut tx = conn.begin().await?;
    if !use_state(&mut tx, state).await? {
        return Ok(Err(refused(
            "invalid_grant",
            "This sign-in expired. Try again.",
        )));
    }
    if let Some(l) = link {
        let added = sqlx::query(
            "INSERT INTO federated_identities (user_id, realm, provider, provider_user_id, provider_username)
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(l.user_id)
        .bind(realm)
        .bind(&l.provider)
        .bind(&l.sub)
        .bind(&l.display)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if added == 0 {
            return Ok(Err(refused(
                "account_exists",
                "This account is linked to a different account at that provider.",
            )));
        }
    }
    tx.commit().await?;
    Ok(Ok(()))
}

/// The account for a verified provider identity: linked before, matched now by verified email
/// (linked by `finish`), or created. Err: the answer for the app.
pub async fn account(
    st: &AppState,
    conn: &mut PgConnection,
    realm: &Realm,
    f: &Params,
) -> Result<std::result::Result<(User, Option<PendingLink>), Response>> {
    let provider = p(f, "provider");
    let Some(nonce) = open_state(st, conn, &realm.name, p(f, "social_state")).await? else {
        return Ok(Err(refused(
            "invalid_grant",
            "This sign-in expired. Try again.",
        )));
    };
    let social = &st.cfg.social;
    let verified = match (provider, social.oidc(provider), &social.github) {
        ("github", _, Some(g)) => github_identity(st, g, p(f, "code"), p(f, "redirect_uri")).await,
        (_, Some(o), _) => verify_id_token(st, provider, o, p(f, "id_token"), &nonce).await,
        _ => {
            return Ok(Err(refused(
                "unsupported_provider",
                "That sign-in provider isn't set up here.",
            )))
        }
    };
    let id = match verified {
        Ok(id) => id,
        Err(e) => {
            tracing::info!("{provider} sign-in refused: {e:#}");
            return Ok(Err(refused(
                "invalid_grant",
                "The sign-in wasn't accepted. Try again.",
            )));
        }
    };
    link_or_create(conn, realm, provider, id, f).await
}

async fn link_or_create(
    conn: &mut PgConnection,
    realm: &Realm,
    provider: &str,
    id: Identity,
    f: &Params,
) -> Result<std::result::Result<(User, Option<PendingLink>), Response>> {
    let linked: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM federated_identities WHERE realm = $1 AND provider = $2 AND provider_user_id = $3",
    )
    .bind(&realm.name)
    .bind(provider)
    .bind(&id.sub)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(uid) = linked {
        let user = store::get_user(conn, &realm.name, uid).await?;
        return Ok(user
            .map(|u| (u, None))
            .ok_or_else(|| refused("invalid_grant", "Account not found")));
    }
    let existing: Option<Uuid> = match &id.email {
        Some(email) => {
            sqlx::query_scalar("SELECT id FROM users WHERE realm = $1 AND lower(email) = $2")
                .bind(&realm.name)
                .bind(email)
                .fetch_optional(&mut *conn)
                .await?
        }
        None => None,
    };
    let display = id.email.clone().unwrap_or_default();
    if let Some(uid) = existing {
        // Only a provider that verified the address may sign in to the account that has it.
        if !id.email_verified {
            return Ok(Err(refused(
                "account_exists",
                "An account with this email already exists. Sign in with your password.",
            )));
        }
        let Some(user) = store::get_user(conn, &realm.name, uid).await? else {
            return Ok(Err(refused("invalid_grant", "Account not found")));
        };
        // Pre-hijacking: anyone can register someone else's address with a password of their own.
        // Until the account has proved the address, it isn't the provider user's account.
        if !user.email_verified {
            return Ok(Err(refused(
                "account_exists",
                "An account with this email exists but hasn't confirmed it. Verify the email \
                 (or reset the password) first, then sign in with this provider.",
            )));
        }
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM federated_identities WHERE user_id = $1 AND provider = $2)",
        )
        .bind(uid)
        .bind(provider)
        .fetch_one(&mut *conn)
        .await?;
        if taken {
            return Ok(Err(refused(
                "account_exists",
                "This account is linked to a different account at that provider.",
            )));
        }
        let link = PendingLink {
            user_id: uid,
            provider: provider.to_string(),
            sub: id.sub,
            display,
        };
        return Ok(Ok((user, Some(link))));
    }
    if !realm.registration_allowed {
        return Ok(Err(refused(
            "registration_disabled",
            "New accounts can't sign up here. Ask an administrator for an account.",
        )));
    }
    // Apple gives the name only to the app, and only the first time: the app passes it on.
    let pick = |from_app: &str, from_provider: &str| match from_app.trim() {
        "" => from_provider.to_string(),
        name => name.to_string(),
    };
    let first = pick(p(f, "first_name"), &id.first_name);
    let last = pick(p(f, "last_name"), &id.last_name);
    Ok(
        create(conn, &realm.name, provider, &id, (&first, &last), &display)
            .await?
            .map(|u| (u, None)),
    )
}

async fn create(
    conn: &mut PgConnection,
    realm: &str,
    provider: &str,
    id: &Identity,
    (first, last): (&str, &str),
    display: &str,
) -> Result<std::result::Result<User, Response>> {
    use sqlx::Connection;
    let exists = || Ok(Err(refused("account_exists", "Try signing in again.")));
    let mut tx = conn.begin().await?;
    let uid = Uuid::new_v4();
    // Not the email: usernames can be looked up, email addresses stay private.
    let username = format!("user-{}", &uid.simple().to_string()[..12]);
    let inserted = sqlx::query(
        "INSERT INTO users (id, realm, username, email, email_verified, first_name, last_name, attributes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(uid)
    .bind(realm)
    .bind(&username)
    .bind(&id.email)
    .bind(id.email_verified)
    .bind(first)
    .bind(last)
    .bind(json!({ "global_user_id": [Uuid::new_v4().to_string()] }))
    .execute(&mut *tx)
    .await;
    let linked = match inserted {
        Ok(_) => {
            sqlx::query(
                "INSERT INTO federated_identities (user_id, realm, provider, provider_user_id, provider_username)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(uid)
            .bind(realm)
            .bind(provider)
            .bind(&id.sub)
            .bind(display)
            .execute(&mut *tx)
            .await
        }
        Err(e) => Err(e),
    };
    match linked {
        Ok(_) => {}
        // Another request just made this account (same email or same provider identity).
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => return exists(),
        Err(e) => return Err(e.into()),
    }
    let roles: Vec<(Option<&str>, &str)> = crate::catalog::DEFAULT_USER_ROLES
        .iter()
        .map(|r| (None, *r))
        .collect();
    store::grant_roles(&mut tx, realm, uid, &roles).await?;
    tx.commit().await?;
    crate::usernames::remember(realm, &username);
    let user = store::get_user(conn, realm, uid).await?;
    Ok(user.ok_or_else(|| refused("invalid_grant", "Account not found")))
}

/// Step 1: a nonce for the provider and the sealed state that remembers it.
async fn start(State(st): St, Path(realm): Path<String>) -> R {
    let mut conn = st.pool.acquire().await?;
    if store::get_realm(&mut conn, &realm).await?.is_none() {
        return Ok(not_found());
    }
    let nonce = crypto::new_token();
    let state = crypto::seal(
        json!({ "r": realm, "n": nonce }),
        &st.cfg.secret_key,
        "social",
        STATE_TTL,
    );
    Ok(crate::oidc::no_store(
        axum::Json(json!({ "nonce": nonce, "social_state": state })).into_response(),
    ))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/realms/{realm}/login-actions/social", post(start))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oidc(issuer: &str) -> Oidc {
        Oidc {
            client_ids: vec!["app".into()],
            jwks_url: String::new(),
            issuer: issuer.into(),
        }
    }

    #[test]
    fn claims_checks() {
        let google = oidc("https://accounts.google.com");
        let c = json!({ "iss": "accounts.google.com", "sub": "1", "nonce": "n",
                        "email": "A@x.io", "email_verified": true, "name": "Ada Lovelace" });
        let id = identity_from_claims("google", &google, &c, "n").unwrap();
        assert_eq!(
            (id.email.as_deref(), id.email_verified),
            (Some("a@x.io"), true)
        );
        assert_eq!(
            (id.first_name.as_str(), id.last_name.as_str()),
            ("Ada", "Lovelace")
        );
        // wrong nonce, missing nonce, wrong issuer
        assert!(identity_from_claims("google", &google, &c, "other").is_err());
        assert!(identity_from_claims("google", &google, &c, "").is_err());
        let evil = json!({ "iss": "https://evil.example", "sub": "1", "nonce": "n" });
        assert!(identity_from_claims("google", &google, &evil, "n").is_err());

        // Apple: hashed nonce, "true" as a string
        let apple = oidc("https://appleid.apple.com");
        let c = json!({ "iss": "https://appleid.apple.com", "sub": "2", "nonce": crypto::sha256_hex("n"),
                        "email": "b@privaterelay.appleid.com", "email_verified": "true" });
        assert!(
            identity_from_claims("apple", &apple, &c, "n")
                .unwrap()
                .email_verified
        );

        // Microsoft: issuer per tenant; a work account's email isn't verified unless xms_edov
        let ms = oidc("");
        let work = json!({ "iss": "https://login.microsoftonline.com/t1/v2.0", "tid": "t1",
                           "sub": "3", "nonce": "n", "email": "c@corp.io" });
        assert!(
            !identity_from_claims("microsoft", &ms, &work, "n")
                .unwrap()
                .email_verified
        );
        let mut edov = work.clone();
        edov["xms_edov"] = json!(true);
        assert!(
            identity_from_claims("microsoft", &ms, &edov, "n")
                .unwrap()
                .email_verified
        );
        let other_tenant = json!({ "iss": "https://login.microsoftonline.com/t2/v2.0", "tid": "t1",
                                   "sub": "3", "nonce": "n" });
        assert!(identity_from_claims("microsoft", &ms, &other_tenant, "n").is_err());
        let personal = json!({ "iss": format!("https://login.microsoftonline.com/{MS_CONSUMER_TENANT}/v2.0"),
                               "tid": MS_CONSUMER_TENANT, "sub": "4", "nonce": "n", "email": "d@outlook.com" });
        assert!(
            identity_from_claims("microsoft", &ms, &personal, "n")
                .unwrap()
                .email_verified
        );
    }
}
