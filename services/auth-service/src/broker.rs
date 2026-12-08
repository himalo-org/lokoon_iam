//! Identity brokering: sign in / link with an upstream provider (Google, Microsoft, Apple, GitHub, or
//! any OIDC issuer configured through the admin API).
//!
//! The upstream ID token comes straight from its token endpoint over TLS, so per OIDC Core 3.1.3.7
//! its signature isn't checked; iss/aud/exp/nonce are.

use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Form, Router};
use axum_extra::extract::cookie::CookieJar;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::config::{is_placeholder, Config};
use crate::crypto::{self, new_token, pkce_challenge, sha256_hex};
use crate::flow::{advance, auth_cookie, open_flow, AUTH_COOKIE};
use crate::oidc::{not_found, p, redirect, with_params, AppState, Params, St, R};
use crate::pages::message;
use crate::store;

#[derive(sqlx::FromRow, Clone)]
pub struct Idp {
    pub realm: String,
    pub alias: String,
    pub provider_id: String,
    pub display_name: String,
    pub enabled: bool,
    pub client_id: String,
    pub client_secret_enc: String,
    pub issuer: String,
    pub authorization_url: String,
    pub token_url: String,
    pub userinfo_url: String,
    pub scopes: String,
}

pub async fn get_idp(conn: &mut PgConnection, realm: &str, alias: &str) -> Result<Option<Idp>> {
    Ok(
        sqlx::query_as("SELECT * FROM identity_providers WHERE realm = $1 AND alias = $2")
            .bind(realm)
            .bind(alias)
            .fetch_optional(conn)
            .await?,
    )
}

/// auth-service IdentityProviderRepresentation (secret masked).
pub fn idp_rep(i: &Idp) -> Value {
    json!({
        "alias": i.alias, "providerId": i.provider_id, "displayName": i.display_name, "enabled": i.enabled,
        "config": { "clientId": i.client_id, "clientSecret": "**********", "issuer": i.issuer,
                    "authorizationUrl": i.authorization_url, "tokenUrl": i.token_url,
                    "userInfoUrl": i.userinfo_url, "defaultScope": i.scopes },
    })
}

/// Well-known endpoints for the built-in social providers.
fn preset(provider: &str) -> Option<(String, String, String, String, &'static str)> {
    let t = std::env::var("IDP_MICROSOFT_TENANT").unwrap_or_else(|_| "common".into());
    Some(match provider {
        "google" => (
            "https://accounts.google.com".into(),
            "https://accounts.google.com/o/oauth2/v2/auth".into(),
            "https://oauth2.googleapis.com/token".into(),
            "https://openidconnect.googleapis.com/v1/userinfo".into(),
            "openid email profile",
        ),
        "microsoft" => (
            format!("https://login.microsoftonline.com/{t}/v2.0"),
            format!("https://login.microsoftonline.com/{t}/oauth2/v2.0/authorize"),
            format!("https://login.microsoftonline.com/{t}/oauth2/v2.0/token"),
            "https://graph.microsoft.com/oidc/userinfo".into(),
            "openid email profile",
        ),
        "apple" => (
            "https://appleid.apple.com".into(),
            "https://appleid.apple.com/auth/authorize".into(),
            "https://appleid.apple.com/auth/token".into(),
            String::new(),
            "openid email name",
        ),
        "github" => (
            String::new(),
            "https://github.com/login/oauth/authorize".into(),
            "https://github.com/login/oauth/access_token".into(),
            "https://api.github.com/user".into(),
            "read:user user:email",
        ),
        _ => return None,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn upsert_idp(
    conn: &mut PgConnection,
    cfg: &Config,
    realm: &str,
    alias: &str,
    provider: &str,
    display: &str,
    enabled: bool,
    client_id: &str,
    secret: Option<&str>,
    cfgv: &Value,
    managed: bool,
) -> Result<()> {
    let s = |k: &str| cfgv[k].as_str().unwrap_or("").to_string();
    let (issuer, auth, token, userinfo, scopes) = match preset(provider) {
        Some((i, a, t, u, sc)) => (i, a, t, u, sc.to_string()),
        None if provider == "oidc" || provider == "auth-service-oidc" => {
            let sc = if s("defaultScope").is_empty() {
                "openid email profile".into()
            } else {
                s("defaultScope")
            };
            (
                s("issuer"),
                s("authorizationUrl"),
                s("tokenUrl"),
                s("userInfoUrl"),
                sc,
            )
        }
        None => bail!("unsupported providerId {provider}"),
    };
    if auth.is_empty() || token.is_empty() || client_id.is_empty() {
        bail!("authorizationUrl, tokenUrl and clientId are required");
    }
    let secret_enc = match secret.filter(|s| !s.is_empty() && *s != "**********") {
        Some(sec) => Some(crypto::encrypt(&cfg.secret_key, sec.as_bytes())?),
        None => None,
    };
    sqlx::query(
        "INSERT INTO identity_providers (realm, alias, provider_id, display_name, enabled, client_id,
            client_secret_enc, issuer, authorization_url, token_url, userinfo_url, scopes, managed)
         VALUES ($1,$2,$3,$4,$5,$6,COALESCE($7,''),$8,$9,$10,$11,$12,$13)
         ON CONFLICT (realm, alias) DO UPDATE SET provider_id = EXCLUDED.provider_id,
            display_name = EXCLUDED.display_name, enabled = EXCLUDED.enabled, client_id = EXCLUDED.client_id,
            client_secret_enc = COALESCE($7, identity_providers.client_secret_enc), issuer = EXCLUDED.issuer,
            authorization_url = EXCLUDED.authorization_url, token_url = EXCLUDED.token_url,
            userinfo_url = EXCLUDED.userinfo_url, scopes = EXCLUDED.scopes, managed = EXCLUDED.managed",
    )
    .bind(realm).bind(alias).bind(provider).bind(display).bind(enabled).bind(client_id).bind(secret_enc)
    .bind(issuer).bind(auth).bind(token).bind(userinfo).bind(scopes).bind(managed)
    .execute(conn).await?;
    Ok(())
}

/// Social providers from IDP_<NAME>_{ENABLED,CLIENT_ID,CLIENT_SECRET}; disabled until configured.
pub async fn seed(conn: &mut PgConnection, cfg: &Config) -> Result<()> {
    for (alias, display) in [
        ("google", "Google"),
        ("microsoft", "Microsoft"),
        ("apple", "Apple"),
        ("github", "GitHub"),
    ] {
        let up = alias.to_uppercase();
        let env = |k: &str| std::env::var(format!("IDP_{up}_{k}")).unwrap_or_default();
        let id = env("CLIENT_ID");
        let secret = env("CLIENT_SECRET");
        let on = env("ENABLED").eq_ignore_ascii_case("true")
            && !is_placeholder(&id)
            && !is_placeholder(&secret);
        if on {
            upsert_idp(
                conn,
                cfg,
                &cfg.realm,
                alias,
                alias,
                display,
                true,
                &id,
                Some(&secret),
                &json!({}),
                true,
            )
            .await?;
        } else {
            sqlx::query(
                "DELETE FROM identity_providers WHERE realm = $1 AND alias = $2 AND managed",
            )
            .bind(&cfg.realm)
            .bind(alias)
            .execute(&mut *conn)
            .await?;
        }
    }
    Ok(())
}

fn endpoint(cfg: &Config, realm: &str, alias: &str) -> String {
    format!("{}/realms/{realm}/broker/{alias}/endpoint", cfg.public_url)
}

/// Redirect to the upstream provider; `ctx` is sealed into `state`.
fn upstream_redirect(st: &AppState, idp: &Idp, mut ctx: Value) -> axum::response::Response {
    let verifier = new_token();
    let nonce = new_token();
    ctx["verifier"] = json!(verifier);
    ctx["nonce"] = json!(nonce);
    ctx["alias"] = json!(idp.alias);
    let state = crypto::seal(ctx, &st.cfg.secret_key, "broker", 600);
    let challenge = pkce_challenge(&verifier);
    let ep = endpoint(&st.cfg, &idp.realm, &idp.alias);
    let apple = idp.provider_id == "apple";
    let url = with_params(
        &idp.authorization_url,
        &[
            ("client_id", Some(&idp.client_id)),
            ("redirect_uri", Some(&ep)),
            ("response_type", Some("code")),
            ("scope", Some(&idp.scopes)),
            ("state", Some(&state)),
            ("nonce", Some(&nonce)),
            ("code_challenge", (!apple).then_some(challenge.as_str())),
            ("code_challenge_method", (!apple).then_some("S256")),
            ("response_mode", apple.then_some("form_post")),
        ],
    );
    redirect(StatusCode::FOUND, &url)
}

async fn login_start(
    State(st): St,
    Path((realm, alias)): Path<(String, String)>,
    Query(q): Query<Params>,
    jar: CookieJar,
) -> R {
    let flow = match open_flow(&st.cfg, &realm, &jar, p(&q, "s")) {
        Ok(f) => f,
        Err(r) => return Ok(r),
    };
    let mut conn = st.pool.acquire().await?;
    let Some(idp) = get_idp(&mut conn, &realm, &alias)
        .await?
        .filter(|i| i.enabled)
    else {
        return Ok(not_found());
    };
    Ok(upstream_redirect(
        &st,
        &idp,
        json!({ "mode": "login", "s": p(&q, "s"), "ck": flow.ck }),
    ))
}

/// Account console: link a provider to the signed-in user.
pub async fn start_link(st: &AppState, realm: &str, alias: &str, uid: Uuid, jar: CookieJar) -> R {
    let mut conn = st.pool.acquire().await?;
    let Some(idp) = get_idp(&mut conn, realm, alias)
        .await?
        .filter(|i| i.enabled)
    else {
        return Ok(not_found());
    };
    let (jar, ck) = auth_cookie(&st.cfg, realm, jar);
    Ok((
        jar,
        upstream_redirect(st, &idp, json!({ "mode": "link", "uid": uid, "ck": ck })),
    )
        .into_response())
}

pub struct Upstream {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub username: String,
    pub first_name: String,
    pub last_name: String,
}

fn issuer_ok(expected: &str, got: &str) -> bool {
    if expected.is_empty() || expected == got {
        return true;
    }
    // Microsoft multi-tenant endpoints issue tokens with the user's tenant id.
    ["common", "organizations", "consumers"].iter().any(|t| {
        expected.contains(&format!("/{t}/"))
            && got.starts_with("https://login.microsoftonline.com/")
            && got.ends_with("/v2.0")
    })
}

async fn fetch_identity(
    st: &AppState,
    idp: &Idp,
    code: &str,
    verifier: &str,
    nonce: &str,
) -> Result<Upstream> {
    let secret = String::from_utf8(crypto::decrypt(&st.cfg.secret_key, &idp.client_secret_enc)?)?;
    let ep = endpoint(&st.cfg, &idp.realm, &idp.alias);
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", ep.as_str()),
        ("client_id", idp.client_id.as_str()),
        ("client_secret", secret.as_str()),
    ];
    if idp.provider_id != "apple" {
        form.push(("code_verifier", verifier));
    }
    let tok: Value = st
        .http
        .post(&idp.token_url)
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let access = tok["access_token"]
        .as_str()
        .context("no access_token from provider")?;

    if idp.provider_id == "github" {
        let get = |url: &str| {
            st.http
                .get(url)
                .bearer_auth(access)
                .header("User-Agent", "lokoon-auth-service")
                .header("Accept", "application/vnd.github+json")
                .send()
        };
        let u: Value = get(&idp.userinfo_url)
            .await?
            .error_for_status()?
            .json()
            .await?;
        let emails: Value = get("https://api.github.com/user/emails")
            .await?
            .json()
            .await
            .unwrap_or(json!([]));
        let primary = emails.as_array().and_then(|a| {
            a.iter()
                .find(|e| e["primary"] == true && e["verified"] == true)
        });
        let name = u["name"].as_str().unwrap_or("");
        let (first, last) = name.split_once(' ').unwrap_or((name, ""));
        return Ok(Upstream {
            sub: u["id"]
                .as_i64()
                .map(|i| i.to_string())
                .context("no GitHub user id")?,
            email: primary
                .and_then(|e| e["email"].as_str())
                .map(str::to_lowercase),
            email_verified: primary.is_some(),
            username: u["login"].as_str().unwrap_or("").into(),
            first_name: first.into(),
            last_name: last.into(),
        });
    }

    let id_token = tok["id_token"]
        .as_str()
        .context("no id_token from provider")?;
    let payload = id_token.split('.').nth(1).context("malformed id_token")?;
    let mut c: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload.trim_end_matches('='))?)?;
    let aud_ok = c["aud"] == json!(idp.client_id)
        || c["aud"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == &json!(idp.client_id)));
    if !aud_ok
        || !issuer_ok(&idp.issuer, c["iss"].as_str().unwrap_or(""))
        || c["exp"].as_i64().unwrap_or(0) < chrono::Utc::now().timestamp()
        || c["nonce"] != json!(nonce)
    {
        return Err(anyhow!("upstream id_token failed validation"));
    }
    if c["email"].is_null() && !idp.userinfo_url.is_empty() {
        let info: Value = st
            .http
            .get(&idp.userinfo_url)
            .bearer_auth(access)
            .send()
            .await?
            .json()
            .await?;
        if info["sub"] == c["sub"] {
            for k in [
                "email",
                "email_verified",
                "given_name",
                "family_name",
                "preferred_username",
            ] {
                if c[k].is_null() {
                    c[k] = info[k].clone();
                }
            }
        }
    }
    let s = |k: &str| c[k].as_str().unwrap_or("").to_string();
    Ok(Upstream {
        sub: s("sub"),
        email: c["email"].as_str().map(str::to_lowercase),
        // Apple sends "true" as a string.
        email_verified: c["email_verified"] == json!(true) || c["email_verified"] == json!("true"),
        username: s("preferred_username"),
        first_name: s("given_name"),
        last_name: s("family_name"),
    })
}

async fn callback(
    st: &AppState,
    realm_name: &str,
    alias: &str,
    params: &Params,
    jar: CookieJar,
    headers: &HeaderMap,
) -> R {
    let fail = |m: &str| message("We are sorry...", m, StatusCode::BAD_REQUEST);
    let Some(ctx) = crypto::open(p(params, "state"), &st.cfg.secret_key, "broker")
        .filter(|c| c["alias"] == alias)
    else {
        return Ok(fail("This sign-in link expired. Go back and try again."));
    };
    let bound = jar
        .get(AUTH_COOKIE)
        .is_some_and(|c| sha256_hex(c.value()) == ctx["ck"].as_str().unwrap_or("-"));
    if !bound {
        return Ok(fail(
            "Cookie not found. Sign in from the same browser you started in.",
        ));
    }
    if !p(params, "error").is_empty() {
        return Ok(fail(
            "The sign-in with the external provider was cancelled.",
        ));
    }
    let mut conn = st.pool.acquire().await?;
    let Some(realm) = store::get_realm(&mut conn, realm_name).await? else {
        return Ok(not_found());
    };
    let Some(idp) = get_idp(&mut conn, realm_name, alias)
        .await?
        .filter(|i| i.enabled)
    else {
        return Ok(not_found());
    };
    let up = match fetch_identity(
        st,
        &idp,
        p(params, "code"),
        ctx["verifier"].as_str().unwrap_or(""),
        ctx["nonce"].as_str().unwrap_or(""),
    )
    .await
    {
        Ok(u) if !u.sub.is_empty() => u,
        Ok(_) | Err(_) => {
            return Ok(fail(
                "We couldn't verify your identity with the external provider.",
            ));
        }
    };
    let display_user = up.email.clone().unwrap_or_else(|| up.username.clone());
    let linked: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM federated_identities WHERE realm = $1 AND provider = $2 AND provider_user_id = $3")
        .bind(realm_name).bind(alias).bind(&up.sub).fetch_optional(&mut *conn).await?;

    if ctx["mode"] == "link" {
        let uid = ctx["uid"]
            .as_str()
            .and_then(|u| Uuid::parse_str(u).ok())
            .context("link without user")?;
        let account = format!("/realms/{realm_name}/account");
        if linked.is_some_and(|l| l != uid) {
            return Ok(redirect(
                StatusCode::SEE_OTHER,
                &format!("{account}?error=link-taken"),
            ));
        }
        sqlx::query(
            "INSERT INTO federated_identities (user_id, realm, provider, provider_user_id, provider_username)
             VALUES ($1,$2,$3,$4,$5) ON CONFLICT (user_id, provider) DO UPDATE SET
               provider_user_id = EXCLUDED.provider_user_id, provider_username = EXCLUDED.provider_username")
            .bind(uid).bind(realm_name).bind(alias).bind(&up.sub).bind(&display_user).execute(&mut *conn).await?;
        return Ok(redirect(
            StatusCode::SEE_OTHER,
            &format!("{account}?done=linked"),
        ));
    }

    let Ok(mut flow) = open_flow(&st.cfg, realm_name, &jar, ctx["s"].as_str().unwrap_or("")) else {
        return Ok(fail(
            "Your login attempt timed out. Go back to the application and try again.",
        ));
    };
    let uid = match linked {
        Some(uid) => uid,
        None => {
            if let Some(email) = &up.email {
                if store::find_login_user(&mut conn, realm_name, email)
                    .await?
                    .is_some()
                {
                    return Ok(message("Account already exists",
                        &format!("An account with {email} already exists. Sign in with your password, then link {} \
                                  under Account → Signing in & security.", idp.display_name),
                        StatusCode::CONFLICT));
                }
            }
            if !realm.registration_allowed {
                return Ok(fail(
                    "Registration is not allowed. Ask an administrator to create your account.",
                ));
            }
            let id = Uuid::new_v4();
            let username = up
                .email
                .clone()
                .unwrap_or_else(|| format!("{alias}-{}", up.sub))
                .to_lowercase();
            sqlx::query(
                "INSERT INTO users (id, realm, username, email, email_verified, first_name, last_name, attributes)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
                .bind(id).bind(realm_name).bind(&username).bind(&up.email).bind(up.email_verified)
                .bind(&up.first_name).bind(&up.last_name)
                .bind(json!({ "global_user_id": [Uuid::new_v4().to_string()] }))
                .execute(&mut *conn).await?;
            sqlx::query(
                "INSERT INTO federated_identities (user_id, realm, provider, provider_user_id, provider_username)
                 VALUES ($1,$2,$3,$4,$5)")
                .bind(id).bind(realm_name).bind(alias).bind(&up.sub).bind(&display_user).execute(&mut *conn).await?;
            let roles: Vec<(Option<&str>, &str)> = crate::catalog::DEFAULT_USER_ROLES
                .iter()
                .map(|r| (None, *r))
                .collect();
            store::grant_roles(&mut conn, realm_name, id, &roles).await?;
            id
        }
    };
    flow.uid = Some(uid);
    flow.amr = vec!["fed".into()];
    advance(st, &mut conn, jar, headers, flow).await
}

async fn endpoint_get(
    State(st): St,
    Path((realm, alias)): Path<(String, String)>,
    Query(q): Query<Params>,
    jar: CookieJar,
    headers: HeaderMap,
) -> R {
    callback(&st, &realm, &alias, &q, jar, &headers).await
}

/// Apple's response_mode=form_post. SameSite=Lax cookies aren't sent on cross-site POSTs, so bounce
/// once through a same-site GET carrying the same parameters.
async fn endpoint_post(
    State(st): St,
    Path((realm, alias)): Path<(String, String)>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(f): Form<Params>,
) -> R {
    if jar.get(AUTH_COOKIE).is_some() {
        return callback(&st, &realm, &alias, &f, jar, &headers).await;
    }
    let params: Vec<(&str, Option<&str>)> = ["code", "state", "error"]
        .iter()
        .map(|k| (*k, f.get(*k).map(String::as_str)))
        .collect();
    let url = with_params(&format!("/realms/{realm}/broker/{alias}/endpoint"), &params);
    Ok(redirect(StatusCode::SEE_OTHER, &url))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/realms/{realm}/broker/{alias}/login", get(login_start))
        .route(
            "/realms/{realm}/broker/{alias}/endpoint",
            get(endpoint_get).post(endpoint_post),
        )
}

#[cfg(test)]
mod tests {
    #[test]
    fn microsoft_multi_tenant_issuer() {
        let common = "https://login.microsoftonline.com/common/v2.0";
        assert!(super::issuer_ok(
            common,
            "https://login.microsoftonline.com/9188040d-6c67/v2.0"
        ));
        assert!(!super::issuer_ok(common, "https://evil.example/v2.0"));
        assert!(!super::issuer_ok(
            "https://accounts.google.com",
            "https://evil.example"
        ));
        assert!(super::issuer_ok(
            "https://accounts.google.com",
            "https://accounts.google.com"
        ));
    }
}
