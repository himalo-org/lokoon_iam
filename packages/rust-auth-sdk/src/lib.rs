//! Lokoon IAM auth SDK for Rust services.
//!
//! - [`Validator`] checks access tokens issued by auth-service: RS256/ES256 only, issuer, audience,
//!   `exp`/`nbf` (30 s leeway), and rejects ID tokens. Keys come from a cached JWKS that refreshes
//!   on an unknown `kid` (key rotation), at most once every 10 s.
//! - [`ClientCredentials`] fetches and caches a machine-to-machine token.
//!
//! ```no_run
//! # async fn demo() -> Result<(), lokoon_auth::Error> {
//! let v = lokoon_auth::Validator::new(lokoon_auth::Config::new(
//!     "https://auth.lokoon.com/realms/lokoon",
//!     "lokoon-places-api",
//! ));
//! let p = v.validate("eyJ...").await?;
//! if p.has_role("places.admin") { /* ... */ }
//! # Ok(()) }
//! ```
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Missing,
    Malformed(String),
    Algorithm(String),
    UnknownKey,
    Signature,
    Expired,
    NotYetValid,
    Issuer,
    Audience,
    TokenType(String),
    /// JWKS or token endpoint unreachable / bad response.
    Upstream(String),
    /// The custom check (`Validator::with_check`) refused the token.
    Rejected(String),
    /// Valid token, but missing a required role or scope.
    Forbidden,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Missing => write!(f, "bearer token is missing"),
            Error::Malformed(m) => write!(f, "malformed token: {m}"),
            Error::Algorithm(a) => write!(f, "algorithm {a} is not allowed"),
            Error::UnknownKey => write!(f, "signing key not found in JWKS"),
            Error::Signature => write!(f, "signature verification failed"),
            Error::Expired => write!(f, "token has expired"),
            Error::NotYetValid => write!(f, "token is not yet valid"),
            Error::Issuer => write!(f, "untrusted issuer"),
            Error::Audience => write!(f, "audience not accepted"),
            Error::TokenType(t) => write!(f, "token type not accepted: {t}"),
            Error::Upstream(m) => write!(f, "identity provider error: {m}"),
            Error::Rejected(m) => write!(f, "token rejected: {m}"),
            Error::Forbidden => write!(f, "insufficient role or scope"),
        }
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone)]
pub struct Config {
    pub issuer: String,
    /// Accepted audiences (token `aud` must contain at least one).
    pub audiences: Vec<String>,
    /// Defaults to `{issuer}/protocol/openid-connect/certs`.
    pub jwks_url: String,
    pub leeway: Duration,
    pub jwks_ttl: Duration,
    pub min_refresh_interval: Duration,
}

impl Config {
    pub fn new(issuer: &str, audience: &str) -> Self {
        let issuer = issuer.trim_end_matches('/').to_string();
        Config {
            jwks_url: format!("{issuer}/protocol/openid-connect/certs"),
            issuer,
            audiences: vec![audience.to_string()],
            leeway: Duration::from_secs(30),
            jwks_ttl: Duration::from_secs(300),
            min_refresh_interval: Duration::from_secs(10),
        }
    }

    /// Reads `jwks_uri` from the issuer's OIDC discovery document (and checks it names this
    /// issuer), so any IdP path layout works.
    pub async fn discover(issuer: &str, audience: &str) -> Result<Self, Error> {
        let mut cfg = Config::new(issuer, audience);
        let up = |e: reqwest::Error| Error::Upstream(e.to_string());
        let doc: Value = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(up)?
            .get(format!("{}/.well-known/openid-configuration", cfg.issuer))
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(up)?
            .json()
            .await
            .map_err(up)?;
        let iss = doc["issuer"].as_str().unwrap_or("").trim_end_matches('/');
        let jwks = doc["jwks_uri"].as_str().unwrap_or("");
        if iss != cfg.issuer || jwks.is_empty() {
            return Err(Error::Issuer);
        }
        cfg.jwks_url = jwks.into();
        Ok(cfg)
    }
}

type Check = std::sync::Arc<dyn Fn(&Principal) -> Result<(), String> + Send + Sync>;

/// The authenticated caller, built from a validated access token.
#[derive(Debug, Clone)]
pub struct Principal {
    pub subject: String,
    pub global_user_id: String,
    pub client_id: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub scopes: HashSet<String>,
    pub realm_roles: HashSet<String>,
    pub client_roles: HashMap<String, HashSet<String>>,
    pub organization_id: Option<String>,
    pub organization_roles: HashSet<String>,
    pub permissions: HashSet<String>,
    pub claims: Value,
}

impl Principal {
    /// Realm or organization role. Client roles only count through [`Principal::has_client_role`]:
    /// a role named "admin" on some other app's client must not pass here.
    pub fn has_role(&self, role: &str) -> bool {
        self.realm_roles.contains(role) || self.organization_roles.contains(role)
    }
    pub fn has_any_role(&self, roles: &[&str]) -> bool {
        roles.iter().any(|r| self.has_role(r))
    }
    pub fn has_client_role(&self, client: &str, role: &str) -> bool {
        self.client_roles
            .get(client)
            .is_some_and(|r| r.contains(role))
    }
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.contains(scope)
    }

    fn from_claims(c: Value) -> Result<Self, Error> {
        let s = |k: &str| {
            c.get(k)
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(String::from)
        };
        let strs = |v: Option<&Value>| -> HashSet<String> {
            v.and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default()
        };
        let subject = s("sub").ok_or_else(|| Error::Malformed("missing sub".into()))?;
        let scopes = match c.get("scope").or_else(|| c.get("scp")) {
            Some(Value::String(v)) => v.split_whitespace().map(String::from).collect(),
            other => strs(other),
        };
        let realm_roles = match c.pointer("/realm_access/roles") {
            Some(v) => strs(Some(v)),
            None => strs(c.get("roles")),
        };
        let client_roles = c
            .get("resource_access")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), strs(v.get("roles"))))
                    .collect()
            })
            .unwrap_or_default();
        let mut organization_roles = strs(c.get("organization_roles"));
        organization_roles.extend(strs(c.get("org_roles")));
        Ok(Principal {
            global_user_id: s("global_user_id").unwrap_or_else(|| subject.clone()),
            client_id: s("azp").or_else(|| s("client_id")),
            username: s("preferred_username"),
            email: s("email"),
            email_verified: c
                .get("email_verified")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            organization_id: s("organization_id").or_else(|| s("org_id")),
            permissions: strs(c.get("permissions")),
            subject,
            scopes,
            realm_roles,
            client_roles,
            organization_roles,
            claims: c,
        })
    }
}

type KeyMap = HashMap<String, (DecodingKey, Algorithm)>;

struct Keys {
    by_kid: KeyMap,
    fetched: Option<Instant>,
    last_attempt: Option<Instant>,
}

pub struct Validator {
    cfg: Config,
    http: reqwest::Client,
    keys: RwLock<Keys>,
    refresh: Mutex<()>,
    check: Option<Check>,
}

const ALLOWED: [Algorithm; 2] = [Algorithm::RS256, Algorithm::ES256];

impl Validator {
    pub fn new(cfg: Config) -> Self {
        Validator {
            cfg,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .expect("reqwest client"),
            keys: RwLock::new(Keys {
                by_kid: HashMap::new(),
                fetched: None,
                last_attempt: None,
            }),
            refresh: Mutex::new(()),
            check: None,
        }
    }

    /// Runs after all standard checks; `Err(reason)` rejects the token with [`Error::Rejected`].
    /// For tenant pinning, required MFA (`p.claims["acr"]`), allow-listed clients, ...
    pub fn with_check(
        mut self,
        f: impl Fn(&Principal) -> Result<(), String> + Send + Sync + 'static,
    ) -> Self {
        self.check = Some(std::sync::Arc::new(f));
        self
    }

    /// Use your own client (proxy, custom CA, timeouts, tracing middleware).
    pub fn with_http_client(mut self, http: reqwest::Client) -> Self {
        self.http = http;
        self
    }

    /// Accepts a raw token or an `Authorization` header value (`Bearer ...`).
    pub async fn validate(&self, token: &str) -> Result<Principal, Error> {
        let token = token.trim();
        // The auth scheme is case-insensitive (RFC 7235).
        let token = match token.get(..7) {
            Some(p) if p.eq_ignore_ascii_case("bearer ") => token[7..].trim(),
            _ => token,
        };
        if token.is_empty() {
            return Err(Error::Missing);
        }
        let header =
            jsonwebtoken::decode_header(token).map_err(|e| Error::Malformed(e.to_string()))?;
        if !ALLOWED.contains(&header.alg) {
            return Err(Error::Algorithm(format!("{:?}", header.alg)));
        }
        let kid = header
            .kid
            .ok_or_else(|| Error::Malformed("missing kid".into()))?;
        let (key, alg) = self.key(&kid).await?;
        if alg != header.alg {
            return Err(Error::Algorithm(format!(
                "{:?} (key is {alg:?})",
                header.alg
            )));
        }

        let mut v = Validation::new(alg);
        v.set_issuer(&[&self.cfg.issuer]);
        v.set_audience(&self.cfg.audiences);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        v.leeway = self.cfg.leeway.as_secs();
        v.validate_nbf = true;
        let claims = jsonwebtoken::decode::<Value>(token, &key, &v)
            .map_err(|e| {
                use jsonwebtoken::errors::ErrorKind as K;
                match e.kind() {
                    K::ExpiredSignature => Error::Expired,
                    K::ImmatureSignature => Error::NotYetValid,
                    K::InvalidIssuer => Error::Issuer,
                    K::InvalidAudience => Error::Audience,
                    K::InvalidSignature => Error::Signature,
                    _ => Error::Malformed(e.to_string()),
                }
            })?
            .claims;

        // Access tokens only: an ID token has the same signer, issuer and often audience.
        let typ = claims
            .get("typ")
            .and_then(Value::as_str)
            .unwrap_or("Bearer");
        if !["bearer", "at+jwt", "jwt"].contains(&typ.to_ascii_lowercase().as_str()) {
            return Err(Error::TokenType(typ.into()));
        }
        if claims.get("at_hash").is_some()
            || (claims.get("nonce").is_some() && claims.get("scope").is_none())
        {
            return Err(Error::TokenType("ID token".into()));
        }
        let p = Principal::from_claims(claims)?;
        if let Some(check) = &self.check {
            check(&p).map_err(Error::Rejected)?;
        }
        Ok(p)
    }

    async fn key(&self, kid: &str) -> Result<(DecodingKey, Algorithm), Error> {
        if let Some(hit) = self.cached(kid).await {
            return Ok(hit);
        }
        // Single-flight. A known kid with a stale cache doesn't queue behind a refresh that may be
        // hanging on a down IdP: it's served from cache while that refresh runs.
        let _g = match self.refresh.try_lock() {
            Ok(g) => g,
            Err(_) => {
                if let Some(hit) = self.keys.read().await.by_kid.get(kid).cloned() {
                    return Ok(hit);
                }
                self.refresh.lock().await
            }
        };
        if let Some(hit) = self.cached(kid).await {
            return Ok(hit);
        }
        let may_fetch = {
            let k = self.keys.read().await;
            k.last_attempt
                .is_none_or(|t| t.elapsed() >= self.cfg.min_refresh_interval)
        };
        if may_fetch {
            let res = self.fetch_jwks().await;
            let mut k = self.keys.write().await;
            k.last_attempt = Some(Instant::now());
            match res {
                Ok(map) => {
                    k.by_kid = map;
                    k.fetched = Some(Instant::now());
                }
                Err(e) if k.by_kid.is_empty() => return Err(e),
                Err(_) => {}
            }
        }
        self.keys
            .read()
            .await
            .by_kid
            .get(kid)
            .cloned()
            .ok_or(Error::UnknownKey)
    }

    /// Hit only while the cache is within its TTL.
    async fn cached(&self, kid: &str) -> Option<(DecodingKey, Algorithm)> {
        let k = self.keys.read().await;
        let fresh = k.fetched.is_some_and(|t| t.elapsed() < self.cfg.jwks_ttl);
        fresh.then(|| k.by_kid.get(kid).cloned()).flatten()
    }

    async fn fetch_jwks(&self) -> Result<KeyMap, Error> {
        let up = |e: reqwest::Error| Error::Upstream(e.to_string());
        let set: JwkSet = self
            .http
            .get(&self.cfg.jwks_url)
            .send()
            .await
            .map_err(up)?
            .error_for_status()
            .map_err(up)?
            .json()
            .await
            .map_err(up)?;
        let mut out = HashMap::new();
        for jwk in &set.keys {
            let (Some(kid), Ok(key)) = (jwk.common.key_id.clone(), DecodingKey::from_jwk(jwk))
            else {
                continue;
            };
            let alg = match &jwk.algorithm {
                jsonwebtoken::jwk::AlgorithmParameters::RSA(_) => Algorithm::RS256,
                jsonwebtoken::jwk::AlgorithmParameters::EllipticCurve(_) => Algorithm::ES256,
                _ => continue,
            };
            out.insert(kid, (key, alg));
        }
        Ok(out)
    }
}

/// Cached `client_credentials` token for service-to-service calls.
pub struct ClientCredentials {
    token_url: String,
    client_id: String,
    client_secret: String,
    scope: Option<String>,
    http: reqwest::Client,
    cached: Mutex<Option<(String, Instant)>>,
}

impl ClientCredentials {
    pub fn new(issuer: &str, client_id: &str, client_secret: &str) -> Self {
        ClientCredentials {
            token_url: format!(
                "{}/protocol/openid-connect/token",
                issuer.trim_end_matches('/')
            ),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            scope: None,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("reqwest client"),
            cached: Mutex::new(None),
        }
    }

    pub fn with_scope(mut self, scope: &str) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Returns a cached token until 30 s before it expires.
    pub async fn token(&self) -> Result<String, Error> {
        let mut c = self.cached.lock().await;
        if let Some((t, until)) = c.as_ref() {
            if Instant::now() < *until {
                return Ok(t.clone());
            }
        }
        let mut form = vec![
            ("grant_type", "client_credentials"),
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.as_str()),
        ];
        if let Some(s) = &self.scope {
            form.push(("scope", s));
        }
        let mut attempt = 0;
        let (status, body) = loop {
            let resp = self
                .http
                .post(&self.token_url)
                .form(&form)
                .send()
                .await
                .map_err(|e| Error::Upstream(e.to_string()))?;
            let status = resp.status();
            // Overloaded or rate-limited: one retry after Retry-After (at most 2 s).
            let wait = matches!(status.as_u16(), 429 | 503)
                .then(|| {
                    resp.headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                        .unwrap_or(1)
                })
                .filter(|s| *s <= 2);
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            match wait {
                Some(secs) if attempt == 0 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                }
                _ => break (status, body),
            }
        };
        let token = body["access_token"]
            .as_str()
            .ok_or_else(|| Error::Upstream(format!("token endpoint {status}: {body}")))?
            .to_string();
        let expires_in = body["expires_in"].as_u64().unwrap_or(60);
        // Refresh 30 s early, but short-lived tokens are still cached for half their life.
        let ttl = expires_in.saturating_sub(30).max(expires_in / 2);
        *c = Some((token.clone(), Instant::now() + Duration::from_secs(ttl)));
        Ok(token)
    }
}

#[cfg(test)]
mod tests;

/// Axum integration (`features = ["axum"]`): an extractor that validates the bearer token.
///
/// ```ignore
/// async fn handler(Authenticated(p): Authenticated) -> String { p.subject }
/// async fn admin(a: Authenticated) -> Result<String, Rejection> {
///     Ok(a.require_role("places.admin")?.subject.clone())
/// }
/// // state: anything with `Arc<Validator>: FromRef<S>`, e.g. `Router::new().with_state(Arc::new(v))`.
/// ```
#[cfg(feature = "axum")]
pub mod axum {
    use super::{Error, Principal, Validator};
    use ::axum::extract::{FromRef, FromRequestParts};
    use ::axum::http::{header, request::Parts, StatusCode};
    use ::axum::response::{IntoResponse, Response};
    use std::sync::Arc;

    pub struct Authenticated(pub Principal);

    /// 401 (with `WWW-Authenticate`), 403 for [`Error::Forbidden`], 503 for [`Error::Upstream`].
    #[derive(Debug)]
    pub struct Rejection(pub Error);

    impl IntoResponse for Rejection {
        fn into_response(self) -> Response {
            let (status, challenge) = match self.0 {
                Error::Upstream(_) => (StatusCode::SERVICE_UNAVAILABLE, None),
                Error::Forbidden => (
                    StatusCode::FORBIDDEN,
                    Some(r#"Bearer error="insufficient_scope""#),
                ),
                _ => (
                    StatusCode::UNAUTHORIZED,
                    Some(r#"Bearer error="invalid_token""#),
                ),
            };
            let mut r = (status, self.0.to_string()).into_response();
            if let Some(c) = challenge {
                r.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    header::HeaderValue::from_static(c),
                );
            }
            r
        }
    }

    impl<S> FromRequestParts<S> for Authenticated
    where
        Arc<Validator>: FromRef<S>,
        S: Send + Sync,
    {
        type Rejection = Rejection;

        async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Rejection> {
            let v = Arc::<Validator>::from_ref(state);
            let h = parts
                .headers
                .get(header::AUTHORIZATION)
                .and_then(|h| h.to_str().ok())
                .unwrap_or("");
            v.validate(h).await.map(Authenticated).map_err(Rejection)
        }
    }

    impl Authenticated {
        pub fn require_role(&self, role: &str) -> Result<&Principal, Rejection> {
            self.require(|p| p.has_role(role))
        }
        pub fn require_client_role(
            &self,
            client: &str,
            role: &str,
        ) -> Result<&Principal, Rejection> {
            self.require(|p| p.has_client_role(client, role))
        }
        pub fn require_scope(&self, scope: &str) -> Result<&Principal, Rejection> {
            self.require(|p| p.has_scope(scope))
        }
        pub fn require(&self, allow: impl Fn(&Principal) -> bool) -> Result<&Principal, Rejection> {
            if allow(&self.0) {
                Ok(&self.0)
            } else {
                Err(Rejection(Error::Forbidden))
            }
        }
    }
}
