use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use jsonwebtoken::{encode, EncodingKey, Header};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::traits::PublicKeyParts;
use serde_json::json;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ISS: &str = "https://auth.test/realms/lokoon";
const AUD: &str = "lokoon-places-api";

struct Key {
    kid: String,
    enc: EncodingKey,
    jwk: Value,
}

fn rsa_key(kid: &str) -> Key {
    let k = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let pem = k.to_pkcs8_pem(LineEnding::LF).unwrap();
    Key {
        kid: kid.into(),
        enc: EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
        jwk: json!({"kty":"RSA","kid":kid,"use":"sig","alg":"RS256",
            "n": B64.encode(k.n().to_bytes_be()), "e": B64.encode(k.e().to_bytes_be())}),
    }
}

/// Serves `body` as the JWKS; status 500 while `down` is set.
async fn jwks_server(body: Arc<StdMutex<Value>>, down: Arc<StdMutex<bool>>) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            if body.lock().unwrap().get("hang").is_some() {
                // Simulates an IdP that accepts the connection and then hangs.
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    drop(s);
                });
                continue;
            }
            let (code, b) = if *down.lock().unwrap() {
                ("500 Internal Server Error", "{}".to_string())
            } else {
                ("200 OK", body.lock().unwrap().to_string())
            };
            let resp = format!(
                "HTTP/1.1 {code}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}",
                b.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    format!("http://{addr}/certs")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn claims() -> Value {
    json!({"iss": ISS, "aud": [AUD, "account"], "sub": "u-1", "typ": "Bearer", "azp": "lokoon-places-web",
        "exp": now() + 300, "iat": now(), "scope": "openid profile places.read",
        "realm_access": {"roles": ["user"]},
        "resource_access": {"lokoon-places-api": {"roles": ["places.editor"]}},
        "global_user_id": "g-1", "org_id": "org-9", "org_roles": ["organization.admin"]})
}

fn sign(k: &Key, c: &Value) -> String {
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some(k.kid.clone());
    encode(&h, c, &k.enc).unwrap()
}

struct Fixture {
    v: Validator,
    body: Arc<StdMutex<Value>>,
    down: Arc<StdMutex<bool>>,
    k1: Key,
}

async fn fixture(ttl: Duration) -> Fixture {
    let k1 = rsa_key("k1");
    let body = Arc::new(StdMutex::new(json!({"keys": [k1.jwk.clone()]})));
    let down = Arc::new(StdMutex::new(false));
    let mut cfg = Config::new(ISS, AUD);
    cfg.jwks_url = jwks_server(body.clone(), down.clone()).await;
    cfg.jwks_ttl = ttl;
    cfg.min_refresh_interval = Duration::ZERO;
    Fixture {
        v: Validator::new(cfg),
        body,
        down,
        k1,
    }
}

#[tokio::test]
async fn valid_token_builds_principal() {
    let f = fixture(Duration::from_secs(300)).await;
    let p =
        f.v.validate(&format!("Bearer {}", sign(&f.k1, &claims())))
            .await
            .unwrap();
    assert_eq!(p.subject, "u-1");
    assert_eq!(p.global_user_id, "g-1");
    assert_eq!(p.client_id.as_deref(), Some("lokoon-places-web"));
    assert!(p.has_role("user") && p.has_role("organization.admin"));
    // A client role must not satisfy a realm-role check (it may belong to another app).
    assert!(!p.has_role("places.editor"));
    assert!(p.has_client_role("lokoon-places-api", "places.editor"));
    assert!(!p.has_client_role("lokoon-events-api", "places.editor"));
    assert!(p.has_scope("places.read") && !p.has_scope("admin"));
    assert_eq!(p.organization_id.as_deref(), Some("org-9"));
}

#[tokio::test]
async fn rejects_bad_claims() {
    let f = fixture(Duration::from_secs(300)).await;
    let mut c = claims();
    c["aud"] = json!("lokoon-events-api");
    assert_eq!(
        f.v.validate(&sign(&f.k1, &c)).await.unwrap_err(),
        Error::Audience
    );
    let mut c = claims();
    c["iss"] = json!("https://evil.test/realms/lokoon");
    assert_eq!(
        f.v.validate(&sign(&f.k1, &c)).await.unwrap_err(),
        Error::Issuer
    );
    let mut c = claims();
    c["exp"] = json!(now() - 120);
    assert_eq!(
        f.v.validate(&sign(&f.k1, &c)).await.unwrap_err(),
        Error::Expired
    );
    let mut c = claims();
    c["exp"] = json!(now() - 10); // inside the 30 s leeway
    assert!(f.v.validate(&sign(&f.k1, &c)).await.is_ok());
    let mut c = claims();
    c["nbf"] = json!(now() + 600);
    assert_eq!(
        f.v.validate(&sign(&f.k1, &c)).await.unwrap_err(),
        Error::NotYetValid
    );
    let mut c = claims();
    c["typ"] = json!("ID");
    assert!(matches!(
        f.v.validate(&sign(&f.k1, &c)).await,
        Err(Error::TokenType(_))
    ));
    let mut c = claims();
    c["at_hash"] = json!("x");
    assert!(matches!(
        f.v.validate(&sign(&f.k1, &c)).await,
        Err(Error::TokenType(_))
    ));
    assert_eq!(f.v.validate("  ").await.unwrap_err(), Error::Missing);
}

#[tokio::test]
async fn rejects_forged_tokens() {
    let f = fixture(Duration::from_secs(300)).await;
    // HS256 with the public modulus as secret (classic alg confusion) and alg=none.
    let mut h = Header::new(Algorithm::HS256);
    h.kid = Some("k1".into());
    let hs = encode(&h, &claims(), &EncodingKey::from_secret(b"secret")).unwrap();
    assert!(matches!(f.v.validate(&hs).await, Err(Error::Algorithm(_))));
    let none = format!(
        "{}.{}.",
        B64.encode(br#"{"alg":"none","kid":"k1"}"#),
        B64.encode(claims().to_string())
    );
    assert!(f.v.validate(&none).await.is_err());
    // Payload swapped under a valid signature.
    let good = sign(&f.k1, &claims());
    let parts: Vec<&str> = good.split('.').collect();
    let mut c = claims();
    c["realm_access"] = json!({"roles": ["super_admin"]});
    let tampered = format!("{}.{}.{}", parts[0], B64.encode(c.to_string()), parts[2]);
    assert_eq!(f.v.validate(&tampered).await.unwrap_err(), Error::Signature);
    // Signed by a key the IdP never published.
    let rogue = rsa_key("k1");
    assert_eq!(
        f.v.validate(&sign(&rogue, &claims())).await.unwrap_err(),
        Error::Signature
    );
}

#[tokio::test]
async fn picks_up_rotated_key_and_survives_idp_outage() {
    let f = fixture(Duration::from_secs(300)).await;
    assert!(f.v.validate(&sign(&f.k1, &claims())).await.is_ok());
    let k2 = rsa_key("k2");
    assert_eq!(
        f.v.validate(&sign(&k2, &claims())).await.unwrap_err(),
        Error::UnknownKey
    );
    *f.body.lock().unwrap() = json!({"keys": [f.k1.jwk.clone(), k2.jwk.clone()]});
    assert!(
        f.v.validate(&sign(&k2, &claims())).await.is_ok(),
        "unknown kid refetches JWKS"
    );

    // Expired cache + IdP down: known keys keep working.
    let f = fixture(Duration::ZERO).await;
    assert!(f.v.validate(&sign(&f.k1, &claims())).await.is_ok());
    *f.down.lock().unwrap() = true;
    assert!(f.v.validate(&sign(&f.k1, &claims())).await.is_ok());
}

#[tokio::test]
async fn idp_down_with_empty_cache_is_upstream_error() {
    let f = fixture(Duration::from_secs(300)).await;
    *f.down.lock().unwrap() = true;
    assert!(matches!(
        f.v.validate(&sign(&f.k1, &claims())).await,
        Err(Error::Upstream(_))
    ));
}

#[tokio::test]
async fn discovery_reads_jwks_uri_and_pins_issuer() {
    let body = Arc::new(StdMutex::new(json!({})));
    let url = jwks_server(body.clone(), Arc::new(StdMutex::new(false))).await;
    let issuer = url.trim_end_matches("/certs").to_string();
    *body.lock().unwrap() = json!({"issuer": issuer, "jwks_uri": "https://keys.example/jwks"});
    let cfg = Config::discover(&format!("{issuer}/"), AUD).await.unwrap();
    assert_eq!(cfg.jwks_url, "https://keys.example/jwks");
    *body.lock().unwrap() = json!({"issuer": "https://evil.example", "jwks_uri": "https://x"});
    assert_eq!(
        Config::discover(&issuer, AUD).await.unwrap_err(),
        Error::Issuer
    );
}

#[tokio::test]
async fn custom_check_rejects() {
    let f = fixture(Duration::from_secs(300)).await;
    let v = f.v.with_check(|p| {
        (p.organization_id.as_deref() == Some("org-9"))
            .then_some(())
            .ok_or_else(|| "wrong tenant".to_string())
    });
    assert!(v.validate(&sign(&f.k1, &claims())).await.is_ok());
    let mut other = claims();
    other["org_id"] = json!("org-1");
    assert_eq!(
        v.validate(&sign(&f.k1, &other)).await.unwrap_err(),
        Error::Rejected("wrong tenant".into())
    );
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn axum_extractor() {
    use crate::axum::{Authenticated, Rejection};
    use ::axum::extract::FromRequestParts;
    use ::axum::response::IntoResponse;
    let f = fixture(Duration::from_secs(300)).await;
    let token = sign(&f.k1, &claims());
    let state = Arc::new(f.v);
    let parts = |auth: &str| {
        ::axum::http::Request::builder()
            .header("authorization", auth)
            .body(())
            .unwrap()
            .into_parts()
            .0
    };
    let a = Authenticated::from_request_parts(&mut parts(&format!("Bearer {token}")), &state)
        .await
        .unwrap();
    assert_eq!(a.0.subject, "u-1");
    assert!(a.require_role("user").is_ok());
    assert!(a.require_role("places.editor").is_err());
    assert!(a
        .require_client_role("lokoon-places-api", "places.editor")
        .is_ok());
    assert!(a
        .require_client_role("lokoon-events-api", "places.editor")
        .is_err());
    let lower =
        Authenticated::from_request_parts(&mut parts(&format!("bearer {token}")), &state).await;
    assert!(lower.is_ok(), "auth scheme is case-insensitive");
    let denied: Rejection = a.require_scope("admin").unwrap_err();
    assert_eq!(denied.into_response().status(), 403);
    let bad = Authenticated::from_request_parts(&mut parts("Bearer junk"), &state)
        .await
        .err()
        .unwrap()
        .into_response();
    assert_eq!(bad.status(), 401);
    assert!(bad.headers().contains_key("www-authenticate"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_keys_served_while_refresh_hangs() {
    let f = fixture(Duration::from_millis(1)).await;
    let token = sign(&f.k1, &claims());
    f.v.validate(&token).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await; // cache now stale
    *f.body.lock().unwrap() = json!({"hang": true});
    let v = Arc::new(f.v);
    let (v2, t2) = (v.clone(), token.clone());
    tokio::spawn(async move { v2.validate(&t2).await }); // takes the refresh, hangs on the IdP
    tokio::time::sleep(Duration::from_millis(50)).await;
    let start = std::time::Instant::now();
    v.validate(&token).await.unwrap();
    assert!(
        start.elapsed() < Duration::from_millis(300),
        "queued behind a hanging refresh: {:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn client_credentials_retries_overload_and_caches_short_tokens() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let calls = Arc::new(StdMutex::new(0u32));
    let seen = calls.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let n = {
                let mut c = seen.lock().unwrap();
                *c += 1;
                *c
            };
            let resp = if n == 1 {
                "HTTP/1.1 503 Service Unavailable\r\nretry-after: 0\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
            } else {
                let b = r#"{"access_token":"t1","expires_in":20}"#;
                format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}", b.len())
            };
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    let cc = ClientCredentials::new(&format!("http://{addr}"), "c", "s");
    assert_eq!(cc.token().await.unwrap(), "t1");
    assert_eq!(cc.token().await.unwrap(), "t1");
    assert_eq!(
        *calls.lock().unwrap(),
        2,
        "one retry, then served from cache"
    );
}
