//! Passwords, hashing, PKCE, sealed (HMAC-signed) blobs, TOTP, encryption, and the RS256 key ring.

use std::sync::OnceLock;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, Context, Result};
use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::{Rng, RngCore};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use sqlx::PgConnection;
use subtle::ConstantTimeEq;

pub fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn sha256_hex(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// 256-bit random URL-safe token (codes, refresh tokens, session cookies).
pub fn new_token() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    b64url(&buf)
}

pub fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    ct_eq(&b64url(&Sha256::digest(verifier.as_bytes())), challenge)
}

pub fn pkce_challenge(verifier: &str) -> String {
    b64url(&Sha256::digest(verifier.as_bytes()))
}

pub fn at_hash(access_token: &str) -> String {
    b64url(&Sha256::digest(access_token.as_bytes())[..16])
}

// ---------- passwords ----------

pub fn hash_password(password: &str) -> String {
    Argon2::default()
        .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
        .expect("argon2 hashing cannot fail with default params")
        .to_string()
}

fn dummy_hash() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| hash_password("not-a-real-password-0000"))
}

/// `$pbkdf2-sha256$i=27500$<b64 salt>$<b64 hash>` (and sha512) — imported Keycloak hashes.
fn verify_pbkdf2(stored: &str, password: &str) -> Option<bool> {
    let mut parts = stored.split('$').skip(1);
    let alg = parts.next()?;
    let iters: u32 = parts.next()?.strip_prefix("i=")?.parse().ok()?;
    let salt = STANDARD.decode(parts.next()?).ok()?;
    let expected = STANDARD.decode(parts.next()?).ok()?;
    let mut out = vec![0u8; expected.len()];
    match alg {
        "pbkdf2-sha256" => {
            pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iters, &mut out)
        }
        "pbkdf2-sha512" => {
            pbkdf2::pbkdf2_hmac::<Sha512>(password.as_bytes(), &salt, iters, &mut out)
        }
        "pbkdf2" => pbkdf2::pbkdf2_hmac::<Sha1>(password.as_bytes(), &salt, iters, &mut out),
        _ => return None,
    }
    Some(out.ct_eq(&expected).into())
}

/// Always runs one hash verification so timing doesn't reveal whether the account exists.
pub fn verify_password(stored: Option<&str>, password: &str) -> bool {
    let hash = stored.unwrap_or_else(|| dummy_hash());
    let ok = if hash.starts_with("$pbkdf2") {
        verify_pbkdf2(hash, password).unwrap_or(false)
    } else {
        PasswordHash::new(hash)
            .map(|h| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &h)
                    .is_ok()
            })
            .unwrap_or(false)
    };
    ok && stored.is_some()
}

/// Imported hashes (pbkdf2, non-default argon2 params) get upgraded on the next successful login.
pub fn needs_rehash(stored: &str) -> bool {
    !stored.starts_with("$argon2id$v=19$m=19456,t=2,p=1$")
}

/// length(12..128), upper, lower, digit, special, not username/email.
pub fn policy_errors(password: &str, username: &str, email: &str) -> Vec<&'static str> {
    let len = password.chars().count();
    let lower = password.to_lowercase();
    [
        ((12..=128).contains(&len), "Use 12 to 128 characters."),
        (
            password.chars().any(char::is_uppercase),
            "Add an uppercase letter.",
        ),
        (
            password.chars().any(char::is_lowercase),
            "Add a lowercase letter.",
        ),
        (password.chars().any(|c| c.is_ascii_digit()), "Add a digit."),
        (
            password.chars().any(|c| !c.is_alphanumeric()),
            "Add a special character.",
        ),
        (
            lower != username.to_lowercase() && lower != email.to_lowercase(),
            "Don't reuse your username or email.",
        ),
    ]
    .into_iter()
    .filter(|(ok, _)| !ok)
    .map(|(_, msg)| msg)
    .collect()
}

// ---------- sealed blobs: HMAC-SHA256, purpose-bound, expiring ----------

fn mac(secret: &str, purpose: &str, body: &str) -> String {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(format!("{purpose}:{secret}").as_bytes())
        .expect("any key length");
    m.update(body.as_bytes());
    b64url(&m.finalize().into_bytes())
}

/// Sign `value` for `purpose` (a blob sealed for one purpose never opens for another).
pub fn seal(mut value: Value, secret: &str, purpose: &str, ttl: i64) -> String {
    let now = chrono::Utc::now().timestamp();
    value["iat"] = json!(now);
    value["exp"] = json!(now + ttl);
    let body = b64url(value.to_string().as_bytes());
    let sig = mac(secret, purpose, &body);
    format!("{body}.{sig}")
}

pub fn open(blob: &str, secret: &str, purpose: &str) -> Option<Value> {
    let (body, sig) = blob.split_once('.')?;
    if !ct_eq(sig, &mac(secret, purpose, body)) {
        return None;
    }
    let data: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).ok()?).ok()?;
    (chrono::Utc::now().timestamp() < data["exp"].as_i64()?).then_some(data)
}

// ---------- TOTP (RFC 6238: SHA1, 6 digits, 30 s) and recovery codes ----------

/// Keycloak-compatible: the secret is a 20-char ASCII string and the HMAC key is its raw bytes;
/// authenticator apps get base32(raw). Imported Keycloak OTP credentials keep working.
pub fn new_totp_secret() -> String {
    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..20)
        .map(|_| ALNUM[rng.gen_range(0..ALNUM.len())] as char)
        .collect()
}

pub fn totp_display_key(raw: &str) -> String {
    data_encoding::BASE32_NOPAD.encode(raw.as_bytes())
}

pub fn totp_at(key: &[u8], counter: u64) -> String {
    let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("any key length");
    m.update(&counter.to_be_bytes());
    let h = m.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    format!("{:06}", bin % 1_000_000)
}

/// Returns the matched time-step if `code` is valid within ±1 step and newer than `last_used`.
pub fn totp_verify(raw: &str, code: &str, last_used: Option<u64>) -> Option<u64> {
    let code = code.trim().replace(' ', "");
    let now = (chrono::Utc::now().timestamp() / 30) as u64;
    [now.saturating_sub(1), now, now + 1]
        .into_iter()
        .filter(|c| last_used.is_none_or(|l| *c > l))
        .find(|c| ct_eq(&totp_at(raw.as_bytes(), *c), &code))
}

pub fn new_recovery_codes() -> Vec<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::thread_rng();
    (0..10)
        .map(|_| {
            let s: String = (0..10)
                .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
                .collect();
            format!("{}-{}", &s[..5], &s[5..])
        })
        .collect()
}

pub fn normalize_recovery_code(code: &str) -> String {
    code.trim().to_uppercase().replace([' ', '-'], "")
}

// ---------- AES-256-GCM for secrets at rest ----------

fn cipher(secret: &str) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(&Sha256::digest(secret.as_bytes())).expect("32-byte key")
}

pub fn encrypt(secret: &str, plain: &[u8]) -> Result<String> {
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ct = cipher(secret)
        .encrypt(Nonce::from_slice(&nonce), plain)
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok(STANDARD.encode([nonce.as_slice(), &ct].concat()))
}

pub fn decrypt(secret: &str, stored: &str) -> Result<Vec<u8>> {
    let raw = STANDARD.decode(stored)?;
    anyhow::ensure!(raw.len() > 12, "ciphertext too short");
    cipher(secret)
        .decrypt(Nonce::from_slice(&raw[..12]), &raw[12..])
        .map_err(|_| anyhow!("cannot decrypt: AUTH_SECRET_KEY changed?"))
}

// ---------- RS256 key ring (shared by all realms; issuer differs per realm) ----------

pub struct KeyRing {
    pub kid: String,
    encoding: EncodingKey,
    decoding: DecodingKey,
    pub jwks: Value,
    /// kid -> base64 SubjectPublicKeyInfo DER (Keycloak admin /keys `publicKey`).
    pub public_der: std::collections::HashMap<String, String>,
}

fn public_jwk(kid: &str, key: &RsaPrivateKey) -> Value {
    json!({
        "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
        "n": b64url(&key.n().to_bytes_be()), "e": b64url(&key.e().to_bytes_be()),
    })
}

impl KeyRing {
    /// Loads keys, generating the first one if none is active. Caller commits.
    // ponytail: single active key; add rotation (new active + keep old in JWKS) when needed.
    pub async fn load(conn: &mut PgConnection, secret: &str) -> Result<Self> {
        let mut rows: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT kid, private_pem_enc, active FROM signing_keys ORDER BY created_at",
        )
        .fetch_all(&mut *conn)
        .await?;
        if !rows.iter().any(|r| r.2) {
            let key =
                tokio::task::spawn_blocking(|| RsaPrivateKey::new(&mut rand::thread_rng(), 2048))
                    .await??;
            let pem = key.to_pkcs8_pem(LineEnding::LF)?;
            let kid = new_token()[..22].to_string();
            let enc = encrypt(secret, pem.as_bytes())?;
            sqlx::query("INSERT INTO signing_keys (kid, private_pem_enc) VALUES ($1, $2)")
                .bind(&kid)
                .bind(&enc)
                .execute(&mut *conn)
                .await?;
            rows.push((kid, enc, true));
        }
        let mut keys = Vec::new();
        for (kid, enc, active) in &rows {
            let pem = String::from_utf8(decrypt(secret, enc)?)?;
            keys.push((
                kid.clone(),
                RsaPrivateKey::from_pkcs8_pem(&pem)?,
                pem,
                *active,
            ));
        }
        let (kid, key, pem, _) = keys.iter().rev().find(|k| k.3).context("no active key")?;
        Ok(KeyRing {
            kid: kid.clone(),
            encoding: EncodingKey::from_rsa_pem(pem.as_bytes())?,
            decoding: DecodingKey::from_rsa_components(
                &b64url(&key.n().to_bytes_be()),
                &b64url(&key.e().to_bytes_be()),
            )?,
            jwks: json!({ "keys": keys.iter().map(|(k, key, _, _)| public_jwk(k, key)).collect::<Vec<_>>() }),
            public_der: keys
                .iter()
                .filter_map(|(k, key, _, _)| {
                    key.to_public_key()
                        .to_public_key_der()
                        .ok()
                        .map(|d| (k.clone(), STANDARD.encode(d.as_bytes())))
                })
                .collect(),
        })
    }

    pub fn sign(&self, claims: &Value) -> Result<String> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        Ok(jsonwebtoken::encode(&header, claims, &self.encoding)?)
    }

    /// Verify a token this service issued (any audience).
    pub fn verify(&self, token: &str, issuer: &str, check_exp: bool) -> Option<Value> {
        let mut v = Validation::new(Algorithm::RS256);
        v.set_issuer(&[issuer]);
        v.validate_aud = false;
        v.validate_exp = check_exp;
        v.leeway = 5;
        v.set_required_spec_claims(if check_exp {
            &["exp", "iss", "sub"][..]
        } else {
            &["iss", "sub"][..]
        });
        jsonwebtoken::decode::<Value>(token, &self.decoding, &v)
            .ok()
            .map(|d| d.claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_rfc7636_vector() {
        assert!(pkce_matches(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_matches(
            "wrong",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
    }

    #[test]
    fn passwords_and_policy() {
        let h = hash_password("Correct-Horse-9-Battery");
        assert!(verify_password(Some(&h), "Correct-Horse-9-Battery"));
        assert!(!verify_password(Some(&h), "wrong"));
        assert!(!verify_password(None, "not-a-real-password-0000"));
        assert!(!needs_rehash(&h));
        assert!(policy_errors("Correct-Horse-9-Battery", "a", "b").is_empty());
        assert_eq!(policy_errors("short", "", "").len(), 4);
    }

    #[test]
    fn keycloak_pbkdf2_hash_verifies() {
        // pbkdf2-sha256, 27500 iterations, as stored by Keycloak (secret_data value/salt).
        let salt = b"0123456789abcdef";
        let mut out = [0u8; 64];
        pbkdf2::pbkdf2_hmac::<Sha256>(b"Secret-pass-1", salt, 27500, &mut out);
        let stored = format!(
            "$pbkdf2-sha256$i=27500${}${}",
            STANDARD.encode(salt),
            STANDARD.encode(out)
        );
        assert!(verify_password(Some(&stored), "Secret-pass-1"));
        assert!(!verify_password(Some(&stored), "Secret-pass-2"));
        assert!(needs_rehash(&stored));
    }

    #[test]
    fn sealed_blobs_are_purpose_bound_and_tamper_proof() {
        let blob = seal(json!({"client_id": "x"}), "k", "login", 60);
        assert_eq!(open(&blob, "k", "login").unwrap()["client_id"], "x");
        assert!(open(&blob, "k", "reset-password").is_none());
        assert!(open(&blob, "other", "login").is_none());
        let (body, sig) = blob.split_once('.').unwrap();
        assert!(open(&format!("{body}A.{sig}"), "k", "login").is_none());
        assert!(open(&seal(json!({}), "k", "login", -1), "k", "login").is_none());
    }

    #[test]
    fn totp_rfc6238_vector_and_replay() {
        // RFC 6238 SHA1 secret "12345678901234567890", T=59s -> counter 1 -> 94287082 (8 digits)
        assert_eq!(totp_at(b"12345678901234567890", 1), "287082");
        let secret = new_totp_secret();
        let now = (chrono::Utc::now().timestamp() / 30) as u64;
        let code = totp_at(secret.as_bytes(), now);
        let step = totp_verify(&secret, &code, None).unwrap();
        assert!(
            totp_verify(&secret, &code, Some(step)).is_none(),
            "replay rejected"
        );
        assert!(totp_verify(&secret, "000000", None).is_none() || code == "000000");
    }

    #[test]
    fn recovery_codes_shape() {
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), 10);
        assert_eq!(normalize_recovery_code(&codes[0].to_lowercase()).len(), 10);
    }

    #[test]
    fn encryption_roundtrip() {
        let enc = encrypt("s", b"pem").unwrap();
        assert_eq!(decrypt("s", &enc).unwrap(), b"pem");
        assert!(decrypt("t", &enc).is_err());
    }
}
