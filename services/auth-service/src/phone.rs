//! Phone numbers: one-time SMS codes, sent through an ordered list of SMS providers.
//!
//! `SMS_PROVIDERS=a,b,c` is tried in order. A provider that fails, times out, or has reached its
//! `SMS_<NAME>_DAILY_LIMIT` or `SMS_<NAME>_MONTHLY_LIMIT` (counted in Postgres, so across replicas)
//! passes the message to the next one: put free tiers first and paid ones after. Each provider reads its settings from
//! `SMS_<NAME>_*` (see docs/auth-service-config.md); `SMS_<NAME>_TYPE` defaults to the name.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use anyhow::{bail, Result};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use rand::Rng;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::config::Config;
use crate::crypto::{ct_eq, sha256_hex};

pub const CODE_TTL_MINUTES: i64 = 10;

/// `/metrics` counters: texts delivered, provider hand-offs (error, timeout or limit), texts no
/// provider could deliver (alert on this one).
pub static SENT: AtomicU64 = AtomicU64::new(0);
pub static FALLBACKS: AtomicU64 = AtomicU64::new(0);
pub static UNDELIVERED: AtomicU64 = AtomicU64::new(0);

/// Whether texts can go out: in production only with a provider (dev logs them instead). Phone
/// features count as off without it, so apps don't offer a sign-in that can never arrive.
pub fn ready(cfg: &Config) -> bool {
    !cfg.is_production() || !cfg.sms_providers.is_empty()
}
const MAX_ATTEMPTS: i32 = 5;
const RESEND_SECONDS: i64 = 60;
/// Per number and per account: caps SMS cost if someone tries to pump messages.
const MAX_PER_HOUR: i64 = 5;
const KINDS: &[&str] = &["twilio", "vonage", "textbelt", "http"];

#[derive(Clone, Debug)]
pub struct SmsProvider {
    pub name: String,
    pub kind: String,
    /// Messages per day (UTC); 0: no limit.
    pub daily_limit: i64,
    /// Messages per calendar month (UTC); 0: no limit.
    pub monthly_limit: i64,
    /// `SMS_<NAME>_<KEY>` values, keys lowercased.
    pub opts: HashMap<String, String>,
}

impl SmsProvider {
    fn opt(&self, key: &str) -> &str {
        self.opts.get(key).map(String::as_str).unwrap_or("")
    }
}

pub fn providers_from_env() -> Result<Vec<SmsProvider>> {
    let list = std::env::var("SMS_PROVIDERS").unwrap_or_default();
    let env: Vec<(String, String)> = std::env::vars().collect();
    list.split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(|name| {
            let prefix = format!("SMS_{}_", name.to_uppercase().replace('-', "_"));
            let opts: HashMap<String, String> = env
                .iter()
                .filter_map(|(k, v)| Some((k.strip_prefix(&prefix)?.to_lowercase(), v.clone())))
                .collect();
            let kind = opts
                .get("type")
                .cloned()
                .unwrap_or_else(|| name.to_lowercase());
            let limit = |key: &str| -> Result<i64> {
                match opts.get(key).map(|v| v.trim()) {
                    None | Some("") => Ok(0),
                    Some(v) => v.parse().ok().filter(|n| *n >= 0).ok_or_else(|| {
                        anyhow::anyhow!("{prefix}{} must be a whole number", key.to_uppercase())
                    }),
                }
            };
            let p = SmsProvider {
                name: name.to_string(),
                daily_limit: limit("daily_limit")?,
                monthly_limit: limit("monthly_limit")?,
                kind,
                opts,
            };
            let need: &[&str] = match p.kind.as_str() {
                "twilio" => &["account_sid", "auth_token", "from"],
                "vonage" => &["api_key", "api_secret", "from"],
                "textbelt" => &["key"],
                "http" => &["url"],
                k => bail!(
                    "SMS provider {name}: unknown type {k} (one of {})",
                    KINDS.join(", ")
                ),
            };
            for key in need {
                if p.opt(key).is_empty() {
                    bail!("SMS provider {name} needs {prefix}{}", key.to_uppercase());
                }
            }
            let url = p.opt("url");
            if !url.is_empty() && !plaintext_ok(url) {
                bail!("{prefix}URL must be https:// (http only to a private or loopback address)");
            }
            Ok(p)
        })
        .collect()
}

/// Codes travel in the request: plain http only inside a private network (an SMS gateway phone on
/// the LAN, a sidecar), never across the internet.
fn plaintext_ok(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else {
        return false;
    };
    match (u.scheme(), u.host()) {
        ("https", _) => true,
        ("http", Some(url::Host::Ipv4(ip))) => ip.is_private() || ip.is_loopback(),
        ("http", Some(url::Host::Ipv6(ip))) => ip.is_loopback(),
        ("http", Some(url::Host::Domain(d))) => {
            d == "localhost"
                || d.ends_with(".local")
                || d.ends_with(".internal")
                || !d.contains('.')
        }
        _ => false,
    }
}

/// E.164 (`+` and 8–15 digits; spaces, dashes, dots and brackets ignored), limited to
/// `SMS_ALLOWED_PREFIXES` when set (keeps SMS spend to the countries you serve).
pub fn normalize(cfg: &Config, raw: &str) -> Option<String> {
    let s: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '.' | '(' | ')'))
        .collect();
    let digits = s.strip_prefix('+')?;
    let ok = (8..=15).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !digits.starts_with('0');
    (ok && (cfg.sms_allowed_prefixes.is_empty()
        || cfg
            .sms_allowed_prefixes
            .iter()
            .any(|p| s.starts_with(p.as_str()))))
    .then_some(s)
}

fn code_hash(cfg: &Config, phone: &str, code: &str) -> String {
    sha256_hex(&format!("{}:{phone}:{code}", cfg.secret_key))
}

/// A new 6-digit code for `phone` (`user_id` None: a sign-up code, no account yet), or None when this number or account asked too recently or
/// too often. The caller sends it.
pub async fn issue(
    conn: &mut PgConnection,
    cfg: &Config,
    realm: &str,
    phone: &str,
    purpose: &str,
    user_id: Option<Uuid>,
) -> Result<Option<String>> {
    // ponytail: purge on write; a periodic job if this table ever gets big.
    sqlx::query("DELETE FROM phone_codes WHERE created_at < now() - interval '1 day'")
        .execute(&mut *conn)
        .await?;
    let (recent, last_hour): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE created_at > now() - make_interval(secs => $4)),
                count(*) FILTER (WHERE created_at > now() - interval '1 hour')
         FROM phone_codes WHERE realm = $1 AND (phone = $2 OR user_id = $3)",
    )
    .bind(realm)
    .bind(phone)
    .bind(user_id)
    .bind(RESEND_SECONDS as f64)
    .fetch_one(&mut *conn)
    .await?;
    if recent > 0 || last_hour >= MAX_PER_HOUR {
        return Ok(None);
    }
    let code = format!("{:06}", rand::thread_rng().gen_range(0..1_000_000));
    sqlx::query(
        "INSERT INTO phone_codes (realm, phone, purpose, user_id, code_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(mins => $6))",
    )
    .bind(realm)
    .bind(phone)
    .bind(purpose)
    .bind(user_id)
    .bind(code_hash(cfg, phone, &code))
    .bind(CODE_TTL_MINUTES as i32)
    .execute(&mut *conn)
    .await?;
    Ok(Some(code))
}

/// Checks the newest live code for `phone`. None: no usable code (expired, used, or out of
/// attempts). Some((code id, user (None: a sign-up code), matched)). A match doesn't use the code up: call `consume` once
/// the whole sign-in has succeeded (a multi-step sign-in sends it again with each step).
pub async fn check(
    conn: &mut PgConnection,
    cfg: &Config,
    realm: &str,
    phone: &str,
    purpose: &str,
    owner: Option<Uuid>,
    code: &str,
) -> Result<Option<(i64, Option<Uuid>, bool)>> {
    // `owner`: only that account's codes, so another account asking for codes to the same number
    // can't shadow (or burn the attempts of) yours.
    // Every check takes an attempt in one statement first, so parallel guesses can't exceed the cap.
    let row: Option<(i64, Option<Uuid>, String)> = sqlx::query_as(
        "UPDATE phone_codes SET attempts = attempts + 1
         WHERE id = (SELECT id FROM phone_codes WHERE realm = $1 AND phone = $2 AND purpose = $3
                     AND ($5::uuid IS NULL OR user_id = $5)
                     AND expires_at > now() ORDER BY created_at DESC LIMIT 1)
           AND attempts < $4
         RETURNING id, user_id, code_hash",
    )
    .bind(realm)
    .bind(phone)
    .bind(purpose)
    .bind(MAX_ATTEMPTS)
    .bind(owner)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((id, user_id, hash)) = row else {
        return Ok(None);
    };
    let code = code.trim();
    if code.is_empty() || !ct_eq(&hash, &code_hash(cfg, phone, code)) {
        return Ok(Some((id, user_id, false)));
    }
    // Right code: give the attempt back.
    sqlx::query("UPDATE phone_codes SET attempts = attempts - 1 WHERE id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    Ok(Some((id, user_id, true)))
}

/// Uses a checked code up. False if another request already did (single use, also under a race).
pub async fn consume(conn: &mut PgConnection, id: i64) -> Result<bool> {
    Ok(sqlx::query("DELETE FROM phone_codes WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected()
        == 1)
}

pub fn code_text(code: &str) -> String {
    format!("{code} is your Lokoon code. It expires in {CODE_TTL_MINUTES} minutes. Never share it.")
}

/// Sends through the first provider that works and is under its daily and monthly limits.
pub async fn send(
    cfg: &Config,
    pool: &PgPool,
    http: &reqwest::Client,
    to: &str,
    text: &str,
) -> Result<()> {
    if cfg.sms_providers.is_empty() {
        if cfg.is_production() {
            bail!("no SMS provider configured (SMS_PROVIDERS)");
        }
        tracing::warn!("SMS not configured (dev): to {to}: {text}");
        return Ok(());
    }
    for p in &cfg.sms_providers {
        if !reserve(pool, p).await? {
            FALLBACKS.fetch_add(1, Relaxed);
            tracing::info!(
                "SMS provider {} reached its daily or monthly limit; trying the next",
                p.name
            );
            continue;
        }
        match tokio::time::timeout(Duration::from_secs(15), deliver(http, p, to, text)).await {
            Ok(Ok(())) => {
                SENT.fetch_add(1, Relaxed);
                return Ok(());
            }
            Ok(Err(e)) => {
                FALLBACKS.fetch_add(1, Relaxed);
                tracing::warn!("SMS provider {} failed: {e:#}; trying the next", p.name);
                // Not delivered, so it doesn't use up the quota. (A timeout might have been sent: kept.)
                sqlx::query(
                    "UPDATE sms_usage SET sent = sent - 1 WHERE provider = $1 AND day = current_date",
                )
                .bind(&p.name)
                .execute(pool)
                .await?;
            }
            Err(_) => {
                FALLBACKS.fetch_add(1, Relaxed);
                tracing::warn!("SMS provider {} timed out; trying the next", p.name);
            }
        }
    }
    UNDELIVERED.fetch_add(1, Relaxed);
    bail!("every SMS provider failed or reached its limit")
}

/// Counts one message against `p`'s quota if it has room today and this month. One lock per
/// provider makes check-and-count atomic across replicas.
async fn reserve(pool: &PgPool, p: &SmsProvider) -> Result<bool> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('sms_usage:' || $1))")
        .bind(&p.name)
        .execute(&mut *tx)
        .await?;
    let (today, month): (i64, i64) = sqlx::query_as(
        "SELECT coalesce(sum(sent) FILTER (WHERE day = current_date), 0)::bigint,
                coalesce(sum(sent), 0)::bigint
         FROM sms_usage WHERE provider = $1 AND day >= date_trunc('month', current_date)::date",
    )
    .bind(&p.name)
    .fetch_one(&mut *tx)
    .await?;
    if (p.daily_limit > 0 && today >= p.daily_limit)
        || (p.monthly_limit > 0 && month >= p.monthly_limit)
    {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO sms_usage (provider, day, sent) VALUES ($1, current_date, 1)
         ON CONFLICT (provider, day) DO UPDATE SET sent = sms_usage.sent + 1",
    )
    .bind(&p.name)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

fn fill(template: &str, to: &str, text: &str, esc: impl Fn(&str) -> String) -> String {
    template
        .replace("{to_digits}", &esc(to.trim_start_matches('+')))
        .replace("{to}", &esc(to))
        .replace("{text}", &esc(text))
}

fn pct(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

fn json_esc(s: &str) -> String {
    let q = Value::String(s.into()).to_string();
    q[1..q.len() - 1].to_string()
}

async fn deliver(http: &reqwest::Client, p: &SmsProvider, to: &str, text: &str) -> Result<()> {
    let url_or = |default: String| match p.opt("url") {
        "" => default,
        u => u.to_string(),
    };
    let req = match p.kind.as_str() {
        "twilio" => {
            let sid = p.opt("account_sid");
            let from = p.opt("from");
            // A Messaging Service SID (MG…) picks the sender itself.
            let sender = if from.starts_with("MG") {
                "MessagingServiceSid"
            } else {
                "From"
            };
            http.post(url_or(format!(
                "https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
            )))
            .basic_auth(sid, Some(p.opt("auth_token")))
            .form(&[("To", to), (sender, from), ("Body", text)])
        }
        "vonage" => http
            .post(url_or("https://rest.nexmo.com/sms/json".into()))
            .form(&[
                ("api_key", p.opt("api_key")),
                ("api_secret", p.opt("api_secret")),
                ("from", p.opt("from")),
                ("to", to.trim_start_matches('+')),
                ("text", text),
            ]),
        "textbelt" => http
            .post(url_or("https://textbelt.com/text".into()))
            .form(&[("phone", to), ("message", text), ("key", p.opt("key"))]),
        _ => {
            // Any HTTP SMS API: an Android phone running an SMS gateway app, a local carrier, …
            let url = fill(p.opt("url"), to, text, pct);
            let method = match p.opt("method") {
                "" => "POST".to_string(),
                m => m.to_uppercase(),
            };
            let mut r = http.request(method.parse()?, url);
            let body = p.opt("body");
            if !body.is_empty() {
                let ct = match p.opt("content_type") {
                    "" => "application/json",
                    c => c,
                };
                let filled = if ct.contains("json") {
                    fill(body, to, text, json_esc)
                } else {
                    fill(body, to, text, pct)
                };
                r = r.header(reqwest::header::CONTENT_TYPE, ct).body(filled);
            }
            if !p.opt("authorization").is_empty() {
                r = r.header(reqwest::header::AUTHORIZATION, p.opt("authorization"));
            }
            r
        }
    };
    let res = req.send().await?;
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("HTTP {status}");
    }
    // Some APIs answer 200 for failures; check what they say.
    let json = || serde_json::from_str::<Value>(&body).unwrap_or_default();
    let accepted = match p.kind.as_str() {
        "vonage" => json()["messages"][0]["status"] == "0",
        "textbelt" => json()["success"] == true,
        _ => body.contains(p.opt("success_contains")),
    };
    if !accepted {
        bail!(
            "provider refused the message: {}",
            body.chars().take(200).collect::<String>()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_restricts_numbers() {
        let mut cfg = Config::from_env().unwrap();
        cfg.sms_allowed_prefixes = vec![];
        assert_eq!(
            normalize(&cfg, "+977 981-234 5678").as_deref(),
            Some("+9779812345678")
        );
        assert_eq!(
            normalize(&cfg, "+1 (415) 555-0100").as_deref(),
            Some("+14155550100")
        );
        for bad in [
            "9812345678",
            "+0123456789",
            "+12",
            "+1234567890123456",
            "+97798x2345678",
            "",
        ] {
            assert_eq!(normalize(&cfg, bad), None, "{bad}");
        }
        cfg.sms_allowed_prefixes = vec!["+977".into()];
        assert!(normalize(&cfg, "+9779812345678").is_some());
        assert!(normalize(&cfg, "+14155550100").is_none());
    }

    #[test]
    fn plain_http_only_inside_private_networks() {
        for ok in [
            "https://api.example.com/sms",
            "http://192.168.1.50:8080/message",
            "http://127.0.0.1:9000/sms",
            "http://sms-gateway:9000/sms",
            "http://phone.local/x",
        ] {
            assert!(plaintext_ok(ok), "{ok}");
        }
        for bad in [
            "http://api.example.com/sms",
            "http://8.8.8.8/sms",
            "ftp://x/y",
            "nope",
        ] {
            assert!(!plaintext_ok(bad), "{bad}");
        }
    }

    #[test]
    fn templates_escape_for_their_context() {
        assert_eq!(
            fill(
                "https://x/?to={to}&d={to_digits}&m={text}",
                "+977981",
                "a&b c",
                pct
            ),
            "https://x/?to=%2B977981&d=977981&m=a%26b%20c"
        );
        assert_eq!(
            fill(r#"{"m":"{text}"}"#, "+1", "say \"hi\"", json_esc),
            r#"{"m":"say \"hi\""}"#
        );
    }
}
