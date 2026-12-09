//! Runtime settings from env. Every variable is listed in docs/auth-service-config.md.

use anyhow::{bail, Result};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};

pub const DEV_SECRET: &str = "dev_auth_secret_change_me_0123456789abcdef";
pub const DEV_PLATFORM_ADMIN_SECRET: &str = "dev_platform_admin_secret_change_me";

#[derive(Clone, Debug)]
pub struct Smtp {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub start_tls: bool,
    pub use_tls: bool,
    pub from_address: String,
    pub from_name: String,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub environment: String,
    /// Default realm (seeded with the Lokoon clients).
    pub realm: String,
    /// Browser-facing base URL; issuer = {public_url}/realms/{realm}.
    pub public_url: String,
    /// Signs login state / email links and encrypts keys and MFA secrets at rest.
    pub secret_key: String,
    pub database_url: String,
    pub port: u16,
    pub access_token_ttl: i64,
    pub sso_idle_ttl: i64,
    pub sso_max_ttl: i64,
    pub offline_idle_ttl: i64,
    pub action_token_ttl: i64,
    pub login_max_failures: i32,
    pub login_lockout_seconds: i64,
    pub password_history: i64,
    /// Account-console changes to credentials need a login at most this old.
    pub recent_auth_seconds: i64,
    pub bootstrap_admin_email: String,
    pub bootstrap_admin_password: String,
    /// Client secret of master-realm `lokoon-platform-admin` (cross-realm admin, realm creation).
    pub platform_admin_secret: Option<String>,
    pub smtp: Option<Smtp>,
    pub mfa_roles: Vec<String>,
    /// RabbitMQ for platform events (`iam.events`); None: events stay in the DB / webhooks.
    pub amqp_url: Option<String>,
    pub webhook_urls: Vec<String>,
    pub webhook_secret: String,
    pub events_retention_days: i64,
    /// Per client IP and minute; 0 disables. Interactive: login/register/reset/magic-link POSTs.
    pub rate_limit_interactive: u32,
    /// Token, introspection and revocation endpoints.
    pub rate_limit_token: u32,
    /// Peers whose X-Real-IP is trusted. Empty: private and loopback ranges.
    pub trusted_proxies: Vec<(std::net::IpAddr, u8)>,
    pub db_max_connections: u32,
    pub password_min_length: usize,
    /// Reject passwords found in the Have I Been Pwned corpus (k-anonymity range API).
    pub password_breach_check: bool,
    /// New signing key after this many days (old keys stay in JWKS until retired); 0: never.
    pub key_rotation_days: i64,
    /// Tried in order for SMS codes (`SMS_PROVIDERS`); empty: logged in dev, refused in production.
    pub sms_providers: Vec<crate::phone::SmsProvider>,
    /// Phone numbers must start with one of these (`SMS_ALLOWED_PREFIXES`, e.g. "+977,+1"); empty: any.
    pub sms_allowed_prefixes: Vec<String>,
    /// Sign-up codes per realm and hour that nobody has used yet (`SMS_SIGNUP_PER_HOUR`); 0: no cap.
    /// Anyone can ask for one, so this bounds what SMS pumping can cost.
    pub sms_signup_per_hour: i64,
    /// Google / Apple / Microsoft / GitHub sign-in from the apps' own pages (`SOCIAL_*`).
    pub social: crate::social::Providers,
}

/// "10.0.0.0/8,192.168.1.5" -> [(ip, prefix)]; a bare IP is a /32 (/128).
pub fn parse_cidrs(s: &str) -> Result<Vec<(std::net::IpAddr, u8)>> {
    s.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(|x| {
            let (ip, len) = x.split_once('/').unwrap_or((x, ""));
            let ip: std::net::IpAddr = ip.parse().map_err(|_| anyhow::anyhow!("bad CIDR {x}"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = if len.is_empty() {
                max
            } else {
                len.parse().map_err(|_| anyhow::anyhow!("bad CIDR {x}"))?
            };
            anyhow::ensure!(len <= max, "bad CIDR {x}");
            Ok((ip, len))
        })
        .collect()
}

pub fn in_cidr(ip: std::net::IpAddr, (net, len): (std::net::IpAddr, u8)) -> bool {
    use std::net::IpAddr::{V4, V6};
    match (ip, net) {
        (V4(a), V4(b)) => {
            let m = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            u32::from(a) & m == u32::from(b) & m
        }
        (V6(a), V6(b)) => {
            let m = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            u128::from(a) & m == u128::from(b) & m
        }
        _ => false,
    }
}

fn var(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default.into())
}

fn num<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn flag(name: &str, default: bool) -> bool {
    var(name, if default { "true" } else { "false" }).eq_ignore_ascii_case("true")
}

pub fn is_placeholder(v: &str) -> bool {
    let l = v.to_lowercase();
    l.is_empty()
        || l.contains("change_me")
        || l.contains("changeme")
        || l.starts_with("replace-with")
        || l.starts_with("dev_")
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let enc = |s: String| utf8_percent_encode(&s, NON_ALPHANUMERIC).to_string();
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            format!(
                "postgres://{}:{}@{}:{}/{}",
                enc(var("AUTH_DB_USER", "lokoon_auth_user")),
                enc(var("AUTH_DB_PASSWORD", "dev_auth_db_pass_change_me")),
                var("POSTGRES_HOST", "postgres"),
                var("POSTGRES_PORT", "5432"),
                var("AUTH_DB_NAME", "lokoon_auth"),
            )
        });
        let environment = var("ENVIRONMENT", "development");
        let production = environment == "production";
        let smtp_host = var("SMTP_HOST", "");
        let smtp = (!smtp_host.is_empty()).then(|| Smtp {
            host: smtp_host,
            port: num("SMTP_PORT", 587),
            username: var("SMTP_USERNAME", ""),
            password: var("SMTP_PASSWORD", ""),
            start_tls: flag("SMTP_START_TLS", true),
            use_tls: flag("SMTP_USE_TLS", false),
            from_address: var("SMTP_FROM_ADDRESS", "no-reply@lokoon.local"),
            from_name: var("SMTP_FROM_NAME", "Lokoon Identity"),
        });
        let platform_admin_secret = match std::env::var("AUTH_PLATFORM_ADMIN_SECRET") {
            Ok(v) if !v.trim().is_empty() => Some(v),
            // Production: no cross-realm admin unless an operator explicitly provisions one.
            _ if production => None,
            _ => Some(DEV_PLATFORM_ADMIN_SECRET.into()),
        };
        let cfg = Config {
            environment,
            realm: var("AUTH_REALM", "lokoon"),
            public_url: var("AUTH_PUBLIC_URL", "http://localhost:8005")
                .trim_end_matches('/')
                .into(),
            secret_key: var("AUTH_SECRET_KEY", DEV_SECRET),
            database_url,
            port: num("PORT", 8005),
            access_token_ttl: num("ACCESS_TOKEN_TTL", 300),
            sso_idle_ttl: num("SSO_IDLE_TTL", 1800),
            sso_max_ttl: num("SSO_MAX_TTL", 28800),
            offline_idle_ttl: num("OFFLINE_IDLE_TTL", 2_592_000),
            action_token_ttl: num("ACTION_TOKEN_TTL", 43_200),
            login_max_failures: num("LOGIN_MAX_FAILURES", 5),
            login_lockout_seconds: num("LOGIN_LOCKOUT_SECONDS", 900),
            password_history: num("PASSWORD_HISTORY", 5),
            recent_auth_seconds: num("RECENT_AUTH_SECONDS", 600),
            bootstrap_admin_email: var("BOOTSTRAP_ADMIN_EMAIL", "").to_lowercase(),
            bootstrap_admin_password: var("BOOTSTRAP_ADMIN_PASSWORD", ""),
            platform_admin_secret,
            smtp,
            mfa_roles: var(
                "MFA_REQUIRED_ROLES",
                "mfa_required,super_admin,platform_admin,security_admin,iam_admin,support_admin,auditor",
            )
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
            amqp_url: Some(var("RABBITMQ_URL", "")).filter(|v| !v.is_empty()),
            webhook_urls: var("EVENT_WEBHOOK_URLS", "")
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            webhook_secret: var("EVENT_WEBHOOK_SECRET", ""),
            events_retention_days: num("EVENTS_RETENTION_DAYS", 90),
            rate_limit_interactive: num("RATE_LIMIT_INTERACTIVE_PER_MINUTE", 30),
            rate_limit_token: num("RATE_LIMIT_TOKEN_PER_MINUTE", 600),
            trusted_proxies: parse_cidrs(&var("TRUSTED_PROXIES", ""))?,
            db_max_connections: num("DB_MAX_CONNECTIONS", 20),
            password_min_length: num("PASSWORD_MIN_LENGTH", 12),
            password_breach_check: flag("PASSWORD_BREACH_CHECK", false),
            key_rotation_days: num("SIGNING_KEY_ROTATION_DAYS", 90),
            sms_providers: crate::phone::providers_from_env()?,
            sms_allowed_prefixes: var("SMS_ALLOWED_PREFIXES", "")
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            sms_signup_per_hour: num("SMS_SIGNUP_PER_HOUR", 50),
            social: crate::social::from_env(production)?,
        };
        if !cfg.webhook_urls.is_empty() && cfg.webhook_secret.len() < 32 {
            bail!("EVENT_WEBHOOK_SECRET (32+ chars) is required when EVENT_WEBHOOK_URLS is set");
        }
        if production {
            if cfg.secret_key == DEV_SECRET || cfg.secret_key.len() < 32 {
                bail!("AUTH_SECRET_KEY must be a unique value of 32+ chars in production");
            }
            if cfg
                .platform_admin_secret
                .as_deref()
                .is_some_and(is_placeholder)
            {
                bail!("AUTH_PLATFORM_ADMIN_SECRET is a dev placeholder");
            }
            if !cfg.public_url.starts_with("https://") {
                bail!("AUTH_PUBLIC_URL must be https in production");
            }
            match &cfg.smtp {
                None => {
                    bail!("SMTP_HOST is required in production (verification and reset emails)")
                }
                Some(s)
                    if s.host.contains("mailpit") || s.from_address.ends_with("lokoon.local") =>
                {
                    bail!("SMTP settings are dev placeholders")
                }
                _ => {}
            }
        }
        Ok(cfg)
    }

    pub fn is_production(&self) -> bool {
        self.environment == "production"
    }

    pub fn issuer(&self, realm: &str) -> String {
        format!("{}/realms/{}", self.public_url, realm)
    }

    /// Passkeys' relying-party id: WEBAUTHN_RP_ID (e.g. lokoon.com, so apps on its subdomains can
    /// use them), else the public URL's host.
    pub fn rp_id(&self) -> String {
        if let Ok(id) = std::env::var("WEBAUTHN_RP_ID") {
            if !id.trim().is_empty() {
                return id.trim().to_ascii_lowercase();
            }
        }
        url::Url::parse(&self.public_url)
            .ok()
            .and_then(|u| u.host_str().map(String::from))
            .unwrap_or_else(|| "localhost".into())
    }
}
