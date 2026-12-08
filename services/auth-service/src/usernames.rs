//! Usernames: validation rules and a public availability check.
//!
//! The availability check goes through a per-replica bloom filter of every `(realm, lower(username))`.
//! A miss means "definitely free" and costs no DB query. A hit is confirmed against the
//! `users_realm_username` unique index, which stays the only authority: a stale filter (a user created on
//! another replica in the last poll interval) can at worst say "available" for a name the INSERT then refuses.

use std::hash::{BuildHasher, Hash};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use sqlx::PgPool;

use crate::oidc::{AppState, Params};

const RESERVED: [&str; 16] = [
    "admin",
    "administrator",
    "root",
    "system",
    "support",
    "security",
    "help",
    "lokoon",
    "api",
    "www",
    "account",
    "settings",
    "me",
    "null",
    "undefined",
    "anonymous",
];

/// 3–32 of `a-z 0-9 . _ -`, starting and ending with a letter or digit, not reserved.
/// Returns the canonical (lower-case) form. No `@`, so a chosen username never looks like
/// an email (accounts without a chosen username use their email as username).
pub fn validate(raw: &str) -> Result<String, &'static str> {
    let u = raw.trim().to_ascii_lowercase();
    let ok_char =
        |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-');
    let edge = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    if !(3..=32).contains(&u.len())
        || !u.chars().all(ok_char)
        || !edge(u.chars().next())
        || !edge(u.chars().last())
    {
        return Err("Usernames are 3–32 letters, digits, '.', '_' or '-', starting and ending with a letter or digit.");
    }
    if RESERVED.contains(&u.as_str()) {
        return Err("That username is reserved.");
    }
    Ok(u)
}

/// Fixed-size bloom filter (double hashing, k probes). ~1 % false positives at `capacity` items.
struct Bloom {
    bits: Vec<u64>,
    k: u32,
    hasher: std::collections::hash_map::RandomState,
}

impl Bloom {
    fn new(capacity: usize) -> Self {
        let m = (capacity.max(1024) as f64 * 9.6).ceil() as usize; // -ln(0.01)/ln(2)^2 bits per item
        Bloom {
            bits: vec![0; m.div_ceil(64)],
            k: 7,
            hasher: Default::default(),
        }
    }
    fn probes(&self, realm: &str, name: &str) -> impl Iterator<Item = usize> + '_ {
        let h = |salt: u8| {
            let mut s = self.hasher.build_hasher();
            (salt, realm, name).hash(&mut s);
            std::hash::Hasher::finish(&s)
        };
        let (a, b, m) = (h(0), h(1) | 1, self.bits.len() as u64 * 64);
        (0..self.k as u64).map(move |i| (a.wrapping_add(i.wrapping_mul(b)) % m) as usize)
    }
    fn insert(&mut self, realm: &str, name: &str) {
        let idx: Vec<usize> = self.probes(realm, name).collect();
        for i in idx {
            self.bits[i / 64] |= 1 << (i % 64);
        }
    }
    fn contains(&self, realm: &str, name: &str) -> bool {
        self.probes(realm, name)
            .all(|i| self.bits[i / 64] & (1 << (i % 64)) != 0)
    }
}

struct Index {
    bloom: Bloom,
    capacity: usize,
    len: usize,
    loaded: bool,
}

fn index() -> &'static RwLock<Index> {
    static I: OnceLock<RwLock<Index>> = OnceLock::new();
    I.get_or_init(|| {
        RwLock::new(Index {
            bloom: Bloom::new(0),
            capacity: 0,
            len: 0,
            loaded: false,
        })
    })
}

/// Record a username this replica just created, so it's "taken" here before the next poll.
pub fn remember(realm: &str, username: &str) {
    let mut i = index().write().unwrap_or_else(|e| e.into_inner());
    i.bloom.insert(realm, &username.to_lowercase());
    i.len += 1;
}

/// Full load, then incremental by `created_at` every few seconds. Rebuilds when the set outgrows the
/// filter (false-positive rate would climb) and hourly (drops deleted users).
pub async fn maintain(pool: PgPool) {
    let mut since: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut built = std::time::Instant::now();
    loop {
        let full = since.is_none();
        let rows: Result<Vec<(String, String, chrono::DateTime<chrono::Utc>)>, _> = sqlx::query_as(
            "SELECT realm, lower(username), created_at FROM users
             WHERE $1::timestamptz IS NULL OR created_at >= $1 - interval '2 seconds'",
        )
        .bind(since)
        .fetch_all(&pool)
        .await;
        match rows {
            Ok(rows) => {
                let mut i = index().write().unwrap_or_else(|e| e.into_inner());
                if full {
                    let capacity = (rows.len() * 2).max(100_000);
                    *i = Index {
                        bloom: Bloom::new(capacity),
                        capacity,
                        len: 0,
                        loaded: true,
                    };
                }
                for (realm, name, at) in &rows {
                    i.bloom.insert(realm, name);
                    since = since.max(Some(*at));
                }
                i.len += rows.len();
                since = since.or(Some(chrono::Utc::now()));
                if i.len > i.capacity || built.elapsed() > Duration::from_secs(3600) {
                    since = None;
                    built = std::time::Instant::now();
                    continue;
                }
            }
            Err(e) => tracing::warn!("username index refresh failed: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// `GET /realms/{realm}/username-available?username=…` → `{"available": bool, "reason"?: str}`.
/// Usernames are public handles; emails are never checkable here (no account enumeration by email).
async fn available(
    State(st): State<Arc<AppState>>,
    Path(realm): Path<String>,
    Query(q): Query<Params>,
) -> crate::oidc::R {
    let name = match validate(crate::oidc::p(&q, "username")) {
        Ok(n) => n,
        Err(reason) => {
            return Ok(Json(json!({ "available": false, "reason": reason })).into_response())
        }
    };
    let maybe_taken = {
        let i = index().read().unwrap_or_else(|e| e.into_inner());
        !i.loaded || i.bloom.contains(&realm, &name)
    };
    let taken = maybe_taken
        && sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM users WHERE realm = $1 AND lower(username) = $2)",
        )
        .bind(&realm)
        .bind(&name)
        .fetch_one(&st.pool)
        .await?;
    if !taken && !crate::oidc::realm_exists(&st, &realm).await? {
        return Ok((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Realm does not exist" })),
        )
            .into_response());
    }
    let mut body = json!({ "available": !taken });
    if taken {
        body["reason"] = "That username is taken.".into();
    }
    Ok(Json(body).into_response())
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/realms/{realm}/username-available", get(available))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        assert_eq!(validate(" Jane.Doe_1 "), Ok("jane.doe_1".into()));
        for bad in [
            "ab",
            "a@b.com",
            ".jane",
            "jane-",
            "jane doe",
            "ädmin",
            "admin",
            &"x".repeat(33),
        ] {
            assert!(validate(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bloom_has_no_false_negatives_and_few_false_positives() {
        let mut b = Bloom::new(10_000);
        for i in 0..10_000 {
            b.insert("r", &format!("user{i}"));
        }
        assert!((0..10_000).all(|i| b.contains("r", &format!("user{i}"))));
        let fp = (0..10_000)
            .filter(|i| b.contains("r", &format!("free{i}")))
            .count();
        assert!(fp < 300, "false positives: {fp}"); // ~1 % expected
    }
}
