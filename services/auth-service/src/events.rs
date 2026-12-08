//! Auth event log + delivery (migration 0002).
//!
//! Credential, password, session and lockout events are written by DB triggers, so every code
//! path (account console, admin API, flows) is covered. Login/logout/client events are written
//! here. A dispatcher delivers each row at least once to:
//! - RabbitMQ `iam.events` (rows with `bus = true`, body = platform event-contract envelope),
//! - every `EVENT_WEBHOOK_URLS` endpoint (all rows), signed with `EVENT_WEBHOOK_SECRET`:
//!   `X-Lokoon-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>`.
//!
//! Consumers dedupe on `event_id`.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::oidc::{AppState, Params};

/// App-level event types (not on the platform bus; audit trail + webhooks).
pub const LOGIN: &str = "auth.login";
pub const LOGIN_FAILED: &str = "auth.login_failed";
pub const CLIENT_LOGIN: &str = "auth.client_login";
pub const CLIENT_LOGIN_FAILED: &str = "auth.client_login_failed";

pub async fn record(
    conn: &mut PgConnection,
    realm: &str,
    kind: &str,
    user_id: Option<Uuid>,
    client_id: Option<&str>,
    ip: &str,
    details: Value,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO auth_events (realm, type, user_id, client_id, ip, payload) VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(realm)
    .bind(kind)
    .bind(user_id)
    .bind(client_id)
    .bind(ip)
    .bind(details)
    .execute(conn)
    .await?;
    Ok(())
}

/// Refresh-token reuse: someone replayed a rotated token, so the family was revoked.
pub async fn token_reuse(
    conn: &mut PgConnection,
    realm: &str,
    user_id: Uuid,
    client_id: &str,
    ip: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO auth_events (realm, type, user_id, client_id, ip, payload, bus)
         VALUES ($1, 'iam.security.alert', $2, $3, $4,
                 jsonb_build_object('alert_id', gen_random_uuid()::text, 'severity', 'high',
                    'category', 'token_reuse', 'subject_id', auth_global_user_id($2),
                    'details', jsonb_build_object('client_id', $3::text)), TRUE)",
    )
    .bind(realm)
    .bind(user_id)
    .bind(client_id)
    .bind(ip)
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    event_id: Uuid,
    realm: String,
    #[sqlx(rename = "type")]
    kind: String,
    user_id: Option<Uuid>,
    client_id: Option<String>,
    ip: String,
    payload: Value,
    bus: bool,
    created_at: DateTime<Utc>,
    delivered_at: Option<DateTime<Utc>>,
}

fn envelope(r: &Row) -> Value {
    let aggregate = r.payload["user_id"]
        .as_str()
        .or(r.payload["subject_id"].as_str())
        .map(String::from)
        .or(r.user_id.map(|u| u.to_string()))
        .unwrap_or_else(|| r.realm.clone());
    json!({
        "event_id": r.event_id,
        "event_type": r.kind,
        "schema_version": "1.0",
        "aggregate_id": aggregate,
        "aggregate_version": 1,
        "timestamp": r.created_at,
        "correlation_id": r.event_id.to_string(),
        "causation_id": null,
        "producer": "auth-service",
        "payload": r.payload,
    })
}

/// Webhook / Admin REST body: the envelope plus realm/user/client/ip context.
fn webhook_body(r: &Row) -> Value {
    let mut b = envelope(r);
    b["realm"] = json!(r.realm);
    b["user_id"] = json!(r.user_id);
    b["client_id"] = json!(r.client_id);
    b["ip"] = json!(r.ip);
    b
}

pub fn sign(secret: &str, ts: i64, body: &[u8]) -> String {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).expect("any key length");
    m.update(ts.to_string().as_bytes());
    m.update(b".");
    m.update(body);
    m.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct Amqp {
    _conn: lapin::Connection,
    ch: lapin::Channel,
}

async fn amqp_connect(url: &str) -> anyhow::Result<Amqp> {
    use lapin::options::{ConfirmSelectOptions, ExchangeDeclareOptions};
    let conn = lapin::Connection::connect(url, lapin::ConnectionProperties::default()).await?;
    let ch = conn.create_channel().await?;
    ch.confirm_select(ConfirmSelectOptions::default()).await?;
    // Same declaration as the Python publishers (durable topic).
    ch.exchange_declare(
        "iam.events",
        lapin::ExchangeKind::Topic,
        ExchangeDeclareOptions {
            durable: true,
            ..Default::default()
        },
        lapin::types::FieldTable::default(),
    )
    .await?;
    Ok(Amqp { _conn: conn, ch })
}

async fn publish(ch: &lapin::Channel, r: &Row) -> anyhow::Result<()> {
    use lapin::options::BasicPublishOptions;
    use lapin::BasicProperties;
    let body = serde_json::to_vec(&envelope(r))?;
    let props = BasicProperties::default()
        .with_content_type("application/json".into())
        .with_delivery_mode(2)
        .with_message_id(r.event_id.to_string().into())
        .with_correlation_id(r.event_id.to_string().into())
        .with_type(r.kind.as_str().into())
        .with_app_id("auth-service".into());
    let confirm = ch
        .basic_publish(
            "iam.events",
            &r.kind,
            BasicPublishOptions::default(),
            &body,
            props,
        )
        .await?
        .await?;
    anyhow::ensure!(!confirm.is_nack(), "broker nacked {}", r.event_id);
    Ok(())
}

async fn deliver(st: &AppState, amqp: &mut Option<Amqp>, r: &Row) -> bool {
    let mut ok = true;
    if let (true, Some(url)) = (r.bus, &st.cfg.amqp_url) {
        if amqp.is_none() {
            match amqp_connect(url).await {
                Ok(a) => *amqp = Some(a),
                Err(e) => tracing::warn!("events: RabbitMQ connect failed: {e}"),
            }
        }
        match amqp.as_ref() {
            Some(a) => {
                if let Err(e) = publish(&a.ch, r).await {
                    tracing::warn!("events: publish {} failed: {e}", r.event_id);
                    *amqp = None;
                    ok = false;
                }
            }
            None => ok = false,
        }
    }
    if st.cfg.webhook_urls.is_empty() {
        return ok;
    }
    let body = serde_json::to_vec(&webhook_body(r)).unwrap_or_default();
    let ts = Utc::now().timestamp();
    let sig = format!("t={ts},v1={}", sign(&st.cfg.webhook_secret, ts, &body));
    for url in &st.cfg.webhook_urls {
        let res = st
            .http
            .post(url)
            .timeout(Duration::from_secs(5))
            .header("content-type", "application/json")
            .header("x-lokoon-event-id", r.event_id.to_string())
            .header("x-lokoon-event-type", &r.kind)
            .header("x-lokoon-signature", &sig)
            .body(body.clone())
            .send()
            .await;
        if !res.as_ref().is_ok_and(|r| r.status().is_success()) {
            tracing::warn!("events: webhook {url} failed for {}", r.event_id);
            ok = false;
        }
    }
    ok
}

/// Runs on every replica; `SKIP LOCKED` keeps replicas from double-sending a batch.
// ponytail: the batch tx stays open across webhook calls (5 s timeout each); switch to
// claim-then-send if webhook endpoints get slow or numerous.
pub async fn dispatch(st: Arc<AppState>) {
    let mut amqp = None;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if let Err(e) = tick(&st, &mut amqp).await {
            tracing::warn!("events: dispatch failed: {e}");
        }
    }
}

async fn tick(st: &AppState, amqp: &mut Option<Amqp>) -> anyhow::Result<()> {
    let mut tx = st.pool.begin().await?;
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, event_id, realm, type, user_id, client_id, ip, payload, bus, created_at, delivered_at
         FROM auth_events WHERE delivered_at IS NULL AND next_attempt_at <= now()
         ORDER BY id LIMIT 100 FOR UPDATE SKIP LOCKED",
    )
    .fetch_all(&mut *tx)
    .await?;
    for r in &rows {
        if deliver(st, amqp, r).await {
            sqlx::query("UPDATE auth_events SET delivered_at = now() WHERE id = $1")
                .bind(r.id)
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query(
                "UPDATE auth_events SET attempts = attempts + 1,
                   next_attempt_at = now() + make_interval(secs => least(power(2, attempts + 1), 3600))
                 WHERE id = $1",
            )
            .bind(r.id)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

/// `GET /admin/realms/{realm}/events?type=&user=&client=&from=&max=` (needs `view-events`).
pub async fn list(
    State(st): State<Arc<AppState>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Query(q): Query<Params>,
) -> crate::oidc::R {
    let mut conn = match crate::admin::authorize(&st, &headers, &realm, "view-events").await? {
        Ok(c) => c,
        Err(resp) => return Ok(resp),
    };
    let get = |k: &str| q.get(k).filter(|v| !v.is_empty()).cloned();
    let max: i64 = get("max")
        .and_then(|m| m.parse().ok())
        .unwrap_or(100)
        .clamp(1, 1000);
    let user = get("user").and_then(|u| Uuid::parse_str(&u).ok());
    let from = get("from").and_then(|f| f.parse::<DateTime<Utc>>().ok());
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, event_id, realm, type, user_id, client_id, ip, payload, bus, created_at, delivered_at
         FROM auth_events
         WHERE realm = $1 AND ($2::text IS NULL OR type = $2) AND ($3::uuid IS NULL OR user_id = $3)
           AND ($4::text IS NULL OR client_id = $4) AND ($5::timestamptz IS NULL OR created_at >= $5)
         ORDER BY id DESC LIMIT $6",
    )
    .bind(&realm)
    .bind(get("type"))
    .bind(user)
    .bind(get("client"))
    .bind(from)
    .bind(max)
    .fetch_all(&mut *conn)
    .await?;
    let out: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut b = webhook_body(r);
            b["delivered"] = json!(r.delivered_at.is_some());
            b
        })
        .collect();
    Ok(Json(out).into_response())
}

#[cfg(test)]
mod tests {
    #[test]
    fn webhook_signature_is_stripe_style_hmac() {
        // echo -n '1700000000.{"a":1}' | openssl dgst -sha256 -hmac s3cret
        assert_eq!(
            super::sign("s3cret", 1_700_000_000, br#"{"a":1}"#),
            "1698a50bc74d1ff1db85c4e0a5297c2ad9fdba245d5737cdb789e4cc6e098940"
        );
    }
}
