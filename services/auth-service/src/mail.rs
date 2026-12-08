//! Outgoing email over SMTP (lettre). Without SMTP_HOST (dev only) the message is logged.

use anyhow::Result;
use lettre::message::{header::ContentType, Mailbox};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::config::Config;

pub async fn send(cfg: &Config, to: &str, subject: &str, body: &str) -> Result<()> {
    let Some(s) = &cfg.smtp else {
        tracing::warn!("SMTP not configured (dev): email to {to}: {subject}\n{body}");
        return Ok(());
    };
    let msg = Message::builder()
        .from(Mailbox::new(
            Some(s.from_name.clone()),
            s.from_address.parse()?,
        ))
        .to(to.parse()?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())?;
    let mut t = if s.use_tls {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&s.host)?
    } else if s.start_tls {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&s.host)?
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&s.host)
    }
    .port(s.port);
    if !s.username.is_empty() {
        t = t.credentials(Credentials::new(s.username.clone(), s.password.clone()));
    }
    t.build().send(msg).await?;
    Ok(())
}

/// Sends and logs failures; for user-facing flows that must not reveal whether an account exists.
pub async fn send_quietly(cfg: &Config, to: &str, subject: &str, body: &str) {
    if let Err(e) = send(cfg, to, subject, body).await {
        tracing::error!("sending email failed: {e:#}");
    }
}
