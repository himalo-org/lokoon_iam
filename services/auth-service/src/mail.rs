//! Outgoing email over SMTP (lettre): an HTML message with a plain-text alternative.
//! Without SMTP_HOST (dev only) the message is logged.

use std::sync::OnceLock;

use anyhow::Result;
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use minijinja::{context, Environment};

use crate::config::Config;

/// One call-to-action email: heading, a paragraph, a button to `link`, and a closing note.
pub struct Email<'a> {
    pub subject: &'a str,
    pub intro: &'a str,
    pub button: &'a str,
    pub link: &'a str,
    pub note: &'a str,
}

// Table layout and inline styles: what mail clients (Gmail, Outlook) render reliably.
const HTML: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ subject }}</title></head>
<body style="margin:0;padding:0;background:#f5f5f4;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1c1917">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f5f4;padding:32px 12px">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:480px;background:#ffffff;border-radius:12px;border:1px solid #e7e5e4">
<tr><td style="padding:24px 32px 0;font-size:18px;font-weight:700;letter-spacing:.02em">Lokoon</td></tr>
<tr><td style="padding:16px 32px 0"><h1 style="margin:0;font-size:22px;line-height:1.3">{{ subject }}</h1></td></tr>
<tr><td style="padding:12px 32px 0;font-size:15px;line-height:1.6">{{ intro }}</td></tr>
<tr><td align="center" style="padding:24px 32px">
<a href="{{ link }}" style="display:inline-block;background:#1c1917;color:#ffffff;text-decoration:none;font-size:15px;font-weight:600;padding:12px 28px;border-radius:8px">{{ button }}</a>
</td></tr>
<tr><td style="padding:0 32px;font-size:13px;line-height:1.5;color:#57534e">{{ note }}</td></tr>
<tr><td style="padding:16px 32px 24px;font-size:12px;line-height:1.5;color:#78716c;border-top:1px solid #e7e5e4">
If the button doesn't work, copy this link into your browser:<br>
<a href="{{ link }}" style="color:#57534e;word-break:break-all">{{ link }}</a></td></tr>
</table>
<p style="font-size:12px;color:#a8a29e;margin:16px 0 0">This is an automated message from Lokoon. Please don't reply.</p>
</td></tr></table></body></html>"#;

fn render_html(e: &Email) -> Result<String> {
    static ENV: OnceLock<Environment<'static>> = OnceLock::new();
    let env = ENV.get_or_init(|| {
        let mut env = Environment::new();
        // Escape only what HTML needs: minijinja's own HTML escaping also encodes `/`, which turns
        // links into `https:&#x2f;&#x2f;…` that some mail clients and spam filters mishandle.
        env.set_formatter(|out, _, v| {
            let s = v.to_string();
            out.write_str(
                &s.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
                    .replace('"', "&quot;")
                    .replace('\'', "&#39;"),
            )
            .map_err(minijinja::Error::from)
        });
        env.add_template("email", HTML)
            .expect("email template parses");
        env
    });
    Ok(env.get_template("email")?.render(context! {
        subject => e.subject, intro => e.intro, button => e.button, link => e.link, note => e.note,
    })?)
}

fn render_text(e: &Email) -> String {
    format!(
        "{}\n\n{}\n\n{}:\n{}\n\n{}\n",
        e.subject, e.intro, e.button, e.link, e.note
    )
}

pub async fn send(cfg: &Config, to: &str, e: &Email<'_>) -> Result<()> {
    let text = render_text(e);
    let Some(s) = &cfg.smtp else {
        tracing::warn!(
            "SMTP not configured (dev): email to {to}: {}\n{text}",
            e.subject
        );
        return Ok(());
    };
    let msg = Message::builder()
        .from(Mailbox::new(
            Some(s.from_name.clone()),
            s.from_address.parse()?,
        ))
        .to(to.parse()?)
        .subject(e.subject)
        .multipart(MultiPart::alternative_plain_html(text, render_html(e)?))?;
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
pub async fn send_quietly(cfg: &Config, to: &str, e: &Email<'_>) {
    if let Err(err) = send(cfg, to, e).await {
        tracing::error!("sending email failed: {err:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_html_escaped_and_text() {
        let e = Email {
            subject: "Reset password",
            intro: "Hi <b>there</b>",
            button: "Reset",
            link: "https://x.test/a?key=1&b=2",
            note: "Ignore it.",
        };
        let html = render_html(&e).unwrap();
        assert!(html.contains("Hi &lt;b&gt;there&lt;/b&gt;"));
        assert!(html.contains(r#"href="https://x.test/a?key=1&amp;b=2""#));
        let text = render_text(&e);
        assert!(text.contains("https://x.test/a?key=1&b=2") && text.contains("Ignore it."));
    }
}
