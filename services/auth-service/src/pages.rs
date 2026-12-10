//! The few server-rendered pages left: what an email link opens (verify an address, choose a new
//! password, confirm an admin's request). Signing in happens in each app's own form.

use std::sync::OnceLock;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use minijinja::{AutoEscape, Environment, Value};

const BASE: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }} · Lokoon</title>
<style>
body{font-family:system-ui,sans-serif;background:#f5f5f4;margin:0;display:grid;place-items:center;min-height:100vh;color:#1c1917}
main{box-sizing:border-box;background:#fff;padding:clamp(1.25rem,5vw,2rem);border-radius:12px;box-shadow:0 1px 3px #0002;width:min(420px,92vw);margin:2rem 0;overflow-wrap:anywhere}
h1{font-size:1.4rem;margin:0 0 1rem}h2{font-size:1.1rem;margin:1.75rem 0 .5rem;border-top:1px solid #e7e5e4;padding-top:1.25rem}
label{display:block;margin:.75rem 0 .25rem;font-size:.9rem}
input{width:100%;box-sizing:border-box;padding:.6rem;border:1px solid #a8a29e;border-radius:6px;font-size:1rem}
button,.btn{display:block;width:100%;box-sizing:border-box;text-align:center;text-decoration:none;margin-top:1rem;padding:.7rem;border:0;border-radius:6px;background:#1c1917;color:#fff;font-size:1rem;cursor:pointer}
button.secondary,.btn.secondary{background:#fff;color:#1c1917;border:1px solid #a8a29e}
button.small{display:inline-block;width:auto;margin:0;padding:.3rem .7rem;font-size:.85rem}
button.danger{background:#b91c1c}
.err{background:#fee2e2;color:#991b1b;padding:.6rem;border-radius:6px;margin-bottom:.5rem}
.ok{background:#dcfce7;color:#166534;padding:.6rem;border-radius:6px;margin-bottom:.5rem}
.err ul{margin:0;padding-left:1.1rem}p.alt{margin-top:1rem;font-size:.9rem;text-align:center}
.row{display:flex;gap:.5rem;align-items:center;margin-top:.75rem}.row input{width:auto}
code.key{display:block;word-break:break-all;background:#f5f5f4;padding:.5rem;border-radius:6px;font-size:1rem;letter-spacing:.05em}
ul.codes{columns:2;font-family:monospace;font-size:1.05rem;padding-left:1.2rem}
table{width:100%;border-collapse:collapse;font-size:.9rem}td,th{text-align:left;padding:.4rem;border-bottom:1px solid #e7e5e4;vertical-align:middle}
.qr svg{width:180px;height:180px;display:block;margin:.5rem auto}.muted{color:#57534e;font-size:.85rem}
.divider{text-align:center;color:#78716c;font-size:.85rem;margin:1rem 0 0}
</style></head><body><main>{% block body %}{% endblock %}</main></body></html>"#;

const MESSAGE: &str = r#"{% extends "base.html" %}{% block body %}<h1>{{ title }}</h1><p>{{ message }}</p>
{% if post_action %}<form id="confirm-form" method="post" action="{{ post_action }}"><button type="submit">{{ post_text }}</button></form>{% endif %}{% endblock %}"#;

const UPDATE_PASSWORD: &str = r#"{% extends "base.html" %}{% block body %}
<h1>{{ heading or "Update password" }}</h1>
{% if reason %}<p class="muted">{{ reason }}</p>{% endif %}
{% if errors %}<div class="err" role="alert"><ul>{% for e in errors %}<li>{{ e }}</li>{% endfor %}</ul></div>{% endif %}
<form id="auth-passwd-update-form" method="post" action="{{ action }}">
<label for="password-new">New password</label><input id="password-new" name="password-new" type="password" autocomplete="new-password" required autofocus>
<small class="muted">6 to 32 characters with upper and lower case, a digit and a symbol. Not one of your last 5.</small>
<label for="password-confirm">Confirm new password</label><input id="password-confirm" name="password-confirm" type="password" autocomplete="new-password" required>
<button type="submit">Save password</button></form>
{% endblock %}"#;

pub fn env() -> &'static Environment<'static> {
    static ENV: OnceLock<Environment<'static>> = OnceLock::new();
    ENV.get_or_init(|| {
        let mut e = Environment::new();
        e.set_auto_escape_callback(|_| AutoEscape::Html);
        for (name, src) in [
            ("base.html", BASE),
            ("message.html", MESSAGE),
            ("update_password.html", UPDATE_PASSWORD),
        ] {
            e.add_template(name, src).expect("template compiles");
        }
        // AUTH_THEME_DIR: any file named like a built-in (or `base.html` alone, for branding)
        // replaces it. A broken override fails startup instead of serving errors.
        if let Ok(dir) = std::env::var("AUTH_THEME_DIR") {
            for entry in std::fs::read_dir(&dir)
                .expect("AUTH_THEME_DIR readable")
                .flatten()
            {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.ends_with(".html") {
                    continue;
                }
                let src = std::fs::read_to_string(entry.path()).expect("theme file readable");
                // Leaked once at startup: templates live for the whole process anyway.
                e.add_template(
                    Box::leak(name.into_boxed_str()),
                    Box::leak(src.into_boxed_str()),
                )
                .unwrap_or_else(|err| panic!("theme template {}: {err}", entry.path().display()));
                tracing::info!("theme override {}", entry.path().display());
            }
        }
        e
    })
}

pub fn render(template: &str, status: StatusCode, ctx: Value) -> Response {
    let html = env()
        .get_template(template)
        .and_then(|t| t.render(ctx))
        .unwrap_or_else(|e| {
            tracing::error!("template {template}: {e}");
            "Internal error".into()
        });
    let mut resp = (status, Html(html)).into_response();
    let h = resp.headers_mut();
    // No form-action: Chrome applies it to the post-login redirect to the client's origin.
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src data:; \
         connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub fn message(title: &str, text: &str, status: StatusCode) -> Response {
    render(
        "message.html",
        status,
        minijinja::context! { title, message => text },
    )
}

/// Confirmation page whose button POSTs (email links: link scanners only GET).
pub fn confirm(title: &str, text: &str, post_action: &str, post_text: &str) -> Response {
    render(
        "message.html",
        StatusCode::OK,
        minijinja::context! { title, message => text, post_action, post_text },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_user_input_and_all_templates_compile() {
        let html = env()
            .get_template("message.html")
            .unwrap()
            .render(minijinja::context! { title => "t", message => "<script>x</script>" })
            .unwrap();
        assert!(html.contains("&lt;script&gt;") && !html.contains("<script>x"));
        assert_eq!(env().templates().count(), 3);
    }
}
