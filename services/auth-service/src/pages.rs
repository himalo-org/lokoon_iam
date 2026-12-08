//! Server-rendered pages (minijinja, HTML auto-escaped). Form ids match the IdP's so existing
//! tests and scripts that drive the login flow keep working.

use std::sync::OnceLock;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use minijinja::{AutoEscape, Environment, Value};

const BASE: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{{ title }} · Lokoon</title>
<style>
body{font-family:system-ui,sans-serif;background:#f5f5f4;margin:0;display:grid;place-items:center;min-height:100vh;color:#1c1917}
main{box-sizing:border-box;background:#fff;padding:clamp(1.25rem,5vw,2rem);border-radius:12px;box-shadow:0 1px 3px #0002;width:min(420px,92vw);margin:2rem 0;overflow-wrap:anywhere}
main.wide{width:min(760px,94vw)}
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
</style></head><body><main{% if wide %} class="wide"{% endif %}>{% block body %}{% endblock %}</main></body></html>"#;

const LOGIN: &str = r#"{% extends "base.html" %}{% block body %}
<h1>{{ heading or "Sign in to Lokoon" }}</h1>
{% if error %}<div class="err" role="alert">{{ error }}</div>{% endif %}
{% if info %}<div class="ok" role="status">{{ info }}</div>{% endif %}
<form id="auth-form-login" method="post" action="{{ action }}">
<label for="username">Email or username</label>
<input id="username" name="username" value="{{ username }}" autocomplete="username webauthn" required autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<div class="row"><input id="rememberMe" name="rememberMe" type="checkbox" value="on"><label for="rememberMe" style="margin:0">Remember me</label></div>
<button type="submit" id="auth-login">Sign in</button></form>
{% if passkey_url %}<a class="btn secondary" id="passkey-login" href="{{ passkey_url }}">Sign in with a passkey</a>{% endif %}
{% if magic_url %}<a class="btn secondary" href="{{ magic_url }}">Email me a sign-in link</a>{% endif %}
{% if providers %}<p class="divider">or continue with</p>{% for p in providers %}<a class="btn secondary" id="social-{{ p.alias }}" href="{{ p.url }}">{{ p.name }}</a>{% endfor %}{% endif %}
<p class="alt">{% if reset_url %}<a href="{{ reset_url }}">Forgot password?</a>{% endif %}
{% if register_url %} · New to Lokoon? <a href="{{ register_url }}">Create an account</a>{% endif %}</p>
{% endblock %}"#;

const REGISTER: &str = r#"{% extends "base.html" %}{% block body %}
<h1>Create your account</h1>
{% if errors %}<div class="err" role="alert"><ul>{% for e in errors %}<li>{{ e }}</li>{% endfor %}</ul></div>{% endif %}
<form id="auth-register-form" method="post" action="{{ action }}">
<label for="firstName">First name</label><input id="firstName" name="firstName" value="{{ form.first_name }}" autocomplete="given-name">
<label for="lastName">Last name</label><input id="lastName" name="lastName" value="{{ form.last_name }}" autocomplete="family-name">
<label for="email">Email</label><input id="email" name="email" type="email" value="{{ form.email }}" autocomplete="email" required>
<label for="username">Username <span class="muted">(optional)</span></label><input id="username" name="username" value="{{ form.username }}" autocomplete="username" minlength="3" maxlength="32" pattern="[A-Za-z0-9][A-Za-z0-9._\-]*[A-Za-z0-9]" aria-describedby="unhelp">
<small id="unhelp" class="muted">Sign in with this or your email. Leave blank to use your email.</small>
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="new-password" required aria-describedby="pwhelp">
<small id="pwhelp" class="muted">12+ characters with upper and lower case, a digit and a symbol.</small>
<label for="password-confirm">Confirm password</label><input id="password-confirm" name="password-confirm" type="password" autocomplete="new-password" required>
<button type="submit">Create account</button></form>
<p class="alt"><a href="{{ login_url }}">Back to sign in</a></p>
{% endblock %}"#;

const MESSAGE: &str = r#"{% extends "base.html" %}{% block body %}<h1>{{ title }}</h1><p>{{ message }}</p>
{% if link %}<a class="btn" href="{{ link }}">{{ link_text or "Continue" }}</a>{% endif %}
{% if post_action %}<form id="confirm-form" method="post" action="{{ post_action }}"><button type="submit">{{ post_text }}</button></form>{% endif %}{% endblock %}"#;

const OTP: &str = r#"{% extends "base.html" %}{% block body %}
<h1>Two-step verification</h1>
{% if error %}<div class="err" role="alert">{{ error }}</div>{% endif %}
{% if has_otp %}
<form id="auth-otp-login-form" method="post" action="{{ action }}">
<label for="otp">Code from your authenticator app</label>
<input id="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" maxlength="7" required autofocus>
<button type="submit">Verify</button></form>
{% endif %}
{% if passkey_url %}<a class="btn secondary" href="{{ passkey_url }}">Use a passkey</a>{% endif %}
{% if has_recovery %}
<details style="margin-top:1rem"><summary>Use a recovery code</summary>
<form id="auth-recovery-code-login-form" method="post" action="{{ action }}">
<label for="recoveryCode">Recovery code</label><input id="recoveryCode" name="recoveryCode" autocomplete="off" required>
<button type="submit" class="secondary">Use recovery code</button></form></details>
{% endif %}
{% endblock %}"#;

const TOTP_SETUP: &str = r#"{% extends "base.html" %}{% block body %}
<h1>Set up an authenticator app</h1>
{% if reason %}<p class="muted">{{ reason }}</p>{% endif %}
{% if error %}<div class="err" role="alert">{{ error }}</div>{% endif %}
<ol><li>Install an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, …).</li>
<li>Scan this code, or enter the key manually.</li><li>Enter the 6-digit code the app shows.</li></ol>
<div class="qr" aria-hidden="true">{{ qr_svg|safe }}</div>
<p class="muted">Key (time-based, 6 digits, 30 s):</p><code class="key" id="auth-totp-secret-key">{{ display_key }}</code>
<form id="auth-totp-settings-form" method="post" action="{{ action }}">
<input type="hidden" name="totpSecret" value="{{ secret }}">
{% if csrf %}<input type="hidden" name="csrf" value="{{ csrf }}">{% endif %}
<label for="totp">One-time code</label>
<input id="totp" name="totp" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required autofocus>
<label for="userLabel">Device name (optional)</label><input id="userLabel" name="userLabel" maxlength="64">
<button type="submit" id="saveTOTPBtn">Save</button></form>
{% endblock %}"#;

const RECOVERY: &str = r#"{% extends "base.html" %}{% block body %}
<h1>Save your recovery codes</h1>
<p>Each code signs you in once if you lose your authenticator. Store them somewhere safe — they won't be shown again.</p>
<ul class="codes" id="auth-recovery-codes-list">{% for c in codes %}<li>{{ c }}</li>{% endfor %}</ul>
<form id="auth-recovery-codes-settings-form" method="post" action="{{ action }}">
{% if csrf %}<input type="hidden" name="csrf" value="{{ csrf }}">{% endif %}
<input type="hidden" name="saved" value="yes">
<button type="submit">I have saved these codes</button></form>
{% endblock %}"#;

const UPDATE_PASSWORD: &str = r#"{% extends "base.html" %}{% block body %}
<h1>{{ heading or "Update password" }}</h1>
{% if reason %}<p class="muted">{{ reason }}</p>{% endif %}
{% if errors %}<div class="err" role="alert"><ul>{% for e in errors %}<li>{{ e }}</li>{% endfor %}</ul></div>{% endif %}
<form id="auth-passwd-update-form" method="post" action="{{ action }}">
{% if csrf %}<input type="hidden" name="csrf" value="{{ csrf }}">{% endif %}
{% if ask_current %}<label for="password">Current password</label><input id="password" name="password" type="password" autocomplete="current-password" required>{% endif %}
<label for="password-new">New password</label><input id="password-new" name="password-new" type="password" autocomplete="new-password" required autofocus>
<small class="muted">12+ characters with upper and lower case, a digit and a symbol. Not one of your last 5.</small>
<label for="password-confirm">Confirm new password</label><input id="password-confirm" name="password-confirm" type="password" autocomplete="new-password" required>
<button type="submit">Save password</button></form>
{% endblock %}"#;

const VERIFY_EMAIL: &str = r#"{% extends "base.html" %}{% block body %}
<h1>Verify your email</h1>
{% if info %}<div class="ok" role="status">{{ info }}</div>{% endif %}
<p>We sent a verification link to <strong>{{ email }}</strong>. Open it to continue.</p>
<form id="auth-verify-email-form" method="post" action="{{ action }}">
<button type="submit" name="continue" value="yes">I've verified my email — continue</button>
<button type="submit" name="resend" value="yes" class="secondary">Resend the email</button></form>
{% endblock %}"#;

const EMAIL_FORM: &str = r#"{% extends "base.html" %}{% block body %}
<h1>{{ heading }}</h1>
{% if info %}<div class="ok" role="status">{{ info }}</div>{% endif %}
<p class="muted">{{ text }}</p>
<form id="{{ form_id }}" method="post" action="{{ action }}">
<label for="username">Email or username</label><input id="username" name="username" autocomplete="username" required autofocus>
<button type="submit">{{ button }}</button></form>
<p class="alt"><a href="{{ login_url }}">Back to sign in</a></p>
{% endblock %}"#;

const PASSKEY: &str = r#"{% extends "base.html" %}{% block body %}
<h1>{{ heading }}</h1>
{% if error %}<div class="err" role="alert">{{ error }}</div>{% endif %}
<p class="muted">{{ text }}</p>
<script type="application/json" id="webauthn-options">{{ options|safe }}</script>
<form id="webauthn-form" method="post" action="{{ action }}" data-mode="{{ mode }}">
{% if csrf %}<input type="hidden" name="csrf" value="{{ csrf }}">{% endif %}
<input type="hidden" name="credential" id="credential">
{% if mode == "register" %}<label for="userLabel">Passkey name (optional)</label><input id="userLabel" name="userLabel" maxlength="64">{% endif %}
<button type="button" id="webauthn-start">{{ button }}</button></form>
{% if back_url %}<p class="alt"><a href="{{ back_url }}">Back</a></p>{% endif %}
<script src="/resources/webauthn.js"></script>
{% endblock %}"#;

const ACCOUNT: &str = r#"{% extends "base.html" %}{% block body %}
<h1>Signing in & security</h1>
<p class="muted">{{ user.email or user.username }} · <a href="{{ logout_url }}">Sign out</a>{% if back_url %} · <a href="{{ back_url }}">Back to account portal</a>{% endif %}</p>
{% if info %}<div class="ok" role="status">{{ info }}</div>{% endif %}
{% if error %}<div class="err" role="alert">{{ error }}</div>{% endif %}

<h2>Password</h2>
<p class="muted">{% if has_password %}Last changed {{ password_changed or "unknown" }}.{% else %}No password set (you sign in with a linked account or passkey).{% endif %}</p>
<a class="btn secondary" id="change-password" href="{{ base }}/password">{% if has_password %}Change password{% else %}Set a password{% endif %}</a>

<h2>Authenticator app</h2>
{% if otps %}<table>{% for c in otps %}<tr><td>{{ c.label or "Authenticator" }}</td><td class="muted">{{ c.created }}</td>
<td><form method="post" action="{{ base }}/credentials/{{ c.id }}/delete"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="small danger" type="submit">Remove</button></form></td></tr>{% endfor %}</table>
{% else %}<p class="muted">Not set up.</p>{% endif %}
<a class="btn secondary" id="setup-totp" href="{{ base }}/totp">Add authenticator app</a>

<h2>Passkeys</h2>
{% if passkeys %}<table>{% for c in passkeys %}<tr><td>{{ c.label or "Passkey" }}</td><td class="muted">{{ c.created }}</td>
<td><form method="post" action="{{ base }}/credentials/{{ c.id }}/delete"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="small danger" type="submit">Remove</button></form></td></tr>{% endfor %}</table>
{% else %}<p class="muted">No passkeys yet.</p>{% endif %}
<a class="btn secondary" id="add-passkey" href="{{ base }}/passkey">Add a passkey</a>

<h2>Recovery codes</h2>
<p class="muted">{% if recovery_left is not none %}{{ recovery_left }} unused codes left.{% else %}Not generated.{% endif %}</p>
<form method="post" action="{{ base }}/recovery-codes"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="secondary" type="submit">Generate new recovery codes</button></form>

<h2>Linked accounts</h2>
{% if providers %}<table>{% for p in providers %}<tr><td>{{ p.name }}</td><td class="muted">{{ p.linked_as or "" }}</td><td>
{% if p.linked %}<form method="post" action="{{ base }}/linked/{{ p.alias }}/unlink"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="small danger" type="submit">Unlink</button></form>
{% else %}<a href="{{ p.link_url }}">Link</a>{% endif %}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No external identity providers are enabled.</p>{% endif %}

<h2>Active sessions</h2>
<table>{% for s in sessions %}<tr><td>{{ s.browser }}{% if s.current %} <strong>(this device)</strong>{% endif %}</td><td class="muted">{{ s.ip }} · {{ s.last }}</td><td>
{% if not s.current %}<form method="post" action="{{ base }}/sessions/{{ s.id }}/delete"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="small danger" type="submit">Sign out</button></form>{% endif %}</td></tr>{% endfor %}</table>
{% endblock %}"#;

pub fn env() -> &'static Environment<'static> {
    static ENV: OnceLock<Environment<'static>> = OnceLock::new();
    ENV.get_or_init(|| {
        let mut e = Environment::new();
        e.set_auto_escape_callback(|_| AutoEscape::Html);
        for (name, src) in [
            ("base.html", BASE),
            ("login.html", LOGIN),
            ("register.html", REGISTER),
            ("message.html", MESSAGE),
            ("otp.html", OTP),
            ("totp_setup.html", TOTP_SETUP),
            ("recovery.html", RECOVERY),
            ("update_password.html", UPDATE_PASSWORD),
            ("verify_email.html", VERIFY_EMAIL),
            ("email_form.html", EMAIL_FORM),
            ("passkey.html", PASSKEY),
            ("account.html", ACCOUNT),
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

pub fn message_link(title: &str, text: &str, link: &str, link_text: &str) -> Response {
    render(
        "message.html",
        StatusCode::OK,
        minijinja::context! { title, message => text, link, link_text },
    )
}

/// Hand-off to a native app (see `oidc::redirect`): navigates via the `Refresh` header and shows a
/// button for browsers that only follow external protocols on a tap.
pub fn app_redirect(location: &str) -> Response {
    let mut r = message_link(
        "Return to the app",
        "You're signed in. If the app doesn't open by itself, tap the button.",
        location,
        "Open the app",
    );
    if let Ok(v) = HeaderValue::from_str(&format!("0;url={location}")) {
        r.headers_mut().insert(header::REFRESH, v);
    }
    r
}

/// Confirmation page whose button POSTs (email links: link scanners only GET).
pub fn confirm(title: &str, text: &str, post_action: &str, post_text: &str) -> Response {
    render(
        "message.html",
        StatusCode::OK,
        minijinja::context! { title, message => text, post_action, post_text },
    )
}

/// Browser side of WebAuthn: base64url <-> ArrayBuffer around navigator.credentials.
pub const WEBAUTHN_JS: &str = r#"(function(){
const b2a=s=>{s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';return Uint8Array.from(atob(s),c=>c.charCodeAt(0)).buffer};
const a2b=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const form=document.getElementById('webauthn-form');const opts=JSON.parse(document.getElementById('webauthn-options').textContent);
async function run(){try{
 if(form.dataset.mode==='register'){const p=opts.publicKey;p.challenge=b2a(p.challenge);p.user.id=b2a(p.user.id);
  (p.excludeCredentials||[]).forEach(c=>c.id=b2a(c.id));const c=await navigator.credentials.create({publicKey:p});
  document.getElementById('credential').value=JSON.stringify({id:c.id,rawId:a2b(c.rawId),type:c.type,extensions:c.getClientExtensionResults(),
   response:{attestationObject:a2b(c.response.attestationObject),clientDataJSON:a2b(c.response.clientDataJSON),
   transports:c.response.getTransports?c.response.getTransports():[]}});
 }else{const p=opts.publicKey;p.challenge=b2a(p.challenge);(p.allowCredentials||[]).forEach(c=>c.id=b2a(c.id));
  const c=await navigator.credentials.get({publicKey:p,mediation:opts.mediation});
  document.getElementById('credential').value=JSON.stringify({id:c.id,rawId:a2b(c.rawId),type:c.type,extensions:c.getClientExtensionResults(),
   response:{authenticatorData:a2b(c.response.authenticatorData),clientDataJSON:a2b(c.response.clientDataJSON),
   signature:a2b(c.response.signature),userHandle:c.response.userHandle?a2b(c.response.userHandle):null}});}
 form.submit();}catch(e){alert('Passkey operation was cancelled or failed: '+e.message)}}
document.getElementById('webauthn-start').addEventListener('click',run);})();"#;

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
        assert_eq!(env().templates().count(), 12);
    }
}
