# auth-service: configuration and customization

Every setting is an environment variable. Defaults are dev-friendly. With `ENVIRONMENT=production`, the
service refuses to start on dev placeholders (secret key, client secrets, SMTP, http issuer, localhost
client URLs).

## Core

| Variable | Default | Meaning |
|---|---|---|
| `ENVIRONMENT` | `development` | `production` turns on the startup safety checks |
| `AUTH_PUBLIC_URL` | `http://localhost:8005` | Browser-facing base URL; issuer = `{AUTH_PUBLIC_URL}/realms/{realm}` (https required in production) |
| `AUTH_REALM` | `lokoon` | Default realm, seeded with the Lokoon clients |
| `AUTH_SECRET_KEY` | dev value | 32+ chars. Signs flow state and email links; encrypts signing keys and MFA secrets at rest |
| `PORT` | `8005` | Listen port |
| `DATABASE_URL` | built from `POSTGRES_HOST`, `POSTGRES_PORT`, `AUTH_DB_NAME`, `AUTH_DB_USER`, `AUTH_DB_PASSWORD` | Postgres |
| `DB_MAX_CONNECTIONS` | `20` (K8s: `8`) | Pool size per replica. **Max replicas × this must stay under the DB role's `CONNECTION LIMIT` (50)**, or the last pods to start time out waiting for connections |
| `ARGON2_MAX_CONCURRENCY` | `4` | Password hashes computed at once per replica (~19 MiB each). Raise with CPU and memory, e.g. 8 for a 2-CPU / 1 GiB pod |
| `AUTH_PLATFORM_ADMIN_SECRET` | dev value; unset in production | Master-realm `lokoon-platform-admin` client (cross-realm admin) |
| `BOOTSTRAP_ADMIN_EMAIL` / `BOOTSTRAP_ADMIN_PASSWORD` | – | First platform admin, created once |
| `AUTH_CLIENT_<NAME>_SECRET` | dev values | Secrets of the seeded confidential clients |
| `AUTH_LOKOON_<CLIENT>_ORIGINS` | localhost dev origins | Browser origins allowed to call the sign-in API (JSON list, comma or `##` separated; the older `_WEB_ORIGINS` name still works). Only the built-in apps (`ACCOUNT_PORTAL`, `ADMIN_WEB`); products are registered by an admin in the admin console. No app has redirect or post-logout URLs (ADR 0007); leftover `_REDIRECT_URIS` / `_POST_LOGOUT_URIS` and the old `PLACES_WEB` / `EVENTS_WEB` / `MOBILE` settings are ignored with a warning |
| `ACCOUNT_PORTAL_URL` | – | Link target in emails and pages |
| `SOCIAL_GOOGLE_CLIENT_IDS` / `SOCIAL_APPLE_CLIENT_IDS` / `SOCIAL_MICROSOFT_CLIENT_IDS` | – (off) | Our client id(s) at the provider, comma separated (web, iOS, Android). An ID token's `aud` must be one of them. Set: the provider's button shows in apps (`socialProviders` in sign-in options) |
| `SOCIAL_GITHUB_CLIENT_ID` / `SOCIAL_GITHUB_CLIENT_SECRET` | – (off) | GitHub OAuth app; the secret is needed to trade the popup's code |
| `SOCIAL_<P>_JWKS_URL`, `SOCIAL_<P>_ISSUER`, `SOCIAL_GITHUB_OAUTH_URL`, `SOCIAL_GITHUB_API_URL` | provider's own | Test overrides only; refused in production |
| `WEBAUTHN_RP_ID` | `AUTH_PUBLIC_URL`'s host | Domain passkeys belong to; set the parent domain (e.g. `lokoon.com`) so apps on its subdomains can use them. Must be `AUTH_PUBLIC_URL`'s host or a parent of it |
| `WEBAUTHN_ORIGINS` | – (Compose: `http://localhost:3101`) | App origins (comma separated) whose own sign-in forms create and use passkeys. The older `WEBAUTHN_EXTRA_ORIGINS` still works |

## Tokens and sessions (seconds)

| Variable | Default | |
|---|---|---|
| `ACCESS_TOKEN_TTL` | `300` | Realm default; a client can override it (see below) |
| `SSO_IDLE_TTL` / `SSO_MAX_TTL` | `1800` / `28800` | Browser session idle / absolute lifetime |
| `OFFLINE_IDLE_TTL` | `2592000` | Offline (refresh) token idle lifetime |
| `ACTION_TOKEN_TTL` | `43200` | Email links (verify, reset, magic link) |
| `RECENT_AUTH_SECONDS` | `600` | Credential changes in the account console need a login at most this old |
| `SIGNING_KEY_ROTATION_DAYS` | `90` | New signing key after N days (0 = never). The old key stays in JWKS for another N days, then is deleted. Replicas pick up new keys within 60 s |

## Login security

| Variable | Default | |
|---|---|---|
| `LOGIN_MAX_FAILURES` / `LOGIN_LOCKOUT_SECONDS` | `5` / `900` | Temporary lockout. Emits `iam.security.alert` (`brute_force`) |
| `PASSWORD_MIN_LENGTH` | `6` | Also needs upper, lower, digit, special; can't equal the username or email; max 32 |
| `PASSWORD_HISTORY` | `5` | The last N passwords can't be reused |
| `PASSWORD_BREACH_CHECK` | `false` (compose, k8s: `true`) | Reject passwords found in Have I Been Pwned. k-anonymity: only 5 hex chars of the SHA-1 leave the service. Fails open |
| `MFA_REQUIRED_ROLES` | `mfa_required,super_admin,…` | Users with any of these realm roles must enrol and use MFA |
| `RATE_LIMIT_INTERACTIVE_PER_MINUTE` | `30` | Per client IP: sign-up, reset and other `/login-actions/` POSTs. Sign-ins (password and passkey grants) count per account from each IP, with a per-IP cap of 10x, so a server-side app's users sharing one IP don't block each other. 0 = off. 429 + `Retry-After` |
| `RATE_LIMIT_TOKEN_PER_MINUTE` | `600` | Per client IP: token, introspection and revocation endpoints |
| `TRUSTED_PROXIES` | private + loopback ranges | CIDRs whose `X-Real-IP` is believed (e.g. `10.0.0.0/8,192.168.1.5`). Everything else is keyed on the TCP peer |

Rate limits are kept in memory per replica, so the cluster-wide limit is N × replicas. Put a shared limiter in
front (gateway/WAF) if you need exact global limits.

## Phone numbers and SMS

Users verify a phone number from the app (`POST /realms/{r}/account/phone` with `current_password`, then
`/account/phone/verify` with the texted code). A verified number can sign in: `POST
/realms/{r}/login-actions/phone-code {"phone"}` texts a code (same `202` whether or not the number is registered),
then `grant_type=password` with `phone` + `phone_code` instead of `username` + `password`. The account's MFA rules
still apply, and the code is used up only when sign-in completes. The `phone` scope adds `phone_number` /
`phone_number_verified` claims. Codes: 6 digits, 10 minutes, 5 tries, one per number per minute, 5 per number or
account per hour, stored hashed.

What phones may do is each realm's choice, all off by default. Set them with the Admin API
(`PUT /admin/realms/{r}`, or the same fields when creating the realm):

| Realm setting | |
|---|---|
| `phoneLoginAllowed` | Sign in with a code texted to the account's verified number (portal and admin console show "Use phone number") |
| `phoneRegistrationAllowed` | A code texted to a number without an account creates one on sign-in (username `user-…`, never the number); same `202` either way, so no account discovery. Turns phone sign-in on too (those accounts have no other way in). Anyone can make the service text any allowed number, so set `SMS_ALLOWED_PREFIXES`, `SMS_SIGNUP_PER_HOUR` and provider limits before turning it on |
| `smsSecondFactorAllowed` | A texted code counts as the second factor (amr `pwd sms mfa`). The token endpoint's `mfa_required` / `action_required` answer then carries `sms_available` and `phone_hint` (`•••• 78`); sign in again with `send_phone_code=true`, then with `phone_code`. Never offered after a phone sign-in (same factor twice). A pending `CONFIGURE_TOTP` still applies |

Apps read them from `GET /realms/{r}/login-actions/sign-in-options` (no auth, CORS) to decide what their form
shows: `phoneLogin`, `phoneRegistration`, `smsSecondFactor`, `registrationAllowed`, `resetPasswordAllowed`.
Phone sign-in or sign-up while the realm has both off: `403 phone_sign_in_disabled`.

Accounts without a password (phone sign-up, social sign-in) confirm sign-in method changes (set a password, add an
authenticator, change or remove the number) with a sign-in from the last 5 minutes instead of `current_password`.
A number that is an account's only way in can't be removed until it has a password (`409 phone_needed`).

| Variable | Default | |
|---|---|---|
| `SMS_PROVIDERS` | empty | Provider names, tried in order. Empty: codes are logged (dev); refused in production |
| `SMS_<NAME>_TYPE` | the name | `twilio`, `vonage`, `textbelt` or `http` |
| `SMS_<NAME>_DAILY_LIMIT` | `0` (none) | Messages per UTC day, counted in Postgres across replicas. Over it, the next provider is used |
| `SMS_<NAME>_MONTHLY_LIMIT` | `0` (none) | Messages per UTC calendar month, same rules (for free tiers counted per month) |
| `SMS_SIGNUP_PER_HOUR` | `50` | Phone sign-up codes per realm and hour that haven't been used; over it, new numbers get no text (same `202`). `0`: no cap |
| `SMS_ALLOWED_PREFIXES` | any | e.g. `+977,+1`: numbers elsewhere are refused (keeps SMS spend, and toll fraud, to your countries) |

In production with `SMS_PROVIDERS` empty, every phone feature is off (sign-in options report `false`, the endpoints
answer `403 phone_sign_in_disabled` / `503 sms_unavailable`), so no app offers a code that can't arrive. Provider
URLs must be `https://`; plain `http://` only to a private or loopback address (a gateway phone on your LAN), else
the service doesn't start. `/metrics`: `lokoon_auth_sms_total{outcome="sent"|"fallback"|"undelivered"}`.

Per type: `twilio`: `_ACCOUNT_SID`, `_AUTH_TOKEN`, `_FROM` (a number, or a Messaging Service SID `MG…`).
`vonage`: `_API_KEY`, `_API_SECRET`, `_FROM`. `textbelt`: `_KEY` (`textbelt` = their free key, 1 text a day).
`http`, for any other HTTP SMS API: `_URL`, `_METHOD` (POST), `_BODY`, `_CONTENT_TYPE` (application/json),
`_AUTHORIZATION` (header value), `_SUCCESS_CONTAINS` (text the reply must contain). In `_URL` and `_BODY`,
`{to}`, `{to_digits}` (without `+`) and `{text}` are replaced, escaped for the URL, JSON or form body. Every type also
takes `_URL` to override its endpoint.

A provider that errors, times out (15 s) or is over its daily or monthly limit hands the message to the next one; failed sends
don't count toward the limit. Put free tiers first. For example, an Android phone running an SMS gateway app (your
own SIM plan) or a provider's free trial with a daily cap, then a paid provider as the last resort:

```env
SMS_PROVIDERS=myphone,textbelt,twilio
SMS_MYPHONE_TYPE=http
SMS_MYPHONE_URL=http://192.168.1.50:8080/message
SMS_MYPHONE_AUTHORIZATION=Basic <base64 user:pass>
SMS_MYPHONE_BODY={"message":"{text}","phoneNumbers":["{to}"]}
SMS_MYPHONE_DAILY_LIMIT=200
SMS_TEXTBELT_KEY=textbelt
SMS_TEXTBELT_DAILY_LIMIT=1
SMS_TWILIO_MONTHLY_LIMIT=500
SMS_TWILIO_ACCOUNT_SID=AC…
SMS_TWILIO_AUTH_TOKEN=…
SMS_TWILIO_FROM=+1…
```

## Events

| Variable | Default | |
|---|---|---|
| `RABBITMQ_URL` | – | Publishes platform events to the `iam.events` topic exchange (publisher confirms, persistent) |
| `EVENT_WEBHOOK_URLS` | – | Comma-separated HTTPS endpoints that receive **every** auth event |
| `EVENT_WEBHOOK_SECRET` | – | 32+ chars, required with webhook URLs |
| `EVENTS_RETENTION_DAYS` | `90` | Delivered events older than this are purged |

Events are written in the same transaction as the change (an outbox), then delivered at least once with
exponential backoff (max 1 h between attempts). Consumers dedupe on `event_id`.

| Type | On the bus | Payload |
|---|---|---|
| `iam.credentials.changed` | yes | `user_id` (global id), `credential_type` (`password`/`totp`/`webauthn`/`recovery_codes`), `action` (`added`/`rotated`/`removed`) |
| `iam.session.revoked` | yes | `user_id`, `session_id`, `revoke_all`, `reason` |
| `iam.security.alert` | yes | `alert_id`, `severity`, `category` (`brute_force`, `token_reuse`), `subject_id`, `details` |
| `auth.login`, `auth.login_failed`, `auth.client_login`, `auth.client_login_failed` | webhooks + API only | `amr` / `reason` / `grant_type` |

Query them with `GET /admin/realms/{realm}/events?type=&user=&client=&from=&max=`. This needs the
`realm-management` role `view-events` (or `realm-admin`).

Verify a webhook (`X-Lokoon-Signature: t=<unix>,v1=<hex>`):

```python
import hashlib, hmac, time
def verify(secret: str, header: str, body: bytes, tolerance=300) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(","))
    if abs(time.time() - int(parts["t"])) > tolerance:
        return False
    mac = hmac.new(secret.encode(), f"{parts['t']}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, parts["v1"])
```

## Customization

### Login and account pages (themes)

Set `AUTH_THEME_DIR` to a directory of HTML files. Any file named like a built-in template replaces it:
`base.html`, `login.html`, `register.html`, `otp.html`, `totp_setup.html`, `recovery.html`,
`update_password.html`, `verify_email.html`, `email_form.html`, `passkey.html`, `message.html`,
`account.html`. Overriding `base.html` alone is enough for branding (logo, colours, fonts), because every page
extends it. Templates are [minijinja](https://docs.rs/minijinja) (Jinja2 syntax) with HTML auto-escaping. A
broken template fails startup instead of failing on the first request. Keep the form `id`s
(`auth-form-login`, ...) and the hidden `csrf` inputs, because the flows and tests depend on them. Pages are served
with a strict CSP: inline `<style>` is allowed, scripts only from the service itself, images only as `data:`
URIs (inline your logo), and no third-party origins.

In Kubernetes, mount a ConfigMap at e.g. `/theme` and set `AUTH_THEME_DIR=/theme`.

### Custom token claims (per client)

Set client attributes through the Admin REST API (`POST/PUT /admin/realms/{realm}/clients[/{id}]`):

```json
{ "attributes": {
    "claim.tenant": "attr:tenant",      // first value of user attribute "tenant"
    "claim.teams":  "attrs:teams",      // the whole list
    "claim.plan":   "static:pro",       // constant
    "access.token.lifespan": "900",     // per-client access token TTL, 60..86400 s
    "pkce.code.challenge.method": "S256" // require PKCE for this confidential client too
} }
```

Mapped claims go into access tokens, ID tokens and userinfo for that client. Identity and authorization
claims (`sub`, `iss`, `aud`, `exp`, `scope`, `realm_access`, `resource_access`, `email`,
`global_user_id`, `org_*`, …) can't be overridden. A mapper that names one is ignored.

Public clients (SPAs, mobile) always require PKCE S256. A `code_verifier` sent for a code that was
issued without a challenge is rejected (PKCE downgrade, RFC 9700 §2.1.1).

### Overload

When the database pool is exhausted, endpoints answer `503` with `Retry-After: 1` instead of `500`.
Load balancers and the SDKs' M2M clients retry once; raise `DB_MAX_CONNECTIONS` or add replicas if it
persists (mind the role's `CONNECTION LIMIT`).

### Token introspection (RFC 7662)

`POST {issuer}/protocol/openid-connect/token/introspect` (confidential clients, basic or post auth).
Unlike local JWT validation, it sees logouts, revoked sessions and disabled users immediately. Use it for
high-value operations. Refresh tokens are only visible to the client they were issued to.

### Native and mobile apps (redirects)

- **Custom schemes** (`lokoon://auth/callback`, `com.example.app:/oauth2redirect`): after sign-in, the
  service answers with a small "Return to the app" page instead of a bare 302/303. The page navigates
  immediately through a `Refresh` header and also shows an **Open the app** button. Android Custom Tabs,
  in-app WebViews and some browsers drop a server redirect to an external scheme when no fresh user tap
  precedes it (typically after an OTP or passkey step), which used to leave users stuck on the login page.
  `http(s)` redirects are unchanged. `javascript:`, `data:`, `vbscript:` and `file:` are refused even if
  registered.
- **Loopback** (desktop/CLI apps, RFC 8252 §7.3): register `http://127.0.0.1/callback` without a port, and
  any port matches. A registered port stays exact.
- These apply to apps registered through the Admin API. The built-in Lokoon apps (portal, admin console,
  Places, Events, mobile) have no redirect URLs: they sign in with their own forms (`grant_type=password`).

### Usernames

- Registration takes an optional **username** (3–32 of `a-z 0-9 . _ -`, starting and ending with a letter or
  digit, case-insensitive, with a reserved list such as `admin` and `support`). Left blank, the email is the
  username. Users sign in with either.
- `GET /realms/{realm}/username-available?username=…` → `{"available": true}` or
  `{"available": false, "reason": "…"}`, for live checks in custom sign-up UIs. It is public and limited like
  the interactive pages (`RATE_LIMIT_INTERACTIVE_PER_MINUTE`). Emails are never checkable, so there's no
  account enumeration by email.
- **Bloom filter:** each replica keeps a bloom filter of all usernames (~1 % false positives, ~1.2 bytes
  per user). It loads at start, adds new users every 5 s and is rebuilt hourly or when it outgrows its size. A miss answers "available"
  with no DB query (60k rps per 1-CPU pod vs 9k rps for a DB check). A hit is confirmed against the unique
  index, which stays the authority: a name taken on another replica in the last 5 s can briefly show as
  available, and the sign-up form then reports it as in use.
