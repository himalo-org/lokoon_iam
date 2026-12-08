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
| `AUTH_LOKOON_<CLIENT>_{REDIRECT_URIS,WEB_ORIGINS,POST_LOGOUT_URIS}` | localhost dev URLs | Seeded client URLs (JSON list, comma or `##` separated) |
| `ACCOUNT_PORTAL_URL` | – | Link target in emails and pages |
| `WEBAUTHN_EXTRA_ORIGINS` | – | Additional passkey origins (comma separated) |

## Tokens and sessions (seconds)

| Variable | Default | |
|---|---|---|
| `ACCESS_TOKEN_TTL` | `300` | Realm default; a client can override it (see below) |
| `SSO_IDLE_TTL` / `SSO_MAX_TTL` | `1800` / `28800` | Browser session idle / absolute lifetime |
| `OFFLINE_IDLE_TTL` | `2592000` | Offline (refresh) token idle lifetime |
| `AUTH_CODE_TTL` | `60` | Authorization code |
| `ACTION_TOKEN_TTL` | `43200` | Email links (verify, reset, magic link) |
| `RECENT_AUTH_SECONDS` | `600` | Credential changes in the account console need a login at most this old |
| `SIGNING_KEY_ROTATION_DAYS` | `90` | New signing key after N days (0 = never). The old key stays in JWKS for another N days, then is deleted. Replicas pick up new keys within 60 s |

## Login security

| Variable | Default | |
|---|---|---|
| `LOGIN_MAX_FAILURES` / `LOGIN_LOCKOUT_SECONDS` | `5` / `900` | Temporary lockout. Emits `iam.security.alert` (`brute_force`) |
| `PASSWORD_MIN_LENGTH` | `12` | Also needs upper, lower, digit, special; can't equal the username or email; max 128 |
| `PASSWORD_HISTORY` | `5` | The last N passwords can't be reused |
| `PASSWORD_BREACH_CHECK` | `false` | Reject passwords found in Have I Been Pwned. k-anonymity: only 5 hex chars of the SHA-1 leave the service. Fails open |
| `MFA_REQUIRED_ROLES` | `mfa_required,super_admin,…` | Users with any of these realm roles must enrol and use MFA |
| `RATE_LIMIT_INTERACTIVE_PER_MINUTE` | `30` | Per client IP: login, registration, reset and magic-link POSTs. 0 = off. 429 + `Retry-After` |
| `RATE_LIMIT_TOKEN_PER_MINUTE` | `600` | Per client IP: token, introspection and revocation endpoints |
| `TRUSTED_PROXIES` | private + loopback ranges | CIDRs whose `X-Real-IP` is believed (e.g. `10.0.0.0/8,192.168.1.5`). Everything else is keyed on the TCP peer |

Rate limits are kept in memory per replica, so the cluster-wide limit is N × replicas. Put a shared limiter in
front (gateway/WAF) if you need exact global limits.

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
- **Expo Go** (dev only): the `lokoon-mobile` dev defaults include `exp://*`, so a physical phone running
  `exp://<LAN-IP>:8081/--/auth/callback` can return. In production, set
  `AUTH_LOKOON_MOBILE_REDIRECT_URIS` to your real scheme or App Link.
- **Phones on the tunnel** (`iam.lokoon.com`): web clients must have redirect URIs on a host the phone can
  reach (`AUTH_LOKOON_<CLIENT>_REDIRECT_URIS`). The `localhost` dev defaults only work on this machine.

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
