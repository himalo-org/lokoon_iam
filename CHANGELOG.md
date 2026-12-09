# Changelog — Lokoon IAM

All notable milestones and changes to `D:\lokoon_iam` are documented chronologically.

## [Unreleased]

### Images: no fixable HIGH/CRITICAL vulnerabilities (2026-12-09)
- All images install their base OS's security updates (`apt-get upgrade` / `apk upgrade`).
- Node images drop npm and corepack from the runtime layer (build tools; most of the findings, e.g. `tar`, `cross-spawn`).
- Python images uninstall `uv` after installing dependencies (0.5.14 had a critical advisory; containers start from `.venv`).
- Trivy: 0 fixable HIGH/CRITICAL in all 7 images (was 16-40 each), which CI's scan step requires.

### SDKs 0.4.3 (2026-12-09)
- TypeScript: Google popup sign-in fix; `LokoonApiClient` keeps the token on its own origin.
- Python: `SignInClient` (backend sign-in, sign-up, forgot password, refresh, logout).

### CI fixed (it failed on every commit)
- `aquasecurity/trivy-action@0.28.0` no longer exists (the action's tags were renamed `v*`): pinned to the v0.36.0
  commit. This failed the secret scan and every image build at "Set up job".
- The OIDC conformance job had no `WEBAUTHN_ORIGINS` and no fake social providers, so the passkey and social tests
  failed: it now sets them and starts `sms_sink.py`. All 66 tests pass locally with that config.

### Fixed (TypeScript SDK)
- Google sign-in popup: Google's pages send `Cross-Origin-Opener-Policy: same-origin`, which cut the link to the
  popup, so the SDK reported "window closed" while the user was still signing in and never got the answer. The
  callback now also answers over a same-origin BroadcastChannel; cancel is detected when focus returns to the page.
- `LokoonApiClient` refuses absolute URLs on another origin instead of sending them the access token.

### Python SDK: sign-in on the backend
- `SignInClient`: sign_in (password, authenticator code, recovery code, authenticator setup, new password, phone,
  social, passkey), sign_up, forgot_password, request_phone_code, refresh, logout, sign_in_options; typed
  `SignInError` (required actions, `totp.key`), forwards the visitor's IP and User-Agent. Tested against auth-service.

### SDKs 0.4.2 (2026-12-09)
- TypeScript: `totpKey(uri)` and `SignInError.totp.key` give the authenticator key to type during setup
  (grouped base32), instead of the raw secret. No other API changes; Python, Go and Rust are version bumps only.

### Admin console: the rest of the issues from testing the live site (2026-12-09)
- Users: Create User (email, name; optionally emails a set-password link); search works (it sent `q`, the API takes `search`);
  names show; sessions show browser, IP, sign-in and last-active time, sign-in methods and apps.
- Roles, groups, access requests: pick users by email or name, not by UUID. Click a role to see its permissions
  (built-in ones too, new `GET /api/v1/roles/{id}/permissions`). Permissions list shows the real key and category.
- Access requests can be created (user, role, duration, reason).
- Signed out, the console shows only the sign-in form (no navigation). Form fields have labels.
- auth-service: admin session list includes `browser`; the console passes the visitor's browser on sign-in.
- Gateway keeps auth-service's CORS headers on `/realms/*` (browser sign-in on account.lokoon.com was blocked).

### Admin console fixes from testing the live site (2026-12-09)
- Apps can be edited (web origins, audiences, active/suspended); saving creates or links the app in auth-service.
  The list shows which apps aren't linked, so can't sign anyone in (Places, Events and mobile on production).
  Rotate Secret is hidden for built-in apps and unlinked ones.
- Signing keys load through the console's server (the page fetched `http://localhost:8005` in the browser).
- Audit log: shows the real event (`resource.action`), target and result (it read fields the API doesn't have);
  a failed load on any page shows a banner instead of an empty list.
- Authenticator setup shows the key to type (grouped base32, new SDK `totpKey()` / `SignInError.totp.key`),
  not the server's raw secret, in the admin console, the portal sign-in and the portal settings.
- Sessions get the visitor's IP: the admin console forwards `CF-Connecting-IP`; `GW_TRUSTED_PROXY_CIDR` documented.

### Social sign-in is back, without redirecting the app (2026-12-09, SDKs 0.4.1)
Google, Apple, Microsoft and GitHub (ADR 0007, amended). The provider's popup or native sheet gives the app an
ID token (GitHub: a code); the app sends it on `grant_type=urn:lokoon:params:oauth:grant-type:social` with the
single-use `social_state` from `POST /login-actions/social`. Signature, audience, issuer and nonce are checked;
a verified email links the existing account (Microsoft work accounts' emails don't count), else an account is
created where sign-up is allowed. MFA and required actions apply as for passwords (amr `fed`).
- Config: `SOCIAL_{GOOGLE,APPLE,MICROSOFT}_CLIENT_IDS`, `SOCIAL_GITHUB_CLIENT_ID` / `_SECRET`; sign-in options
  list them as `socialProviders`. Account API: `GET /account/linked-accounts`, `DELETE …/{provider}` (409 if it's
  the only way to sign in).
- TS SDK: `startSocialSignIn()`, `signIn({ social })`, `signInWithSocial(provider, { redirectUri })`,
  `socialPopup()`, `completeSocialPopup()`, `SignInError.social`. Closing the passkey prompt is now
  `passkey_cancelled`; `npm pack` builds first.
- Account portal: "Continue with …" buttons (shown when configured), `/social-callback`, linked accounts.

### No redirects at all; products registered by admins; passkeys in apps' forms (2026-12-09)
Owner decision (ADR 0007): every app signs in from its own form, and products are registered by an admin
instead of being hard-coded in auth-service.
- **auth-service:** no authorization endpoint, auth codes, PKCE or login cookies (migration `0007_no_redirects.sql`
  drops `auth_codes` and the clients' redirect/logout URL columns). Logout is `POST` with `id_token_hint` (204);
  `post_logout_redirect_uri` and `redirectUris` are refused (400). Social login (the upstream-IdP broker) and
  linked accounts are removed; their rows stay, unused.
- **Products are registered apps:** the catalog seeds only the portal, console, user-service and IAM API. The
  existing Places/Events/mobile clients keep their ids, secrets and roles as ordinary registered clients; their
  audiences moved to the client attribute `audiences` (added to `aud`). `AUTH_CLIENT_{PLACES,EVENTS}_API_SECRET`,
  `AUTH_LOKOON_{PLACES_WEB,EVENTS_WEB,MOBILE}_ORIGINS` and `IDP_*` are gone (ignored with a warning).
- **Passkeys from the app's form:** `POST /realms/{realm}/login-actions/passkey` gives options, then the passkey
  grant `urn:lokoon:params:oauth:grant-type:passkey` (amr `hwk`, counts as MFA). Added through the account API
  (`POST /account/passkey`) or, when an admin requires one, during the password grant (`passkey_options` /
  `passkey_state`). `mfa_required` says `passkey_available`. Ceremony state is sealed: bound to the user for
  registration, single-use for sign-in. **`WEBAUTHN_RP_ID`** (e.g. `lokoon.com`) sets the domain passkeys belong
  to; **`WEBAUTHN_ORIGINS`** lists app origins. Changing the RP ID orphans passkeys made under the old one.
- **IAM API:** applications have no redirect fields (422 if sent; migration `0006_drop_redirect_columns`); origins,
  scopes and `audiences` sync to auth-service. Admin console: "Web origin" and "Token audiences" instead of redirects.
- **SDKs 0.4.0 (breaking, TypeScript):** `buildLoginUrl`, `handleCallback`, `buildLogoutUrl`, PKCE helpers and
  `redirectUri` / `postLogoutRedirectUri` / `authorizationEndpoint` are removed; `logout()` returns nothing. New
  `signInWithPasskey()`, `createPasskey()`, `getPasskey()`, `SignInError.passkeyAvailable` / `.passkey`. Apps on
  0.3.0 that use discovery must upgrade (discovery has no `authorization_endpoint`). Python/Rust/Go: version only.
- **Account portal:** "Sign in with a passkey", "Add a passkey"; linked social logins removed.
- **Sign-in rate limit per account:** password and passkey grants count per (client IP, account), with a per-IP
  cap of 10x `RATE_LIMIT_INTERACTIVE_PER_MINUTE`. A server-side app's users share its IP, so one person hammering
  its form no longer blocks everyone else.

### Built-in apps have no redirect URLs (2026-12-09)
The portal, admin console, Places, Events and mobile clients sign in with their own forms only. auth-service no
longer registers redirect or post-logout URLs for them, so the redirect sign-in and logout redirect can't be used
with these clients. `AUTH_LOKOON_<APP>_REDIRECT_URIS` and `_POST_LOGOUT_URIS` are removed (ignored with a warning
if still set). Browser origins stay, as `AUTH_LOKOON_<APP>_ORIGINS` (the older `_WEB_ORIGINS` name still works).
Apps registered through the Admin API can still use redirects. The IAM API's catalog clears the old callback URLs
(migration `0005_no_app_redirects`).

### Phone options each realm chooses; monthly SMS limits (2026-12-09)
Phone features are now per-realm switches, all off until the realm's developer turns them on (Admin API
`phoneLoginAllowed`, `phoneRegistrationAllowed`, `smsSecondFactorAllowed`; apps read
`/login-actions/sign-in-options`). Migration `0006_phone_options.sql`.
- **Sign-up with only a phone number:** a texted code to a number without an account creates one (verified number,
  default roles, username `user-…`). Claiming the code and verifying the number happen in one transaction, so two
  requests can't make two accounts.
- **Texted code as the second factor:** offered with the `mfa_required` / `action_required` answer
  (`sms_available`, masked `phone_hint`); the app asks for the text with `send_phone_code=true` after the password
  is checked, so nobody can make the service send texts without the password. amr `pwd sms mfa`.
- **Admin console:** phone sign-in and the texted second factor, when the console's realm allows them.
- **Monthly limits:** `SMS_<NAME>_MONTHLY_LIMIT`, checked with the daily one under a per-provider lock.
- **TS SDK:** `getSignInOptions()`, `signIn({ sendPhoneCode })`, `SignInError.smsAvailable` / `.phoneHint`.
- **Tests:** conformance 76/76 (4 new), SDK 21, portal 8, admin console 12; both apps build.

### Review fixes (2026-12-09)
- Accounts without a password (phone sign-up, social sign-in) couldn't set a password, add an authenticator or
  change their number (each asked for a password they don't have, and counted toward lockout). They now confirm
  with a sign-in from the last 5 minutes. Their only phone number can't be removed (`409 phone_needed`).
- Phone sign-up with phone sign-in off made accounts that could never sign in again: sign-up now implies sign-in.
- Another account asking to verify the same number made your verification code unusable: codes are now looked up
  per account.
- "Forgot password" mails are limited to 3 a minute per account, not only per IP.
- Phone sign-up texts are capped: `SMS_SIGNUP_PER_HOUR` (default 50) unused sign-up codes per realm and hour,
  bounding SMS pumping.
- Wrong texted sign-in codes no longer count toward the account lockout, so knowing someone's number isn't enough
  to lock them out.
- Production readiness: without SMS providers in production, phone features report off instead of offering codes
  that never arrive; provider URLs must be https (plain http only on a private network); SMS counters on
  `/metrics`; the sign-up cap check and the new code are atomic (parallel requests can't exceed it); SMS settings
  in Compose (`sms.env`, git-ignored; `sms.env.example`), `.env.example`, the Kubernetes config and secret
  templates, and DEPLOYMENT.md.
- The texted second factor is sent in the background, so a slow SMS provider no longer holds a database
  connection for the whole request.

### Phone numbers: verification and sign-in by SMS code (2026-12-09)
Users add and verify a phone number in the account portal (Security page) or any app, and can then sign in with a
texted code instead of a password ("Use phone number" on the portal's sign-in form). The account's MFA rules still
apply. SMS goes through an ordered list of providers (Twilio, Vonage, Textbelt, or any HTTP SMS API such as an
Android SMS-gateway app). A provider that fails, times out or reaches its daily limit (counted across replicas)
hands the message to the next one, so free tiers can go first. Setup: `docs/auth-service-config.md`.
- **Security:** codes are 6 digits, live 10 minutes, allow 5 tries, and are stored hashed. Limits are one code per
  number a minute and 5 per number or account an hour. Sign-in codes go only to verified numbers, and the answer is
  the same, in the same time, for unknown numbers, so no account discovery and no texts to random numbers.
  `SMS_ALLOWED_PREFIXES` limits countries. Wrong sign-in codes don't lock the account (anyone who knows the
  number could send them; each code allows 5 tries); a wrong texted second factor does. A verified number belongs
  to one account. Verifying it emits `iam.user.verified` (channel `phone`).
- **TS SDK:** `requestPhoneCode()`, `signIn({ phone, phoneCode })`.
- **Tests:** conformance 72/72 (5 new, against a fake provider that checks fallback and daily limits), unit 23,
  SDK 20, portal 7, and the browser journey (add a number, verify it, sign out, sign in with a texted code).

### SDK release 0.3.0 (2026-12-09) — sign-in from the app's own form
TS SDK: `signIn()` (password or texted phone code), `SignInError`, `forgotPassword()`, `requestPhoneCode()`, `logout()` ends the server session, `redirectUri` optional.
Other SDKs: version bump only (they validate tokens; sign-in is the plain HTTP API in `packages/README.md`).

### Sign-in without redirects (2026-12-09) — apps use their own forms
The account portal and admin console no longer send the browser to the auth-service. Each has its own sign-in form;
the OAuth callback pages are gone. Every step happens in the app: password, authenticator code or recovery code,
first authenticator setup (QR code, mandatory for admin roles), forced password change, "check your email", and
"Forgot password?". The portal's security page now changes the password, adds an authenticator and makes new recovery
codes in place; it no longer links to the auth-service console. Mobile and other clients use the same API
(`packages/README.md`).
- **auth-service:** `grant_type=password` for interactive (standard-flow) clients with the login page's rules: generic
  error and same timing for unknown users, per-account lockout, events, MFA policy and step-up (`acr_values=2`),
  required actions. A one-time code is never used up by a request that can't finish: a forced password change is
  asked for, and checked, before the second factor and applied after it. Password sign-ins get the login page's
  per-IP budget (30/min), not the token endpoint's 600/min. New JSON endpoints: `login-actions/forgot-password`,
  `account/password`, `account/totp`, `account/recovery-codes` (each needs the current password; wrong guesses count
  toward lockout).
- **TS SDK:** `signIn()`, `SignInError`, `forgotPassword()`; `logout()` also ends the server session; `redirectUri` is
  optional (only the redirect flow needs it); API errors carry the server's `error_description`.
- **Admin console BFF:** `POST /api/auth/login` (same-origin only, forwards the browser IP for rate limiting, refuses
  accounts without an admin role and ends the session it opened); logout is a POST that clears the cookie.
- **Still served by the auth-service, on purpose:** the authorization endpoint and its pages, for sign-in with Google
  or another provider (that has to visit the provider), passkey sign-in, third-party apps, and the pages email links
  open (verify email, reset password).
- **Measured:** conformance 67/67 (10 new), root integration 24/24, TS SDK 19, portal 6, admin console 11, browser
  journeys in both apps (one page load each, no navigation to the auth-service). Sign-in throughput 34/s per replica
  with p50 366 ms at 16 concurrent, against 15/s and 977 ms for the old redirect flow. The cap is the 4 concurrent
  argon2 hashes per replica (`ARGON2_MAX_CONCURRENCY`). JWKS 32.6k rps and discovery 22.4k rps, unchanged.

### SDK release 0.2.2 (2026-12-08) — MIT license, public registries
The repo is public. The SDK packages are now MIT-licensed (`packages/*/LICENSE`; the services stay unlicensed),
which also lets pkg.go.dev show the Go docs (it hid them for lack of a license). Go and Rust need no token any more.
The release can also publish to PyPI (trusted publishing), crates.io and npmjs. Each is off until configured
(`packages/README.md`), and every publish step skips existing versions, so a release can be re-run once a registry is
set up. No SDK code changes.

### SDK release 0.2.1 (2026-12-08) — every SDK from one tag
The release workflow now tests Go (`-race`) and Rust (clippy, tests) before publishing anything, ships
`lokoon-event-contracts` as a wheel (the documented revocation feed `follow_revocations` lives there and was never
released), and pushes the Go module tag itself. No code changes from 0.2.0. Install for each language: `packages/README.md`.

### SDK release 0.2.0 (2026-12-08) — tag `sdk-v0.2.0`
npm `@himalo-org/auth-sdk`, Python `lokoon-auth-sdk` + `lokoon-iam-proto`, Rust `lokoon-auth` (git tag), Go module tag
`packages/go-auth-sdk/v0.2.0`. Contains the SDK bug hunt and expert-review round 2 above. **Behaviour change:**
`hasRole`/`has_role`/`HasRole` check realm and org roles only; check client roles with
`requireClientRole`/`require_client_role`/`RequireClientRole`.

### Production acceptance test (2026-12-08) — k3s, through the ingress
All suites green (Python 7 packages, TS SDK + 2 apps, Go `-race`, Rust SDK, auth-service unit + 57 conformance,
production check). On the cluster: `scripts/k8s_acceptance.py` 20/20, load, and failure drills. Four fixes:
- **Rate-limited requests came back as 500/502 behind an ingress.** auth-service answers 429 without reading the body,
  so hyper closes the connection, but Traefik reused it. The 429 now says `Connection: close`
  (over-limit token burst: 33 of 3000 were 5xx, now 0 of 9000).
- **Every rollout or node drain answered in-flight requests with 502** (1,092 of 300k when one auth-service pod was
  deleted). SIGTERM races the endpoint removal; all 8 HTTP containers now get a 5 s `preStop` sleep.
  Pod kill + full rolling restart under load: 500,000 requests, 0 errors.
- **Refresh-token reuse and authorization-code replay end the session.** Before, only the token family was revoked,
  and the stolen access token stayed valid until it expired. Now `iam.session.revoked` makes every service reject it
  (measured 0.6–0.8 s across pods).
- Local smoke: the SMTP sink accepts the generated credentials (auth-service refused to send without AUTH).
- Measured through Traefik: discovery 16.6k rps (p99 11.7 ms), JWKS 22k rps (p99 9 ms), 0 errors; HPA scaled
  auth-service 2 to 4. Postgres pod restart: token endpoint unavailable ~11 s, recovered without any pod restart, and
  events flowed again afterwards.

### First real Kubernetes run (2026-12-08) — k3s, from an overlay
Applying the manifests to a real cluster (`scripts/k8s_localize.py`, DEPLOYMENT §4) found three bugs that schema validation can't:
- **user-service crashed on start in any cluster:** Kubernetes injects `USER_SERVICE_PORT=tcp://10.43…:8002` for the `user-service` Service, and the `user_service_port` setting read it. All 12 pod specs now set `enableServiceLinks: false` (services are found by DNS).
- **Overlay hosts never reached the Ingress or TLS Certificate:** the host `replacements` ran in the base, with the base's `example.com` placeholders, so the documented "override config.env in an overlay" deployment would have served 404s and requested certificates for the wrong names. They now live in `components/hosts`, included by the base and every overlay; `overlays/example` shows the pattern (incl. the ACME email patch) and CI fails if its render still contains a base placeholder.
- **auth-service crash-looped until Postgres was up:** it now waits up to ~60 s for the database instead of exiting (a crash loop backs off up to 5 min). Clean deploy: 0 restarts.
- Verified on the cluster: all pods ready under Pod Security `restricted`; discovery/JWKS/M2M via the Traefik ingress with the overlay issuer; Admin API 404 from outside; IAM API 401 without and 403 with an under-privileged token; 4 per-pod revocation queues (2 user-service + 2 notification-service); NetworkPolicy blocks Postgres and auth-service from other namespaces.
- `*.sql` pinned to LF in `.gitattributes` (sqlx checksums migrations; a CRLF checkout would stop auth-service).

### Production readiness (2026-12-08)
- **auth-service didn't announce sign-ups or disable/enable.** Only deletions, credentials, sessions and security alerts reached the bus, so user-service kept disabled users `active` (and would have kept them active for Places/Events) and created profiles without username or verified status. Migration `0004_user_lifecycle_events` publishes `iam.user.created`, `iam.user.verified`, `iam.user.suspended` and `iam.user.reactivated` (service accounts excluded). Verified live: disable → `suspended` in user-service; a suspended user's tokens are also revoked on every pod via the revocation feed. Conformance `test_user_lifecycle_is_announced`.
- Correction: user-service *does* apply auth-service deletions (all user events carry version 1); the earlier "version-gated" concern was wrong. Verified live.
- RabbitMQ (Compose): removed the dead `iam.audit.events` / `iam.notifications.events` queues from the definitions (they had no consumer and grew forever); the unconsumed `iam.places.sync` / `iam.events.sync` queues are capped by a policy (7 days, 100k messages, oldest dropped; publishers are never refused). The revocation feed survived a broker restart (re-verified: rejected 0.25 s after revoke).
- Checked: kubeconform strict on the rendered manifests (57 valid, 12 CRDs skipped); `cargo audit`, `pip-audit` (7 projects) and `pnpm audit` (3 projects) clean apart from the documented `rsa` ignore (auth-service never does a private-key operation with it; in the Rust SDK it's a test-only dependency).

### Expert review round 2 (2026-12-08) ([review §6](docs/reviews/2026-12-08-expert-review.md#6-round-2-same-day-sdks-usernames-push-devices-native-apps), [benchmarks §2c](BENCHMARKS.md))
- **Security:** PKCE downgrade rejected (`code_verifier` for a code issued without a challenge, RFC 9700 §2.1.1). Confidential clients can require PKCE with `pkce.code.challenge.method=S256`; the Admin API no longer claims PKCE for clients where it isn't enforced.
- **Revocation reaches every replica:** `lokoon_events.follow_revocations` (exclusive queue per process) + `RevokedTokenBloomFilter.apply_event` (session revoke, revoke-all, user suspended/deleted). Wired into user-service and notification-service. Measured: rejected ~0.5 s after revoke.
- **Overload:** DB pool exhaustion returns `503` + `Retry-After: 1` (was `500`). Go/Rust/Python M2M clients retry once on `429`/`503`.
- **Benchmarks reproducible:** `tools/loadgen`; Go `BenchmarkValidate`. 1→4 pod-sized replicas: M2M 656→1,977 tokens/s, 0 errors.

### Fixed (2026-12-08) — SDK bug hunt
- **Go/Rust: client roles passed realm-role checks.** `HasRole`/`RequireRole` (Go) and `has_role`/`require_role` (Rust) matched any client's roles, so "admin" on another app's client passed `RequireRole("admin")`. Now realm + organization roles only; new `RequireClientRole` / `require_client_role`. TypeScript `hasRole`/`hasAnyRole`/`hasAllRoles` without `clientId` had the same bug (UI gating) and now follow the same rule. All four SDKs now agree. **Breaking** for callers that relied on it (none in this repo; admin-console roles are realm roles).
- **Python: session and user revocation did nothing.** iam-management-api revokes `user:<id>` and session ids, but the validator only checked `jti`. It now checks `jti`, `sid` and `user:<sub|global_user_id>`; session/user revocations reject tokens issued before them (re-login works). The exact record is now pruned after `retention_seconds` (was unbounded).
- Go/Rust: `bearer` (lowercase) scheme was rejected (RFC 7235: case-insensitive).
- Go/Rust: with a stale JWKS cache and a hanging IdP, every request queued behind the refresh (up to the 5 s timeout). Known kids are now served from cache while a refresh is in flight.
- Go: JWKS body read without a size limit (now 1 MiB).
- Go/Rust/Python M2M: tokens with `expires_in` ≤ 30 s were never cached (a token request per call). Now cached for at least half their life.
- TypeScript: two tabs refreshing at once replayed the rotated refresh token, which auth-service treats as theft and revokes the session. Refresh now holds a Web Lock and reuses the other tab's result.
- TypeScript: a forged/stray callback (`state` mismatch) deleted the pending PKCE state, cancelling the real login. It's now kept until the state matches.
- TypeScript: discovery didn't check that the document's `issuer` equals the configured one (mix-up protection, OIDC Discovery 4.3).

### Fixed (2026-12-08) — found by browser testing (emulated Pixel 8)
- Auth pages overflowed phone screens (card 92vw + padding, cut off on the right). Card is now border-box with responsive padding: sign-in, sign-up, hand-off and every other auth page fit a 412 px screen.
- Deleting a user in auth-service (Admin API or realm deletion) published nothing, so user-service and notification-service never learned of it, and push tokens survived. Migration `0003_user_deleted_event` adds a trigger that publishes `iam.user.deleted` with the global user id. Verified live: token removed ~1 s after deletion.

### Added (2026-12-08) — push device token sync
- notification-service stores users' push tokens (FCM/APNs/Web Push): `PUT/GET/DELETE /api/v1/notifications/devices` for apps, `GET /api/v1/notifications/users/{id}/devices` for senders (`notifications:send`, now granted to `lokoon-places-api`/`lokoon-events-api`). Upsert by token (moves between accounts), 20 per user, stale (>270 days) hidden from senders, deleted on `iam.user.deleted`. Storage only: no push sending. Migration `0002_push_devices` ([docs](services/notification-service/PUSH_DEVICES.md)).

### Expert review (2026-12-08) — security, customization, SDKs, scalability ([review](docs/reviews/2026-12-08-expert-review.md))
- Keycloak fully removed: no Keycloak names in code, config, env (`KC_*` → `AUTH_*`, `KEYCLOAK_*` → `IDP_*`/`AUTH_*`), DB columns (alembic `0004_rename_idp_columns`, user-service `20261208_0002`), proto (`keycloak_id` → `idp_id`, same tag), HTML form ids (`kc-*` → `auth-*`), acr value (`mfa`). The `import-keycloak` command and PBKDF2 verification are gone (all users already on argon2).
- auth-service: event outbox (`auth_events`) written by DB triggers and handlers → RabbitMQ `iam.events` (`iam.credentials.changed`, `iam.session.revoked`, `iam.security.alert`) and HMAC-signed webhooks; Admin REST `GET /admin/realms/{realm}/events`. Fixes the portal MFA badge never updating.
- auth-service security: per-IP rate limits (429 + Retry-After), `TRUSTED_PROXIES`, `nosniff` + HSTS, RFC 7662 introspection, optional HIBP breached-password check, automatic signing-key rotation with multi-key verification across replicas, refresh-token reuse and lockouts raise security alerts.
- auth-service customization: `AUTH_THEME_DIR` template overrides, per-client claim mappers (`claim.<name>` attributes) and access-token TTL, `PASSWORD_MIN_LENGTH`, `DB_MAX_CONNECTIONS`; every variable documented in [docs/auth-service-config.md](docs/auth-service-config.md).
- auth-service performance (found by pod-sized load tests): fixed a connection-pool deadlock on the authorize/login pages (nested acquire), argon2 moved to a blocking pool capped by `ARGON2_MAX_CONCURRENCY` with no DB connection held while hashing, `MALLOC_MMAP_THRESHOLD_` in the image so argon2 memory is returned (512 MiB pods were OOM-killed after ~2k logins); JWKS/discovery realm lookup cached 30 s (evicted on Admin API changes). Scalability measured at 1/2/4 replicas (BENCHMARKS §2b).
- Fixed: dev client secrets derived from the renamed `AUTH_CLIENT_*` env names (slice offset), user-service/adapters reading `IDP_*` instead of `AUTH_ISSUER_URL`/`AUTH_JWKS_URL` after the rename.
- auth-service native apps: custom-scheme callbacks (`lokoon://…`) get a "Return to the app" hand-off page (`Refresh` header + button) instead of a bare redirect that Custom Tabs/WebViews drop. Also RFC 8252 loopback any-port matching, script schemes refused, and Expo Go `exp://*` in mobile dev defaults ([docs](docs/auth-service-config.md#native-and-mobile-apps-redirects)).
- auth-service usernames: optional username at registration (validated, reserved names, sign in with username or email) and `GET /realms/{realm}/username-available` backed by a per-replica bloom filter (no DB query for free names).
- Load-test finding: HPA max 6 × pool 20 exceeded the DB role's `CONNECTION LIMIT 50` (last replicas starved). K8s now sets `DB_MAX_CONNECTIONS=8`.
- Cleanup: removed a stray generated Keycloak realm render from the repo root and unused imports in the portal/admin console.
- SDKs: OIDC discovery (`Discover` / `Config::discover` / `AuthConfig.discover`), custom validation hooks, Go `RequireRole`/`RequireScope`/`MiddlewareWith` (custom token extractor + error handler), Rust axum extractor (`features = ["axum"]`) and injectable HTTP client.

### Changed (2026-12-08) — Keycloak replaced by `services/auth-service` (ADR 0006)
- New Rust (Axum/sqlx) OIDC provider with Keycloak-compatible endpoints, claims, Admin REST and Account REST: auth code + PKCE, refresh rotation with reuse detection, client_credentials, TOTP + recovery codes, passkeys (WebAuthn), mandatory admin MFA + step-up, email verification, password reset, **magic links** (REQ-GAP-08), execute-actions emails, social/OIDC brokering, isolated realms, `import-keycloak`, `/metrics`.
- Cut-over: Keycloak, `keycloak-config`, `infrastructure/keycloak/` and `scripts/keycloak_patch_existing_realm.py` removed; Compose, gateway (`/realms`, `/resources` public; Admin REST internal), K8s, monitoring, backups, CI (Postgres + mailpit conformance job) point at auth-service. Live users imported from Keycloak.
- Rust (`packages/rust-auth-sdk`) and Go (`packages/go-auth-sdk`) auth SDKs, same contract as the Python/TypeScript SDKs; CI job `sdks-rust-go`.
- Production hardening: hourly purge of expired codes/tokens/sessions, 30 s request timeout, `MALLOC_ARENA_MAX=2` (memory plateau under 10k-concurrency bursts), `cargo audit` in CI, `scripts/check_auth_service_production.sh`. Load-tested at 1k/10k concurrency (BENCHMARKS §2a).
- iam-management-api: cross-realm calls use the master `lokoon-platform-admin` client (`client_credentials`) instead of the Keycloak bootstrap admin's password grant.
- Fixed while browser-testing: post-logout redirect to a bare origin (`https://app` vs `https://app/*`), passkeys now registered as discoverable credentials, password "last changed" shown, client IP taken from the socket/trusted gateway instead of a spoofable `X-Forwarded-For`, admin console dry-run reconcile called a non-existent route.

### Fixed (2026-12-07, browser testing)
- Keycloak realm: added the built-in `basic` scope (KC 25+ only emits `sub` through it); every API rejected tokens with 401 "missing sub".
- Account portal: tokens now carry `aud=account` + account roles (Keycloak Account API: sessions, credentials, linked accounts) and `aud-iam` (org invitations).
- Admin console: `amr` claim for OTP/WebAuthn, so MFA is recognised and step-up works; session cookie split into <4 KB chunks (browsers dropped the ~7 KB cookie, bouncing sign-in back to the login page); Users list shows suspended users and offers Reactivate; rejected sign-ins show the reason.
- `keycloak_patch_existing_realm.py` applies all of the above to existing realms, and pushes `KC_LOKOON_*_{REDIRECT_URIS,WEB_ORIGINS,POST_LOGOUT_URIS}` from env (fixes "Invalid parameter: redirect_uri" after moving to a public domain).
- New one-shot Compose service `keycloak-config` runs `keycloak_patch_existing_realm.py` after Keycloak is healthy on every `up`, as the IAM API service account (no master password). Client URLs/SMTP from `.env` reach existing realms without manual steps.
- user-service / iam-management-api retry the RabbitMQ consumer instead of giving up when the broker starts late.
- TypeScript SDK 0.1.2: a 401 is refreshed and replayed only when the token is expired (`token_expired`/`invalid_token` or no error code), not on `token_invalid`, `invalid_audience`, etc.; a 5xx/429 from the token endpoint no longer signs the user out (only 400/401 end the session).

### Added
- Real SMTP instead of Mailpit: the Mailpit container is gone; Keycloak and notification-service read `SMTP_HOST/PORT/USERNAME/PASSWORD/START_TLS/USE_TLS/FROM_*` from `.env` (credentials JSON-escaped into the realm). `scripts/keycloak_patch_existing_realm.py` pushes them to an existing realm.
- Per-service login mode: editing an application now syncs Keycloak (status, auth mode, realm, redirect/origin/logout URIs) before commit, so suspending an app or switching it to `external_independent` really stops central login. The old-realm client is disabled, not deleted, so switches can be undone.
- A service's own admin (`<svc>.admin` on `lokoon-<svc>-api`) can switch `auth_mode` for its `lokoon-<svc>-web|api` apps (nothing else); any login-mode change requires step-up MFA.

### Security
- IAM API: platform/admin roles are read only from realm roles; a client role named `super_admin` in any client no longer grants platform admin. Organization roles count only on org-scoped tokens (no "owner somewhere = owner everywhere").
- Python SDK: `has_role()` without `client_id` checks realm and organization roles only (same confused-deputy bug, affected every service).
- Open redirect after login (`/<TAB>/evil.com`, `/\evil.com`): new SDK `safeReturnPath`, applied in `handleCallback` and the admin login route.
- Admin console BFF proxy: same-origin check on mutating requests (sibling subdomains are same-site) and rejection of `..` path segments.
- Audit service: human callers can no longer set `actor_id`; events are attributed to the caller unless it holds a service credential.
- Gateway: real client IP from `X-Forwarded-For` only via `GW_TRUSTED_PROXY_CIDR`; behind an ingress all users previously shared one rate-limit bucket.
- Portals: Content-Security-Policy (connect-src limited to self + Keycloak).

### Changed
- npm package renamed `@lokoon/auth-sdk` → `@himalo-org/auth-sdk` (GitHub Packages requires the scope to match the org).

### Fixed
- Security: the IAM API's Keycloak client escalated to the master-realm bootstrap admin on any 401/403 and kept using it. The bootstrap admin is now used only for explicit cross-realm calls and is never cached.
- The IAM API service account couldn't call the admin API at all (no realm-management roles, the realm's `lokoon-roles` scope never applied to it, and KC 26.8 requires the `kc-admin-api` audience). Fixed in the realm template and `scripts/keycloak_patch_existing_realm.py` (renamed from `keycloak_apply_admin_mfa_flow.py`).
- Portal images shipped `apps/*/.env`, including the admin-web client secret and BFF session secret. `.dockerignore` now excludes `**/.env*`.
- Prometheus scraped a non-existent `iam-service` host, and the monitoring stack ran on a stale Compose project/network, so 6 of 8 targets were down. All 8 are up now.
- Portal Docker builds: pinned `pnpm@9.15.9` (unpinned `pnpm@latest` failed on unapproved build scripts).
- `COMPOSE_PROJECT_NAME` now matches the existing data volumes (`lokoon_iam`).
- Dependency CVEs: zod 3 → 4 (account-portal), vitest 3 → 5 (tinypool); removed unused zod/react-hook-form from admin-console.

- Admin MFA: admins with no second factor were locked out (no enrollment path); enrolled admins were prompted twice. Fixed browser flow (template + `scripts/keycloak_patch_existing_realm.py` for existing realms).
- `lokoon-auth-sdk` JWKS cache: back off after a failed refresh and never queue requests behind a hung refresh (Keycloak outage no longer adds up to 5s per request).
- All four services: DB connect/query/pool timeouts; readiness checks capped at 3s and no longer return exception text.

### Added
- SDK publishing: tag `sdk-vX.Y.Z` → `@himalo-org/auth-sdk` on GitHub Packages (npm) and `lokoon-auth-sdk` + `lokoon-iam-proto` wheels on the GitHub Release. Consumer guide: `packages/README.md`.
- Production K8s manifests (see DEPLOYMENT.md §4): all workloads, realm import, NetworkPolicies, ExternalSecrets, backup CronJob, config-driven hosts.
- Gateway config is an env-rendered template shared by Compose and K8s. It runs non-root (`nginx-unprivileged`), and its CORS allowlist is a per-environment regex.
- Production fail-fast on dev placeholder secrets/URLs (Postgres init, Keycloak entrypoint, all Python services).
- Keycloak client redirect/origin/logout URIs are now per-environment variables.
- CI: builds, scans, generates SBOMs for and pushes (main only) all 6 images with SHA tags; validates the kustomize render with kubeconform. Portals take `NEXT_PUBLIC_*` via the `PUBLIC_ENV` build arg.
- Live tests: `tests/test_admin_mfa_enforcement.py`, `tests/test_dependency_outages.py`; SDK `tests/test_jwks_outage.py`.
- CI: Trivy secret/dependency/image scanning and a CycloneDX SBOM artifact.
- Ruff config: exclude generated protobuf stubs, ignore B008 (FastAPI `Depends`).

## [0.1.0] — 2026-12-06

### Added
- **Phase 0:** Repository `.gitignore`, root governance/architecture docs, ADRs (`docs/adr/0001`–`0005`), and Mermaid diagrams (`docs/diagrams/*`).
- **Phase 1:** Docker Compose stack, isolated PostgreSQL databases/users, Keycloak 26 `lokoon` realm import, Redis, RabbitMQ (`iam.events` + retry/DLQ), Mailpit, NGINX API gateway (`gateway.conf`), monitoring configs, and K3s manifests.
- **Phase 2:** `packages/proto` (`lokoon.iam.user.v1`), `packages/event-contracts`, `packages/python-auth-sdk` (`lokoon-auth-sdk`), and `packages/typescript-auth-sdk` (`@lokoon/auth-sdk`).
- **Phase 3 & 4:** `services/user-service` (REST + gRPC + `/me/*` self-service endpoints), `apps/iam-management-api` (RBAC/ABAC, organizations + `/invitations/mine` accept/decline, JIT access requests, groups, service accounts, migrations/privacy, step-up MFA), `services/audit-service` (hash-chained audit trail), and `services/notification-service` (SMTP/Mailpit, templates, webhooks, in-app notifications).
- **Phase 5:** Complete Next.js 16 `apps/account-portal` (`:3101`) and confidential BFF `apps/admin-console` (`:3102`) UIs, proxy/auth routes, and Vitest suites.
- **Phase 6 & 7:** `migrations/engine.py`, `integrations/places-adapter`, `integrations/events-adapter`, and `tests/` (`test_migrations_and_adapters.py`, `test_live_e2e_security_and_benchmarks.py`).
