# Expert review — auth-service, SDKs, operations (2026-12-08)

**Scope:** `services/auth-service` (the in-house IdP that replaced Keycloak, ADR 0006), the four auth SDKs
(Python, TypeScript, Rust, Go), and their deployment.

**Method:** a structured review from three panels:

- **Security** (10 reviewers): OWASP ASVS L2, OAuth 2.0 Security BCP (RFC 9700), OIDC.
- **CIAM platform** (30 senior engineers, ~20 years of identity products): operability and customization.
- **Application developers** (300): SDK ergonomics, plus a live latency / throughput / scalability test.

Every finding below was checked against the code, and every fix has a test. "Deferred" means the reviewers
agreed it isn't needed now; the condition for doing it later is stated.

## 1. Security panel

| # | Finding | Severity | Outcome |
|---|---|---|---|
| S1 | No rate limiting inside the service. The gateway limits requests, but the K8s ingress bypasses it, so credential stuffing and token-endpoint abuse are bounded only by lockout. | High | **Fixed.** Per-IP fixed window on interactive POSTs (default 30/min) and token/introspect/revoke (600/min); 429 + `Retry-After`. Conformance: `test_interactive_rate_limit_per_ip`. |
| S2 | Any private-range peer could set `X-Real-IP`, so inside the cluster rate-limit/lockout attribution was spoofable. | Medium | **Fixed.** `TRUSTED_PROXIES` CIDR list (default: private/loopback, the previous behaviour). |
| S3 | No security event trail: login failures, lockouts, refresh-token reuse and credential changes were invisible to SIEM/audit, and the portal's MFA badge never updated (nothing published `iam.credentials.changed`). | High | **Fixed.** Transactional outbox `auth_events`. DB triggers cover every credential/password/session/lockout change on every code path; handlers record logins and client logins. Delivered at least once to RabbitMQ `iam.events` (publisher confirms) and HMAC-SHA256-signed webhooks; Admin REST `GET …/events` (`view-events`). Verified end to end: user-service, notification and audit consumers ack, DLQs empty. |
| S4 | Refresh-token reuse revoked the family silently. | Medium | **Fixed.** Raises `iam.security.alert` (`token_reuse`, severity high). Lockouts raise `brute_force`. |
| S5 | No way for resource servers to learn about a logout before the access token expires (up to 5 min). | Medium | **Fixed.** RFC 7662 introspection (confidential clients; sees revoked sessions and disabled users; refresh tokens visible only to their own client); advertised in discovery. Conformance: `test_introspection*`. |
| S6 | Single signing key forever; a manual rotation would have broken verification on other replicas until restart. | Medium | **Fixed.** `SIGNING_KEY_ROTATION_DAYS` (90): new key under the advisory lock, old key kept in JWKS for another period, every replica reloads within 60 s, and verification picks the key by `kid`. |
| S7 | Missing `X-Content-Type-Options` on JSON responses; no HSTS. | Low | **Fixed.** `nosniff` everywhere, HSTS when the issuer is https. |
| S8 | No breached-password screening (NIST 800-63B §5.1.1.2). | Low | **Fixed, opt-in.** `PASSWORD_BREACH_CHECK`: HIBP range API with k-anonymity (5 hex chars leave), fails open. |
| S9 | Password policy hard-coded. | Low | **Fixed.** `PASSWORD_MIN_LENGTH`; complexity rules and history (`PASSWORD_HISTORY`) unchanged. |
| S10 | Rate limits are per replica (N × limit cluster-wide). | Info | **Accepted.** Documented; an exact global limit belongs in the gateway/WAF. Revisit if abuse shows up across replicas. |
| S11 | `cargo audit`: RUSTSEC-2023-0071 (rsa, Marvin). | Info | **Accepted.** `rsa` is used only to generate and parse keys; signing goes through `ring`. Re-checked in CI. |

Already in place and confirmed by the panel: PKCE (S256) required for public clients, exact redirect-URI
matching, one-time codes with replay → family revocation, refresh rotation, argon2id with transparent
rehash, constant-time unknown-user path, lockout, CSRF on every form, strict CSP / `frame-ancestors 'none'`
/ no-store on pages, MFA enforced by role plus step-up (`acr_values=mfa`), signing keys and TOTP secrets
encrypted at rest, a hardened container (read-only, non-root, no capabilities), and production refusing dev
placeholders.

## 2. CIAM platform panel — customization and operations

| # | Request | Outcome |
|---|---|---|
| C1 | Branding without forking: login/account pages. | **Done.** `AUTH_THEME_DIR`: any built-in template can be overridden (`base.html` alone rebrands everything), compiled at startup. |
| C2 | Per-application token contents. | **Done.** Client attributes `claim.<name>` = `attr:` / `attrs:` / `static:`; reserved identity/authz claims can't be overridden. Conformance: `test_client_claim_mappers_and_ttl`. |
| C3 | Per-application token lifetime. | **Done.** `access.token.lifespan` (60–86400 s). |
| C4 | Webhooks for integrators who don't run RabbitMQ. | **Done.** `EVENT_WEBHOOK_URLS` / `EVENT_WEBHOOK_SECRET` (Stripe-style `t=…,v1=…` signature; verifier snippet in the config doc). |
| C5 | Every knob in one place. | **Done.** [docs/auth-service-config.md](../auth-service-config.md). |
| C6 | Pool size fixed at 20. | **Done.** `DB_MAX_CONNECTIONS`. |
| C7 | JWKS and discovery cost a DB round trip each. | **Done.** Realm lookup cached 30 s per replica (bounded). |
| C8 | Keycloak naming leaking into APIs, env, DB and protos. | **Done.** Removed everywhere except history (CHANGELOG, ADR 0001/0006) and the immutable first sqlx migration; DB columns renamed by migration. |
| C9 | Custom authentication steps (e.g. risk scoring, a CAPTCHA step) as plugins. | **Deferred.** No consumer needs it yet. When one does, add a pre-login webhook hook point instead of a plugin runtime. |
| C10 | SAML IdP. | **Deferred.** No SAML relying party exists; OIDC brokering covers inbound SAML via providers. |

## 3. Developer panel — SDKs

| # | Request | Outcome |
|---|---|---|
| D1 | Don't hard-code `/protocol/openid-connect/certs`. | **Done.** Discovery in Go (`Discover`), Rust (`Config::discover`) and Python (`AuthConfig.discover`), pinning the document's `issuer` (OIDC Discovery §4.3). The TS browser client already used discovery. |
| D2 | Custom acceptance rules (tenant pinning, require MFA, allow-listed clients). | **Done.** Go `Config.Check`, Rust `Validator::with_check`, Python `JWTValidator(extra_check=…)`. |
| D3 | Go: role/scope guards; tokens from cookies; own error format. | **Done.** `RequireRole`, `RequireScope`, `Require(func)`, `MiddlewareWith{Extract, OnError}`, `DefaultErrorHandler` (401/403/503). |
| D4 | Rust: framework integration and a custom HTTP client. | **Done.** `features = ["axum"]` `Authenticated` extractor with `require_role` / `require_scope`; `Validator::with_http_client`. |
| D5 | Multi-issuer (several realms) in one service. | **Python already has it** (`MultiIssuerJWTValidator`). For Go/Rust: **not needed**; one validator per issuer selected by the token's `iss` is a few lines, so a built-in would add API surface for a rare case. |

All SDK additions have unit tests (Go with `-race`; Rust with and without the axum feature).

## 4. Latency, throughput, scalability

See [BENCHMARKS.md §2b](../../BENCHMARKS.md#2b-horizontal-scaling-auth-service-replicas). Replicas match the
K8s pod limit (1 CPU, 512 MiB each) and share one Postgres on the same 20-core host as the load generator.

Load testing at pod-sized limits found three real defects. None showed up at the earlier
unlimited-CPU benchmark (§2a), and all three are fixed and re-verified:

1. **Connection-pool deadlock.** The authorize endpoint (and a failed login) held a pooled connection
   while `login_page` acquired a second one. With 50 concurrent logins every connection was held by a
   task waiting for another, so requests failed after the 5 s acquire timeout (850 errors in one run).
   `login_page` / `login_for` now borrow the caller's connection, and every remaining helper that acquires
   its own connection was checked to have no caller holding one.
2. **argon2 on the async workers while holding a DB connection.** Hashing now runs on the blocking pool,
   capped by `ARGON2_MAX_CONCURRENCY` (default 4). The cap is explicit because CPU detection inside a
   container returned the host's 20 cores, which allowed 20+ concurrent 19 MiB hashes. The login handler also
   releases its connection while hashing.
3. **Memory never returned after login bursts.** glibc's dynamic mmap threshold moved argon2's 19 MiB
   buffers into the heap after the first free, and a 512 MiB pod was OOM-killed after about 2k logins. The
   image now sets `MALLOC_MMAP_THRESHOLD_=131072` (with `MALLOC_ARENA_MAX=2`). Three back-to-back runs of
   1000 logins at c=50 now leave RSS at about 6 MiB, with 100 % success.

## 5. Open items for the owner

- Scaling limit, measured (BENCHMARKS §2b): Postgres CPU stayed ~20 % at 4 replicas. The hard limit was
  the DB role's `CONNECTION LIMIT 50` (4 × 20 pooled connections starved the last two replicas). K8s now uses
  8 per pod, so the HPA max of 6 fits. Before raising `maxReplicas` past 6, raise the role limit or add PgBouncer.
  Past 4 replicas on one shared host, token/login throughput was bounded by host CPU, not the service.
- Legacy RabbitMQ queues without consumers (`iam.audit.events`, `iam.notifications.events`,
  `iam.places.sync`, `iam.events.sync`) are accumulating messages. They predate this work (the live consumers
  use `audit.iam.events`, `notifications.iam.events`, `user-service.iam.events`); delete them or give them
  consumers.

## 6. Round 2 (same day): SDKs, usernames, push devices, native apps

The second pass reviewed what changed after round 1: the four SDKs (after the [SDK bug hunt](../../CHANGELOG.md)),
usernames and the bloom filter, push-device sync and native-app redirects. Measurements:
[BENCHMARKS §2c](../../BENCHMARKS.md#2c-re-run-after-the-sdk-and-pkce-changes-2026-12-08-round-2).

### Security panel (10)

| # | Finding | Outcome |
|---|---|---|
| R2-S1 | **PKCE downgrade:** a code issued without a challenge was redeemable with any `code_verifier` (RFC 9700 §2.1.1). | **Fixed.** Rejected. Conformance `test_pkce_downgrade_rejected_and_required_per_client`. |
| R2-S2 | The Admin API reported `pkce.code.challenge.method=S256` for every client; confidential clients weren't held to it. | **Fixed.** Reported only where enforced; setting it on a confidential client now enforces PKCE. |
| R2-S3 | **Revocation reached one replica at most.** The Python filter was per process, fed only by the replica that revoked; services' event queues are shared, so each event reaches one replica. | **Fixed.** `lokoon_events.follow_revocations` binds an exclusive queue per replica; `RevokedTokenBloomFilter.apply_event` handles session revoke, revoke-all, suspend, delete. Wired into user-service and notification-service. Live: rejected ~0.5 s after revoke. |
| R2-S4 | Role confusion in Go/Rust/TS `hasRole` (another app's client role passed realm-role checks). | **Fixed** (bug hunt); all four SDKs now agree. |
| R2-S5 | Two browser tabs refreshing at once triggered refresh-token reuse detection and revoked the session. | **Fixed** (Web Lock). |
| R2-S6 | `username-available` allows probing which usernames exist. | **Accepted.** Rate-limited with the interactive budget, and registration reveals the same fact. Choosing a username is inherently public. |
| R2-S7 | Push tokens are upserted by token, so registering someone else's token moves it to your account. | **Accepted.** Needs the victim's device token (a device secret); impact is misrouted pushes, not data access. Revisit if tokens are ever exposed in an API. |
| R2-S8 | App-scheme redirects can be claimed by another Android app. | **Mitigated:** PKCE is mandatory for public clients, so an intercepted code is useless. For production apps, prefer verified App Links / Universal Links (`https://` redirect URIs already work). |

### CIAM platform panel (30)

| # | Request | Outcome |
|---|---|---|
| R2-C1 | Pool exhaustion surfaced as `500`. | **Done.** `503` + `Retry-After: 1`; unit test `pool_exhaustion_is_503`. |
| R2-C2 | Benchmarks weren't reproducible (the load generator wasn't in the repo). | **Done.** `tools/loadgen`. |
| R2-C3 | Per-client security policy. | **Done** for PKCE (`pkce.code.challenge.method`). |
| R2-C4 | Legacy RabbitMQ queues still accumulating (`iam.events.sync` had 348 messages). | **Open**, owner decision (same as §5). |

### Developer panel (300)

| # | Request | Outcome |
|---|---|---|
| R2-D1 | M2M clients fail the caller on a brief overload or rate limit. | **Done.** Go, Rust, Python retry once on `429`/`503` when `Retry-After` ≤ 2 s. |
| R2-D2 | Short-lived M2M tokens (≤ 30 s) were never cached. | **Done** (bug hunt): cached for half their life. |
| R2-D3 | App-specific role guards in Go/Rust. | **Done.** `RequireClientRole` / `require_client_role`. |
| R2-D4 | Customizable revocation. | **Done.** `retention_seconds`, custom `exact_verifier`, `follow_revocations(event_types=…)`, or feed `apply_event` from your own consumer. |
| R2-D5 | What does validation cost? | **Measured.** Go RS256 40 µs/core, Python 121 µs (+24 µs with revocation); see BENCHMARKS §2c. |
| R2-D6 | A README for the Python SDK. | **Partly.** Install and revocation are in `packages/README.md`; a full Python API reference is deferred until there's an external consumer. |
