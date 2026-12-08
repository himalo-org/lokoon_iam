# Changelog — Lokoon IAM

All notable milestones and changes to `D:\lokoon_iam` are documented chronologically.

## [Unreleased]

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
