# Requirements Traceability Matrix — Lokoon IAM

This document tracks every functional, security, integration, infrastructure, and operational requirement for **Lokoon IAM**.

## Status Definitions

| Status | Meaning |
| :--- | :--- |
| `Not started` | Work has not begun. |
| `In progress` | Active design or implementation underway; not yet complete or verified. |
| `Implemented` | Source code/configuration written, pending full verification/testing. |
| `Tested` | Implemented, security-enforced, and verified by real executed tests/checks. |
| `Blocked` | Cannot proceed due to external/environment dependency (reason documented). |
| `Deferred` | Explicitly postponed out of current scope with written justification. |

> [!CAUTION]
> **Rule:** Never mark a requirement `Implemented` or `Tested` without real code, enforced security controls, and observed passing tests/verification output.

---

## 1. Phase 0 — Architecture, Audit & Governance (`REQ-DOC-*`)

| ID | Requirement | Target Artifact(s) | Verification Criteria | Status | Notes / Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-DOC-01` | Repository hygiene & secret-safe `.gitignore` | `.gitignore` | Excludes `.env`, keys, certs, caches, build artifacts | `Implemented` | Created & verified on disk |
| `REQ-DOC-02` | Ecosystem audit & current-state gap analysis (`lokoon_places` & `lokoon_events`) | `ARCHITECTURE.md`, `MIGRATION_GUIDE.md` | Documents current auth, user schemas, tokens, roles, & gaps | `Implemented` | Incorporated coordinator audit #6 & direct inspection |
| `REQ-DOC-03` | Complete requirements traceability matrix | `REQUIREMENTS.md` | Every platform requirement mapped with ID, artifact, & status | `Implemented` | Created & maintained in Phase 0 |
| `REQ-DOC-04` | System architecture & Mermaid diagrams | `ARCHITECTURE.md`, `docs/diagrams/*.md` | Covers architecture, auth, authz, event registration, migration, event sync | `Implemented` | Created `ARCHITECTURE.md` + 6 Mermaid docs |
| `REQ-DOC-05` | Architecture Decision Records (ADRs) | `docs/adr/*.md` | ADRs for IdP, RBAC+ABAC, User Service, RabbitMQ, Zero-Trust JWT/BFF | `Implemented` | `ADR-0001`..`ADR-0006` + `docs/README.md`; ADR-0006 (Rust auth-service) supersedes ADR-0001 (auth-service) |
| `REQ-DOC-06` | Security policy & STRIDE threat model | `SECURITY.md`, `THREAT_MODEL.md` | Covers STRIDE, JWT/JWKS, MFA, PKCE, header stripping, secret handling | `Implemented` | Created in Phase 0 |
| `REQ-DOC-07` | Phased plan & evidence-based progress tracker | `IMPLEMENTATION_PLAN.md`, `PROGRESS.md` | Milestones, dependencies, & strict completion gates defined | `Implemented` | Created in Phase 0 |
| `REQ-DOC-08` | Operational, migration, test, benchmark, & limitation docs | `DEPLOYMENT.md`, `MIGRATION_GUIDE.md`, `TEST_REPORT.md`, `BENCHMARKS.md`, `CHANGELOG.md`, `KNOWN_LIMITATIONS.md` | Structured templates ready for downstream phase updates | `Implemented` | Created with audit findings & port allocations |

---

## 2. Phase 1 — Infrastructure & Identity Provider (`REQ-INF-*`)

| ID | Requirement | Target Artifact(s) | Verification Criteria | Status | Notes / Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-INF-01` | Non-conflicting Docker Compose stack & `.env.example` | `docker-compose.yml`, `.env.example` | No port collision with `lokoon_places` (3000/8443/8025) or `lokoon_events` | `Tested` | Verified running alongside `lokoon-places-*` |
| `REQ-INF-02` | PostgreSQL 16 isolated DBs & least-privilege users | `infrastructure/postgresql/` | Separate DBs/users for `lokoon_auth`, `lokoon_iam`, `lokoon_user_service`, `lokoon_audit`, `lokoon_notifications` | `Tested` | Verified all 5 DBs & Alembic tables |
| `REQ-INF-03` | Identity provider with realm `lokoon` provisioned automatically | `services/auth-service/` (ADR 0006) | Realm `lokoon` seeded on start; OIDC discovery & JWKS return HTTP 200 JSON | `Tested` | Rust auth-service (ADR 0006), live since 2026-12-08; clients/roles/scopes upserted from `src/catalog.rs` on every start. Live on `:8005`, `:8080/realms/` and `:8080/api/auth/`; conformance suite 42 passed |
| `REQ-INF-04` | Password, brute-force, & token policies | `services/auth-service/` | Short-lived access tokens (300–900s), refresh token rotation, idle/max session timeouts, lockout | `Tested` | Argon2id, 6–32 char policy, 5-entry password history, lockout after `LOGIN_MAX_FAILURES`, refresh rotation with reuse detection. Conformance `test_oidc.py` (lockout, refresh reuse, code replay) + `test_mfa_email.py` (password history) |
| `REQ-INF-05` | MFA (TOTP + WebAuthn/Passkeys) & mandatory admin MFA | `services/auth-service/` | TOTP & passkeys from the apps' own forms; admin roles enforce MFA/OTP required action | `Tested` | TOTP, recovery codes, passkeys (passkey grant, counts as two factors; added in the account portal or required by an admin at sign-in), forced TOTP enrollment for the 6 admin roles, step-up via `acr_values`. Conformance `test_mfa_email.py` + `test_passkey.py` (software authenticator: replayed, forged and unlisted-origin assertions rejected); `tests/test_admin_mfa_enforcement.py` |
| `REQ-INF-06` | Realm roles (`super_admin`, `platform_admin`, `security_admin`, `iam_admin`, `support_admin`, `auditor`, `developer`, `user`) | `services/auth-service/src/catalog.rs` | All 8 default platform realm roles provisioned | `Implemented` | Provisioned in realm & IAM seed |
| `REQ-INF-07` | Registered public & confidential clients + client roles | `services/auth-service/src/catalog.rs`, admin console | Built-in clients (account portal, admin console, user-service, IAM API) are seeded; products (Places, Events, mobile, ...) are registered by an admin in the admin console with their web origins, scopes, token audiences and roles. No redirect URIs anywhere (ADR 0007) | `Tested` | M2M `client_credentials` verified live; conformance registers its own app through the admin API |
| `REQ-INF-08` | Social sign-in (Google, Apple, Microsoft, GitHub) | `services/auth-service/src/social.rs` | From the app's own page: the provider's popup or native sheet, then the social grant (ADR 0007). Verified email links the existing account; MFA still applies | `Tested` (fake providers) | Conformance `test_social.py` (forged/foreign/replayed tokens refused, unverified email can't take over, GitHub code, MFA). Off until `SOCIAL_*` client ids are set; not yet run against the real providers |
| `REQ-INF-09` | Redis 7, RabbitMQ (`iam.events` + DLX/retry), external SMTP | `infrastructure/rabbitmq/`, `docker-compose.yml` | Containers healthy; durable exchange/queues declared | `Tested` | Containers healthy; UI `:15673` & `:8026` HTTP 200 |
| `REQ-INF-10` | NGINX API Gateway routing, rate limits, & header stripping | `infrastructure/nginx/` | Routes `/realms/*` + `/resources/*` (login pages; Admin REST stays internal), `/api/auth/*`, `/api/iam/*`, `/api/users/*`, `/api/events/*`, `/api/places/*`, `/api/admin/*`; strips untrusted `X-User-*` / `X-Identity-*` | `Tested` | Live gateway routing & unauth/spoof 401 verified |
| `REQ-INF-11` | Monitoring & observability (Prometheus, Grafana, OTel) | `infrastructure/monitoring/` | Scrape configs, alert rules, dashboards, OTel collector config valid | `Implemented` | auth-service `/metrics` (`lokoon_auth_login_attempts_total`) scraped live (`up{job="auth-service"}=1`); `AuthServiceDown` + `HighAuthFailureRate` rules loaded |
| `REQ-INF-12` | Kubernetes / K3s base manifests | `infrastructure/kubernetes/` | Namespaces, NetworkPolicies, PDB, HPA, cert-manager, secret templates | `Implemented` | Base manifests on disk |

---

## 3. Phase 2 — Contracts & Shared SDKs (`REQ-PKG-*`)

| ID | Requirement | Target Artifact(s) | Verification Criteria | Status | Notes / Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-PKG-01` | Versioned gRPC Protobuf contracts (`lokoon/iam/user/v1/user_service.proto`) | `packages/proto/` | Covers `GetUser`, `GetUsers`, `GetUserProfile`, `UpdateUserProfile`, `CheckUserStatus`, `GetUserVerificationStatus`, `GetUserOrganizationMemberships`, `GetUserPermissions`, gRPC health; zero secret/hash fields; Python stubs generated & importable | `Tested` | `pytest -q`: 4 passed |
| `REQ-PKG-02` | Versioned Pydantic v2 event contracts (`iam.events`) | `packages/event-contracts/` | Envelope (`event_id`, `event_type`, `schema_version`, `aggregate_id`, `aggregate_version`, `timestamp`, `correlation_id`, `causation_id`, `producer`, `payload`); all 23+ required event types; RabbitMQ pub/sub + DLQ + deduplication; unit tests pass | `Tested` | `pytest -q`: 6 passed |
| `REQ-PKG-03` | Python Auth SDK (`lokoon-auth-sdk`) | `packages/python-auth-sdk/` | JWKS async/thread-safe cache + rotation, strict JWT validator (RS256/ES256 allowlist, reject `alg=none`/HS256, `iss`/`aud`/`exp`/`nbf`/token-type checks), FastAPI deps (`require_auth`, `require_roles`, `require_permissions`, `require_scopes`), M2M + token exchange, gRPC interceptors & client wrapper | `Tested` | `pytest -q`: 7 passed |
| `REQ-PKG-04` | Python Auth SDK security tests | `packages/python-auth-sdk/tests/` | Pytest passes for invalid sig, expired, wrong `iss`, wrong `aud`, ID token rejected as access token, `alg=none` rejected, key rotation | `Tested` | Verified in `python-auth-sdk` & live E2E |
| `REQ-PKG-06` | Rust Auth SDK (`lokoon-auth`) | `packages/rust-auth-sdk/` | Same validation rules as REQ-PKG-03/04 + cached M2M token | `Tested` | `cargo test`: 5 offline (alg confusion, `none`, tampered/rogue signature, iss/aud/exp/nbf, ID token, rotation, IdP outage) + live M2M against auth-service; clippy clean |
| `REQ-PKG-07` | Go Auth SDK (`lokoonauth`, stdlib only) | `packages/go-auth-sdk/` | Same rules + `net/http` middleware + cached M2M token | `Tested` | `go test -race`: 5 offline (RS256 + ES256, same attack cases, middleware 401/200) + live M2M; `go vet` clean |
| `REQ-PKG-05` | TypeScript Auth SDK (`@himalo-org/auth-sdk`) | `packages/typescript-auth-sdk/` | Sign-in from the app's own form (password, texted code, passkey), sign-up, password reset, session/expiration/silent-refresh, role/permission/scope UI helpers, route guards, authenticated fetch wrapper. No redirect sign-in since 0.4.0 | `Tested` | `vitest run`: 19 passed |

---

## 4. Phase 3 — Core Backend Microservices (`REQ-SVC-*`)

| ID | Requirement | Target Artifact(s) | Verification Criteria | Status | Notes / Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-SVC-01` | Global User Service (`services/user-service`) REST + gRPC | `services/user-service/` | FastAPI + SQLAlchemy async + Alembic; PostgreSQL `lokoon_user_service`; implements all v1 gRPC RPCs & REST endpoints; publishes `iam.user.*` events via outbox | `Tested` | `pytest -q`: 13 passed; live on `:8002` |
| `REQ-SVC-02` | IAM Management API (`apps/iam-management-api`) | `apps/iam-management-api/` | Role/permission catalog (platform, events, places, organization), org CRUD & memberships, client/service-account governance, IdP Admin REST sync (auth-service), step-up MFA checks, publishes `iam.role.*`/`iam.organization.*` events | `Tested` | `pytest -q`: 25 passed (incl. live admin-client integration against auth-service); live on `:8001`; admin-console dry-run reconcile: 9/9 clients matched |
| `REQ-SVC-03` | Immutable Audit Service (`services/audit-service`) | `services/audit-service/` | Hash-chained append-only audit log (`lokoon_audit` DB), consumes `iam.events`, REST query/export for `auditor`/`security_admin`, DB immutability triggers | `Tested` | `pytest -q`: 6 passed; live on `:8004` |
| `REQ-SVC-04` | Notification Service (`services/notification-service`) | `services/notification-service/` | Consumes `iam.events`, renders transactional templates, delivers via SMTP, idempotent deduplication, DLQ handling | `Tested` | `pytest -q`: 20 passed; live on `:8003` |

---

## 5. Phase 4 — Authorization & Role Catalog (`REQ-AUTHZ-*`)

| ID | Requirement | Target Artifact(s) | Verification Criteria | Status | Notes / Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-AUTHZ-01` | Platform roles enforced across services & portals | `infrastructure/auth-service/`, `apps/iam-management-api/` | `super_admin`, `platform_admin`, `security_admin`, `iam_admin`, `support_admin`, `auditor`, `developer`, `user` | `Tested` | Verified in `iam-management-api` & `admin-console` |
| `REQ-AUTHZ-02` | Events product roles enforced | `infrastructure/auth-service/`, `apps/iam-management-api/`, `integrations/events-adapter/` | `events.admin`, `events.manager`, `events.moderator`, `events.organizer`, `events.finance`, `events.checkin_staff`, `events.support`, `events.attendee` | `Tested` | Verified in `iam-management-api` & `events-adapter` tests |
| `REQ-AUTHZ-03` | Places product roles enforced | `infrastructure/auth-service/`, `apps/iam-management-api/`, `integrations/places-adapter/` | `places.admin`, `places.manager`, `places.editor`, `places.moderator`, `places.owner`, `places.contributor`, `places.traveler` | `Tested` | Verified in `iam-management-api` & `places-adapter` tests |
| `REQ-AUTHZ-04` | Organization-scoped roles & ABAC policies | `apps/iam-management-api/`, `packages/python-auth-sdk/` | `organization.owner`, `organization.admin`, `organization.manager`, `organization.finance`, `organization.editor`, `organization.staff`, `organization.member`, `organization.viewer`; tenant boundary + resource ownership + verified status checks | `Tested` | Verified in `test_rbac_abac_and_cycles.py` |
| `REQ-AUTHZ-05` | All 9 OIDC clients registered & least-privilege scoped | `services/auth-service/src/catalog.rs` | `lokoon-places-web`, `lokoon-events-web`, `lokoon-mobile`, `lokoon-admin-web`, `lokoon-places-api`, `lokoon-events-api`, `lokoon-user-service`, `lokoon-iam-management-api`, `lokoon-account-portal` | `Tested` | Provisioned in realm & verified via live token checks |

---

## 6. Phase 5 — Web Portals (`REQ-UI-*`)

| ID | Requirement | Target Artifact(s) | Verification Criteria | Status | Notes / Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-UI-01` | Enterprise Admin Console (`apps/admin-console`) | `apps/admin-console/` | Next.js + TS + Tailwind + TanStack Query + RHF + Zod; BFF OIDC + step-up MFA; user/org/group/role/policy/access-request/client/migration/audit UI; Vitest + build pass | `Tested` | `vitest run`: 4 passed; live on `:3102` |
| `REQ-UI-02` | Self-Service Account Portal (`apps/account-portal`) | `apps/account-portal/` | Profile, preferences, password/TOTP/passkeys/phone, apps, active sessions, notifications & invitations, consent/export/deletion; Vitest + build pass | `Tested` | `vitest run`: 8 passed; live on `:3101` |

---

## 7. Phase 6 — Ecosystem Integrations & Account Migration (`REQ-INT-*`)

| ID | Requirement | Target Artifact(s) | Verification Criteria | Status | Notes / Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-INT-01` | Lokoon Places integration adapter & migration tooling | `integrations/places-adapter/`, `migrations/` | Replaces/bridges custom `services/iam` EdDSA/TOTP/passkey issuance with auth-service JWKS + `lokoon-auth-sdk` + `user-service` gRPC + RabbitMQ consumer; idempotent account import | `Tested` | Verified in `tests/test_migrations_and_adapters.py` |
| `REQ-INT-02` | Lokoon Events integration adapter & migration tooling | `integrations/events-adapter/`, `migrations/` | Replaces/bridges `HS256` `around-user-service` tokens with auth-service JWKS + `lokoon-auth-sdk` + `user-service` gRPC + RabbitMQ consumer; migrates Argon2id users & roles (`ATTENDEE`/`ORGANIZER`/`ADMIN`/`staff_role`) | `Tested` | Verified in `tests/test_migrations_and_adapters.py` |
| `REQ-INT-03` | Cross-product SSO & account linking/merging via `account_migration_mappings` | `migrations/`, `apps/iam-management-api/` | Maps Events `UUID` & Places `text` UUIDv7 (`usr_`/`vis_`) to unified `global_user_id`/auth-service `sub`; verified email required before auto-merge (never merge unverified matches); preserves domain records | `Tested` | Verified in `tests/test_migrations_and_adapters.py` |
| `REQ-INT-04` | Argon2id password migration & social-only step-up fallback | `migrations/`, `MIGRATION_GUIDE.md` | Existing Argon2id hashes migrate seamlessly or via first-login verification; Google/Apple-only users migrate federated `sub` and use OIDC step-up instead of unknown random passwords | `Tested` | Verified in `MigrationPlanner` & `MigrationEngine` tests |

---

## 8. Phase 7 — Verification, Hardening & Benchmarks (`REQ-VER-*`)

| ID | Requirement | Target Artifact(s) | Verification Criteria | Status | Notes / Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `REQ-VER-01` | End-to-end integration & security test suite | `TEST_REPORT.md`, `tests/` | Live OIDC discovery, JWKS, M2M token, JWT alg/aud rejection, gateway header-spoof 401 tests pass | `Tested` | `tests/test_live_e2e_security_and_benchmarks.py` passed |
| `REQ-VER-02` | Performance & latency benchmarks | `BENCHMARKS.md` | Measured JWKS cached validation p50/p95/p99 and gateway `/healthz` latency recorded | `Tested` | Recorded in `BENCHMARKS.md` (`0.499 ms` JWT p50) |

---

## 9. Phase 0 Re-Audit Gaps (2026-12-06) (`REQ-GAP-*`)

Found by checking the full spec against the code. Each row has no implementation, or only partial implementation, on disk.

| ID | Requirement (spec §) | Status | Notes / Evidence |
| :--- | :--- | :--- | :--- |
| `REQ-GAP-01` | CI secret, dependency and image scanning + SBOM (§33) | `Implemented` | Trivy fs/image/SBOM jobs added to `ci.yml`; not run until pushed to GitHub. Local `pnpm audit` found tinypool (critical) and zod 3 (high); fixed (vitest 5, zod 4) and audit now clean |
| `REQ-GAP-02` | Admin MFA enforcement verified live (§18, DoD) | `Tested` | Live test found 2 bugs: admins without a 2nd factor could not log in at all (no enrollment path), and enrolled admins would get two OTP prompts. Re-implemented in auth-service (ADR 0006); `tests/test_admin_mfa_enforcement.py` retargeted to it: 8 passed (6 roles forced to enroll TOTP, enrolled admin challenged exactly once, plain-user control) |
| `REQ-GAP-03` | Outage tests: IdP (auth-service), PostgreSQL, RabbitMQ, Redis, gRPC timeout (§32) | `Tested` (auth-service, PostgreSQL, RabbitMQ) | Found & fixed: JWKS cache retried a down IdP on every request (5s each, serialized); services had no DB timeouts (readiness hung >30s); readiness leaked exception text. `tests/test_dependency_outages.py`: 3 passed; SDK `tests/test_jwks_outage.py`: 3 passed. Redis: configured but unused by any service, so no drill. gRPC timeout: not yet |
| `REQ-GAP-04` | Load tests at 1,000 and 10,000 concurrent users (§32) | `Tested` (auth-service) | 1k and 10k concurrent against JWKS and token endpoint, 0 errors, single replica (`BENCHMARKS.md` §2a). Found and fixed memory growth under bursts (`MALLOC_ARENA_MAX=2`). Other services still measured at 50–100 only |
| `REQ-GAP-05` | Scheduled backups in K8s (§29) | `Implemented` (script tested locally) | `infrastructure/kubernetes/base/backup.yaml`: nightly `pg_dump -Fc` of every DB + globals, verified by `pg_restore --list`, 14-day retention. Backup set is now `lokoon_auth` + 4 service DBs (the previous IdP's DB was dropped at cut-over); `tests/test_load_and_reliability.py` backup/restore passed. Off-cluster copy is the operator's job (documented) |
| `REQ-GAP-06` | HSTS / TLS gateway headers (§20) | `Not started` | Local gateway is HTTP only; HSTS belongs on the TLS ingress |
| `REQ-GAP-07` | Circuit breakers (§27, §29) | `Not started` | Spec says "where justified"; none present |
| `REQ-GAP-08` | Email magic links (§6) | `Tested` | auth-service `/login-actions/magic-link`: single-use (`used_action_tokens`), GET shows a confirm page so mail scanners can't consume it, `amr=["email"]`. `test_mfa_email.py::test_magic_link_sign_in` (via mailpit) |
| `REQ-GAP-09` | shadcn/ui component library (§3) | `Deferred` | Portals use Tailwind directly; a rewrite has no functional payoff |
| `REQ-GAP-10` | CloudNativePG (§3, "where appropriate") | `Deferred` | Plain Postgres deployment is enough for single-node K3s |
| `REQ-GAP-11` | Changes inside the `lokoon_events` / `lokoon_places` repos (§16, DoD) | `Blocked` | Events: skipped by owner decision (repo has no version control). Places: conflicts with its accepted ADRs 0015/0019/0031/0039; proposed federation design in `lokoon_places/docs/adr/0041-central-lokoon-iam-federation.md`, awaiting product decisions D1–D3. The cross-service registration test here still exercises an in-repo bridge, not the real Events service |
| `REQ-GAP-12` | Least-privilege IdP admin for IAM API (§19, §20) | `Tested` | Found: any 401/403 for the service account silently switched the client to the **master-realm bootstrap admin** permanently, and that token was cached for later calls. Removed the fallback. The bootstrap admin is now used only for explicit cross-realm calls, is never cached, and is not configured in K8s. The SA got realm-scoped `realm-management` roles + IDP 26.8's `auth-admin-api` audience scope (template + `scripts/idp_patch_existing_realm.py`). Verified live and on a fresh import: 200 on `lokoon` users/roles/clients/groups, 403 on master and on realm creation. **auth-service (2026-12-08):** same model; cross-realm calls use the master `lokoon-platform-admin` client (`client_credentials`, disabled in production unless `AUTH_PLATFORM_ADMIN_SECRET` is set); the IAM SA can't grant `realm-management` roles; Admin REST not exposed by the gateway. `test_admin_account.py::test_iam_api_service_account_is_least_privilege` |
| `REQ-GAP-13` | Production K8s deployment (§28–§30) | `Implemented` (render + hardening verified; no cluster run) | 6 app workloads with restricted-PSS security contexts, read-only root FS, `/readyz`/`/healthz` probes, Alembic init containers; auth-service Deployment; gateway from the shared nginx template; default-deny NetworkPolicies; per-workload ExternalSecrets; config-driven hosts. `kubectl kustomize` renders 70 objects with every ConfigMap reference resolved. All 6 images ran healthy under equivalent Docker hardening (read-only, UID 10001, `--cap-drop ALL`, no-new-privileges). Not yet applied to a real cluster |
| `REQ-GAP-14` | Production fail-fast on dev secrets (§20) | `Tested` | Postgres init, auth-service (dev secret key, placeholder platform secret, non-https public URL, missing/dev SMTP, localhost client URLs) and all 4 Python services refuse to start in production on `change_me`-style placeholders, dev client secrets, mailpit, or localhost/example.com client URLs |
