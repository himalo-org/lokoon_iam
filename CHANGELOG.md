# Changelog — Lokoon IAM

All notable milestones and changes to `D:\lokoon_iam` are documented chronologically.

## [Unreleased]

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
