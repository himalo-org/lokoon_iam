# Implementation Plan — Lokoon IAM

This roadmap breaks delivery of **Lokoon IAM** into eight verifiable phases (`Phase 0` through `Phase 7`). Each phase has explicit entry/exit gates verified by `@verifier` before dependent phases are marked complete.

---

## Phase Overview

| Phase | Scope | Primary Owner(s) | Exit Gate |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Architecture, Audit, Requirements, Security Policy, Threat Model, ADRs, Mermaid Diagrams | `@architect` | All baseline docs, ADRs, & Mermaid diagrams complete & reviewed |
| **Phase 1** | Docker Compose, PostgreSQL isolated DBs, auth-service realm `lokoon`, Redis, RabbitMQ, Mailpit, NGINX, Monitoring, K3s manifests | `@infra` | Core containers healthy; auth-service OIDC discovery & JWKS return HTTP 200 JSON; `@verifier` passes |
| **Phase 2** | Shared Packages: `proto` (`v1`), `event-contracts`, `python-auth-sdk`, `typescript-auth-sdk` | `@sdk-dev` | Generated Python stubs importable; all `pytest` & `vitest` unit/security tests pass via `@verifier` |
| **Phase 3** | Core Backend Services: `user-service` (REST+gRPC), `iam-management-api`, `audit-service`, `notification-service` | Backend agents (TBD) | Alembic migrations apply cleanly; REST/gRPC integration & outbox/DLQ tests pass |
| **Phase 4** | Authorization Catalog & Policies: Platform, Events, Places, & Organization RBAC+ABAC enforcement + step-up MFA | Backend + `@infra` | Policy matrix enforced & negative authorization tests pass across all roles |
| **Phase 5** | Web Portals: `admin-portal` & `account-portal` (Next.js, TS, Tailwind, shadcn/ui, TanStack Query, RHF, Zod) | Frontend agents (TBD) | OIDC PKCE login, MFA/Passkey UI, RBAC management, typecheck & UI tests pass |
| **Phase 6** | Ecosystem Adapters & Account Migration: `places-adapter`, `events-adapter`, idempotent account import & linking | Integration agents (TBD) | Zero-downtime dual-verify/cutover tested on staging datasets; no duplicate account hijack |
| **Phase 7** | End-to-End Verification, Security Hardening, Load Benchmarks, & Final Release Docs | `@verifier` + `@architect` | Full E2E suite, security assertions, & benchmark measurements recorded in `TEST_REPORT.md` & `BENCHMARKS.md` |

---

## Detailed Phase Deliverables & Dependencies

### Phase 0 — Architecture & Governance
- Root governance files: `.gitignore`, `README.md`, `REQUIREMENTS.md`, `ARCHITECTURE.md`, `IMPLEMENTATION_PLAN.md`, `PROGRESS.md`, `SECURITY.md`, `THREAT_MODEL.md`.
- Operational/reporting structures: `DEPLOYMENT.md`, `MIGRATION_GUIDE.md`, `TEST_REPORT.md`, `BENCHMARKS.md`, `CHANGELOG.md`, `KNOWN_LIMITATIONS.md`.
- `docs/adr/0001..0005` and `docs/diagrams/*` (architecture, authentication, authorization, event-registration, account-migration, event-synchronization).
- Incorporate complete `D:\lokoon_places` and `D:\lokoon_events` audit findings.

### Phase 1 — Infrastructure & auth-service
- Non-conflicting host ports documented in `.env.example` (avoiding `3000`, `8443`, `8025` used by `lokoon_places`).
- PostgreSQL 16 init scripts creating isolated DBs and least-privilege roles (`lokoon_auth`, `lokoon_iam`, `lokoon_user_service`, `lokoon_audit`, `lokoon_notifications`).
- auth-service realm `lokoon` JSON import with password policy, brute-force protection, TOTP/WebAuthn policies, mandatory admin MFA, 8 realm roles, 9 clients, client roles (`places.*`, `events.*`), protocol mappers, and disabled social IdP stubs.
- RabbitMQ topology (`iam.events` topic exchange + retry + DLQ), Redis 7, Mailpit, NGINX API gateway, Prometheus/Grafana/OTel, and K3s manifests.

### Phase 2 — Contracts & Auth SDKs
- `packages/proto/`: `lokoon/iam/user/v1/user_service.proto` + generated Python stubs via `grpcio-tools`.
- `packages/event-contracts/`: Pydantic v2 envelope & 23+ event models + RabbitMQ publisher/consumer/dedup helpers.
- `packages/python-auth-sdk/`: JWKS fetcher/cache, strict JWT validator, FastAPI dependencies, M2M & token exchange, gRPC interceptors & client wrapper, security pytest suite.
- `packages/typescript-auth-sdk/`: OIDC PKCE client, silent refresh, RBAC/scope helpers, authenticated fetch wrapper, Vitest suite.

### Phase 3 — Core Microservices
- `services/user-service`: Global User Directory (PostgreSQL `lokoon_user_service`), REST + gRPC v1 server, outbox publisher.
- `services/iam-management-api`: Org/role/client/delegation management, auth-service Admin REST sync, ABAC policy evaluator, outbox publisher.
- `services/audit-service`: Hash-chained append-only audit store (`lokoon_audit`) with SQL immutability triggers, RabbitMQ consumer, query/export API.
- `services/notification-service`: RabbitMQ consumer, Jinja/HTML email templates, Mailpit/SMTP delivery, idempotent inbox table.

### Phase 4 — Fine-Grained Authorization & Step-Up Enforcement
- Cross-service verification of all Platform (`8`), Events (`8`), Places (`7`), and Organization (`8`) roles.
- Step-up MFA (`acr`/`auth_time <= 300s`) enforced for privileged IAM operations (`role assign`, `client secret rotate`, `account merge`, `user purge`).

### Phase 5 — Next.js Portals
- `apps/admin-portal`: Dashboard, Users, Organizations, Roles & Permissions, OAuth Clients & Service Accounts, Sessions, Audit Log viewer.
- `apps/account-portal`: Profile, Security (Password, TOTP, Passkeys/WebAuthn), Sessions & Revocation, Connected Social Logins, Consent & Deletion.

### Phase 6 — Sibling Product Integration & Migration
- `integrations/places-adapter` & `integrations/events-adapter`: JWKS verification bridge, dual-issuer transition mode (optional), `user-service` gRPC lookup, RabbitMQ `iam.events` projection sync.
- `account_migration_mappings` table mapping Events native `UUID`s and Places `text` UUIDv7 (`usr_...`, `vis_...`) + HMAC-SHA256 `subject_hash` into unified auth-service `sub` / `global_user_id` with verified-email anti-takeover rules.
- Argon2id password migration (first-login / auth-service SPI) and social-only account migration (federated `google_sub`/Apple `sub` + step-up re-auth replacing unusable random password hashes).
- Non-destructive cutover preserving all existing `events`, `registrations`, `payments`, `visitor_saves`, `rewards.players`/`stamps`, and `places` records intact.

### Phase 7 — Verification & Benchmarks
- Live end-to-end integration tests across gateway, auth-service, services, gRPC, and RabbitMQ.
- Security regression verification (JWT alg confusion, token replay, header spoofing, CSRF/PKCE downgrade, privilege escalation).
- Latency & throughput benchmarks documented in `BENCHMARKS.md`.
