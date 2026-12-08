# Project Progress — Lokoon IAM

> [!IMPORTANT]
> **Evidence Gate:** Items move to `Implemented` only when real code/config exists on disk, and to `Tested` only after executed test suites confirm passing checks after the final edit.

Last updated: `2026-12-06`

---

## Phase Summary

| Phase | Name | Status | Progress | Owner |
| :--- | :--- | :--- | :--- | :--- |
| Phase 0 | Architecture, Audit & Governance Docs | `Implemented` | Root docs, 5 ADRs, & 6 Mermaid diagrams complete | `@architect` |
| Phase 1 | Infrastructure, PostgreSQL, auth-service, RabbitMQ, NGINX, K3s | `Tested` | Core Compose containers healthy; gateway & OIDC/JWKS HTTP 200 verified | `@infra` |
| Phase 2 | Shared Contracts & Python/TS Auth SDKs | `Tested` | `proto` (4), `event-contracts` (6), `python-auth-sdk` (12), `typescript-auth-sdk` (11) passed | `@sdk-dev` |
| Phase 3 | Core Backend Microservices | `Tested` | `user-service` (13), `iam-management-api` (21), `audit-service` (6), `notification-service` (20) passed & live | Backend |
| Phase 4 | Authorization Catalog & ABAC Enforcement | `Tested` | Platform, Events, Places, Org roles & ABAC/Step-Up MFA verified in `iam-management-api` suite | Backend |
| Phase 5 | Admin & Account Web Portals | `Tested` | `account-portal` (5/5 Vitest + build) & `admin-console` (6/6 Vitest + build) live on `:3101` & `:3102` (Light/Dark theme, `ConfirmDialog`, bulk user actions, group member/role UI, app Auth Isolation Modes) | Frontend |
| Phase 6 | Places & Events Integration & Migration | `Tested` | `migrations/` (`MigrationEngine`, `MigrationPlanner`) + `integrations/places-adapter` & `events-adapter` passed unit/adapter tests | Integration |
| Phase 7 | E2E Security Verification & Benchmarks | `Tested` | Live OIDC/JWKS/gateway/M2M security E2E & cached JWT/gateway benchmarks recorded in `TEST_REPORT.md` & `BENCHMARKS.md` | `@verifier` |

---

## Component Status Tracker

| Component | Path | Status | Verification Evidence |
| :--- | :--- | :--- | :--- |
| Root Documentation & ADRs | `*.md`, `docs/**` | `Implemented` | 14 root docs + 5 ADRs + 6 Mermaid diagram docs authored |
| Docker Compose & Env Template | `docker-compose.yml`, `.env.example` | `Tested` | Core containers (`postgres`, `redis`, `rabbitmq`, `mailpit`, `auth-service`, `nginx-gateway`) healthy |
| PostgreSQL Isolation SQL | `infrastructure/postgresql/` | `Tested` | Isolated DBs (`lokoon_auth`, `lokoon_iam`, `lokoon_user_service`, `lokoon_audit`, `lokoon_notifications`) migrated |
| auth-service Realm `lokoon` | `infrastructure/auth-service/` | `Tested` | OIDC discovery, JWKS, and M2M `client_credentials` verified live on `:8005` |
| NGINX API Gateway | `infrastructure/nginx/` | `Tested` | `nginx -t` passed; `/`, `/healthz`, `/api/auth/`, `/api/iam/`, `/api/users/`, `/api/notifications/`, `/api/audit/` return HTTP 200/401 |
| RabbitMQ Topology & Redis | `infrastructure/rabbitmq/` | `Tested` | RabbitMQ `:15673` & Redis `:6380` healthy; service consumers connected |
| Monitoring & K3s Manifests | `infrastructure/monitoring/`, `infrastructure/kubernetes/` | `Tested` | Prometheus (`:9090`), Grafana (`:3100`), & OTel Collector (`:4317/:4318`) running & healthy; K8s YAML manifests validated (`test_kubernetes_manifests_yaml_valid`) |
| Protobuf Contracts & Stubs | `packages/proto/` | `Tested` | `pytest -q`: 4 passed |
| RabbitMQ Event Contracts | `packages/event-contracts/` | `Tested` | `pytest -q`: 6 passed |
| Python Auth SDK | `packages/python-auth-sdk/` | `Tested` | `pytest -q`: 12 passed (JWKS, JWT, M2M, gRPC, FastAPI, Bloom filter pre-filter, `AuthConfig.for_realm` & `MultiIssuerJWTValidator`) |
| TypeScript Auth SDK | `packages/typescript-auth-sdk/` | `Tested` | `tsc`, `vitest run` (11 passed), build (`createIdpRealmConfig`) |
| User Service | `services/user-service/` | `Tested` | `pytest -q`: 13 passed; live on `:8002` + gRPC `:50052` |
| IAM Management API | `apps/iam-management-api/` | `Tested` | `alembic upgrade head` (`0003_application_auth_isolation`), `pytest -q`: 21 passed; live on `:8001` |
| Audit Service | `services/audit-service/` | `Tested` | `pytest -q`: 6 passed; live on `:8004` |
| Notification Service | `services/notification-service/` | `Tested` | `pytest -q`: 20 passed; live on `:8003` |
| Account Portal | `apps/account-portal/` | `Tested` | `tsc --noEmit`, `vitest run` (5 passed), `next build`; live on `:3101` (with Light/Dark theme toggle) |
| Admin Console | `apps/admin-console/` | `Tested` | `tsc --noEmit`, `vitest run` (6 passed), `next build`; live on `:3102` (Light/Dark theme, `ConfirmDialog`, bulk user actions, group member/role UI, app Auth Isolation Modes) |
| Migration Engine & Planner | `migrations/` | `Tested` | `tests/test_migrations_and_adapters.py` passed (dry-run, live, idempotency, conflict, reconcile, rollback) |
| Places Adapter | `integrations/places-adapter/` | `Tested` | `tests/test_migrations_and_adapters.py` passed (RS256, optional EdDSA transition, idempotent consumer) |
| Events Adapter | `integrations/events-adapter/` | `Tested` | `tests/test_migrations_and_adapters.py` passed (RS256, HS256 rejection/transition, idempotent consumer) |
| Live E2E & Benchmarks | `tests/test_live_e2e_security_and_benchmarks.py`, `tests/test_grpc_rabbitmq_and_oidc_e2e.py`, `tests/test_load_and_reliability.py` | `Tested` | `pytest -s -v`: 13 passed in 16.02s (OIDC/JWKS/PKCE BFF, gateway, gRPC, RabbitMQ roundtrip & E2E to Audit+Notification+Mailpit, 100-concurrency JWT+Bloom, 50-concurrency cross-service registration, 5-DB backup & live restore drill, K8s YAML) |
