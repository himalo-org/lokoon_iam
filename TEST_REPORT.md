# Test Report — Lokoon IAM

> [!NOTE]
> This report records **only actually executed tests, commands, and observed counts** after the final edit for each component.

---

## Summary Status

| Scope | Last Executed | Result | Observed Details |
| :--- | :--- | :--- | :--- |
| Phase 1 Infrastructure & Keycloak 26 | `2026-12-06` | `Passed` | Core containers healthy; OIDC discovery, JWKS, gateway `/`, `/healthz`, and `/api/*/healthz` returned HTTP `200` |
| Phase 2 `packages/proto` | `2026-12-06` | `Passed` | `pytest -q`: `4 passed in 0.13s` |
| Phase 2 `packages/event-contracts` | `2026-12-06` | `Passed` | `pytest -q`: `6 passed in 0.43s` |
| Phase 2 `packages/python-auth-sdk` | `2026-12-06` | `Passed` | `pytest -q`: `12 passed, 1 warning in 1.22s` (Bloom filter, JTI revocation, `AuthConfig.for_realm` & `MultiIssuerJWTValidator`) |
| Phase 2 `packages/typescript-auth-sdk` | `2026-12-06` | `Passed` | `pnpm typecheck`, `pnpm test` (`11 passed`), `pnpm build` (includes `createKeycloakRealmConfig`) |
| Phase 3 `apps/iam-management-api` | `2026-12-06` | `Passed` | `alembic upgrade head` (`0003_application_auth_isolation`) & `pytest -q`: `21 passed in 13.08s` (Shared SSO, Isolated Realm, External Independent modes + `/oidc-config`) |
| Phase 3 `services/user-service` | `2026-12-06` | `Passed` | `pytest -q`: `13 passed in 12.76s` |
| Phase 3 `services/audit-service` | `2026-12-06` | `Passed` | `pytest -q`: `6 passed in 2.59s` |
| Phase 3 `services/notification-service` | `2026-12-06` | `Passed` | `pytest -q`: `20 passed in 2.99s` |
| Phase 5 `apps/account-portal` | `2026-12-06` | `Passed` | `tsc --noEmit`, `vitest run` (`5 passed`), and `next build` passed (Light/Dark theme toggle + BFF) |
| Phase 5 `apps/admin-console` | `2026-12-06` | `Passed` | `tsc --noEmit`, `vitest run` (`6 passed`), and `next build` passed (Light/Dark theme, `ConfirmDialog`, bulk user actions, group member/role UI, app Auth Isolation Modes) |
| Phase 6 & 7 Root `tests/` | `2026-12-06` | `Passed` | `pytest -s -v`: `13 passed in 16.02s` (`test_migrations_and_adapters.py` + `test_live_e2e_security_and_benchmarks.py` + `test_grpc_rabbitmq_and_oidc_e2e.py` + `test_load_and_reliability.py`) |

---

## Executed Test Runs (Chronological Log — 2026-12-06)

1. `cd D:\lokoon_iam\packages\proto; .\.venv\Scripts\python.exe -m pytest -q` -> `4 passed in 0.13s`
2. `cd D:\lokoon_iam\packages\event-contracts; .\.venv\Scripts\python.exe -m pytest -q` -> `6 passed in 0.43s`
3. `cd D:\lokoon_iam\packages\python-auth-sdk; .\.venv\Scripts\python.exe -m pytest -q` -> `12 passed, 1 warning in 1.22s`
4. `cd D:\lokoon_iam\packages\typescript-auth-sdk; pnpm typecheck; pnpm test; pnpm build` -> `11 passed`
5. `cd D:\lokoon_iam\apps\iam-management-api; .\.venv\Scripts\python.exe -m alembic upgrade head; .\.venv\Scripts\python.exe -m pytest -q` -> `21 passed in 13.08s`
6. `cd D:\lokoon_iam\services\user-service; .\.venv\Scripts\python.exe -m pytest -q` -> `13 passed in 12.76s`
7. `cd D:\lokoon_iam\services\audit-service; .\.venv\Scripts\python.exe -m pytest -q` -> `6 passed in 2.59s`
8. `cd D:\lokoon_iam\services\notification-service; .\.venv\Scripts\python.exe -m pytest -q` -> `20 passed in 2.99s`
9. `cd D:\lokoon_iam\apps\account-portal; pnpm typecheck; pnpm test; pnpm build` -> `tsc --noEmit` passed, `5 passed`, `next build` passed
10. `cd D:\lokoon_iam\apps\admin-console; pnpm typecheck; pnpm test; pnpm build` -> `tsc --noEmit` passed, `6 passed`, `next build` passed
11. `cd D:\lokoon_iam; .\.venv\Scripts\ruff.exe check migrations integrations scripts tests` -> `All checks passed!`
12. `cd D:\lokoon_iam; .\.venv\Scripts\python.exe -m pytest -s -v` -> `13 passed in 16.02s` (migration CLI/dry-run/live/idempotency/conflict/rollback, Places/Events auth bridges & projection consumers, 50-concurrent cross-service registration atomicity, 100-concurrent JWT+Bloom validation, K8s YAML validation, live 5-DB PostgreSQL backup & SHA-256 verification, live PostgreSQL restore drill into ephemeral DB verifying `roles` count, live RabbitMQ `SECURITY_ALERT` E2E to `audit_logs` + `in_app_notifications` + Mailpit SMTP, live gateway/Keycloak/gRPC/RabbitMQ benchmarks: `BENCHMARK_JWT_MS p50=0.588`, `BENCHMARK_GW_HEALTHZ_MS p50=16.798`, `BENCHMARK_GRPC_GET_USER_MS p50=8.634`, `BENCHMARK_RABBITMQ_ROUNDTRIP_MS p50=3.773`)
