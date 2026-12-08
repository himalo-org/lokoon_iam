# Test Report — Lokoon IAM

> [!NOTE]
> This report records **only actually executed tests, commands, and observed counts** after the final edit for each component.

---

## Summary Status

| Scope | Last Executed | Result | Observed Details |
| :--- | :--- | :--- | :--- |
| auth-service unit (Rust) | `2026-12-08` | `Passed` | `cargo fmt` + `cargo clippy --all-targets -D warnings` clean; `cargo test`: `20 passed` (incl. native-app redirect matching, username rules, bloom filter no-false-negatives/≤3 % FP; (incl. webhook HMAC vector, claim mappers/client TTL, PKCE vector) |
| Browser E2E (Chrome, emulated Pixel 8 + desktop) | `2026-12-08` | `Passed` | Mobile: sign-up with username (reserved `admin` rejected, availability API), email verify via link, "Return to the app" hand-off → `lokoon://` code redeemed for tokens, push token synced with that token; sign-in by username (mixed case). Desktop: account portal sign-in by username (profile synced to user-service, no console errors); admin console refuses non-admin with a clear message. Found and fixed: page overflow on phones; user deletion not published (token now removed ~1 s after delete) |
| auth-service scalability (1/2/4 replicas, 1 CPU / 512 MiB each) | `2026-12-08` | `Passed` | 0 errors at every size after fixes. 4 replicas: JWKS `110,125 rps` p99 8.4 ms, `client_credentials` `1,935 rps` p99 182 ms, browser login `79/s`. Username availability (1 pod): bloom miss `60,208 rps` p99 6.1 ms vs DB-checked `9,012 rps`. RSS ~6–10 MiB after bursts. Details: BENCHMARKS §2b |
| Python services + SDKs (regression) | `2026-12-08` | `Passed` | root `24`, user-service `13`, notification `20`, audit `7`, iam-management-api `25`, python SDK `18`, TS SDK `15`, Go SDK `go test -race` ok, Rust SDK `8` (all features); portal `5`/admin console `8` vitest, `tsc --noUnusedLocals` clean; `scripts/check_auth_service_production.sh` ok |
| auth-service conformance (live, `:8005`, mailpit) | `2026-12-08` | `Passed` | `pytest -q`: `54 passed in 33.39s` (user deletion → `iam.user.deleted` delivered; native-app hand-off for `lokoon://` and `exp://`, script-scheme refusal, chosen username + availability; expert review: rate limits, nosniff, introspection incl. logout, events API + RabbitMQ delivery, claim mappers/TTL; OIDC core, MFA/recovery/step-up, email verify/reset/magic link/execute-actions, Admin REST least privilege + realms, Account REST, passkeys via software authenticator, OIDC brokering) |
| Root `tests/` against auth-service | `2026-12-08` | `Passed` | `pytest -q tests`: `24 passed` (admin MFA enforcement 8, outages, gRPC/RabbitMQ/OIDC E2E, gateway security, migrations/adapters, backup/restore) |
| Service suites after cut-over | `2026-12-08` | `Passed` | iam-management-api `25 passed`, user-service `13`, notification-service `20`, audit-service `7`, python-auth-sdk `16`, TS SDK `15`, account-portal `5`, admin-console `8`; both portals `tsc --noEmit` clean |
| Legacy IdP → auth-service user import (tool removed after cut-over) | `2026-12-08` | `Passed` | Live realm: `imported=1 skipped=0`, id kept. Copy of the auth-service DB with a seeded Argon2 user: correct password logs in, wrong one 401, hash upgraded to Argon2id `m=19456,t=2` |
| Browser (Chrome DevTools, real Chrome) | `2026-12-08` | `Passed` after 4 fixes | Portal: register → verify via emailed link → signed in; TOTP from displayed key; recovery codes; sign-in with recovery code; sessions/credentials/apps pages; sign-out. Admin console: super_admin forced TOTP enrollment → "MFA Fresh"; users list; JWKS; dry-run reconcile 9/9 clients. Fixed: bare-origin post-logout redirect, discoverable passkeys, password "last changed", reconcile route. Passkey ceremony in real Chrome not run (no virtual authenticator in this tool) |
| auth-service production check | `2026-12-08` | `Passed` | `scripts/check_auth_service_production.sh`: 8 dev-placeholder configs refused; full production config healthy under read-only FS / UID 10001 / cap-drop ALL / no-new-privileges; https issuer; no localhost client URLs; platform-admin client absent. `cargo audit`: 2 advisories reviewed as unreachable and ignored with reasons (`.cargo/audit.toml`) |
| auth-service load (1k / 10k concurrent) | `2026-12-08` | `Passed` | 0 errors at every level; JWKS 13.7k–16.2k rps, `client_credentials` 3.3k–4.6k rps (`BENCHMARKS.md` §2a). Memory growth under bursts found and fixed (`MALLOC_ARENA_MAX=2`, plateau ~320 MiB) |
| Expired-row purge | `2026-12-08` | `Passed` | Seeded expired/live rows: expired action token and expired session deleted, live token and session held by a live offline refresh token kept |
| Rust SDK `packages/rust-auth-sdk` | `2026-12-08` | `Passed` | fmt/clippy clean (`--all-features`); `7 passed` offline, `8` with `axum` (discovery + issuer pinning, custom check, axum extractor 401/403) + live |
| Go SDK `packages/go-auth-sdk` | `2026-12-08` | `Passed` | gofmt/vet clean; `go test -race`: 7 offline (incl. discovery, `Check` hook, `RequireRole`/`RequireScope`, cookie extractor, custom error handler) + live M2M passed |
| Python SDK additions | `2026-12-08` | `Passed` | `pytest -q`: `18 passed` (`AuthConfig.discover` issuer pinning, `extra_check` async + sync) |
| Keycloak removal | `2026-12-08` | `Passed` | Repo grep: only history/ADR/immutable-migration mentions remain. Migrations `0004_rename_idp_columns` and `20261208_0002` applied live; root suite `24 passed` after fixing settings fields that lost their env binding in the rename |
| Python / TypeScript SDKs (re-run) | `2026-12-08` | `Passed` | `16 passed` / `15 passed` |
| Phase 1 Infrastructure & previous IdP (historical) | `2026-12-06` | `Passed` | Core containers healthy; OIDC discovery, JWKS, gateway `/`, `/healthz`, and `/api/*/healthz` returned HTTP `200` |
| Phase 2 `packages/proto` | `2026-12-06` | `Passed` | `pytest -q`: `4 passed in 0.13s` |
| Phase 2 `packages/event-contracts` | `2026-12-06` | `Passed` | `pytest -q`: `6 passed in 0.43s` |
| Phase 2 `packages/python-auth-sdk` | `2026-12-06` | `Passed` | `pytest -q`: `12 passed, 1 warning in 1.22s` (Bloom filter, JTI revocation, `AuthConfig.for_realm` & `MultiIssuerJWTValidator`) |
| Phase 2 `packages/typescript-auth-sdk` | `2026-12-06` | `Passed` | `pnpm typecheck`, `pnpm test` (`11 passed`), `pnpm build` (includes `createIdpRealmConfig`) |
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
12. `cd D:\lokoon_iam; .\.venv\Scripts\python.exe -m pytest -s -v` -> `13 passed in 16.02s` (migration CLI/dry-run/live/idempotency/conflict/rollback, Places/Events auth bridges & projection consumers, 50-concurrent cross-service registration atomicity, 100-concurrent JWT+Bloom validation, K8s YAML validation, live 5-DB PostgreSQL backup & SHA-256 verification, live PostgreSQL restore drill into ephemeral DB verifying `roles` count, live RabbitMQ `SECURITY_ALERT` E2E to `audit_logs` + `in_app_notifications` + Mailpit SMTP, live gateway/auth-service/gRPC/RabbitMQ benchmarks: `BENCHMARK_JWT_MS p50=0.588`, `BENCHMARK_GW_HEALTHZ_MS p50=16.798`, `BENCHMARK_GRPC_GET_USER_MS p50=8.634`, `BENCHMARK_RABBITMQ_ROUNDTRIP_MS p50=3.773`)
