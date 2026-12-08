# Benchmarks & Performance Targets — Lokoon IAM

> [!NOTE]
> Measured results below were captured during live local execution (`tests/test_live_e2e_security_and_benchmarks.py` and `tests/test_grpc_rabbitmq_and_oidc_e2e.py`) against the running Keycloak 26 + User Service gRPC + RabbitMQ + NGINX gateway stack on `2026-12-06`.

---

## 1. Target Latency & Throughput SLOs

| Operation | Target p50 | Target p95 | Target p99 | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Local JWT validation (`lokoon-auth-sdk`, cached JWKS) | `< 1 ms` | `< 2 ms` | `< 5 ms` | Zero network hop on cache hit |
| JWKS refresh on unknown `kid` (auth-service) | `< 15 ms` | `< 40 ms` | `< 80 ms` | Single-flight / rate-limited refresh |
| gRPC `UserService.GetUser` | `< 5 ms` | `< 15 ms` | `< 30 ms` | PostgreSQL indexed PK lookup |
| gRPC `UserService.GetUserPermissions` | `< 8 ms` | `< 20 ms` | `< 40 ms` | Redis-cached + DB fallback |
| OIDC Token Endpoint (`authorization_code` + PKCE) | `< 35 ms` | `< 90 ms` | `< 150 ms` | auth-service |
| RabbitMQ Outbox Publish -> Consumer Ack | `< 20 ms` | `< 60 ms` | `< 150 ms` | Publisher confirms enabled |

---

## 2a. auth-service load test (`2026-12-08`)

Single auth-service container (no CPU limit, Docker Desktop on Windows, Postgres in Compose), closed-loop
Go load generator on the same Docker network. Every request returned `200`; the service stayed healthy.

| Endpoint | Concurrency | Requests | Throughput | p50 | p95 | p99 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GET /health/live` (baseline) | 100 | 20,000 | 63,810 rps | 0.7 ms | 4.2 ms | 6.6 ms |
| `GET .../certs` (JWKS) | 100 | 20,000 | 14,716 rps | 6.4 ms | 10.6 ms | 13.4 ms |
| `GET .../certs` (JWKS) | 1,000 | 50,000 | 16,211 rps | 58.8 ms | 75.8 ms | 125.6 ms |
| `GET .../certs` (JWKS) | 10,000 | 50,000 | 13,709 rps | 642 ms | 775 ms | 934 ms |
| `POST .../token` (`client_credentials`) | 100 | 10,000 | 4,572 rps | 21.4 ms | 26.9 ms | 37.6 ms |
| `POST .../token` (`client_credentials`) | 1,000 | 30,000 | 3,897 rps | 250 ms | 315 ms | 378 ms |
| `POST .../token` (`client_credentials`) | 10,000 | 30,000 | 3,290 rps | 2.6 s | 3.5 s | 4.3 s |

Above ~100 concurrent requests per replica latency is queueing, not errors: scale replicas (HPA) for
latency, not correctness. Memory: default glibc grew 443 → 501 MiB across repeated 10k bursts;
with `MALLOC_ARENA_MAX=2` (now set in Compose and K8s) it plateaus at ~320 MiB (limit 512 Mi).
A Python `httpx` client capped at ~100 rps on this host regardless of target (nginx too), so it is
not usable as a load generator here.

## 2. Measured Benchmark Runs (`2026-12-06`)

Executed via `D:\lokoon_iam\.venv\Scripts\python.exe -m pytest -s -v`:

| Operation | Samples | Measured p50 | Measured p95 | Measured p99 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Local JWT validation (`JWTValidator.validate_token`, cached JWKS from live Keycloak) | `20` | `0.506 ms` | `0.606 ms` | `0.867 ms` | Within target (`< 1 / < 2 / < 5 ms`) |
| RabbitMQ `iam.events` publish -> consume ack (`127.0.0.1:5673`) | `10` | `4.483 ms` | `7.074 ms` | `7.074 ms` | Within target (`< 20 / < 60 / < 150 ms`) |
| gRPC `UserService.GetUser` (`127.0.0.1:50052`, live M2M auth + DB lookup) | `15` | `7.824 ms` | `8.570 ms` | `9.171 ms` | Within `p95`/`p99` SLOs (`< 15 / < 30 ms`) |
| NGINX API Gateway `GET /healthz` (`http://localhost:8080/healthz`) | `10` | `16.846 ms` | `22.869 ms` | `22.869 ms` | Local Docker Desktop Windows loopback |
