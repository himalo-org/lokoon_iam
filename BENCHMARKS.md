# Benchmarks & Performance Targets — Lokoon IAM

> [!NOTE]
> Measured results below were captured during live local execution (`tests/test_live_e2e_security_and_benchmarks.py` and `tests/test_grpc_rabbitmq_and_oidc_e2e.py`) against the running Keycloak 26 + User Service gRPC + RabbitMQ + NGINX gateway stack on `2026-12-06`.

---

## 1. Target Latency & Throughput SLOs

| Operation | Target p50 | Target p95 | Target p99 | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Local JWT validation (`lokoon-auth-sdk`, cached JWKS) | `< 1 ms` | `< 2 ms` | `< 5 ms` | Zero network hop on cache hit |
| JWKS refresh on unknown `kid` (Keycloak) | `< 15 ms` | `< 40 ms` | `< 80 ms` | Single-flight / rate-limited refresh |
| gRPC `UserService.GetUser` | `< 5 ms` | `< 15 ms` | `< 30 ms` | PostgreSQL indexed PK lookup |
| gRPC `UserService.GetUserPermissions` | `< 8 ms` | `< 20 ms` | `< 40 ms` | Redis-cached + DB fallback |
| OIDC Token Endpoint (`authorization_code` + PKCE) | `< 35 ms` | `< 90 ms` | `< 150 ms` | Keycloak 26 |
| RabbitMQ Outbox Publish -> Consumer Ack | `< 20 ms` | `< 60 ms` | `< 150 ms` | Publisher confirms enabled |

---

## 2. Measured Benchmark Runs (`2026-12-06`)

Executed via `D:\lokoon_iam\.venv\Scripts\python.exe -m pytest -s -v`:

| Operation | Samples | Measured p50 | Measured p95 | Measured p99 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Local JWT validation (`JWTValidator.validate_token`, cached JWKS from live Keycloak) | `20` | `0.506 ms` | `0.606 ms` | `0.867 ms` | Within target (`< 1 / < 2 / < 5 ms`) |
| RabbitMQ `iam.events` publish -> consume ack (`127.0.0.1:5673`) | `10` | `4.483 ms` | `7.074 ms` | `7.074 ms` | Within target (`< 20 / < 60 / < 150 ms`) |
| gRPC `UserService.GetUser` (`127.0.0.1:50052`, live M2M auth + DB lookup) | `15` | `7.824 ms` | `8.570 ms` | `9.171 ms` | Within `p95`/`p99` SLOs (`< 15 / < 30 ms`) |
| NGINX API Gateway `GET /healthz` (`http://localhost:8080/healthz`) | `10` | `16.846 ms` | `22.869 ms` | `22.869 ms` | Local Docker Desktop Windows loopback |
