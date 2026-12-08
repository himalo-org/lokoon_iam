# Benchmarks & Performance Targets — Lokoon IAM

> [!NOTE]
> Measured results below were captured during live local execution (`tests/test_live_e2e_security_and_benchmarks.py` and `tests/test_grpc_rabbitmq_and_oidc_e2e.py`) against the running auth-service + User Service gRPC + RabbitMQ + NGINX gateway stack on `2026-12-06`.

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

## 2b. Horizontal scaling (auth-service replicas, `2026-12-08`)

Each replica is limited like a K8s pod (`--cpus=1 --memory=512m`, `DB_MAX_CONNECTIONS=8`, rate limits off). The Go
load generator round-robins across replicas. Everything runs on one 20-core Docker Desktop host with one
Postgres. Login = full browser flow (authorize page → POST credentials → 302 with code, argon2id verify).

| Replicas | JWKS (c=200) | `client_credentials` (c=200) | Browser login (c=50) | Errors |
| :--- | :--- | :--- | :--- | :--- |
| 1 | 36,009 rps · p99 11.9 ms | 701 rps · p99 497 ms | 27/s · p99 2.9 s | 0 |
| 2 | 86,460 rps · p99 8.2 ms | 1,523 rps · p99 221 ms | 57/s · p99 1.5 s | 0 |
| 4 | 110,125 rps · p99 8.4 ms | 1,935 rps · p99 182 ms | 79/s · p99 1.6 s | 0 |

- **Scaling:** 1 → 2 replicas is linear on every endpoint. At 4, the token and login paths are limited by the
  shared host and the single Postgres (every token issue writes an event row), not by the service. JWKS needs
  no DB on the hot path (realm cache), so it is bounded by the load generator.
- **Per-pod capacity** (1 CPU): ~700 M2M tokens/s (RS256 signing) or ~30 logins/s (argon2id is the cost by
  design); JWKS is effectively free.
- **Memory:** steady at ~6–10 MiB after bursts. Three back-to-back runs of 1000 logins no longer grow RSS
  (fixed `MALLOC_MMAP_THRESHOLD_`).
- **Defects found and fixed by this test:** pool deadlock on the login page, argon2 on async workers / unbounded
  concurrency (OOM), glibc not returning argon2 buffers, and **HPA max 6 × pool 20 > role `CONNECTION LIMIT 50`**.
  The last one is reproduced exactly by 4 × 20 connections: the last two replicas starved with pool timeouts.
  K8s now sets `DB_MAX_CONNECTIONS=8`.

## 2c. Re-run after the SDK and PKCE changes (`2026-12-08`, round 2)

Reproducible with [`tools/loadgen`](tools/loadgen/main.go) (closed-loop, comma-separated URLs round-robin):
`go run tools/loadgen/main.go -url <url>[,<url>...] -c 200 -n 60000 [-method POST -basic id:secret -body ...]`.
Same setup as §2b: pod-sized replicas (1 CPU, 512 MiB, `DB_MAX_CONNECTIONS=8`, rate limits off), one Postgres,
everything on one host.

| Replicas | JWKS (c=200) | `client_credentials` (c=200) | `username-available` (c=200) | Errors |
| :--- | :--- | :--- | :--- | :--- |
| 1 | 41,332 rps · p99 10.0 ms | 656 rps · p99 339 ms | 32,242 rps · p99 13.9 ms | 0 |
| 2 | 35,752 rps · p99 35.0 ms | 995 rps · p99 294 ms | 70,082 rps · p99 29.0 ms | 0 |
| 4 | 78,163 rps · p99 31.9 ms | 1,977 rps · p99 149 ms | 81,697 rps · p99 29.5 ms | 0 |

- M2M token issuing scales 3.0× from 1 to 4 replicas, and p99 latency halves. JWKS and username checks
  need no DB on the hot path and are bounded by the shared host and load generator (hence the noisy JWKS row).
- With rate limits on (the default), the same load gets `429` after the per-IP budget: that's intended.
- An accidental overcommit (a 5th replica with a 20-connection pool, 52 > the role's `CONNECTION LIMIT 50`)
  produced 6 pool timeouts as `500`. They are now `503` + `Retry-After: 1`, and the SDK M2M clients retry once.

**SDK validation cost** (warm JWKS cache, per request):

| SDK | Token | 1 core | Parallel |
| :--- | :--- | :--- | :--- |
| Go (`go test -bench .`) | RS256 | 40 µs (25k/s) | 12.4 µs/op at 4 cores (~80k/s) |
| Go | ES256 | 72 µs (14k/s) | 14.7 µs/op at 8 cores |
| Python (`JWTValidator`) | RS256 | 121 µs (8.2k/s) | per process |
| Python + revocation filter (100k revoked keys) | RS256 | 145 µs (6.9k/s) | per process |

**Revocation propagation** (live): a session revoked in auth-service is rejected by notification-service
~0.5 s later, through the per-replica `follow_revocations` queue; a fresh sign-in is accepted.

## 2. Measured Benchmark Runs (`2026-12-06`)

Executed via `D:\lokoon_iam\.venv\Scripts\python.exe -m pytest -s -v`:

| Operation | Samples | Measured p50 | Measured p95 | Measured p99 | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Local JWT validation (`JWTValidator.validate_token`, cached JWKS from live auth-service) | `20` | `0.506 ms` | `0.606 ms` | `0.867 ms` | Within target (`< 1 / < 2 / < 5 ms`) |
| RabbitMQ `iam.events` publish -> consume ack (`127.0.0.1:5673`) | `10` | `4.483 ms` | `7.074 ms` | `7.074 ms` | Within target (`< 20 / < 60 / < 150 ms`) |
| gRPC `UserService.GetUser` (`127.0.0.1:50052`, live M2M auth + DB lookup) | `15` | `7.824 ms` | `8.570 ms` | `9.171 ms` | Within `p95`/`p99` SLOs (`< 15 / < 30 ms`) |
| NGINX API Gateway `GET /healthz` (`http://localhost:8080/healthz`) | `10` | `16.846 ms` | `22.869 ms` | `22.869 ms` | Local Docker Desktop Windows loopback |
