# Deployment Guide — Lokoon IAM

> [!NOTE]
> Infrastructure files (`docker-compose.yml`, `.env.example`, `infrastructure/**`) are authored in Phase 1. This document defines the deployment topology, port allocation rules, environment contract, and Kubernetes/K3s promotion path, and will be updated with verified exact commands/ports as Phase 1 completes.

---

## 1. Local Development Host Port Allocation Policy

Because **Lokoon Places** (`D:\lokoon_places`) and **Lokoon Events** (`D:\lokoon_events`) run on the same developer workstation, **Lokoon IAM** MUST avoid conflicting host ports:
- Reserved / existing ports avoided:
  - `3000` (`lokoon_places` `web/admin`), `8443` (`lokoon_places` `gateway`), `8025` (`lokoon_places` `mailpit`), `27017` (MongoDB)
  - `8000` (`lokoon_events` `api-gateway`), `50051`–`50054` (`lokoon_events` gRPC services when running)
  - `3000`, `3001`, `3002`, `7998`, `7999`: reserved by the owner. IAM never binds them. `3000` appears only as Places' web origin that IAM trusts for login. Lokoon Events web dev runs on `3103`.
- Allocated host ports in [`.env.example`](file:///D:/lokoon_iam/.env.example):
  - PostgreSQL: `5433` (`POSTGRES_HOST_PORT`)
  - Redis 7: `6380` (`REDIS_HOST_PORT`)
  - RabbitMQ: `5673` AMQP (`RABBITMQ_AMQP_HOST_PORT`), `15673` Mgmt localhost-only (`RABBITMQ_MGMT_HOST_PORT`)
  - Email: no local mail server. Keycloak and notification-service use the real SMTP server set by `SMTP_*` in `.env`.
  - Keycloak 26: `8180` HTTP (`KEYCLOAK_HTTP_HOST_PORT`), `9100` Mgmt (`KEYCLOAK_MGMT_HOST_PORT`)
  - NGINX Gateway: `8080` HTTP (`GATEWAY_HTTP_HOST_PORT`), `8444` HTTPS (`GATEWAY_HTTPS_HOST_PORT`)
  - Observability: `9090` Prometheus, `3100` Grafana, `4317`/`4318` OTel Collector
  - Phase 3/5 Apps & Services: `8001` IAM API, `50051` IAM gRPC, `8002` User API, `50052` User gRPC, `8003` Notification, `8004` Audit, `3101` Account Portal, `3102` Admin Portal

---

## 2. Local Docker Compose Deployment

### Prerequisites
- Docker Engine / Docker Desktop with Compose v2
- `uv` (Python 3.11+ package & workspace manager)
- `pnpm` (Node.js / TypeScript package manager)

### Core Infrastructure Bring-Up (Phase 1 Target)
```bash
cp .env.example .env
# Populate non-default secrets in .env before starting
docker compose up -d postgres redis rabbitmq keycloak
```

### Infrastructure Health Verification Checklist
- [ ] PostgreSQL healthy; isolated databases initialized (`keycloak`, `lokoon_iam`, `lokoon_user_service`, `lokoon_audit`, `lokoon_notifications`).
- [ ] Keycloak 26 realm `lokoon` imported; `GET /.well-known/openid-configuration` and JWKS endpoint return HTTP `200` JSON.
- [ ] RabbitMQ healthy; topic exchange `iam.events` and retry/DLQ topology declared.
- [ ] Redis 7 healthy; `SMTP_*` set in `.env` (existing realm: `python scripts/keycloak_patch_existing_realm.py` applies them to Keycloak).
- [ ] NGINX API Gateway routes `/api/auth/*`, `/api/iam/*`, `/api/users/*`, `/api/events/*`, `/api/places/*`, `/api/admin/*` and strips untrusted `X-User-*` / `X-Identity-*` headers.

---

## 3. Application Services & Portals (Phases 3 & 5 Target)

1. Apply Alembic migrations for each service database (`user-service`, `iam-management-api`, `audit-service`, `notification-service`).
2. Start backend services and workers (`user-service` REST + gRPC, `iam-management-api`, `audit-service`, `notification-service`).
3. Start `apps/admin-console` and `apps/account-portal` via Next.js or Compose profiles.
4. Existing Keycloak realm (import runs only on first boot): `python scripts/keycloak_patch_existing_realm.py`.

---

## 4. Kubernetes production deployment (`infrastructure/kubernetes/base`)

Render: `kubectl kustomize infrastructure/kubernetes/base` (CI renders it and validates it with kubeconform on every push).

### What you must provide (blocking)
1. **Cluster add-ons:** External Secrets Operator with a `ClusterSecretStore` named `vault-backend`, cert-manager, an ingress controller (Traefik by default) and a CNI that enforces NetworkPolicy.
2. **Secrets:** fill each Vault path listed in `secrets-templates.yaml` with the keys in its `lokoon.io/required-keys` annotation. Generate every value fresh. Startup fails fast on dev placeholders: Postgres init (`REQUIRE_DB_SECRETS`), Keycloak realm render (`REQUIRE_REALM_SECRETS`), and every Python service when `ENVIRONMENT=production`.
3. **Domains:** copy `base/config.env` into an overlay and set the hosts, SMTP and `GW_CORS_ORIGIN_REGEX` (dots escaped). Keycloak refuses to start while any client URL is localhost or `example.com`. Set the ACME email in `cert-manager.yaml`.
4. **Images:** CI pushes `ghcr.io/<owner>/<service>:<git-sha>` on main. Pin them in the overlay:
   `kustomize edit set image ghcr.io/lokoon/iam-management-api=ghcr.io/<owner>/iam-management-api:<sha>` (repeat for all 6).
   Set the repo variables `ACCOUNT_PORTAL_PUBLIC_ENV` and `ADMIN_CONSOLE_PUBLIC_ENV` (newline-separated `NEXT_PUBLIC_*=...` lines). The portals inline them at build time.
5. **Ingress namespace:** if your ingress controller isn't in `kube-system`, edit `allow-ingress-controller-to-edge` in `network-policies.yaml`.

### What the manifests do
- All pods: non-root, read-only root filesystem (except Keycloak), all capabilities dropped, seccomp `RuntimeDefault`, no service-account token. The `lokoon-iam` namespace enforces Pod Security `restricted`.
- Python services run `alembic upgrade head` as an init container (guarded by a Postgres advisory lock), then probe `/readyz` (readiness) and `/healthz` (liveness).
- Keycloak renders the realm from the same template Compose uses and imports it on first boot only. On existing realms, run `scripts/keycloak_patch_existing_realm.py`.
- The IAM API authenticates as its own service account with realm-scoped admin roles. It has no master-realm credentials, so creating isolated realms is an operator task in production.
- Only `/realms` and `/resources` of Keycloak are public. Reach the Keycloak admin console with `kubectl -n lokoon-iam port-forward svc/keycloak 8080`.
- NetworkPolicy: default-deny in `lokoon-iam` and `lokoon-data`. Traffic is open inside `lokoon-iam`, and every cross-namespace path is listed.
- Backups: the `postgres-backup` CronJob writes nightly `pg_dump -Fc` of every database plus globals to the `postgres-backups` PVC (14-day retention) and verifies each dump with `pg_restore --list`. **Copy that PVC off-cluster** (Velero or snapshots).

### Restore drill (run quarterly)
```sh
kubectl -n lokoon-data exec -it postgres-0 -- sh
createdb restore_check && pg_restore --no-owner --no-acl -d restore_check /path/to/<db>.dump
psql -d restore_check -c '\dt' && dropdb restore_check
```
Last verified locally on 2026-12-06: the Keycloak dump restored all 101 tables.

### Not included (add when needed)
- An OTEL collector in-cluster (`OTEL_ENABLED=false` in K8s; set the endpoint when you deploy one) and Prometheus/Grafana (scrape ports are allowed from `lokoon-monitoring`).
- HA Postgres, Redis and RabbitMQ: these are single-replica StatefulSets. Use a managed service or an operator (CloudNativePG etc.) for HA.
