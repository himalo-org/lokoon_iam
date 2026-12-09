# Deployment Guide — Lokoon IAM

> [!NOTE]
> Infrastructure files (`docker-compose.yml`, `.env.example`, `infrastructure/**`) are authored in Phase 1. This document defines the deployment topology, port allocation rules, environment contract, and Kubernetes/K3s promotion path, and will be updated with verified exact commands/ports as Phase 1 completes.

---

## 1. Local Development Host Port Allocation Policy

Because **Lokoon Places** (`D:\lokoon_places`) and **Lokoon Events** (`D:\lokoon_events`) run on the same developer workstation, **Lokoon IAM** MUST avoid conflicting host ports:
- Reserved / existing ports avoided:
  - `3000` (`lokoon_places` `web/admin`), `8443` (`lokoon_places` `gateway`), `8025` (`lokoon_places` `mailpit`), `27017` (MongoDB)
  - `8000` (`lokoon_events` `api-gateway`), `50051`–`50054` (`lokoon_events` gRPC services when running)
  - `3000`, `3001`, `3002`, `7998`, `7999`: reserved by the owner. IAM never binds them. `3000` appears only as Places' web origin in its app registration (IAM API seed data). Lokoon Events web dev runs on `3103`.
- Allocated host ports in [`.env.example`](file:///D:/lokoon_iam/.env.example):
  - PostgreSQL: `5433` (`POSTGRES_HOST_PORT`)
  - Redis 7: `6380` (`REDIS_HOST_PORT`)
  - RabbitMQ: `5673` AMQP (`RABBITMQ_AMQP_HOST_PORT`), `15673` Mgmt localhost-only (`RABBITMQ_MGMT_HOST_PORT`)
  - Email: no local mail server. auth-service and notification-service use the real SMTP server set by `SMTP_*` in `.env` (with `SMTP_HOST` empty in development, auth-service logs the mail instead).
  - auth-service (OIDC provider, ADR 0006): `8005` HTTP (`AUTH_SERVICE_HOST_PORT`); also served by the gateway at `/realms/*`, `/resources/*` and `/api/auth/*`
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
docker compose up -d postgres redis rabbitmq auth-service nginx-gateway
```

### Infrastructure Health Verification Checklist
- [ ] PostgreSQL healthy; isolated databases initialized (`lokoon_auth`, `lokoon_iam`, `lokoon_user_service`, `lokoon_audit`, `lokoon_notifications`).
- [ ] auth-service healthy (`/health/ready`); realm `lokoon` seeded; `GET /realms/lokoon/.well-known/openid-configuration` and JWKS return HTTP `200` JSON.
- [ ] RabbitMQ healthy; topic exchange `iam.events` and retry/DLQ topology declared.
- [ ] Redis 7 healthy; `SMTP_*` set in `.env` (auth-service reads them on start).
- [ ] NGINX API Gateway routes `/realms/*`, `/resources/*`, `/api/auth/*`, `/api/iam/*`, `/api/users/*`, `/api/events/*`, `/api/places/*`, `/api/admin/*` and strips untrusted `X-User-*` / `X-Identity-*` headers.

---

## 3. Application Services & Portals (Phases 3 & 5 Target)

1. Apply Alembic migrations for each service database (`user-service`, `iam-management-api`, `audit-service`, `notification-service`).
2. Start backend services and workers (`user-service` REST + gRPC, `iam-management-api`, `audit-service`, `notification-service`).
3. Start `apps/admin-console` and `apps/account-portal` via Next.js or Compose profiles.
4. The built-in clients (portal, console, user-service, IAM API) and their origins (`AUTH_LOKOON_*`) are upserted by auth-service on every start; nothing to patch by hand.
5. **Products (Places, Events, mobile, ...) are registered by an admin**, not configured in auth-service: admin console → Applications → web origin(s) its sign-in form runs on, scopes, token audiences (its API's name, added to `aud`) and roles. Every app signs in from its own form; there are no redirect URLs (ADR 0007). For passkeys in that app's form, add its origin to `WEBAUTHN_ORIGINS`; it must be on `WEBAUTHN_RP_ID`'s domain. Native apps also publish the domain-association files on that domain (`/.well-known/assetlinks.json` for Android, `/.well-known/apple-app-site-association` with `webcredentials` for iOS).

### Production on a Compose server (lokoon1)

Deploy with one command from the repo on the server: `scripts/deploy.sh`. It refuses to run unless `.env` sets
`ENVIRONMENT=production` and has no dev placeholder left, then pulls, builds every service (including the `apps`
profile, which a plain `docker compose up -d` skips), backs up the databases to `backups/`, runs each service's
migrations, starts everything and waits until healthy (on failure it prints the failing containers' logs).

- **Visitors' real IP** (rate limits, sessions, audit): behind the Cloudflare tunnel container set
  `GW_TRUSTED_PROXY_CIDR=172.16.0.0/12` in `.env`, so the gateway believes the tunnel's `X-Forwarded-For`.
  The admin console reads Cloudflare's `CF-Connecting-IP` itself.
- **Nightly backups** (`crontab -e` on the server), kept 14 days. Also copy `backups/` off the server
  (another machine or object storage): a backup on the same disk doesn't survive losing the server.
  `30 2 * * * cd ~/lokoon_iam && python3 scripts/backup_restore.py backup --out-dir backups >/dev/null && find backups -mtime +14 -delete`
- **Uptime alert:** watch `https://<AUTH_HOST>/realms/lokoon/.well-known/openid-configuration` and
  `https://<ADMIN_HOST>/api/auth/session` (both 200 when healthy) with an external checker
  (Cloudflare Health Checks or UptimeRobot) that emails you.

---

## 4. Kubernetes production deployment (`infrastructure/kubernetes/base`)

Render: `kubectl kustomize infrastructure/kubernetes/overlays/<env>` (CI renders it and validates it with kubeconform on every push).

### What you must provide (blocking)
1. **Cluster add-ons:** External Secrets Operator with a `ClusterSecretStore` named `vault-backend`, cert-manager, an ingress controller (Traefik by default) and a CNI that enforces NetworkPolicy.
2. **Secrets:** fill each Vault path listed in `secrets-templates.yaml` with the keys in its `lokoon.io/required-keys` annotation. Generate every value fresh. Startup fails fast on dev placeholders: Postgres init (`REQUIRE_DB_SECRETS`), auth-service and every Python service when `ENVIRONMENT=production`.
3. **Domains:** copy `overlays/example` to `overlays/<env>` and set the hosts, SMTP and `GW_CORS_ORIGIN_REGEX` (dots escaped) in its `config.env`, and the ACME email in its `patches`. Keep `components: [../../components/hosts]` in the overlay: it copies the hosts into the Ingress and TLS Certificate (without it they keep the base placeholders; CI checks the example overlay for this). Set `WEBAUTHN_RP_ID` to the parent domain of your app hosts (passkeys belong to it). auth-service refuses to start while any client URL is localhost or `example.com`, `AUTH_PUBLIC_URL` isn't https, or SMTP is unset.
4. **Images:** CI pushes `ghcr.io/<owner>/lokoon-iam-<service>:<git-sha>` on main (prefixed: the org's plain `auth-service`, `user-service`... names belong to other repos). Pin them in the overlay:
   `kustomize edit set image ghcr.io/lokoon/iam-management-api=ghcr.io/<owner>/lokoon-iam-iam-management-api:<sha>` (repeat for all 7, including `auth-service`).
   Set the repo variables `ACCOUNT_PORTAL_PUBLIC_ENV` and `ADMIN_CONSOLE_PUBLIC_ENV` (newline-separated `NEXT_PUBLIC_*=...` lines). The portals inline them at build time.
5. **SMS (only if a realm turns on phone sign-in, sign-up or the texted second factor):** set `SMS_PROVIDERS`, `SMS_ALLOWED_PREFIXES` (your countries) and `SMS_SIGNUP_PER_HOUR` in the overlay's `config.env`, and each provider's `SMS_<NAME>_*` credentials in the `auth-service` Vault entry. Give every provider a `DAILY_LIMIT` or `MONTHLY_LIMIT`. Provider URLs must be https (boot fails otherwise); the pod's egress allows only port 443 to the internet, so a LAN SMS-gateway phone needs its own NetworkPolicy rule. Without providers, phone features stay off and the options endpoint says so. Alert on `lokoon_auth_sms_total{outcome="undelivered"}` (every provider failed) and watch `outcome="fallback"` (a provider erroring or at its limit). Turn the features on per realm with the Admin API (`phoneLoginAllowed`, `phoneRegistrationAllowed`, `smsSecondFactorAllowed`).
6. **Social sign-in (optional):** create an app at each provider you want (Google Cloud OAuth client, Apple Services ID, Microsoft Entra app registration with ID tokens enabled, GitHub OAuth app). Register each app's popup callback page as redirect URI (account portal: `https://<ACCOUNT_HOST>/social-callback`; native apps use the provider's SDK instead). Put the client ids in the overlay's `config.env` (`SOCIAL_{GOOGLE,APPLE,MICROSOFT}_CLIENT_IDS`, comma separated for web/iOS/Android) and GitHub's id and secret in the auth-service Vault entry. auth-service fetches the providers' signing keys over https, which the pod's egress already allows.
7. **Ingress namespace:** if your ingress controller isn't in `kube-system`, edit `allow-ingress-controller-to-edge` in `network-policies.yaml`.

Before the first deploy, run `scripts/check_auth_service_production.sh` (needs the Compose Postgres): it proves the auth-service image refuses every dev placeholder and starts healthy with a full production config under the same hardening as the pod.

### Local cluster smoke test (before the first real rollout)
Proves the manifests on a real Kubernetes (Pod Security `restricted`, NetworkPolicy, ingress) without Vault or
cert-manager. Last run 2026-12-08 on k3s v1.31: all pods ready with 0 restarts, OIDC/JWKS/M2M through the ingress,
Admin API not public, IAM API 401/403 as expected, one revocation queue per pod, Postgres and auth-service
unreachable from outside the platform namespaces.
```sh
docker run -d --name lokoon-k3s --privileged -p 127.0.0.1:16443:6443 -p 127.0.0.1:18443:443 rancher/k3s:v1.31.4-k3s1 server
docker compose --profile apps build   # then tag each lokoon_iam-<svc> as ghcr.io/lokoon/<svc>:local and
docker save ghcr.io/lokoon/<svc>:local ... | docker exec -i lokoon-k3s ctr -n k8s.io images import -
kubectl kustomize infrastructure/kubernetes/overlays/example | uv run --with pyyaml python scripts/k8s_localize.py > local.yaml
docker cp local.yaml lokoon-k3s:/tmp/ && docker exec lokoon-k3s kubectl apply --server-side -f /tmp/local.yaml
curl -k --resolve auth.iam.example-corp.net:18443:127.0.0.1 https://auth.iam.example-corp.net:18443/realms/lokoon/.well-known/openid-configuration
```
Then the acceptance journey (20 checks: sign-up, email, PKCE, SDK validation, events, refresh reuse ending the
session on every pod, rate limits). Run it on the real cluster too, with `AUTH_URL`/`API_URL`/`ACCOUNT_URL` set:
```sh
pip install packages/proto packages/python-auth-sdk
python scripts/k8s_acceptance.py http://<smtp-sink or test mailbox API>:8025
```

### What the manifests do
- All pods: non-root, read-only root filesystem, all capabilities dropped, seccomp `RuntimeDefault`, no service-account token. The `lokoon-iam` namespace enforces Pod Security `restricted`.
- Python services run `alembic upgrade head` as an init container (guarded by a Postgres advisory lock), then probe `/readyz` (readiness) and `/healthz` (liveness).
- auth-service migrates its schema and seeds realms/clients/roles on start under a Postgres advisory lock, so replicas can start together. Probes: `/health/ready`, `/health/live`.
- The IAM API authenticates as its own service account with realm-scoped admin roles. It has no master-realm credentials, so creating isolated realms is an operator task in production (set `AUTH_PLATFORM_ADMIN_SECRET` only for that task, then unset it).
- Only `/realms` and `/resources` of auth-service are public. The Admin REST API (`/admin/realms`) is internal; reach it with `kubectl -n lokoon-iam port-forward svc/auth-service 8005`.
- NetworkPolicy: default-deny in `lokoon-iam` and `lokoon-data`. Traffic is open inside `lokoon-iam`, and every cross-namespace path is listed.
- Scaling: auth-service pods use `DB_MAX_CONNECTIONS=8`, so the HPA maximum of 6 stays under the DB role's
  `CONNECTION LIMIT 50`. Before raising `maxReplicas`, raise that limit or put PgBouncer in front. Pool exhaustion
  answers `503` + `Retry-After` (not `500`).
- Events: auth-service publishes the user lifecycle (`iam.user.created/verified/suspended/reactivated/deleted`),
  credential, session and security events to `iam.events`. It declares the exchange itself, so a fresh broker works.
  user-service and notification-service each also bind a per-pod queue for revocations, so a logout or a disabled
  user is rejected by every pod within about a second.
- Backups: the `postgres-backup` CronJob writes nightly `pg_dump -Fc` of every database plus globals to the `postgres-backups` PVC (14-day retention) and verifies each dump with `pg_restore --list`. **Copy that PVC off-cluster** (Velero or snapshots).

### Restore drill (run quarterly)
```sh
kubectl -n lokoon-data exec -it postgres-0 -- sh
createdb restore_check && pg_restore --no-owner --no-acl -d restore_check /path/to/<db>.dump
psql -d restore_check -c '\dt' && dropdb restore_check
```
Last verified locally on 2026-12-08 (`tests/test_load_and_reliability.py`, `lokoon_auth` + 4 service DBs).

### Not included (add when needed)
- An OTEL collector in-cluster (`OTEL_ENABLED=false` in K8s; set the endpoint when you deploy one) and Prometheus/Grafana (scrape ports are allowed from `lokoon-monitoring`).
- HA Postgres, Redis and RabbitMQ: these are single-replica StatefulSets. Use a managed service or an operator (CloudNativePG etc.) for HA.
