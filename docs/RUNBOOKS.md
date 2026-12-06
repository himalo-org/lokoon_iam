# Operational Runbooks — Lokoon IAM

## 1. Recovery Objectives (RPO / RTO)
- **PostgreSQL (`keycloak`, `lokoon_iam`, `lokoon_user_service`, `lokoon_audit`, `lokoon_notifications`):**
  - Target **RPO:** `<= 15 minutes` (via scheduled WAL archiving / `pg_dump` backups).
  - Target **RTO:** `<= 30 minutes`.
- **Stateless APIs & Portals:** `< 2 minutes` (Kubernetes `HPA` + rolling updates; `PDB` preserves availability).

---

## 2. Backup & Restore Drill
1. Take consistent logical dumps + SHA-256 manifest:
   ```powershell
   .\.venv\Scripts\python.exe scripts/backup_restore.py backup --out-dir backups
   ```
2. Verify checksums:
   ```powershell
   .\.venv\Scripts\python.exe scripts/backup_restore.py verify --manifest backups/manifest-<TIMESTAMP>.json
   ```
3. Restore to a staging or target database (only after verifying target DB):
   ```powershell
   .\.venv\Scripts\python.exe scripts/backup_restore.py restore --db lokoon_iam --file backups/lokoon_iam-<TIMESTAMP>.sql
   ```

---

## 3. Signing Key Rotation & Compromise Response
- **Routine Rotation:** Add new RS256/ES256 key in Keycloak Realm Settings -> Keys (`active` + higher priority), keep previous key `passive` for `max(access_token_ttl) = 15m`, then disable old key. `lokoon-auth-sdk`'s `JWKSCache` refreshes automatically on unknown `kid` (rate-limited every `10s`).
- **Suspected Key Compromise:**
  1. Immediately disable/delete the compromised signing key in Keycloak.
  2. Revoke all active sessions in Keycloak and feed revoked `jti`s / user sessions into `RevokedTokenBloomFilter` + Redis.
  3. Rotate all confidential OAuth client secrets via `POST /api/v1/applications/{id}/rotate-secret` (requires fresh Step-up MFA).
  4. Inspect `audit-service` (`/api/v1/audit/verify-chain` and `/api/v1/audit/alerts`) for anomalous activity.

---

## 4. Dependency Outage Playbooks
- **Keycloak Outage:** Existing valid JWTs continue verifying locally via cached JWKS in `lokoon-auth-sdk` until `exp`; new logins/refreshes return `503` via NGINX gateway.
- **RabbitMQ Outage:** Services persist domain events atomically into `outbox_events` (`lokoon_iam`, `lokoon_user_service`) and replay automatically upon broker reconnect; failed consumer messages move to `*.retry` and `*.dlq`.
- **Redis Outage:** `RevokedTokenBloomFilter` avoids false rejections; rate limiters/dedup fall back to PostgreSQL `processed_events` unique constraints.

---

## 5. Multi-Node Production High Availability
- A single-node K3s cluster cannot survive host hardware failure. For HA production:
  - Run `>= 3` control-plane/worker nodes with CloudNativePG primary + synchronous/async replicas.
  - Run `>= 2` replicas of Keycloak (Infinispan distributed cache), `iam-management-api`, `user-service`, `audit-service`, `notification-service`, `account-portal`, and `admin-console` (enforced via `PDB` and `HPA` in `infrastructure/kubernetes/base/`).
