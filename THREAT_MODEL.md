# STRIDE Threat Model — Lokoon IAM

## 1. Scope & Trust Boundaries

This threat model covers the **Lokoon IAM** trust boundaries:
- **TB-1 (Internet -> NGINX Gateway / auth-service):** Untrusted browsers, mobile apps, and attackers.
- **TB-2 (NGINX -> Backend APIs):** Internal HTTP traffic; backend services must still verify JWTs independently.
- **TB-3 (Service <-> User Service gRPC):** Internal service-to-service calls authenticated with M2M client-credentials JWTs / delegated tokens.
- **TB-4 (Services <-> PostgreSQL / Redis / RabbitMQ):** Isolated data stores and event bus.
- **TB-5 (Legacy Migration Boundary):** Importing/linking accounts from `D:\lokoon_places` and `D:\lokoon_events`.

---

## 2. STRIDE Analysis & Mitigations

### S — Spoofing Identity

| Threat ID | Threat Description | Affected Component | Severity | Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TM-S-01` | Client spoofs `X-User-Id` or `X-Identity-*` headers to bypass auth | NGINX, Backend APIs | Critical | NGINX strips untrusted `X-User-*`/`X-Identity-*` headers; backend APIs derive `Principal` solely from cryptographically verified JWT via `lokoon-auth-sdk` | Gateway header-strip test + SDK unit test |
| `TM-S-02` | JWT signature bypass via `alg=none` or `HS256` public-key confusion | `lokoon-auth-sdk` | Critical | Strict algorithm allowlist (`RS256`, `ES256` only); reject `none` and `HS*` | `test_alg_none_rejected`, `test_hs256_confusion_rejected` |
| `TM-S-03` | ID token replayed as an API access token | `lokoon-auth-sdk`, APIs | High | Enforce `aud` match for target API and reject ID tokens (`typ`/`at_hash`/token-use validation) | `test_id_token_rejected_as_access_token` |
| `TM-S-04` | Cross-product account takeover during Places + Events merge | Migration / `user-service` | Critical | Never auto-merge accounts solely on unverified email; require verified email ownership (`email_verified_at IS NOT NULL`) + explicit conflict resolution for unverified matches | Migration unit & integration tests |
| `TM-S-05` | Authorization code interception on web or mobile | Public OIDC Clients | High | Mandatory PKCE (`S256`) and exact redirect URI matching in auth-service | auth-service client config + PKCE test |

### T — Tampering

| Threat ID | Threat Description | Affected Component | Severity | Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TM-T-01` | Privilege escalation by modifying JWT claims or tampering with org membership | `iam-management-api`, APIs | Critical | Asymmetric JWT verification + server-side org membership & ABAC evaluation | Authz negative test suite |
| `TM-T-02` | Audit log tampering to hide unauthorized role grant or breach | `audit-service` | High | PostgreSQL `BEFORE UPDATE OR DELETE` trigger rejecting mutations + SHA-256 hash chaining (`previous_hash`, `payload_hash`) | DB trigger & chain-verification test |
| `TM-T-03` | Event tampering or duplicate replay on RabbitMQ | `event-contracts`, Consumers | Medium | Isolated RabbitMQ credentials per service, publisher confirms, `inbox(event_id)` deduplication, strict Pydantic v2 schema validation | Event contract & idempotency tests |

### R — Repudiation

| Threat ID | Threat Description | Affected Component | Severity | Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TM-R-01` | Admin denies performing role assignment, suspension, or client creation | `iam-management-api`, `audit-service` | High | Mandatory `X-Correlation-ID` propagation, actor `sub` extraction from verified JWT, immutable audit event emitted in same transaction outbox | Audit integration test |

### I — Information Disclosure

| Threat ID | Threat Description | Affected Component | Severity | Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TM-I-01` | Password hashes, TOTP secrets, or recovery codes leaked over gRPC or RabbitMQ | `proto`, `event-contracts`, `user-service` | Critical | Protobuf & Pydantic schemas explicitly forbid credential fields; PII minimized in `iam.events` payloads | Schema inspection & serializer tests |
| `TM-I-02` | Email/account enumeration on login, reset, or registration | auth-service, `user-service` | Medium | Constant-time dummy Argon2id check (auth-service: dummy hash for unknown users, uniform reset/magic-link answers) and generic error messages for password reset | Auth response & timing audit |
| `TM-I-03` | Cross-service DB read exposure | PostgreSQL | High | Separate databases and least-privilege DB roles per service (`lokoon_auth`, `lokoon_iam`, `lokoon_user_service`, `lokoon_audit`, `lokoon_notifications`) | Postgres role & grant check |
| `TM-I-04` | Secrets or bearer tokens written to logs or error responses | All services, SDKs | High | Structured error formatter redacts tokens/secrets; `.gitignore` blocks `.env`/`*.key` | Log inspection & error handler tests |

### D — Denial of Service

| Threat ID | Threat Description | Affected Component | Severity | Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TM-D-01` | Credential stuffing / brute-force flooding login or JWKS endpoints | auth-service, NGINX | High | NGINX rate limiting on `/api/auth/*`, auth-service brute-force lockout, cached JWKS with rate-limited unknown-`kid` refresh | Gateway rate-limit test & JWKS stampede test |
| `TM-D-02` | Poison-pill event blocks RabbitMQ consumer indefinitely | Consumers | Medium | Bounded retries with backoff queue + Dead Letter Queue (`iam.events.dlq`) | DLQ routing test |

### E — Elevation of Privilege

| Threat ID | Threat Description | Affected Component | Severity | Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TM-E-01` | Compromised admin session without MFA grants `super_admin` or rotates keys | auth-service, `admin-portal`, `iam-management-api` | Critical | Mandatory MFA for all admin roles + step-up MFA freshness (`<= 300s`) enforced by `iam-management-api` for privileged operations | Step-up MFA negative test |
| `TM-E-02` | Org admin in Org A modifies roles or users in Org B (IDOR / tenant escape) | `iam-management-api` | Critical | ABAC tenant boundary enforcement checking verified org membership + scoped org role on every mutation | Cross-tenant negative test |
| `TM-E-03` | Compromised product service (`places-api`) calls privileged IAM admin endpoints | `iam-management-api`, auth-service | Critical | Strict OAuth audience (`aud`) and service-account client-role separation; product APIs do not hold `iam-management` admin roles | M2M scope denial test |
