# Architecture — Lokoon IAM Platform

## 1. Executive Summary & Architectural Goals

**Lokoon IAM** consolidates fragmented identity, authentication, authorization, and user-directory logic currently duplicated across **Lokoon Places** (`D:\lokoon_places`) and **Lokoon Events** (`D:\lokoon_events`) into a single, standards-compliant, zero-trust enterprise IAM platform capable of onboarding future Lokoon verticals (**Hotels**, **Transportation**, **Marketplace**).

### Core Design Principles

1. **`auth-service` (Rust, OIDC; ADR 0006) as the Single Identity & Token Authority (IdP):** No downstream service issues user passwords/JWTs or stores raw credentials. All tokens are asymmetric (`RS256`/`ES256`) and verified via JWKS.
2. **Authoritative Global User Directory (`user-service`):** Separates *authentication credentials & sessions* (auth-service) from *domain-neutral global user identity, profile, preferences, verification state, and cross-vertical lifecycle* (`lokoon_user_service` DB).
3. **Zero-Trust Edge & Service-to-Service Auth:** NGINX gateway sanitizes untrusted `X-User-*` / `X-Identity-*` headers; backend services verify caller JWTs locally via `lokoon-auth-sdk` and call internal gRPC services with M2M client-credentials tokens or validated delegated tokens.
4. **Hybrid RBAC + ABAC Authorization:** Coarse capabilities are carried via realm roles, client roles, and scopes; tenant/organization-scoped roles, ownership, verification flags, and step-up MFA freshness (`acr` / `amr` / `auth_time`) are enforced at the IAM Management API and resource APIs.
5. **Event-Driven Synchronization (`iam.events`):** Changes to users, roles, organizations, and sessions flow asynchronously through a transactional outbox to RabbitMQ topic exchange `iam.events`, enabling eventual consistency without cross-database coupling.
6. **Database Isolation:** Dedicated PostgreSQL databases and least-privilege roles per service (`lokoon_auth`, `lokoon_iam`, `lokoon_user_service`, `lokoon_audit`, `lokoon_notifications`).

---

## 2. Current-State Ecosystem Audit (Baseline)

Direct inspection of the existing sibling repositories reveals two incompatible custom identity implementations:

| Dimension | `D:\lokoon_places` (Current) | `D:\lokoon_events` (Current) | Target (`D:\lokoon_iam`) |
| :--- | :--- | :--- | :--- |
| **Auth Authority & Realms** | Split in `services/iam`: (a) Staff realm (`records`/`revisions` JSONB + PostgreSQL RLS) and (b) Zero-PII Visitor realm (`visitors`, `visitor_identities`, `visitor_sessions` with HMAC-SHA256 `subject_hash`) | Custom `services/user-service` (`users` schema in PG 17, port `50051`) + `api-gateway` (`:8000`) + Flutter `lokoon_events_mobile` | **auth-service** (unified realm `lokoon`) + global `user-service` |
| **Primary Keys & Refs** | `text` UUIDv7 PKs (`usr_...`, `vis_...`, `plc_...`); bare `text` actor refs across 9 DBs | Native `UUID` PKs (`users.id`); bare `UUID` FKs across `users`, `events`, `registrations`, `media` | Unified `global_user_id` (`UUID`) + auth-service `sub` linked via `account_migration_mappings` |
| **Password Hashing** | Staff: Argon2id (`argon2-cffi`) + HIBP k-anonymity check; Visitor: passwordless OTP/social | Argon2id (`argon2-cffi`); Google-only users hold random unrecoverable `password_hash` | auth-service Argon2id + breached-password screening; first-login/SPI hash migration + step-up re-auth for social-only accounts |
| **Token Format & Signing** | Staff: opaque 32B SHA-256 session tokens (synchronous gateway check `iam:resolve_session`) + Ed25519 internal JWT (`iss=https://iam.lokoon.internal`); Visitor: opaque session | Symmetric **HS256** JWT (`around_common/auth.py`, `iss="around-user-service"`, `aud="around-api"`, 15m TTL) + internal HS256 (`iss="around-internal"`, 2m TTL) + SHA-256 refresh tokens (30d) | Asymmetric **RS256/ES256** OIDC JWTs via auth-service JWKS (`/.well-known/openid-configuration`), refresh rotation, zero-network local verify |
| **MFA / Passkeys** | Staff: mandatory TOTP (`totp.key` Fernet) + WebAuthn (`webauthn==3.0.1`, mandatory for `super_admin`) + two-person approval for privileged roles | Email 6-digit OTP + Redis lockout only; no TOTP/WebAuthn | Native auth-service WebAuthn/Passkeys + TOTP + mandatory MFA for admin roles + step-up (`auth_time <= 300s`) |
| **Social Login** | Visitor: Google/Apple RS256 ID token verification | Direct Google Sign-In (`google_sub` + auto-link on verified matching email) | auth-service Identity Brokering (Google, Microsoft, Apple, GitHub stubs) |
| **Roles & Orgs** | 10 roles (`super_admin`, `lokoon_admin`, `lokoon_editor`, `lokoon_viewer`, `auditor`, `org_admin`, `steward_editor`, `steward_verifier`, `contributor`, `api_client`) + `records` kind=`organisation` | `ATTENDEE`, `ORGANIZER`, `ADMIN` + `staff_role` (`MANAGER`, `MODERATOR`, `SUPPORT`, `MARKETING`) + per-event `events.team_members` (`MANAGER`, `FINANCE`, `CHECKIN`); no multi-user `organizations` entity | Standardized Realm roles (`super_admin`..`user`), Client roles (`places.*`, `events.*`), & Organization roles (`organization.*`) |
| **Service Coupling** | `services/iam` tightly coupled with Places domain records & synchronous `iam:resolve_session`; placeholder `EXTERNAL_LINKS` (`held_at -> events`) | `user-service` mixes identity with social features (`friends`, `journeys`, `chat`, `organizer_profiles`); stale claims until expiry; deletion schedule doesn't block active tokens | Clean separation: IAM/User Directory in `lokoon_iam`; domain profiles, `visitor_saves`, `rewards.*`, `events`, `registrations`, `payments` remain in product DBs |

---

## 3. High-Level System Architecture

```mermaid
flowchart TB
    subgraph Clients["Client Applications"]
        PW["lokoon-places-web\n(Public, own sign-in form)"]
        EW["lokoon-events-web\n(Public, own sign-in form)"]
        MB["lokoon-mobile\n(Flutter, Public, own sign-in form)"]
        AP["lokoon-account-portal\n(Next.js, Public, own sign-in form)"]
        AD["lokoon-admin-web\n(Next.js, own sign-in form + MFA)"]
    end

    subgraph Edge["Edge & Identity Layer"]
        NGX["NGINX API Gateway\nTLS, Rate Limit, CORS,\nStrip X-User-* / X-Identity-*"]
        IDP["auth-service (Rust, Realm: lokoon)\nOIDC / OAuth2 / JWKS /\nWebAuthn / TOTP / IdPs"]
    end

    subgraph IAMCore["Lokoon IAM Core Services"]
        US["user-service\n(FastAPI + gRPC)\nGlobal User Directory"]
        IAM["iam-management-api\n(FastAPI)\nRBAC+ABAC, Orgs, Clients"]
        AUD["audit-service\n(FastAPI + Worker)\nHash-Chained Audit Log"]
        NOTIF["notification-service\n(Worker)\nSMTP / Security Alerts"]
    end

    subgraph Data["Isolated Data & Messaging"]
        PG_IDP[("PostgreSQL\nlokoon_auth")]
        PG_US[("PostgreSQL\nlokoon_user_service")]
        PG_IAM[("PostgreSQL\nlokoon_iam")]
        PG_AUD[("PostgreSQL\nlokoon_audit")]
        PG_NOT[("PostgreSQL\nlokoon_notifications")]
        RED[("Redis 7\nJWKS/Session/Rate-Limit")]
        RMQ[["RabbitMQ\niam.events + Retry + DLQ"]]
        SMTP["SMTP server"]
    end

    subgraph Ecosystem["Product Backends"]
        PAPI["lokoon-places-api\n(Python + lokoon-auth-sdk)"]
        EAPI["lokoon-events-api\n(Python + lokoon-auth-sdk)"]
    end

    Clients -->|HTTPS| NGX
    Clients -->|password, passkey or social grant - no redirects| IDP
    NGX -->|/api/auth/*| IDP
    NGX -->|/api/users/*| US
    NGX -->|/api/iam/*, /api/admin/*| IAM
    NGX -->|/api/places/*| PAPI
    NGX -->|/api/events/*| EAPI

    IDP --- PG_IDP
    US --- PG_US
    IAM --- PG_IAM
    AUD --- PG_AUD
    NOTIF --- PG_NOT

    US -->|Outbox| RMQ
    IAM -->|Outbox| RMQ
    IAM -->|Admin REST| IDP
    RMQ --> AUD
    RMQ --> NOTIF
    RMQ --> PAPI
    RMQ --> EAPI
    NOTIF --> SMTP

    PAPI -->|JWKS Fetch| IDP
    EAPI -->|JWKS Fetch| IDP
    PAPI -->|gRPC + M2M JWT| US
    EAPI -->|gRPC + M2M JWT| US
    IAM --- RED
    NGX --- RED
```

---

## 4. Data Ownership & Bounded Contexts

| Component | Authoritative Data Owned | Must Never Store |
| :--- | :--- | :--- |
| **auth-service (`lokoon_auth` DB)** | Passwords/salted hashes, WebAuthn credentials, TOTP secrets, active SSO sessions, refresh tokens, OIDC clients, realm/client roles, federated IdP links | Domain profiles, event tickets, place geometries |
| **User Service (`lokoon_user_service` DB)** | `global_user_id` (UUID), `idp_sub`, primary email/phone, verification flags, display name, avatar ref, status (`active`, `suspended`, `pending_deletion`, `merged`), consent timestamps, account merge lineage | Raw passwords, TOTP seeds, refresh tokens, private signing keys |
| **IAM Management API (`lokoon_iam` DB)** | Organizations, org memberships, org-scoped role assignments, ABAC policy rules, service account metadata, delegation approvals, transactional outbox | Password hashes, user PII beyond `user_id` refs |
| **Audit Service (`lokoon_audit` DB)** | Append-only, hash-chained `audit_events` (`previous_hash`, `payload_hash`), correlation IDs, actor/target metadata | Secrets, bearer tokens, passwords, MFA seeds |
| **Notification Service (`lokoon_notifications` DB)** | Delivery attempts, inbox deduplication keys, template audit metadata | Passwords, unredacted reset tokens after dispatch |
| **Places & Events Services** | Domain entities (places, GIS, events, registrations, tickets, social, payments) + local read-through projection of `global_user_id` | Authoritative credentials or global role definitions |

---

## 5. Authentication & Token Architecture

- **Public Web & Mobile Clients** (`lokoon-places-web`, `lokoon-events-web`, `lokoon-mobile`, `lokoon-account-portal`): Sign in from **their own form** with the password, passkey or social grant (ADR 0007: no authorization endpoint, no redirects, no PKCE). Refresh tokens rotate; reusing one revokes the whole session.
- **Admin Web Portal** (`lokoon-admin-web`): Own sign-in form with **mandatory MFA (`otp` / `webauthn`)** enforced by the auth-service login flow and step-up verification for sensitive operations (role elevation, key rotation, account merge/purge).
- **Backend APIs & M2M** (`lokoon-places-api`, `lokoon-events-api`, `lokoon-user-service`, `lokoon-iam-management-api`): Confidential OIDC clients using `client_credentials` for M2M gRPC calls and strict local JWT verification via JWKS (`RS256`/`ES256` only).
- **Token Hygiene:**
  - Access token TTL: `300s` (5 min) to `900s` (15 min) max.
  - Strict `typ` / token-use checks reject ID tokens presented as API Bearer tokens.
  - Audience (`aud`) mapper ensures tokens issued for Places API cannot be replayed against Admin/IAM APIs unless explicitly scoped.

---

## 6. Authorization Model (RBAC + ABAC)

```mermaid
flowchart LR
    JWT["Verified JWT\n(sub, iss, aud, acr/auth_time,\nrealm_roles, client_roles, org_claims)"] --> G1{"1. Signature & Claims\n(iss, aud, exp, typ!=id)"}
    G1 -->|Fail| D401["401 Unauthorized"]
    G1 -->|Pass| G2{"2. Platform / Product\nRole & Scope Check"}
    G2 -->|Fail| D403A["403 Forbidden"]
    G2 -->|Pass| G3{"3. Organization & Resource\nABAC Check\n(org_id membership, owner,\nverified, status=active)"}
    G3 -->|Fail| D403B["403 Forbidden"]
    G3 -->|Pass| G4{"4. Step-Up MFA Check\n(for privileged ops)"}
    G4 -->|Stale MFA| D403C["403 mfa_required"]
    G4 -->|Fresh MFA| ALLOW["Allow + Emit Audit Event"]
```

### Role Catalog Summary

- **Platform Realm Roles:** `super_admin`, `platform_admin`, `security_admin`, `iam_admin`, `support_admin`, `auditor`, `developer`, `user`
- **Events Client Roles (`lokoon-events-api`):** `events.admin`, `events.manager`, `events.moderator`, `events.organizer`, `events.finance`, `events.checkin_staff`, `events.support`, `events.attendee`
- **Places Client Roles (`lokoon-places-api`):** `places.admin`, `places.manager`, `places.editor`, `places.moderator`, `places.owner`, `places.contributor`, `places.traveler`
- **Organization Roles (`iam-management-api`):** `organization.owner`, `organization.admin`, `organization.manager`, `organization.finance`, `organization.editor`, `organization.staff`, `organization.member`, `organization.viewer`

---

## 7. Event-Driven Synchronization Topology

```mermaid
sequenceDiagram
    participant API as User / IAM Service
    participant DB as Service Postgres (Outbox)
    participant RELAY as Outbox Relay
    participant RMQ as RabbitMQ (iam.events)
    participant CONS as Consumers (Audit / Notif / Places / Events)
    participant DLQ as Dead Letter Queue

    API->>DB: BEGIN TX: Mutate aggregate + INSERT outbox
    DB-->>API: COMMIT
    RELAY->>DB: Poll unpublished outbox rows
    RELAY->>RMQ: Publish EventEnvelope (publisher confirm)
    RMQ-->>RELAY: Ack
    RELAY->>DB: Mark outbox row sent_at
    RMQ->>CONS: Deliver message (routing_key = event_type)
    CONS->>CONS: Check inbox(event_id) for idempotency
    alt Transient failure
        CONS-->>RMQ: Nack -> Retry queue (backoff TTL)
    else Permanent failure / max retries
        RMQ->>DLQ: Route to iam.events.dlq + Alert
    end
```

---

## 8. Detailed Diagrams & ADRs

- [Architecture Diagram Details](file:///D:/lokoon_iam/docs/diagrams/architecture.md)
- [Authentication Flows](file:///D:/lokoon_iam/docs/diagrams/authentication.md)
- [Authorization Evaluation](file:///D:/lokoon_iam/docs/diagrams/authorization.md)
- [Event Registration Flow](file:///D:/lokoon_iam/docs/diagrams/event-registration.md)
- [Account Migration & Linking](file:///D:/lokoon_iam/docs/diagrams/account-migration.md)
- [Event Synchronization](file:///D:/lokoon_iam/docs/diagrams/event-synchronization.md)
- [ADR Index](file:///D:/lokoon_iam/docs/README.md)
