# Lokoon IAM — Centralized Enterprise Identity & Access Management Platform

Centralized Identity, Authentication, Authorization, User Directory, Organization/Tenant RBAC+ABAC, Audit, and Notification platform for the **Lokoon** ecosystem (**Lokoon Places**, **Lokoon Events**, **Lokoon Admin**, and future verticals such as **Hotels**, **Transportation**, and **Marketplace**).

> [!IMPORTANT]
> Status tracking follows strict evidence-based rules: no feature is marked `Implemented` or `Tested` without verified source implementation, security enforcement, and executed passing tests. See [PROGRESS.md](file:///D:/lokoon_iam/PROGRESS.md) and [REQUIREMENTS.md](file:///D:/lokoon_iam/REQUIREMENTS.md).

---

## Core Capabilities

- **Centralized OIDC/OAuth2 Identity Provider (`services/auth-service`, Rust, OIDC API, ADR 0006):** Realm `lokoon` with Authorization Code + PKCE (`S256`), short-lived asymmetric JWT access tokens (RS256/ES256 via JWKS), refresh token rotation, WebAuthn/Passkeys, TOTP MFA (mandatory for admin roles), brute-force lockout, password policies, and configurable social IdP stubs (Google, Microsoft, Apple, GitHub).
- **Central User Service (`services/user-service`):** Authoritative global user profile (`global_user_id`), preferences, demographics, verification status, account lifecycle (suspend/reactivate/soft-delete/merge), and gRPC + REST APIs.
- **IAM Management API (`services/iam-management-api`):** Fine-grained platform, product, and organization roles/permissions, organization & membership management, service accounts / OAuth client governance, and delegation/step-up policy enforcement.
- **Immutable Audit & Security Logging (`services/audit-service`):** Hash-chained, append-only security and administrative audit trail with correlation IDs and compliance export.
- **Notification Service (`services/notification-service`):** Transactional identity emails/alerts (verification, password reset, security alerts, MFA changes) driven by domain events via RabbitMQ (`iam.events`) and SMTP. Also stores users' push device tokens (FCM/APNs/Web Push) for other services to send pushes; it does not send pushes itself ([API](services/notification-service/PUSH_DEVICES.md)).
- **Reusable Auth SDKs & Contracts (`packages/`):** how to use them: [developer guide](docs/developer-guide.md); install and release: [packages/README.md](packages/README.md).
  - `packages/proto`: Versioned gRPC/Protobuf contracts (`lokoon.iam.user.v1`).
  - `packages/event-contracts`: Versioned Pydantic v2 event schemas & RabbitMQ publisher/consumer helpers with DLQ/retry and idempotency.
  - `packages/python-auth-sdk` (`lokoon-auth-sdk`): JWKS caching & rotation, strict JWT validation, FastAPI auth dependencies, M2M token provider, gRPC interceptors.
  - `packages/typescript-auth-sdk` (`@himalo-org/auth-sdk`): sign-in from the app's own form (password, MFA, phone, passkeys, Google/Apple/Microsoft/GitHub), session/silent-refresh helpers, role/permission guards, authenticated fetch client.
- **Portals (`apps/`):**
  - `apps/admin-portal`: Enterprise IAM administration console (Next.js, TypeScript, Tailwind, shadcn/ui, TanStack Query, RHF + Zod).
  - `apps/account-portal`: Self-service user account, security, passkey/MFA, session, and privacy portal.
- **Ecosystem Integrations (`integrations/`):** Production-ready adapters, sync consumers, and migration tooling for `D:\lokoon_places` and `D:\lokoon_events`.

---

## Repository Structure

```text
D:\lokoon_iam\
├── apps/
│   ├── account-portal/         # Self-service security, MFA, sessions, profile UI
│   └── admin-portal/           # Enterprise IAM admin console (Next.js)
├── docs/
│   ├── adr/                    # Architecture Decision Records (ADRs)
│   └── diagrams/               # Detailed Mermaid sequence & architecture diagrams
├── infrastructure/
│   ├── docker/                 # Container Dockerfiles & entrypoint scripts
│   ├── kubernetes/             # K3s/K8s manifests, NetworkPolicies, HPA, PDB, cert-manager
│   ├── monitoring/             # Prometheus, Alertmanager, Grafana, OpenTelemetry configs
│   ├── nginx/                  # API Gateway routing, rate limiting, header sanitization
│   ├── postgresql/             # Isolated DBs & least-privilege roles init SQL
│   └── rabbitmq/               # Topology definitions (iam.events, retry, DLQ)
├── integrations/
│   ├── events-adapter/         # Lokoon Events IAM/JWKS/gRPC/migration integration
│   └── places-adapter/         # Lokoon Places IAM/JWKS/gRPC/migration integration
├── packages/
│   ├── event-contracts/        # Pydantic v2 RabbitMQ event contracts & helpers
│   ├── proto/                  # Versioned gRPC protobufs & generated stubs
│   ├── go-auth-sdk/            # Go token validation, net/http middleware & M2M (stdlib only)
│   ├── python-auth-sdk/        # Shared Python FastAPI/gRPC auth & JWKS SDK
│   ├── rust-auth-sdk/          # Rust token validation & M2M (`lokoon-auth` crate)
│   └── typescript-auth-sdk/    # Shared TypeScript sign-in, session & RBAC SDK
├── services/
│   ├── auth-service/           # Rust OIDC provider (ADR 0006) + conformance suite
│   ├── audit-service/          # Append-only hash-chained security audit service
│   ├── iam-management-api/     # RBAC/ABAC, orgs, clients, & IdP Admin REST facade
│   ├── notification-service/   # Event-driven transactional security/email worker
│   └── user-service/           # Global User Directory (REST + gRPC)
├── ARCHITECTURE.md
├── BENCHMARKS.md
├── CHANGELOG.md
├── DEPLOYMENT.md
├── IMPLEMENTATION_PLAN.md
├── KNOWN_LIMITATIONS.md
├── MIGRATION_GUIDE.md
├── PROGRESS.md
├── REQUIREMENTS.md
├── SECURITY.md
├── TEST_REPORT.md
├── THREAT_MODEL.md
├── docker-compose.yml
└── .env.example
```

---

## Quick Start (Target Local Stack)

> [!NOTE]
> See [DEPLOYMENT.md](file:///D:/lokoon_iam/DEPLOYMENT.md) and `.env.example` for exact non-conflicting host ports chosen so the stack runs alongside `lokoon_places` (ports 3000, 8443, 8025) and `lokoon_events`.

1. Copy `.env.example` to `.env` and populate non-default development secrets.
2. Set `SMTP_*` in `.env` (your mail server), then start core infrastructure (`postgres`, `redis`, `rabbitmq`, `auth-service`):
   ```bash
   docker compose up -d postgres redis rabbitmq auth-service nginx-gateway
   ```
3. Verify `http://localhost:8005/realms/lokoon/.well-known/openid-configuration` and its JWKS return HTTP 200 JSON.
4. Run migrations, tests, and application services as documented in [DEPLOYMENT.md](file:///D:/lokoon_iam/DEPLOYMENT.md) and [IMPLEMENTATION_PLAN.md](file:///D:/lokoon_iam/IMPLEMENTATION_PLAN.md).

---

## Documentation Map

| Document | Purpose |
| :--- | :--- |
| [REQUIREMENTS.md](file:///D:/lokoon_iam/REQUIREMENTS.md) | Complete requirement traceability matrix & status |
| [ARCHITECTURE.md](file:///D:/lokoon_iam/ARCHITECTURE.md) | System architecture, data ownership, & Mermaid diagrams |
| [IMPLEMENTATION_PLAN.md](file:///D:/lokoon_iam/IMPLEMENTATION_PLAN.md) | Phased delivery roadmap & verification gates |
| [PROGRESS.md](file:///D:/lokoon_iam/PROGRESS.md) | Evidence-based build & test completion tracker |
| [SECURITY.md](file:///D:/lokoon_iam/SECURITY.md) | Security architecture, token policies, & hardening controls |
| [THREAT_MODEL.md](file:///D:/lokoon_iam/THREAT_MODEL.md) | STRIDE threat analysis & mitigations |
| [MIGRATION_GUIDE.md](file:///D:/lokoon_iam/MIGRATION_GUIDE.md) | Places & Events account/auth migration plan |
| [DEPLOYMENT.md](file:///D:/lokoon_iam/DEPLOYMENT.md) | Local Docker Compose & Kubernetes/K3s deployment guide |
| [TEST_REPORT.md](file:///D:/lokoon_iam/TEST_REPORT.md) | Executed unit, integration, & security test results |
| [BENCHMARKS.md](file:///D:/lokoon_iam/BENCHMARKS.md) | JWKS, JWT validation, & gRPC performance targets/results |
| [KNOWN_LIMITATIONS.md](file:///D:/lokoon_iam/KNOWN_LIMITATIONS.md) | Deferred items, environmental constraints, & caveats |
| [CHANGELOG.md](file:///D:/lokoon_iam/CHANGELOG.md) | Chronological release & milestone log |
| [docs/README.md](file:///D:/lokoon_iam/docs/README.md) | Index of ADRs and detailed Mermaid diagrams |
