# Architecture Diagrams — Lokoon IAM

## 1. Platform Component & Database Isolation Topology

```mermaid
flowchart TB
    subgraph Edge["Ingress & Identity Boundary"]
        WEB["Web Apps & Portals\n(Places, Events, Account, Admin)"]
        MOB["Mobile App\n(Flutter PKCE)"]
        NGX["NGINX API Gateway\n(Rate Limit, CORS, Strip X-User-*)"]
        KC["auth-service (Rust)\n(Realm: lokoon, OIDC, JWKS, MFA)"]
    end

    subgraph IAM["Lokoon IAM Core Services"]
        US["user-service\n(FastAPI + gRPC v1)"]
        IAMAPI["iam-management-api\n(FastAPI + RBAC/ABAC)"]
        AUD["audit-service\n(Hash-Chained Log)"]
        NOTIF["notification-service\n(Email / Alert Worker)"]
    end

    subgraph Products["Product Services"]
        PLACES["lokoon-places-api\n(Places + GIS + Rewards)"]
        EVENTS["lokoon-events-api\n(Events + Registrations)"]
    end

    subgraph Storage["Isolated Databases & Brokers"]
        DB_KC[("PostgreSQL: lokoon_auth")]
        DB_US[("PostgreSQL: lokoon_user_service")]
        DB_IAM[("PostgreSQL: lokoon_iam")]
        DB_AUD[("PostgreSQL: lokoon_audit")]
        DB_NOT[("PostgreSQL: lokoon_notifications")]
        REDIS[("Redis 7")]
        RMQ[["RabbitMQ: iam.events"]]
        MAIL["SMTP server"]
    end

    WEB --> NGX
    MOB --> NGX
    WEB -->|"Auth Code + PKCE"| KC
    MOB -->|"Auth Code + PKCE"| KC

    NGX -->|"/api/auth/*"| KC
    NGX -->|"/api/users/*"| US
    NGX -->|"/api/iam/*, /api/admin/*"| IAMAPI
    NGX -->|"/api/places/*"| PLACES
    NGX -->|"/api/events/*"| EVENTS

    KC --- DB_KC
    US --- DB_US
    IAMAPI --- DB_IAM
    AUD --- DB_AUD
    NOTIF --- DB_NOT
    IAMAPI --- REDIS
    NGX --- REDIS

    IAMAPI -->|"Admin REST (Keycloak-compatible)"| KC
    US -->|"Outbox"| RMQ
    IAMAPI -->|"Outbox"| RMQ
    RMQ --> AUD
    RMQ --> NOTIF
    RMQ --> PLACES
    RMQ --> EVENTS
    NOTIF --> MAIL

    PLACES -->|"gRPC + M2M JWT"| US
    EVENTS -->|"gRPC + M2M JWT"| US
    PLACES -->|"JWKS"| KC
    EVENTS -->|"JWKS"| KC
```

## 2. Core Data Domain Boundaries

```mermaid
erDiagram
    KEYCLOAK_IDENTITY ||--|| GLOBAL_USER : "keycloak_sub"
    GLOBAL_USER ||--o{ ACCOUNT_MIGRATION_MAPPING : "maps legacy IDs"
    GLOBAL_USER ||--o{ ORG_MEMBERSHIP : "belongs to"
    ORGANIZATION ||--o{ ORG_MEMBERSHIP : "has members"
    ORG_MEMBERSHIP ||--o{ ORG_ROLE_ASSIGNMENT : "scoped roles"
    GLOBAL_USER ||--o{ AUDIT_EVENT : "actor or target"

    KEYCLOAK_IDENTITY {
        uuid sub PK
        string username
        boolean mfa_enabled
        string federated_providers
    }
    GLOBAL_USER {
        uuid global_user_id PK
        uuid keycloak_sub UK
        string email
        boolean email_verified
        string status
        timestamp consent_accepted_at
    }
    ACCOUNT_MIGRATION_MAPPING {
        uuid id PK
        uuid global_user_id FK
        string source_system
        string legacy_user_id
        string legacy_subject_hash
        boolean verified_link
    }
    ORGANIZATION {
        uuid org_id PK
        string slug UK
        string status
    }
```
