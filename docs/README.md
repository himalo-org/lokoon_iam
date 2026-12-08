# Architecture Documentation Index (`docs/`)

This directory contains **Architecture Decision Records (ADRs)** and detailed **Mermaid** technical diagrams for **Lokoon IAM**.

## Architecture Decision Records (ADRs)

| ADR | Title | Status |
| :--- | :--- | :--- |
| [ADR-0001](file:///D:/lokoon_iam/docs/adr/0001-keycloak-26-identity-provider.md) | Adopt Keycloak 26 as Centralized OIDC/OAuth2 Identity Provider | Superseded by ADR-0006 |
| [ADR-0002](file:///D:/lokoon_iam/docs/adr/0002-hybrid-rbac-abac-authorization.md) | Hybrid RBAC + ABAC Authorization Model Across Platform, Products, & Orgs | Accepted |
| [ADR-0003](file:///D:/lokoon_iam/docs/adr/0003-central-user-service-and-migration.md) | Decoupled Global User Service & Safe Account Migration Strategy | Accepted |
| [ADR-0004](file:///D:/lokoon_iam/docs/adr/0004-event-driven-sync-rabbitmq.md) | Transactional Outbox & RabbitMQ Event Synchronization (`iam.events`) | Accepted |
| [ADR-0005](file:///D:/lokoon_iam/docs/adr/0005-zero-trust-jwt-jwks-and-bff.md) | Zero-Trust Local JWT/JWKS Verification, Header Stripping, & Admin BFF/PKCE | Accepted |
| [ADR-0006](file:///D:/lokoon_iam/docs/adr/0006-replace-keycloak-with-lokoon-auth-service.md) | Replace Keycloak with in-house auth-service | Accepted, implemented 2026-12-08 |

## Technical Mermaid Diagrams

| Diagram | Focus |
| :--- | :--- |
| [architecture.md](file:///D:/lokoon_iam/docs/diagrams/architecture.md) | Ecosystem topology, bounded contexts, & isolated database architecture |
| [authentication.md](file:///D:/lokoon_iam/docs/diagrams/authentication.md) | OIDC Auth Code + PKCE, Passkey/TOTP MFA, refresh rotation, & M2M client credentials |
| [authorization.md](file:///D:/lokoon_iam/docs/diagrams/authorization.md) | Platform, Places, Events, & Organization RBAC+ABAC + step-up MFA decision pipeline |
| [event-registration.md](file:///D:/lokoon_iam/docs/diagrams/event-registration.md) | End-to-end authenticated event registration across Events Gateway, Events API, & User Service gRPC |
| [account-migration.md](file:///D:/lokoon_iam/docs/diagrams/account-migration.md) | Unified `global_user_id` linking/merging from `lokoon_places` (`usr_`/`vis_`) & `lokoon_events` (`UUID`) |
| [event-synchronization.md](file:///D:/lokoon_iam/docs/diagrams/event-synchronization.md) | Outbox -> RabbitMQ `iam.events` -> Retry/DLQ -> Idempotent consumer projections |
