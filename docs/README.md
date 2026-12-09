# Architecture Documentation Index (`docs/`)

**Building an app on Lokoon IAM?** Start with the [developer guide](developer-guide.md).

This directory contains **Architecture Decision Records (ADRs)** and detailed **Mermaid** technical diagrams for **Lokoon IAM**.

## Architecture Decision Records (ADRs)

| ADR | Title | Status |
| :--- | :--- | :--- |
| [ADR-0001](adr/0001-keycloak-26-identity-provider.md) | Adopt a third-party IdP as Centralized OIDC/OAuth2 Identity Provider | Superseded by ADR-0006 |
| [ADR-0002](adr/0002-hybrid-rbac-abac-authorization.md) | Hybrid RBAC + ABAC Authorization Model Across Platform, Products, & Orgs | Accepted |
| [ADR-0003](adr/0003-central-user-service-and-migration.md) | Decoupled Global User Service & Safe Account Migration Strategy | Accepted |
| [ADR-0004](adr/0004-event-driven-sync-rabbitmq.md) | Transactional Outbox & RabbitMQ Event Synchronization (`iam.events`) | Accepted |
| [ADR-0005](adr/0005-zero-trust-jwt-jwks-and-bff.md) | Zero-Trust Local JWT/JWKS Verification, Header Stripping, & Admin BFF/PKCE | Accepted |
| [ADR-0006](adr/0006-replace-keycloak-with-lokoon-auth-service.md) | Build the in-house auth-service | Accepted, implemented 2026-12-08 |
| [ADR-0007](adr/0007-no-redirect-sign-in-apps-registered-by-admins.md) | Sign-in from the apps' own forms (no redirects), apps registered by admins, social sign-in via popups | Accepted, implemented 2026-12-09 |

## Technical Mermaid Diagrams

| Diagram | Focus |
| :--- | :--- |
| [architecture.md](diagrams/architecture.md) | Ecosystem topology, bounded contexts, & isolated database architecture |
| [authentication.md](diagrams/authentication.md) | OIDC Auth Code + PKCE, Passkey/TOTP MFA, refresh rotation, & M2M client credentials |
| [authorization.md](diagrams/authorization.md) | Platform, Places, Events, & Organization RBAC+ABAC + step-up MFA decision pipeline |
| [event-registration.md](diagrams/event-registration.md) | End-to-end authenticated event registration across Events Gateway, Events API, & User Service gRPC |
| [account-migration.md](diagrams/account-migration.md) | Unified `global_user_id` linking/merging from `lokoon_places` (`usr_`/`vis_`) & `lokoon_events` (`UUID`) |
| [event-synchronization.md](diagrams/event-synchronization.md) | Outbox -> RabbitMQ `iam.events` -> Retry/DLQ -> Idempotent consumer projections |
