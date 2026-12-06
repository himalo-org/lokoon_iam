# Event Registration Flow — Lokoon Events + Lokoon IAM

## Authenticated Attendee Event Registration Sequence

```mermaid
sequenceDiagram
    actor Attendee
    participant App as "lokoon-events-web / lokoon-mobile"
    participant KC as "Keycloak 26"
    participant GW as "NGINX API Gateway"
    participant EAPI as "lokoon-events-api\n(Events Adapter + lokoon-auth-sdk)"
    participant US as "user-service (gRPC v1)"
    participant REG as "registration-service"

    Attendee->>App: Open event & click Register
    App->>KC: Ensure valid OIDC access_token (silent refresh if expiring)
    KC-->>App: Access token (sub=keycloak_sub, roles=[user, events.attendee])

    App->>GW: POST /api/events/{event_id}/register\n(Authorization: Bearer access_token)
    GW->>GW: Strip X-User-*, set X-Correlation-ID
    GW->>EAPI: Proxy registration request

    EAPI->>EAPI: Validate JWT locally via JWKS (RS256/ES256, aud=lokoon-events-api)
    EAPI->>US: gRPC GetUser + GetUserVerificationStatus\n(M2M JWT + x-correlation-id)
    US-->>EAPI: global_user_id, legacy_events_user_id, status=active, email_verified=true

    alt User suspended or deleted
        EAPI-->>App: 403 Account suspended
    else User active
        EAPI->>REG: Create registration using mapped user_id + event_id
        REG-->>EAPI: Registration confirmed + ticket reference
        EAPI-->>App: 201 Created (registration receipt)
    end
```
