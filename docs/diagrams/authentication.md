# Authentication Diagrams — Lokoon IAM

## 1. Web & Mobile Authorization Code + PKCE Flow

```mermaid
sequenceDiagram
    actor User
    participant App as "Web / Flutter Mobile\n(@himalo-org/auth-sdk)"
    participant IDP as "auth-service (Rust)\n(Realm: lokoon)"
    participant GW as "NGINX Gateway"
    participant API as "Product / IAM API\n(lokoon-auth-sdk)"

    User->>App: Click Sign In
    App->>App: Generate code_verifier + S256 code_challenge + state + nonce
    App->>IDP: GET /realms/lokoon/protocol/openid-connect/auth\n(code_challenge, S256, redirect_uri)
    IDP-->>User: Render login (+ WebAuthn Passkey / TOTP if required)
    User->>IDP: Submit credentials (+ MFA)
    IDP-->>App: 302 Redirect with authorization_code + state
    App->>App: Verify state matches
    App->>IDP: POST /token (code + code_verifier, no client_secret for public)
    IDP-->>App: access_token (RS256, 300-900s), id_token, rotating refresh_token

    App->>GW: API request (Authorization: Bearer access_token)
    GW->>GW: Strip X-User-* / X-Identity-* headers, attach X-Correlation-ID
    GW->>API: Forward request + Bearer token
    API->>IDP: Fetch JWKS (cached, refresh on unknown kid)
    API->>API: Verify RS256/ES256, iss, aud, exp, nbf, typ!=ID
    API-->>App: 200 JSON response
```

## 2. Admin Step-Up MFA & Privileged Action Flow

```mermaid
sequenceDiagram
    actor Admin
    participant Portal as "lokoon-admin-web"
    participant IDP as "auth-service"
    participant IAM as "iam-management-api"

    Admin->>Portal: Trigger privileged op (assign super_admin / rotate secret)
    Portal->>IAM: POST /api/iam/roles/assign (Bearer token)
    IAM->>IAM: Inspect auth_time / mfa_at in verified JWT
    alt auth_time older than 300s
        IAM-->>Portal: 403 Forbidden (code: mfa_required)
        Portal->>IDP: Re-authenticate with max_age=0 & acr_values=mfa
        IDP-->>Admin: Challenge WebAuthn Passkey / TOTP
        Admin->>IDP: Complete MFA verification
        IDP-->>Portal: Fresh access_token (updated auth_time)
        Portal->>IAM: Retry POST /api/iam/roles/assign
    end
    IAM->>IAM: Execute mutation + write Outbox + Audit
    IAM-->>Portal: 200 OK
```

## 3. Service-to-Service (M2M) gRPC Authentication

```mermaid
sequenceDiagram
    participant Caller as "Events / Places API"
    participant IDP as "auth-service"
    participant US as "user-service (gRPC v1)"

    Caller->>IDP: POST /token (grant_type=client_credentials, client_id, client_secret)
    IDP-->>Caller: M2M access_token (aud=lokoon-user-service)
    Caller->>US: gRPC GetUser(global_user_id)\nmetadata: authorization=Bearer m2m_token, x-correlation-id
    US->>US: gRPC Server Auth Interceptor validates JWT via JWKS + aud
    US-->>Caller: UserProfile response (no password hashes or secrets)
```
