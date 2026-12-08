# ADR-0001: Adopt Keycloak 26 as Centralized OIDC/OAuth2 Identity Provider

- **Status:** Superseded by [ADR-0006](0006-replace-keycloak-with-lokoon-auth-service.md) (2026-12-08)
- **Date:** 2026-12-06

## Context

`D:\lokoon_events` (`user-service`) uses custom symmetric HS256 JWTs (`iss="around-user-service"`), email OTP codes, and direct Google ID token verification without MFA/WebAuthn or SSO. `D:\lokoon_places` (`services/iam`) uses a custom JSONB/RLS IAM store with opaque SHA-256 session tokens, Fernet-encrypted TOTP secrets, WebAuthn (`webauthn==3.0.1`), and Ed25519 internal JWTs, split across separate Staff and Zero-PII Visitor realms. Neither system supports cross-product SSO, standard OIDC discovery/JWKS, or onboarding future verticals (Hotels, Transportation, Marketplace) cleanly.

## Decision

Adopt **Keycloak 26** (`quay.io/keycloak/keycloak:26.8.2`, realm `lokoon`) as the single OIDC/OAuth2 identity provider and credential authority for all Lokoon web, mobile, and backend clients.

### Key Configuration Choices
- Asymmetric token signing (`RS256`/`ES256`) exposed via standard JWKS endpoint.
- Mandatory Authorization Code + PKCE (`S256`) for all public clients (`lokoon-places-web`, `lokoon-events-web`, `lokoon-mobile`, `lokoon-account-portal`); implicit and password grants disabled.
- Short-lived access tokens (`300s`–`900s`), rotating single-use refresh tokens, brute-force lockout, TOTP + WebAuthn/Passkeys, and mandatory MFA required action for all admin realm roles.
- Social IdP brokering (Google, Microsoft, Apple, GitHub) pre-wired as disabled stubs until secrets are configured.

## Consequences

- **Positive:** Eliminates custom crypto/token-issuance code across product backends; unlocks cross-product SSO, standard mobile PKCE, WebAuthn, and JWKS rotation.
- **Negative:** Requires running and backing up Keycloak + its isolated PostgreSQL DB (`keycloak`), and managing realm configuration as code (`infrastructure/keycloak/`).
