# ADR-0005: Zero-Trust Local JWT/JWKS Verification, Header Stripping, & Admin BFF/PKCE

- **Status:** Accepted
- **Date:** 2026-12-06

## Context

In `D:\lokoon_places`, the gateway synchronously calls `iam:resolve_session` on every staff request, creating a central latency bottleneck. In `D:\lokoon_events`, `HS256` symmetric secrets must be shared across every service, broadening blast radius if one service is compromised. Furthermore, edge proxies must prevent header-spoofing (`X-User-*`).

## Decision

1. **Zero-Trust Local Verification:** Every backend service embeds `lokoon-auth-sdk` (`packages/python-auth-sdk`), fetching the IdP's public JWKS keys asynchronously with thread-safe TTL caching and rate-limited unknown-`kid` refresh. Only `RS256` and `ES256` are permitted (`alg=none` and `HS*` rejected). ID tokens are rejected at API boundaries.
2. **Gateway Header Stripping:** NGINX unconditionally strips untrusted client-supplied `X-User-*` and `X-Identity-*` headers while injecting `X-Correlation-ID`.
3. **Service-to-Service Auth:** Internal gRPC calls carry M2M `client_credentials` JWTs or validated user tokens via `lokoon-auth-sdk` gRPC interceptors.
4. **Admin Portal Security:** `lokoon-admin-web` enforces mandatory MFA at auth-service and uses confidential BFF or strict PKCE with short `300s` access tokens and step-up MFA checks.

## Consequences

- **Positive:** Sub-millisecond local token verification on cache hit; compromise of a product service cannot forge tokens for other services (only auth-service holds private signing keys).
- **Negative:** Revoked sessions remain valid for up to the short access-token TTL unless critical endpoints also check revocation state in Redis/auth-service introspection.
