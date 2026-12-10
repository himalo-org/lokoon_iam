# Security Architecture & Policy — Lokoon IAM

## 1. Security Objectives

Lokoon IAM enforces defense-in-depth across identity issuance, API boundaries, internal service communication, data storage, and operational administration.

---

## 2. Authentication & Session Controls

1. **Standards Compliance:** OAuth 2.1 / OpenID Connect 1.0 via **auth-service** (Rust, ADR 0006; realm `lokoon`).
2. **PKCE Enforcement:** All public clients (`lokoon-places-web`, `lokoon-events-web`, `lokoon-mobile`, `lokoon-account-portal`) MUST use Authorization Code flow with **PKCE (`S256`)**. Implicit (`response_type=token`) and Resource Owner Password Credentials (`grant_type=password`) flows are **disabled** for user-facing clients.
3. **Strict Redirect URIs:** Exact allowlisted redirect URIs only; wildcard (`*`) redirect URIs and open-redirect query parameters are prohibited.
4. **Password Policy:**
   - Length 6 to 32 characters (`PASSWORD_MIN_LENGTH` sets the minimum), breached-password screening (k-anonymity SHA-1 prefix range check, never sending full password or hash), Argon2id password hashing.
   - Brute-force protection enabled in auth-service (progressive backoff and temporary lockout after repeated failures).
5. **Multi-Factor Authentication (MFA) & Passkeys:**
   - WebAuthn / FIDO2 Passkeys (with user verification required and cloned authenticator counter checks) and RFC 6238 TOTP supported.
   - **Mandatory MFA:** All administrative realm roles (`super_admin`, `platform_admin`, `security_admin`, `iam_admin`, `support_admin`, `auditor`) require MFA enrollment and verification on login.
   - **Step-Up Authentication:** Sensitive mutations (role elevation, client secret rotation, account merge/deletion, audit export) require recent authentication (`auth_time` / `mfa_at` <= 300 seconds).
6. **Session & Token Lifetimes:**
   - Access tokens: short-lived (`300s`–`900s`, default `300s` for admin / `600s` standard).
   - Refresh tokens: single-use rotation enabled; token reuse triggers immediate revocation of the entire session family.
   - Idle timeout (`1800s`) and max session lifespan (`43200s` / `86400s` per client profile) enforced in auth-service.

---

## 3. JWT & JWKS Verification Policy

All backend services MUST validate Bearer tokens using `lokoon-auth-sdk` (never trusting unverified tokens or gateway-supplied identity headers without cryptographic verification):

- **Algorithm Allowlist:** `RS256` and `ES256` only. `alg=none`, `HS256`, and unexpected symmetric algorithms MUST be rejected unconditionally to prevent algorithm-confusion attacks.
- **Key Rotation & JWKS:** Fetch public keys from auth-service's HTTPS/internal JWKS endpoint; cache with TTL + unknown-`kid` rate-limited refresh to support zero-downtime key rotation.
- **Mandatory Claim Checks:**
  - `iss`: Must exactly match the configured trusted `lokoon` realm issuer URL.
  - `aud` / `azp`: Must contain the target API audience (e.g., `lokoon-places-api`, `lokoon-events-api`, `lokoon-iam-management-api`, `lokoon-user-service`).
  - `exp` and `nbf`: Validated with bounded clock skew (`<= 30s`).
  - **Token Type Enforcement:** ID tokens (`typ: ID` or lacking API access indicators / audience) MUST be rejected if presented as API access tokens.

---

## 4. Edge & Network Zero-Trust Controls

1. **Header Sanitization at NGINX Gateway:**
   - NGINX MUST unconditionally strip/overwrite client-supplied `X-User-Id`, `X-User-Roles`, `X-Identity-*`, `X-Forwarded-User`, and similar identity headers on ingress.
   - NGINX assigns/propagates `X-Correlation-ID` / `X-Request-ID`.
2. **Rate Limiting & Payload Bounds:**
   - Per-IP and per-endpoint rate limits on `/api/auth/*`, password reset, verification codes, and token endpoints.
   - Strict `client_max_body_size` limits to mitigate DoS.
3. **Security Headers & CORS:**
   - Explicit CORS origin allowlists (no `*` with `Access-Control-Allow-Credentials: true`).
   - `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, and strict CSP on web portals.
4. **Transport Security:**
   - TLS termination at NGINX / Ingress (`cert-manager` in K3s); internal mTLS / signed M2M JWTs for gRPC service-to-service communication.

---

## 5. Data Protection & Least Privilege

1. **Database Isolation:** Every service uses its own PostgreSQL database and dedicated role without superuser privileges or cross-DB grants.
2. **Secret Hygiene:**
   - Never commit `.env`, private keys, client secrets, or database passwords.
   - Never log Authorization headers, Bearer tokens, refresh tokens, TOTP seeds, or recovery codes.
   - Protobuf (`user_service.proto`) and RabbitMQ (`iam.events`) contracts MUST NOT carry password hashes, MFA secrets, or raw credentials.
3. **Immutable Audit Trail:** `services/audit-service` records security-sensitive events in an append-only table protected by PostgreSQL `BEFORE UPDATE OR DELETE` triggers and SHA-256 hash chaining (`previous_hash` -> `payload_hash`).

---

## 6. Vulnerability & Incident Handling

- Security alerts (`iam.security.alert`) are emitted on refresh-token reuse detection, repeated brute-force lockouts, cloned WebAuthn counter anomalies, and privileged role changes.
- Emergency revocation: Revoking a user session or service account publishes `iam.session.revoked` / `iam.service_account.revoked` and terminates auth-service sessions immediately.
