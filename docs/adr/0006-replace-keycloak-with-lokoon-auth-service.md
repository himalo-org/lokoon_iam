# ADR 0006 — Replace Keycloak with an in-house auth-service

- Status: Accepted and implemented (2026-12-08, owner decision: "we are not using keycloak"); Keycloak removed
- Supersedes: ADR 0001 (Keycloak 26 as identity provider)

## Decision

Build `services/auth-service` in **Rust** (owner decision 2026-12-08) as the single OIDC/OAuth2
token authority:

- Axum 0.8 + Tokio (HTTP), sqlx 0.8 (PostgreSQL, embedded migrations under an advisory lock),
  jsonwebtoken + rsa (RS256/JWKS), argon2 (Argon2id PHC hashes, so Keycloak hashes import as-is),
  minijinja (auto-escaped login pages), AES-256-GCM for signing keys at rest.
- `conformance/` is a black-box pytest suite run against the live binary. It pins the contract
  (including validating tokens with `lokoon-auth-sdk`) independently of the implementation language.

**Compatibility contract** — so the SDKs, admin console, account portal, user-service and the
Places/Events adapters keep working without changes:

- Issuer stays `{PUBLIC_URL}/realms/lokoon`; endpoints stay at Keycloak's paths
  (`/realms/lokoon/.well-known/openid-configuration`, `/protocol/openid-connect/{auth,token,certs,userinfo,logout,revoke}`).
- Access tokens keep the same claims: `sub, iss, aud, azp, typ=Bearer, scope, sid, auth_time,
  acr, amr, realm_access.roles, resource_access.<client>.roles, preferred_username, email,
  email_verified, name, given_name, family_name, global_user_id, org_id, org_roles`.
- RS256 signatures, keys published via JWKS.

Clients, scopes and roles are defined in code (`src/catalog.rs`) and upserted on every start,
with redirect/origin/logout URLs read from env. This replaces the realm JSON import plus
`keycloak_patch_existing_realm.py`, the main source of earlier drift and `redirect_uri` bugs.

## Phases

1. **Core OIDC** — discovery, JWKS, auth code + PKCE (S256 only), refresh rotation with reuse
   detection, client_credentials, userinfo, end-session, revoke, password login and registration,
   Argon2id, password policy, brute-force lockout, SSO session cookie.
2. **MFA and email** — TOTP, recovery codes, mandatory MFA for admin roles (`amr`/`acr`), step-up,
   email verification and password reset over SMTP.
3. **Admin and account APIs** — replace the Keycloak Admin REST client in iam-management-api and
   the Keycloak Account API used by the account portal.
4. **Passkeys and social login** — WebAuthn, Google/Microsoft/Apple/GitHub.
5. **Cut-over** — import users from Keycloak (its Argon2/PBKDF2 hashes verify as-is), switch
   Compose/K8s/gateway/docs, delete Keycloak and the `KC_*` names.

All five phases are done (2026-12-08). Beyond the list above: multi-realm isolation (Admin REST
`POST /admin/realms`, master-realm `lokoon-platform-admin` client for cross-realm work), email
magic links (REQ-GAP-08), forced execute-actions emails, a generic OIDC broker, and the
`import-keycloak` subcommand.

## Cut-over (done 2026-12-08)

1. `lokoon-auth-service import-keycloak <keycloak-db-url> lokoon` copied users with their ids,
   password hashes (Argon2 as-is, PBKDF2 converted to PHC and rehashed to Argon2id on first
   login), OTP secrets, roles, attributes, required actions and IdP links. WebAuthn credentials
   can't be carried over (different RP state), so those users get a "register passkey" action.
   Verified on a copy of the live Keycloak DB: imported password logs in, wrong one refused, hash
   upgraded on login.
2. Compose: `keycloak` and `keycloak-config` removed; `auth-service` is core (no profile); every
   service points its issuer/JWKS at `http://auth-service:8005`. Gateway serves `/realms/*` and
   `/resources/*` unprefixed plus the `/api/auth/*` alias; `/admin/realms` stays internal.
3. K8s: `keycloak.yaml` → `auth-service.yaml` (2 replicas, HPA, PDB, restricted PSS, read-only FS),
   `keycloak-secrets` → `auth-service-secrets`, ingress `AUTH_HOST` → auth-service.
4. Deleted `infrastructure/keycloak/` and `scripts/keycloak_patch_existing_realm.py`.
5. `KC_*` env names and `keycloak_*` identifiers in app code/DB/proto were **kept**: they name
   the Keycloak-compatible contract, and renaming them means schema/proto migrations with no
   behaviour change. Rename opportunistically.

## Consequences

- We own a security-critical component: every phase ships with tests for its threat cases
  (redirect URI matching, PKCE, code replay, refresh-token reuse, lockout, CSRF, login CSRF,
  forged WebAuthn assertions, forged broker callbacks, action-token reuse). Conformance suite:
  `services/auth-service/conformance` (42 tests, runs in CI with Postgres + mailpit).
- The old Keycloak database is left in existing Postgres volumes (not created on fresh ones);
  drop it once the import is confirmed in each environment.
