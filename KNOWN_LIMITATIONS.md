# Known Limitations & Deferred Items — Lokoon IAM

This document tracks architectural constraints, legacy migration caveats, and deferred features with explicit justifications.

---

## 1. Legacy Migration & Ecosystem Constraints

| ID | Limitation / Constraint | Impact | Mitigation / Plan | Status |
| :--- | :--- | :--- | :--- | :--- |
| `KL-01` | **Places Visitor Zero-PII Model:** `lokoon_places` visitors store only HMAC-SHA256 `subject_hash` values (no plaintext emails) | Cannot pre-populate email addresses in Keycloak/User Service via offline batch SQL for unlinked visitors | Claim-on-login or verified-OTP visitor linking using `account_migration_mappings` + legacy `subject_hash` matching | `Planned (Phase 6)` |
| `KL-02` | **Events Social-Only Accounts:** `lokoon_events` `google_sub` users have a random unrecoverable `password_hash` | Legacy password-confirmed account deletion fails for Google-only users | Do not migrate random hashes; migrate federated `google_sub` link and use fresh OIDC step-up (`auth_time <= 300s`) for deletion/sensitive ops | `Planned (Phase 6)` |
| `KL-03` | **Places WebAuthn RP ID Binding:** Existing `super_admin` passkeys in `lokoon_places` are cryptographically bound to Places' WebAuthn Relying Party ID | Passkeys cannot be silently transferred across different RP IDs | Guided re-enrollment of WebAuthn passkeys in Keycloak `lokoon-account-portal` / `admin-portal` during cutover | `Inherent WebAuthn spec constraint` |
| `KL-04` | **Events `user-service` Social Domain Coupling:** `D:\lokoon_events` `users` schema includes `friends`, `journeys`, `chat`, and `organizer_profiles` | Out of scope for centralized IAM; moving social features into `lokoon_iam` violates bounded contexts | `lokoon_iam` owns global identity/auth/org roles; `friends`/`journeys`/`chat` remain in `lokoon_events` keyed by `global_user_id` via `account_migration_mappings` | `Intentional boundary` |
| `KL-05` | **Localhost Port Coexistence:** `lokoon_places` occupies ports `3000`, `8443`, `8025` and `lokoon_events` occupies `8000`, `50051–50054` | Default ports would collide during side-by-side local development | `lokoon_iam` uses dedicated non-conflicting host ports parameterized in `.env.example` | `Addressed in Phase 1` |

---

## 2. Social Identity Providers (Default Disabled)

- Google, Microsoft, Apple, and GitHub OIDC/OAuth brokers are provisioned as **disabled stubs** in Keycloak realm `lokoon` until real client IDs/secrets are supplied in environment configuration.

---

## 3. Deferred Items

_None explicitly deferred yet; items deferred during implementation will be logged here with rationale._
