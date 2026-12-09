# Known Limitations & Deferred Items — Lokoon IAM

This document tracks architectural constraints, legacy migration caveats, and deferred features with explicit justifications.

---

## 1. Legacy Migration & Ecosystem Constraints

| ID | Limitation / Constraint | Impact | Mitigation / Plan | Status |
| :--- | :--- | :--- | :--- | :--- |
| `KL-01` | **Places Visitor Zero-PII Model:** `lokoon_places` visitors store only HMAC-SHA256 `subject_hash` values (no plaintext emails) | Cannot pre-populate email addresses in auth-service/User Service via offline batch SQL for unlinked visitors | Claim-on-login or verified-OTP visitor linking using `account_migration_mappings` + legacy `subject_hash` matching | `Planned (Phase 6)` |
| `KL-02` | **Events Social-Only Accounts:** `lokoon_events` `google_sub` users have a random unrecoverable `password_hash` | Legacy password-confirmed account deletion fails for Google-only users | Do not migrate random hashes; migrate federated `google_sub` link and use fresh OIDC step-up (`auth_time <= 300s`) for deletion/sensitive ops | `Planned (Phase 6)` |
| `KL-03` | **Places WebAuthn RP ID Binding:** Existing `super_admin` passkeys in `lokoon_places` are cryptographically bound to Places' WebAuthn Relying Party ID | Passkeys cannot be silently transferred across different RP IDs | Guided re-enrollment of WebAuthn passkeys in auth-service `lokoon-account-portal` / `admin-portal` during cutover | `Inherent WebAuthn spec constraint` |
| `KL-04` | **Events `user-service` Social Domain Coupling:** `D:\lokoon_events` `users` schema includes `friends`, `journeys`, `chat`, and `organizer_profiles` | Out of scope for centralized IAM; moving social features into `lokoon_iam` violates bounded contexts | `lokoon_iam` owns global identity/auth/org roles; `friends`/`journeys`/`chat` remain in `lokoon_events` keyed by `global_user_id` via `account_migration_mappings` | `Intentional boundary` |
| `KL-05` | **Localhost Port Coexistence:** `lokoon_places` occupies ports `3000`, `8443`, `8025` and `lokoon_events` occupies `8000`, `50051–50054` | Default ports would collide during side-by-side local development | `lokoon_iam` uses dedicated non-conflicting host ports parameterized in `.env.example` | `Addressed in Phase 1` |

---

## 2. No redirect sign-in; social sign-in through popups

- Every app signs in from its own form (ADR 0007): no "Sign in with Lokoon" for third-party sites. Google, Apple, Microsoft and GitHub sign-in work through the provider's popup or native sheet; they are tested against fake providers only until real client ids are configured. GitHub's popup redirects inside itself to the app's callback page. Passkeys work only for apps on `WEBAUTHN_RP_ID`'s domain whose origins are in `WEBAUTHN_ORIGINS`; native apps also need the domain-association files.

---

## 3. Phone numbers and SMS

- The texted second factor works in apps' own sign-in forms (token endpoint) only, not on the hosted sign-in pages.
  Every first-party app signs in with its own form; add it to the hosted pages if a third-party app needs it.
- Per-number and per-IP request limits are kept in each replica's memory (the effective limit is N x replicas).
  Daily/monthly provider limits and the sign-up cap are counted in Postgres and are exact across replicas.
- Delivery is fire-and-forget after the provider accepts the message: no delivery receipts.
- Accounts without a password confirm sign-in method changes with a sign-in from the last 5 minutes.

---

## 4. Deferred Items

_None explicitly deferred yet; items deferred during implementation will be logged here with rationale._
