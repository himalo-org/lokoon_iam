# Migration Guide — Consolidating Lokoon Places & Lokoon Events into Lokoon IAM

This guide defines the zero-downtime, zero-data-loss migration strategy from the legacy identity implementations in **Lokoon Events** (`D:\lokoon_events`) and **Lokoon Places** (`D:\lokoon_places`) into **Lokoon IAM** (`D:\lokoon_iam`).

---

## 1. Legacy Identity Inventory & Key Differences

| Aspect | `D:\lokoon_events` | `D:\lokoon_places` | Target (`D:\lokoon_iam`) |
| :--- | :--- | :--- | :--- |
| **User IDs** | Native `UUID` PKs (`users.id`); bare `UUID` FKs in `events`, `registrations`, `media` | `text` UUIDv7 PKs (`usr_...` staff, `vis_...` visitors, `plc_...` places); bare `text` actor refs | Unified `global_user_id` (`UUID`) + auth-service `sub` mapped via `account_migration_mappings` |
| **Account Realms** | Single `users` table (`ATTENDEE`, `ORGANIZER`, `ADMIN` + `staff_role`) | Split Staff (`records` kind=`user`) vs Zero-PII Visitor (`visitors`, `visitor_identities` with HMAC-SHA256 email hash) | Unified auth-service realm `lokoon` + `user-service` directory |
| **Password Hashes** | Argon2id (`argon2-cffi`); Google-only accounts have random unrecoverable `password_hash` | Argon2id (`argon2-cffi`) for staff; OTP + Google/Apple RS256 for visitors (no password) | Argon2id imported via auth-service User Storage/first-login migration; passwordless/reset fallback for social-only accounts |
| **MFA / Passkeys** | Email 6-digit OTP only | Staff: mandatory TOTP (Fernet `totp.key`) + WebAuthn (`webauthn==3.0.1`, mandatory for `super_admin`) | auth-service native TOTP + WebAuthn/Passkeys; mandatory MFA for admin roles |
| **Tokens** | Symmetric HS256 (`iss="around-user-service"`, `aud="around-api"`) + internal HS256 (`around-internal`) | Staff: opaque 32B SHA-256 session tokens + Ed25519 internal JWT (`iss="https://iam.lokoon.internal"`); Visitor: opaque session | Asymmetric RS256/ES256 OIDC JWTs via auth-service JWKS + `lokoon-auth-sdk` |
| **Orgs & Teams** | No `organizations` table (`organizer_profiles.user_id` 1:1); per-event `events.team_members` (`MANAGER`, `FINANCE`, `CHECKIN`) | `records` kind=`organisation` + `org_admin`, `steward_editor`, `steward_verifier` | First-class Organizations + `organization.*` roles + product roles (`events.*`, `places.*`) |
| **Data to Preserve** | `events`, `registrations`, `payments`, `media`, `organizer_profiles`, social/journeys/chat | `places`, `visitor_saves` (max 100), `rewards.players`, `rewards.stamps`, `audit_entries` | **100% preserved** in domain DBs; linked via `account_migration_mappings` |

---

## 2. Unified Identity Mapping (`account_migration_mappings`)

To preserve all existing foreign keys (`events`, `registrations`, `payments`, `places`, `visitor_saves`, `rewards.players`/`stamps`) without rewriting historical domain tables on day one, `user-service` maintains an authoritative `account_migration_mappings` table:

| Column | Type | Purpose |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | Mapping row ID |
| `global_user_id` | `UUID` (FK -> `users.id`) | Authoritative Lokoon IAM user UUID |
| `idp_sub` | `UUID` (indexed) | auth-service subject UUID |
| `source_system` | `ENUM('lokoon_events', 'lokoon_places_staff', 'lokoon_places_visitor')` | Legacy origin |
| `legacy_user_id` | `TEXT` | Events `UUID` string or Places `usr_...` / `vis_...` ID |
| `legacy_subject_hash` | `TEXT` (nullable) | Places Visitor HMAC-SHA256 lookup hash for claim matching |
| `verified_link` | `BOOLEAN` | True only when cryptographic/verified proof established |
| `migrated_at` | `TIMESTAMPTZ` | Audit timestamp |

### Anti-Takeover Linking Rules (CRITICAL)

> [!CAUTION]
> **NEVER auto-merge two accounts solely because their email strings match.** An attacker could register an unverified email in one product to hijack a verified account in the other.

1. **Verified Email Required:** Auto-linking across `lokoon_events` and `lokoon_places` occurs **only** when **both** source records have verified email ownership (`email_verified_at IS NOT NULL` in Events, verified email in Places Staff, or verified email OTP / Google `email_verified=True` / Apple claim in Places Visitor).
2. **Unverified Conflicts:** If an email matches an existing verified account while the incoming record is unverified, create a separate pending/isolated record or require the user to verify ownership via OTP/login challenge before linking (`iam.user.merged` emitted only after explicit proof).
3. **Places Zero-PII Visitor Matching:** Because `lokoon_places` visitors store only an HMAC-SHA256 `subject_hash` (not plaintext email), linking happens either:
   - During **first login** into auth-service/Places adapter (computing the legacy `subject_hash` from the verified auth-service email using the retired HMAC key to claim `vis_...`, `visitor_saves`, and `rewards.players`/`stamps`), or
   - Via an authenticated "Link Legacy Places Visitor" flow using verified email OTP / social `sub`.

---

## 3. Role Mapping Matrix

### Lokoon Events -> Lokoon IAM
| Legacy Events Role / Staff Role | Target Realm Role | Target Client / Org Role |
| :--- | :--- | :--- |
| `users.role = ATTENDEE` | `user` | `events.attendee` |
| `users.role = ORGANIZER` | `user` | `events.organizer` (+ `organization.owner` for migrated 1:1 organizer org) |
| `users.role = ADMIN` | `super_admin` or `platform_admin` | `events.admin` (mandatory MFA) |
| `staff_role = MANAGER` | — | `events.manager` |
| `staff_role = MODERATOR` | — | `events.moderator` |
| `staff_role = SUPPORT` | `support_admin` (if cross-product) | `events.support` |
| `staff_role = MARKETING` | — | `events.manager` / scoped marketing permissions |
| `events.team_members (MANAGER/FINANCE/CHECKIN)` | — | `events.manager` / `events.finance` / `events.checkin_staff` (org/event scoped) |

### Lokoon Places -> Lokoon IAM
| Legacy Places Role | Target Realm Role | Target Client / Org Role |
| :--- | :--- | :--- |
| `super_admin` | `super_admin` | `places.admin` (mandatory WebAuthn/MFA) |
| `lokoon_admin` | `iam_admin` / `platform_admin` | `places.admin` |
| `lokoon_editor` | — | `places.editor` |
| `lokoon_viewer` | — | `places.traveler` / read scope |
| `auditor` | `auditor` | — |
| `org_admin` | — | `organization.admin` |
| `steward_editor` | — | `places.editor` (org-scoped) |
| `steward_verifier` | — | `places.moderator` (org-scoped) |
| `contributor` | — | `places.contributor` |
| `visitor` (Visitor realm) | `user` | `places.traveler` |
| `api_client` | — | Confidential client service account |

---

## 4. Argon2id Password & Credential Migration Strategy

1. **auth-service Password Migration (Zero-Reset for Standard Accounts):**
   - **Option A (Preferred — Custom auth-service User Storage / Credential Importer or Just-In-Time Verification Bridge):** During the transition window, on first login in auth-service for an imported account without a native IDP credential, a custom authenticator / migration endpoint verifies the submitted password against the legacy Argon2id hash (`argon2-cffi`), writes the native auth-service Argon2id credential, and clears the legacy migration flag.
   - **Option B (Direct Hash Import):** Export Argon2id PHC strings (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`) directly into the IdP's `credential` representation (requires matching auth-service Argon2 password provider configuration).
2. **Social-Only Accounts (Events `google_sub` with random `password_hash`, Places Visitors):**
   - Do **not** migrate the unusable random `password_hash`.
   - Migrate federated `google_sub` / Apple `sub` into auth-service federated identity links (`federated-identity`).
   - Fix the legacy Events account-deletion blocker: passwordless/social-only users confirm sensitive actions (like deletion) via **fresh OIDC step-up / re-authentication** (`auth_time <= 300s`) instead of an unknown password.
3. **Places Staff TOTP & WebAuthn Passkeys:**
   - Because Places encrypts TOTP seeds with Fernet (`totp.key`) and binds WebAuthn credentials to the Places RP ID, staff re-enroll TOTP/Passkeys in auth-service during guided cutover (or import decrypted TOTP seeds over an isolated migration channel if RP/issuer compatibility holds; WebAuthn RP ID changes require fresh passkey registration on the new RP ID).

---

## 5. Phased Rollout & Rollback

1. **Phase A (Shadow & Dual-Verify):** Deploy `lokoon_iam` + adapters (`places-adapter`, `events-adapter`). Run idempotent dry-run migration script; populate `account_migration_mappings` without disrupting legacy logins.
2. **Phase B (Canary / Dual-Issuer Verification):** Gateways/adapters accept **both** auth-service RS256/ES256 JWKS tokens (primary) and legacy tokens (time-boxed transition window with deprecation telemetry).
3. **Phase C (Web & Mobile Cutover):** Switch `lokoon-places-web`, `lokoon-events-web`, `lokoon-mobile` (`lokoon_events_mobile` Flutter), and `web/admin` to auth-service Authorization Code + PKCE.
4. **Phase D (Legacy Token Sunset):** Disable legacy HS256/Ed25519 user-token issuance (`around-user-service`, Places `services/iam` login); retain `account_migration_mappings` read path for historical FKs (`events`, `registrations`, `payments`, `visitor_saves`, `rewards.*`, `places`).
5. **Rollback Plan:** During Phases A–C, disabling the feature flag `LOKOON_IAM_PRIMARY=false` reverts gateway token issuance to legacy endpoints while keeping domain DB records untouched.
