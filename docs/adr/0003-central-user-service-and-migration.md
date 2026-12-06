# ADR-0003: Decoupled Global User Service & Safe Account Migration Strategy

- **Status:** Accepted
- **Date:** 2026-12-06

## Context

In `D:\lokoon_events`, `user-service` conflates core identity with domain social tables (`friends`, `journeys`, `chat`, `organizer_profiles`) and uses native `UUID` primary keys. In `D:\lokoon_places`, `services/iam` uses `text` UUIDv7 IDs (`usr_...`, `vis_...`) and a Zero-PII Visitor model storing only HMAC-SHA256 email `subject_hash` values. Meanwhile, product tables (`events`, `registrations`, `payments`, `places`, `visitor_saves`, `rewards.players`/`stamps`) contain bare actor ID references.

## Decision

1. Create a dedicated **`services/user-service`** owning only domain-neutral global identity (`global_user_id` UUID, `keycloak_sub`, profile, preferences, verification, lifecycle status, consent, and `account_migration_mappings`).
2. Expose versioned gRPC (`lokoon.iam.user.v1.UserService`) and REST endpoints; **never** store or return password hashes, TOTP seeds, or recovery codes.
3. Preserve all legacy product tables untouched during migration by resolving legacy IDs (`UUID` or `usr_...`/`vis_...`) through `account_migration_mappings`.
4. **Anti-Takeover Linking Policy:** Never auto-merge accounts solely on unverified matching emails. Auto-linking requires verified email ownership on both sides; unverified matches require interactive OTP/login verification. Places Zero-PII visitors link on first authenticated login or verified OTP claim via legacy `subject_hash`.

## Consequences

- **Positive:** Zero destructive rewrites of `events`, `registrations`, `payments`, `visitor_saves`, `rewards.*`, or `places`; clean domain boundaries for future verticals.
- **Negative:** Product adapters maintain a lookup/mapping step (`legacy_user_id <-> global_user_id`) during the transition period.
