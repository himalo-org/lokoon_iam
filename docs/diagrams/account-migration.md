# Account Migration & Linking Diagrams

## 1. Unified Identity Resolution & Anti-Takeover Linking

```mermaid
flowchart TD
    START["Legacy Account Detected\n(Events UUID or Places usr_ / vis_)"] --> VER{"Is Source Email\nVerified?"}
    VER -->|"No (Unverified)"| ISOLATE["Create Unlinked Pending Record\nRequire Interactive Email OTP / Login Proof\nBEFORE Merging"]
    VER -->|"Yes (Verified)"| LOOKUP{"Verified Account Exists\nin user-service for Email?"}
    LOOKUP -->|"No"| CREATE["Create Global User + Keycloak User\nInsert account_migration_mappings"]
    LOOKUP -->|"Yes"| LINK["Link Legacy ID to Existing global_user_id\nInsert account_migration_mappings\nEmit iam.user.merged"]

    PLACES_VIS["Places Zero-PII Visitor\n(vis_... + HMAC-SHA256 subject_hash)"] --> LOGIN["User Signs In via Keycloak\n(Verified Email / Google / Apple)"]
    LOGIN --> HASH["Compute Legacy HMAC-SHA256(email)\nin places-adapter"]
    HASH --> MATCH{"Matches visitor_identities\nsubject_hash?"}
    MATCH -->|Yes| CLAIM["Claim vis_... -> global_user_id\nPreserve visitor_saves & rewards.players/stamps"]
    MATCH -->|No| NEWP["Provision Fresh Places Traveler Projection"]
```

## 2. Password & Federated Credential Cutover

```mermaid
sequenceDiagram
    actor User
    participant KC as "Keycloak 26"
    participant MIG as "Migration Bridge / SPI"
    participant LEG as "Legacy Hash Store\n(Argon2id)"

    User->>KC: First login (email + password)
    alt Standard Account (Events/Places Argon2id)
        KC->>MIG: Verify legacy Argon2id PHC hash
        MIG->>LEG: argon2.verify(legacy_hash, password)
        LEG-->>MIG: Match
        MIG-->>KC: Store native Keycloak Argon2id credential & clear legacy flag
        KC-->>User: Issue OIDC Tokens (zero password reset required)
    else Social-Only Account (Events google_sub with random hash)
        User->>KC: Sign in via Google Broker (or Reset Password)
        KC->>KC: Match federated google_sub -> global_user_id
        KC-->>User: Issue OIDC Tokens (step-up auth replaces password prompt for deletion)
    end
```
