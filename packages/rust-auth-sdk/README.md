# lokoon-auth (Rust)

Validate Lokoon IAM access tokens and fetch service-to-service tokens. Same rules as the Python
(`lokoon-auth-sdk`) and TypeScript (`@himalo-org/auth-sdk`) SDKs.

```toml
lokoon-auth = { git = "https://github.com/himalo-org/lokoon_iam", tag = "sdk-v0.2.1", package = "lokoon-auth" }
```

```rust
use lokoon_auth::{ClientCredentials, Config, Validator};

let v = Validator::new(Config::new("https://auth.lokoon.com/realms/lokoon", "lokoon-places-api"));
let p = v.validate(auth_header).await?;          // "Bearer ..." or the bare token
if !p.has_client_role("lokoon-places-api", "places.editor") { /* 403 */ }

let m2m = ClientCredentials::new(issuer, "lokoon-places-api", &secret);
let token = m2m.token().await?;                  // cached until 30 s before expiry; one retry on 429/503
```

`has_role` / `require_role` check realm and organization roles only; app roles go through
`has_client_role` / `require_client_role`. Custom rules: `Validator::with_check`.

Enforced: RS256/ES256 only (`none`/HS* rejected), `iss`, `aud`, `exp`/`nbf` (30 s leeway), access
tokens only (ID tokens rejected). JWKS is cached 5 min, refetched on an unknown `kid` (key rotation,
at most every 10 s), and cached keys keep working while the IdP is down.

Tests: `cargo test` (offline). Live: `LOKOON_AUTH_ISSUER=http://localhost:8005/realms/lokoon cargo test --test live`.
