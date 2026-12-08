# Lokoon auth SDKs: using them from another repo

Services outside this repo install the SDKs as versioned packages. They don't need a clone.
Releases are cut by pushing a tag `sdk-vX.Y.Z` (see `.github/workflows/release-sdk.yml`).

The repo is private, so consumers need a GitHub token with `read:packages` (npm) and repo
read access (Python release assets). In GitHub Actions of another `himalo-org` repo, grant that repo
access under the package's settings → *Manage Actions access*, then use `secrets.GITHUB_TOKEN`.
Elsewhere, use a fine-grained PAT stored as a secret.

## TypeScript / Next.js: `@himalo-org/auth-sdk`

`.npmrc` in the consuming project:

```
@himalo-org:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

```sh
pnpm add @himalo-org/auth-sdk@^0.2.1
```

```ts
import { LokoonAuthClient } from "@himalo-org/auth-sdk";
```

## Python: `lokoon-auth-sdk` (+ its dependency `lokoon-iam-proto`)

Wheels are attached to the GitHub Release. Download both, then install:

```sh
gh release download sdk-v0.2.1 -R himalo-org/lokoon_iam -p '*.whl' -D wheels
pip install wheels/lokoon_auth_sdk-*.whl wheels/lokoon_iam_proto-*.whl
pip install wheels/lokoon_event_contracts-*.whl   # only for the revocation feed below
```

```python
from lokoon_auth import AuthConfig, JWTValidator, LokoonFastAPIAuth
```

Immediate revocation (logout, admin session revoke, suspended/deleted user) without introspection:

```python
from lokoon_auth import RevokedTokenBloomFilter
from lokoon_events import follow_revocations

rev = RevokedTokenBloomFilter()                    # checks jti, sid and user:<id> per token
validator = JWTValidator(cfg, revocation_filter=rev)
conn = await follow_revocations(amqp_url, rev.apply_event)  # per-replica queue; close on shutdown
```

Tokens issued before a revocation are rejected (~0.5 s after it, measured); a new sign-in works.

## Go: `github.com/himalo-org/lokoon_iam/packages/go-auth-sdk`

The repo is private, so tell Go not to use the public proxy, and give git a token:

```sh
go env -w GOPRIVATE=github.com/himalo-org/*
git config --global url."https://x-access-token:${GITHUB_TOKEN}@github.com/".insteadOf "https://github.com/"
go get github.com/himalo-org/lokoon_iam/packages/go-auth-sdk@v0.2.1
```

## Rust: crate `lokoon-auth`

Not on crates.io (private). Depend on the release tag; let cargo use git's credentials:

```toml
lokoon-auth = { git = "https://github.com/himalo-org/lokoon_iam", tag = "sdk-v0.2.1", features = ["axum"] }
```

```sh
export CARGO_NET_GIT_FETCH_WITH_CLI=true   # plus the same git insteadOf token setup as for Go
```

## Releasing a new version

1. Bump the same version in `typescript-auth-sdk/package.json`, `python-auth-sdk/pyproject.toml`,
   `proto/pyproject.toml`, `event-contracts/pyproject.toml` and `rust-auth-sdk/Cargo.toml`
   (the release refuses a tag that doesn't match all of them; Go takes its version from the tag).
2. Merge to `main`, then `git tag sdk-vX.Y.Z && git push origin sdk-vX.Y.Z`.

Inside this repo, apps keep using the local path dependencies, so SDK changes are tested
against the IAM services before they're released.
