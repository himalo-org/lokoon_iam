# Lokoon auth SDKs: using them from another repo

Services outside this repo install the SDKs as versioned packages. They don't need a clone.
Releases are cut by pushing a tag `sdk-vX.Y.Z` (see `.github/workflows/release-sdk.yml`).

The repo is public: Go, Rust and the Python wheels install without any token. Only npm needs one,
because GitHub Packages requires authentication even for public packages: any GitHub token with
`read:packages` (in Actions, `secrets.GITHUB_TOKEN`).

## TypeScript / Next.js: `@himalo-org/auth-sdk`

`.npmrc` in the consuming project:

```
@himalo-org:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

```sh
pnpm add @himalo-org/auth-sdk@^0.2.2
```

```ts
import { LokoonAuthClient } from "@himalo-org/auth-sdk";
```

## Python: `lokoon-auth-sdk` (+ its dependency `lokoon-iam-proto`)

Wheels are attached to the GitHub Release. Download both, then install:

```sh
gh release download sdk-v0.2.2 -R himalo-org/lokoon_iam -p '*.whl' -D wheels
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

Served by the public Go module proxy:

```sh
go get github.com/himalo-org/lokoon_iam/packages/go-auth-sdk@v0.2.2
```

## Rust: crate `lokoon-auth`

Not on crates.io yet. Depend on the release tag:

```toml
lokoon-auth = { git = "https://github.com/himalo-org/lokoon_iam", tag = "sdk-v0.2.2", features = ["axum"] }
```

## Releasing a new version

1. Bump the same version in `typescript-auth-sdk/package.json`, `python-auth-sdk/pyproject.toml`,
   `proto/pyproject.toml`, `event-contracts/pyproject.toml` and `rust-auth-sdk/Cargo.toml`
   (the release refuses a tag that doesn't match all of them; Go takes its version from the tag).
2. Merge to `main`, then `git tag sdk-vX.Y.Z && git push origin sdk-vX.Y.Z`.

## Publishing to public registries (one-time setup)

The SDKs are MIT-licensed. Each registry is switched on independently; until then its step is skipped.
After setting one up, re-run the latest "Release SDKs" workflow: steps skip versions that already exist.

- **PyPI** (no secret, trusted publishing): on pypi.org → *Your account* → *Publishing* → add a pending publisher
  for each of `lokoon-auth-sdk`, `lokoon-iam-proto`, `lokoon-event-contracts`: owner `himalo-org`, repo
  `lokoon_iam`, workflow `release-sdk.yml`. Then set the repo variable `PUBLISH_PYPI` = `true`
  (GitHub → Settings → Secrets and variables → Actions → Variables).
- **crates.io**: create an API token with the `publish-new` and `publish-update` scopes, store it as the repo
  secret `CARGO_REGISTRY_TOKEN`.
- **npmjs**: create the npm organization `himalo-org` (the package name is `@himalo-org/auth-sdk`), then a
  granular access token that can publish to it, stored as the repo secret `NPM_TOKEN`.

Inside this repo, apps keep using the local path dependencies, so SDK changes are tested
against the IAM services before they're released.
