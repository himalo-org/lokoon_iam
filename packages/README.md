# Lokoon auth SDKs: using them from another repo

Services outside this repo install the SDKs as versioned packages. They don't need a clone.
**How to use them** (register an app, sign-in form, protecting an API, plain HTTP for mobile):
[docs/developer-guide.md](../docs/developer-guide.md). This page covers installing and releasing.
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
pnpm add @himalo-org/auth-sdk@^0.4.1
```

Register the app first: an admin adds it in the admin console (Applications), with the web origin its
sign-in form runs on and the APIs its tokens are for (audiences). Then sign in from the app's own
form; there is no redirect sign-in at all (`grant_type=password`, interactive clients only):

```ts
import { LokoonAuthClient, SignInError } from "@himalo-org/auth-sdk";

const auth = new LokoonAuthClient({ issuer: "https://auth.example.com/realms/lokoon", clientId: "lokoon-mobile" });
try {
  await auth.signIn({ username, password });           // + otp | recoveryCode, totpSecret, newPassword
} catch (e) {
  if (e instanceof SignInError) {
    // e.code: invalid_grant | mfa_required | action_required | password_rejected
    // action_required: e.requiredActions; CONFIGURE_TOTP brings e.totp { secret, uri, qrSvg } to show
    // as a QR code, then call signIn again with totpSecret + otp. Send everything collected each time.
  }
}
const opts = await auth.getSignInOptions();  // what the realm allows: phoneLogin, phoneRegistration, smsSecondFactor
await auth.requestPhoneCode("+9779812345678");                    // texts a code (new numbers too, if phoneRegistration)
await auth.signIn({ phone: "+9779812345678", phoneCode: "123456" }); // instead of username + password
// Texted second factor: on mfa_required with e.smsAvailable (number shown as e.phoneHint):
await auth.signIn({ username, password, sendPhoneCode: true });    // throws mfa_required: "We texted a code"
await auth.signIn({ username, password, phoneCode: "654321" });
await auth.forgotPassword(username);  // emails a reset link; same answer whether or not the account exists
await auth.signInWithPasskey();       // "Sign in with a passkey": no username or password, counts as MFA
// Google / Apple / Microsoft / GitHub from a click handler: the provider's popup, never a page redirect.
// redirectUri: your page that only calls completeSocialPopup(); register it at the provider.
// Apple: load Apple's appleid.auth.js first. Native apps: use the provider's SDK with the nonce from
// startSocialSignIn(), then signIn({ social: { provider, state, idToken } }).
await auth.signInWithSocial("google", { redirectUri: `${location.origin}/social-callback` });
// mfa_required / action_required: resend with the same social sign-in: signIn({ social: e.social, otp })
// mfa_required with e.passkeyAvailable: offer signInWithPasskey() instead of a code.
// action_required with e.passkey (an admin requires one): create it, then sign in again with it:
//   await auth.signIn({ username, password, passkeyState: e.passkey.state,
//                       passkeyCredential: await createPasskey(e.passkey.options) });
await auth.logout();                  // revokes the refresh token and ends the server session
```

Passkeys belong to the relying-party domain (`WEBAUTHN_RP_ID`, e.g. `lokoon.com`): any app page on
that domain or a subdomain can create and use them once its origin is in `WEBAUTHN_ORIGINS`. Native
apps need the domain-association files (Android `assetlinks.json`, iOS `apple-app-site-association`)
on that domain.

Any other client calls the same endpoints: `POST {issuer}/protocol/openid-connect/token` with
`grant_type=password&client_id=…&username=…&password=…` (plus `otp`, `recovery_code`, `totp_secret`,
`new_password`, `acr_values=2` for step-up), and `POST {issuer}/login-actions/forgot-password` `{"username": …}`.
Passkey sign-in: `POST {issuer}/login-actions/passkey` returns `{options, passkey_state}`; run the
WebAuthn ceremony with `options`, then `POST …/token` with
`grant_type=urn:lokoon:params:oauth:grant-type:passkey&client_id=…&passkey_state=…&passkey_credential=<JSON>`.
Signed-in users change sign-in methods with their access token plus `current_password`:
`POST {issuer}/account/password`, `/account/totp`, `/account/recovery-codes`, `/account/passkey`
(account portal client tokens).

## Python: `lokoon-auth-sdk` (+ its dependency `lokoon-iam-proto`)

Wheels are attached to the GitHub Release. Download both, then install:

```sh
gh release download sdk-v0.4.1 -R himalo-org/lokoon_iam -p '*.whl' -D wheels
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
go get github.com/himalo-org/lokoon_iam/packages/go-auth-sdk@v0.4.1
```

## Rust: crate `lokoon-auth`

Not on crates.io yet. Depend on the release tag:

```toml
lokoon-auth = { git = "https://github.com/himalo-org/lokoon_iam", tag = "sdk-v0.4.1", features = ["axum"] }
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
