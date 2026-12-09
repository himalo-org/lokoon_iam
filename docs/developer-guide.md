# Lokoon IAM developer guide

How to add Lokoon sign-in to an app and protect its API. Install instructions and versions are in
[`packages/README.md`](../packages/README.md); this guide is about using the SDKs.

- **Issuer** (production): `https://auth.lokoon.com/realms/lokoon`. Local stack: `http://localhost:8005/realms/lokoon`.
- **Apps sign in from their own form.** There is no redirect to a Lokoon login page: your app shows
  the form, the SDK sends what the user typed, and you get tokens back (ADR 0007).
- **Frontends** (web, mobile) use the TypeScript SDK or plain HTTP. **APIs** validate the access token
  with the Python, Go or Rust SDK. The TypeScript SDK does not check token signatures (its JWT helpers
  only decode), so a Node API must not trust a token on its strength: use a JWKS verifier such as
  `jose` with the rules in section 3, or write the API in Python, Go or Rust.

## 1. Register your app (an admin does this once)

Admin console → **Apps & Service Accounts** → new application:

| Field | What to put |
|---|---|
| Client ID | Your app's id, e.g. `places-web`. The frontend sends it as `clientId`. |
| Web origin | Every origin your sign-in form runs on, e.g. `https://places.lokoon.com`. Browsers on other origins are refused. Native apps don't need one. |
| Token audiences | The name of each API this app calls, e.g. `places-api`. It goes into the token's `aud`, and that API checks for it. |
| Roles | App roles (e.g. `places.editor`), assigned to users or groups; they arrive in the token. |

A backend that calls other APIs on its own (no user) gets a **service account** on the same page: its client
id and secret are shown once; store the secret in your secret store.

## 2. Sign users in (TypeScript: web, React Native, Node)

The package is on GitHub Packages, which needs a GitHub token even to install (any token with
`read:packages`). In your project's `.npmrc`:

```
@himalo-org:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

```ts
import { LokoonAuthClient, WebAuthStorage, SignInError } from "@himalo-org/auth-sdk";

export const auth = new LokoonAuthClient({
  issuer: "https://auth.lokoon.com/realms/lokoon",
  clientId: "places-web",
  storage: new WebAuthStorage(),   // browser: survives reloads (sessionStorage; { useLocalStorage: true } to share tabs)
});                                // default storage is in memory: signed out on reload
```

### The sign-in form

One function handles every step. Call it with what the form has collected so far; each error tells you
what to ask for next, then call it again with **everything collected so far** plus the new answer.

```ts
async function submit(form: SignInOptions) {
  try {
    await auth.signIn(form);                 // { username, password } at first
    goTo("/");                               // signed in
  } catch (e) {
    if (!(e instanceof SignInError)) return show("Sign-in is unavailable. Try again.");
    switch (e.code) {
      case "invalid_grant":     return show("Wrong username or password.");
      case "mfa_required":      return askForCode(e);     // then submit({ ...form, otp })
      case "action_required":   return handleAction(e, form);
      case "password_rejected": return show(e.message);   // new password too weak/breached: ask again
      default:                  return show(e.message);   // e.g. too many attempts (429)
    }
  }
}
```

`mfa_required`: the account has a second factor. Ask for one of:
- the authenticator code → `submit({ ...form, otp: "123456" })`
- a recovery code → `submit({ ...form, recoveryCode })`
- if `e.smsAvailable`: a texted code. `submit({ ...form, sendPhoneCode: true })` texts it to `e.phoneHint`
  (it answers `mfa_required` again: "We texted a code"), then `submit({ ...form, phoneCode })`
- if `e.passkeyAvailable`: a passkey → `auth.signInWithPasskey()`

`action_required`: the account must do something first; `e.requiredActions` says what:
- `CONFIGURE_TOTP` (an admin requires MFA): show `e.totp.qrSvg` (or `e.totp.uri`) to scan, then
  `submit({ ...form, totpSecret: e.totp.secret, otp })`
- `UPDATE_PASSWORD`: ask for a new one → `submit({ ...form, newPassword })`
- `VERIFY_EMAIL`: tell the user to open the email we sent, then sign in again
- `e.passkey` set (an admin requires a passkey):
  `submit({ ...form, passkeyState: e.passkey.state, passkeyCredential: await createPasskey(e.passkey.options) })`

Before showing the form, ask what this realm offers and hide what it doesn't:

```ts
const o = await auth.getSignInOptions();
// o.registrationAllowed, o.resetPasswordAllowed, o.phoneLogin, o.phoneRegistration,
// o.smsSecondFactor, o.socialProviders  ({ google: "<client id>", ... }: only the configured ones)
```

### Other ways in

```ts
await auth.signUp({ email, password, firstName, lastName });     // { verifyEmail: true } → "check your email"
await auth.forgotPassword(usernameOrEmail);                      // same answer whether the account exists or not

await auth.requestPhoneCode("+9779812345678");                   // phone sign-in (if o.phoneLogin)
await auth.signIn({ phone: "+9779812345678", phoneCode: "123456" });

await auth.signInWithPasskey();                                  // "Sign in with a passkey" button

// "Continue with Google" (also "apple", "microsoft", "github"), from a click handler:
await auth.signInWithSocial("google", { redirectUri: `${location.origin}/social-callback` });
```

Social sign-in opens the provider's **popup**; your page stays where it is. It needs SDK 0.4.1 or later
(`signInWithSocial`, `completeSocialPopup`, `SignInError.social`). You need:
- a page at `redirectUri` that only runs `completeSocialPopup()` (import it from the SDK), and that URL
  registered at the provider;
- for Apple, Apple's `appleid.auth.js` loaded on the page;
- on `mfa_required` / `action_required`, resend with `auth.signIn({ social: e.social, otp })`.

A user whose verified email matches an existing account is linked to it automatically. Mobile apps
use the provider's native SDK instead of the popup; see [section 5](#5-other-languages-and-mobile-plain-http).

Errors you may want to treat quietly: `AuthSdkError` with code `passkey_cancelled`, `social_cancelled`
(the user closed the prompt) or `popup_blocked` (call it straight from the click).

### After sign-in

```ts
auth.isAuthenticated();               // has an unexpired session
const s = auth.getSession();          // s.claims.sub (user id), s.claims.email, s.allRoles, s.scopes …
const token = await auth.getValidAccessToken();   // refreshes when needed (once, even across tabs)

// Call your API with the token attached, refreshed and retried once on a 401:
import { LokoonApiClient, hasRole } from "@himalo-org/auth-sdk";
const api = new LokoonApiClient("https://places.lokoon.com/api", auth);
const places = await api.request<Place[]>("/places");

hasRole(auth.getSession(), "places.editor", "places-web");   // hide UI the user can't use
auth.subscribe((ev) => { if (ev.type === "session_expired") goTo("/sign-in"); });

await auth.logout();                  // revokes the refresh token and ends the server session
```

Hiding UI is only convenience: **your API must check roles itself** (next section).

### Sign-in on your backend (Python)

If your backend should hold the tokens (a BFF: the browser posts the form to your server, which keeps
the tokens in a server session or encrypted httpOnly cookie), use `SignInClient` from the Python SDK
(0.4.3+). Register the backend as a **confidential** client. It has the same flows as above:

```python
from lokoon_auth import SignInClient, SignInError

auth = SignInClient("https://auth.lokoon.com/realms/lokoon", "places-bff", client_secret=SECRET)

async def login(request, username, password, otp=None):
    visitor = dict(client_ip=request.client.host, user_agent=request.headers.get("user-agent"))
    try:
        tokens = await auth.sign_in(username=username, password=password, otp=otp, **visitor)
    except SignInError as e:
        # e.error_code: invalid_grant | mfa_required (ask for otp) | action_required (e.required_actions;
        # CONFIGURE_TOTP: show e.totp.qr_svg / e.totp.key, then resend with totp_secret=e.totp.secret, otp=...)
        ...
    # keep tokens.access_token / refresh_token / id_token server-side

await auth.sign_up({"email": ..., "password": ..., "first_name": ..., "last_name": ...}, **visitor)
await auth.forgot_password(email, **visitor)
await auth.request_phone_code("+9779800000000", **visitor)   # then sign_in(phone=..., phone_code=...)
tokens = await auth.refresh(tokens.refresh_token)              # store the NEW refresh token every time
await auth.logout(tokens.refresh_token, tokens.id_token)
```

Pass the **visitor's** IP and User-Agent (behind Cloudflare: the `CF-Connecting-IP` header), or every
user shares your server's rate limit and sessions show your server instead of their device. Passkeys
and social sign-in still need the browser: `start_passkey()` / `start_social()` give it what to run,
and the result goes back through `sign_in(grant="passkey" | "social", ...)`.

## 3. Protect your API

Every request carries `Authorization: Bearer <access token>`. Validate it with your API's name as the
audience (the "token audience" from step 1). The Python, Go and Rust SDKs enforce the same rules: signature from the
issuer's published keys (cached, refreshed on key rotation, still working while the IdP is down),
`iss`, `aud`, expiry with 30 s leeway, RS256/ES256 only, access tokens only (ID tokens are refused).

**Python (FastAPI)**

```python
from fastapi import Depends, FastAPI
from lokoon_auth import AuthConfig, AuthenticatedPrincipal, JWTValidator, LokoonFastAPIAuth

ISSUER = "https://auth.lokoon.com/realms/lokoon"
auth = LokoonFastAPIAuth(JWTValidator(AuthConfig(
    issuer=ISSUER,
    jwks_url=f"{ISSUER}/protocol/openid-connect/certs",
    audiences=["places-api"],
)))
app = FastAPI()
auth.configure_app(app)        # 401/403 as JSON, correlation ids

@app.get("/places")
async def places(user: AuthenticatedPrincipal = Depends(auth.require_auth())):
    return {"user": user.subject, "email": user.email}

@app.post("/places")
async def create(user=Depends(auth.require_roles("places.editor", client_id="places-web"))): ...
```

**Go** (standard library only)

```go
v := lokoonauth.NewValidator(lokoonauth.NewConfig("https://auth.lokoon.com/realms/lokoon", "places-api"))
mux.Handle("/api/", v.Middleware(handler))   // 401 on a bad token
p := lokoonauth.FromContext(r.Context())      // in the handler
if !p.HasClientRole("places-web", "places.editor") { http.Error(w, "forbidden", 403); return }
```

**Rust** (`features = ["axum"]` for the extractor)

```rust
let v = Validator::new(Config::new("https://auth.lokoon.com/realms/lokoon", "places-api"));
let p = v.validate(auth_header).await?;
if !p.has_client_role("places-web", "places.editor") { /* 403 */ }
```

More per language: [Go](../packages/go-auth-sdk/README.md), [Rust](../packages/rust-auth-sdk/README.md),
Python revocation feed in [packages/README.md](../packages/README.md#python-lokoon-auth-sdk--its-dependency-lokoon-iam-proto).

**Who is the user?** `sub` is the stable user id: store it, never the email (emails change). App roles
are under the app's client id (`client_roles["places-web"]`); realm and organization roles are
separate. `has_role` / `RequireRole` check only those, so another app's role never counts for yours.

## 4. Service to service (no user)

Use the service account's id and secret; the token is cached until shortly before it expires.

```python
from lokoon_auth import ClientCredentialsTokenProvider
m2m = ClientCredentialsTokenProvider(f"{ISSUER}/protocol/openid-connect/token", "places-worker", secret)
headers = {"Authorization": f"Bearer {await m2m.get_token()}"}
```

Go: `lokoonauth.NewClientCredentials(issuer, id, secret).Token(ctx)`. Rust: `ClientCredentials::new(issuer, id, &secret).token().await`.

## 5. Other languages and mobile (plain HTTP)

Flutter, Swift, Kotlin or anything else call the same endpoints the TypeScript SDK uses. All token
requests are `POST {issuer}/protocol/openid-connect/token`, form-encoded, with your `client_id`:

| Sign-in | Fields |
|---|---|
| Password | `grant_type=password`, `username`, `password` (+ `otp`, `recovery_code`, `totp_secret`, `new_password`, `phone_code`, `send_phone_code=true` on later steps) |
| Phone | `grant_type=password`, `phone`, `phone_code` (code from `POST {issuer}/login-actions/phone-code` `{"phone": …}`) |
| Passkey | `POST {issuer}/login-actions/passkey` → `{options, passkey_state}`; run the platform passkey prompt with `options`; then `grant_type=urn:lokoon:params:oauth:grant-type:passkey`, `passkey_state`, `passkey_credential=<JSON>` |
| Social | `POST {issuer}/login-actions/social` → `{nonce, social_state}`; sign in with the provider's native SDK passing that `nonce`; then `grant_type=urn:lokoon:params:oauth:grant-type:social`, `provider` (`google`/`apple`/`microsoft`/`github`), `social_state`, `id_token` (GitHub: `code` + `redirect_uri`) |
| Refresh | `grant_type=refresh_token`, `refresh_token`. The answer has a **new** refresh token; keep only the newest (reusing an old one ends the session) |

A refused sign-in is HTTP 400 with JSON: `error` (`invalid_grant`, `mfa_required`, `action_required`,
`password_rejected`), `error_description` (safe to show), and, when relevant, `required_actions`,
`totp_secret` / `totp_uri` / `totp_qr_svg`, `sms_available`, `phone_hint`, `passkey_available`,
`passkey_options` + `passkey_state`. 429 means too many attempts (see `Retry-After`).

Other endpoints: what the realm offers `GET {issuer}/login-actions/sign-in-options`; sign-up
`POST {issuer}/login-actions/register` `{email, password, firstName?, lastName?}`; forgot password
`POST {issuer}/login-actions/forgot-password` `{"username": …}`; sign-out: revoke the refresh token at the
`revocation_endpoint` from `{issuer}/.well-known/openid-configuration`.

Mobile apps: store the refresh token in the Keychain / Keystore, never in plain preferences. Passkeys
need the domain-association files on the passkey domain (Android `/.well-known/assetlinks.json`,
iOS `/.well-known/apple-app-site-association` with `webcredentials`).

## 6. When something doesn't work

| Symptom | Cause |
|---|---|
| Browser: CORS error on the token request | Your page's origin isn't in the app's **web origins** (step 1). |
| API answers 401 for a fresh token | The token's `aud` lacks your API's name: add it to the app's **token audiences**; or the API uses a different issuer URL than the app (`http` vs `https`, other host). |
| `invalid_grant` on a refresh | The refresh token was already used or the session ended (logout, admin revoke): sign in again. |
| 429 on sign-in | Too many attempts for that account or network; wait for `Retry-After`. |
| Passkey button does nothing / errors | The page's origin isn't in `WEBAUTHN_ORIGINS`, or it isn't on the passkey domain. |
| No "Continue with Google" button | `socialProviders` is empty: that provider isn't configured on the server (`SOCIAL_*`). |
| Social popup closes with `popup_blocked` | `signInWithSocial` wasn't called directly from the click handler. |

Try things against the local stack first (`docker compose --profile apps up -d`, issuer
`http://localhost:8005/realms/lokoon`); the account portal (`apps/account-portal`) is a complete working
example of the sign-in form.
