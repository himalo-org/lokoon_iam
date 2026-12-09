# ADR 0007: No redirect sign-in; apps are registered by admins

- Status: Accepted and implemented (2026-12-09, owner decisions: "No redirects at all",
  "Keep as registered", "Passkeys in apps' forms")
- Amends: ADR 0006 (drops the `/auth` endpoint and the redirect parts of the compatibility contract)

## Context

Redirecting to a hosted login page and back lost users ("which loose user experience"). The
auth-service catalog also hard-coded the products (Places, Events, mobile), with their origins
and secrets in auth-service's env, so adding a product meant redeploying the IdP.

## Decision

- Every app signs in from **its own form**: the password grant (with OTP, recovery code, texted
  code and required actions as JSON errors) and a **passkey grant**
  (`urn:lokoon:params:oauth:grant-type:passkey`, `amr: ["hwk"]`). No authorization endpoint,
  no authorization codes, no PKCE, no login cookies. Logout is a POST with `id_token_hint` (204);
  `post_logout_redirect_uri` is refused.
- No redirect URIs anywhere: auth-service's admin API and the IAM API refuse them; both columns
  are dropped.
- No social login and no "Sign in with Lokoon" for third parties: both need redirects. Old
  identity-provider data stays in the database, unused.
- The catalog seeds only the built-in apps (account portal, admin console, user-service, IAM
  API). Products are **registered by an admin** in the admin console: web origins, scopes, token
  audiences (`attributes.audiences`, added to `aud`) and roles. The existing Places/Events/mobile
  clients became ordinary registered clients with the same ids, secrets and roles.
- Passkeys belong to `WEBAUTHN_RP_ID` (e.g. `lokoon.com`), so every app on that domain whose
  origin is in `WEBAUTHN_ORIGINS` can create and use them. Ceremony state is HMAC-sealed: a
  registration is bound to its user, a sign-in state works once.
- Email links (verify email, reset password, admin-required actions) stay as small server pages:
  they come from an email, not from an app.

## Consequences

- SDK 0.4.0 is a breaking release: `buildLoginUrl`, `handleCallback` and `buildLogoutUrl` are
  gone; `signInWithPasskey()` and `createPasskey()` are new. 0.3.0 apps that rely on discovery fail,
  because discovery no longer has `authorization_endpoint`.
- Native apps need domain-association files (Android `assetlinks.json`, iOS
  `apple-app-site-association`) on the RP domain to use passkeys.
- A password grant from the app means the app sees the password: only first-party apps are
  registered.
