# ADR 0007: No redirect sign-in; apps are registered by admins

- Status: Accepted and implemented; amended for social sign-in (2026-12-09, owner decisions: "No redirects at all",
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
- No "Sign in with Lokoon" for third-party sites: that needs a redirect.
- **Social sign-in without redirecting the app** (amended 2026-12-09, owner: "we need this
  feature"; all four providers, automatic linking): Google, Apple and Microsoft open their own
  popup or native sheet and give the app an ID token; GitHub's popup returns a code (the popup
  redirects inside itself to the app's callback page; the app's page stays). The app sends it on
  the social grant (`urn:lokoon:params:oauth:grant-type:social`) with a single-use
  `social_state` whose nonce the provider echoed. auth-service checks signature (provider JWKS),
  audience (`SOCIAL_<P>_CLIENT_IDS`), issuer and nonce. A new identity whose email the provider
  verified links the account with that email (Microsoft work-account emails don't count as
  verified); otherwise a new account is created where the realm allows sign-up. MFA and required
  actions apply as for a password (amr `fed`).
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
