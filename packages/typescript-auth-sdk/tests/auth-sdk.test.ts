import { describe, expect, it, vi } from "vitest";
import {
  ApiError,
  AuthSdkError,
  LokoonApiClient,
  LokoonAuthClient,
  MemoryAuthStorage,
  SignInError,
  base64UrlEncode,
  checkRouteAccess,
  createAuthenticatedFetch,
  createIdpRealmConfig,
  createRouteGuard,
  hasAllPermissions,
  hasAllRoles,
  hasAllScopes,
  hasAnyPermission,
  hasAnyRole,
  hasPermission,
  hasRole,
  hasScope,
  isTokenExpired,
  PASSKEY_GRANT,
  SOCIAL_GRANT,
  socialAuthorizeUrl,
  totpKey,
} from "../src/index.js";

function makeJwt(claims: Record<string, unknown>): string {
  const header = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const payload = base64UrlEncode(new TextEncoder().encode(JSON.stringify(claims)));
  return `${header}.${payload}.fake-sig`;
}

function makeAccessClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const nowSec = Math.floor(Date.now() / 1000);
  return {
    sub: "user-123",
    iss: "https://auth.lokoon.local/realms/lokoon",
    aud: "lokoon-places-api",
    exp: nowSec + 300,
    iat: nowSec,
    preferred_username: "alice",
    email: "alice@lokoon.io",
    scope: "openid profile email places:read",
    realm_access: { roles: ["user", "developer"] },
    resource_access: { "lokoon-places-web": { roles: ["places.editor"] } },
    permissions: ["places:read", "places:edit"],
    organization_id: "org-1",
    organization_roles: ["organization.admin"],
    ...overrides,
  };
}

describe("JWT utilities", () => {
  it("checks token expiration with skew", () => {
    const now = 1_000_000;
    expect(isTokenExpired(now + 20_000, 30, now)).toBe(true);
    expect(isTokenExpired(now + 60_000, 30, now)).toBe(false);
  });
});

describe("LokoonAuthClient: the app's own sign-in form", () => {
  const issuer = "https://auth.lokoon.local/realms/lokoon";

  function createMockClient(customFetch?: typeof fetch) {
    const storage = new MemoryAuthStorage();
    const fetchMock =
      customFetch ??
      vi.fn<typeof fetch>(async (input, init) => {
        const url = String(input);
        if (url.endsWith("/.well-known/openid-configuration")) {
          return new Response(
            JSON.stringify({
              issuer,
              token_endpoint: `${issuer}/protocol/openid-connect/token`,
              end_session_endpoint: `${issuer}/protocol/openid-connect/logout`,
              revocation_endpoint: `${issuer}/protocol/openid-connect/revoke`,
            }),
            { status: 200, headers: { "content-type": "application/json" } }
          );
        }
        if (url.endsWith("/token")) {
          const body = String(init?.body ?? "");
          const params = new URLSearchParams(body);
          if (params.get("grant_type") === "password") {
            if (!params.get("otp")) {
              return new Response(JSON.stringify({ error: "mfa_required", error_description: "Enter the code" }), {
                status: 400,
                headers: { "content-type": "application/json" },
              });
            }
            return new Response(
              JSON.stringify({
                access_token: makeJwt(makeAccessClaims()),
                refresh_token: "rt-pw",
                id_token: makeJwt({ sub: "user-123", iss: issuer, exp: Math.floor(Date.now() / 1000) + 300 }),
                token_type: "Bearer",
                expires_in: 300,
              }),
              { status: 200, headers: { "content-type": "application/json" } }
            );
          }
          if (params.get("grant_type") === "refresh_token") {
            return new Response(
              JSON.stringify({
                access_token: makeJwt(makeAccessClaims({ sub: "user-123", jti: "refreshed" })),
                refresh_token: "rt-2",
                token_type: "Bearer",
                expires_in: 300,
              }),
              { status: 200, headers: { "content-type": "application/json" } }
            );
          }
        }
        return new Response("ok", { status: 200 });
      });

    const client = new LokoonAuthClient({
      issuer,
      clientId: "lokoon-places-web",
      storage,
      fetchFn: fetchMock,
    });
    return { client, fetchMock };
  }

  it("rejects a discovery document naming another issuer (mix-up)", async () => {
    const { client } = createMockClient(async () =>
      new Response(
        JSON.stringify({ issuer: "https://evil.example", token_endpoint: "https://evil.example/token" }),
        { status: 200, headers: { "content-type": "application/json" } }
      )
    );
    await expect(client.signIn({ username: "a", password: "b" })).rejects.toMatchObject({ code: "discovery_invalid" });
  });

  it("coalesces concurrent silent refreshes and rotates refresh token", async () => {
    const { client, fetchMock } = createMockClient();
    await client.signIn({ username: "ada", password: "pw", otp: "123456" });

    const [s1, s2, s3] = await Promise.all([
      client.silentRefresh(),
      client.silentRefresh(),
      client.silentRefresh(),
    ]);
    expect(s1.refreshToken).toBe("rt-2");
    expect(s2.accessToken).toBe(s1.accessToken);
    expect(s3.accessToken).toBe(s1.accessToken);

    const refreshCalls = fetchMock.mock.calls.filter(
      ([u, init]) => String(u).endsWith("/token") && String(init?.body).includes("refresh_token")
    );
    expect(refreshCalls).toHaveLength(1);
  });

  it("signs in from the app's own form, asking for the second factor", async () => {
    const { client, fetchMock } = createMockClient();
    await expect(client.signIn({ username: "ada", password: "pw" })).rejects.toMatchObject({ code: "mfa_required", name: "SignInError" });
    const session = await client.signIn({ username: "ada", password: "pw", otp: "123456" });
    expect(session.refreshToken).toBe("rt-pw");
    expect(client.isAuthenticated()).toBe(true);

    await client.logout();
    const ended = fetchMock.mock.calls.find(([u]) => String(u).endsWith("/logout"));
    expect(String(ended?.[1]?.body)).toContain("id_token_hint=");
    expect(client.getSession()).toBeNull();
  });

  it("asks for a reset email without revealing whether the account exists", async () => {
    const { client, fetchMock } = createMockClient();
    await client.forgotPassword("ada");
    const call = fetchMock.mock.calls.find(([u]) => String(u).endsWith("/login-actions/forgot-password"));
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ username: "ada" });
  });

  it("signs in with a texted code instead of a password", async () => {
    const { client, fetchMock } = createMockClient();
    await client.requestPhoneCode("+9779812345678");
    const sent = fetchMock.mock.calls.find(([u]) => String(u).endsWith("/login-actions/phone-code"));
    expect(JSON.parse(String(sent?.[1]?.body))).toEqual({ phone: "+9779812345678" });
    await client.signIn({ phone: "+9779812345678", phoneCode: "123456" }).catch(() => undefined);
    const grant = fetchMock.mock.calls.find(([, init]) => String(init?.body ?? "").includes("grant_type=password"));
    const form = new URLSearchParams(String(grant?.[1]?.body));
    expect(form.get("phone")).toBe("+9779812345678");
    expect(form.get("phone_code")).toBe("123456");
    expect(form.get("password")).toBe("");
  });

  it("offers a texted code as the second factor and reads the realm's options", async () => {
    const forms: URLSearchParams[] = [];
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
      if (url.endsWith("/.well-known/openid-configuration")) {
        return json({
          issuer,
          token_endpoint: `${issuer}/protocol/openid-connect/token`,
          end_session_endpoint: `${issuer}/protocol/openid-connect/logout`,
        });
      }
      if (url.endsWith("/login-actions/sign-in-options")) {
        return json({ registrationAllowed: true, resetPasswordAllowed: true, phoneLogin: true, phoneRegistration: false, smsSecondFactor: true });
      }
      forms.push(new URLSearchParams(String(init?.body)));
      return json({ error: "mfa_required", error_description: "Enter a code.", sms_available: true, phone_hint: "•••• 78" }, 400);
    });
    const { client } = createMockClient(fetchMock);
    expect((await client.getSignInOptions()).smsSecondFactor).toBe(true);
    const err = await client.signIn({ username: "u", password: "p", sendPhoneCode: true }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SignInError);
    expect((err as SignInError).smsAvailable).toBe(true);
    expect((err as SignInError).phoneHint).toBe("•••• 78");
    expect(forms[0].get("send_phone_code")).toBe("true");
    await client.signIn({ username: "u", password: "p", phoneCode: "123456" }).catch(() => undefined);
    expect(forms[1].get("phone_code")).toBe("123456");
    expect(forms[1].get("send_phone_code")).toBeNull();
  });

  it("signs up from the app's own form", async () => {
    const fetchMock = vi.fn<typeof fetch>(async (_input, init) => {
      const body = JSON.parse(String(init?.body));
      return body.email === "taken@example.com"
        ? new Response(JSON.stringify({ error: "account_exists", error_description: "An account with this email already exists." }), { status: 409 })
        : new Response(JSON.stringify({ verify_email: true }), { status: 201 });
    });
    const { client } = createMockClient(fetchMock);
    expect(await client.signUp({ email: "ada@example.com", password: "pw", firstName: "Ada" })).toEqual({ verifyEmail: true });
    expect(String(fetchMock.mock.calls[0]![0])).toMatch(/\/login-actions\/register$/);
    const err = await client.signUp({ email: "taken@example.com", password: "pw" }).catch((e: unknown) => e);
    expect((err as SignInError).code).toBe("account_exists");
  });

  it("revokes token and ends the server session on logout, without redirecting", async () => {
    const { client, fetchMock } = createMockClient();
    const events: string[] = [];
    client.subscribe((ev) => events.push(ev.type));
    await client.signIn({ username: "ada", password: "pw", otp: "123456" });

    expect(await client.logout()).toBeUndefined();
    expect(client.getSession()).toBeNull();
    expect(events).toContain("logged_out");
    expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith("/revoke"))).toBe(true);
    const ended = fetchMock.mock.calls.find(([u]) => String(u).endsWith("/logout"));
    expect(String(ended?.[1]?.body)).not.toContain("post_logout_redirect_uri");
  });

  it("signs in with a passkey: options, the browser's prompt, then the passkey grant", async () => {
    const forms: URLSearchParams[] = [];
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
      if (url.endsWith("/.well-known/openid-configuration")) {
        return json({ issuer, token_endpoint: `${issuer}/protocol/openid-connect/token` });
      }
      if (url.endsWith("/login-actions/passkey")) {
        return json({ options: { publicKey: { challenge: "Y2hhbGxlbmdl", rpId: "lokoon.com" } }, passkey_state: "st" });
      }
      forms.push(new URLSearchParams(String(init?.body)));
      return json({ access_token: makeJwt(makeAccessClaims({ amr: ["hwk"] })), token_type: "Bearer", expires_in: 300 });
    });
    const assertion = { id: "cred", type: "public-key", response: {} };
    const get = vi.fn(async () => ({ toJSON: () => assertion }));
    vi.stubGlobal("PublicKeyCredential", {
      parseCreationOptionsFromJSON: (o: unknown) => o,
      parseRequestOptionsFromJSON: (o: unknown) => ({ parsed: o }),
    });
    vi.stubGlobal("navigator", { credentials: { get, create: vi.fn() } });
    try {
      const { client } = createMockClient(fetchMock);
      const session = await client.signInWithPasskey();
      expect(session.claims.amr).toEqual(["hwk"]);
      expect(get).toHaveBeenCalledWith({ publicKey: { parsed: { challenge: "Y2hhbGxlbmdl", rpId: "lokoon.com" } } });
      expect(forms[0].get("grant_type")).toBe(PASSKEY_GRANT);
      expect(forms[0].get("passkey_state")).toBe("st");
      expect(JSON.parse(forms[0].get("passkey_credential")!)).toEqual(assertion);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("signs in with a social provider and resends it for the second factor", async () => {
    const forms: URLSearchParams[] = [];
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      const json = (body: unknown, status = 200) =>
        new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
      if (url.endsWith("/.well-known/openid-configuration")) return json({ issuer, token_endpoint: `${issuer}/token` });
      if (url.endsWith("/login-actions/social")) return json({ nonce: "n1", social_state: "s1" });
      const form = new URLSearchParams(String(init?.body));
      forms.push(form);
      return form.get("otp")
        ? json({ access_token: makeJwt(makeAccessClaims({ amr: ["fed", "otp"] })), token_type: "Bearer", expires_in: 300 })
        : json({ error: "mfa_required", error_description: "Enter a code" }, 400);
    });
    const { client } = createMockClient(fetchMock);
    const { nonce, state } = await client.startSocialSignIn();
    expect(nonce).toBe("n1");
    const err = (await client
      .signIn({ social: { provider: "google", state, idToken: "tok" } })
      .catch((e: unknown) => e)) as SignInError;
    expect(err.code).toBe("mfa_required");
    expect(forms[0].get("grant_type")).toBe(SOCIAL_GRANT);
    expect([forms[0].get("provider"), forms[0].get("social_state"), forms[0].get("id_token")]).toEqual(["google", "s1", "tok"]);
    expect(forms[0].get("username")).toBeNull();
    const session = await client.signIn({ social: err.social, otp: "123456" });
    expect(session.claims.amr).toEqual(["fed", "otp"]);
    expect(forms[1].get("id_token")).toBe("tok");
  });

  it("builds provider popup URLs with the nonce and the popup's own state", () => {
    const o = { clientId: "cid", redirectUri: "https://app.example/cb", nonce: "n" };
    const g = new URL(socialAuthorizeUrl("google", o, "st"));
    expect([g.host, g.searchParams.get("response_type"), g.searchParams.get("nonce"), g.searchParams.get("state")])
      .toEqual(["accounts.google.com", "id_token", "n", "st"]);
    const m = new URL(socialAuthorizeUrl("microsoft", { ...o, tenant: "consumers" }, "st"));
    expect(m.pathname).toBe("/consumers/oauth2/v2.0/authorize");
    const gh = new URL(socialAuthorizeUrl("github", o, "st"));
    expect([gh.host, gh.searchParams.get("redirect_uri")]).toEqual(["github.com", "https://app.example/cb"]);
  });

  it("gives the authenticator key people type, not the server's secret", () => {
    expect(totpKey("otpauth://totp/Lokoon:ann?secret=JBSWY3DPEHPK3PXP&issuer=Lokoon")).toBe("JBSW Y3DP EHPK 3PXP");
    expect(totpKey("")).toBe("");
    const e = new SignInError("action_required", "x", 400, {
      required_actions: ["CONFIGURE_TOTP"], totp_secret: "rawServerSecret1", totp_uri: "otpauth://totp/a?secret=MFRGG&x=1",
    });
    expect(e.totp?.key).toBe("MFRG G");
    expect(e.totp?.secret).toBe("rawServerSecret1");
  });

  it("reports a closed passkey prompt as passkey_cancelled", async () => {
    vi.stubGlobal("PublicKeyCredential", { parseCreationOptionsFromJSON: (o: unknown) => o, parseRequestOptionsFromJSON: (o: unknown) => o });
    vi.stubGlobal("navigator", { credentials: { create: async () => { throw new DOMException("closed", "NotAllowedError"); } } });
    try {
      const { createPasskey } = await import("../src/index.js");
      await expect(createPasskey({ publicKey: {} })).rejects.toMatchObject({ code: "passkey_cancelled" });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("reports a passkey offered as second factor or required by an admin", () => {
    const offered = new SignInError("mfa_required", "x", 400, { passkey_available: true });
    expect(offered.passkeyAvailable).toBe(true);
    const required = new SignInError("action_required", "x", 400, {
      required_actions: ["webauthn-register-passwordless"],
      passkey_options: { publicKey: { challenge: "c" } },
      passkey_state: "s",
    });
    expect(required.passkey).toEqual({ options: { publicKey: { challenge: "c" } }, state: "s" });
  });
});

describe("RBAC, UI helpers, route guards, and authenticated fetch", () => {
  it("evaluates roles, permissions, scopes, and route access", async () => {
    const client = new LokoonAuthClient({
      issuer: "https://auth.lokoon.local/realms/lokoon",
      clientId: "lokoon-places-web",
      endpoints: { tokenEndpoint: "https://auth.lokoon.local/token" },
    });

    const guard = createRouteGuard(client, {
      roles: ["developer"],
      permissions: ["places:edit"],
      scopes: ["places:read"],
    });

    const unauth = await guard();
    expect(unauth.allowed).toBe(false);
    expect(unauth.reason).toBe("unauthenticated");

    const claims = makeAccessClaims();
    client.saveSession({
      accessToken: makeJwt(claims),
      tokenType: "Bearer",
      expiresAt: Date.now() + 300_000,
      scopes: ["openid", "profile", "places:read"],
      claims: claims as never,
      realmRoles: ["user", "developer"],
      clientRoles: { "lokoon-places-web": ["places.editor"] },
      allRoles: ["user", "developer", "places.editor", "organization.admin"],
      permissions: ["places:read", "places:edit"],
      organizationId: "org-1",
      organizationRoles: ["organization.admin"],
    });

    const session = client.getSession();
    expect(hasRole(session, "developer")).toBe(true);
    expect(hasRole(session, "places.editor", "lokoon-places-web")).toBe(true);
    expect(hasRole(session, "places.editor")).toBe(false); // client role isn't a realm role
    expect(hasRole(session, "organization.admin")).toBe(true);
    expect(hasAnyRole(session, ["super_admin", "developer"])).toBe(true);
    expect(hasAllRoles(session, ["user", "developer"])).toBe(true);
    expect(hasPermission(session, "places:edit")).toBe(true);
    expect(hasAnyPermission(session, ["admin:all", "places:read"])).toBe(true);
    expect(hasAllPermissions(session, ["places:read", "places:edit"])).toBe(true);
    expect(hasScope(session, "places:read")).toBe(true);
    expect(hasAllScopes(session, ["openid", "places:read"])).toBe(true);

    const allowed = await guard();
    expect(allowed.allowed).toBe(true);

    const denied = checkRouteAccess(session, { permissions: ["places:delete"] });
    expect(denied.allowed).toBe(false);
    expect(denied.reason).toBe("missing_permission");
    expect(denied.missing).toEqual(["places:delete"]);
  });

  it("injects Bearer token, X-Correlation-ID, and retries once on 401 after refresh", async () => {
    const apiCalls: Array<{ auth: string | null; cid: string | null }> = [];
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/token")) {
        return new Response(
          JSON.stringify({
            access_token: makeJwt(makeAccessClaims({ jti: "new-access" })),
            refresh_token: "rt-new",
            token_type: "Bearer",
            expires_in: 300,
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      const headers = new Headers(init?.headers);
      apiCalls.push({
        auth: headers.get("Authorization"),
        cid: headers.get("X-Correlation-ID"),
      });
      if (apiCalls.length === 1) {
        return new Response(JSON.stringify({ error: "token_expired", message: "Expired" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.endsWith("/forbidden")) {
        return new Response(JSON.stringify({ error: "insufficient_permissions", message: "Denied" }), {
          status: 403,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    const client = new LokoonAuthClient({
      issuer: "https://auth.lokoon.local/realms/lokoon",
      clientId: "lokoon-places-web",
      endpoints: { tokenEndpoint: "https://auth.lokoon.local/token" },
      fetchFn: fetchMock,
    });
    const oldToken = makeJwt(makeAccessClaims({ jti: "old-access" }));
    client.saveSession({
      accessToken: oldToken,
      refreshToken: "rt-1",
      tokenType: "Bearer",
      expiresAt: Date.now() + 300_000,
      scopes: ["openid"],
      claims: makeAccessClaims() as never,
      realmRoles: ["user"],
      clientRoles: {},
      allRoles: ["user"],
      permissions: [],
      organizationRoles: [],
    });

    const authedFetch = createAuthenticatedFetch(client, { fetchFn: fetchMock });
    const res = await authedFetch("https://api.lokoon.local/places");
    expect(res.status).toBe(200);
    expect(apiCalls).toHaveLength(2);
    expect(apiCalls[0]!.auth).toBe(`Bearer ${oldToken}`);
    expect(apiCalls[1]!.auth).not.toBe(`Bearer ${oldToken}`);
    expect(apiCalls[0]!.cid).toBeTruthy();
    expect(apiCalls[1]!.cid).toBe(apiCalls[0]!.cid);

    const api = new LokoonApiClient("https://api.lokoon.local", client, { fetchFn: fetchMock });
    await expect(api.get("/forbidden")).rejects.toBeInstanceOf(ApiError);
    await expect(api.get("/forbidden")).rejects.toMatchObject({
      status: 403,
      code: "insufficient_permissions",
    });
    const before = apiCalls.length;
    await expect(api.get("https://evil.example/steal")).rejects.toMatchObject({ code: "foreign_origin" });
    await expect(api.get("https://api.lokoon.local/forbidden")).rejects.toMatchObject({ status: 403 });
    expect(apiCalls.length).toBe(before + 1); // the foreign URL was never fetched

    // The account portal's base is a path on its own origin.
    vi.stubGlobal("location", { href: "https://account.lokoon.local/security" });
    try {
      const portal = new LokoonApiClient("/api/proxy", client, { fetchFn: fetchMock });
      await portal.post("/account-api/totp", {});
      expect(String(fetchMock.mock.calls.at(-1)?.[0])).toBe("/api/proxy/account-api/totp");
      const sent = fetchMock.mock.calls.length;
      await expect(portal.get("https://evil.example/steal")).rejects.toMatchObject({ code: "foreign_origin" });
      expect(fetchMock.mock.calls.length).toBe(sent);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("throws AuthSdkError when unauthenticated fetch is attempted", async () => {
    const client = new LokoonAuthClient({
      issuer: "https://auth.lokoon.local/realms/lokoon",
      clientId: "lokoon-places-web",
      endpoints: { tokenEndpoint: "https://auth.lokoon.local/token" },
    });
    const authedFetch = createAuthenticatedFetch(client);
    await expect(authedFetch("https://api.lokoon.local/me")).rejects.toBeInstanceOf(AuthSdkError);
  });

  it("builds realm-isolated OidcConfig with distinct issuer and JWKS endpoints", () => {
    const cfg = createIdpRealmConfig({
      baseUrl: "http://localhost:8005/",
      realm: "partner-booking",
      clientId: "partner-booking-web",
    });
    expect(cfg.issuer).toBe("http://localhost:8005/realms/partner-booking");
    expect(cfg.endpoints?.jwksUri).toBe(
      "http://localhost:8005/realms/partner-booking/protocol/openid-connect/certs"
    );
    expect(cfg.endpoints?.tokenEndpoint).toBe(
      "http://localhost:8005/realms/partner-booking/protocol/openid-connect/token"
    );
  });
});

describe("safeReturnPath", () => {
  it("keeps same-origin paths and rejects everything that resolves elsewhere", async () => {
    const { safeReturnPath } = await import("../src/index.js");
    expect(safeReturnPath("/users?page=2#top")).toBe("/users?page=2#top");
    expect(safeReturnPath(undefined)).toBe("/");
    for (const bad of ["//evil.com", "/\\evil.com", "/\t/evil.com", "https://evil.com/x", "javascript:alert(1)"]) {
      expect(safeReturnPath(bad)).toBe("/");
    }
    // dot-segment normalisation must not yield a protocol-relative "//host" path
    expect(safeReturnPath("/.//evil.com")).toBe("/evil.com");
  });
});

describe("401 retry and refresh resilience", () => {
  const tokenUrl = "https://auth.lokoon.local/token";
  const newClient = (fetchFn: typeof fetch) => {
    const client = new LokoonAuthClient({
      issuer: "https://auth.lokoon.local/realms/lokoon",
      clientId: "lokoon-places-web",
      endpoints: { tokenEndpoint: tokenUrl },
      fetchFn,
    });
    client.saveSession({
      accessToken: "at", refreshToken: "rt", tokenType: "Bearer",
      expiresAt: Date.now() - 1000, // expired -> getValidAccessToken refreshes
      scopes: [], claims: {} as never, realmRoles: [], clientRoles: {}, allRoles: [],
      permissions: [], organizationRoles: [],
    });
    return client;
  };

  it("does not refresh or replay on a 401 that names a non-expiry cause", async () => {
    const calls: string[] = [];
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      calls.push(String(input));
      if (String(input) === tokenUrl) {
        return new Response(JSON.stringify({ access_token: makeJwt(makeAccessClaims({ jti: "at2" })), refresh_token: "rt2", token_type: "Bearer", expires_in: 300 }), { status: 200 });
      }
      return new Response("{}", { status: 401, headers: { "WWW-Authenticate": 'Bearer error="token_invalid"' } });
    });
    const client = newClient(fetchMock);
    const res = await createAuthenticatedFetch(client, { fetchFn: fetchMock })("https://api.local/x");
    expect(res.status).toBe(401);
    // one refresh for the expired token up front, one API call, no second refresh/replay
    expect(calls).toEqual([tokenUrl, "https://api.local/x"]);
  });

  it("keeps the session when the token endpoint is temporarily unavailable", async () => {
    const fetchMock = vi.fn<typeof fetch>(async () => new Response("down", { status: 503 }));
    const client = newClient(fetchMock);
    await expect(client.silentRefresh()).rejects.toMatchObject({ code: "refresh_unavailable" });
    expect(client.getSession()).not.toBeNull();
  });

  it("ends the session when the refresh token is rejected", async () => {
    const fetchMock = vi.fn<typeof fetch>(async () => new Response('{"error":"invalid_grant"}', { status: 400 }));
    const client = newClient(fetchMock);
    await expect(client.silentRefresh()).rejects.toMatchObject({ code: "refresh_failed" });
    expect(client.getSession()).toBeNull();
  });
});
