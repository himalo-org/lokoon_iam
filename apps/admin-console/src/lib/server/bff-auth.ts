import {
  type AuthSession,
  type AuthStorage,
  buildSessionFromTokens,
  LokoonAuthClient,
  type OidcEndpoints,
} from "@himalo-org/auth-sdk";
import type { ReadonlyRequestCookies } from "next/dist/server/web/spec-extension/adapters/request-cookies";
import type { NextResponse } from "next/server";
import {
  type AdminSessionView,
  evaluateStepUpMfa,
  getEffectiveAdminPermissions,
} from "../auth/rbac";
import { type AdminServerConfig, getServerConfig } from "./env";
import {
  buildCookieOptions,
  decryptCookiePayload,
  encryptCookiePayload,
  PKCE_COOKIE_NAME,
  SESSION_COOKIE_NAME,
  type StoredTokenBundle,
} from "./session-cookie";

// Browsers drop cookies over 4096 bytes, and the encrypted token bundle is ~7 KB,
// so the session is split across NAME.0, NAME.1, ...
const COOKIE_CHUNK_SIZE = 3800;
const MAX_COOKIE_CHUNKS = 6;

export function readChunkedCookie(cookieStore: ReadonlyRequestCookies, name: string): string | null {
  let value = "";
  for (let i = 0; i < MAX_COOKIE_CHUNKS; i++) {
    const part = cookieStore.get(`${name}.${i}`)?.value;
    if (!part) break;
    value += part;
  }
  return value || null;
}

export function writeChunkedCookie(
  res: NextResponse,
  name: string,
  value: string | null,
  options?: ReturnType<typeof buildCookieOptions>
): void {
  const chunks = value ? (value.match(new RegExp(`.{1,${COOKIE_CHUNK_SIZE}}`, "g")) ?? []) : [];
  if (chunks.length > MAX_COOKIE_CHUNKS) throw new Error("Session too large for cookie storage");
  chunks.forEach((chunk, i) => res.cookies.set(`${name}.${i}`, chunk, options));
  for (let i = chunks.length; i < MAX_COOKIE_CHUNKS; i++) res.cookies.delete(`${name}.${i}`);
  res.cookies.delete(name); // pre-chunking cookie name
}

class CookieBackedBffStorage implements AuthStorage {
  private pkceValue: string | null = null;
  private sessionValue: string | null = null;

  constructor(
    private readonly config: AdminServerConfig,
    cookieStore?: ReadonlyRequestCookies
  ) {
    if (cookieStore) {
      const rawPkce = cookieStore.get(PKCE_COOKIE_NAME)?.value;
      if (rawPkce) {
        const decrypted = decryptCookiePayload<unknown>(rawPkce, config.sessionSecret);
        if (decrypted) {
          this.pkceValue = JSON.stringify(decrypted);
        }
      }

      const rawSession = readChunkedCookie(cookieStore, SESSION_COOKIE_NAME);
      if (rawSession) {
        const bundle = decryptCookiePayload<StoredTokenBundle>(
          rawSession,
          config.sessionSecret
        );
        if (bundle?.accessToken) {
          const reconstructed = buildSessionFromTokens({
            access_token: bundle.accessToken,
            refresh_token: bundle.refreshToken,
            id_token: bundle.idToken,
            token_type: bundle.tokenType,
            expires_in: Math.max(1, Math.floor((bundle.expiresAt - Date.now()) / 1000)),
            refresh_expires_in: bundle.refreshExpiresAt
              ? Math.max(1, Math.floor((bundle.refreshExpiresAt - Date.now()) / 1000))
              : undefined,
            scope: bundle.scopes.join(" "),
          });
          this.sessionValue = JSON.stringify(reconstructed);
        }
      }
    }
  }

  getItem(key: string): string | null {
    if (key === "pkce_state") return this.pkceValue;
    if (key === "session") return this.sessionValue;
    return null;
  }

  setItem(key: string, value: string): void {
    if (key === "pkce_state") {
      this.pkceValue = value;
    } else if (key === "session") {
      this.sessionValue = value;
    }
  }

  removeItem(key: string): void {
    if (key === "pkce_state") {
      this.pkceValue = null;
    } else if (key === "session") {
      this.sessionValue = null;
    }
  }

  flushToResponse(res: NextResponse): void {
    if (this.pkceValue) {
      const encryptedPkce = encryptCookiePayload(
        JSON.parse(this.pkceValue),
        this.config.sessionSecret
      );
      res.cookies.set(
        PKCE_COOKIE_NAME,
        encryptedPkce,
        buildCookieOptions(600, this.config.appUrl)
      );
    } else {
      res.cookies.delete(PKCE_COOKIE_NAME);
    }

    if (this.sessionValue) {
      const session = JSON.parse(this.sessionValue) as AuthSession;
      const bundle: StoredTokenBundle = {
        accessToken: session.accessToken,
        refreshToken: session.refreshToken,
        idToken: session.idToken,
        tokenType: session.tokenType,
        expiresAt: session.expiresAt,
        refreshExpiresAt: session.refreshExpiresAt,
        scopes: session.scopes,
      };
      const encryptedSession = encryptCookiePayload(
        bundle,
        this.config.sessionSecret
      );
      writeChunkedCookie(
        res,
        SESSION_COOKIE_NAME,
        encryptedSession,
        buildCookieOptions(28800, this.config.appUrl)
      );
    } else {
      writeChunkedCookie(res, SESSION_COOKIE_NAME, null);
    }
  }
}

export function buildIdpOidcEndpoints(config: AdminServerConfig): OidcEndpoints {
  const internalBase = `${config.kcInternalUrl}/realms/${config.kcRealm}/protocol/openid-connect`;
  return {
    issuer: config.kcIssuerUrl,
    endSessionEndpoint: `${internalBase}/logout`, // server-side POST, never a browser redirect
    tokenEndpoint: `${internalBase}/token`,
    revocationEndpoint: `${internalBase}/revoke`,
    userinfoEndpoint: `${internalBase}/userinfo`,
    jwksUri: `${internalBase}/certs`,
  };
}

/**
 * Server-side fetch wrapper that attaches the confidential client_secret
 * for auth-service token and revocation endpoints without ever exposing it to browsers.
 */
export function createConfidentialClientFetch(
  config: AdminServerConfig,
  endpoints: OidcEndpoints,
  baseFetch: typeof fetch = globalThis.fetch.bind(globalThis),
  clientIp?: string,
  userAgent?: string
): typeof fetch {
  return async (input: RequestInfo | URL, init?: RequestInit) => {
    if (clientIp || userAgent) {
      // auth-service rate-limits per client IP (it trusts X-Real-IP from private peers, us) and
      // records IP + browser on the session it creates.
      const headers = new Headers(init?.headers);
      if (clientIp) headers.set("X-Real-IP", clientIp);
      if (userAgent) headers.set("User-Agent", userAgent);
      init = { ...init, headers };
    }
    const targetUrl = typeof input === "string" ? input : input.toString();
    const isTokenOrRevoke =
      targetUrl === endpoints.tokenEndpoint ||
      targetUrl === endpoints.revocationEndpoint;

    if (
      isTokenOrRevoke &&
      init?.method?.toUpperCase() === "POST" &&
      typeof init.body === "string" &&
      config.clientSecret
    ) {
      const params = new URLSearchParams(init.body);
      if (!params.has("client_secret")) {
        params.set("client_secret", config.clientSecret);
      }
      return baseFetch(input, { ...init, body: params.toString() });
    }
    return baseFetch(input, init);
  };
}

export function createServerBffAuth(
  cookieStore?: ReadonlyRequestCookies,
  configOverride?: AdminServerConfig,
  clientIp?: string,
  userAgent?: string
) {
  const config = configOverride ?? getServerConfig();
  const storage = new CookieBackedBffStorage(config, cookieStore);
  const endpoints = buildIdpOidcEndpoints(config);
  const client = new LokoonAuthClient({
    issuer: config.kcIssuerUrl,
    clientId: config.clientId,
    scopes: ["openid", "profile", "email"],
    endpoints,
    storage,
    fetchFn: createConfidentialClientFetch(config, endpoints, undefined, clientIp, userAgent),
    refreshSkewSeconds: 30,
  });

  return { client, storage, config, endpoints };
}

export function toSanitizedSessionView(
  session: AuthSession | null,
  config: Pick<AdminServerConfig, "stepUpMaxAgeSeconds" | "impersonationEnabled">
): AdminSessionView {
  if (!session) {
    return {
      authenticated: false,
      user: null,
      roles: [],
      realmRoles: [],
      clientRoles: {},
      organizationRoles: [],
      permissions: [],
      scopes: [],
      mfa: evaluateStepUpMfa(null, config.stepUpMaxAgeSeconds),
      expiresAt: null,
      impersonationEnabled: config.impersonationEnabled,
    };
  }

  return {
    authenticated: true,
    user: {
      sub: session.claims.sub,
      globalUserId:
        typeof session.claims.global_user_id === "string"
          ? session.claims.global_user_id
          : undefined,
      username:
        typeof session.claims.preferred_username === "string"
          ? session.claims.preferred_username
          : undefined,
      email:
        typeof session.claims.email === "string" ? session.claims.email : undefined,
      name: typeof session.claims.name === "string" ? session.claims.name : undefined,
      emailVerified:
        typeof session.claims.email_verified === "boolean"
          ? session.claims.email_verified
          : undefined,
    },
    roles: session.allRoles,
    realmRoles: session.realmRoles,
    clientRoles: session.clientRoles,
    organizationRoles: session.organizationRoles,
    organizationId: session.organizationId,
    permissions: getEffectiveAdminPermissions(session),
    scopes: session.scopes,
    mfa: evaluateStepUpMfa(session.claims, config.stepUpMaxAgeSeconds),
    expiresAt: session.expiresAt,
    impersonationEnabled: config.impersonationEnabled,
  };
}
