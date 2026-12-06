import { base64UrlDecode } from "./pkce.js";
import { AuthSdkError, AuthSession, TokenResponsePayload, UserClaims } from "./types.js";

/**
 * Decode a JWT payload without cryptographic verification.
 * Use ONLY on tokens obtained directly from the OIDC token endpoint over TLS
 * or for client-side UI inspection / expiration checks. Backend APIs MUST
 * cryptographically verify tokens against JWKS.
 */
export function decodeJwtPayload<T extends Record<string, unknown> = UserClaims>(token: string): T {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[1]) {
    throw new AuthSdkError("malformed_jwt", "Token is not a valid 3-part JWT");
  }
  try {
    const jsonBytes = base64UrlDecode(parts[1]);
    const jsonStr = new TextDecoder().decode(jsonBytes);
    return JSON.parse(jsonStr) as T;
  } catch (err) {
    throw new AuthSdkError(
      "malformed_jwt",
      `Failed to decode JWT payload: ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

export function getSecondsUntilExpiry(expiresAtMs: number, nowMs = Date.now()): number {
  return Math.floor((expiresAtMs - nowMs) / 1000);
}

export function isTokenExpired(expiresAtMs: number, skewSeconds = 30, nowMs = Date.now()): boolean {
  return nowMs >= expiresAtMs - skewSeconds * 1000;
}

export function extractRealmRoles(claims: UserClaims): string[] {
  if (Array.isArray(claims.realm_access?.roles)) {
    return claims.realm_access.roles.filter((r): r is string => typeof r === "string");
  }
  if (Array.isArray(claims.roles)) {
    return claims.roles.filter((r): r is string => typeof r === "string");
  }
  return [];
}

export function extractClientRoles(claims: UserClaims): Record<string, string[]> {
  const result: Record<string, string[]> = {};
  if (claims.resource_access && typeof claims.resource_access === "object") {
    for (const [clientId, entry] of Object.entries(claims.resource_access)) {
      if (Array.isArray(entry?.roles)) {
        result[clientId] = entry.roles.filter((r): r is string => typeof r === "string");
      }
    }
  }
  return result;
}

export function extractScopes(claims: UserClaims, fallbackScope?: string): string[] {
  const raw = typeof claims.scope === "string" ? claims.scope : fallbackScope;
  if (!raw) return [];
  return raw.split(/\s+/).filter(Boolean);
}

export function extractPermissions(claims: UserClaims): string[] {
  if (Array.isArray(claims.permissions)) {
    return claims.permissions.filter((p): p is string => typeof p === "string");
  }
  return [];
}

export function buildSessionFromTokens(
  payload: TokenResponsePayload,
  nowMs = Date.now()
): AuthSession {
  const claims = decodeJwtPayload<UserClaims>(payload.access_token);
  const realmRoles = extractRealmRoles(claims);
  const clientRoles = extractClientRoles(claims);
  const organizationRoles = Array.isArray(claims.organization_roles)
    ? claims.organization_roles.filter((r): r is string => typeof r === "string")
    : [];
  const roleSet = new Set<string>([...realmRoles, ...organizationRoles]);
  for (const roles of Object.values(clientRoles)) {
    for (const r of roles) {
      roleSet.add(r);
    }
  }

  const expiresAt =
    typeof claims.exp === "number"
      ? claims.exp * 1000
      : nowMs + (payload.expires_in ?? 300) * 1000;

  const refreshExpiresAt =
    typeof payload.refresh_expires_in === "number"
      ? nowMs + payload.refresh_expires_in * 1000
      : undefined;

  return {
    accessToken: payload.access_token,
    refreshToken: payload.refresh_token,
    idToken: payload.id_token,
    tokenType: payload.token_type ?? "Bearer",
    expiresAt,
    refreshExpiresAt,
    scopes: extractScopes(claims, payload.scope),
    claims,
    realmRoles,
    clientRoles,
    allRoles: Array.from(roleSet),
    permissions: extractPermissions(claims),
    organizationId: claims.organization_id ?? claims.org_id,
    organizationRoles,
  };
}
