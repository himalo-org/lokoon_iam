import { LokoonAuthClient } from "./client.js";
import { isTokenExpired } from "./jwt.js";
import { AuthSession } from "./types.js";

export function hasRole(session: AuthSession | null, role: string, clientId?: string): boolean {
  if (!session) return false;
  if (clientId) {
    return (session.clientRoles[clientId] ?? []).includes(role);
  }
  // Without clientId only realm/org roles count: a client role with the same name on some
  // other app must not pass (same rule as the Go, Rust and Python SDKs).
  return (session.realmRoles ?? []).includes(role) || (session.organizationRoles ?? []).includes(role);
}

export function hasAnyRole(session: AuthSession | null, roles: string[], clientId?: string): boolean {
  return roles.some((role) => hasRole(session, role, clientId));
}

export function hasAllRoles(session: AuthSession | null, roles: string[], clientId?: string): boolean {
  return roles.every((role) => hasRole(session, role, clientId));
}

export function hasPermission(session: AuthSession | null, permission: string): boolean {
  if (!session) return false;
  return session.permissions.includes(permission);
}

export function hasAnyPermission(session: AuthSession | null, permissions: string[]): boolean {
  return permissions.some((p) => hasPermission(session, p));
}

export function hasAllPermissions(session: AuthSession | null, permissions: string[]): boolean {
  return permissions.every((p) => hasPermission(session, p));
}

export function hasScope(session: AuthSession | null, scope: string): boolean {
  if (!session) return false;
  return session.scopes.includes(scope);
}

export function hasAllScopes(session: AuthSession | null, scopes: string[]): boolean {
  return scopes.every((s) => hasScope(session, s));
}

export interface RouteRequirements {
  roles?: string[];
  requireAllRoles?: boolean;
  clientId?: string;
  permissions?: string[];
  requireAllPermissions?: boolean;
  scopes?: string[];
  skewSeconds?: number;
}

export type RouteAccessDenialReason =
  | "unauthenticated"
  | "expired"
  | "missing_role"
  | "missing_permission"
  | "missing_scope";

export interface RouteAccessResult {
  allowed: boolean;
  reason?: RouteAccessDenialReason;
  missing?: string[];
  session: AuthSession | null;
}

export function checkRouteAccess(
  session: AuthSession | null,
  requirements: RouteRequirements = {},
  nowMs = Date.now()
): RouteAccessResult {
  if (!session) {
    return { allowed: false, reason: "unauthenticated", session: null };
  }
  if (isTokenExpired(session.expiresAt, requirements.skewSeconds ?? 0, nowMs)) {
    return { allowed: false, reason: "expired", session };
  }

  if (requirements.roles && requirements.roles.length > 0) {
    const ok = requirements.requireAllRoles
      ? hasAllRoles(session, requirements.roles, requirements.clientId)
      : hasAnyRole(session, requirements.roles, requirements.clientId);
    if (!ok) {
      const missing = requirements.roles.filter((r) => !hasRole(session, r, requirements.clientId));
      return { allowed: false, reason: "missing_role", missing, session };
    }
  }

  if (requirements.permissions && requirements.permissions.length > 0) {
    const requireAll = requirements.requireAllPermissions ?? true;
    const ok = requireAll
      ? hasAllPermissions(session, requirements.permissions)
      : hasAnyPermission(session, requirements.permissions);
    if (!ok) {
      const missing = requirements.permissions.filter((p) => !hasPermission(session, p));
      return { allowed: false, reason: "missing_permission", missing, session };
    }
  }

  if (requirements.scopes && requirements.scopes.length > 0) {
    const ok = hasAllScopes(session, requirements.scopes);
    if (!ok) {
      const missing = requirements.scopes.filter((s) => !hasScope(session, s));
      return { allowed: false, reason: "missing_scope", missing, session };
    }
  }

  return { allowed: true, session };
}

export interface RouteGuardOptions extends RouteRequirements {
  currentPath?: string;
}

export interface RouteGuardDecision {
  allowed: boolean;
  reason?: RouteAccessDenialReason;
  missing?: string[];
  loginUrl?: string;
  session: AuthSession | null;
}

export function createRouteGuard(client: LokoonAuthClient, defaults: RouteRequirements = {}) {
  return async (overrides?: RouteGuardOptions): Promise<RouteGuardDecision> => {
    const merged: RouteGuardOptions = { ...defaults, ...overrides };
    let session = client.getSession();
    let result = checkRouteAccess(session, merged);

    if (!result.allowed && result.reason === "expired" && session?.refreshToken) {
      try {
        session = await client.silentRefresh();
        result = checkRouteAccess(session, merged);
      } catch {
        session = null;
      }
    }

    if (!result.allowed && (result.reason === "unauthenticated" || result.reason === "expired")) {
      // Only redirect-flow apps (OidcConfig.redirectUri) get a loginUrl; form apps show their own form.
      const loginUrl = await client
        .buildLoginUrl({ returnTo: merged.currentPath })
        .then((r) => r.url, () => undefined);
      return {
        allowed: false,
        reason: result.reason,
        loginUrl,
        session,
      };
    }

    return {
      allowed: result.allowed,
      reason: result.reason,
      missing: result.missing,
      session,
    };
  };
}
