import {
  type AuthSession,
  checkRouteAccess,
  hasAnyRole,
  type RouteAccessResult,
} from "@himalo-org/auth-sdk";
import {
  ADMIN_ALLOWED_ROLES,
  DEFAULT_STEP_UP_MAX_AGE_SECONDS,
  MFA_ACR_VALUES,
  MFA_AMR_VALUES,
  PLATFORM_WIDE_ADMIN_ROLES,
  ROLE_HIERARCHY_RANK,
  ROLE_PERMISSIONS_MAP,
} from "./constants";

export interface MfaStepUpStatus {
  verified: boolean;
  fresh: boolean;
  ageSeconds: number | null;
  maxAgeSeconds: number;
  amr: string[];
  acr: string | null;
  reason?: string;
}

export interface AdminSessionView {
  authenticated: boolean;
  user: {
    sub: string;
    globalUserId?: string;
    username?: string;
    email?: string;
    name?: string;
    emailVerified?: boolean;
  } | null;
  roles: string[];
  realmRoles: string[];
  clientRoles: Record<string, string[]>;
  organizationRoles: string[];
  organizationId?: string;
  permissions: string[];
  scopes: string[];
  mfa: MfaStepUpStatus;
  expiresAt: number | null;
  impersonationEnabled: boolean;
}

export function hasAdminConsoleAccess(session: AuthSession | null): boolean {
  if (!session) return false;
  return hasAnyRole(session, [...ADMIN_ALLOWED_ROLES]);
}

export function isPlatformAdmin(session: Pick<AdminSessionView, "roles"> | null): boolean {
  if (!session) return false;
  return session.roles.some((role) => PLATFORM_WIDE_ADMIN_ROLES.has(role));
}

export function getEffectiveAdminPermissions(
  session: Pick<AuthSession, "permissions" | "allRoles" | "organizationRoles" | "claims"> | null
): string[] {
  if (!session) return [];
  const perms = new Set<string>(session.permissions ?? []);
  const rawOrgRoles = session.claims?.org_roles;
  const extraOrgRoles = Array.isArray(rawOrgRoles)
    ? rawOrgRoles.filter((r): r is string => typeof r === "string")
    : [];

  for (const role of [...session.allRoles, ...session.organizationRoles, ...extraOrgRoles]) {
    const mapped = ROLE_PERMISSIONS_MAP[role];
    if (mapped) {
      for (const perm of mapped) {
        perms.add(perm);
      }
    }
  }
  return Array.from(perms).sort();
}

export function hasAdminPermission(
  sessionView: Pick<AdminSessionView, "permissions"> | null,
  permission: string
): boolean {
  if (!sessionView) return false;
  if (sessionView.permissions.includes("*") || sessionView.permissions.includes(permission)) {
    return true;
  }
  const [prefix] = permission.split(":");
  return Boolean(prefix && sessionView.permissions.includes(`${prefix}:*`));
}

export function getMaxHierarchyRank(roles: string[]): number {
  if (roles.length === 0) return 0;
  return Math.max(...roles.map((r) => ROLE_HIERARCHY_RANK[r] ?? 10));
}

export function checkAdminRouteAccess(
  session: AuthSession | null,
  requiredPermissions: string[] = [],
  nowMs = Date.now()
): RouteAccessResult {
  const baseCheck = checkRouteAccess(
    session,
    { roles: [...ADMIN_ALLOWED_ROLES] },
    nowMs
  );
  if (!baseCheck.allowed || !session) {
    return baseCheck;
  }
  if (requiredPermissions.length === 0) {
    return baseCheck;
  }

  const effective = getEffectiveAdminPermissions(session);
  const missing = requiredPermissions.filter((perm) => {
    if (effective.includes("*") || effective.includes(perm)) return false;
    const [prefix] = perm.split(":");
    return !(prefix && effective.includes(`${prefix}:*`));
  });

  if (missing.length > 0) {
    return {
      allowed: false,
      reason: "missing_permission",
      missing,
      session,
    };
  }
  return { allowed: true, session };
}

export function evaluateStepUpMfa(
  claims: Record<string, unknown> | null | undefined,
  maxAgeSeconds = DEFAULT_STEP_UP_MAX_AGE_SECONDS,
  nowMs = Date.now()
): MfaStepUpStatus {
  if (!claims) {
    return {
      verified: false,
      fresh: false,
      ageSeconds: null,
      maxAgeSeconds,
      amr: [],
      acr: null,
      reason: "No active session claims",
    };
  }

  const amrRaw = claims.amr;
  const amr = Array.isArray(amrRaw)
    ? amrRaw.map((v) => String(v).toLowerCase())
    : [];
  const acr =
    typeof claims.acr === "string" || typeof claims.acr === "number"
      ? String(claims.acr).toLowerCase()
      : null;

  const hasMfaEvidence =
    amr.some((method) => MFA_AMR_VALUES.has(method)) ||
    (acr !== null && MFA_ACR_VALUES.has(acr));

  if (!hasMfaEvidence) {
    return {
      verified: false,
      fresh: false,
      ageSeconds: null,
      maxAgeSeconds,
      amr,
      acr,
      reason: "MFA authentication context (amr/acr) not present",
    };
  }

  const authTimeRaw = claims.mfa_at ?? claims.auth_time;
  if (typeof authTimeRaw !== "number") {
    return {
      verified: true,
      fresh: false,
      ageSeconds: null,
      maxAgeSeconds,
      amr,
      acr,
      reason: "Authentication timestamp (auth_time) missing",
    };
  }

  const ageSeconds = Math.floor(nowMs / 1000 - authTimeRaw);
  const fresh = ageSeconds <= maxAgeSeconds && ageSeconds >= -60;
  return {
    verified: true,
    fresh,
    ageSeconds,
    maxAgeSeconds,
    amr,
    acr,
    reason: fresh
      ? undefined
      : `Step-up MFA verification is stale (${ageSeconds}s > ${maxAgeSeconds}s)`,
  };
}

export function isImpersonationAllowed(): boolean {
  return process.env.NEXT_PUBLIC_IMPERSONATION_ENABLED === "true";
}

const SECRET_KEY_PATTERN = /(secret|password|private_key|token|credential|api_key)/i;

export function findSecretLeaksInPublicEnv(
  env: Record<string, string | undefined>
): string[] {
  const violations: string[] = [];
  for (const [key, value] of Object.entries(env)) {
    if (!key.startsWith("NEXT_PUBLIC_")) continue;
    if (SECRET_KEY_PATTERN.test(key)) {
      violations.push(`Forbidden secret-like NEXT_PUBLIC env var name: ${key}`);
    }
    if (
      typeof value === "string" &&
      (value.includes("BEGIN PRIVATE KEY") ||
        value.includes("dev_admin_web_secret"))
    ) {
      violations.push(`Forbidden secret value detected in ${key}`);
    }
  }
  return violations;
}
