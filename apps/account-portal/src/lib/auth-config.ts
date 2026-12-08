import { OidcConfig } from "@himalo-org/auth-sdk";

export interface PortalAuthConfig {
  portalUrl: string;
  issuer: string;
  clientId: string;
  scopes: string[];
  apiProxyBase: string;
}

export function getPortalAuthConfig(): PortalAuthConfig {
  const portalUrl = process.env.NEXT_PUBLIC_PORTAL_URL ?? "http://localhost:3101";
  const issuer = process.env.NEXT_PUBLIC_OIDC_ISSUER ?? "http://localhost:8005/realms/lokoon";
  const clientId = process.env.NEXT_PUBLIC_OIDC_CLIENT_ID ?? "lokoon-account-portal";
  const rawScopes =
    process.env.NEXT_PUBLIC_OIDC_SCOPES ??
    "openid profile email lokoon-roles lokoon-identity aud-users users:read users:write";
  const apiProxyBase = process.env.NEXT_PUBLIC_API_PROXY_BASE ?? "/api/proxy";

  return {
    portalUrl,
    issuer: issuer.replace(/\/+$/, ""),
    clientId,
    scopes: rawScopes.split(/\s+/).filter(Boolean),
    apiProxyBase: apiProxyBase.replace(/\/+$/, ""),
  };
}

export function buildOidcClientConfig(
  overrides?: Partial<OidcConfig>
): OidcConfig {
  const cfg = getPortalAuthConfig();
  return {
    issuer: cfg.issuer,
    clientId: cfg.clientId,
    scopes: cfg.scopes,
    refreshSkewSeconds: 30,
    ...overrides,
  };
}
