export interface AdminServerConfig {
  appUrl: string;
  kcIssuerUrl: string;
  kcInternalUrl: string;
  kcRealm: string;
  clientId: string;
  clientSecret: string;
  sessionSecret: string;
  iamApiUrl: string;
  userServiceUrl: string;
  notificationServiceUrl: string;
  auditServiceUrl: string;
  gatewayUrl: string;
  stepUpMaxAgeSeconds: number;
  impersonationEnabled: boolean;
}

function assertServerOnly(): void {
  if (typeof window !== "undefined") {
    throw new Error("Server configuration must never be imported in browser code");
  }
}

export function getServerConfig(): AdminServerConfig {
  assertServerOnly();
  const kcRealm = process.env.AUTH_REALM ?? "lokoon";
  const kcIssuerUrl = (
    process.env.AUTH_ISSUER_URL ??
    process.env.NEXT_PUBLIC_AUTH_ISSUER ??
    `http://localhost:8005/realms/${kcRealm}`
  ).replace(/\/+$/, "");

  return {
    appUrl: (process.env.NEXT_PUBLIC_APP_URL ?? "http://localhost:3102").replace(
      /\/+$/,
      ""
    ),
    kcIssuerUrl,
    kcInternalUrl: (
      process.env.AUTH_INTERNAL_URL ?? "http://127.0.0.1:8005"
    ).replace(/\/+$/, ""),
    kcRealm,
    clientId: process.env.AUTH_CLIENT_ID ?? "lokoon-admin-web",
    clientSecret:
      process.env.AUTH_CLIENT_ADMIN_WEB_SECRET ?? "dev_admin_web_secret_change_me",
    sessionSecret:
      process.env.ADMIN_BFF_SESSION_SECRET ??
      "lokoon_dev_only_bff_session_secret_32bytes",
    iamApiUrl: (process.env.IAM_API_URL ?? "http://127.0.0.1:8001").replace(
      /\/+$/,
      ""
    ),
    userServiceUrl: (
      process.env.USER_SERVICE_URL ?? "http://127.0.0.1:8002"
    ).replace(/\/+$/, ""),
    notificationServiceUrl: (
      process.env.NOTIFICATION_SERVICE_URL ?? "http://127.0.0.1:8003"
    ).replace(/\/+$/, ""),
    auditServiceUrl: (
      process.env.AUDIT_SERVICE_URL ?? "http://127.0.0.1:8004"
    ).replace(/\/+$/, ""),
    gatewayUrl: (
      process.env.GATEWAY_URL ??
      process.env.NEXT_PUBLIC_GATEWAY_URL ??
      "http://127.0.0.1:8080"
    ).replace(/\/+$/, ""),
    stepUpMaxAgeSeconds: Number(process.env.STEP_UP_MAX_AGE_SECONDS ?? 900),
    impersonationEnabled: process.env.IMPERSONATION_ENABLED === "true",
  };
}
