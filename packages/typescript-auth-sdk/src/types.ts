export interface OidcEndpoints {
  authorizationEndpoint: string;
  tokenEndpoint: string;
  endSessionEndpoint?: string;
  revocationEndpoint?: string;
  userinfoEndpoint?: string;
  jwksUri?: string;
  issuer: string;
}

export interface OidcConfig {
  issuer: string;
  clientId: string;
  /** Only for the redirect flow (buildLoginUrl); apps with their own sign-in form use signIn(). */
  redirectUri?: string;
  postLogoutRedirectUri?: string;
  scopes?: string[];
  audience?: string;
  /** Optional explicit endpoints to bypass OIDC discovery fetch. */
  endpoints?: Partial<OidcEndpoints>;
  /** Proactive refresh skew in seconds before access token expiry (default: 30s). */
  refreshSkewSeconds?: number;
  /** Custom fetch implementation (defaults to globalThis.fetch). */
  fetchFn?: typeof fetch;
  /** Session storage backend (defaults to MemoryAuthStorage). */
  storage?: AuthStorage;
}

export interface TokenResponsePayload {
  access_token: string;
  refresh_token?: string;
  id_token?: string;
  token_type?: string;
  expires_in?: number;
  refresh_expires_in?: number;
  scope?: string;
}

export interface UserClaims {
  sub: string;
  iss?: string;
  aud?: string | string[];
  exp?: number;
  iat?: number;
  nbf?: number;
  nonce?: string;
  preferred_username?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  global_user_id?: string;
  organization_id?: string;
  org_id?: string;
  organization_roles?: string[];
  realm_access?: {
    roles?: string[];
  };
  resource_access?: Record<string, { roles?: string[] }>;
  roles?: string[];
  permissions?: string[];
  scope?: string;
  [key: string]: unknown;
}

export interface AuthSession {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  tokenType: string;
  expiresAt: number; // Unix epoch ms
  refreshExpiresAt?: number; // Unix epoch ms
  scopes: string[];
  claims: UserClaims;
  realmRoles: string[];
  clientRoles: Record<string, string[]>;
  allRoles: string[];
  permissions: string[];
  organizationId?: string;
  organizationRoles: string[];
}

export interface PkceState {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  returnTo?: string;
  createdAt: number;
}

export interface AuthStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export type AuthEventType =
  | "session_updated"
  | "session_expired"
  | "logged_out"
  | "refresh_failed";

export interface AuthEvent {
  type: AuthEventType;
  session: AuthSession | null;
  error?: Error;
}

export type AuthEventListener = (event: AuthEvent) => void;

export class AuthSdkError extends Error {
  readonly code: string;
  readonly status?: number;

  constructor(code: string, message: string, status?: number) {
    super(message);
    this.name = "AuthSdkError";
    this.code = code;
    this.status = status;
  }
}
