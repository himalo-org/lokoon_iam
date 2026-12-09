import { buildSessionFromTokens, decodeJwtPayload, isTokenExpired } from "./jwt.js";
import {
  generateCodeChallenge,
  generateCodeVerifier,
  generateRandomToken,
} from "./pkce.js";
import { MemoryAuthStorage } from "./storage.js";
import {
  AuthEvent,
  AuthEventListener,
  AuthSdkError,
  AuthSession,
  AuthStorage,
  OidcConfig,
  OidcEndpoints,
  PkceState,
  TokenResponsePayload,
} from "./types.js";

const DEFAULT_SCOPES = ["openid", "profile", "email"];
const SESSION_KEY = "session";
const PKCE_KEY = "pkce_state";

interface LockManagerLike {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>;
}

export interface LoginUrlOptions {
  scopes?: string[];
  prompt?: "none" | "login" | "consent" | "select_account";
  loginHint?: string;
  acrValues?: string;
  returnTo?: string;
  extraParams?: Record<string, string>;
}

/** Credentials from the app's own sign-in form. */
export interface SignInOptions {
  /** Username or email, with `password`. Or leave both out and sign in with `phone` + `phoneCode`. */
  username?: string;
  password?: string;
  /**
   * A phone number (E.164, e.g. +9779812345678) with the `phoneCode` texted by requestPhoneCode().
   * Where the realm allows phone sign-up, a number without an account gets one.
   */
  phone?: string;
  /** The texted code: for `phone` sign-in, or as the second factor after `sendPhoneCode`. */
  phoneCode?: string;
  /** After a `mfa_required` / `action_required` error with `smsAvailable`: text a code to the account's number. */
  sendPhoneCode?: boolean;
  /** Authenticator code; send after a `mfa_required` error. */
  otp?: string;
  /** One-time recovery code instead of `otp`. */
  recoveryCode?: string;
  /** Enrollment: the `totp.secret` from an `action_required` error, sent with the first `otp`. */
  totpSecret?: string;
  /** Sets a new password when the account must change it (UPDATE_PASSWORD). */
  newPassword?: string;
  scopes?: string[];
  /** "2" (or "mfa") demands a second factor even if the user's policy doesn't. */
  acrValues?: string;
}

/** The app's sign-up form. `username` is optional (the email is used). */
export interface SignUpDetails {
  email: string;
  password: string;
  username?: string;
  firstName?: string;
  lastName?: string;
}

/** What a realm allows; from getSignInOptions(). */
export interface SignInFormOptions {
  registrationAllowed: boolean;
  resetPasswordAllowed: boolean;
  /** Sign in with a code texted to the account's verified number. */
  phoneLogin: boolean;
  /** A code texted to a number without an account creates one. */
  phoneRegistration: boolean;
  /** A texted code can be the second factor. */
  smsSecondFactor: boolean;
}

/** A refused signIn(). `code`: invalid_grant | mfa_required | action_required | password_rejected. */
export class SignInError extends AuthSdkError {
  /** action_required: what the account still needs (CONFIGURE_TOTP, UPDATE_PASSWORD, VERIFY_EMAIL, ...). */
  readonly requiredActions: string[];
  /** CONFIGURE_TOTP: show `qrSvg` (or `uri`), then signIn again with `totpSecret: secret` and `otp`. */
  readonly totp?: { secret: string; uri: string; qrSvg: string };
  /** The realm accepts a texted code as the second factor: signIn again with `sendPhoneCode`, then `phoneCode`. */
  readonly smsAvailable: boolean;
  /** The end of the number the code goes to, e.g. "•••• 78". */
  readonly phoneHint?: string;

  constructor(code: string, message: string, status: number, body: Record<string, unknown>) {
    super(code, message, status);
    this.name = "SignInError";
    this.requiredActions = (body.required_actions as string[] | undefined) ?? [];
    this.smsAvailable = body.sms_available === true;
    if (typeof body.phone_hint === "string") this.phoneHint = body.phone_hint;
    if (typeof body.totp_secret === "string") {
      this.totp = {
        secret: body.totp_secret,
        uri: String(body.totp_uri ?? ""),
        qrSvg: String(body.totp_qr_svg ?? ""),
      };
    }
  }
}

export interface LogoutUrlOptions {
  postLogoutRedirectUri?: string;
  state?: string;
}

export class LokoonAuthClient {
  private readonly config: OidcConfig;
  private readonly storage: AuthStorage;
  private readonly fetchFn: typeof fetch;
  private readonly refreshSkewSeconds: number;
  private readonly listeners = new Set<AuthEventListener>();
  private endpointsCache: OidcEndpoints | null = null;
  private refreshInFlight: Promise<AuthSession> | null = null;

  constructor(config: OidcConfig) {
    if (!config.issuer || !config.clientId) {
      throw new AuthSdkError("invalid_config", "OidcConfig requires issuer and clientId");
    }
    this.config = config;
    this.storage = config.storage ?? new MemoryAuthStorage();
    this.fetchFn = config.fetchFn ?? globalThis.fetch.bind(globalThis);
    this.refreshSkewSeconds = config.refreshSkewSeconds ?? 30;
  }

  subscribe(listener: AuthEventListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(event: AuthEvent): void {
    for (const listener of this.listeners) {
      listener(event);
    }
  }

  async getEndpoints(): Promise<OidcEndpoints> {
    if (this.endpointsCache) {
      return this.endpointsCache;
    }
    const explicit = this.config.endpoints;
    if (explicit?.authorizationEndpoint && explicit?.tokenEndpoint) {
      this.endpointsCache = {
        issuer: explicit.issuer ?? this.config.issuer,
        authorizationEndpoint: explicit.authorizationEndpoint,
        tokenEndpoint: explicit.tokenEndpoint,
        endSessionEndpoint: explicit.endSessionEndpoint,
        revocationEndpoint: explicit.revocationEndpoint,
        userinfoEndpoint: explicit.userinfoEndpoint,
        jwksUri: explicit.jwksUri,
      };
      return this.endpointsCache;
    }

    const issuerBase = this.config.issuer.replace(/\/+$/, "");
    const discoveryUrl = `${issuerBase}/.well-known/openid-configuration`;
    const res = await this.fetchFn(discoveryUrl, {
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      throw new AuthSdkError(
        "discovery_failed",
        `OIDC discovery failed with status ${res.status}`,
        res.status
      );
    }
    const doc = (await res.json()) as Record<string, unknown>;
    // OIDC Discovery 4.3: the document must name the issuer we asked for (mix-up protection).
    if (typeof doc.issuer !== "string" || doc.issuer.replace(/\/+$/, "") !== issuerBase) {
      throw new AuthSdkError("discovery_invalid", "OIDC discovery issuer does not match the configured issuer");
    }
    if (
      typeof doc.authorization_endpoint !== "string" ||
      typeof doc.token_endpoint !== "string"
    ) {
      throw new AuthSdkError(
        "discovery_invalid",
        "OIDC discovery document missing authorization_endpoint or token_endpoint"
      );
    }
    this.endpointsCache = {
      issuer: doc.issuer,
      authorizationEndpoint: doc.authorization_endpoint,
      tokenEndpoint: doc.token_endpoint,
      endSessionEndpoint:
        explicit?.endSessionEndpoint ??
        (typeof doc.end_session_endpoint === "string" ? doc.end_session_endpoint : undefined),
      revocationEndpoint:
        explicit?.revocationEndpoint ??
        (typeof doc.revocation_endpoint === "string" ? doc.revocation_endpoint : undefined),
      userinfoEndpoint:
        explicit?.userinfoEndpoint ??
        (typeof doc.userinfo_endpoint === "string" ? doc.userinfo_endpoint : undefined),
      jwksUri:
        explicit?.jwksUri ??
        (typeof doc.jwks_uri === "string" ? doc.jwks_uri : undefined),
    };
    return this.endpointsCache;
  }

  async buildLoginUrl(options?: LoginUrlOptions): Promise<{ url: string; state: string }> {
    const redirectUri = this.config.redirectUri;
    if (!redirectUri) {
      throw new AuthSdkError("invalid_config", "buildLoginUrl needs OidcConfig.redirectUri");
    }
    const endpoints = await this.getEndpoints();
    const codeVerifier = generateCodeVerifier();
    const codeChallenge = await generateCodeChallenge(codeVerifier);
    const state = generateRandomToken(24);
    const nonce = generateRandomToken(24);

    const pkceState: PkceState = {
      state,
      nonce,
      codeVerifier,
      redirectUri,
      returnTo: options?.returnTo,
      createdAt: Date.now(),
    };
    this.storage.setItem(PKCE_KEY, JSON.stringify(pkceState));

    const scopes = options?.scopes ?? this.config.scopes ?? DEFAULT_SCOPES;
    const url = new URL(endpoints.authorizationEndpoint);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.config.clientId);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("scope", scopes.join(" "));
    url.searchParams.set("state", state);
    url.searchParams.set("nonce", nonce);
    url.searchParams.set("code_challenge", codeChallenge);
    url.searchParams.set("code_challenge_method", "S256");
    if (this.config.audience) {
      url.searchParams.set("audience", this.config.audience);
    }
    if (options?.prompt) url.searchParams.set("prompt", options.prompt);
    if (options?.loginHint) url.searchParams.set("login_hint", options.loginHint);
    if (options?.acrValues) url.searchParams.set("acr_values", options.acrValues);
    if (options?.extraParams) {
      for (const [k, v] of Object.entries(options.extraParams)) {
        url.searchParams.set(k, v);
      }
    }
    return { url: url.toString(), state };
  }

  async handleCallback(callbackUrl: string | URL): Promise<{ session: AuthSession; returnTo: string }> {
    const parsed = typeof callbackUrl === "string" ? new URL(callbackUrl) : callbackUrl;
    const error = parsed.searchParams.get("error");
    if (error) {
      const desc = parsed.searchParams.get("error_description") ?? error;
      throw new AuthSdkError("oidc_callback_error", desc);
    }

    const code = parsed.searchParams.get("code");
    const state = parsed.searchParams.get("state");
    if (!code || !state) {
      throw new AuthSdkError("invalid_callback", "Callback URL missing code or state parameter");
    }

    const rawPkce = this.storage.getItem(PKCE_KEY);
    if (!rawPkce) {
      throw new AuthSdkError("missing_pkce_state", "PKCE transaction state not found");
    }
    const pkce = JSON.parse(rawPkce) as PkceState;
    if (pkce.state !== state) {
      // Keep the pending login: a stray or forged callback must not cancel it.
      throw new AuthSdkError("state_mismatch", "OIDC state mismatch (possible CSRF)");
    }
    this.storage.removeItem(PKCE_KEY);

    const endpoints = await this.getEndpoints();
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: this.config.clientId,
      code,
      redirect_uri: pkce.redirectUri,
      code_verifier: pkce.codeVerifier,
    });

    const res = await this.fetchFn(endpoints.tokenEndpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: form.toString(),
    });
    if (!res.ok) {
      const errText = await res.text();
      throw new AuthSdkError(
        "token_exchange_failed",
        `Authorization code exchange failed (${res.status}): ${errText}`,
        res.status
      );
    }
    const tokens = (await res.json()) as TokenResponsePayload;
    if (!tokens.access_token) {
      throw new AuthSdkError("invalid_token_response", "Token response missing access_token");
    }

    if (tokens.id_token) {
      const idClaims = decodeJwtPayload(tokens.id_token);
      if (idClaims.nonce !== pkce.nonce) {
        throw new AuthSdkError("nonce_mismatch", "ID token nonce is missing or does not match transaction");
      }
      if (idClaims.iss !== endpoints.issuer) {
        throw new AuthSdkError("issuer_mismatch", "ID token issuer mismatch");
      }
    }

    const session = buildSessionFromTokens(tokens);
    this.saveSession(session);
    return { session, returnTo: safeReturnPath(pkce.returnTo) };
  }

  /**
   * Sign in from the app's own form (no redirect). Throws SignInError: `invalid_grant` (wrong
   * credentials or locked), `mfa_required` (call again with `otp` or `recoveryCode`),
   * `action_required` (see `requiredActions` / `totp`), `password_rejected` (new password refused).
   */
  async signIn(options: SignInOptions): Promise<AuthSession> {
    const endpoints = await this.getEndpoints();
    const form = new URLSearchParams({
      grant_type: "password",
      client_id: this.config.clientId,
      username: options.username ?? "",
      password: options.password ?? "",
      scope: (options.scopes ?? this.config.scopes ?? DEFAULT_SCOPES).join(" "),
    });
    if (options.phone) form.set("phone", options.phone);
    if (options.phoneCode) form.set("phone_code", options.phoneCode);
    if (options.sendPhoneCode) form.set("send_phone_code", "true");
    if (options.otp) form.set("otp", options.otp);
    if (options.recoveryCode) form.set("recovery_code", options.recoveryCode);
    if (options.acrValues) form.set("acr_values", options.acrValues);
    if (options.totpSecret) form.set("totp_secret", options.totpSecret);
    if (options.newPassword) form.set("new_password", options.newPassword);
    const res = await this.fetchFn(endpoints.tokenEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: form.toString(),
    });
    const body = (await res.json().catch(() => ({}))) as TokenResponsePayload & Record<string, unknown>;
    if (!res.ok || !body.access_token) {
      throw new SignInError(
        typeof body.error === "string" ? body.error : "sign_in_failed",
        typeof body.error_description === "string" ? body.error_description : `Sign-in failed (${res.status})`,
        res.status,
        body
      );
    }
    const session = buildSessionFromTokens(body);
    this.saveSession(session);
    return session;
  }

  /**
   * Sign-up from the app's own form (no redirect). Resolves `{ verifyEmail }`: when true, a link was
   * mailed and signIn() throws `action_required` (VERIFY_EMAIL) until it's opened. Throws
   * `account_exists` (409), `invalid_registration` (with `errors`), or `registration_disabled`.
   */
  async signUp(details: SignUpDetails): Promise<{ verifyEmail: boolean }> {
    const res = await this.fetchFn(`${this.config.issuer.replace(/\/+$/, "")}/login-actions/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(details),
    });
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      throw new SignInError(
        typeof body.error === "string" ? body.error : "sign_up_failed",
        typeof body.error_description === "string" ? body.error_description : `Sign-up failed (${res.status})`,
        res.status,
        body
      );
    }
    return { verifyEmail: body.verify_email === true };
  }

  /**
   * "Forgot password?": mails the user a reset link. Resolves the same way whether or not the
   * account exists (no account discovery).
   */
  async forgotPassword(username: string): Promise<void> {
    const res = await this.fetchFn(`${this.config.issuer.replace(/\/+$/, "")}/login-actions/forgot-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username }),
    });
    if (!res.ok) {
      throw new AuthSdkError("forgot_password_failed", `Could not send the reset email (${res.status})`, res.status);
    }
  }

  /**
   * "Text me a code": sends a sign-in code to a verified phone number (or a sign-up code to a new
   * one, where the realm allows it). Resolves the same way whether or not an account has that number.
   * Throws `invalid_phone` for numbers not in E.164 form, `phone_sign_in_disabled` if the realm is off.
   */
  async requestPhoneCode(phone: string): Promise<void> {
    const res = await this.fetchFn(`${this.config.issuer.replace(/\/+$/, "")}/login-actions/phone-code`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { error?: string; error_description?: string };
      throw new AuthSdkError(body.error ?? "phone_code_failed", body.error_description ?? `Could not send the code (${res.status})`, res.status);
    }
  }

  /** What this realm's sign-in form should offer; its developer chooses (Admin API realm settings). */
  async getSignInOptions(): Promise<SignInFormOptions> {
    const res = await this.fetchFn(`${this.config.issuer.replace(/\/+$/, "")}/login-actions/sign-in-options`, {
      headers: { Accept: "application/json" },
    });
    if (!res.ok) throw new AuthSdkError("sign_in_options_failed", `Could not load sign-in options (${res.status})`, res.status);
    return (await res.json()) as SignInFormOptions;
  }

  getSession(): AuthSession | null {
    const raw = this.storage.getItem(SESSION_KEY);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as AuthSession;
    } catch {
      this.storage.removeItem(SESSION_KEY);
      return null;
    }
  }

  saveSession(session: AuthSession): void {
    this.storage.setItem(SESSION_KEY, JSON.stringify(session));
    this.emit({ type: "session_updated", session });
  }

  clearSession(): void {
    this.storage.removeItem(SESSION_KEY);
    this.storage.removeItem(PKCE_KEY);
  }

  isAuthenticated(nowMs = Date.now()): boolean {
    const session = this.getSession();
    if (!session) return false;
    return !isTokenExpired(session.expiresAt, this.refreshSkewSeconds, nowMs);
  }

  async getValidAccessToken(): Promise<string> {
    const session = this.getSession();
    if (!session) {
      throw new AuthSdkError("unauthenticated", "No active authentication session");
    }
    if (!isTokenExpired(session.expiresAt, this.refreshSkewSeconds)) {
      return session.accessToken;
    }
    const refreshed = await this.silentRefresh();
    return refreshed.accessToken;
  }

  /**
   * Single-flight silent refresh using refresh_token rotation, across tabs too: with shared
   * storage, two tabs refreshing at once would present the same rotated refresh token twice, and
   * auth-service treats that as theft and revokes the session. A Web Lock serializes them; the
   * tab that waited then sees the rotated session and reuses it.
   */
  async silentRefresh(): Promise<AuthSession> {
    if (this.refreshInFlight) {
      return this.refreshInFlight;
    }
    const seen = this.getSession()?.refreshToken;
    const run = () => this.performRefresh(seen);
    const locks = (globalThis as { navigator?: { locks?: LockManagerLike } }).navigator?.locks;
    const p = locks?.request
      ? locks.request(`lokoon-auth-refresh:${this.config.clientId}`, run)
      : run();
    this.refreshInFlight = p.finally(() => {
      this.refreshInFlight = null;
    });
    return this.refreshInFlight;
  }

  private async performRefresh(seenRefreshToken?: string): Promise<AuthSession> {
    const session = this.getSession();
    if (session?.refreshToken && seenRefreshToken && session.refreshToken !== seenRefreshToken) {
      return session; // another tab rotated it while we waited for the lock
    }
    if (!session?.refreshToken) {
      this.clearSession();
      const err = new AuthSdkError("refresh_unavailable", "No refresh token available");
      this.emit({ type: "session_expired", session: null, error: err });
      throw err;
    }
    if (session.refreshExpiresAt && Date.now() >= session.refreshExpiresAt) {
      this.clearSession();
      const err = new AuthSdkError("refresh_expired", "Refresh token has expired");
      this.emit({ type: "session_expired", session: null, error: err });
      throw err;
    }

    const endpoints = await this.getEndpoints();
    const form = new URLSearchParams({
      grant_type: "refresh_token",
      client_id: this.config.clientId,
      refresh_token: session.refreshToken,
    });

    const res = await this.fetchFn(endpoints.tokenEndpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: form.toString(),
    });
    if (!res.ok) {
      // Only 400/401 (invalid_grant, revoked/expired refresh token) end the session. A 5xx or
      // 429 while auth-service restarts is transient: keep the session so the next call can retry.
      if (res.status !== 400 && res.status !== 401) {
        throw new AuthSdkError(
          "refresh_unavailable",
          `Silent refresh temporarily unavailable (status ${res.status})`,
          res.status
        );
      }
      this.clearSession();
      const err = new AuthSdkError(
        "refresh_failed",
        `Silent refresh failed with status ${res.status}`,
        res.status
      );
      this.emit({ type: "refresh_failed", session: null, error: err });
      throw err;
    }

    const payload = (await res.json()) as TokenResponsePayload;
    const updated = buildSessionFromTokens({
      ...payload,
      refresh_token: payload.refresh_token ?? session.refreshToken,
      id_token: payload.id_token ?? session.idToken,
    });
    this.saveSession(updated);
    return updated;
  }

  async buildLogoutUrl(options?: LogoutUrlOptions): Promise<string> {
    const endpoints = await this.getEndpoints();
    const session = this.getSession();
    const endSession = endpoints.endSessionEndpoint ?? `${this.config.issuer.replace(/\/+$/, "")}/protocol/openid-connect/logout`;
    const url = new URL(endSession);
    url.searchParams.set("client_id", this.config.clientId);
    if (session?.idToken) {
      url.searchParams.set("id_token_hint", session.idToken);
    }
    const postLogout = options?.postLogoutRedirectUri ?? this.config.postLogoutRedirectUri;
    if (postLogout) {
      url.searchParams.set("post_logout_redirect_uri", postLogout);
    }
    if (options?.state) {
      url.searchParams.set("state", options.state);
    }
    return url.toString();
  }

  async logout(options?: LogoutUrlOptions): Promise<string> {
    const session = this.getSession();
    const logoutUrl = await this.buildLogoutUrl(options);
    const endpoints = await this.getEndpoints();

    if (session?.refreshToken && endpoints.revocationEndpoint) {
      try {
        const form = new URLSearchParams({
          client_id: this.config.clientId,
          token: session.refreshToken,
          token_type_hint: "refresh_token",
        });
        await this.fetchFn(endpoints.revocationEndpoint, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: form.toString(),
        });
      } catch {
        // Best-effort revocation; local session is always cleared
      }
    }

    if (session?.idToken) {
      // End the server session too (it has no browser cookie when signIn() created it).
      try {
        const form = new URLSearchParams({ client_id: this.config.clientId, id_token_hint: session.idToken });
        const endSession = new URL(logoutUrl);
        endSession.search = "";
        await this.fetchFn(endSession, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: form.toString(),
        });
      } catch {
        // Best-effort, like revocation
      }
    }

    this.clearSession();
    this.emit({ type: "logged_out", session: null });
    return logoutUrl;
  }
}

export interface CreateRealmConfigOptions {
  baseUrl: string;
  realm: string;
  clientId: string;
  redirectUri?: string;
  postLogoutRedirectUri?: string;
  scopes?: string[];
  audience?: string;
  storage?: AuthStorage;
  fetchFn?: typeof fetch;
}

/**
 * Create an OidcConfig bound to a specific auth-service realm ('lokoon' for shared SSO,
 * or an app-dedicated realm for isolated credentials and sessions).
 */
export function createIdpRealmConfig(options: CreateRealmConfigOptions): OidcConfig {
  const base = options.baseUrl.replace(/\/+$/, "");
  const cleanRealm = options.realm.replace(/^\/+|\/+$/g, "");
  if (!base || !cleanRealm) {
    throw new AuthSdkError("invalid_config", "baseUrl and realm must be non-empty");
  }
  const issuer = `${base}/realms/${cleanRealm}`;
  const oidcBase = `${issuer}/protocol/openid-connect`;
  return {
    issuer,
    clientId: options.clientId,
    redirectUri: options.redirectUri,
    postLogoutRedirectUri: options.postLogoutRedirectUri,
    scopes: options.scopes,
    audience: options.audience,
    storage: options.storage,
    fetchFn: options.fetchFn,
    endpoints: {
      issuer,
      authorizationEndpoint: `${oidcBase}/auth`,
      tokenEndpoint: `${oidcBase}/token`,
      endSessionEndpoint: `${oidcBase}/logout`,
      revocationEndpoint: `${oidcBase}/revoke`,
      userinfoEndpoint: `${oidcBase}/userinfo`,
      jwksUri: `${oidcBase}/certs`,
    },
  };
}

/**
 * Reduce a post-login return target to a same-origin path ("/" if it points anywhere else).
 * Resolves like a browser does, so `/\evil.com`, `/<TAB>/evil.com` and `//evil.com` are rejected.
 */
export function safeReturnPath(raw: string | undefined | null): string {
  if (!raw) return "/";
  const base = "https://return-path.invalid";
  try {
    const url = new URL(raw, base);
    if (url.origin !== base) return "/";
    return `/${url.pathname.replace(/^\/+/, "")}${url.search}${url.hash}`;
  } catch {
    return "/";
  }
}
