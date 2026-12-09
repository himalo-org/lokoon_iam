import { buildSessionFromTokens, isTokenExpired } from "./jwt.js";
import { socialPopup, type SocialProvider } from "./social.js";
import { MemoryAuthStorage } from "./storage.js";
import {
  AuthEvent,
  AuthEventListener,
  AuthSdkError,
  AuthSession,
  AuthStorage,
  OidcConfig,
  OidcEndpoints,
  TokenResponsePayload,
} from "./types.js";

const DEFAULT_SCOPES = ["openid", "profile", "email"];
const SESSION_KEY = "session";
export const PASSKEY_GRANT = "urn:lokoon:params:oauth:grant-type:passkey";
export const SOCIAL_GRANT = "urn:lokoon:params:oauth:grant-type:social";

interface LockManagerLike {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>;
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
  /**
   * An admin required a passkey: after the `action_required` error with `passkey`, send its
   * `state` and the answer of `createPasskey(error.passkey.options)` (with the same credentials).
   */
  passkeyState?: string;
  passkeyCredential?: unknown;
  passkeyLabel?: string;
  /** Sign in with Google, Apple, Microsoft or GitHub instead of a password. */
  social?: SocialSignIn;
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
  /** Social sign-in set up here: provider ("google", "apple", "microsoft", "github") -> our client id there. */
  socialProviders: Record<string, string>;
}

/** A provider's sign-in from the app's own page: see `startSocialSignIn()`. */
export interface SocialSignIn {
  provider: SocialProvider;
  /** `social_state` from startSocialSignIn(). */
  state: string;
  /** Google, Apple, Microsoft: the ID token the provider's popup or native sheet returned. */
  idToken?: string;
  /** GitHub: the popup's `code`, and the callback URL the popup used. */
  code?: string;
  redirectUri?: string;
  /** Apple gives the name only to the app, the first time. */
  firstName?: string;
  lastName?: string;
}

/** A refused signIn(). `code`: invalid_grant | mfa_required | action_required | password_rejected. */
export class SignInError extends AuthSdkError {
  /** action_required: what the account still needs (CONFIGURE_TOTP, UPDATE_PASSWORD, VERIFY_EMAIL, ...). */
  readonly requiredActions: string[];
  /** CONFIGURE_TOTP: show `qrSvg` (or `uri`), then signIn again with `totpSecret: secret` and `otp`. */
  /** `key` is what a person types into an authenticator app (grouped base32); `secret` goes back to signIn. */
  readonly totp?: { secret: string; uri: string; qrSvg: string; key: string };
  /** The realm accepts a texted code as the second factor: signIn again with `sendPhoneCode`, then `phoneCode`. */
  readonly smsAvailable: boolean;
  /** The end of the number the code goes to, e.g. "•••• 78". */
  readonly phoneHint?: string;
  /** mfa_required: the account has a passkey; offer signInWithPasskey(). */
  readonly passkeyAvailable: boolean;
  /** action_required (webauthn-register-passwordless): create one, then signIn with passkeyState/passkeyCredential. */
  readonly passkey?: { options: PasskeyOptions; state: string };
  /** Set when a social sign-in needs more (mfa_required, action_required): resend it with the answer. */
  social?: SocialSignIn;

  constructor(code: string, message: string, status: number, body: Record<string, unknown>) {
    super(code, message, status);
    this.name = "SignInError";
    this.requiredActions = (body.required_actions as string[] | undefined) ?? [];
    this.smsAvailable = body.sms_available === true;
    this.passkeyAvailable = body.passkey_available === true;
    if (body.passkey_options && typeof body.passkey_state === "string") {
      this.passkey = { options: body.passkey_options as PasskeyOptions, state: body.passkey_state };
    }
    if (typeof body.phone_hint === "string") this.phoneHint = body.phone_hint;
    if (typeof body.totp_secret === "string") {
      const uri = String(body.totp_uri ?? "");
      this.totp = { secret: body.totp_secret, uri, qrSvg: String(body.totp_qr_svg ?? ""), key: totpKey(uri) };
    }
  }
}

/**
 * The key to type into an authenticator app, from an `otpauth://` link, in groups of 4
 * ("JBSW Y3DP ..."). Not the `secret` field: that is the server's own form of it.
 */
export function totpKey(uri: string): string {
  const m = /[?&]secret=([A-Z2-7]+)/i.exec(uri);
  return m?.[1] ? m[1].toUpperCase().replace(/(.{4})(?=.)/g, "$1 ") : "";
}

/** WebAuthn options as auth-service sends them: `{ publicKey: ... }` in the JSON (base64url) form. */
export interface PasskeyOptions {
  publicKey: Record<string, unknown>;
}

interface PublicKeyCredentialJsonApi {
  parseCreationOptionsFromJSON(json: unknown): CredentialCreationOptions["publicKey"];
  parseRequestOptionsFromJSON(json: unknown): CredentialRequestOptions["publicKey"];
}

function webAuthn(): { api: PublicKeyCredentialJsonApi; credentials: CredentialsContainer } {
  const pkc = (globalThis as { PublicKeyCredential?: PublicKeyCredentialJsonApi }).PublicKeyCredential;
  const credentials = (globalThis as { navigator?: { credentials?: CredentialsContainer } }).navigator?.credentials;
  if (!pkc?.parseCreationOptionsFromJSON || !credentials) {
    throw new AuthSdkError("passkeys_unsupported", "This browser can't use passkeys");
  }
  return { api: pkc, credentials };
}

/** Runs a browser prompt; closing it (or a timeout) is `passkey_cancelled`, not a failure. */
async function credentialJson(prompt: Promise<Credential | null>): Promise<unknown> {
  let cred: Credential | null;
  try {
    cred = await prompt;
  } catch (err) {
    const name = (err as { name?: string })?.name;
    if (name === "NotAllowedError" || name === "AbortError") cred = null;
    else throw err;
  }
  if (!cred) throw new AuthSdkError("passkey_cancelled", "No passkey was used");
  return (cred as Credential & { toJSON(): unknown }).toJSON();
}

/**
 * Runs the browser's "create a passkey" prompt for options from auth-service (sign-in's
 * `SignInError.passkey.options`, or the account API) and returns the answer to send back.
 * The page's origin must be listed in auth-service's WEBAUTHN_ORIGINS.
 */
export async function createPasskey(options: PasskeyOptions): Promise<unknown> {
  const { api, credentials } = webAuthn();
  return credentialJson(credentials.create({ publicKey: api.parseCreationOptionsFromJSON(options.publicKey) }));
}

/** Runs the browser's "use a passkey" prompt for sign-in options and returns the answer. */
export async function getPasskey(options: PasskeyOptions): Promise<unknown> {
  const { api, credentials } = webAuthn();
  return credentialJson(credentials.get({ publicKey: api.parseRequestOptionsFromJSON(options.publicKey) }));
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
    if (explicit?.tokenEndpoint) {
      this.endpointsCache = {
        issuer: explicit.issuer ?? this.config.issuer,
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
    if (typeof doc.token_endpoint !== "string") {
      throw new AuthSdkError("discovery_invalid", "OIDC discovery document missing token_endpoint");
    }
    this.endpointsCache = {
      issuer: doc.issuer,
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

  /**
   * Sign in from the app's own form (no redirect). Throws SignInError: `invalid_grant` (wrong
   * credentials or locked), `mfa_required` (call again with `otp` or `recoveryCode`),
   * `action_required` (see `requiredActions` / `totp`), `password_rejected` (new password refused).
   */
  /**
   * Step 1 of social sign-in: pass `nonce` to the provider (GitHub: as `state`), then call
   * `signIn({ social: { provider, state, idToken | code + redirectUri } })`. On mfa_required or
   * action_required, call signIn again with the same `social` plus the answer.
   */
  async startSocialSignIn(): Promise<{ nonce: string; state: string }> {
    const res = await this.fetchFn(`${this.config.issuer.replace(/\/+$/, "")}/login-actions/social`, {
      method: "POST",
      headers: { Accept: "application/json" },
    });
    if (!res.ok) throw new AuthSdkError("social_unavailable", `Social sign-in unavailable (${res.status})`, res.status);
    const body = (await res.json()) as { nonce: string; social_state: string };
    return { nonce: body.nonce, state: body.social_state };
  }

  async signIn(options: SignInOptions): Promise<AuthSession> {
    const endpoints = await this.getEndpoints();
    const form = new URLSearchParams({
      grant_type: options.social ? SOCIAL_GRANT : "password",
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
    if (options.passkeyState) form.set("passkey_state", options.passkeyState);
    if (options.passkeyCredential) form.set("passkey_credential", JSON.stringify(options.passkeyCredential));
    if (options.passkeyLabel) form.set("passkey_label", options.passkeyLabel);
    if (options.social) {
      const so = options.social;
      form.delete("username");
      form.delete("password");
      form.set("provider", so.provider);
      form.set("social_state", so.state);
      if (so.idToken) form.set("id_token", so.idToken);
      if (so.code) form.set("code", so.code);
      if (so.redirectUri) form.set("redirect_uri", so.redirectUri);
      if (so.firstName) form.set("first_name", so.firstName);
      if (so.lastName) form.set("last_name", so.lastName);
      try {
        return await this.tokenGrant(endpoints.tokenEndpoint, form);
      } catch (err) {
        if (err instanceof SignInError) err.social = so;
        throw err;
      }
    }
    return this.tokenGrant(endpoints.tokenEndpoint, form);
  }

  /**
   * "Sign in with Google / Apple / Microsoft / GitHub" from a click handler: the provider's popup,
   * then the social grant. `redirectUri` is this app's page that calls `completeSocialPopup()`.
   * On SignInError mfa_required / action_required, resend with `signIn({ social: err.social, otp })`.
   */
  async signInWithSocial(
    provider: SocialProvider,
    options: { redirectUri: string; tenant?: string; scopes?: string[] }
  ): Promise<AuthSession> {
    const clientId = (await this.getSignInOptions()).socialProviders?.[provider];
    if (!clientId) throw new AuthSdkError("unsupported_provider", `${provider} sign-in isn't set up here`);
    const { nonce, state } = await this.startSocialSignIn();
    const got = await socialPopup(provider, { clientId, redirectUri: options.redirectUri, nonce, tenant: options.tenant });
    const social: SocialSignIn = {
      provider, state, ...got, redirectUri: provider === "github" ? options.redirectUri : undefined,
    };
    return this.signIn({ social, scopes: options.scopes });
  }

  /**
   * "Sign in with a passkey" from the app's own form: no username, no password, and it counts as
   * two factors. Runs the browser's passkey prompt; throws SignInError `invalid_grant` if the
   * passkey isn't accepted, or AuthSdkError `passkey_cancelled` / `passkeys_unsupported`.
   */
  async signInWithPasskey(options?: { scopes?: string[] }): Promise<AuthSession> {
    const endpoints = await this.getEndpoints();
    const res = await this.fetchFn(`${this.config.issuer.replace(/\/+$/, "")}/login-actions/passkey`, {
      method: "POST",
      headers: { Accept: "application/json" },
    });
    if (!res.ok) throw new AuthSdkError("passkey_unavailable", `Passkey sign-in unavailable (${res.status})`, res.status);
    const challenge = (await res.json()) as { options: PasskeyOptions; passkey_state: string };
    const answer = await getPasskey(challenge.options);
    const form = new URLSearchParams({
      grant_type: PASSKEY_GRANT,
      client_id: this.config.clientId,
      scope: (options?.scopes ?? this.config.scopes ?? DEFAULT_SCOPES).join(" "),
      passkey_state: challenge.passkey_state,
      passkey_credential: JSON.stringify(answer),
    });
    return this.tokenGrant(endpoints.tokenEndpoint, form);
  }

  private async tokenGrant(tokenEndpoint: string, form: URLSearchParams): Promise<AuthSession> {
    const res = await this.fetchFn(tokenEndpoint, {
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

  /** Signs out: revokes the refresh token and ends the server session. Nothing redirects. */
  async logout(): Promise<void> {
    const session = this.getSession();
    const endpoints = await this.getEndpoints();
    const base = `${this.config.issuer.replace(/\/+$/, "")}/protocol/openid-connect`;
    const post = async (url: string, fields: Record<string, string>) => {
      try {
        await this.fetchFn(url, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams(fields).toString(),
        });
      } catch {
        // Best-effort: the local session is always cleared.
      }
    };
    if (session?.refreshToken) {
      await post(endpoints.revocationEndpoint ?? `${base}/revoke`, {
        client_id: this.config.clientId,
        token: session.refreshToken,
        token_type_hint: "refresh_token",
      });
    }
    if (session?.idToken) {
      await post(endpoints.endSessionEndpoint ?? `${base}/logout`, { id_token_hint: session.idToken });
    }
    this.clearSession();
    this.emit({ type: "logged_out", session: null });
  }
}

export interface CreateRealmConfigOptions {
  baseUrl: string;
  realm: string;
  clientId: string;
  scopes?: string[];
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
    scopes: options.scopes,
    storage: options.storage,
    fetchFn: options.fetchFn,
    endpoints: {
      issuer,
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
