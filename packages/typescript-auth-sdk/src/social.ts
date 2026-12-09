import { generateRandomToken } from "./pkce.js";
import { AuthSdkError } from "./types.js";

export type SocialProvider = "google" | "apple" | "microsoft" | "github";

/** What the provider's popup handed back: an ID token, or GitHub's code. */
export interface SocialResult {
  idToken?: string;
  code?: string;
  firstName?: string;
  lastName?: string;
}

export interface SocialPopupOptions {
  /** Our app's client id at the provider (getSignInOptions().socialProviders[provider]). */
  clientId: string;
  /**
   * A page of this app (same origin) that calls `completeSocialPopup()`, registered at the
   * provider as a redirect URI. Only the popup visits it; the app's own page never navigates.
   */
  redirectUri: string;
  /** From startSocialSignIn(). */
  nonce: string;
  /** Microsoft: tenant ("common" by default: work and personal accounts). */
  tenant?: string;
}

const MESSAGE = "lokoon-social";

/** The provider's sign-in page for the popup. */
export function socialAuthorizeUrl(provider: SocialProvider, o: SocialPopupOptions, state: string): string {
  const q = (base: string, params: Record<string, string>) => `${base}?${new URLSearchParams(params)}`;
  const common = { client_id: o.clientId, redirect_uri: o.redirectUri, state };
  switch (provider) {
    case "google":
      return q("https://accounts.google.com/o/oauth2/v2/auth", {
        ...common, response_type: "id_token", scope: "openid email profile", nonce: o.nonce, prompt: "select_account",
      });
    case "microsoft":
      return q(`https://login.microsoftonline.com/${encodeURIComponent(o.tenant ?? "common")}/oauth2/v2.0/authorize`, {
        ...common, response_type: "id_token", response_mode: "fragment", scope: "openid email profile", nonce: o.nonce,
      });
    case "github":
      return q("https://github.com/login/oauth/authorize", { ...common, scope: "read:user user:email" });
    default:
      throw new AuthSdkError("unsupported_provider", `No popup sign-in for ${provider}`);
  }
}

interface AppleJs {
  auth: {
    init(o: Record<string, unknown>): void;
    signIn(): Promise<{
      authorization: { id_token: string };
      user?: { name?: { firstName?: string; lastName?: string } };
    }>;
  };
}

/**
 * Opens the provider's sign-in in a popup and resolves with what it handed back. Apple uses Apple's
 * own script (load https://appleid.cdn-apple.com/appleauth/static/jsapi/appleid/1/en_US/appleid.auth.js
 * first). Throws AuthSdkError `social_cancelled` if the popup is closed, `popup_blocked` if the
 * browser blocked it: call this from a click handler.
 */
export async function socialPopup(provider: SocialProvider, o: SocialPopupOptions): Promise<SocialResult> {
  if (provider === "apple") {
    const apple = (globalThis as { AppleID?: AppleJs }).AppleID;
    if (!apple) throw new AuthSdkError("apple_script_missing", "Load Apple's sign-in script first");
    apple.auth.init({ clientId: o.clientId, scope: "name email", redirectURI: o.redirectUri, usePopup: true, nonce: o.nonce });
    try {
      const r = await apple.auth.signIn();
      return { idToken: r.authorization.id_token, firstName: r.user?.name?.firstName, lastName: r.user?.name?.lastName };
    } catch (err) {
      throw new AuthSdkError("social_cancelled", `Apple sign-in didn't finish: ${String((err as { error?: string })?.error ?? err)}`);
    }
  }
  const state = generateRandomToken(16);
  const popup = window.open(socialAuthorizeUrl(provider, o, state), MESSAGE, "popup,width=500,height=650");
  if (!popup) throw new AuthSdkError("popup_blocked", "The browser blocked the sign-in window");
  const params = await waitForPopup(popup, state);
  popup.close();
  if (params.state !== state) throw new AuthSdkError("social_state_mismatch", "The sign-in window answered for another sign-in");
  if (params.error) throw new AuthSdkError("social_cancelled", params.error_description || params.error);
  if (provider === "github") {
    if (!params.code) throw new AuthSdkError("social_failed", "GitHub returned no code");
    return { code: params.code };
  }
  if (!params.id_token) throw new AuthSdkError("social_failed", "The provider returned no ID token");
  return { idToken: params.id_token };
}

/**
 * Waits for the callback page's answer. Google's sign-in pages send `Cross-Origin-Opener-Policy:
 * same-origin`, which cuts the link to the popup: `popup.closed` turns true while the user is still
 * signing in, and the callback page has no `window.opener`. So the answer also comes over a
 * same-origin BroadcastChannel, and "closed" only counts as cancelled once this page has focus again
 * (the user closed the popup or came back to it) and no answer follows.
 */
function waitForPopup(popup: Window, state: string, timeoutMs = 10 * 60_000): Promise<Record<string, string>> {
  return new Promise((resolve, reject) => {
    const channel = typeof BroadcastChannel === "function" ? new BroadcastChannel(MESSAGE) : null;
    let settled = false;
    const finish = (err: AuthSdkError | null, params?: Record<string, string>) => {
      if (settled) return;
      settled = true;
      window.removeEventListener("message", onMessage);
      window.removeEventListener("focus", onFocus);
      channel?.close();
      clearInterval(timer);
      clearTimeout(deadline);
      if (err) reject(err);
      else resolve(params ?? {});
    };
    const accept = (data: unknown) => {
      const d = data as { type?: string; params?: Record<string, string> } | null;
      if (d?.type === MESSAGE && d.params?.state === state) finish(null, d.params);
    };
    const onMessage = (e: MessageEvent) => {
      if (e.origin === window.location.origin) accept(e.data);
    };
    const cancelled = () => finish(new AuthSdkError("social_cancelled", "The sign-in window was closed"));
    // Popup closed (or link cut) and the user is back on this page: give a late answer 1.5 s.
    const onFocus = () => {
      if (popup.closed) setTimeout(cancelled, 1500);
    };
    // Still linked and closed while this page already has focus (no focus event will come).
    const timer = setInterval(() => {
      if (popup.closed && document.hasFocus()) onFocus();
    }, 1000);
    const deadline = setTimeout(
      () => finish(new AuthSdkError("social_timeout", "The sign-in window didn't answer in time")),
      timeoutMs
    );
    if (channel) channel.onmessage = (e) => accept(e.data);
    window.addEventListener("message", onMessage);
    window.addEventListener("focus", onFocus);
  });
}

/**
 * For the app's callback page (`redirectUri`): hands the provider's answer to the page that opened
 * the popup (same origin only) and closes the popup.
 */
export function completeSocialPopup(): void {
  const params: Record<string, string> = {};
  for (const part of [window.location.search.slice(1), window.location.hash.slice(1)]) {
    new URLSearchParams(part).forEach((v, k) => (params[k] = v));
  }
  const msg = { type: MESSAGE, params };
  // Over the channel too: Google's COOP header leaves this page without window.opener.
  if (typeof BroadcastChannel === "function") {
    const ch = new BroadcastChannel(MESSAGE);
    ch.postMessage(msg);
    ch.close();
  }
  window.opener?.postMessage(msg, window.location.origin);
  window.close();
}
