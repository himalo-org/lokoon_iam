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
  const params = await new Promise<Record<string, string>>((resolve, reject) => {
    const done = () => {
      window.removeEventListener("message", onMessage);
      clearInterval(timer);
    };
    const onMessage = (e: MessageEvent) => {
      if (e.origin !== window.location.origin || e.source !== popup || e.data?.type !== MESSAGE) return;
      done();
      resolve(e.data.params as Record<string, string>);
    };
    const timer = setInterval(() => {
      if (popup.closed) {
        done();
        reject(new AuthSdkError("social_cancelled", "The sign-in window was closed"));
      }
    }, 500);
    window.addEventListener("message", onMessage);
  });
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
 * For the app's callback page (`redirectUri`): hands the provider's answer to the page that opened
 * the popup (same origin only) and closes the popup.
 */
export function completeSocialPopup(): void {
  const params: Record<string, string> = {};
  for (const part of [window.location.search.slice(1), window.location.hash.slice(1)]) {
    new URLSearchParams(part).forEach((v, k) => (params[k] = v));
  }
  window.opener?.postMessage({ type: MESSAGE, params }, window.location.origin);
  window.close();
}
