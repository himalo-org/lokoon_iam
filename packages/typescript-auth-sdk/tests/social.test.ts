import { afterEach, describe, expect, it, vi } from "vitest";
import { socialPopup } from "../src/social.js";

// A minimal browser: window (events + open), document focus, same-origin location.
function fakeBrowser(popup: { closed: boolean; close: () => void }, hasFocus = false) {
  const win = new EventTarget() as EventTarget & Record<string, unknown>;
  let openedUrl = "";
  win.location = { origin: "https://app.example" };
  win.open = (url: string) => {
    openedUrl = url;
    return popup;
  };
  vi.stubGlobal("window", win);
  vi.stubGlobal("document", { hasFocus: () => hasFocus });
  return { win, state: () => new URL(openedUrl).searchParams.get("state") ?? "" };
}

const opts = { clientId: "cid", redirectUri: "https://app.example/cb", nonce: "n" };

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("socialPopup", () => {
  it("gets the answer over BroadcastChannel when Google's COOP cut the popup link", async () => {
    // The opener sees closed=true right away and the callback has no window.opener.
    const browser = fakeBrowser({ closed: true, close: () => {} });
    const result = socialPopup("google", opts);
    await new Promise((r) => setTimeout(r, 1200)); // a poll passes without cancelling
    const ch = new BroadcastChannel("lokoon-social");
    ch.postMessage({ type: "lokoon-social", params: { state: browser.state(), id_token: "google-id-token" } });
    ch.close();
    await expect(result).resolves.toEqual({ idToken: "google-id-token" });
  });

  it("ignores an answer for another sign-in", async () => {
    vi.useFakeTimers();
    const browser = fakeBrowser({ closed: true, close: () => {} });
    const result = socialPopup("google", opts);
    const caught = result.catch((e: { code?: string }) => e.code);
    browser.win.dispatchEvent(
      Object.assign(new Event("message"), {
        origin: "https://app.example",
        data: { type: "lokoon-social", params: { state: "someone-else", id_token: "x" } },
      })
    );
    browser.win.dispatchEvent(new Event("focus"));
    await vi.advanceTimersByTimeAsync(2000);
    expect(await caught).toBe("social_cancelled");
  });

  it("cancels when the popup is closed and the user is back on the page", async () => {
    vi.useFakeTimers();
    const popup = { closed: false, close: () => {} };
    fakeBrowser(popup, true);
    const result = socialPopup("github", opts);
    const caught = result.catch((e: { code?: string }) => e.code);
    popup.closed = true;
    await vi.advanceTimersByTimeAsync(3000);
    expect(await caught).toBe("social_cancelled");
  });
});
