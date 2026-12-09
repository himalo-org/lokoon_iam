import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ApiError } from "@himalo-org/auth-sdk";
import { parseOptimisticLockConflict } from "@/lib/api-client";
import { getPortalAuthConfig } from "@/lib/auth-config";
import {
  DELETE_CONFIRMATION_PHRASE,
  deleteAccountSchema,
  profileUpdateSchema,
} from "@/lib/schemas";
import { PortalShell } from "@/components/portal-shell";
import { Providers } from "@/components/providers";

vi.mock("next/navigation", () => ({
  usePathname: () => "/",
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}));

describe("Account Portal config & schemas", () => {
  it("builds default portal auth config for port 3101", () => {
    const cfg = getPortalAuthConfig();
    expect(cfg.portalUrl).toBe("http://localhost:3101");
    expect(cfg.clientId).toBe("lokoon-account-portal");
    expect(cfg).not.toHaveProperty("redirectUri");
  });

  it("validates profile updates and rejects invalid usernames", () => {
    const valid = profileUpdateSchema.safeParse({
      profile_version: 1,
      full_name: "Test User",
      username: "test.user_1",
      preferred_language: "en",
      timezone: "UTC",
      country_code: "NP",
    });
    expect(valid.success).toBe(true);

    const invalid = profileUpdateSchema.safeParse({
      profile_version: 1,
      full_name: "T",
      username: "bad user!",
      preferred_language: "en",
      timezone: "UTC",
    });
    expect(invalid.success).toBe(false);
  });

  it("enforces exact delete confirmation phrase and acknowledgement", () => {
    expect(
      deleteAccountSchema.safeParse({
        confirmationPhrase: "wrong",
        acknowledgeIrreversible: true,
      }).success
    ).toBe(false);

    expect(
      deleteAccountSchema.safeParse({
        confirmationPhrase: DELETE_CONFIRMATION_PHRASE,
        acknowledgeIrreversible: true,
      }).success
    ).toBe(true);
  });

  it("parses optimistic lock conflict details from 409 ApiError", () => {
    const err = new ApiError(409, "Conflict", {
      detail: {
        error: "optimistic_lock_conflict",
        message: "Stale version",
        expected_version: 1,
        actual_version: 2,
      },
    });
    expect(parseOptimisticLockConflict(err)).toEqual({
      error: "optimistic_lock_conflict",
      message: "Stale version",
      expected_version: 1,
      actual_version: 2,
    });
  });

  it("renders unauthenticated sign-in prompt inside PortalShell", async () => {
    render(
      <Providers>
        <PortalShell>
          <div>Protected Content</div>
        </PortalShell>
      </Providers>
    );
    expect(await screen.findByRole("form", { name: "Sign in" })).toBeInTheDocument();
    expect(screen.queryByText("Protected Content")).not.toBeInTheDocument();
  });

  it("signs in from its own form, asking for the authenticator code, without leaving the page", async () => {
    const issuer = "http://localhost:8005/realms/lokoon";
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    const b64 = (o: object) => btoa(JSON.stringify(o)).replace(/=+$/, "");
    const exp = Math.floor(Date.now() / 1000) + 300;
    const jwt = `${b64({ alg: "none" })}.${b64({ sub: "u1", iss: issuer, exp, preferred_username: "ada" })}.x`;
    const bodies: string[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/.well-known/openid-configuration")) {
        return json({ issuer, authorization_endpoint: `${issuer}/auth`, token_endpoint: `${issuer}/token` });
      }
      if (url.endsWith("/login-actions/sign-in-options")) {
        return json({ registrationAllowed: true, resetPasswordAllowed: true, phoneLogin: true, phoneRegistration: false, smsSecondFactor: true });
      }
      bodies.push(String(init?.body));
      return String(init?.body).includes("otp=")
        ? json({ access_token: jwt, refresh_token: "r", id_token: jwt, expires_in: 300, token_type: "Bearer" })
        : json({ error: "mfa_required", error_description: "Enter the code" }, 400);
    });
    vi.stubGlobal("fetch", fetchMock);
    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, assign, replace: assign, pathname: "/" });
    const user = userEvent.setup();
    render(
      <Providers>
        <PortalShell>
          <div>Protected Content</div>
        </PortalShell>
      </Providers>
    );
    await user.type(await screen.findByLabelText("Username or email"), "ada");
    await user.type(screen.getByLabelText("Password"), "pw");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await user.type(await screen.findByLabelText("Authenticator code"), "123456");
    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect(await screen.findByText("Protected Content")).toBeInTheDocument();
    expect(bodies[0]).toContain("grant_type=password");
    expect(bodies[1]).toContain("otp=123456");
    expect(assign).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("signs in with a code texted to a phone number", async () => {
    sessionStorage.clear();
    localStorage.clear();
    const issuer = "http://localhost:8005/realms/lokoon";
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    const b64 = (o: object) => btoa(JSON.stringify(o)).replace(/=+$/, "");
    const exp = Math.floor(Date.now() / 1000) + 300;
    const jwt = `${b64({ alg: "none" })}.${b64({ sub: "u1", iss: issuer, exp, preferred_username: "ada" })}.x`;
    const calls: [string, string][] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/.well-known/openid-configuration")) {
        return json({ issuer, authorization_endpoint: `${issuer}/auth`, token_endpoint: `${issuer}/token` });
      }
      if (url.endsWith("/login-actions/sign-in-options")) {
        return json({ registrationAllowed: true, resetPasswordAllowed: true, phoneLogin: true, phoneRegistration: false, smsSecondFactor: true });
      }
      calls.push([url, String(init?.body)]);
      if (url.endsWith("/login-actions/phone-code")) return new Response(null, { status: 202 });
      return json({ access_token: jwt, refresh_token: "r", id_token: jwt, expires_in: 300, token_type: "Bearer" });
    }));
    const user = userEvent.setup();
    render(
      <Providers>
        <PortalShell>
          <div>Protected Content</div>
        </PortalShell>
      </Providers>
    );
    await user.click(await screen.findByRole("button", { name: "Use phone number" }));
    await user.type(screen.getByLabelText("Phone number"), "+9779812345678");
    await user.click(screen.getByRole("button", { name: "Text me a code" }));
    await user.type(await screen.findByLabelText("Code from the text message"), "654321");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Protected Content")).toBeInTheDocument();
    expect(calls[0]).toEqual([`${issuer}/login-actions/phone-code`, JSON.stringify({ phone: "+9779812345678" })]);
    const form = new URLSearchParams(calls[1][1]);
    expect([form.get("phone"), form.get("phone_code"), form.get("password")]).toEqual(["+9779812345678", "654321", ""]);
    vi.unstubAllGlobals();
  });
  it("offers a texted code as the second factor when the realm allows it", async () => {
    sessionStorage.clear();
    localStorage.clear();
    const issuer = "http://localhost:8005/realms/lokoon";
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    const b64 = (o: object) => btoa(JSON.stringify(o)).replace(/=+$/, "");
    const exp = Math.floor(Date.now() / 1000) + 300;
    const jwt = `${b64({ alg: "none" })}.${b64({ sub: "u1", iss: issuer, exp, preferred_username: "ada" })}.x`;
    const forms: URLSearchParams[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/.well-known/openid-configuration")) {
        return json({ issuer, authorization_endpoint: `${issuer}/auth`, token_endpoint: `${issuer}/token` });
      }
      if (url.endsWith("/login-actions/sign-in-options")) {
        return json({ registrationAllowed: true, resetPasswordAllowed: true, phoneLogin: false, phoneRegistration: false, smsSecondFactor: true });
      }
      const form = new URLSearchParams(String(init?.body));
      forms.push(form);
      if (form.get("phone_code")) {
        return json({ access_token: jwt, refresh_token: "r", id_token: jwt, expires_in: 300, token_type: "Bearer" });
      }
      const description = form.get("send_phone_code") ? "We texted a code to your phone." : "Enter the code";
      return json({ error: "mfa_required", error_description: description, sms_available: true, phone_hint: "•••• 78" }, 400);
    }));
    const user = userEvent.setup();
    render(
      <Providers>
        <PortalShell>
          <div>Protected Content</div>
        </PortalShell>
      </Providers>
    );
    await user.type(await screen.findByLabelText("Username or email"), "ada");
    expect(screen.queryByRole("button", { name: "Use phone number" })).not.toBeInTheDocument(); // phone sign-in off
    await user.type(screen.getByLabelText("Password"), "pw");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await user.click(await screen.findByRole("button", { name: "Text a code to my phone •••• 78" }));
    expect(await screen.findByText("We texted a code to your phone.")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Code from the text message"), "246810");
    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect(await screen.findByText("Protected Content")).toBeInTheDocument();
    expect(forms[1].get("send_phone_code")).toBe("true");
    expect([forms[2].get("phone_code"), forms[2].get("otp")]).toEqual(["246810", null]);
    vi.unstubAllGlobals();
  });
});
