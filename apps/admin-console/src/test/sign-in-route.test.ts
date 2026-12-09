// @vitest-environment node
import { describe, expect, it, vi } from "vitest";

vi.mock("next/headers", () => ({
  cookies: async () => ({ get: () => undefined, getAll: () => [], set: () => undefined }),
}));

describe("BFF sign-in route", () => {
  const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const post = async (origin: string | null, body: object, extra: Record<string, string> = {}) => {
    const { POST } = await import("@/app/api/auth/login/route");
    const { NextRequest } = await import("next/server");
    const headers: Record<string, string> = { "content-type": "application/json", "x-real-ip": "203.0.113.9" };
    if (origin) headers.origin = origin;
    Object.assign(headers, extra);
    return POST(new NextRequest("http://localhost:3102/api/auth/login", { method: "POST", headers, body: JSON.stringify(body) }));
  };

  it("refuses credentials posted from another site", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const res = await post("https://evil.example", { username: "a", password: "b" });
    expect(res.status).toBe(403);
    expect(fetchSpy).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });

  it("passes the auth-service answer through and forwards the client IP", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error: "mfa_required", error_description: "Enter the code" }), {
        status: 400, headers: { "Content-Type": "application/json" },
      })
    );
    const res = await post("http://localhost:3102", { username: "a", password: "b" });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("mfa_required");
    const [, init] = fetchSpy.mock.calls[0]!;
    expect(new Headers(init?.headers).get("X-Real-IP")).toBe("203.0.113.9");
    expect(String(init?.body)).toContain("grant_type=password");
    fetchSpy.mockRestore();
  });

  it("forwards the visitor's address from the Cloudflare tunnel, not the proxy's", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400, headers: { "Content-Type": "application/json" } })
    );
    await post("http://localhost:3102", { username: "a", password: "b" }, { "cf-connecting-ip": "198.51.100.7" });
    const [, init] = fetchSpy.mock.calls[0]!;
    expect(new Headers(init?.headers).get("X-Real-IP")).toBe("198.51.100.7");
    fetchSpy.mockRestore();
  });

  it("does not let a non-admin account into the console", async () => {
    const exp = Math.floor(Date.now() / 1000) + 300;
    const jwt = `${b64({ alg: "RS256" })}.${b64({ sub: "u1", exp, realm_access: { roles: ["user"] } })}.sig`;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
      String(input).endsWith("/token")
        ? new Response(JSON.stringify({ access_token: jwt, id_token: jwt, refresh_token: "r", expires_in: 300, token_type: "Bearer" }), {
            status: 200, headers: { "Content-Type": "application/json" },
          })
        : new Response("", { status: 200 })
    );
    const res = await post("http://localhost:3102", { username: "a", password: "b" });
    expect(res.status).toBe(403);
    expect((await res.json()).error).toBe("insufficient_admin_role");
    // The session it opened is ended again.
    expect(fetchSpy.mock.calls.some(([u]) => String(u).endsWith("/logout"))).toBe(true);
    fetchSpy.mockRestore();
  });
  it("signs in with a phone code and passes a texted second-factor offer through", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
      String(input).endsWith("/login-actions/phone-code")
        ? new Response(null, { status: 202 })
        : new Response(JSON.stringify({ error: "mfa_required", error_description: "Enter a code", sms_available: true, phone_hint: "•••• 78" }), {
            status: 400, headers: { "Content-Type": "application/json" },
          })
    );
    const sent = await post("http://localhost:3102", { requestPhoneCode: true, phone: "+9779812345678" });
    expect(await sent.json()).toEqual({ ok: true });
    expect(String(fetchSpy.mock.calls[0]![0])).toMatch(/\/login-actions\/phone-code$/);

    const res = await post("http://localhost:3102", { phone: "+9779812345678", phoneCode: "123456", sendPhoneCode: true });
    const body = await res.json();
    expect([body.error, body.sms_available, body.phone_hint]).toEqual(["mfa_required", true, "•••• 78"]);
    const grant = fetchSpy.mock.calls.find(([, init]) => String(init?.body ?? "").includes("grant_type=password"));
    const form = new URLSearchParams(String(grant?.[1]?.body));
    expect([form.get("phone"), form.get("phone_code"), form.get("send_phone_code"), form.get("password")])
      .toEqual(["+9779812345678", "123456", "true", ""]);
    fetchSpy.mockRestore();
  });
});
