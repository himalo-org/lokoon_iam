import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import {
  evaluateStepUpMfa,
  findSecretLeaksInPublicEnv,
  getEffectiveAdminPermissions,
  hasAdminPermission,
} from "@/lib/auth/rbac";
import { AdminShell } from "@/components/admin-shell";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { Providers } from "@/components/providers";
import ApplicationsPage from "@/app/applications/page";

vi.mock("next/navigation", () => ({
  usePathname: () => "/",
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}));

describe("Admin Console RBAC, Step-Up MFA & Shell", () => {
  it("expands role permissions for iam_admin and checks wildcard match", () => {
    const perms = getEffectiveAdminPermissions({
      permissions: [],
      allRoles: ["iam_admin"],
      organizationRoles: [],
      claims: { sub: "admin-1" },
    });
    expect(perms).toContain("iam:applications:rotate_secret");
    expect(
      hasAdminPermission(
        { permissions: perms },
        "iam:applications:rotate_secret"
      )
    ).toBe(true);
  });

  it("evaluates fresh step-up MFA claims within maxAgeSeconds", () => {
    const nowMs = 1_700_000_000_000;
    const fresh = evaluateStepUpMfa(
      { amr: ["pwd", "totp"], auth_time: Math.floor(nowMs / 1000) - 30 },
      300,
      nowMs
    );
    expect(fresh.verified).toBe(true);
    expect(fresh.fresh).toBe(true);

    const stale = evaluateStepUpMfa(
      { amr: ["otp"], auth_time: Math.floor(nowMs / 1000) - 600 },
      300,
      nowMs
    );
    expect(stale.verified).toBe(true);
    expect(stale.fresh).toBe(false);
  });

  it("detects secret leaks in NEXT_PUBLIC_* environment variables", () => {
    const violations = findSecretLeaksInPublicEnv({
      NEXT_PUBLIC_APP_URL: "http://localhost:3102",
      NEXT_PUBLIC_CLIENT_SECRET: "oops",
    });
    expect(violations.length).toBeGreaterThan(0);
  });

  it("renders admin sign-in view when unauthenticated", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          authenticated: false,
          user: null,
          roles: [],
          realmRoles: [],
          clientRoles: {},
          organizationRoles: [],
          permissions: [],
          scopes: [],
          mfa: { verified: false, fresh: false, ageSeconds: null, maxAgeSeconds: 300, amr: [], acr: null },
          expiresAt: null,
          impersonationEnabled: false,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    render(
      <Providers>
        <AdminShell>
          <div>Admin Content</div>
        </AdminShell>
      </Providers>
    );
    expect(await screen.findByRole("form", { name: "Sign in" })).toBeInTheDocument();
    expect(screen.queryByText("Admin Content")).not.toBeInTheDocument();
  });

  it("renders accessible ConfirmDialog when open", () => {
    const onConfirm = vi.fn();
    render(
      <ConfirmDialog
        open
        title="Confirm Action"
        description="Are you sure?"
        onCancel={vi.fn()}
        onConfirm={onConfirm}
      />
    );
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    screen.getByText("Confirm").click();
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });

  it("renders Authentication Isolation Mode choices on ApplicationsPage", () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    );
    render(
      <Providers>
        <ApplicationsPage />
      </Providers>
    );
    const modeSelect = screen.getByLabelText(/Authentication Isolation Mode/i);
    expect(modeSelect).toBeInTheDocument();
    expect(screen.getByText(/Shared SSO \(lokoon\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Isolated Realm \(separate logins\)/i)).toBeInTheDocument();
    expect(screen.getByText(/External Independent \(no SSO\)/i)).toBeInTheDocument();
  });
});

describe("BFF proxy guards", () => {
  it("rejects cross-origin mutations and path escapes", async () => {
    const { isSameOriginMutation, safeSubPath } = await import("@/lib/server/proxy-guard");
    const app = "https://admin.lokoon.example.com";
    expect(isSameOriginMutation("GET", null, app)).toBe(true);
    expect(isSameOriginMutation("POST", app, app)).toBe(true);
    expect(isSameOriginMutation("POST", null, app)).toBe(false);
    expect(isSameOriginMutation("DELETE", "https://places.lokoon.example.com", app)).toBe(false);
    expect(safeSubPath(["users", "123"])).toBe("users/123");
    expect(safeSubPath(["..", "metrics"])).toBeNull();
    expect(safeSubPath(["a/../../x"])).toBeNull();
    expect(safeSubPath(["a b"])).toBe("a%20b");
  });
});
