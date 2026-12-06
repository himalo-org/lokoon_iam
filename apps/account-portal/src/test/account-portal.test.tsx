import React from "react";
import { render, screen } from "@testing-library/react";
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
    expect(cfg.redirectUri).toBe("http://localhost:3101/auth/callback");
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
    expect(await screen.findByText(/Sign in to manage your Lokoon account/i)).toBeInTheDocument();
  });
});
