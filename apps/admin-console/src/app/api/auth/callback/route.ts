import { cookies } from "next/headers";
import { NextRequest, NextResponse } from "next/server";
import { hasAdminConsoleAccess } from "@/lib/auth/rbac";
import { createServerBffAuth } from "@/lib/server/bff-auth";

export async function GET(req: NextRequest) {
  const cookieStore = await cookies();
  const { client, storage, config } = createServerBffAuth(cookieStore);

  try {
    const result = await client.handleCallback(req.url);
    if (!hasAdminConsoleAccess(result.session)) {
      client.clearSession();
      const deniedUrl = new URL("/?error=insufficient_admin_role", config.appUrl);
      const res = NextResponse.redirect(deniedUrl);
      storage.flushToResponse(res);
      return res;
    }

    const safeTarget =
      result.returnTo && result.returnTo.startsWith("/") && !result.returnTo.startsWith("//")
        ? result.returnTo
        : "/";
    const res = NextResponse.redirect(new URL(safeTarget, config.appUrl));
    storage.flushToResponse(res);
    return res;
  } catch (err) {
    client.clearSession();
    const message = err instanceof Error ? err.message : "OIDC callback failed";
    const failUrl = new URL(`/?error=${encodeURIComponent(message)}`, config.appUrl);
    const res = NextResponse.redirect(failUrl);
    storage.flushToResponse(res);
    return res;
  }
}
