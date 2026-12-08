import { cookies } from "next/headers";
import { NextRequest, NextResponse } from "next/server";
import { SignInError } from "@himalo-org/auth-sdk";
import { hasAdminConsoleAccess } from "@/lib/auth/rbac";
import { createServerBffAuth } from "@/lib/server/bff-auth";
import { getServerConfig } from "@/lib/server/env";
import { isSameOriginMutation } from "@/lib/server/proxy-guard";

interface LoginBody {
  username?: string;
  password?: string;
  otp?: string;
  recoveryCode?: string;
  totpSecret?: string;
  newPassword?: string;
  stepUp?: boolean;
  /** "Forgot password?": only `username` is used. */
  forgotPassword?: boolean;
}

const str = (v: unknown) => (typeof v === "string" && v.length <= 1024 ? v : undefined);

/** The console's own sign-in form posts here; tokens stay server-side (BFF). No redirect. */
export async function POST(req: NextRequest) {
  // Login CSRF: only our own pages may post credentials here.
  if (!isSameOriginMutation("POST", req.headers.get("origin"), getServerConfig().appUrl)) {
    return NextResponse.json({ error: "forbidden_origin" }, { status: 403 });
  }
  const body = (await req.json().catch(() => ({}))) as LoginBody;
  const username = str(body.username);
  const password = str(body.password);
  const clientIp = req.headers.get("x-real-ip") ?? undefined;
  if (body.forgotPassword && username) {
    const cfg = getServerConfig();
    await fetch(`${cfg.kcInternalUrl}/realms/${cfg.kcRealm}/login-actions/forgot-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(clientIp ? { "X-Real-IP": clientIp } : {}) },
      body: JSON.stringify({ username }),
    }).catch(() => undefined); // same answer either way
    return NextResponse.json({ ok: true });
  }
  if (!username || !password) {
    return NextResponse.json({ error: "invalid_request", error_description: "Username and password are required." }, { status: 400 });
  }

  const cookieStore = await cookies();
  const { client, storage } = createServerBffAuth(cookieStore, undefined, clientIp);
  try {
    const session = await client.signIn({
      username,
      password,
      otp: str(body.otp),
      recoveryCode: str(body.recoveryCode),
      totpSecret: str(body.totpSecret),
      newPassword: str(body.newPassword),
      // Admin roles always need a second factor; step-up asks for a fresh one.
      acrValues: body.stepUp ? "2" : undefined,
    });
    if (!hasAdminConsoleAccess(session)) {
      await client.logout();
      const res = NextResponse.json(
        { error: "insufficient_admin_role", error_description: "This account has no admin role." },
        { status: 403 }
      );
      storage.flushToResponse(res);
      return res;
    }
    const res = NextResponse.json({ ok: true });
    storage.flushToResponse(res);
    return res;
  } catch (err) {
    if (err instanceof SignInError) {
      return NextResponse.json(
        {
          error: err.code,
          error_description: err.message,
          required_actions: err.requiredActions,
          totp: err.totp ? { secret: err.totp.secret, qrSvg: err.totp.qrSvg } : undefined,
        },
        { status: err.status === 429 ? 429 : 400 }
      );
    }
    return NextResponse.json({ error: "sign_in_unavailable" }, { status: 502 });
  }
}
