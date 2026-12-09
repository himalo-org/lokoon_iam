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
  /** Phone sign-in (where the realm allows it): `phone` + `phoneCode` instead of username + password. */
  phone?: string;
  phoneCode?: string;
  /** "Text me a code": only `phone` is used. */
  requestPhoneCode?: boolean;
  /** Text a second-factor code to the account's number. */
  sendPhoneCode?: boolean;
  stepUp?: boolean;
  /** "Forgot password?": only `username` is used. */
  forgotPassword?: boolean;
}

const str = (v: unknown) => (typeof v === "string" && v.length <= 1024 ? v : undefined);

/** What the sign-in form may offer (the realm's choice): phone sign-in, texted second factor, ... */
export async function GET() {
  const cfg = getServerConfig();
  const res = await fetch(`${cfg.kcInternalUrl}/realms/${cfg.kcRealm}/login-actions/sign-in-options`, { cache: "no-store" })
    .catch(() => undefined);
  if (!res?.ok) return NextResponse.json({ error: "sign_in_unavailable" }, { status: 502 });
  return NextResponse.json(await res.json());
}

/** The console's own sign-in form posts here; tokens stay server-side (BFF). No redirect. */
export async function POST(req: NextRequest) {
  // Login CSRF: only our own pages may post credentials here.
  if (!isSameOriginMutation("POST", req.headers.get("origin"), getServerConfig().appUrl)) {
    return NextResponse.json({ error: "forbidden_origin" }, { status: 403 });
  }
  const body = (await req.json().catch(() => ({}))) as LoginBody;
  const username = str(body.username);
  const password = str(body.password);
  // Behind the Cloudflare tunnel the visitor's address is CF-Connecting-IP (Cloudflare sets it);
  // behind our gateway it's X-Real-IP. Without either, auth-service would see this container's IP.
  const clientIp = req.headers.get("cf-connecting-ip") ?? req.headers.get("x-real-ip") ?? undefined;
  const phone = str(body.phone);
  const phoneCode = str(body.phoneCode);
  if (body.requestPhoneCode && phone) {
    const cfg = getServerConfig();
    const res = await fetch(`${cfg.kcInternalUrl}/realms/${cfg.kcRealm}/login-actions/phone-code`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(clientIp ? { "X-Real-IP": clientIp } : {}) },
      body: JSON.stringify({ phone }),
    }).catch(() => undefined);
    if (res?.ok) return NextResponse.json({ ok: true });
    const err = (await res?.json().catch(() => undefined)) ?? { error: "sign_in_unavailable" };
    return NextResponse.json(err, { status: res && res.status < 500 ? res.status : 502 });
  }
  if (body.forgotPassword && username) {
    const cfg = getServerConfig();
    await fetch(`${cfg.kcInternalUrl}/realms/${cfg.kcRealm}/login-actions/forgot-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(clientIp ? { "X-Real-IP": clientIp } : {}) },
      body: JSON.stringify({ username }),
    }).catch(() => undefined); // same answer either way
    return NextResponse.json({ ok: true });
  }
  if (!(username && password) && !(phone && phoneCode)) {
    return NextResponse.json({ error: "invalid_request", error_description: "Username and password are required." }, { status: 400 });
  }

  const cookieStore = await cookies();
  const { client, storage } = createServerBffAuth(cookieStore, undefined, clientIp, req.headers.get("user-agent") ?? undefined);
  try {
    const session = await client.signIn({
      // phoneCode: the phone sign-in code, or a texted second factor after a password.
      ...(phone ? { phone } : { username, password }),
      phoneCode,
      sendPhoneCode: body.sendPhoneCode === true,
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
          totp: err.totp ? { secret: err.totp.secret, qrSvg: err.totp.qrSvg, key: err.totp.key } : undefined,
          sms_available: err.smsAvailable || undefined,
          phone_hint: err.phoneHint,
        },
        { status: err.status === 429 ? 429 : 400 }
      );
    }
    return NextResponse.json({ error: "sign_in_unavailable" }, { status: 502 });
  }
}
