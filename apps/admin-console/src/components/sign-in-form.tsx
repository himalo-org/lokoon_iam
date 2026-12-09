"use client";

import React, { useEffect, useState } from "react";
import { LogIn } from "lucide-react";
import { useAdminSession } from "@/components/providers";

type Step = "credentials" | "code" | "enroll" | "new-password" | "verify-email";

const input =
  "mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500";

/** The console's own sign-in (and step-up) form. Tokens stay in the BFF; no redirect. */
export function AdminSignInForm({ stepUp = false, onDone }: { stepUp?: boolean; onDone?: () => void }) {
  const { signIn } = useAdminSession();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [enrollment, setEnrollment] = useState<{ secret: string; qrSvg: string; key: string } | null>(null);
  const [step, setStep] = useState<Step>("credentials");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  // Phone sign-in and a texted second factor, where the realm allows them (its developer chooses).
  const [phoneLogin, setPhoneLogin] = useState(false);
  const [byPhone, setByPhone] = useState(false);
  const [phone, setPhone] = useState("");
  const [phoneCode, setPhoneCode] = useState("");
  const [codeSent, setCodeSent] = useState(false);
  const [phoneHint, setPhoneHint] = useState<string | null>(null);
  const [smsMode, setSmsMode] = useState(false);

  useEffect(() => {
    if (stepUp) return;
    fetch("/api/auth/login", { credentials: "same-origin" })
      .then((r) => (r.ok ? r.json() : null))
      .then((o: { phoneLogin?: boolean } | null) => setPhoneLogin(o?.phoneLogin === true))
      .catch(() => setPhoneLogin(false));
  }, [stepUp]);

  function credentials(): Record<string, unknown> {
    return byPhone ? { phone, phoneCode, stepUp } : { username, password, stepUp };
  }

  async function requestPhoneCode() {
    setBusy(true);
    setError(null);
    const r = await signIn({ requestPhoneCode: true, phone }).finally(() => setBusy(false));
    if (r.ok) {
      setCodeSent(true);
      setNotice("If that number belongs to an account, we've texted it a code.");
    } else setError(r.error_description ?? "Couldn't send the code. Try again in a moment.");
  }

  async function textSecondFactor() {
    setBusy(true);
    setError(null);
    const body: Record<string, unknown> = { ...credentials(), sendPhoneCode: true };
    if (newPassword) body.newPassword = newPassword;
    const r = await signIn(body).finally(() => setBusy(false));
    if (r.error === "mfa_required") {
      setSmsMode(true);
      setUseRecovery(false);
      setStep("code");
      setNotice(r.error_description ?? "We texted a code to your phone.");
    } else setError(r.error_description ?? "Couldn't send the code. Try again in a moment.");
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (byPhone && !codeSent) return requestPhoneCode();
    setBusy(true);
    setError(null);
    const body: Record<string, unknown> = credentials();
    if (step === "code") body[smsMode ? "phoneCode" : useRecovery ? "recoveryCode" : "otp"] = code;
    if (step === "enroll" && enrollment) Object.assign(body, { totpSecret: enrollment.secret, otp: code });
    if (newPassword) body.newPassword = newPassword; // applied only after the second factor
    try {
      const r = await signIn(body);
      if (r.ok) {
        onDone?.();
        return;
      }
      const actions = r.required_actions ?? [];
      if (r.sms_available) setPhoneHint(r.phone_hint ?? "");
      if (r.error === "mfa_required") setStep("code");
      else if (r.error === "action_required" && r.totp) {
        setEnrollment(r.totp);
        setStep("enroll");
      } else if (r.error === "action_required" && actions.includes("UPDATE_PASSWORD")) setStep("new-password");
      else if (r.error === "action_required" && actions.includes("VERIFY_EMAIL")) setStep("verify-email");
      else if (r.error === "password_rejected") {
        setStep("new-password");
        setError(r.error_description ?? "Choose a different password.");
      } else if (r.error === "insufficient_admin_role") {
        setStep("credentials");
        setError("This account has no admin role. Sign in with an administrator account, or ask a super admin to grant one.");
      } else if (r.error === "invalid_grant" && step === "credentials") {
        setError(byPhone ? "That code is wrong or has expired." : "Invalid username or password.");
      }
      else setError(r.error_description ?? "Sign-in is unavailable right now. Try again in a moment.");
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  async function forgot() {
    if (!username) {
      setError("Enter your username or email first.");
      return;
    }
    setBusy(true);
    const r = await signIn({ forgotPassword: true, username }).finally(() => setBusy(false));
    if (r.ok) {
      setError(null);
      setNotice("If an account exists for that name, we've emailed a link to reset the password.");
    } else setError("Couldn't send the email right now. Try again in a moment.");
  }

  if (step === "verify-email") {
    return (
      <div className="max-w-sm space-y-3 text-sm text-slate-600">
        <h1 className="text-xl font-semibold text-slate-900">Verify your email</h1>
        <p>We sent you a verification link. Open it, then sign in again.</p>
        <button type="button" onClick={() => setStep("credentials")} className="font-medium text-slate-900 underline">
          Back to sign in
        </button>
      </div>
    );
  }

  return (
    <form onSubmit={submit} className="max-w-sm space-y-4" aria-label={stepUp ? "Step-up sign in" : "Sign in"}>
      <h1 className="text-xl font-semibold text-slate-900">
        {stepUp ? "Confirm it's you" : "Sign in to Lokoon IAM Admin Console"}
      </h1>
      {step === "credentials" && byPhone && (
        <>
          <label className="block text-sm font-medium text-slate-700">
            Phone number
            <input className={input} type="tel" autoComplete="tel" required placeholder="+977 98XXXXXXXX"
              value={phone} disabled={codeSent} onChange={(e) => setPhone(e.target.value)} />
          </label>
          {codeSent && (
            <label className="block text-sm font-medium text-slate-700">
              Code from the text message
              <input className={input} autoComplete="one-time-code" inputMode="numeric" required autoFocus
                value={phoneCode} onChange={(e) => setPhoneCode(e.target.value)} />
            </label>
          )}
        </>
      )}
      {step === "credentials" && !byPhone && (
        <>
          <label className="block text-sm font-medium text-slate-700">
            Username or email
            <input className={input} autoComplete="username" required value={username}
              onChange={(e) => setUsername(e.target.value)} />
          </label>
          <label className="block text-sm font-medium text-slate-700">
            Password
            <input className={input} type="password" autoComplete="current-password" required value={password}
              onChange={(e) => setPassword(e.target.value)} />
          </label>
        </>
      )}
      {step === "enroll" && enrollment && (
        <div className="space-y-2 text-sm text-slate-600">
          <p>Admin accounts need an authenticator app. Scan this code, then enter the 6-digit code it shows.</p>
          {/* Server-made SVG shown as an image: it can't run script. */}
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img alt="Authenticator setup QR code" width={180} height={180}
            src={`data:image/svg+xml;utf8,${encodeURIComponent(enrollment.qrSvg)}`} />
          <p className="break-all font-mono text-xs">Key: {enrollment.key}</p>
        </div>
      )}
      {(step === "code" || step === "enroll") && (
        <label className="block text-sm font-medium text-slate-700">
          {smsMode ? "Code from the text message" : useRecovery ? "Recovery code" : "Authenticator code"}
          <input className={input} autoComplete="one-time-code" inputMode={useRecovery ? "text" : "numeric"}
            required autoFocus value={code} onChange={(e) => setCode(e.target.value)} />
        </label>
      )}
      {(step === "code" || step === "enroll") && phoneHint !== null && !smsMode && (
        <button type="button" disabled={busy} onClick={() => void textSecondFactor()}
          className="block text-sm font-medium text-slate-900 underline">
          Text a code to my phone {phoneHint}
        </button>
      )}
      {step === "code" && !smsMode && (
        <button type="button" onClick={() => setUseRecovery(!useRecovery)} className="text-sm font-medium text-slate-900 underline">
          {useRecovery ? "Use authenticator code" : "Use a recovery code"}
        </button>
      )}
      {step === "new-password" && (
        <label className="block text-sm font-medium text-slate-700">
          Your password must be changed. New password
          <input className={input} type="password" autoComplete="new-password" required autoFocus
            value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
        </label>
      )}
      {step === "credentials" && !stepUp && phoneLogin && (
        <button type="button" disabled={busy}
          onClick={() => { setByPhone(!byPhone); setCodeSent(false); setPhoneCode(""); setError(null); setNotice(null); }}
          className="block text-sm font-medium text-slate-900 underline">
          {byPhone ? "Use username and password" : "Use phone number"}
        </button>
      )}
      {step === "credentials" && !stepUp && !byPhone && (
        <button type="button" onClick={() => void forgot()} disabled={busy} className="block text-sm font-medium text-slate-900 underline">
          Forgot password?
        </button>
      )}
      {notice && <p role="status" className="text-sm text-emerald-700">{notice}</p>}
      {error && (
        <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700">{error}</p>
      )}
      <button type="submit" disabled={busy}
        className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60">
        <LogIn className="h-4 w-4" />
        {busy ? "Signing in..." : byPhone && !codeSent ? "Text me a code" : step === "credentials" ? "Sign in" : "Continue"}
      </button>
    </form>
  );
}
