"use client";

import React, { useState } from "react";
import { LogIn } from "lucide-react";
import { SignInError, type SignInOptions } from "@himalo-org/auth-sdk";
import { useAccountAuth } from "@/components/providers";

type Step =
  | { kind: "credentials" }
  | { kind: "code" }
  | { kind: "enroll"; secret: string; qrSvg: string }
  | { kind: "new-password" }
  | { kind: "verify-email" };

const input =
  "mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500";

/** The portal's own sign-in: password, then whatever the account still needs. No redirect. */
export function SignInForm() {
  const { signIn, client } = useAccountAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [step, setStep] = useState<Step>({ kind: "credentials" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const opts: SignInOptions = { username, password };
    if (step.kind === "code") Object.assign(opts, useRecovery ? { recoveryCode: code } : { otp: code });
    if (step.kind === "enroll") Object.assign(opts, { totpSecret: step.secret, otp: code });
    // Kept for the following steps: the server applies it only after the second factor.
    if (newPassword) opts.newPassword = newPassword;
    try {
      await signIn(opts);
    } catch (err) {
      if (!(err instanceof SignInError)) {
        setError("Sign-in is unavailable right now. Try again in a moment.");
      } else if (err.code === "mfa_required") {
        setStep({ kind: "code" });
      } else if (err.code === "action_required" && err.totp) {
        setStep({ kind: "enroll", secret: err.totp.secret, qrSvg: err.totp.qrSvg });
      } else if (err.code === "action_required" && err.requiredActions.includes("UPDATE_PASSWORD")) {
        setStep({ kind: "new-password" });
      } else if (err.code === "action_required" && err.requiredActions.includes("VERIFY_EMAIL")) {
        setStep({ kind: "verify-email" });
      } else if (err.code === "password_rejected") {
        setStep({ kind: "new-password" });
        setError(err.message);
      } else if (err.code === "invalid_grant" && step.kind === "credentials") {
        setError("Invalid username or password.");
      } else {
        setError(err.message);
      }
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
    try {
      await client.forgotPassword(username);
      setError(null);
      setNotice("If an account exists for that name, we've emailed a link to reset the password.");
    } catch {
      setError("Couldn't send the email right now. Try again in a moment.");
    } finally {
      setBusy(false);
    }
  }

  if (step.kind === "verify-email") {
    return (
      <div className="max-w-sm space-y-3">
        <h1 className="text-xl font-semibold text-slate-900">Verify your email</h1>
        <p className="text-sm text-slate-600">
          We sent you a verification link. Open it, then sign in again.
        </p>
        <button type="button" onClick={() => setStep({ kind: "credentials" })}
          className="text-sm font-medium text-indigo-600 hover:text-indigo-700">
          Back to sign in
        </button>
      </div>
    );
  }

  return (
    <form onSubmit={submit} className="max-w-sm space-y-4" aria-label="Sign in">
      <h1 className="text-xl font-semibold text-slate-900">Sign in to your Lokoon account</h1>
      {step.kind === "credentials" && (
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
      {step.kind === "enroll" && (
        <div className="space-y-2 text-sm text-slate-600">
          <p>Your account needs an authenticator app. Scan this code, then enter the 6-digit code it shows.</p>
          {/* Server-made SVG shown as an image: it can't run script. */}
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img alt="Authenticator setup QR code" width={180} height={180}
            src={`data:image/svg+xml;utf8,${encodeURIComponent(step.qrSvg)}`} />
          <p className="break-all font-mono text-xs">Key: {step.secret}</p>
        </div>
      )}
      {(step.kind === "code" || step.kind === "enroll") && (
        <label className="block text-sm font-medium text-slate-700">
          {useRecovery ? "Recovery code" : "Authenticator code"}
          <input className={input} autoComplete="one-time-code" inputMode={useRecovery ? "text" : "numeric"}
            required autoFocus value={code} onChange={(e) => setCode(e.target.value)} />
        </label>
      )}
      {step.kind === "code" && (
        <button type="button" onClick={() => setUseRecovery(!useRecovery)}
          className="text-sm font-medium text-indigo-600 hover:text-indigo-700">
          {useRecovery ? "Use authenticator code" : "Use a recovery code"}
        </button>
      )}
      {step.kind === "new-password" && (
        <label className="block text-sm font-medium text-slate-700">
          Your password must be changed. New password
          <input className={input} type="password" autoComplete="new-password" required autoFocus
            value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
        </label>
      )}
      {step.kind === "credentials" && (
        <button type="button" onClick={() => void forgot()} disabled={busy}
          className="block text-sm font-medium text-indigo-600 hover:text-indigo-700">
          Forgot password?
        </button>
      )}
      {notice && <p role="status" className="text-sm text-emerald-700">{notice}</p>}
      {error && <p role="alert" className="text-sm text-rose-700">{error}</p>}
      <button type="submit" disabled={busy}
        className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-60">
        <LogIn className="h-4 w-4" />
        {busy ? "Signing in..." : step.kind === "credentials" ? "Sign in" : "Continue"}
      </button>
    </form>
  );
}
