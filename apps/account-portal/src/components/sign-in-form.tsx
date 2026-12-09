"use client";

import React, { useEffect, useState } from "react";
import { LogIn } from "lucide-react";
import {
  AuthSdkError,
  createPasskey,
  SignInError,
  type SignInFormOptions,
  type SignInOptions,
  type SocialProvider,
  type SocialSignIn,
} from "@himalo-org/auth-sdk";
import { useAccountAuth } from "@/components/providers";

type Step =
  | { kind: "credentials" }
  | { kind: "code" }
  | { kind: "enroll"; secret: string; qrSvg: string; key: string }
  | { kind: "new-password" }
  | { kind: "verify-email" };

const PROVIDERS: Record<SocialProvider, string> = {
  google: "Google",
  apple: "Apple",
  microsoft: "Microsoft",
  github: "GitHub",
};

const input =
  "mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500";

/** The portal's own sign-in: password, then whatever the account still needs. No redirect. */
export function SignInForm() {
  const { signIn, signInWithPasskey, signInWithSocial, client } = useAccountAuth();
  // Signed in with a provider that still needs a second factor or setup: sent again with each step.
  const [social, setSocial] = useState<SocialSignIn | null>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [step, setStep] = useState<Step>({ kind: "credentials" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  // Sign in with a code texted to a verified number instead of a password.
  const [byPhone, setByPhone] = useState(false);
  const [phone, setPhone] = useState("");
  const [phoneCode, setPhoneCode] = useState("");
  const [codeSent, setCodeSent] = useState(false);
  // What the realm allows (its developer chooses); phone options stay hidden until known.
  const [options, setOptions] = useState<SignInFormOptions | null>(null);
  // Second factor: the realm offers a texted code (phoneHint), and the user picked it (smsMode).
  const [phoneHint, setPhoneHint] = useState<string | null>(null);
  const [smsMode, setSmsMode] = useState(false);
  // The account has a passkey: offer it instead of a code.
  const [passkeyOffered, setPasskeyOffered] = useState(false);
  const [canUsePasskeys, setCanUsePasskeys] = useState(false);
  useEffect(() => setCanUsePasskeys(typeof window !== "undefined" && "PublicKeyCredential" in window), []);

  async function usePasskey() {
    setBusy(true);
    setError(null);
    try {
      await signInWithPasskey();
    } catch (err) {
      if (err instanceof AuthSdkError && err.code === "passkey_cancelled") setError(null);
      else if (err instanceof SignInError) setError("That passkey wasn't accepted. Try another way to sign in.");
      else setError("Passkey sign-in didn't work here. Use your password instead.");
    } finally {
      setBusy(false);
    }
  }

  async function startSocial(provider: SocialProvider) {
    setBusy(true);
    setError(null);
    try {
      await signInWithSocial(provider);
    } catch (err) {
      if (err instanceof SignInError && err.social) {
        setSocial(err.social);
        await handleError(err, { social: err.social });
      } else if (err instanceof AuthSdkError && err.code === "social_cancelled") {
        setError(null);
      } else if (err instanceof SignInError) {
        setError(err.message);
      } else {
        setError(`${PROVIDERS[provider]} sign-in didn't work here. Try another way to sign in.`);
      }
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    client.getSignInOptions().then(setOptions, () => setOptions(null));
  }, [client]);
  const phoneAllowed = !!options && (options.phoneLogin || options.phoneRegistration);

  async function textSecondFactor() {
    setBusy(true);
    setError(null);
    try {
      await signIn({ username, password, sendPhoneCode: true, ...(newPassword ? { newPassword } : {}) });
    } catch (err) {
      if (err instanceof SignInError && err.code === "mfa_required") {
        setSmsMode(true);
        setUseRecovery(false);
        setStep({ kind: "code" });
        setNotice(err.message);
      } else {
        setError(err instanceof Error ? err.message : "Couldn't send the code. Try again in a moment.");
      }
    } finally {
      setBusy(false);
    }
  }

  async function sendPhoneCode() {
    setBusy(true);
    setError(null);
    try {
      await client.requestPhoneCode(phone);
      setCodeSent(true);
      setNotice(options?.phoneRegistration
        ? "We've texted a code to that number."
        : "If that number belongs to an account, we've texted it a code.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't send the code. Try again in a moment.");
    } finally {
      setBusy(false);
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (byPhone && !codeSent) return sendPhoneCode();
    setBusy(true);
    setError(null);
    // The texted code is sent again with each later step; it's used up only when sign-in completes.
    const opts: SignInOptions = social ? { social } : byPhone ? { phone, phoneCode } : { username, password };
    if (step.kind === "code") {
      Object.assign(opts, smsMode ? { phoneCode: code } : useRecovery ? { recoveryCode: code } : { otp: code });
    }
    if (step.kind === "enroll") Object.assign(opts, { totpSecret: step.secret, otp: code });
    // Kept for the following steps: the server applies it only after the second factor.
    if (newPassword) opts.newPassword = newPassword;
    try {
      await signIn(opts);
    } catch (err) {
      await handleError(err, opts);
    } finally {
      setBusy(false);
    }
  }

  /** What the account still needs after a sign-in attempt (password, texted code or provider). */
  async function handleError(err: unknown, opts: SignInOptions) {
    {
      if (!(err instanceof SignInError)) {
        setError("Sign-in is unavailable right now. Try again in a moment.");
      } else if (err.code === "action_required" && err.passkey) {
        // An admin requires a passkey: create it now, then finish signing in with it.
        try {
          const credential = await createPasskey(err.passkey.options);
          await signIn({ ...opts, passkeyState: err.passkey.state, passkeyCredential: credential });
        } catch (inner) {
          setError(inner instanceof SignInError ? inner.message : "Your account needs a passkey, and none was created. Try again.");
        }
      } else if (err.code === "mfa_required") {
        if (err.smsAvailable) setPhoneHint(err.phoneHint ?? "");
        setPasskeyOffered(err.passkeyAvailable);
        setStep({ kind: "code" });
      } else if (err.code === "action_required" && err.totp) {
        if (err.smsAvailable) setPhoneHint(err.phoneHint ?? "");
        setStep({ kind: "enroll", secret: err.totp.secret, qrSvg: err.totp.qrSvg, key: err.totp.key });
      } else if (err.code === "action_required" && err.requiredActions.includes("UPDATE_PASSWORD")) {
        setStep({ kind: "new-password" });
      } else if (err.code === "action_required" && err.requiredActions.includes("VERIFY_EMAIL")) {
        setStep({ kind: "verify-email" });
      } else if (err.code === "password_rejected") {
        setStep({ kind: "new-password" });
        setError(err.message);
      } else if (err.code === "invalid_grant" && step.kind === "credentials" && !opts.social) {
        setError(byPhone ? "That code is wrong or has expired." : "Invalid username or password.");
      } else {
        setError(err.message);
      }
      setCode("");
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
      {step.kind === "credentials" && byPhone && (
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
      {step.kind === "credentials" && !byPhone && (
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
          <p className="break-all font-mono text-xs">Key: {step.key}</p>
        </div>
      )}
      {(step.kind === "code" || step.kind === "enroll") && (
        <label className="block text-sm font-medium text-slate-700">
          {smsMode ? "Code from the text message" : useRecovery ? "Recovery code" : "Authenticator code"}
          <input className={input} autoComplete="one-time-code" inputMode={useRecovery ? "text" : "numeric"}
            required autoFocus value={code} onChange={(e) => setCode(e.target.value)} />
        </label>
      )}
      {(step.kind === "code" || step.kind === "enroll") && phoneHint !== null && !smsMode && (
        <button type="button" disabled={busy} onClick={() => void textSecondFactor()}
          className="block text-sm font-medium text-indigo-600 hover:text-indigo-700">
          Text a code to my phone {phoneHint}
        </button>
      )}
      {step.kind === "code" && passkeyOffered && canUsePasskeys && (
        <button type="button" disabled={busy} onClick={() => void usePasskey()}
          className="block text-sm font-medium text-indigo-600 hover:text-indigo-700">
          Use my passkey instead
        </button>
      )}
      {step.kind === "code" && !smsMode && (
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
      {step.kind === "credentials" && options && Object.keys(options.socialProviders ?? {}).length > 0 && (
        <div className="flex flex-wrap gap-2" aria-label="Sign in with another account">
          {(Object.keys(PROVIDERS) as SocialProvider[])
            .filter((p) => options.socialProviders?.[p])
            .map((p) => (
              <button key={p} type="button" disabled={busy} onClick={() => void startSocial(p)}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60">
                Continue with {PROVIDERS[p]}
              </button>
            ))}
        </div>
      )}
      {step.kind === "credentials" && canUsePasskeys && (
        <button type="button" onClick={() => void usePasskey()} disabled={busy}
          className="block text-sm font-medium text-indigo-600 hover:text-indigo-700">
          Sign in with a passkey
        </button>
      )}
      {step.kind === "credentials" && !byPhone && (
        <button type="button" onClick={() => void forgot()} disabled={busy}
          className="block text-sm font-medium text-indigo-600 hover:text-indigo-700">
          Forgot password?
        </button>
      )}
      {step.kind === "credentials" && phoneAllowed && (
        <button type="button" disabled={busy}
          onClick={() => { setByPhone(!byPhone); setCodeSent(false); setPhoneCode(""); setError(null); setNotice(null); }}
          className="block text-sm font-medium text-indigo-600 hover:text-indigo-700">
          {byPhone ? "Use username and password" : "Use phone number"}
        </button>
      )}
      {notice && <p role="status" className="text-sm text-emerald-700">{notice}</p>}
      {error && <p role="alert" className="text-sm text-rose-700">{error}</p>}
      <button type="submit" disabled={busy}
        className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-60">
        <LogIn className="h-4 w-4" />
        {busy ? "Please wait..." : byPhone && !codeSent ? "Text me a code" : step.kind === "credentials" ? "Sign in" : "Continue"}
      </button>
    </form>
  );
}
