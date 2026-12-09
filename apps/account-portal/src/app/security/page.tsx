"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { KeyRound, Trash2 } from "lucide-react";
import { createPasskey, totpKey } from "@himalo-org/auth-sdk";
import { useAccountAuth } from "@/components/providers";
import { extractErrorMessage, formatDateTime } from "@/lib/utils";

export default function SecurityPage() {
  const { api } = useAccountAuth();
  const queryClient = useQueryClient();

  const credentialsQuery = useQuery({
    queryKey: ["account", "credentials"],
    queryFn: () => api.getIdpCredentials(),
  });

  const appsQuery = useQuery({
    queryKey: ["account", "applications"],
    queryFn: () => api.getConnectedApplications(),
  });

  const linkedQuery = useQuery({
    queryKey: ["account", "linked-accounts"],
    queryFn: () => api.getLinkedAccounts(),
  });
  const unlinkMutation = useMutation({
    mutationFn: (provider: string) => api.unlinkAccount(provider),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["account", "linked-accounts"] }),
  });

  const deleteCredentialMutation = useMutation({
    mutationFn: (credentialId: string) => api.deleteIdpCredential(credentialId),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["account", "credentials"] }),
  });

  const revokeConsentMutation = useMutation({
    mutationFn: (clientId: string) => api.revokeApplicationConsent(clientId),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["account", "applications"] }),
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div>
          <h1 className="text-lg font-semibold text-slate-900">Security, MFA &amp; Passkeys</h1>
          <p className="mt-1 text-sm text-slate-600">
            Manage your password, authenticator app, passkeys and phone number.
          </p>
        </div>
      </div>

      <SignInMethods />
      <PhoneNumber />

      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex items-center gap-2">
          <KeyRound className="h-5 w-5 text-indigo-600" />
          <h2 className="text-base font-semibold text-slate-900">Authentication Credentials</h2>
        </div>

        {credentialsQuery.isError ? (
          <p className="mt-3 text-sm text-amber-700">
            Unable to load credentials ({extractErrorMessage(credentialsQuery.error)}).
          </p>
        ) : credentialsQuery.isLoading ? (
          <p className="mt-3 text-sm text-slate-500">Loading credentials...</p>
        ) : (
          <div className="mt-4 space-y-4">
            {(credentialsQuery.data ?? []).map((container) => (
              <div key={container.type} className="rounded-lg border border-slate-200 p-4">
                <div className="flex items-center justify-between">
                  <div>
                    <div className="font-medium text-slate-900">
                      {container.displayName ?? container.type}
                    </div>
                    {container.helptext && (
                      <div className="text-xs text-slate-500">{container.helptext}</div>
                    )}
                  </div>
                  <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
                    {container.category}
                  </span>
                </div>
                {container.userCredentialMetadatas.length > 0 ? (
                  <ul className="mt-3 space-y-2 border-t border-slate-100 pt-3">
                    {container.userCredentialMetadatas.map(({ credential }) => (
                      <li
                        key={credential.id}
                        className="flex items-center justify-between text-sm text-slate-700"
                      >
                        <div>
                          <span className="font-medium">
                            {credential.userLabel || credential.type}
                          </span>
                          <span className="ml-2 text-xs text-slate-500">
                            Added {formatDateTime(credential.createdDate)}
                          </span>
                        </div>
                        {container.removeable && (
                          <button
                            type="button"
                            onClick={() => deleteCredentialMutation.mutate(credential.id)}
                            className="inline-flex items-center gap-1 text-xs font-medium text-rose-600 hover:text-rose-700"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            Remove
                          </button>
                        )}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="mt-2 text-xs text-slate-500">No credentials configured.</p>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {(linkedQuery.data ?? []).length > 0 && (
        <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <h2 className="text-base font-semibold text-slate-900">Linked accounts</h2>
          <p className="mt-1 text-sm text-slate-600">
            Signing in with one of these whose verified email is yours links it to this account.
          </p>
          <ul className="mt-4 divide-y divide-slate-100">
            {(linkedQuery.data ?? []).map((l) => (
              <li key={l.provider} className="flex items-center justify-between py-3 text-sm">
                <span className="font-medium capitalize text-slate-800">
                  {l.provider === "github" ? "GitHub" : l.provider}
                  <span className="ml-2 font-normal text-slate-500">
                    {l.connected ? (l.linkedAs ?? "Linked") : "Not linked"}
                  </span>
                </span>
                {l.connected && (
                  <button type="button" disabled={unlinkMutation.isPending}
                    onClick={() => unlinkMutation.mutate(l.provider)}
                    className="text-sm font-medium text-rose-600 hover:text-rose-700">
                    Unlink
                  </button>
                )}
              </li>
            ))}
          </ul>
          {unlinkMutation.isError && (
            <p role="alert" className="mt-2 text-sm text-rose-700">{extractErrorMessage(unlinkMutation.error)}</p>
          )}
        </section>
      )}

      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h2 className="text-base font-semibold text-slate-900">Connected Applications</h2>
        {appsQuery.isError ? (
          <p className="mt-3 text-sm text-amber-700">
            Unable to load connected applications ({extractErrorMessage(appsQuery.error)}).
          </p>
        ) : (appsQuery.data ?? []).length === 0 ? (
          <p className="mt-3 text-sm text-slate-500">No connected applications found.</p>
        ) : (
          <div className="mt-4 divide-y divide-slate-100">
            {(appsQuery.data ?? []).map((app) => (
              <div key={app.clientId} className="flex items-center justify-between py-3 text-sm">
                <div>
                  <div className="font-medium text-slate-900">{app.clientName ?? app.clientId}</div>
                  <div className="text-xs text-slate-500">
                    {app.inUse ? "Active session" : "Authorized"} &middot;{" "}
                    {app.offlineAccess ? "Offline access" : "Standard session"}
                  </div>
                </div>
                {app.consent && (
                  <button
                    type="button"
                    onClick={() => revokeConsentMutation.mutate(app.clientId)}
                    className="rounded-lg border border-slate-300 px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    Revoke Consent
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

const field =
  "mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500";
const button =
  "rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-60";

/** A readable default name for a new passkey, e.g. "Chrome on Windows". */
function passkeyLabel(): string {
  const ua = typeof navigator === "undefined" ? "" : navigator.userAgent;
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} on ${os}` : browser;
}

/** Password, authenticator app, recovery codes and passkeys, all in the portal. */
function SignInMethods() {
  const { api } = useAccountAuth();
  const queryClient = useQueryClient();
  const [current, setCurrent] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [setup, setSetup] = useState<{ secret: string; uri: string; qr_svg: string } | null>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[]>([]);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = useMutation({
    mutationFn: async (action: "password" | "totp-start" | "totp-finish" | "recovery" | "passkey") => {
      setError(null);
      setNotice(null);
      if (action === "password") {
        await api.changePassword(current, newPassword);
        setNewPassword("");
        setNotice("Password changed. Other devices were signed out.");
      } else if (action === "totp-start") {
        setSetup(await api.startAuthenticatorSetup(current));
      } else if (action === "totp-finish" && setup) {
        const done = await api.finishAuthenticatorSetup(current, setup.secret, code);
        setSetup(null);
        setCode("");
        setCodes(done.recovery_codes);
        setNotice("Authenticator app added.");
      } else if (action === "recovery") {
        setCodes((await api.newRecoveryCodes(current)).recovery_codes);
      } else if (action === "passkey") {
        // The browser's prompt runs on this page: its origin is in auth-service's WEBAUTHN_ORIGINS.
        const start = await api.startPasskeySetup(current);
        const credential = await createPasskey(start.options);
        await api.finishPasskeySetup(start.passkey_state, credential, passkeyLabel());
        setNotice("Passkey added. You can now sign in with it, without a password.");
      }
      void queryClient.invalidateQueries({ queryKey: ["account", "credentials"] });
    },
    onError: (err) => setError(extractErrorMessage(err)),
  });

  return (
    <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
      <h2 className="text-base font-semibold text-slate-900">Sign-in methods</h2>
      <label className="block max-w-sm text-sm font-medium text-slate-700">
        Current password (needed for every change here)
        <input className={field} type="password" autoComplete="current-password" value={current}
          onChange={(e) => setCurrent(e.target.value)} />
      </label>

      <div className="flex max-w-sm items-end gap-2">
        <label className="block flex-1 text-sm font-medium text-slate-700">
          New password
          <input className={field} type="password" autoComplete="new-password" value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)} />
        </label>
        <button type="button" className={button} disabled={run.isPending || !current || !newPassword}
          onClick={() => run.mutate("password")}>
          Change password
        </button>
      </div>

      {setup ? (
        <div className="max-w-sm space-y-2 text-sm text-slate-600">
          <p>Scan this code with your authenticator app, then enter the code it shows.</p>
          {/* Server-made SVG shown as an image: it can't run script. */}
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img alt="Authenticator setup QR code" width={180} height={180}
            src={`data:image/svg+xml;utf8,${encodeURIComponent(setup.qr_svg)}`} />
          <p className="break-all font-mono text-xs">Key: {totpKey(setup.uri)}</p>
          <div className="flex items-end gap-2">
            <label className="block flex-1 font-medium text-slate-700">
              Code
              <input className={field} inputMode="numeric" autoComplete="one-time-code" value={code}
                onChange={(e) => setCode(e.target.value)} />
            </label>
            <button type="button" className={button} disabled={run.isPending || !code}
              onClick={() => run.mutate("totp-finish")}>
              Add
            </button>
          </div>
        </div>
      ) : (
        <div className="flex flex-wrap gap-2">
          <button type="button" className={button} disabled={run.isPending || !current}
            onClick={() => run.mutate("totp-start")}>
            Add authenticator app
          </button>
          <button type="button" className={button} disabled={run.isPending || !current}
            onClick={() => run.mutate("recovery")}>
            New recovery codes
          </button>
          <button type="button" className={button} disabled={run.isPending || !current}
            onClick={() => run.mutate("passkey")}>
            Add a passkey
          </button>
        </div>
      )}

      {codes.length > 0 && (
        <div className="max-w-sm rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm">
          <p className="font-medium text-amber-900">Save these recovery codes. Each works once; they are shown only now.</p>
          <ul className="mt-2 grid grid-cols-2 gap-1 font-mono text-xs">
            {codes.map((c) => <li key={c}>{c}</li>)}
          </ul>
        </div>
      )}
      {notice && <p className="text-sm text-emerald-700">{notice}</p>}
      {error && <p role="alert" className="text-sm text-rose-700">{error}</p>}
    </section>
  );
}

/** A verified number can be used to sign in with a texted code. */
function PhoneNumber() {
  const { api } = useAccountAuth();
  const queryClient = useQueryClient();
  const profile = useQuery({ queryKey: ["account", "sign-in-profile"], queryFn: () => api.getSignInProfile() });
  const [current, setCurrent] = useState("");
  const [phone, setPhone] = useState("");
  const [pending, setPending] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const saved = profile.data?.phoneVerified ? profile.data.phoneNumber : null;

  const run = useMutation({
    mutationFn: async (action: "send" | "verify" | "remove") => {
      setError(null);
      setNotice(null);
      if (action === "send") {
        setPending((await api.sendPhoneCode(current, phone)).phone);
        setNotice("We texted you a code. It expires in 10 minutes.");
      } else if (action === "verify" && pending) {
        await api.verifyPhone(pending, code);
        setPending(null);
        setCode("");
        setPhone("");
        setNotice("Phone number verified. You can now sign in with a texted code.");
      } else if (action === "remove") {
        await api.removePhone(current);
        setNotice("Phone number removed.");
      }
      void queryClient.invalidateQueries({ queryKey: ["account", "sign-in-profile"] });
    },
    onError: (err) => setError(extractErrorMessage(err)),
  });

  return (
    <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
      <h2 className="text-base font-semibold text-slate-900">Phone number</h2>
      <p className="text-sm text-slate-600">
        {saved ? <>Verified: <span className="font-mono">{saved}</span></> : "No verified phone number."}
      </p>
      {pending ? (
        <div className="flex max-w-sm items-end gap-2">
          <label className="block flex-1 text-sm font-medium text-slate-700">
            Code sent to {pending}
            <input className={field} inputMode="numeric" autoComplete="one-time-code" value={code}
              onChange={(e) => setCode(e.target.value)} />
          </label>
          <button type="button" className={button} disabled={run.isPending || !code}
            onClick={() => run.mutate("verify")}>
            Verify
          </button>
        </div>
      ) : (
        <>
          <label className="block max-w-sm text-sm font-medium text-slate-700">
            Current password
            <input className={field} type="password" autoComplete="current-password" value={current}
              onChange={(e) => setCurrent(e.target.value)} />
          </label>
          <div className="flex max-w-sm items-end gap-2">
            <label className="block flex-1 text-sm font-medium text-slate-700">
              {saved ? "New phone number" : "Phone number"}
              <input className={field} type="tel" autoComplete="tel" placeholder="+977 98XXXXXXXX" value={phone}
                onChange={(e) => setPhone(e.target.value)} />
            </label>
            <button type="button" className={button} disabled={run.isPending || !current || !phone}
              onClick={() => run.mutate("send")}>
              Text me a code
            </button>
          </div>
          {saved && (
            <button type="button" className="text-sm font-medium text-rose-700 hover:text-rose-800 disabled:opacity-60"
              disabled={run.isPending || !current} onClick={() => run.mutate("remove")}>
              Remove phone number
            </button>
          )}
        </>
      )}
      {notice && <p className="text-sm text-emerald-700">{notice}</p>}
      {error && <p role="alert" className="text-sm text-rose-700">{error}</p>}
    </section>
  );
}
