"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, KeyRound, Link2, Trash2 } from "lucide-react";
import { useAccountAuth } from "@/components/providers";
import { getPortalAuthConfig } from "@/lib/auth-config";
import { extractErrorMessage, formatDateTime } from "@/lib/utils";

export default function SecurityPage() {
  const { api } = useAccountAuth();
  const queryClient = useQueryClient();
  const { accountConsoleUrl } = getPortalAuthConfig();

  const credentialsQuery = useQuery({
    queryKey: ["account", "credentials"],
    queryFn: () => api.getKeycloakCredentials(),
  });

  const linkedQuery = useQuery({
    queryKey: ["account", "linked-accounts"],
    queryFn: () => api.getLinkedAccounts(),
  });

  const appsQuery = useQuery({
    queryKey: ["account", "applications"],
    queryFn: () => api.getConnectedApplications(),
  });

  const deleteCredentialMutation = useMutation({
    mutationFn: (credentialId: string) => api.deleteKeycloakCredential(credentialId),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["account", "credentials"] }),
  });

  const unlinkMutation = useMutation({
    mutationFn: (alias: string) => api.unlinkSocialAccount(alias),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["account", "linked-accounts"] }),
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
            Manage passwords, TOTP authenticators, WebAuthn passkeys, and social logins.
          </p>
        </div>
        <a
          href={`${accountConsoleUrl}/account-security/signing-in`}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white hover:bg-indigo-700"
        >
          Manage in Keycloak Console
          <ExternalLink className="h-4 w-4" />
        </a>
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex items-center gap-2">
          <KeyRound className="h-5 w-5 text-indigo-600" />
          <h2 className="text-base font-semibold text-slate-900">Authentication Credentials</h2>
        </div>

        {credentialsQuery.isError ? (
          <p className="mt-3 text-sm text-amber-700">
            Unable to load Keycloak credentials ({extractErrorMessage(credentialsQuery.error)}).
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

      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex items-center gap-2">
          <Link2 className="h-5 w-5 text-indigo-600" />
          <h2 className="text-base font-semibold text-slate-900">Linked Social Logins</h2>
        </div>

        {linkedQuery.isError ? (
          <p className="mt-3 text-sm text-amber-700">
            Unable to load linked accounts ({extractErrorMessage(linkedQuery.error)}).
          </p>
        ) : (linkedQuery.data ?? []).length === 0 ? (
          <p className="mt-3 text-sm text-slate-500">No external identity providers configured.</p>
        ) : (
          <div className="mt-4 divide-y divide-slate-100">
            {(linkedQuery.data ?? []).map((acc) => (
              <div key={acc.providerAlias} className="flex items-center justify-between py-3 text-sm">
                <div>
                  <div className="font-medium text-slate-900">{acc.displayName}</div>
                  <div className="text-xs text-slate-500">
                    {acc.connected ? `Connected as ${acc.linkedUsername ?? acc.providerAlias}` : "Not connected"}
                  </div>
                </div>
                {acc.connected && (
                  <button
                    type="button"
                    onClick={() => unlinkMutation.mutate(acc.providerAlias)}
                    className="rounded-lg border border-rose-200 px-3 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                  >
                    Unlink
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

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
