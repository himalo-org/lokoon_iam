"use client";

import { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, ShieldAlert } from "lucide-react";
import { useAccountAuth } from "@/components/providers";
import {
  DELETE_CONFIRMATION_PHRASE,
  type DeleteAccountFormValues,
  deleteAccountSchema,
} from "@/lib/schemas";
import { downloadJsonFile, extractErrorMessage, formatDateTime } from "@/lib/utils";

const STANDARD_CONSENTS = [
  { type: "terms_of_service", version: "2026-01", label: "Terms of Service" },
  { type: "privacy_policy", version: "2026-01", label: "Privacy Policy" },
  { type: "marketing_communications", version: "2026-01", label: "Marketing Communications" },
] as const;

export default function PrivacyPage() {
  const { api, logout } = useAccountAuth();
  const queryClient = useQueryClient();
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const profileQuery = useQuery({
    queryKey: ["account", "me"],
    queryFn: () => api.getMe(),
  });

  const consentsQuery = useQuery({
    queryKey: ["account", "consents"],
    queryFn: () => api.listMyConsents(),
  });

  const recordConsentMutation = useMutation({
    mutationFn: (input: { consent_type: string; consent_version: string; granted: boolean }) =>
      api.recordConsent(input),
    onSuccess: () => {
      setMessage("Consent preference recorded.");
      void queryClient.invalidateQueries({ queryKey: ["account", "consents"] });
    },
    onError: (err) => setError(extractErrorMessage(err)),
  });

  const exportMutation = useMutation({
    mutationFn: () => api.exportPersonalData(),
    onSuccess: (data) => {
      downloadJsonFile(data, `lokoon-personal-data-${new Date().toISOString().slice(0, 10)}.json`);
      setMessage("Personal data export downloaded.");
    },
    onError: (err) => setError(extractErrorMessage(err)),
  });

  const deleteForm = useForm({
    resolver: zodResolver(deleteAccountSchema),
  });

  const deleteMutation = useMutation({
    mutationFn: (values: DeleteAccountFormValues) =>
      api.requestAccountDeletion({
        profile_version: profileQuery.data?.profile_version,
        reason: values.reason,
      }),
    onSuccess: async () => {
      await logout();
    },
    onError: (err) => setError(extractErrorMessage(err)),
  });

  const consents = consentsQuery.data ?? [];

  return (
    <div className="space-y-6">
      {message && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-800">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {error}
        </div>
      )}

      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-lg font-semibold text-slate-900">Personal Data Export (GDPR)</h1>
            <p className="mt-1 text-sm text-slate-600">
              Download a JSON archive of your profile, external identities, consents, and roles.
            </p>
          </div>
          <button
            type="button"
            onClick={() => exportMutation.mutate()}
            disabled={exportMutation.isPending}
            className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            <Download className="h-4 w-4" />
            {exportMutation.isPending ? "Preparing Export..." : "Download My Data"}
          </button>
        </div>
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h2 className="text-base font-semibold text-slate-900">Consent History</h2>
        <div className="mt-4 space-y-3">
          {STANDARD_CONSENTS.map((item) => {
            const latest = consents.find((c) => c.consent_type === item.type);
            const granted = latest?.granted ?? false;
            return (
              <div
                key={item.type}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 p-3 text-sm"
              >
                <div>
                  <div className="font-medium text-slate-900">{item.label}</div>
                  <div className="text-xs text-slate-500">
                    Version {item.version} &middot;{" "}
                    {latest ? `Updated ${formatDateTime(latest.created_at)}` : "Not recorded"}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    recordConsentMutation.mutate({
                      consent_type: item.type,
                      consent_version: item.version,
                      granted: !granted,
                    })
                  }
                  className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  {granted ? "Revoke Consent" : "Grant Consent"}
                </button>
              </div>
            );
          })}
        </div>
      </section>

      <form
        onSubmit={deleteForm.handleSubmit((values) => deleteMutation.mutate(values))}
        className="rounded-xl border border-rose-200 bg-white p-6 shadow-sm"
      >
        <div className="flex items-center gap-2 text-rose-700">
          <ShieldAlert className="h-5 w-5" />
          <h2 className="text-base font-semibold">Delete &amp; Anonymize Account</h2>
        </div>
        <p className="mt-2 text-sm text-slate-600">
          This permanently anonymizes your personal profile and revokes active access across Lokoon
          services. Type <code>{DELETE_CONFIRMATION_PHRASE}</code> to confirm.
        </p>

        <div className="mt-4 space-y-4">
          <div>
            <label className="block text-sm font-medium text-slate-700" htmlFor="confirmationPhrase">
              Confirmation Phrase
            </label>
            <input
              id="confirmationPhrase"
              {...deleteForm.register("confirmationPhrase")}
              placeholder={DELETE_CONFIRMATION_PHRASE}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
            {deleteForm.formState.errors.confirmationPhrase && (
              <p className="mt-1 text-xs text-rose-600">
                {deleteForm.formState.errors.confirmationPhrase.message}
              </p>
            )}
          </div>

          <div>
            <label className="block text-sm font-medium text-slate-700" htmlFor="reason">
              Reason (optional)
            </label>
            <input
              id="reason"
              {...deleteForm.register("reason")}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>

          <label className="flex items-center gap-2 text-sm text-slate-700">
            <input
              type="checkbox"
              {...deleteForm.register("acknowledgeIrreversible")}
              className="h-4 w-4"
            />
            I understand that account deletion and anonymization cannot be undone.
          </label>
          {deleteForm.formState.errors.acknowledgeIrreversible && (
            <p className="text-xs text-rose-600">
              {deleteForm.formState.errors.acknowledgeIrreversible.message}
            </p>
          )}
        </div>

        <div className="mt-5 flex justify-end">
          <button
            type="submit"
            disabled={deleteMutation.isPending}
            className="rounded-lg bg-rose-600 px-4 py-2 text-sm font-medium text-white hover:bg-rose-700 disabled:opacity-50"
          >
            {deleteMutation.isPending ? "Deleting Account..." : "Permanently Delete Account"}
          </button>
        </div>
      </form>
    </div>
  );
}
