"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { adminFetch } from "@/lib/api-client";

interface MigrationMappingRow {
  id: string;
  source_system: string;
  source_user_id: string;
  global_user_id: string;
  email?: string | null;
  verification_status: string;
  migration_state: string;
  created_at: string;
}

interface PrivacyRequestRow {
  id: string;
  user_id: string;
  request_type: string;
  status: string;
  reason?: string | null;
  created_at: string;
}

export default function MigrationsPage() {
  const queryClient = useQueryClient();
  const [error, setError] = useState<string | null>(null);

  const mappingsQuery = useQuery({
    queryKey: ["admin", "migrations"],
    queryFn: () => adminFetch<MigrationMappingRow[]>("/iam/migrations"),
  });

  const privacyQuery = useQuery({
    queryKey: ["admin", "privacy-requests"],
    queryFn: () => adminFetch<PrivacyRequestRow[]>("/iam/privacy-requests"),
  });

  const completePrivacyMutation = useMutation({
    mutationFn: (id: string) =>
      adminFetch(`/iam/privacy-requests/${encodeURIComponent(id)}/complete`, {
        method: "POST",
        body: JSON.stringify({ status: "completed" }),
      }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["admin", "privacy-requests"] }),
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to complete request"),
  });

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="text-lg font-semibold text-slate-900">
          Account Migrations &amp; Privacy Governance
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Track legacy Places/Events account mappings and GDPR export/erasure requests.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {error}
        </div>
      )}

      <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-4 py-3 text-sm font-semibold text-slate-900">
          Account Migration Mappings
        </div>
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Source</th>
              <th className="px-4 py-3">Source User ID</th>
              <th className="px-4 py-3">Global User ID</th>
              <th className="px-4 py-3">Verification</th>
              <th className="px-4 py-3">State</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {(mappingsQuery.data ?? []).map((m) => (
              <tr key={m.id}>
                <td className="px-4 py-3 font-medium text-slate-900">{m.source_system}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-600">{m.source_user_id}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-600">{m.global_user_id}</td>
                <td className="px-4 py-3 text-slate-600">{m.verification_status}</td>
                <td className="px-4 py-3 text-slate-700">{m.migration_state}</td>
              </tr>
            ))}
            {!mappingsQuery.isLoading && (mappingsQuery.data ?? []).length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No migration mappings recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>

      <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-4 py-3 text-sm font-semibold text-slate-900">
          GDPR Privacy Requests
        </div>
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">User ID</th>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {(privacyQuery.data ?? []).map((req) => (
              <tr key={req.id}>
                <td className="px-4 py-3 font-mono text-xs text-slate-900">{req.user_id}</td>
                <td className="px-4 py-3 text-slate-700">{req.request_type}</td>
                <td className="px-4 py-3 text-slate-600">{req.status}</td>
                <td className="px-4 py-3 text-right">
                  {req.status === "pending" && (
                    <button
                      type="button"
                      onClick={() => completePrivacyMutation.mutate(req.id)}
                      className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      Complete
                    </button>
                  )}
                </td>
              </tr>
            ))}
            {!privacyQuery.isLoading && (privacyQuery.data ?? []).length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                  No privacy requests recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
    </div>
  );
}
