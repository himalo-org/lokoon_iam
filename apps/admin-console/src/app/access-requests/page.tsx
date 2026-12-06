"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { adminFetch } from "@/lib/api-client";

interface AccessRequestRow {
  id: string;
  requester_id: string;
  target_user_id: string;
  role_id: string;
  scope_type: string;
  justification: string;
  duration_minutes: number;
  status: string;
  created_at: string;
}

export default function AccessRequestsPage() {
  const queryClient = useQueryClient();
  const [error, setError] = useState<string | null>(null);

  const requestsQuery = useQuery({
    queryKey: ["admin", "access-requests"],
    queryFn: () => adminFetch<AccessRequestRow[]>("/iam/access-requests"),
  });

  const decideMutation = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "approved" | "rejected" }) =>
      adminFetch(`/iam/access-requests/${encodeURIComponent(id)}/decide`, {
        method: "POST",
        body: JSON.stringify({ decision, reason: `admin_${decision}` }),
      }),
    onSuccess: () => {
      setError(null);
      void queryClient.invalidateQueries({ queryKey: ["admin", "access-requests"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Decision failed"),
  });

  const items = requestsQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="text-lg font-semibold text-slate-900">JIT Access Requests</h1>
        <p className="mt-1 text-sm text-slate-600">
          Review time-bound privilege elevation requests (separation-of-duties &amp; Step-up MFA enforced).
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {error}
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Target User</th>
              <th className="px-4 py-3">Scope</th>
              <th className="px-4 py-3">Duration</th>
              <th className="px-4 py-3">Justification</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Decision</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {items.map((req) => (
              <tr key={req.id}>
                <td className="px-4 py-3 font-mono text-xs text-slate-900">{req.target_user_id}</td>
                <td className="px-4 py-3 text-slate-600">{req.scope_type}</td>
                <td className="px-4 py-3 text-slate-600">{req.duration_minutes}m</td>
                <td className="px-4 py-3 text-slate-700">{req.justification}</td>
                <td className="px-4 py-3">
                  <span className="rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700">
                    {req.status}
                  </span>
                </td>
                <td className="px-4 py-3 text-right">
                  {req.status === "pending" ? (
                    <div className="inline-flex gap-2">
                      <button
                        type="button"
                        onClick={() => decideMutation.mutate({ id: req.id, decision: "approved" })}
                        className="rounded border border-emerald-300 px-2.5 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-50"
                      >
                        Approve
                      </button>
                      <button
                        type="button"
                        onClick={() => decideMutation.mutate({ id: req.id, decision: "rejected" })}
                        className="rounded border border-rose-300 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                      >
                        Reject
                      </button>
                    </div>
                  ) : (
                    <span className="text-xs text-slate-400">Decided</span>
                  )}
                </td>
              </tr>
            ))}
            {!requestsQuery.isLoading && items.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  No access requests found.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
