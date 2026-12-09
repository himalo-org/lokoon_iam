"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { adminFetch } from "@/lib/api-client";
import { UserPicker } from "@/components/user-picker";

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

const field = "w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm";
const labelCls = "block space-y-1 text-xs font-medium text-slate-600";

export default function AccessRequestsPage() {
  const queryClient = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [targetUserId, setTargetUserId] = useState("");
  const [roleId, setRoleId] = useState("");
  const [minutes, setMinutes] = useState(60);
  const [justification, setJustification] = useState("");

  const rolesQuery = useQuery({
    queryKey: ["admin", "roles"],
    queryFn: () => adminFetch<Array<{ id: string; name: string }>>("/iam/roles"),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      adminFetch("/iam/access-requests", {
        method: "POST",
        body: JSON.stringify({
          target_user_id: targetUserId,
          role_id: roleId,
          scope_type: "platform",
          justification,
          duration_minutes: minutes,
        }),
      }),
    onSuccess: () => {
      setError(null);
      setJustification("");
      setMessage("Access request created. Another admin must approve it.");
      void queryClient.invalidateQueries({ queryKey: ["admin", "access-requests"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Couldn't create the request"),
  });
  const roleName = (id: string) => rolesQuery.data?.find((r) => r.id === id)?.name ?? id;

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

      <form
        onSubmit={(e) => {
          e.preventDefault();
          setMessage(null);
          createMutation.mutate();
        }}
        className="grid grid-cols-1 items-end gap-3 rounded-xl border border-slate-200 bg-white p-5 shadow-sm sm:grid-cols-5"
      >
        <UserPicker label="For user" value={targetUserId} onChange={setTargetUserId} />
        <label className={labelCls}>
          <span>Role</span>
          <select required value={roleId} onChange={(e) => setRoleId(e.target.value)} className={field}>
            <option value="">Select role…</option>
            {(rolesQuery.data ?? []).map((r) => (
              <option key={r.id} value={r.id}>
                {r.name}
              </option>
            ))}
          </select>
        </label>
        <label className={labelCls}>
          <span>For how long</span>
          <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} className={field}>
            <option value={60}>1 hour</option>
            <option value={240}>4 hours</option>
            <option value={480}>8 hours</option>
            <option value={1440}>1 day</option>
            <option value={10080}>7 days</option>
          </select>
        </label>
        <label className={labelCls}>
          <span>Why (at least 5 characters)</span>
          <input
            required
            minLength={5}
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
            className={field}
          />
        </label>
        <button
          type="submit"
          disabled={createMutation.isPending || !targetUserId}
          className="rounded-lg bg-slate-900 px-4 py-1.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
        >
          Request Access
        </button>
      </form>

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

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Target User</th>
              <th className="px-4 py-3">Role</th>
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
                <td className="px-4 py-3 font-mono text-xs text-slate-700">{roleName(req.role_id)}</td>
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
                <td colSpan={7} className="px-4 py-6 text-center text-slate-500">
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
