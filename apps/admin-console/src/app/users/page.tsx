"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { adminFetch } from "@/lib/api-client";

interface AdminUserRow {
  id: string;
  email?: string | null;
  username?: string | null;
  full_name?: string | null;
  enabled?: boolean; // Keycloak user representation; false = suspended
}

export default function UsersPage() {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [selectedUserId, setSelectedUserId] = useState<string | null>(null);
  const [checkedIds, setCheckedIds] = useState<string[]>([]);
  const [confirmSuspendId, setConfirmSuspendId] = useState<string | null>(null);
  const [confirmBulkAction, setConfirmBulkAction] = useState<
    "activate" | "suspend" | "revoke_sessions" | null
  >(null);
  const [error, setError] = useState<string | null>(null);

  const usersQuery = useQuery({
    queryKey: ["admin", "users", search],
    queryFn: () =>
      adminFetch<AdminUserRow[]>(
        `/iam/users${search.trim() ? `?q=${encodeURIComponent(search.trim())}` : ""}`
      ),
  });

  const sessionsQuery = useQuery({
    queryKey: ["admin", "users", selectedUserId, "sessions"],
    enabled: Boolean(selectedUserId),
    queryFn: () =>
      adminFetch<Array<{ id: string; ipAddress?: string; lastAccess?: number }>>(
        `/iam/users/${encodeURIComponent(selectedUserId!)}/sessions`
      ),
  });

  const mfaQuery = useQuery({
    queryKey: ["admin", "users", selectedUserId, "mfa"],
    enabled: Boolean(selectedUserId),
    queryFn: () =>
      adminFetch<Array<{ id: string; type?: string; userLabel?: string }>>(
        `/iam/users/${encodeURIComponent(selectedUserId!)}/mfa-credentials`
      ),
  });

  const suspendMutation = useMutation({
    mutationFn: (id: string) =>
      adminFetch(`/iam/users/${encodeURIComponent(id)}/suspend`, {
        method: "POST",
        body: JSON.stringify({ reason_code: "admin_console_suspension" }),
      }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["admin", "users"] }),
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to suspend user"),
  });

  const reactivateMutation = useMutation({
    mutationFn: (id: string) =>
      adminFetch(`/iam/users/${encodeURIComponent(id)}/reactivate`, { method: "POST" }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["admin", "users"] }),
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to reactivate user"),
  });

  const bulkMutation = useMutation({
    mutationFn: (action: "activate" | "suspend" | "revoke_sessions") =>
      adminFetch("/iam/users/bulk", {
        method: "POST",
        body: JSON.stringify({
          user_ids: checkedIds,
          action,
          reason_code: `bulk_${action}`,
        }),
      }),
    onSuccess: () => {
      setCheckedIds([]);
      setError(null);
      void queryClient.invalidateQueries({ queryKey: ["admin", "users"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Bulk operation failed"),
  });

  const revokeAllSessionsMutation = useMutation({
    mutationFn: (id: string) =>
      adminFetch(`/iam/users/${encodeURIComponent(id)}/sessions/revoke`, { method: "POST" }),
    onSuccess: () =>
      void queryClient.invalidateQueries({ queryKey: ["admin", "users", selectedUserId, "sessions"] }),
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to revoke sessions"),
  });

  const users = Array.isArray(usersQuery.data) ? usersQuery.data : [];

  function toggleChecked(id: string) {
    setCheckedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div>
          <h1 className="text-lg font-semibold text-slate-900">Users &amp; Directory</h1>
          <p className="text-sm text-slate-600">
            Search accounts, inspect sessions/MFA credentials, and execute bulk governance actions.
          </p>
        </div>
        <input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter by email or username..."
          className="w-64 rounded-lg border border-slate-300 px-3 py-2 text-sm"
        />
      </div>

      {checkedIds.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-300 bg-white px-4 py-3 text-sm shadow-sm">
          <span className="font-medium text-slate-800">{checkedIds.length} user(s) selected</span>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setConfirmBulkAction("activate")}
              className="rounded-lg border border-emerald-300 px-3 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-50"
            >
              Bulk Activate
            </button>
            <button
              type="button"
              onClick={() => setConfirmBulkAction("revoke_sessions")}
              className="rounded-lg border border-amber-300 px-3 py-1 text-xs font-medium text-amber-800 hover:bg-amber-50"
            >
              Bulk Revoke Sessions
            </button>
            <button
              type="button"
              onClick={() => setConfirmBulkAction("suspend")}
              className="rounded-lg border border-rose-300 px-3 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
            >
              Bulk Suspend
            </button>
          </div>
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
              <th className="px-4 py-3 w-8" />
              <th className="px-4 py-3">User</th>
              <th className="px-4 py-3">Email</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {usersQuery.isLoading ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  Loading users...
                </td>
              </tr>
            ) : users.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No users found.
                </td>
              </tr>
            ) : (
              users.map((u) => (
                <tr key={u.id}>
                  <td className="px-4 py-3">
                    <input
                      type="checkbox"
                      aria-label={`Select ${u.email ?? u.username ?? u.id}`}
                      checked={checkedIds.includes(u.id)}
                      onChange={() => toggleChecked(u.id)}
                    />
                  </td>
                  <td className="px-4 py-3 font-medium text-slate-900">
                    {u.full_name || u.username || u.id}
                  </td>
                  <td className="px-4 py-3 text-slate-600">{u.email ?? "—"}</td>
                  <td className="px-4 py-3">
                    <span className="rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700">
                      {u.enabled === false ? "suspended" : "active"}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right space-x-2">
                    <button
                      type="button"
                      onClick={() => setSelectedUserId(selectedUserId === u.id ? null : u.id)}
                      className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      {selectedUserId === u.id ? "Hide Details" : "Inspect"}
                    </button>
                    {u.enabled === false ? (
                      <button
                        type="button"
                        onClick={() => reactivateMutation.mutate(u.id)}
                        className="rounded border border-emerald-300 px-2.5 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-50"
                      >
                        Reactivate
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmSuspendId(u.id)}
                        className="rounded border border-rose-300 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                      >
                        Suspend
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {selectedUserId && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900">Active Sessions</h2>
              <button
                type="button"
                onClick={() => revokeAllSessionsMutation.mutate(selectedUserId)}
                className="rounded border border-rose-300 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
              >
                Revoke All
              </button>
            </div>
            <div className="mt-3 text-xs text-slate-600">
              {(sessionsQuery.data ?? []).length === 0
                ? "No active sessions."
                : (sessionsQuery.data ?? []).map((s) => (
                    <div key={s.id} className="border-t border-slate-100 py-1.5">
                      Session {s.id} &middot; IP {s.ipAddress ?? "—"}
                    </div>
                  ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h2 className="text-sm font-semibold text-slate-900">MFA Credentials</h2>
            <div className="mt-3 text-xs text-slate-600">
              {(mfaQuery.data ?? []).length === 0
                ? "No MFA credentials registered."
                : (mfaQuery.data ?? []).map((c) => (
                    <div key={c.id} className="border-t border-slate-100 py-1.5">
                      {c.type ?? "mfa"} &middot; {c.userLabel ?? c.id}
                    </div>
                  ))}
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(confirmSuspendId)}
        title="Suspend User Account"
        description="Suspending this user disables Keycloak login and emits an iam.user.suspended event."
        confirmLabel="Suspend User"
        onCancel={() => setConfirmSuspendId(null)}
        onConfirm={() => {
          if (confirmSuspendId) suspendMutation.mutate(confirmSuspendId);
          setConfirmSuspendId(null);
        }}
      />

      <ConfirmDialog
        open={Boolean(confirmBulkAction)}
        title={`Confirm Bulk Action: ${confirmBulkAction ?? ""}`}
        description={`Apply "${confirmBulkAction}" to ${checkedIds.length} selected user(s)?`}
        confirmLabel="Execute Bulk Action"
        destructive={confirmBulkAction !== "activate"}
        onCancel={() => setConfirmBulkAction(null)}
        onConfirm={() => {
          if (confirmBulkAction) bulkMutation.mutate(confirmBulkAction);
          setConfirmBulkAction(null);
        }}
      />
    </div>
  );
}
