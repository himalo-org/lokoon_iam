"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { adminFetch } from "@/lib/api-client";

interface GroupRow {
  id: string;
  name: string;
  description?: string | null;
  organization_id?: string | null;
}

interface RoleRow {
  id: string;
  name: string;
}

export default function GroupsPage() {
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [selectedGroupId, setSelectedGroupId] = useState<string | null>(null);
  const [memberUserId, setMemberUserId] = useState("");
  const [groupRoleId, setGroupRoleId] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const groupsQuery = useQuery({
    queryKey: ["admin", "groups"],
    queryFn: () => adminFetch<GroupRow[]>("/iam/groups"),
  });

  const rolesQuery = useQuery({
    queryKey: ["admin", "roles"],
    queryFn: () => adminFetch<RoleRow[]>("/iam/roles"),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      adminFetch<GroupRow>("/iam/groups", {
        method: "POST",
        body: JSON.stringify({ name, description: description || undefined }),
      }),
    onSuccess: (created) => {
      setName("");
      setDescription("");
      setError(null);
      setMessage(`Group "${created.name}" created.`);
      void queryClient.invalidateQueries({ queryKey: ["admin", "groups"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to create group"),
  });

  const addMemberMutation = useMutation({
    mutationFn: () =>
      adminFetch(`/iam/groups/${encodeURIComponent(selectedGroupId!)}/members`, {
        method: "POST",
        body: JSON.stringify({ user_id: memberUserId }),
      }),
    onSuccess: () => {
      setMemberUserId("");
      setError(null);
      setMessage("Member added to group.");
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to add group member"),
  });

  const assignRoleMutation = useMutation({
    mutationFn: () =>
      adminFetch(`/iam/groups/${encodeURIComponent(selectedGroupId!)}/roles`, {
        method: "POST",
        body: JSON.stringify({ role_id: groupRoleId, scope_type: "platform" }),
      }),
    onSuccess: () => {
      setGroupRoleId("");
      setError(null);
      setMessage("Role assigned to group.");
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to assign role to group"),
  });

  const groups = groupsQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="text-lg font-semibold text-slate-900">Groups &amp; Teams</h1>
        <p className="mt-1 text-sm text-slate-600">
          Organize users into hierarchical groups with inherited roles.
        </p>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            createMutation.mutate();
          }}
          className="mt-4 flex flex-wrap items-end gap-3"
        >
          <div>
            <label className="block text-xs font-medium text-slate-600" htmlFor="group_name">
              Group Name
            </label>
            <input
              id="group_name"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="mt-1 rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600" htmlFor="group_desc">
              Description
            </label>
            <input
              id="group_desc"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="mt-1 rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
            />
          </div>
          <button
            type="submit"
            disabled={createMutation.isPending}
            className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
          >
            Create Group
          </button>
        </form>

        {message && <p className="mt-3 text-sm text-emerald-700">{message}</p>}
        {error && <p className="mt-3 text-sm text-rose-600">{error}</p>}
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Description</th>
              <th className="px-4 py-3">Organization Scope</th>
              <th className="px-4 py-3 text-right">Manage</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {groups.map((g) => (
              <tr key={g.id}>
                <td className="px-4 py-3 font-medium text-slate-900">{g.name}</td>
                <td className="px-4 py-3 text-slate-600">{g.description ?? "—"}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-500">
                  {g.organization_id ?? "platform"}
                </td>
                <td className="px-4 py-3 text-right">
                  <button
                    type="button"
                    onClick={() => setSelectedGroupId(selectedGroupId === g.id ? null : g.id)}
                    className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {selectedGroupId === g.id ? "Close" : "Members & Roles"}
                  </button>
                </td>
              </tr>
            ))}
            {!groupsQuery.isLoading && groups.length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                  No groups defined yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {selectedGroupId && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              addMemberMutation.mutate();
            }}
            className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
          >
            <h2 className="text-sm font-semibold text-slate-900">Add Member to Group</h2>
            <div className="mt-3 flex gap-2">
              <input
                required
                placeholder="User UUID"
                value={memberUserId}
                onChange={(e) => setMemberUserId(e.target.value)}
                className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-mono"
              />
              <button
                type="submit"
                className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
              >
                Add Member
              </button>
            </div>
          </form>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              assignRoleMutation.mutate();
            }}
            className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
          >
            <h2 className="text-sm font-semibold text-slate-900">Assign Role to Group</h2>
            <p className="mt-0.5 text-xs text-slate-500">Requires fresh Step-up MFA.</p>
            <div className="mt-3 flex gap-2">
              <select
                required
                value={groupRoleId}
                onChange={(e) => setGroupRoleId(e.target.value)}
                className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
              >
                <option value="">Select Role...</option>
                {(rolesQuery.data ?? []).map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.name}
                  </option>
                ))}
              </select>
              <button
                type="submit"
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Assign Role
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
