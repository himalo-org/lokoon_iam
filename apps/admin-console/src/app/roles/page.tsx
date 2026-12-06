"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { adminFetch } from "@/lib/api-client";

interface RoleRow {
  id: string;
  name: string;
  scope_type?: string;
  description?: string | null;
}

interface PermissionRow {
  id: string;
  code: string;
  service_scope?: string;
  description?: string | null;
}

export default function RolesPage() {
  const queryClient = useQueryClient();
  const [roleName, setRoleName] = useState("");
  const [roleScope, setRoleScope] = useState<"platform" | "application" | "organization">("platform");
  const [roleDesc, setRoleDesc] = useState("");

  const [assignUserId, setAssignUserId] = useState("");
  const [assignRoleId, setAssignRoleId] = useState("");
  const [assignScopeType, setAssignScopeType] = useState<"platform" | "organization">("platform");
  const [assignScopeId, setAssignScopeId] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const rolesQuery = useQuery({
    queryKey: ["admin", "roles"],
    queryFn: () => adminFetch<RoleRow[]>("/iam/roles"),
  });

  const permissionsQuery = useQuery({
    queryKey: ["admin", "permissions"],
    queryFn: () => adminFetch<PermissionRow[]>("/iam/permissions"),
  });

  const createRoleMutation = useMutation({
    mutationFn: () =>
      adminFetch<RoleRow>("/iam/roles", {
        method: "POST",
        body: JSON.stringify({
          name: roleName,
          scope_type: roleScope,
          description: roleDesc || undefined,
        }),
      }),
    onSuccess: (created) => {
      setRoleName("");
      setRoleDesc("");
      setError(null);
      setMessage(`Role "${created.name}" created.`);
      void queryClient.invalidateQueries({ queryKey: ["admin", "roles"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to create role"),
  });

  const assignRoleMutation = useMutation({
    mutationFn: () =>
      adminFetch("/iam/assignments", {
        method: "POST",
        body: JSON.stringify({
          user_id: assignUserId,
          role_id: assignRoleId,
          scope_type: assignScopeType,
          scope_id: assignScopeId || undefined,
          reason: "admin_console_assignment",
        }),
      }),
    onSuccess: () => {
      setAssignUserId("");
      setAssignScopeId("");
      setError(null);
      setMessage("Scoped role assignment created.");
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to assign role"),
  });

  const roles = rolesQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="text-lg font-semibold text-slate-900">Roles &amp; Permissions Catalog</h1>
        <p className="mt-1 text-sm text-slate-600">
          Platform, Places, Events, and Organization RBAC/ABAC definitions and scoped assignments.
        </p>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            createRoleMutation.mutate();
          }}
          className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-4"
        >
          <input
            required
            placeholder="Role name (e.g. events.curator)"
            value={roleName}
            onChange={(e) => setRoleName(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          />
          <select
            value={roleScope}
            onChange={(e) =>
              setRoleScope(e.target.value as "platform" | "application" | "organization")
            }
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          >
            <option value="platform">platform</option>
            <option value="application">application</option>
            <option value="organization">organization</option>
          </select>
          <input
            placeholder="Description (optional)"
            value={roleDesc}
            onChange={(e) => setRoleDesc(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          />
          <button
            type="submit"
            disabled={createRoleMutation.isPending}
            className="rounded-lg bg-slate-900 px-4 py-1.5 text-sm font-medium text-white hover:bg-slate-800"
          >
            Create Role
          </button>
        </form>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            assignRoleMutation.mutate();
          }}
          className="mt-4 grid grid-cols-1 gap-3 border-t border-slate-100 pt-4 sm:grid-cols-5"
        >
          <input
            required
            placeholder="Target User UUID"
            value={assignUserId}
            onChange={(e) => setAssignUserId(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-mono"
          />
          <select
            required
            value={assignRoleId}
            onChange={(e) => setAssignRoleId(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          >
            <option value="">Select Role...</option>
            {roles.map((r) => (
              <option key={r.id} value={r.id}>
                {r.name}
              </option>
            ))}
          </select>
          <select
            value={assignScopeType}
            onChange={(e) => setAssignScopeType(e.target.value as "platform" | "organization")}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          >
            <option value="platform">platform</option>
            <option value="organization">organization</option>
          </select>
          <input
            placeholder="Scope ID (optional org UUID)"
            value={assignScopeId}
            onChange={(e) => setAssignScopeId(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-mono"
          />
          <button
            type="submit"
            disabled={assignRoleMutation.isPending}
            className="rounded-lg border border-slate-300 bg-white px-4 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            Assign Role
          </button>
        </form>
      </div>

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

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <h2 className="text-base font-semibold text-slate-900">Roles ({roles.length})</h2>
          <div className="mt-4 divide-y divide-slate-100 text-sm">
            {roles.map((role) => (
              <div key={role.id} className="py-2.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-medium text-slate-900">{role.name}</span>
                  {role.scope_type && (
                    <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
                      {role.scope_type}
                    </span>
                  )}
                </div>
                {role.description && (
                  <p className="mt-0.5 text-xs text-slate-500">{role.description}</p>
                )}
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <h2 className="text-base font-semibold text-slate-900">
            Permissions ({permissionsQuery.data?.length ?? 0})
          </h2>
          <div className="mt-4 divide-y divide-slate-100 text-sm">
            {(permissionsQuery.data ?? []).map((perm) => (
              <div key={perm.id} className="py-2.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-medium text-slate-900">{perm.code}</span>
                  {perm.service_scope && (
                    <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
                      {perm.service_scope}
                    </span>
                  )}
                </div>
                {perm.description && (
                  <p className="mt-0.5 text-xs text-slate-500">{perm.description}</p>
                )}
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
