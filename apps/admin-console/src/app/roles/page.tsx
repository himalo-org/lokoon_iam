"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { adminFetch } from "@/lib/api-client";
import { UserPicker } from "@/components/user-picker";

interface RoleRow {
  id: string;
  name: string;
  scope_type?: string;
  description?: string | null;
}

interface PermissionRow {
  id: string;
  key: string;
  category?: string;
  description?: string | null;
}

/** What the user's next access token carries (auth-service role mappings). */
interface TokenRoles {
  idp_user_id: string | null;
  realm_roles: string[];
  client_roles: Record<string, string[]>;
}

const field = "w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm";
const labelCls = "block space-y-1 text-xs font-medium text-slate-600";

export default function RolesPage() {
  const queryClient = useQueryClient();
  const [roleName, setRoleName] = useState("");
  const [roleScope, setRoleScope] = useState<"platform" | "application" | "organization">("platform");
  const [roleDesc, setRoleDesc] = useState("");

  const [assignUserId, setAssignUserId] = useState("");
  const [assignRoleId, setAssignRoleId] = useState("");
  const [assignScopeType, setAssignScopeType] = useState<"platform" | "organization">("platform");
  const [assignScopeId, setAssignScopeId] = useState("");
  const [openRoleId, setOpenRoleId] = useState<string | null>(null);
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

  const rolePermsQuery = useQuery({
    queryKey: ["admin", "roles", openRoleId, "permissions"],
    enabled: Boolean(openRoleId),
    queryFn: () =>
      adminFetch<{ permissions: Array<{ key: string; effect: string }>; built_in?: string[] }>(
        `/iam/roles/${encodeURIComponent(openRoleId!)}/permissions`
      ),
  });

  const tokenRolesQuery = useQuery({
    queryKey: ["admin", "token-roles", assignUserId],
    enabled: Boolean(assignUserId),
    queryFn: () =>
      adminFetch<TokenRoles>(`/iam/users/${encodeURIComponent(assignUserId)}/token-roles`),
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
      setAssignScopeId("");
      setError(null);
      setMessage(
        assignScopeType === "organization"
          ? "Role assigned in that organization. Organization roles stay out of tokens; apps check them through the IAM API."
          : "Role assigned. It's in the user's token from their next sign-in or token refresh."
      );
      void queryClient.invalidateQueries({ queryKey: ["admin", "token-roles", assignUserId] });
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
          className="mt-4 grid grid-cols-1 items-end gap-3 sm:grid-cols-4"
        >
          <label className={labelCls}>
            <span>New role name</span>
            <input
              required
              placeholder="e.g. events.curator"
              value={roleName}
              onChange={(e) => setRoleName(e.target.value)}
              className={field}
            />
          </label>
          <label className={labelCls}>
            <span>Scope</span>
            <select
              value={roleScope}
              onChange={(e) =>
                setRoleScope(e.target.value as "platform" | "application" | "organization")
              }
              className={field}
            >
              <option value="platform">platform</option>
              <option value="application">application</option>
              <option value="organization">organization</option>
            </select>
          </label>
          <label className={labelCls}>
            <span>Description (optional)</span>
            <input value={roleDesc} onChange={(e) => setRoleDesc(e.target.value)} className={field} />
          </label>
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
          className="mt-4 grid grid-cols-1 items-end gap-3 border-t border-slate-100 pt-4 sm:grid-cols-5"
        >
          <UserPicker label="Assign to user" value={assignUserId} onChange={setAssignUserId} />
          <label className={labelCls}>
            <span>Role</span>
            <select
              required
              value={assignRoleId}
              onChange={(e) => setAssignRoleId(e.target.value)}
              className={field}
            >
              <option value="">Select role…</option>
              {roles.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
            </select>
          </label>
          <label className={labelCls}>
            <span>Scope</span>
            <select
              value={assignScopeType}
              onChange={(e) => setAssignScopeType(e.target.value as "platform" | "organization")}
              className={field}
            >
              <option value="platform">platform</option>
              <option value="organization">organization</option>
            </select>
          </label>
          <label className={labelCls}>
            <span>Organization ID (organization scope)</span>
            <input
              value={assignScopeId}
              onChange={(e) => setAssignScopeId(e.target.value)}
              className={`${field} font-mono`}
            />
          </label>
          <button
            type="submit"
            disabled={assignRoleMutation.isPending || !assignUserId}
            className="rounded-lg border border-slate-300 bg-white px-4 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            Assign Role
          </button>
        </form>

        {assignUserId && (
          <div className="mt-3 rounded-lg bg-slate-50 px-3 py-2 text-xs text-slate-700">
            <div className="font-medium text-slate-900">In this user&apos;s next token</div>
            {tokenRolesQuery.isLoading ? (
              "Loading…"
            ) : tokenRolesQuery.isError ? (
              "Couldn't load the user's token roles."
            ) : !tokenRolesQuery.data?.idp_user_id ? (
              "This user has no sign-in account, so no role can reach a token."
            ) : (
              <>
                <div>
                  <span className="text-slate-500">realm_access: </span>
                  <span className="font-mono">
                    {tokenRolesQuery.data.realm_roles.join(", ") || "none"}
                  </span>
                </div>
                {Object.entries(tokenRolesQuery.data.client_roles).map(([client, names]) => (
                  <div key={client}>
                    <span className="text-slate-500">resource_access[{client}]: </span>
                    <span className="font-mono">{names.join(", ")}</span>
                  </div>
                ))}
              </>
            )}
          </div>
        )}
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
                  <button
                    type="button"
                    aria-expanded={openRoleId === role.id}
                    onClick={() => setOpenRoleId(openRoleId === role.id ? null : role.id)}
                    className="font-mono font-medium text-slate-900 hover:underline"
                  >
                    {openRoleId === role.id ? "▾" : "▸"} {role.name}
                  </button>
                  {role.scope_type && (
                    <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
                      {role.scope_type}
                    </span>
                  )}
                </div>
                {role.description && (
                  <p className="mt-0.5 text-xs text-slate-500">{role.description}</p>
                )}
                {openRoleId === role.id && (
                  <div className="mt-2 rounded-lg bg-slate-50 px-3 py-2 text-xs text-slate-700">
                    {rolePermsQuery.isLoading ? (
                      "Loading permissions…"
                    ) : rolePermsQuery.isError ? (
                      "Couldn't load this role's permissions."
                    ) : (
                      <>
                        {(rolePermsQuery.data?.built_in ?? []).includes("*") ? (
                          <div className="font-medium">Built in: every permission</div>
                        ) : (
                          (rolePermsQuery.data?.built_in ?? []).map((k) => (
                            <div key={`b-${k}`} className="font-mono">
                              {k} <span className="text-slate-400">(built in)</span>
                            </div>
                          ))
                        )}
                        {(rolePermsQuery.data?.permissions ?? []).map((p) => (
                          <div key={p.key} className="font-mono">
                            {p.effect === "deny" ? "deny " : ""}
                            {p.key}
                          </div>
                        ))}
                        {(rolePermsQuery.data?.built_in ?? []).length === 0 &&
                          (rolePermsQuery.data?.permissions ?? []).length === 0 &&
                          "No permissions of its own (it may inherit from a parent role)."}
                      </>
                    )}
                  </div>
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
                  <span className="font-mono font-medium text-slate-900">{perm.key}</span>
                  {perm.category && (
                    <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
                      {perm.category}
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
