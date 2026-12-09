"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { adminFetch } from "@/lib/api-client";

interface OrganizationRow {
  id: string;
  name: string;
  slug: string;
  status?: string;
}

export default function OrganizationsPage() {
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [selectedOrgId, setSelectedOrgId] = useState<string | null>(null);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("organization.member");
  const [mfaRequired, setMfaRequired] = useState(true);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const orgsQuery = useQuery({
    queryKey: ["admin", "organizations"],
    queryFn: () => adminFetch<OrganizationRow[]>("/iam/organizations"),
  });

  const membersQuery = useQuery({
    queryKey: ["admin", "organizations", selectedOrgId, "members"],
    enabled: Boolean(selectedOrgId),
    queryFn: () =>
      adminFetch<Array<{ user_id: string; roles: string[]; status: string }>>(
        `/iam/organizations/${encodeURIComponent(selectedOrgId!)}/members`
      ),
  });

  const createOrgMutation = useMutation({
    mutationFn: () =>
      adminFetch<OrganizationRow>("/iam/organizations", {
        method: "POST",
        body: JSON.stringify({ name, slug }),
      }),
    onSuccess: (created) => {
      setName("");
      setSlug("");
      setError(null);
      setMessage(`Organization "${created.name}" created.`);
      void queryClient.invalidateQueries({ queryKey: ["admin", "organizations"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to create organization"),
  });

  const inviteMutation = useMutation({
    mutationFn: () =>
      adminFetch(`/iam/organizations/${encodeURIComponent(selectedOrgId!)}/invitations`, {
        method: "POST",
        body: JSON.stringify({ email: inviteEmail, roles: [inviteRole] }),
      }),
    onSuccess: () => {
      setInviteEmail("");
      setError(null);
      setMessage("Invitation sent.");
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to send invitation"),
  });

  const policyMutation = useMutation({
    mutationFn: () =>
      adminFetch(`/iam/organizations/${encodeURIComponent(selectedOrgId!)}/security-policy`, {
        method: "PUT",
        body: JSON.stringify({ mfa_required: mfaRequired, require_verified_email: true }),
      }),
    onSuccess: () => {
      setError(null);
      setMessage("Organization security policy updated.");
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to update security policy"),
  });

  const orgs = orgsQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="text-lg font-semibold text-slate-900">Organizations</h1>
        <p className="mt-1 text-sm text-slate-600">
          Manage multi-tenant organizations, memberships, invitations, and tenant security policies.
        </p>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            createOrgMutation.mutate();
          }}
          className="mt-4 flex flex-wrap items-end gap-3"
        >
          <div>
            <label className="block text-xs font-medium text-slate-600" htmlFor="org_name">
              Organization Name
            </label>
            <input
              id="org_name"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="mt-1 rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600" htmlFor="org_slug">
              Slug
            </label>
            <input
              id="org_slug"
              required
              value={slug}
              onChange={(e) => setSlug(e.target.value)}
              className="mt-1 rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
            />
          </div>
          <button
            type="submit"
            disabled={createOrgMutation.isPending}
            className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
          >
            Create Organization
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
              <th className="px-4 py-3">Slug</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Manage</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {orgs.map((org) => (
              <tr key={org.id}>
                <td className="px-4 py-3 font-medium text-slate-900">{org.name}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-600">{org.slug}</td>
                <td className="px-4 py-3 text-slate-600">{org.status ?? "active"}</td>
                <td className="px-4 py-3 text-right">
                  <button
                    type="button"
                    onClick={() => setSelectedOrgId(selectedOrgId === org.id ? null : org.id)}
                    className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    {selectedOrgId === org.id ? "Close" : "Members & Policy"}
                  </button>
                </td>
              </tr>
            ))}
            {!orgsQuery.isLoading && orgs.length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                  No organizations found.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {selectedOrgId && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h2 className="text-sm font-semibold text-slate-900">Invite Member</h2>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                inviteMutation.mutate();
              }}
              className="mt-3 flex flex-wrap items-center gap-2"
            >
              <input
                required
                type="email"
                aria-label="Member email"
                placeholder="member@lokoon.com"
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
              />
              <select
                aria-label="Member role"
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value)}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
              >
                <option value="organization.member">organization.member</option>
                <option value="organization.editor">organization.editor</option>
                <option value="organization.manager">organization.manager</option>
                <option value="organization.admin">organization.admin</option>
              </select>
              <button
                type="submit"
                className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
              >
                Send Invite
              </button>
            </form>

            <div className="mt-4 text-xs text-slate-600">
              <div className="font-semibold text-slate-800">Active Members</div>
              {(membersQuery.data ?? []).length === 0
                ? "No members yet."
                : (membersQuery.data ?? []).map((m) => (
                    <div key={m.user_id} className="border-t border-slate-100 py-1.5">
                      <span className="font-mono">{m.user_id}</span> &middot; {m.roles.join(", ")}
                    </div>
                  ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h2 className="text-sm font-semibold text-slate-900">Tenant Security Policy</h2>
            <p className="mt-1 text-xs text-slate-500">Requires fresh Step-up MFA.</p>
            <div className="mt-4 flex items-center justify-between">
              <label className="inline-flex items-center gap-2 text-sm text-slate-700">
                <input
                  type="checkbox"
                  checked={mfaRequired}
                  onChange={(e) => setMfaRequired(e.target.checked)}
                />
                Require MFA for all organization members
              </label>
              <button
                type="button"
                onClick={() => policyMutation.mutate()}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Save Policy
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
