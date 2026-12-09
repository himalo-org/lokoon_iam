"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { adminFetch } from "@/lib/api-client";

interface AccessPolicyRow {
  id: string;
  name: string;
  description?: string | null;
  effect: string;
  priority: number;
  resource_pattern: string;
  action_pattern: string;
  require_verified: boolean;
  ownership_rule?: string | null;
  enabled: boolean;
}

interface PolicySimulationResult {
  allowed: boolean;
  decision: string;
  matched_allow_policies: string[];
  matched_deny_policies: string[];
  reasons: string[];
  effective_permissions: string[];
}

export default function PoliciesPage() {
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [effect, setEffect] = useState<"allow" | "deny">("allow");
  const [resourcePattern, setResourcePattern] = useState("events:*");
  const [actionPattern, setActionPattern] = useState("read");
  const [requireVerified, setRequireVerified] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [simResource, setSimResource] = useState("events:ticket");
  const [simAction, setSimAction] = useState("read");
  const [simRoles, setSimRoles] = useState("events.organizer");
  const [simVerified, setSimVerified] = useState(true);
  const [simResult, setSimResult] = useState<PolicySimulationResult | null>(null);

  const policiesQuery = useQuery({
    queryKey: ["admin", "policies"],
    queryFn: () => adminFetch<AccessPolicyRow[]>("/iam/policies"),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      adminFetch<AccessPolicyRow>("/iam/policies", {
        method: "POST",
        body: JSON.stringify({
          name,
          effect,
          resource_pattern: resourcePattern,
          action_pattern: actionPattern,
          require_verified: requireVerified,
        }),
      }),
    onSuccess: () => {
      setName("");
      setError(null);
      void queryClient.invalidateQueries({ queryKey: ["admin", "policies"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to create policy"),
  });

  const simulateMutation = useMutation({
    mutationFn: () =>
      adminFetch<PolicySimulationResult>("/iam/policies/simulate", {
        method: "POST",
        body: JSON.stringify({
          resource: simResource,
          action: simAction,
          user_roles: simRoles
            .split(",")
            .map((r) => r.trim())
            .filter(Boolean),
          verified: simVerified,
          include_db_rbac: false,
        }),
      }),
    onSuccess: (res) => {
      setError(null);
      setSimResult(res);
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Simulation failed"),
  });

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="text-lg font-semibold text-slate-900">ABAC / ReBAC Policies &amp; Simulator</h1>
        <p className="mt-1 text-sm text-slate-600">
          Define attribute-based authorization rules (creating/editing policies requires fresh Step-up MFA).
        </p>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            createMutation.mutate();
          }}
          className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-5"
        >
          <input
            required
            aria-label="Policy name"
            placeholder="Policy name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          />
          <select
            aria-label="Effect"
            value={effect}
            onChange={(e) => setEffect(e.target.value as "allow" | "deny")}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          >
            <option value="allow">allow</option>
            <option value="deny">deny</option>
          </select>
          <input
            required
            aria-label="Resource pattern"
            placeholder="Resource pattern"
            value={resourcePattern}
            onChange={(e) => setResourcePattern(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          />
          <input
            required
            aria-label="Action pattern"
            placeholder="Action pattern"
            value={actionPattern}
            onChange={(e) => setActionPattern(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          />
          <div className="flex items-center justify-between gap-2">
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={requireVerified}
                onChange={(e) => setRequireVerified(e.target.checked)}
              />
              Verified
            </label>
            <button
              type="submit"
              disabled={createMutation.isPending}
              className="rounded-lg bg-slate-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-slate-800"
            >
              Add Policy
            </button>
          </div>
        </form>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {error}
        </div>
      )}

      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h2 className="text-base font-semibold text-slate-900">Policy Simulator</h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            simulateMutation.mutate();
          }}
          className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-4"
        >
          <input
            value={simResource}
            onChange={(e) => setSimResource(e.target.value)}
            aria-label="Resource to test"
            placeholder="Resource (e.g. events:ticket)"
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          />
          <input
            value={simAction}
            onChange={(e) => setSimAction(e.target.value)}
            aria-label="Action to test"
            placeholder="Action (e.g. read)"
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          />
          <input
            value={simRoles}
            onChange={(e) => setSimRoles(e.target.value)}
            aria-label="Roles to test (comma-separated)"
            placeholder="Comma-separated roles"
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          />
          <div className="flex items-center justify-between gap-2">
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={simVerified}
                onChange={(e) => setSimVerified(e.target.checked)}
              />
              Email verified
            </label>
            <button
              type="submit"
              disabled={simulateMutation.isPending}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
            >
              Simulate
            </button>
          </div>
        </form>

        {simResult && (
          <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-4 text-sm">
            <div className="font-semibold">
              Decision:{" "}
              <span className={simResult.allowed ? "text-emerald-700" : "text-rose-700"}>
                {simResult.decision}
              </span>
            </div>
            {simResult.reasons.length > 0 && (
              <div className="mt-1 text-xs text-slate-600">Reasons: {simResult.reasons.join("; ")}</div>
            )}
          </div>
        )}
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Effect</th>
              <th className="px-4 py-3">Resource</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Priority</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {(policiesQuery.data ?? []).map((p) => (
              <tr key={p.id}>
                <td className="px-4 py-3 font-medium text-slate-900">{p.name}</td>
                <td className="px-4 py-3">
                  <span
                    className={`rounded-full px-2 py-0.5 text-xs font-medium ${
                      p.effect === "allow"
                        ? "bg-emerald-50 text-emerald-700"
                        : "bg-rose-50 text-rose-700"
                    }`}
                  >
                    {p.effect}
                  </span>
                </td>
                <td className="px-4 py-3 font-mono text-xs text-slate-600">{p.resource_pattern}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-600">{p.action_pattern}</td>
                <td className="px-4 py-3 text-slate-600">{p.priority}</td>
              </tr>
            ))}
            {!policiesQuery.isLoading && (policiesQuery.data ?? []).length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No custom ABAC policies configured.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
