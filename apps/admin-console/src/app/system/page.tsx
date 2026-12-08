"use client";

import { useMutation, useQuery } from "@tanstack/react-query";
import { adminFetch } from "@/lib/api-client";

export default function SystemPage() {
  const issuer =
    process.env.NEXT_PUBLIC_KEYCLOAK_ISSUER ?? "http://localhost:8005/realms/lokoon";

  const jwksQuery = useQuery({
    queryKey: ["admin", "system", "jwks"],
    queryFn: async () => {
      const res = await fetch(`${issuer}/protocol/openid-connect/certs`);
      if (!res.ok) throw new Error(`JWKS HTTP ${res.status}`);
      return (await res.json()) as { keys: Array<{ kid: string; alg?: string; kty: string; use?: string }> };
    },
  });

  const reconcileMutation = useMutation({
    mutationFn: () =>
      adminFetch<{ status?: string; details?: unknown }>("/iam/reconcile/keycloak", {
        method: "POST",
        body: JSON.stringify({ dry_run: true }),
      }),
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div>
          <h1 className="text-lg font-semibold text-slate-900">
            System Health &amp; Signing Keys
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Inspect active auth-service JWKS keys and run dry-run IAM reconciliation.
          </p>
        </div>
        <button
          type="button"
          onClick={() => reconcileMutation.mutate()}
          disabled={reconcileMutation.isPending}
          className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
        >
          Run Dry-Run Reconcile
        </button>
      </div>

      {reconcileMutation.data && (
        <pre className="overflow-auto rounded-xl border border-slate-200 bg-white p-4 text-xs text-slate-700">
          {JSON.stringify(reconcileMutation.data, null, 2)}
        </pre>
      )}

      <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-4 py-3 text-sm font-semibold text-slate-900">
          Active OIDC Signing Keys (JWKS)
        </div>
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Key ID (kid)</th>
              <th className="px-4 py-3">Key Type</th>
              <th className="px-4 py-3">Algorithm</th>
              <th className="px-4 py-3">Use</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {(jwksQuery.data?.keys ?? []).map((k) => (
              <tr key={k.kid}>
                <td className="px-4 py-3 font-mono text-xs text-slate-900">{k.kid}</td>
                <td className="px-4 py-3 text-slate-600">{k.kty}</td>
                <td className="px-4 py-3 text-slate-600">{k.alg ?? "—"}</td>
                <td className="px-4 py-3 text-slate-600">{k.use ?? "sig"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
