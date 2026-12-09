"use client";

import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { adminFetch } from "@/lib/api-client";

/** As audit-service returns it (AuditLogResponse). */
interface AuditLogItem {
  id: string;
  resource: string;
  action: string;
  actor_id?: string | null;
  target_id?: string | null;
  result: string;
  source_ip?: string | null;
  created_at: string;
}

interface PaginatedAuditLogs {
  items: AuditLogItem[];
  total: number;
}

export default function AuditPage() {
  const [chainResult, setChainResult] = useState<string | null>(null);

  const logsQuery = useQuery({
    queryKey: ["admin", "audit", "logs"],
    queryFn: () => adminFetch<PaginatedAuditLogs>("/audit/logs?page=1&page_size=25"),
  });

  const alertsQuery = useQuery({
    queryKey: ["admin", "audit", "alerts"],
    queryFn: () =>
      adminFetch<{ items: Array<{ id: string; alert_type: string; severity: string; status: string }> }>(
        "/audit/alerts?page=1&page_size=10"
      ),
  });

  const verifyMutation = useMutation({
    mutationFn: () => adminFetch<{ valid: boolean; checked_count: number }>("/audit/verify-chain"),
    onSuccess: (res) =>
      setChainResult(
        res.valid
          ? `Hash chain verified (${res.checked_count} records intact).`
          : `Hash chain verification failed across ${res.checked_count} records!`
      ),
    onError: (err) =>
      setChainResult(err instanceof Error ? err.message : "Unable to verify audit chain"),
  });

  const items = logsQuery.data?.items ?? [];

  function handleExportJson() {
    const blob = new Blob([JSON.stringify(items, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `lokoon-audit-logs-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div>
          <h1 className="text-lg font-semibold text-slate-900">Immutable Audit Logs &amp; Alerts</h1>
          <p className="mt-1 text-sm text-slate-600">
            Append-only hash-chained security and IAM administration trail.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            <Download className="h-4 w-4" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={() => verifyMutation.mutate()}
            disabled={verifyMutation.isPending}
            className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
          >
            Verify Hash Chain
          </button>
        </div>
      </div>

      {chainResult && (
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 text-sm text-slate-800">
          {chainResult}
        </div>
      )}

      {(alertsQuery.data?.items?.length ?? 0) > 0 && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900">
          <div className="font-semibold">Recent Security Alerts</div>
          <ul className="mt-2 space-y-1 text-xs">
            {alertsQuery.data!.items.map((a) => (
              <li key={a.id}>
                [{a.severity}] {a.alert_type} ({a.status})
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Event Type</th>
              <th className="px-4 py-3">Actor</th>
              <th className="px-4 py-3">Target</th>
              <th className="px-4 py-3">Outcome</th>
              <th className="px-4 py-3">Timestamp</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {items.map((log) => (
              <tr key={log.id}>
                <td className="px-4 py-3 font-mono text-xs text-slate-900">{log.resource}.{log.action}</td>
                <td className="px-4 py-3 text-slate-600">{log.actor_id ?? "system"}</td>
                <td className="px-4 py-3 text-slate-600">
                  {log.target_id ?? "—"}
                </td>
                <td className={`px-4 py-3 ${log.result === "success" ? "text-slate-700" : "font-medium text-rose-700"}`}>{log.result}</td>
                <td className="px-4 py-3 text-xs text-slate-500">{log.created_at}</td>
              </tr>
            ))}
            {logsQuery.isError && (
              <tr>
                <td colSpan={5} role="alert" className="px-4 py-6 text-center text-rose-700">
                  Couldn&apos;t load the audit log: {logsQuery.error.message}
                </td>
              </tr>
            )}
            {!logsQuery.isLoading && !logsQuery.isError && items.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No audit events recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
