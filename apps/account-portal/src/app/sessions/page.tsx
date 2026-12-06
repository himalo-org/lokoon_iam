"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { MonitorSmartphone } from "lucide-react";
import { useAccountAuth } from "@/components/providers";
import { extractErrorMessage, formatDateTime, formatRelativeTime } from "@/lib/utils";

export default function SessionsPage() {
  const { api } = useAccountAuth();
  const queryClient = useQueryClient();

  const sessionsQuery = useQuery({
    queryKey: ["account", "sessions"],
    queryFn: () => api.getKeycloakSessions(),
  });

  const terminateMutation = useMutation({
    mutationFn: (sessionId: string) => api.terminateSession(sessionId),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["account", "sessions"] }),
  });

  const terminateOthersMutation = useMutation({
    mutationFn: () => api.terminateAllOtherSessions(),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["account", "sessions"] }),
  });

  const sessions = sessionsQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div>
          <h1 className="text-lg font-semibold text-slate-900">Active Sessions &amp; Devices</h1>
          <p className="mt-1 text-sm text-slate-600">
            Review active OIDC sessions and revoke access from any device.
          </p>
        </div>
        <button
          type="button"
          onClick={() => terminateOthersMutation.mutate()}
          disabled={terminateOthersMutation.isPending || sessions.length <= 1}
          className="rounded-lg border border-rose-300 bg-white px-3.5 py-2 text-sm font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
        >
          Sign out other sessions
        </button>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        {sessionsQuery.isLoading ? (
          <p className="text-sm text-slate-500">Loading active sessions...</p>
        ) : sessionsQuery.isError ? (
          <p className="text-sm text-amber-700">
            Unable to load sessions ({extractErrorMessage(sessionsQuery.error)}).
          </p>
        ) : sessions.length === 0 ? (
          <p className="text-sm text-slate-500">No active sessions reported.</p>
        ) : (
          <div className="divide-y divide-slate-100">
            {sessions.map((s) => (
              <div key={s.id} className="flex flex-wrap items-center justify-between gap-4 py-4">
                <div className="flex items-start gap-3">
                  <MonitorSmartphone className="mt-0.5 h-5 w-5 text-slate-500" />
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-medium text-slate-900">
                        {s.browser ?? "Browser Session"}
                      </span>
                      {s.current && (
                        <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-700">
                          Current
                        </span>
                      )}
                    </div>
                    <div className="mt-1 text-xs text-slate-500">
                      IP: {s.ipAddress} &middot; Started {formatDateTime(s.started)} &middot; Last active{" "}
                      {formatRelativeTime(s.lastAccess)}
                    </div>
                    {s.clients?.length > 0 && (
                      <div className="mt-1 text-xs text-slate-500">
                        Apps: {s.clients.map((c) => c.clientName ?? c.clientId).join(", ")}
                      </div>
                    )}
                  </div>
                </div>

                {!s.current && (
                  <button
                    type="button"
                    onClick={() => terminateMutation.mutate(s.id)}
                    disabled={terminateMutation.isPending}
                    className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    Revoke
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
