"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, Building2, Check, X } from "lucide-react";
import { useAccountAuth } from "@/components/providers";
import { extractErrorMessage, formatRelativeTime } from "@/lib/utils";

export default function NotificationsPage() {
  const { api } = useAccountAuth();
  const queryClient = useQueryClient();
  const [unreadOnly, setUnreadOnly] = useState(false);

  const notificationsQuery = useQuery({
    queryKey: ["account", "notifications", { unreadOnly }],
    queryFn: () => api.listInAppNotifications({ unreadOnly, page: 1, pageSize: 25 }),
  });

  const invitationsQuery = useQuery({
    queryKey: ["account", "invitations"],
    queryFn: () => api.listPendingInvitations(),
  });

  const markReadMutation = useMutation({
    mutationFn: (id: string) => api.markNotificationRead(id),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["account", "notifications"] }),
  });

  const respondInvitationMutation = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: "accept" | "decline" }) =>
      api.respondToInvitation(id, decision),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["account", "invitations"] }),
  });

  const items = notificationsQuery.data?.items ?? [];
  const invitations = invitationsQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex items-center gap-3">
          <Bell className="h-5 w-5 text-indigo-600" />
          <div>
            <h1 className="text-lg font-semibold text-slate-900">Notifications &amp; Invitations</h1>
            <p className="text-sm text-slate-600">
              Security alerts, account changes, and pending organization invitations.
            </p>
          </div>
        </div>

        <label className="inline-flex items-center gap-2 text-sm text-slate-700">
          <input
            type="checkbox"
            checked={unreadOnly}
            onChange={(e) => setUnreadOnly(e.target.checked)}
            className="h-4 w-4"
          />
          Unread only
        </label>
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex items-center gap-2">
          <Building2 className="h-5 w-5 text-indigo-600" />
          <h2 className="text-base font-semibold text-slate-900">Organization Invitations</h2>
        </div>
        {invitationsQuery.isLoading ? (
          <p className="mt-3 text-sm text-slate-500">Checking invitations...</p>
        ) : invitationsQuery.isError ? (
          <p className="mt-3 text-sm text-amber-700">
            Unable to load invitations ({extractErrorMessage(invitationsQuery.error)}).
          </p>
        ) : invitations.length === 0 ? (
          <p className="mt-3 text-sm text-slate-500">No pending organization invitations.</p>
        ) : (
          <div className="mt-4 divide-y divide-slate-100">
            {invitations.map((inv) => (
              <div key={inv.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                <div>
                  <div className="font-medium text-slate-900">
                    {inv.organization_name ?? inv.organization_slug ?? inv.organization_id}
                  </div>
                  <div className="text-xs text-slate-500">
                    Roles: {inv.roles.join(", ")} &middot; Expires {formatRelativeTime(inv.expires_at)}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      respondInvitationMutation.mutate({ id: inv.id, decision: "accept" })
                    }
                    className="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700"
                  >
                    <Check className="h-3.5 w-3.5" />
                    Accept
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      respondInvitationMutation.mutate({ id: inv.id, decision: "decline" })
                    }
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <X className="h-3.5 w-3.5" />
                    Decline
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        {notificationsQuery.isLoading ? (
          <p className="text-sm text-slate-500">Loading notifications...</p>
        ) : notificationsQuery.isError ? (
          <p className="text-sm text-amber-700">
            Unable to load notifications ({extractErrorMessage(notificationsQuery.error)}).
          </p>
        ) : items.length === 0 ? (
          <p className="text-sm text-slate-500">You are all caught up.</p>
        ) : (
          <div className="divide-y divide-slate-100">
            {items.map((n) => (
              <div key={n.id} className="flex items-start justify-between gap-4 py-4">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-slate-900">{n.title}</span>
                    {!n.read_at && (
                      <span className="rounded-full bg-indigo-50 px-2 py-0.5 text-xs font-medium text-indigo-700">
                        Unread
                      </span>
                    )}
                  </div>
                  <p className="mt-1 text-sm text-slate-600">{n.body}</p>
                  <div className="mt-1 text-xs text-slate-400">
                    {n.category} &middot; {formatRelativeTime(n.created_at)}
                  </div>
                </div>
                {!n.read_at && (
                  <button
                    type="button"
                    onClick={() => markReadMutation.mutate(n.id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    <Check className="h-3.5 w-3.5" />
                    Mark read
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
