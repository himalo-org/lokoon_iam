"use client";

import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { Bell, KeyRound, MonitorSmartphone, ShieldCheck, User } from "lucide-react";
import { useAccountAuth } from "@/components/providers";
import { formatDateTime } from "@/lib/utils";

export default function OverviewPage() {
  const { api, session } = useAccountAuth();

  const profileQuery = useQuery({
    queryKey: ["account", "me"],
    queryFn: () => api.getMe(),
  });

  const notificationsQuery = useQuery({
    queryKey: ["account", "notifications", "summary"],
    queryFn: () => api.listInAppNotifications({ page: 1, pageSize: 5 }),
  });

  const sessionsQuery = useQuery({
    queryKey: ["account", "sessions"],
    queryFn: () => api.getKeycloakSessions(),
  });

  const profile = profileQuery.data;

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold text-slate-900">
              Welcome{profile?.full_name ? `, ${profile.full_name}` : ""}
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Global User ID:{" "}
              <code className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-800">
                {profile?.global_user_id ?? String(session?.claims.global_user_id ?? session?.claims.sub ?? "—")}
              </code>
            </p>
          </div>
          <span className="inline-flex items-center rounded-full bg-emerald-50 px-2.5 py-1 text-xs font-medium text-emerald-700">
            Status: {profile?.status ?? "active"}
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-4 border-t border-slate-100 pt-4 sm:grid-cols-3">
          <div>
            <div className="text-xs font-medium uppercase tracking-wide text-slate-500">Email</div>
            <div className="mt-1 text-sm text-slate-900">
              {profile?.email ?? (typeof session?.claims.email === "string" ? session.claims.email : "—")}
            </div>
          </div>
          <div>
            <div className="text-xs font-medium uppercase tracking-wide text-slate-500">MFA Protection</div>
            <div className="mt-1 text-sm text-slate-900">
              {profile?.mfa_enabled ? "Enabled" : "Not configured"}
            </div>
          </div>
          <div>
            <div className="text-xs font-medium uppercase tracking-wide text-slate-500">Last Updated</div>
            <div className="mt-1 text-sm text-slate-900">{formatDateTime(profile?.updated_at)}</div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Link
          href="/profile"
          className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-indigo-300"
        >
          <div className="flex items-center gap-3">
            <User className="h-5 w-5 text-indigo-600" />
            <h2 className="font-semibold text-slate-900">Profile &amp; Preferences</h2>
          </div>
          <p className="mt-2 text-sm text-slate-600">
            Update display name, language, timezone, and notification/privacy settings.
          </p>
        </Link>

        <Link
          href="/security"
          className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-indigo-300"
        >
          <div className="flex items-center gap-3">
            <KeyRound className="h-5 w-5 text-indigo-600" />
            <h2 className="font-semibold text-slate-900">Security, MFA &amp; Passkeys</h2>
          </div>
          <p className="mt-2 text-sm text-slate-600">
            Review registered credentials, linked social accounts, and connected apps.
          </p>
        </Link>

        <Link
          href="/sessions"
          className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-indigo-300"
        >
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <MonitorSmartphone className="h-5 w-5 text-indigo-600" />
              <h2 className="font-semibold text-slate-900">Active Sessions</h2>
            </div>
            <span className="text-xs font-medium text-slate-500">
              {sessionsQuery.data ? `${sessionsQuery.data.length} active` : "—"}
            </span>
          </div>
          <p className="mt-2 text-sm text-slate-600">
            Inspect active browser sessions and sign out unrecognized devices.
          </p>
        </Link>

        <Link
          href="/notifications"
          className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-indigo-300"
        >
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Bell className="h-5 w-5 text-indigo-600" />
              <h2 className="font-semibold text-slate-900">Notifications</h2>
            </div>
            <span className="text-xs font-medium text-indigo-600">
              {notificationsQuery.data ? `${notificationsQuery.data.unread_count} unread` : "—"}
            </span>
          </div>
          <p className="mt-2 text-sm text-slate-600">
            View security alerts, account updates, and pending organization invitations.
          </p>
        </Link>
      </div>

      <Link
        href="/privacy"
        className="flex items-center justify-between rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-indigo-300"
      >
        <div className="flex items-center gap-3">
          <ShieldCheck className="h-5 w-5 text-indigo-600" />
          <div>
            <h2 className="font-semibold text-slate-900">Privacy, Consents &amp; Data Export</h2>
            <p className="text-sm text-slate-600">
              Manage GDPR consents, download your personal data JSON, or request account deletion.
            </p>
          </div>
        </div>
        <span className="text-sm font-medium text-indigo-600">Manage &rarr;</span>
      </Link>
    </div>
  );
}
