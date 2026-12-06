"use client";

import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { AppWindow, Building2, FileSearch, ShieldCheck, Users } from "lucide-react";
import { useAdminSession } from "@/components/providers";
import { adminFetch } from "@/lib/api-client";

export default function AdminDashboardPage() {
  const { session } = useAdminSession();

  const usersQuery = useQuery({
    queryKey: ["admin", "dashboard", "users"],
    queryFn: () => adminFetch<unknown[]>("/iam/users"),
  });

  const orgsQuery = useQuery({
    queryKey: ["admin", "dashboard", "orgs"],
    queryFn: () => adminFetch<unknown[]>("/iam/organizations"),
  });

  const rolesQuery = useQuery({
    queryKey: ["admin", "dashboard", "roles"],
    queryFn: () => adminFetch<unknown[]>("/iam/roles"),
  });

  const appsQuery = useQuery({
    queryKey: ["admin", "dashboard", "apps"],
    queryFn: () => adminFetch<unknown[]>("/iam/applications"),
  });

  const stats = [
    { label: "Managed Users", value: usersQuery.data?.length ?? "—", href: "/users", icon: Users },
    { label: "Organizations", value: orgsQuery.data?.length ?? "—", href: "/organizations", icon: Building2 },
    { label: "Roles Catalog", value: rolesQuery.data?.length ?? "—", href: "/roles", icon: ShieldCheck },
    { label: "Applications", value: appsQuery.data?.length ?? "—", href: "/applications", icon: AppWindow },
  ];

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="text-xl font-semibold text-slate-900">IAM Control Plane Overview</h1>
        <p className="mt-1 text-sm text-slate-600">
          Signed in as <span className="font-medium">{session?.user?.email ?? session?.user?.username}</span>{" "}
          &middot; Roles: {session?.roles.join(", ") || "none"}
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {stats.map((s) => {
          const Icon = s.icon;
          return (
            <Link
              key={s.label}
              href={s.href}
              className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm transition hover:border-slate-400"
            >
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium text-slate-600">{s.label}</span>
                <Icon className="h-4 w-4 text-slate-500" />
              </div>
              <div className="mt-3 text-2xl font-bold text-slate-900">{s.value}</div>
            </Link>
          );
        })}
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <FileSearch className="h-5 w-5 text-slate-700" />
            <h2 className="text-base font-semibold text-slate-900">Security &amp; Audit Governance</h2>
          </div>
          <Link href="/audit" className="text-sm font-medium text-indigo-600 hover:underline">
            Open Audit Viewer &rarr;
          </Link>
        </div>
        <p className="mt-2 text-sm text-slate-600">
          Inspect hash-chained administrative events, security alerts, and step-up MFA compliance.
        </p>
      </div>
    </div>
  );
}
