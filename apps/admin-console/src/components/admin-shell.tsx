"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  AppWindow,
  ArrowLeftRight,
  Building2,
  ClipboardCheck,
  FileSearch,
  FolderKanban,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Moon,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Users,
} from "lucide-react";
import { useAdminSession } from "@/components/providers";
import { AdminSignInForm } from "@/components/sign-in-form";
import { hasAdminPermission } from "@/lib/auth/rbac";

const NAV_ITEMS = [
  { href: "/", label: "Dashboard", icon: LayoutDashboard, perm: null },
  { href: "/users", label: "Users & Directory", icon: Users, perm: "iam:users:read" },
  { href: "/organizations", label: "Organizations", icon: Building2, perm: "iam:organizations:read" },
  { href: "/groups", label: "Groups", icon: FolderKanban, perm: "iam:groups:read" },
  { href: "/roles", label: "Roles & Permissions", icon: ShieldCheck, perm: "iam:roles:read" },
  { href: "/policies", label: "ABAC Policies & Sim", icon: SlidersHorizontal, perm: "iam:policies:read" },
  { href: "/access-requests", label: "Access Requests", icon: ClipboardCheck, perm: "iam:access_requests:read" },
  { href: "/applications", label: "Apps & Service Accounts", icon: AppWindow, perm: "iam:applications:read" },
  { href: "/migrations", label: "Migrations & Privacy", icon: ArrowLeftRight, perm: "iam:migrations:read" },
  { href: "/audit", label: "Audit & Security Logs", icon: FileSearch, perm: "audit:logs:read" },
  { href: "/system", label: "System & Signing Keys", icon: KeyRound, perm: null },
] as const;

export function AdminShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { session, isLoading, logout } = useAdminSession();
  const [stepUp, setStepUp] = React.useState(false);
  const [darkMode, setDarkMode] = React.useState(false);

  React.useEffect(() => {
    const saved = typeof window !== "undefined" ? window.localStorage.getItem("lokoon_admin_theme") : null;
    if (saved === "dark") {
      setDarkMode(true);
      document.documentElement.classList.add("dark");
    }
  }, []);

  function toggleTheme() {
    const next = !darkMode;
    setDarkMode(next);
    document.documentElement.classList.toggle("dark", next);
    window.localStorage.setItem("lokoon_admin_theme", next ? "dark" : "light");
  }

  const authenticated = Boolean(session?.authenticated);

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-900 text-sm font-bold text-white">
              IAM
            </div>
            <div>
              <div className="text-sm font-semibold text-slate-900">Lokoon Admin Console</div>
              <div className="text-xs text-slate-500">Enterprise IAM Control Plane (BFF)</div>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label="Toggle color theme"
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            {authenticated && session && (
              <>
                <span
                  className={`hidden items-center gap-1 rounded-full px-2.5 py-1 text-xs font-medium sm:inline-flex ${
                    session.mfa.fresh
                      ? "bg-emerald-50 text-emerald-700"
                      : "bg-amber-50 text-amber-700"
                  }`}
                >
                  {session.mfa.fresh ? (
                    <ShieldCheck className="h-3.5 w-3.5" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5" />
                  )}
                  {session.mfa.fresh ? "MFA Fresh" : "Step-up MFA Needed"}
                </span>

                {!session.mfa.fresh && (
                  <button
                    type="button"
                    onClick={() => setStepUp(true)}
                    className="rounded-lg border border-amber-300 bg-amber-50 px-2.5 py-1 text-xs font-medium text-amber-800 hover:bg-amber-100"
                  >
                    Step-up MFA
                  </button>
                )}

                <span className="hidden text-sm text-slate-600 md:inline">
                  {session.user?.email ?? session.user?.username ?? "Admin"}
                </span>

                <button
                  type="button"
                  onClick={() => void logout()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
                >
                  <LogOut className="h-4 w-4" />
                  Sign out
                </button>
              </>
            )}

          </div>
        </div>
      </header>

      <div
        className={`mx-auto grid grid-cols-1 gap-6 px-4 py-6 sm:px-6 ${
          authenticated ? "max-w-7xl lg:grid-cols-[240px_1fr]" : "max-w-xl"
        }`}
      >
        {/* Signed out: only the sign-in form, no links to pages that need a session. */}
        {authenticated && <aside className="space-y-1">
          <nav aria-label="Admin navigation" className="space-y-1">
            {NAV_ITEMS.filter((item) => !item.perm || hasAdminPermission(session, item.perm)).map((item) => {
              const Icon = item.icon;
              const active = pathname === item.href;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                    active
                      ? "bg-slate-900 text-white"
                      : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  {item.label}
                </Link>
              );
            })}
          </nav>
        </aside>}

        <main className="min-w-0">
          {isLoading ? (
            <div className="rounded-xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-500">
              Checking admin BFF session...
            </div>
          ) : !authenticated ? (
            <div className="rounded-xl border border-slate-200 bg-white p-8 shadow-sm">
              <AdminSignInForm />
            </div>
          ) : stepUp ? (
            <div className="rounded-xl border border-amber-200 bg-white p-8 shadow-sm">
              <AdminSignInForm stepUp onDone={() => setStepUp(false)} />
              <button type="button" onClick={() => setStepUp(false)} className="mt-4 text-sm text-slate-600 underline">
                Cancel
              </button>
            </div>
          ) : (
            children
          )}
        </main>
      </div>
    </div>
  );
}
