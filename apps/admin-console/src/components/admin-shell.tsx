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
  LogIn,
  LogOut,
  Moon,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Users,
} from "lucide-react";
import { useAdminSession } from "@/components/providers";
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
  const { session, isLoading, login, logout } = useAdminSession();
  // Callback route redirects here with ?error=... when sign-in is rejected.
  const [signInError, setSignInError] = React.useState<string | null>(null);
  React.useEffect(() => {
    setSignInError(new URLSearchParams(window.location.search).get("error"));
  }, []);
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
                    onClick={() => login({ stepUp: true })}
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

            {!authenticated && !isLoading && (
              <button
                type="button"
                onClick={() => login()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-1.5 text-sm font-medium text-white hover:bg-slate-800"
              >
                <LogIn className="h-4 w-4" />
                Admin Sign In
              </button>
            )}
          </div>
        </div>
      </header>

      <div className="mx-auto grid max-w-7xl grid-cols-1 gap-6 px-4 py-6 sm:px-6 lg:grid-cols-[240px_1fr]">
        <aside className="space-y-1">
          <nav aria-label="Admin navigation" className="space-y-1">
            {NAV_ITEMS.filter(
              (item) => !authenticated || !item.perm || hasAdminPermission(session, item.perm)
            ).map((item) => {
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
        </aside>

        <main className="min-w-0">
          {isLoading ? (
            <div className="rounded-xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-500">
              Checking admin BFF session...
            </div>
          ) : !authenticated ? (
            <div className="rounded-xl border border-slate-200 bg-white p-8 shadow-sm">
              <h1 className="text-xl font-semibold text-slate-900">
                Sign in to Lokoon IAM Admin Console
              </h1>
              <p className="mt-2 max-w-xl text-sm text-slate-600">
                Confidential BFF authentication via Lokoon ID (OIDC + PKCE). Administrative roles
                and MFA verification are enforced server-side.
              </p>
              {signInError && (
                <p role="alert" className="mt-4 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700">
                  {signInError === "insufficient_admin_role"
                    ? "This account has no admin role. Sign in with an administrator account, or ask a super admin to grant one."
                    : `Sign-in failed: ${signInError}`}
                </p>
              )}
              <button
                type="button"
                onClick={() => login()}
                className="mt-6 inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
              >
                <LogIn className="h-4 w-4" />
                Sign in with Lokoon Admin SSO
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
