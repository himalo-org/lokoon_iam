"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Bell,
  KeyRound,
  LayoutDashboard,
  LogIn,
  LogOut,
  MonitorSmartphone,
  Moon,
  ShieldCheck,
  Sun,
  User,
} from "lucide-react";
import { useTheme } from "next-themes";
import { useAccountAuth } from "@/components/providers";
import { cn } from "@/lib/utils";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: LayoutDashboard },
  { href: "/profile", label: "Profile & Preferences", icon: User },
  { href: "/security", label: "Security & Passkeys", icon: KeyRound },
  { href: "/sessions", label: "Active Sessions", icon: MonitorSmartphone },
  { href: "/notifications", label: "Notifications", icon: Bell },
  { href: "/privacy", label: "Privacy & Data", icon: ShieldCheck },
] as const;

export function PortalShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { ready, authenticated, session, login, logout } = useAccountAuth();
  const { resolvedTheme, setTheme } = useTheme();

  if (pathname?.startsWith("/auth/")) {
    return <main className="min-h-screen bg-slate-50">{children}</main>;
  }

  const displayName =
    (typeof session?.claims.name === "string" && session.claims.name) ||
    (typeof session?.claims.preferred_username === "string" && session.claims.preferred_username) ||
    (typeof session?.claims.email === "string" && session.claims.email) ||
    "Lokoon User";

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-600 text-sm font-bold text-white">
              L
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight text-slate-900">
                Lokoon Account Portal
              </div>
              <div className="text-xs text-slate-500">Identity, Security &amp; Privacy</div>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setTheme(resolvedTheme === "dark" ? "light" : "dark")}
              aria-label="Toggle color theme"
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
            >
              {resolvedTheme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            {ready && authenticated ? (
              <>
                <span className="hidden text-sm text-slate-600 sm:inline">{displayName}</span>
                <button
                  type="button"
                  onClick={() => void logout()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
                >
                  <LogOut className="h-4 w-4" />
                  Sign out
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => void login()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-1.5 text-sm font-medium text-white hover:bg-indigo-700"
              >
                <LogIn className="h-4 w-4" />
                Sign in with Lokoon ID
              </button>
            )}
          </div>
        </div>
      </header>

      <div className="mx-auto grid max-w-7xl grid-cols-1 gap-6 px-4 py-6 sm:px-6 lg:grid-cols-[240px_1fr]">
        <aside className="space-y-1">
          <nav aria-label="Account navigation" className="space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = pathname === item.href;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={cn(
                    "flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
                    active
                      ? "bg-indigo-50 text-indigo-700"
                      : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                  )}
                >
                  <Icon className="h-4 w-4" />
                  {item.label}
                </Link>
              );
            })}
          </nav>
        </aside>

        <main className="min-w-0">
          {!ready ? (
            <div className="rounded-xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-500">
              Loading session...
            </div>
          ) : !authenticated ? (
            <div className="rounded-xl border border-slate-200 bg-white p-8 shadow-sm">
              <h1 className="text-xl font-semibold text-slate-900">
                Sign in to manage your Lokoon account
              </h1>
              <p className="mt-2 max-w-xl text-sm text-slate-600">
                Authenticate securely via Lokoon ID (OIDC with PKCE) to manage your profile,
                passkeys &amp; MFA, active sessions, notifications, and privacy consents.
              </p>
              <div className="mt-6 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={() => void login()}
                  className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700"
                >
                  <LogIn className="h-4 w-4" />
                  Continue with Lokoon ID
                </button>
              </div>
            </div>
          ) : (
            children
          )}
        </main>
      </div>
    </div>
  );
}
