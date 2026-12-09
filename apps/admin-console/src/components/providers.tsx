"use client";

import React, { createContext, useCallback, useContext, useMemo, useState } from "react";
import { QueryCache, QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import type { AdminSessionView } from "@/lib/auth/rbac";

interface AdminSessionContextValue {
  session: AdminSessionView | null;
  isLoading: boolean;
  /** Posts the console's own sign-in form to the BFF; resolves to the BFF's JSON answer. */
  signIn: (body: Record<string, unknown>) => Promise<SignInResult>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
}

export interface SignInResult {
  ok?: boolean;
  error?: string;
  error_description?: string;
  required_actions?: string[];
  totp?: { secret: string; qrSvg: string; key: string };
  sms_available?: boolean;
  phone_hint?: string;
}

const AdminSessionContext = createContext<AdminSessionContextValue | null>(null);

function SessionProviderInner({ children }: { children: React.ReactNode }) {
  const sessionQuery = useQuery({
    queryKey: ["admin", "bff-session"],
    queryFn: async (): Promise<AdminSessionView> => {
      const res = await fetch("/api/auth/session", { credentials: "same-origin", cache: "no-store" });
      if (!res.ok) {
        throw new Error(`Failed to fetch session (${res.status})`);
      }
      return (await res.json()) as AdminSessionView;
    },
    staleTime: 10_000,
  });

  const signIn = useCallback(
    async (body: Record<string, unknown>): Promise<SignInResult> => {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const result = (await res.json().catch(() => ({ error: "sign_in_unavailable" }))) as SignInResult;
      if (result.ok) await sessionQuery.refetch();
      return result;
    },
    [sessionQuery]
  );

  const logout = useCallback(async () => {
    await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
    await sessionQuery.refetch();
  }, [sessionQuery]);

  const refresh = useCallback(async () => {
    await sessionQuery.refetch();
  }, [sessionQuery]);

  const value = useMemo<AdminSessionContextValue>(
    () => ({
      session: sessionQuery.data ?? null,
      isLoading: sessionQuery.isLoading,
      signIn,
      logout,
      refresh,
    }),
    [sessionQuery.data, sessionQuery.isLoading, signIn, logout, refresh]
  );

  return <AdminSessionContext.Provider value={value}>{children}</AdminSessionContext.Provider>;
}

export function Providers({ children }: { children: React.ReactNode }) {
  // Any page's data that fails to load shows here, instead of the page looking empty.
  const [loadError, setLoadError] = useState<string | null>(null);
  const [queryClient] = useState(
    () =>
      new QueryClient({
        queryCache: new QueryCache({
          onError: (err, query) => {
            if (query.queryKey[1] === "bff-session") return; // signed out: the sign-in form shows
            setLoadError(err instanceof Error ? err.message : "Request failed");
          },
        }),
        defaultOptions: {
          queries: {
            retry: 1,
            staleTime: 15_000,
            refetchOnWindowFocus: false,
          },
        },
      })
  );

  return (
    <QueryClientProvider client={queryClient}>
      {loadError && (
        <div role="alert" className="flex items-start justify-between gap-4 border-b border-rose-200 bg-rose-50 px-4 py-2 text-sm text-rose-800">
          <span>Some data couldn&apos;t be loaded: {loadError}. What&apos;s shown may be incomplete.</span>
          <button type="button" onClick={() => setLoadError(null)} className="font-medium underline">
            Dismiss
          </button>
        </div>
      )}
      <SessionProviderInner>{children}</SessionProviderInner>
    </QueryClientProvider>
  );
}

export function useAdminSession(): AdminSessionContextValue {
  const ctx = useContext(AdminSessionContext);
  if (!ctx) {
    throw new Error("useAdminSession must be used within Providers");
  }
  return ctx;
}
