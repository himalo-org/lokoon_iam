"use client";

import React, { createContext, useCallback, useContext, useMemo, useState } from "react";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import type { AdminSessionView } from "@/lib/auth/rbac";

interface AdminSessionContextValue {
  session: AdminSessionView | null;
  isLoading: boolean;
  login: (opts?: { returnTo?: string; stepUp?: boolean }) => void;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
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

  const login = useCallback((opts?: { returnTo?: string; stepUp?: boolean }) => {
    const params = new URLSearchParams();
    const target = opts?.returnTo ?? (typeof window !== "undefined" ? window.location.pathname : "/");
    params.set("returnTo", target);
    if (opts?.stepUp) params.set("stepUp", "true");
    window.location.assign(`/api/auth/login?${params.toString()}`);
  }, []);

  const logout = useCallback(async () => {
    const res = await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
    if (res.ok) {
      const data = (await res.json()) as { logoutUrl?: string };
      if (data.logoutUrl) {
        window.location.assign(data.logoutUrl);
        return;
      }
    }
    window.location.assign("/");
  }, []);

  const refresh = useCallback(async () => {
    await sessionQuery.refetch();
  }, [sessionQuery]);

  const value = useMemo<AdminSessionContextValue>(
    () => ({
      session: sessionQuery.data ?? null,
      isLoading: sessionQuery.isLoading,
      login,
      logout,
      refresh,
    }),
    [sessionQuery.data, sessionQuery.isLoading, login, logout, refresh]
  );

  return <AdminSessionContext.Provider value={value}>{children}</AdminSessionContext.Provider>;
}

export function Providers({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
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
