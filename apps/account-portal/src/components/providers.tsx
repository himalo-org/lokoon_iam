"use client";

import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ThemeProvider } from "next-themes";
import { type AuthSession, LokoonAuthClient, type SignInOptions, WebAuthStorage , type SocialProvider } from "@himalo-org/auth-sdk";
import { AccountPortalApi } from "@/lib/api-client";
import { buildOidcClientConfig } from "@/lib/auth-config";

interface AccountAuthContextValue {
  client: LokoonAuthClient;
  api: AccountPortalApi;
  session: AuthSession | null;
  ready: boolean;
  authenticated: boolean;
  signIn: (options: SignInOptions) => Promise<void>;
  signInWithPasskey: () => Promise<void>;
  signInWithSocial: (provider: SocialProvider) => Promise<void>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<AuthSession | null>;
}

const AccountAuthContext = createContext<AccountAuthContextValue | null>(null);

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

  const authClient = useMemo(() => {
    const storage = new WebAuthStorage({
      prefix: "lokoon_account_portal:",
      useLocalStorage: false,
    });
    return new LokoonAuthClient(buildOidcClientConfig({ storage }));
  }, []);

  const api = useMemo(() => new AccountPortalApi(authClient), [authClient]);

  const [session, setSession] = useState<AuthSession | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    setSession(authClient.getSession());
    setReady(true);

    const unsubscribe = authClient.subscribe((event) => {
      if (event.type === "session_updated") {
        setSession(event.session);
      } else if (event.type === "logged_out" || event.type === "session_expired" || event.type === "refresh_failed") {
        setSession(null);
      }
    });
    return unsubscribe;
  }, [authClient]);

  const signIn = useCallback(
    async (options: SignInOptions) => {
      setSession(await authClient.signIn(options));
    },
    [authClient]
  );

  const signInWithPasskey = useCallback(async () => {
    setSession(await authClient.signInWithPasskey());
  }, [authClient]);

  // The provider's popup comes back to /social-callback (register it at each provider).
  const signInWithSocial = useCallback(
    async (provider: SocialProvider) => {
      const redirectUri = `${window.location.origin}/social-callback`;
      setSession(await authClient.signInWithSocial(provider, { redirectUri }));
    },
    [authClient]
  );

  const logout = useCallback(async () => {
    await authClient.logout();
    queryClient.clear();
  }, [authClient, queryClient]);

  const refreshSession = useCallback(async () => {
    try {
      const updated = await authClient.silentRefresh();
      setSession(updated);
      return updated;
    } catch {
      setSession(null);
      return null;
    }
  }, [authClient]);

  const value = useMemo<AccountAuthContextValue>(
    () => ({
      client: authClient,
      api,
      session,
      ready,
      authenticated: Boolean(session && authClient.isAuthenticated()),
      signIn,
      signInWithPasskey,
      signInWithSocial,
      logout,
      refreshSession,
    }),
    [authClient, api, session, ready, signIn, signInWithPasskey, signInWithSocial, logout, refreshSession]
  );

  return (
    <ThemeProvider attribute="class" defaultTheme="light" enableSystem={false}>
      <QueryClientProvider client={queryClient}>
        <AccountAuthContext.Provider value={value}>{children}</AccountAuthContext.Provider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

export function useAccountAuth(): AccountAuthContextValue {
  const ctx = useContext(AccountAuthContext);
  if (!ctx) {
    throw new Error("useAccountAuth must be used inside Providers");
  }
  return ctx;
}
