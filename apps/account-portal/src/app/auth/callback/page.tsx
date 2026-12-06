"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { useAccountAuth } from "@/components/providers";
import { extractErrorMessage } from "@/lib/utils";

export default function AuthCallbackPage() {
  const router = useRouter();
  const { client } = useAccountAuth();
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function completeLogin() {
      try {
        const result = await client.handleCallback(window.location.href);
        if (!active) return;
        const target =
          result.returnTo && result.returnTo.startsWith("/") ? result.returnTo : "/";
        router.replace(target);
      } catch (err) {
        if (!active) return;
        setError(extractErrorMessage(err, "Authentication callback failed"));
      }
    }
    void completeLogin();
    return () => {
      active = false;
    };
  }, [client, router]);

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        {error ? (
          <>
            <h1 className="text-lg font-semibold text-rose-700">Sign-in failed</h1>
            <p className="mt-2 text-sm text-slate-600">{error}</p>
            <Link
              href="/"
              className="mt-4 inline-flex rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700"
            >
              Return to Account Portal
            </Link>
          </>
        ) : (
          <>
            <h1 className="text-lg font-semibold text-slate-900">Completing sign-in...</h1>
            <p className="mt-2 text-sm text-slate-600">
              Verifying PKCE authorization code and initializing your secure session.
            </p>
          </>
        )}
      </div>
    </div>
  );
}
