"use client";

export default function AdminError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="rounded-xl border border-rose-200 bg-white p-6 shadow-sm">
      <h2 className="text-base font-semibold text-rose-700">Admin Console Error</h2>
      <p className="mt-1 text-sm text-slate-600">{error.message || "Unexpected console error"}</p>
      <button
        type="button"
        onClick={() => reset()}
        className="mt-4 rounded-lg bg-slate-900 px-3.5 py-1.5 text-sm font-medium text-white hover:bg-slate-800"
      >
        Retry
      </button>
    </div>
  );
}
