"use client";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="rounded-xl border border-rose-200 bg-white p-6 shadow-sm">
      <h2 className="text-base font-semibold text-rose-700">Something went wrong</h2>
      <p className="mt-1 text-sm text-slate-600">{error.message || "Unexpected application error"}</p>
      <button
        type="button"
        onClick={() => reset()}
        className="mt-4 rounded-lg bg-indigo-600 px-3.5 py-1.5 text-sm font-medium text-white hover:bg-indigo-700"
      >
        Try again
      </button>
    </div>
  );
}
