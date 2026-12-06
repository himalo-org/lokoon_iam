import Link from "next/link";

export default function NotFoundPage() {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
      <h1 className="text-lg font-semibold text-slate-900">Page not found</h1>
      <p className="mt-1 text-sm text-slate-600">The requested account page does not exist.</p>
      <Link
        href="/"
        className="mt-4 inline-flex rounded-lg bg-indigo-600 px-3.5 py-1.5 text-sm font-medium text-white hover:bg-indigo-700"
      >
        Back to Overview
      </Link>
    </div>
  );
}
