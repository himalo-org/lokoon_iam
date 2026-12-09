"use client";

import { useId, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { adminFetch } from "@/lib/api-client";

export interface IdpUser {
  id: string;
  username?: string | null;
  email?: string | null;
  firstName?: string | null;
  lastName?: string | null;
  enabled?: boolean;
  attributes?: Record<string, string[] | string | undefined>;
}

/** The ID IAM uses for assignments, groups and access requests (not the sign-in account's own ID). */
export function globalUserId(u: IdpUser): string {
  const v = u.attributes?.global_user_id;
  return (Array.isArray(v) ? v[0] : v) || u.id;
}

export function userLabel(u: IdpUser): string {
  const name = [u.firstName, u.lastName].filter(Boolean).join(" ");
  const who = u.email || u.username || u.id;
  return name ? `${name} (${who})` : who;
}

/** Search users by email, username or name and pick one; `onChange` gets their global user ID. */
export function UserPicker({
  label,
  value,
  onChange,
}: {
  label: string;
  value: string;
  onChange: (globalId: string) => void;
}) {
  const id = useId();
  const [term, setTerm] = useState("");
  const q = term.trim();
  const results = useQuery({
    queryKey: ["admin", "users", "picker", q],
    enabled: q.length >= 2,
    queryFn: () => adminFetch<IdpUser[]>(`/iam/users?search=${encodeURIComponent(q)}&max_results=10`),
  });
  const users = (results.data ?? []).filter((u) => !u.username?.startsWith("service-account-"));

  return (
    <div className="space-y-1">
      <label htmlFor={`${id}-search`} className="block text-xs font-medium text-slate-600">
        {label}
      </label>
      <input
        id={`${id}-search`}
        type="search"
        value={term}
        onChange={(e) => {
          setTerm(e.target.value);
          onChange("");
        }}
        placeholder="Type an email or name"
        className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
      />
      {q.length >= 2 && (
        <select
          aria-label={`${label}: matching users`}
          required
          value={value}
          onChange={(e) => onChange(e.target.value)}
          className="w-full rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
        >
          <option value="">
            {results.isLoading ? "Searching…" : users.length ? `Choose (${users.length} found)` : "No users found"}
          </option>
          {users.map((u) => (
            <option key={u.id} value={globalUserId(u)}>
              {userLabel(u)}
            </option>
          ))}
        </select>
      )}
    </div>
  );
}
