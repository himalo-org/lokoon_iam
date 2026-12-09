"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { adminFetch } from "@/lib/api-client";

type AuthMode = "shared_sso" | "isolated_realm" | "external_independent";

interface AppRow {
  id: string;
  client_id: string;
  name: string;
  client_type?: string;
  auth_mode?: AuthMode;
  idp_realm?: string | null;
  status?: string;
  allowed_origins?: string[];
  audiences?: string[];
  /** auth-service's id for this app; missing = the app can't sign anyone in yet. */
  idp_client_uuid?: string | null;
  version?: number;
}

// Built into the platform: their secrets come from the server's AUTH_CLIENT_*_SECRET settings.
const BUILT_IN = new Set(["lokoon-admin-web", "lokoon-account-portal", "lokoon-iam-management-api", "lokoon-user-service"]);

const splitList = (v: string) =>
  v
    .split(/[\s,]+/)
    .map((x) => x.trim().replace(/\/+$/, ""))
    .filter(Boolean);

interface EditState {
  app: AppRow;
  origins: string;
  audiences: string;
  status: "active" | "suspended";
}

interface OidcConfigInfo {
  application_id: string;
  client_id: string;
  auth_mode: AuthMode;
  sso_enabled: boolean;
  idp_realm: string | null;
  issuer_url: string | null;
  jwks_url: string | null;
  discovery_url: string | null;
  notes: string;
}

interface ServiceAccountRow {
  id: string;
  name: string;
  client_id: string;
  status?: string;
}

export default function ApplicationsPage() {
  const queryClient = useQueryClient();
  const [clientId, setClientId] = useState("");
  const [appName, setAppName] = useState("");
  const [clientType, setClientType] = useState<"public" | "confidential">("confidential");
  const [authMode, setAuthMode] = useState<AuthMode>("shared_sso");
  const [idpRealm, setIdpRealm] = useState("");
  // Apps sign in with their own forms: no redirect URLs, just where the form runs and which APIs
  // its tokens are for.
  const [origin, setOrigin] = useState("");
  const [audiences, setAudiences] = useState("");

  const [saAppId, setSaAppId] = useState("");
  const [saClientId, setSaClientId] = useState("");
  const [saName, setSaName] = useState("");

  const [rotatedSecret, setRotatedSecret] = useState<string | null>(null);
  const [selectedOidcConfig, setSelectedOidcConfig] = useState<OidcConfigInfo | null>(null);
  const [confirmRotateAppId, setConfirmRotateAppId] = useState<string | null>(null);
  const [confirmRevokeSaId, setConfirmRevokeSaId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<EditState | null>(null);

  const appsQuery = useQuery({
    queryKey: ["admin", "applications"],
    queryFn: () => adminFetch<AppRow[]>("/iam/applications"),
  });

  const saQuery = useQuery({
    queryKey: ["admin", "service-accounts"],
    queryFn: () => adminFetch<ServiceAccountRow[]>("/iam/service-accounts"),
  });

  const createAppMutation = useMutation({
    mutationFn: () =>
      adminFetch<AppRow & { client_secret?: string }>("/iam/applications", {
        method: "POST",
        body: JSON.stringify({
          client_id: clientId,
          name: appName,
          client_type: clientType,
          auth_mode: authMode,
          ...(authMode === "isolated_realm" && idpRealm.trim()
            ? { idp_realm: idpRealm.trim() }
            : {}),
          allowed_origins: origin.trim() ? [origin.trim().replace(/\/+$/, "")] : [],
          audiences: audiences
            .split(/[\s,]+/)
            .map((a) => a.trim())
            .filter(Boolean),
        }),
      }),
    onSuccess: (res) => {
      setClientId("");
      setAppName("");
      setIdpRealm("");
      setOrigin("");
      setAudiences("");
      setError(null);
      if (res.client_secret) {
        setRotatedSecret(res.client_secret);
      }
      void queryClient.invalidateQueries({ queryKey: ["admin", "applications"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to register app"),
  });

  const inspectOidcMutation = useMutation({
    mutationFn: (appId: string) =>
      adminFetch<OidcConfigInfo>(`/iam/applications/${encodeURIComponent(appId)}/oidc-config`),
    onSuccess: (res) => {
      setError(null);
      setSelectedOidcConfig(res);
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to load OIDC config"),
  });

  const createSaMutation = useMutation({
    mutationFn: () =>
      adminFetch<ServiceAccountRow & { client_secret?: string }>("/iam/service-accounts", {
        method: "POST",
        body: JSON.stringify({
          application_id: saAppId,
          client_id: saClientId,
          name: saName,
          allowed_scopes: ["users:read"],
        }),
      }),
    onSuccess: (res) => {
      setSaClientId("");
      setSaName("");
      setError(null);
      if (res.client_secret) {
        setRotatedSecret(res.client_secret);
      }
      void queryClient.invalidateQueries({ queryKey: ["admin", "service-accounts"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to create service account"),
  });

  const rotateMutation = useMutation({
    mutationFn: (appId: string) =>
      adminFetch<{ client_secret?: string }>(
        `/iam/applications/${encodeURIComponent(appId)}/rotate-secret`,
        { method: "POST" }
      ),
    onSuccess: (res) => {
      setError(null);
      setRotatedSecret(res.client_secret ?? "Secret rotated");
      void queryClient.invalidateQueries({ queryKey: ["admin", "applications"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to rotate secret"),
  });

  // Saving also creates the app in auth-service if it's missing there.
  const updateAppMutation = useMutation({
    mutationFn: (e: EditState) =>
      adminFetch<AppRow>(`/iam/applications/${encodeURIComponent(e.app.id)}`, {
        method: "PATCH",
        body: JSON.stringify({
          version: e.app.version,
          allowed_origins: splitList(e.origins),
          audiences: splitList(e.audiences),
          status: e.status,
        }),
      }),
    onSuccess: () => {
      setEditing(null);
      setError(null);
      void queryClient.invalidateQueries({ queryKey: ["admin", "applications"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to save the app"),
  });

  const revokeSaMutation = useMutation({
    mutationFn: (saId: string) =>
      adminFetch(`/iam/service-accounts/${encodeURIComponent(saId)}/revoke`, {
        method: "POST",
        body: JSON.stringify({ reason: "revoked_via_admin_console" }),
      }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["admin", "service-accounts"] }),
    onError: (err) => setError(err instanceof Error ? err.message : "Failed to revoke service account"),
  });

  const apps = appsQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="text-lg font-semibold text-slate-900">
          OAuth Clients &amp; Service Accounts
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Onboard Lokoon apps with Shared SSO (centralized <code>lokoon</code> realm), Isolated Auth
          (dedicated realm &amp; separate credentials), or External/Independent mode.
        </p>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            createAppMutation.mutate();
          }}
          className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-7"
        >
          <input
            required
            aria-label="Client ID"
            placeholder="Client ID (e.g. partner-web)"
            value={clientId}
            onChange={(e) => setClientId(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-mono"
          />
          <input
            required
            aria-label="Application name"
            placeholder="Application Name"
            value={appName}
            onChange={(e) => setAppName(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          />
          <select
            aria-label="Client type"
            value={clientType}
            onChange={(e) => setClientType(e.target.value as "public" | "confidential")}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          >
            <option value="confidential">confidential</option>
            <option value="public">public</option>
          </select>
          <select
            aria-label="Authentication Isolation Mode"
            value={authMode}
            onChange={(e) => setAuthMode(e.target.value as AuthMode)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          >
            <option value="shared_sso">Shared SSO (lokoon)</option>
            <option value="isolated_realm">Isolated Realm (separate logins)</option>
            <option value="external_independent">External Independent (no SSO)</option>
          </select>
          {authMode === "isolated_realm" ? (
            <input
              aria-label="Realm slug"
              placeholder="Realm slug (auto if blank)"
              value={idpRealm}
              onChange={(e) => setIdpRealm(e.target.value)}
              className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-mono"
            />
          ) : (
            <input
              aria-label="Web origin"
              placeholder="Web origin, e.g. https://places.lokoon.com (optional)"
              value={origin}
              onChange={(e) => setOrigin(e.target.value)}
              className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
            />
          )}
          <input
            aria-label="Token audiences"
            placeholder="Token audiences, e.g. places-api (optional)"
            value={audiences}
            onChange={(e) => setAudiences(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-mono"
          />
          <button
            type="submit"
            disabled={createAppMutation.isPending}
            className="rounded-lg bg-slate-900 px-4 py-1.5 text-sm font-medium text-white hover:bg-slate-800"
          >
            Register Client
          </button>
        </form>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            createSaMutation.mutate();
          }}
          className="mt-4 grid grid-cols-1 gap-3 border-t border-slate-100 pt-4 sm:grid-cols-4"
        >
          <select
            required
            aria-label="Parent application"
            value={saAppId}
            onChange={(e) => setSaAppId(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          >
            <option value="">Parent Application...</option>
            {apps.map((a) => (
              <option key={a.id} value={a.id}>
                {a.client_id}
              </option>
            ))}
          </select>
          <input
            required
            aria-label="Service account client ID"
            placeholder="SA Client ID"
            value={saClientId}
            onChange={(e) => setSaClientId(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-mono"
          />
          <input
            required
            aria-label="Service account name"
            placeholder="Service Account Name"
            value={saName}
            onChange={(e) => setSaName(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
          />
          <button
            type="submit"
            disabled={createSaMutation.isPending}
            className="rounded-lg border border-slate-300 bg-white px-4 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            Create Service Account
          </button>
        </form>
      </div>

      {rotatedSecret && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900">
          <strong>Client Secret (shown once):</strong>{" "}
          <code className="font-mono">{rotatedSecret}</code>
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800">
          {error}
        </div>
      )}

      {selectedOidcConfig && (
        <div className="rounded-xl border border-indigo-200 bg-indigo-50 p-4 text-sm text-indigo-950">
          <div className="flex items-center justify-between">
            <strong className="font-semibold">
              OIDC Integration Config — {selectedOidcConfig.client_id} ({selectedOidcConfig.auth_mode})
            </strong>
            <button
              type="button"
              onClick={() => setSelectedOidcConfig(null)}
              className="rounded border border-indigo-300 px-2 py-0.5 text-xs hover:bg-indigo-100"
            >
              Close
            </button>
          </div>
          <p className="mt-1 text-xs text-indigo-800">{selectedOidcConfig.notes}</p>
          {selectedOidcConfig.issuer_url && (
            <div className="mt-2 space-y-1 font-mono text-xs">
              <div>Realm: {selectedOidcConfig.idp_realm} (SSO: {String(selectedOidcConfig.sso_enabled)})</div>
              <div>Issuer: {selectedOidcConfig.issuer_url}</div>
              <div>JWKS: {selectedOidcConfig.jwks_url}</div>
              <div>Discovery: {selectedOidcConfig.discovery_url}</div>
            </div>
          )}
        </div>
      )}

      {editing && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            updateAppMutation.mutate(editing);
          }}
          className="space-y-3 rounded-xl border border-slate-300 bg-white p-4 text-sm shadow-sm"
        >
          <div className="flex items-center justify-between">
            <strong className="font-semibold text-slate-900">Edit {editing.app.client_id}</strong>
            <button type="button" onClick={() => setEditing(null)} className="text-xs text-slate-600 underline">
              Cancel
            </button>
          </div>
          <label className="block">
            <span className="text-slate-700">Web origins (where its sign-in form runs; one per line or comma)</span>
            <textarea
              value={editing.origins}
              onChange={(e) => setEditing({ ...editing, origins: e.target.value })}
              rows={3}
              placeholder="https://places.lokoon.com"
              className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
            />
          </label>
          <label className="block">
            <span className="text-slate-700">Token audiences (APIs its tokens are for)</span>
            <input
              value={editing.audiences}
              onChange={(e) => setEditing({ ...editing, audiences: e.target.value })}
              placeholder="lokoon-places-api"
              className="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-xs"
            />
          </label>
          <label className="block">
            <span className="text-slate-700">Status</span>
            <select
              value={editing.status}
              onChange={(e) => setEditing({ ...editing, status: e.target.value as "active" | "suspended" })}
              className="mt-1 block rounded-lg border border-slate-300 px-3 py-1.5"
            >
              <option value="active">active (users can sign in)</option>
              <option value="suspended">suspended (sign-in blocked)</option>
            </select>
          </label>
          <button
            type="submit"
            disabled={updateAppMutation.isPending}
            className="rounded-lg bg-slate-900 px-4 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-60"
          >
            Save
          </button>
        </form>
      )}

      <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-4 py-3 text-sm font-semibold text-slate-900">
          Registered Applications ({apps.length})
        </div>
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Client ID</th>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Auth Mode</th>
              <th className="px-4 py-3">Realm</th>
              <th className="px-4 py-3">Sign-in</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {apps.map((app) => (
              <tr key={app.id}>
                <td className="px-4 py-3 font-mono text-xs text-slate-900">{app.client_id}</td>
                <td className="px-4 py-3 text-slate-700">{app.name}</td>
                <td className="px-4 py-3 text-slate-600">{app.client_type ?? "oidc"}</td>
                <td className="px-4 py-3">
                  <span className="rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700">
                    {app.auth_mode ?? "shared_sso"}
                  </span>
                </td>
                <td className="px-4 py-3 font-mono text-xs text-slate-600">
                  {app.idp_realm ?? "none"}
                </td>
                <td className="px-4 py-3 text-xs">
                  {app.auth_mode === "external_independent" ? (
                    <span className="text-slate-500">external</span>
                  ) : !app.idp_client_uuid && !BUILT_IN.has(app.client_id) ? (
                    <span className="font-medium text-rose-700" title="Not linked to auth-service, so it may not be able to sign anyone in. Edit, check the web origins, Save: that creates or links it.">
                      not linked: edit &amp; save
                    </span>
                  ) : app.status === "suspended" ? (
                    <span className="font-medium text-amber-700">suspended</span>
                  ) : (
                    <span className="text-emerald-700">ready</span>
                  )}
                </td>
                <td className="px-4 py-3 text-right space-x-2">
                  <button
                    type="button"
                    onClick={() => inspectOidcMutation.mutate(app.id)}
                    className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    OIDC Config
                  </button>
                  {!BUILT_IN.has(app.client_id) && (
                    <button
                      type="button"
                      onClick={() =>
                        setEditing({
                          app,
                          origins: (app.allowed_origins ?? []).join("\n"),
                          audiences: (app.audiences ?? []).join(", "),
                          status: app.status === "suspended" ? "suspended" : "active",
                        })
                      }
                      className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      Edit
                    </button>
                  )}
                  {app.client_type === "confidential" && app.auth_mode !== "external_independent" && !BUILT_IN.has(app.client_id) && app.idp_client_uuid && (
                    <button
                      type="button"
                      onClick={() => setConfirmRotateAppId(app.id)}
                      className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      Rotate Secret
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-4 py-3 text-sm font-semibold text-slate-900">
          Service Accounts ({saQuery.data?.length ?? 0})
        </div>
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50 text-left text-xs font-semibold uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Client ID</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {(saQuery.data ?? []).map((sa) => (
              <tr key={sa.id}>
                <td className="px-4 py-3 font-medium text-slate-900">{sa.name}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-600">{sa.client_id}</td>
                <td className="px-4 py-3 text-slate-600">{sa.status ?? "active"}</td>
                <td className="px-4 py-3 text-right">
                  {sa.status !== "revoked" && (
                    <button
                      type="button"
                      onClick={() => setConfirmRevokeSaId(sa.id)}
                      className="rounded border border-rose-300 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50"
                    >
                      Revoke
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <ConfirmDialog
        open={Boolean(confirmRotateAppId)}
        title="Rotate OAuth Client Secret"
        description="Rotating the confidential client secret invalidates the previous secret immediately."
        confirmLabel="Rotate Secret"
        onCancel={() => setConfirmRotateAppId(null)}
        onConfirm={() => {
          if (confirmRotateAppId) rotateMutation.mutate(confirmRotateAppId);
          setConfirmRotateAppId(null);
        }}
      />

      <ConfirmDialog
        open={Boolean(confirmRevokeSaId)}
        title="Revoke Service Account"
        description="Revoking this service account blocks future M2M token issuance."
        confirmLabel="Revoke Service Account"
        onCancel={() => setConfirmRevokeSaId(null)}
        onConfirm={() => {
          if (confirmRevokeSaId) revokeSaMutation.mutate(confirmRevokeSaId);
          setConfirmRevokeSaId(null);
        }}
      />
    </div>
  );
}
