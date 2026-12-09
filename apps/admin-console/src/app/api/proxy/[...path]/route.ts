import { cookies } from "next/headers";
import { NextRequest, NextResponse } from "next/server";
import { hasAdminConsoleAccess } from "@/lib/auth/rbac";
import { createServerBffAuth } from "@/lib/server/bff-auth";
import type { AdminServerConfig } from "@/lib/server/env";
import { isSameOriginMutation, safeSubPath } from "@/lib/server/proxy-guard";

const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
]);

function resolveUpstreamUrl(
  pathParts: string[],
  search: string,
  config: AdminServerConfig
): string | null {
  if (pathParts.length === 0) return null;
  const [prefix, ...rest] = pathParts;
  const subPath = safeSubPath(rest);
  if (subPath === null) return null;

  switch (prefix) {
    case "iam":
      return `${config.iamApiUrl}/api/v1/${subPath}${search}`;
    case "users":
      return `${config.userServiceUrl}/api/v1/users/${subPath}${search}`;
    case "audit":
      return `${config.auditServiceUrl}/api/v1/audit/${subPath}${search}`;
    case "keys":
      // The realm's public signing keys, fetched server-side (the browser can't reach the internal URL).
      return rest.length === 0 ? `${config.kcInternalUrl}/realms/${config.kcRealm}/protocol/openid-connect/certs` : null;
    case "notifications":
      return `${config.notificationServiceUrl}/api/v1/notifications/${subPath}${search}`;
    default:
      return null;
  }
}

async function handleProxy(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> }
): Promise<NextResponse> {
  const { path } = await context.params;
  const cookieStore = await cookies();
  const { client, storage, config } = createServerBffAuth(cookieStore);

  if (!isSameOriginMutation(req.method, req.headers.get("origin"), config.appUrl)) {
    return NextResponse.json({ error: "forbidden", message: "Cross-origin request rejected" }, { status: 403 });
  }

  const session = client.getSession();
  if (!session || !hasAdminConsoleAccess(session)) {
    return NextResponse.json(
      { error: "unauthorized", message: "Active admin session required" },
      { status: 401 }
    );
  }

  let accessToken: string;
  let tokenRefreshed = false;
  try {
    const before = session.accessToken;
    accessToken = await client.getValidAccessToken();
    tokenRefreshed = accessToken !== before;
  } catch {
    const res = NextResponse.json(
      { error: "session_expired", message: "Admin session expired; please sign in again" },
      { status: 401 }
    );
    storage.flushToResponse(res);
    return res;
  }

  const targetUrl = resolveUpstreamUrl(path, req.nextUrl.search, config);
  if (!targetUrl) {
    return NextResponse.json(
      { error: "not_found", message: "Unknown BFF upstream route" },
      { status: 404 }
    );
  }

  const forwardHeaders = new Headers();
  forwardHeaders.set("authorization", `Bearer ${accessToken}`);
  const contentType = req.headers.get("content-type");
  if (contentType) {
    forwardHeaders.set("content-type", contentType);
  }
  forwardHeaders.set("accept", req.headers.get("accept") ?? "application/json");
  const correlationId = req.headers.get("x-correlation-id");
  if (correlationId) {
    forwardHeaders.set("x-correlation-id", correlationId);
  }

  const hasBody = !["GET", "HEAD"].includes(req.method.toUpperCase());
  const body = hasBody ? await req.arrayBuffer() : undefined;

  try {
    const upstream = await fetch(targetUrl, {
      method: req.method,
      headers: forwardHeaders,
      body: body && body.byteLength > 0 ? body : undefined,
      cache: "no-store",
    });

    const headers = new Headers();
    upstream.headers.forEach((value, key) => {
      if (!HOP_BY_HOP.has(key.toLowerCase())) {
        headers.set(key, value);
      }
    });

    const out =
      upstream.status === 204
        ? new NextResponse(null, { status: 204, headers })
        : new NextResponse(await upstream.arrayBuffer(), {
            status: upstream.status,
            headers,
          });

    if (tokenRefreshed) {
      storage.flushToResponse(out);
    }
    return out;
  } catch (err) {
    return NextResponse.json(
      {
        error: "upstream_unavailable",
        message: err instanceof Error ? err.message : "Failed to reach upstream service",
      },
      { status: 502 }
    );
  }
}

export const GET = handleProxy;
export const POST = handleProxy;
export const PUT = handleProxy;
export const PATCH = handleProxy;
export const DELETE = handleProxy;
