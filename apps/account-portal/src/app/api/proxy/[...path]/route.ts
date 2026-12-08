import { NextRequest, NextResponse } from "next/server";

const HOP_BY_HOP_HEADERS = new Set([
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

function resolveUpstreamTarget(pathParts: string[], search: string): string | null {
  if (pathParts.length === 0) return null;
  const [prefix, ...rest] = pathParts;
  const subPath = rest.join("/");

  const userBase = (process.env.USER_SERVICE_URL ?? "http://127.0.0.1:8002").replace(/\/+$/, "");
  const notifBase = (process.env.NOTIFICATION_SERVICE_URL ?? "http://127.0.0.1:8003").replace(/\/+$/, "");
  const iamBase = (process.env.IAM_MANAGEMENT_API_URL ?? "http://127.0.0.1:8001").replace(/\/+$/, "");
  const kcIssuer = (process.env.KEYCLOAK_ISSUER_URL ?? "http://localhost:8005/realms/lokoon").replace(/\/+$/, "");

  switch (prefix) {
    case "users":
      return `${userBase}/api/v1/users/${subPath}${search}`;
    case "notifications":
      return `${notifBase}/api/v1/notifications/${subPath}${search}`;
    case "iam":
      return `${iamBase}/api/v1/${subPath}${search}`;
    case "keycloak-account":
      return `${kcIssuer}/account/${subPath}${search}`;
    default:
      return null;
  }
}

async function handleProxy(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> }
): Promise<NextResponse> {
  const { path } = await context.params;
  const targetUrl = resolveUpstreamTarget(path, req.nextUrl.search);

  if (!targetUrl) {
    return NextResponse.json(
      { error: "invalid_proxy_route", message: "Unsupported upstream proxy route" },
      { status: 404 }
    );
  }

  const forwardHeaders = new Headers();
  const authHeader = req.headers.get("authorization");
  if (authHeader) {
    forwardHeaders.set("authorization", authHeader);
  }
  const contentType = req.headers.get("content-type");
  if (contentType) {
    forwardHeaders.set("content-type", contentType);
  }
  const accept = req.headers.get("accept");
  forwardHeaders.set("accept", accept ?? "application/json");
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

    const responseHeaders = new Headers();
    upstream.headers.forEach((value, key) => {
      if (!HOP_BY_HOP_HEADERS.has(key.toLowerCase())) {
        responseHeaders.set(key, value);
      }
    });

    if (upstream.status === 204) {
      return new NextResponse(null, { status: 204, headers: responseHeaders });
    }

    const payload = await upstream.arrayBuffer();
    return new NextResponse(payload, {
      status: upstream.status,
      headers: responseHeaders,
    });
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
