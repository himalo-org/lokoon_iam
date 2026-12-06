import { LokoonAuthClient } from "./client.js";
import { generateCorrelationId } from "./pkce.js";
import { AuthSdkError } from "./types.js";

export interface AuthenticatedFetchOptions {
  fetchFn?: typeof fetch;
  correlationIdHeader?: string;
  retryOn401?: boolean;
}

export class ApiError extends AuthSdkError {
  readonly responseBody: unknown;

  constructor(status: number, message: string, responseBody?: unknown, code = "api_error") {
    super(code, message, status);
    this.name = "ApiError";
    this.responseBody = responseBody;
  }
}

export function createAuthenticatedFetch(
  client: LokoonAuthClient,
  options: AuthenticatedFetchOptions = {}
): typeof fetch {
  const baseFetch = options.fetchFn ?? globalThis.fetch.bind(globalThis);
  const correlationHeader = options.correlationIdHeader ?? "X-Correlation-ID";
  const retryOn401 = options.retryOn401 ?? true;

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const token = await client.getValidAccessToken();
    const headers = new Headers(init?.headers);
    headers.set("Authorization", `Bearer ${token}`);
    if (!headers.has(correlationHeader)) {
      headers.set(correlationHeader, generateCorrelationId());
    }

    const firstResponse = await baseFetch(input, { ...init, headers });
    if (firstResponse.status !== 401 || !retryOn401) {
      return firstResponse;
    }

    // Attempt silent refresh once on 401 and replay request
    const session = client.getSession();
    if (!session?.refreshToken) {
      return firstResponse;
    }

    try {
      const refreshed = await client.silentRefresh();
      const retryHeaders = new Headers(init?.headers);
      retryHeaders.set("Authorization", `Bearer ${refreshed.accessToken}`);
      retryHeaders.set(correlationHeader, headers.get(correlationHeader) ?? generateCorrelationId());
      return await baseFetch(input, { ...init, headers: retryHeaders });
    } catch {
      return firstResponse;
    }
  };
}

export class LokoonApiClient {
  private readonly baseUrl: string;
  private readonly authedFetch: typeof fetch;

  constructor(
    baseUrl: string,
    authClient: LokoonAuthClient,
    options?: AuthenticatedFetchOptions
  ) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.authedFetch = createAuthenticatedFetch(authClient, options);
  }

  async request<T>(path: string, init?: RequestInit): Promise<T> {
    const url = path.startsWith("http") ? path : `${this.baseUrl}${path.startsWith("/") ? "" : "/"}${path}`;
    const headers = new Headers(init?.headers);
    if (init?.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (!headers.has("Accept")) {
      headers.set("Accept", "application/json");
    }

    const res = await this.authedFetch(url, { ...init, headers });
    const contentType = res.headers.get("content-type") ?? "";
    const parsedBody = contentType.includes("application/json")
      ? await res.json().catch(() => null)
      : await res.text().catch(() => null);

    if (!res.ok) {
      const msg =
        parsedBody && typeof parsedBody === "object" && "message" in parsedBody
          ? String((parsedBody as { message: unknown }).message)
          : `HTTP ${res.status}`;
      const code =
        parsedBody && typeof parsedBody === "object" && "error" in parsedBody
          ? String((parsedBody as { error: unknown }).error)
          : res.status === 401
            ? "unauthorized"
            : res.status === 403
              ? "forbidden"
              : "api_error";
      throw new ApiError(res.status, msg, parsedBody, code);
    }

    return parsedBody as T;
  }

  get<T>(path: string, init?: RequestInit): Promise<T> {
    return this.request<T>(path, { ...init, method: "GET" });
  }

  post<T>(path: string, body?: unknown, init?: RequestInit): Promise<T> {
    return this.request<T>(path, {
      ...init,
      method: "POST",
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  }

  put<T>(path: string, body?: unknown, init?: RequestInit): Promise<T> {
    return this.request<T>(path, {
      ...init,
      method: "PUT",
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  }

  patch<T>(path: string, body?: unknown, init?: RequestInit): Promise<T> {
    return this.request<T>(path, {
      ...init,
      method: "PATCH",
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  }

  delete<T>(path: string, init?: RequestInit): Promise<T> {
    return this.request<T>(path, { ...init, method: "DELETE" });
  }
}
