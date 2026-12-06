import { AuthSdkError } from "./types.js";

function getCrypto(): Crypto {
  if (typeof globalThis.crypto !== "undefined" && globalThis.crypto.subtle) {
    return globalThis.crypto;
  }
  throw new AuthSdkError("crypto_unavailable", "Web Crypto API (crypto.subtle) is unavailable");
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((input.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Generate an RFC 7636 PKCE code_verifier (43-128 URL-safe chars). */
export function generateCodeVerifier(byteLength = 64): string {
  if (byteLength < 32 || byteLength > 96) {
    throw new AuthSdkError("invalid_pkce_length", "PKCE byteLength must be between 32 and 96");
  }
  const cryptoApi = getCrypto();
  const bytes = new Uint8Array(byteLength);
  cryptoApi.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

/** Compute the S256 PKCE code_challenge from a code_verifier. */
export async function generateCodeChallenge(codeVerifier: string): Promise<string> {
  const cryptoApi = getCrypto();
  const encoder = new TextEncoder();
  const digest = await cryptoApi.subtle.digest("SHA-256", encoder.encode(codeVerifier));
  return base64UrlEncode(new Uint8Array(digest));
}

export function generateRandomToken(byteLength = 32): string {
  const cryptoApi = getCrypto();
  const bytes = new Uint8Array(byteLength);
  cryptoApi.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export function generateCorrelationId(): string {
  const cryptoApi = getCrypto();
  if (typeof cryptoApi.randomUUID === "function") {
    return cryptoApi.randomUUID();
  }
  return generateRandomToken(16);
}
