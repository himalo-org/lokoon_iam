/** Same-origin check for state-changing BFF requests (sibling subdomains are "same-site" for SameSite=lax). */
export function isSameOriginMutation(method: string, originHeader: string | null, appUrl: string): boolean {
  if (["GET", "HEAD", "OPTIONS"].includes(method.toUpperCase())) return true;
  if (!originHeader) return false;
  try {
    return new URL(originHeader).origin === new URL(appUrl).origin;
  } catch {
    return false;
  }
}

/** Re-encode decoded catch-all segments; null if any would escape the upstream prefix. */
export function safeSubPath(segments: string[]): string | null {
  for (const s of segments) {
    if (s === "" || s === "." || s === ".." || s.includes("/") || s.includes("\\")) return null;
  }
  return segments.map(encodeURIComponent).join("/");
}
