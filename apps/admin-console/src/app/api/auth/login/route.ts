import { cookies } from "next/headers";
import { NextRequest, NextResponse } from "next/server";
import { createServerBffAuth } from "@/lib/server/bff-auth";

export async function GET(req: NextRequest) {
  const cookieStore = await cookies();
  const { client, storage, config } = createServerBffAuth(cookieStore);

  const rawReturnTo = req.nextUrl.searchParams.get("returnTo") ?? "/";
  const returnTo = rawReturnTo.startsWith("/") && !rawReturnTo.startsWith("//") ? rawReturnTo : "/";
  const stepUp = req.nextUrl.searchParams.get("stepUp") === "true";

  const { url } = await client.buildLoginUrl({
    returnTo,
    prompt: stepUp ? "login" : undefined,
    acrValues: stepUp ? "urn:keycloak:acr:mfa" : undefined,
  });

  // Replace public host if appUrl is configured consistently
  void config;
  const res = NextResponse.redirect(url);
  storage.flushToResponse(res);
  return res;
}
