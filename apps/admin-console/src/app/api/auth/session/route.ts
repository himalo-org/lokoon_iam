import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { createServerBffAuth, toSanitizedSessionView } from "@/lib/server/bff-auth";

export async function GET() {
  const cookieStore = await cookies();
  const { client, storage, config } = createServerBffAuth(cookieStore);

  let session = client.getSession();
  let refreshed = false;

  if (session && !client.isAuthenticated()) {
    try {
      session = await client.silentRefresh();
      refreshed = true;
    } catch {
      session = null;
      refreshed = true;
    }
  }

  const res = NextResponse.json(toSanitizedSessionView(session, config));
  if (refreshed) {
    storage.flushToResponse(res);
  }
  return res;
}
