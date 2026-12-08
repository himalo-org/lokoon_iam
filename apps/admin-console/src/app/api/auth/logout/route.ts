import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { createServerBffAuth } from "@/lib/server/bff-auth";

/** Ends the auth-service session and clears the BFF cookie. No redirect. */
export async function POST() {
  const cookieStore = await cookies();
  const { client, storage } = createServerBffAuth(cookieStore);
  await client.logout();
  const res = NextResponse.json({ ok: true });
  storage.flushToResponse(res);
  return res;
}
