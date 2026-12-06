import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { createServerBffAuth } from "@/lib/server/bff-auth";

export async function POST() {
  const cookieStore = await cookies();
  const { client, storage } = createServerBffAuth(cookieStore);
  const logoutUrl = await client.logout();
  const res = NextResponse.json({ logoutUrl });
  storage.flushToResponse(res);
  return res;
}

export async function GET() {
  const cookieStore = await cookies();
  const { client, storage } = createServerBffAuth(cookieStore);
  const logoutUrl = await client.logout();
  const res = NextResponse.redirect(logoutUrl);
  storage.flushToResponse(res);
  return res;
}
