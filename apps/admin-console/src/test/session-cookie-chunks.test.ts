import { NextResponse } from "next/server";
import { describe, expect, it } from "vitest";
import { readChunkedCookie, writeChunkedCookie } from "@/lib/server/bff-auth";

describe("chunked session cookie", () => {
  it("splits values over 4 KB and reassembles them", () => {
    const value = "x".repeat(8000);
    const res = NextResponse.json({});
    writeChunkedCookie(res, "s", value);
    const set = res.cookies.getAll().filter((c) => c.value);
    expect(set.every((c) => c.value.length < 4000)).toBe(true);
    const store = { get: (n: string) => res.cookies.get(n) } as never;
    expect(readChunkedCookie(store, "s")).toBe(value);
  });
});
