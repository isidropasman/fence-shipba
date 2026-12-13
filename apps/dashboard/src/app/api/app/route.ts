import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { APP_COOKIE } from "@/lib/app-context";

export async function GET(req: NextRequest): Promise<Response> {
  const id = req.nextUrl.searchParams.get("id") ?? "";
  const back = req.nextUrl.searchParams.get("back") ?? "/";
  const res = NextResponse.redirect(sameOriginTarget(back, req.url));
  if (/^[a-zA-Z0-9_.:-]{1,128}$/.test(id)) res.cookies.set(APP_COOKIE, id, { httpOnly: true, sameSite: "lax", path: "/" });
  return res;
}

/** Prefix checks miss `/\\host` and control characters, which browsers normalize into another origin. */
function sameOriginTarget(back: string, base: string): URL {
  const fallback = new URL("/", base);
  // biome-ignore lint/suspicious/noControlCharactersInRegex: browsers strip control characters from URLs, so they can hide a cross-origin target
  if (/[\\\u0000-\u001f]/.test(back)) return fallback;
  const target = new URL(back, base);
  return target.origin === fallback.origin ? target : fallback;
}
