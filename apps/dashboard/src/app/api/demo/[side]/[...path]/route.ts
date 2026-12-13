import type { NextRequest } from "next/server";
import { getEnv } from "@/lib/env";

// Same-origin relay to the control ports of the two local demo instances (scenario drivers and status).
async function relay(req: NextRequest, ctx: { params: Promise<{ side: string; path: string[] }> }): Promise<Response> {
  const { side, path } = await ctx.params;
  const env = getEnv();
  const base = side === "unprotected" ? env.demoUnprotectedControlUrl : side === "protected" ? env.demoProtectedControlUrl : null;
  if (!base || path[0] !== "__demo") return Response.json({ error: { code: "not_found", message: "Only /__demo routes of a known demo instance are relayed." } }, { status: 404 });
  const headers = new Headers();
  const contentType = req.headers.get("content-type");
  if (contentType) headers.set("content-type", contentType);
  const body = req.method === "GET" || req.method === "HEAD" ? undefined : await req.arrayBuffer();
  const started = Date.now();
  try {
    const res = await fetch(`${base}/${path.map(encodeURIComponent).join("/")}${req.nextUrl.search}`, {
      method: req.method,
      headers,
      body: body && body.byteLength > 0 ? body : undefined,
      cache: "no-store",
      signal: AbortSignal.timeout(120_000),
    });
    const out = new Headers({ "content-type": res.headers.get("content-type") ?? "text/plain", "x-demo-duration-ms": String(Date.now() - started) });
    const retry = res.headers.get("retry-after");
    if (retry) out.set("retry-after", retry);
    return new Response(res.status === 204 ? null : await res.arrayBuffer(), { status: res.status, headers: out });
  } catch (cause) {
    const reason = cause instanceof Error ? cause.message : "network error";
    return Response.json({ error: { code: "demo_app_unreachable", message: `${base} is not reachable (${reason}).` } }, { status: 502 });
  }
}

export { relay as GET, relay as POST };
