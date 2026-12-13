import type { NextRequest } from "next/server";
import { cpRequest } from "@/lib/cp";

// The browser never holds the user token: this handler attaches it server-side.
// Mutations must come from this origin, since the dashboard itself has no session auth in local mode.
function sameOrigin(req: NextRequest): boolean {
  const site = req.headers.get("sec-fetch-site");
  if (site) return site === "same-origin";
  const origin = req.headers.get("origin");
  return origin !== null && new URL(origin).host === req.headers.get("host");
}

async function forward(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }): Promise<Response> {
  const { path } = await ctx.params;
  if (path[0] !== "v1" || path.some((p) => p === ".." || p === ".")) {
    return Response.json({ error: { code: "not_found", message: "Only /v1 routes are proxied." } }, { status: 404 });
  }
  if (req.method !== "GET" && !sameOrigin(req)) {
    return Response.json({ error: { code: "forbidden", message: "Cross-origin request refused." } }, { status: 403 });
  }
  const headers = new Headers();
  const contentType = req.headers.get("content-type");
  if (contentType) headers.set("content-type", contentType);
  const idempotency = req.headers.get("idempotency-key");
  if (idempotency) headers.set("idempotency-key", idempotency);
  const body = req.method === "GET" ? undefined : await req.arrayBuffer();
  const res = await cpRequest(`/${path.map(encodeURIComponent).join("/")}${req.nextUrl.search}`, {
    method: req.method,
    headers,
    body: body && body.byteLength > 0 ? body : undefined,
  });
  if (!res.ok) {
    return Response.json({ error: { code: res.error.kind, message: res.error.message } }, { status: 502 });
  }
  if (res.value.status === 204) return new Response(null, { status: 204 });
  return new Response(await res.value.arrayBuffer(), {
    status: res.value.status,
    headers: { "content-type": res.value.headers.get("content-type") ?? "application/json" },
  });
}

export { forward as GET, forward as POST, forward as PUT, forward as PATCH, forward as DELETE };
