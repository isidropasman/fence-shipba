import type { NextRequest } from "next/server";
import { cpRequest, withQuery } from "@/lib/cp";

export async function GET(req: NextRequest): Promise<Response> {
  const applicationId = req.nextUrl.searchParams.get("applicationId");
  const res = await cpRequest(withQuery("/v1/events/stream", { applicationId }), {
    headers: { accept: "text/event-stream" },
    signal: req.signal,
  });
  if (!res.ok) return Response.json({ error: { code: res.error.kind, message: res.error.message } }, { status: 502 });
  if (!res.value.ok || !res.value.body) {
    return Response.json({ error: { code: "stream_unavailable", message: `Control plane answered ${res.value.status}.` } }, { status: 502 });
  }
  return new Response(res.value.body, {
    headers: { "content-type": "text/event-stream", "cache-control": "no-cache, no-transform", connection: "keep-alive", "x-accel-buffering": "no" },
  });
}
