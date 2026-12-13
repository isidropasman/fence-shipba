import type { FetchLike } from "../src/datadog-http";

export const API_KEY = "0123456789abcdef0123456789abcdef";
export const APP_KEY = "fedcba9876543210fedcba9876543210fedcba98";

export const T0 = Date.UTC(2026, 10, 1, 12, 0, 0);
export const WINDOW_MS = 5 * 60 * 1000;
export const CHROME =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export interface RecordedCall {
  url: string;
  headers: Record<string, string>;
  body: unknown;
  redirect: string;
}

export type Reply = (call: RecordedCall, signal: AbortSignal) => Response | Promise<Response>;

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

/** Replies are consumed in order; the last one repeats. */
export function fakeFetch(replies: Reply[]): { fetch: FetchLike; calls: RecordedCall[] } {
  const calls: RecordedCall[] = [];
  const fetch: FetchLike = async (url, init) => {
    const call: RecordedCall = {
      url,
      headers: init.headers,
      body: JSON.parse(init.body) as unknown,
      redirect: init.redirect,
    };
    calls.push(call);
    const reply = replies[Math.min(calls.length - 1, replies.length - 1)];
    if (reply === undefined) throw new Error("no reply configured");
    return reply(call, init.signal);
  };
  return { fetch, calls };
}

export function hang(_call: RecordedCall, signal: AbortSignal): Promise<Response> {
  return new Promise((_resolve, reject) => {
    signal.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
  });
}

export interface EventFields {
  timestamp: number;
  ip: string;
  method?: string;
  path?: string;
  status?: number;
  userAgent?: string;
}

let sequence = 0;
export function datadogEvent(fields: EventFields): unknown {
  sequence += 1;
  return {
    id: `evt-${sequence}`,
    type: "log",
    attributes: {
      timestamp: new Date(fields.timestamp).toISOString(),
      service: "web",
      host: "i-0123",
      status: "info",
      message: "request",
      tags: ["env:test"],
      attributes: {
        http: {
          method: fields.method ?? "GET",
          url_details: { path: fields.path ?? "/" },
          status_code: fields.status ?? 200,
          useragent: fields.userAgent ?? CHROME,
        },
        network: { client: { ip: fields.ip } },
      },
    },
  };
}

export function page(events: unknown[], after?: string): Response {
  return json({
    data: events,
    meta: { elapsed: 12, request_id: "req", status: "done", page: after === undefined ? {} : { after } },
    links: after === undefined ? {} : { next: "https://api.datadoghq.com/api/v2/logs/events?page[cursor]=x" },
  });
}
