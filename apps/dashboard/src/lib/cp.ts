import { ApiErrorSchema, type Page, type Result, err, ok } from "@immune/shared-types";
import { z } from "zod";
import { getEnv } from "./env";

export type ApiFailure =
  | { kind: "not-configured"; message: string }
  | { kind: "unreachable"; message: string }
  | { kind: "http"; status: number; code: string; message: string; requestId?: string; details?: unknown }
  | { kind: "invalid-response"; message: string };

export type ApiResult<T> = Result<T, ApiFailure>;

const PageEnvelope = z.object({ items: z.array(z.unknown()), nextCursor: z.string().nullable().optional() });

export function describeFailure(failure: ApiFailure): string {
  if (failure.kind === "http") return `${failure.status} ${failure.code}: ${failure.message}`;
  return failure.message;
}

export async function cpRequest(pathAndQuery: string, init?: RequestInit): Promise<ApiResult<Response>> {
  const env = getEnv();
  if (!env.userToken) {
    return err({
      kind: "not-configured",
      message: "IMMUNE_USER_TOKEN not found. Run `pnpm seed` to create .env.generated at the repo root, then reload.",
    });
  }
  const headers = new Headers(init?.headers);
  headers.set("authorization", `Bearer ${env.userToken}`);
  try {
    const res = await fetch(`${env.controlPlaneUrl}${pathAndQuery}`, { ...init, headers, cache: "no-store" });
    return ok(res);
  } catch (cause) {
    const reason = cause instanceof Error ? cause.message : "network error";
    return err({ kind: "unreachable", message: `Control plane unreachable at ${env.controlPlaneUrl} (${reason}).` });
  }
}

async function toFailure(res: Response): Promise<ApiFailure> {
  const text = await res.text().catch(() => "");
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = null;
  }
  const envelope = ApiErrorSchema.safeParse(parsed);
  if (envelope.success) {
    const e = envelope.data.error;
    return { kind: "http", status: res.status, code: e.code, message: e.message, requestId: e.requestId, details: e.details };
  }
  return { kind: "http", status: res.status, code: "unknown", message: text.slice(0, 200) || res.statusText };
}

export async function cpJson<T>(pathAndQuery: string, init?: { method?: string; body?: unknown }): Promise<ApiResult<T>> {
  const hasBody = init?.body !== undefined;
  const res = await cpRequest(pathAndQuery, {
    method: init?.method ?? "GET",
    headers: hasBody ? { "content-type": "application/json" } : undefined,
    body: hasBody ? JSON.stringify(init?.body) : undefined,
  });
  if (!res.ok) return res;
  if (!res.value.ok) return err(await toFailure(res.value));
  if (res.value.status === 204) return ok(undefined as T);
  try {
    const body: unknown = await res.value.json();
    if (typeof body !== "object" || body === null) {
      return err({ kind: "invalid-response", message: `Expected a JSON object from ${pathAndQuery}.` });
    }
    return ok(body as T);
  } catch {
    return err({ kind: "invalid-response", message: `Control plane returned non-JSON for ${pathAndQuery}.` });
  }
}

export async function cpGet<T>(path: string, query?: Record<string, string | number | null | undefined>): Promise<ApiResult<T>> {
  return cpJson<T>(withQuery(path, query));
}

export async function cpList<T>(path: string, query?: Record<string, string | number | null | undefined>): Promise<ApiResult<T[]>> {
  const res = await cpJson<Page<T>>(withQuery(path, { limit: 200, ...query }));
  if (!res.ok) return res;
  const envelope = PageEnvelope.safeParse(res.value);
  if (!envelope.success) return err({ kind: "invalid-response", message: `Expected Page<T> from ${path}.` });
  return ok(envelope.data.items as T[]);
}

export function withQuery(path: string, query?: Record<string, string | number | null | undefined>): string {
  if (!query) return path;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== null && value !== undefined && value !== "") params.set(key, String(value));
  }
  const qs = params.toString();
  return qs ? `${path}?${qs}` : path;
}

export function items<T>(res: ApiResult<T[]>): T[] {
  return res.ok ? res.value : [];
}

export function firstFailure(...results: ApiResult<unknown>[]): ApiFailure | null {
  for (const r of results) if (!r.ok) return r.error;
  return null;
}
