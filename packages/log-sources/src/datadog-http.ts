import { z } from "zod";
import type { Result } from "./result";

export type FetchLike = (
  url: string,
  init: {
    method: "POST";
    headers: Record<string, string>;
    body: string;
    signal: AbortSignal;
    redirect: "error";
  },
) => Promise<Response>;

export const defaultFetch: FetchLike = (url, init) => fetch(url, init);
export const defaultSleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

const HEADER_SAFE = /^[\x21-\x7e]{1,256}$/;

export function isHeaderSafe(value: string): boolean {
  return HEADER_SAFE.test(value);
}

export type DatadogError =
  | { code: "invalid_site" }
  | { code: "invalid_config"; detail: string }
  | { code: "http"; status: number; detail: string }
  | { code: "rate_limited"; retryAfterMs: number | null; attempts: number }
  | { code: "timeout"; timeoutMs: number }
  | { code: "network"; detail: string }
  | { code: "response_too_large"; limit: number }
  | { code: "invalid_response"; detail: string };

export interface DatadogHttpResponse {
  status: number;
  headers: Headers;
  text: string;
}

export interface DatadogPostInput {
  fetch: FetchLike;
  url: string;
  headers: Record<string, string>;
  body: string;
  timeoutMs: number;
  maxResponseBytes: number;
  /** Removed from every error detail before it leaves this module. */
  secrets: readonly string[];
}

const MAX_DETAIL_LENGTH = 300;

export function redact(text: string, secrets: readonly string[]): string {
  let out = text;
  for (const secret of secrets) {
    if (secret.length > 0) out = out.split(secret).join("[redacted]");
  }
  return out.slice(0, MAX_DETAIL_LENGTH);
}

async function readCapped(response: Response, limit: number): Promise<Result<string, "too_large">> {
  if (response.body === null) return { ok: true, value: "" };
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel();
      return { ok: false, error: "too_large" };
    }
    chunks.push(value);
  }
  return { ok: true, value: Buffer.concat(chunks).toString("utf8") };
}

export async function datadogPost(
  input: DatadogPostInput,
): Promise<Result<DatadogHttpResponse, DatadogError>> {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, input.timeoutMs);
  try {
    const response = await input.fetch(input.url, {
      method: "POST",
      headers: input.headers,
      body: input.body,
      signal: controller.signal,
      // The keys travel in custom headers, which fetch would forward to whatever host a redirect names.
      redirect: "error",
    });
    const body = await readCapped(response, input.maxResponseBytes);
    if (!body.ok) return { ok: false, error: { code: "response_too_large", limit: input.maxResponseBytes } };
    return { ok: true, value: { status: response.status, headers: response.headers, text: body.value } };
  } catch (cause) {
    if (timedOut) return { ok: false, error: { code: "timeout", timeoutMs: input.timeoutMs } };
    const message = cause instanceof Error ? cause.message : "request failed";
    return { ok: false, error: { code: "network", detail: redact(message, input.secrets) } };
  } finally {
    clearTimeout(timer);
  }
}

const errorBodySchema = z.object({
  errors: z
    .array(
      z.union([
        z.string(),
        z.object({ title: z.string().optional(), detail: z.string().optional() }).passthrough(),
      ]),
    )
    .max(50),
});

/** Datadog answers errors as `{"errors": ["text"]}` or `{"errors": [{"title", "detail"}]}` depending on the endpoint. */
export function describeErrorBody(text: string, secrets: readonly string[]): string {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    return "";
  }
  const parsed = errorBodySchema.safeParse(json);
  if (!parsed.success) return "";
  const parts = parsed.data.errors.map((error) =>
    typeof error === "string" ? error : [error.title, error.detail].filter(Boolean).join(": "),
  );
  return redact(parts.filter((part) => part.length > 0).join("; "), secrets);
}

export function httpError(response: DatadogHttpResponse, secrets: readonly string[]): DatadogError {
  return { code: "http", status: response.status, detail: describeErrorBody(response.text, secrets) };
}

const HEADER_SECONDS = /^\d{1,7}(\.\d{1,3})?$/;

/** `X-RateLimit-Reset` is "time in seconds until next reset"; `Retry-After` is honoured when present. */
export function rateLimitResetMs(headers: Headers): number | null {
  for (const name of ["x-ratelimit-reset", "retry-after"]) {
    const value = headers.get(name)?.trim();
    if (value !== undefined && HEADER_SECONDS.test(value)) return Math.ceil(Number(value) * 1000);
  }
  return null;
}
