import { type CodeInventoryPublish, codeInventoryPath } from "./contract";
import type { Result } from "./result";

export type PublishInput = {
  controlPlaneUrl: string;
  applicationId: string;
  apiKey: string;
  body: CodeInventoryPublish;
  timeoutMs?: number;
  /** Extra attempts after the first one, only for network errors, timeouts, 429 and 5xx. */
  retries?: number;
  fetchImpl?: typeof fetch;
  backoffMs?: number;
};

export type PublishError = {
  kind: "invalid-url" | "insecure-url" | "http" | "network" | "timeout";
  status?: number;
  message: string;
};

export const DEFAULT_PUBLISH_TIMEOUT_MS = 10_000;
export const DEFAULT_PUBLISH_RETRIES = 2;
const MAX_RETRIES = 5;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function isTimeout(error: unknown): boolean {
  return error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError");
}

export async function publishInventory(input: PublishInput): Promise<Result<{ status: number; attempts: number }, PublishError>> {
  let url: URL;
  try {
    const base = new URL(input.controlPlaneUrl);
    url = new URL(`${base.pathname.replace(/\/+$/, "")}${codeInventoryPath(input.applicationId)}`, base.origin);
  } catch {
    return { ok: false, error: { kind: "invalid-url", message: "control plane URL is not a valid URL" } };
  }
  const isLoopback = LOOPBACK_HOSTS.has(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopback)) {
    return {
      ok: false,
      error: { kind: "insecure-url", message: "control plane URL must be https (http is accepted only for localhost)" },
    };
  }

  const send = input.fetchImpl ?? fetch;
  const retries = Math.min(Math.max(input.retries ?? DEFAULT_PUBLISH_RETRIES, 0), MAX_RETRIES);
  const payload = JSON.stringify(input.body);
  let last: PublishError = { kind: "network", message: "request was not sent" };

  for (let attempt = 1; attempt <= retries + 1; attempt++) {
    if (attempt > 1) await new Promise((resolve) => setTimeout(resolve, (input.backoffMs ?? 500) * 2 ** (attempt - 2)));
    try {
      const response = await send(url, {
        method: "POST",
        headers: { authorization: `Bearer ${input.apiKey}`, "content-type": "application/json" },
        body: payload,
        // A redirect could carry the bearer token to another origin.
        redirect: "error",
        signal: AbortSignal.timeout(input.timeoutMs ?? DEFAULT_PUBLISH_TIMEOUT_MS),
      });
      if (response.ok) return { ok: true, value: { status: response.status, attempts: attempt } };
      last = { kind: "http", status: response.status, message: `control plane answered ${response.status}` };
      if (response.status !== 429 && response.status < 500) return { ok: false, error: last };
    } catch (error) {
      last = isTimeout(error)
        ? { kind: "timeout", message: "control plane did not answer in time" }
        : { kind: "network", message: "control plane could not be reached" };
    }
  }
  return { ok: false, error: last };
}
