import { ApiErrorSchema, type Result, err, ok } from "@fence/shared-types";

function describe(status: number, body: unknown): string {
  const parsed = ApiErrorSchema.safeParse(body);
  if (!parsed.success) return `Request failed with HTTP ${status}.`;
  const { code, message, details } = parsed.data.error;
  const missing =
    typeof details === "object" && details !== null && "missing" in details && Array.isArray(details.missing)
      ? ` Missing: ${details.missing.join(", ")}.`
      : "";
  const fields = Array.isArray(details)
    ? details.flatMap((d: unknown) => (typeof d === "object" && d !== null && "message" in d && typeof d.message === "string" ? [`${"path" in d && d.path ? `${String(d.path)}: ` : ""}${d.message}`] : []))
    : [];
  return `${code}: ${message}${missing}${fields.length > 0 ? ` (${fields.join("; ")})` : ""}`;
}

export async function callControlPlane<T>(path: string, init?: { method?: string; body?: unknown; form?: FormData }): Promise<Result<T, string>> {
  try {
    const res = await fetch(`/api/cp${path}`, {
      method: init?.method ?? "GET",
      headers: init?.form || init?.body === undefined ? undefined : { "content-type": "application/json" },
      body: init?.form ?? (init?.body === undefined ? undefined : JSON.stringify(init.body)),
    });
    if (res.status === 204) return ok(undefined as T);
    const body: unknown = await res.json().catch(() => null);
    if (!res.ok) return err(describe(res.status, body));
    return ok(body as T);
  } catch (cause) {
    return err(cause instanceof Error ? cause.message : "Network error.");
  }
}
