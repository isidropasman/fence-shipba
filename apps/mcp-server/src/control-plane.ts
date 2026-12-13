import { ApiErrorSchema, type Result, TOKEN_SCOPES, type TokenScope, err, ok } from "@immune/shared-types";
import { z } from "zod";

export type ControlPlaneError =
  | { code: "unauthorized"; message: string }
  | { code: "forbidden"; message: string; apiCode: string }
  | { code: "not_found"; message: string }
  | { code: "rejected"; status: number; apiCode: string; message: string; details?: unknown }
  | { code: "unavailable"; message: string };

const MeSchema = z.object({
  kind: z.enum(["user", "mcp"]),
  tenantId: z.string(),
  scopes: z.array(z.string()),
  applicationIds: z.array(z.string()).nullable(),
});
export interface Caller {
  kind: "user" | "mcp";
  tenantId: string;
  scopes: TokenScope[];
  applicationIds: string[] | null;
}

export interface ControlPlaneOptions {
  baseUrl: string;
  /** The caller's own MCP token. The only credential this process ever uses. */
  token: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

type Query = Record<string, string | number | undefined>;

export class ControlPlaneClient {
  private readonly fetchImpl: typeof fetch;
  private caller: Caller | null = null;

  constructor(private readonly options: ControlPlaneOptions) {
    this.fetchImpl = options.fetch ?? fetch;
  }

  get(path: string, query: Query = {}): Promise<Result<unknown, ControlPlaneError>> {
    return this.request("GET", path, query, undefined);
  }

  post(path: string, body: unknown): Promise<Result<unknown, ControlPlaneError>> {
    return this.request("POST", path, {}, body);
  }

  /** Identity and scopes as the control plane sees them for this token. Cached for the life of this client. */
  async whoami(): Promise<Result<Caller, ControlPlaneError>> {
    if (this.caller) return ok(this.caller);
    const res = await this.get("/v1/me");
    if (!res.ok) return res;
    const parsed = MeSchema.safeParse(res.value);
    if (!parsed.success) return err({ code: "unavailable", message: "control plane returned an unexpected identity document" });
    const known = new Set<string>(TOKEN_SCOPES);
    this.caller = { ...parsed.data, scopes: parsed.data.scopes.filter((s): s is TokenScope => known.has(s)) };
    return ok(this.caller);
  }

  private async request(method: "GET" | "POST", path: string, query: Query, body: unknown): Promise<Result<unknown, ControlPlaneError>> {
    const url = new URL(path, this.options.baseUrl);
    for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
    let response: Response;
    let payload: unknown = null;
    try {
      response = await this.fetchImpl(url, {
        method,
        headers: { authorization: `Bearer ${this.options.token}`, accept: "application/json", ...(body !== undefined ? { "content-type": "application/json" } : {}) },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        signal: AbortSignal.timeout(this.options.timeoutMs ?? 15_000),
      });
      const text = await response.text();
      payload = text.length > 0 ? JSON.parse(text) : null;
    } catch (cause) {
      return err({ code: "unavailable", message: `control plane unreachable or returned a non-JSON response (${cause instanceof Error ? cause.name : "error"})` });
    }
    if (response.ok) return ok(payload);
    const api = ApiErrorSchema.safeParse(payload);
    const apiCode = api.success ? api.data.error.code : "unknown";
    const message = api.success ? api.data.error.message : `HTTP ${response.status}`;
    if (response.status === 401) return err({ code: "unauthorized", message });
    if (response.status === 403) return err({ code: "forbidden", message, apiCode });
    if (response.status === 404) return err({ code: "not_found", message });
    if (response.status >= 500 || response.status === 429) return err({ code: "unavailable", message });
    return err({ code: "rejected", status: response.status, apiCode, message, details: api.success ? api.data.error.details : undefined });
  }
}
