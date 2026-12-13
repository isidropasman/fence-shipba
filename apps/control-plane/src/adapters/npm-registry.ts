import { type Result, err, ok } from "@immune/shared-types";
import { z } from "zod";

export interface NpmVersion {
  name: string;
  version: string;
  tarball: string;
  integrity: string;
  dependencies: Record<string, string>;
  peerDependencies: Record<string, string>;
  optionalDependencies: Record<string, string>;
  engines: Record<string, string> | null;
  license: string | null;
}

export interface NpmRegistryError {
  code: "not-found" | "unavailable" | "invalid-response";
  message: string;
}

export interface FetchNpmVersionOptions {
  name: string;
  version: string;
  fetch?: typeof fetch;
  registryUrl?: string;
  timeoutMs?: number;
}

const DEFAULT_REGISTRY_URL = "https://registry.npmjs.org";
const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_NAME_LENGTH = 214;

// Upper case is accepted because names published before npm required lower case still resolve.
const NAME_PATTERN = /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[A-Za-z0-9][A-Za-z0-9._~-]*$/;
const VERSION_PATTERN = /^\d{1,9}\.\d{1,9}\.\d{1,9}(?:-[0-9A-Za-z.-]{1,64})?(?:\+[0-9A-Za-z.-]{1,64})?$/;

const Ranges = z.record(z.string()).optional();
const VersionSchema = z.object({
  name: z.string(),
  version: z.string(),
  dist: z.object({
    tarball: z.string().regex(/^https?:\/\/\S+$/),
    integrity: z.string().regex(/^sha(?:1|256|384|512)-[A-Za-z0-9+/]+={0,2}$/),
  }),
  dependencies: Ranges,
  peerDependencies: Ranges,
  optionalDependencies: Ranges,
  engines: z.unknown().optional(),
  license: z.unknown().optional(),
});

function enginesOf(value: unknown): Record<string, string> | null {
  const parsed = z.record(z.string()).safeParse(value);
  return parsed.success ? parsed.data : null;
}

function licenseOf(value: unknown): string | null {
  if (typeof value === "string") return value;
  // Packages published before SPDX expressions carry `{ type, url }`.
  const legacy = z.object({ type: z.string() }).safeParse(value);
  return legacy.success ? legacy.data.type : null;
}

export async function fetchNpmVersion(options: FetchNpmVersionOptions): Promise<Result<NpmVersion, NpmRegistryError>> {
  const { name, version } = options;
  if (name.length > MAX_NAME_LENGTH || !NAME_PATTERN.test(name)) {
    return err({ code: "not-found", message: "not a valid npm package name" });
  }
  if (!VERSION_PATTERN.test(version)) return err({ code: "not-found", message: "not a valid exact version" });

  const fetchImpl = options.fetch ?? fetch;
  const registryUrl = (options.registryUrl ?? DEFAULT_REGISTRY_URL).replace(/\/+$/, "");
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const url = `${registryUrl}/${name.replace("/", "%2f")}/${encodeURIComponent(version)}`;

  let status: number;
  let text: string;
  try {
    const response = await fetchImpl(url, {
      headers: { accept: "application/json", "user-agent": "immune-control-plane" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    status = response.status;
    text = await response.text();
  } catch (cause) {
    const timedOut = cause instanceof Error && (cause.name === "TimeoutError" || cause.name === "AbortError");
    return err({
      code: "unavailable",
      message: timedOut ? `registry did not answer within ${timeoutMs} ms` : "registry could not be reached",
    });
  }
  if (status === 404) return err({ code: "not-found", message: `${name}@${version} is not in the registry` });
  if (status < 200 || status >= 300) return err({ code: "unavailable", message: `registry answered ${status}` });

  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return err({ code: "invalid-response", message: "registry answer is not JSON" });
  }
  const parsed = VersionSchema.safeParse(body);
  if (!parsed.success) {
    const field = parsed.error.issues[0]?.path.join(".") || "body";
    return err({ code: "invalid-response", message: `registry answer has an unexpected ${field}` });
  }
  const data = parsed.data;
  if (data.name !== name || data.version !== version) {
    return err({ code: "invalid-response", message: "registry answered for a different package or version" });
  }
  return ok({
    name: data.name,
    version: data.version,
    tarball: data.dist.tarball,
    integrity: data.dist.integrity,
    dependencies: data.dependencies ?? {},
    peerDependencies: data.peerDependencies ?? {},
    optionalDependencies: data.optionalDependencies ?? {},
    engines: enginesOf(data.engines),
    license: licenseOf(data.license),
  });
}
