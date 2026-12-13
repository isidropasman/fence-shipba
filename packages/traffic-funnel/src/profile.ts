import { z } from "zod";
import { type FunnelRequest, mediaType, splitTarget } from "./request";
import type { Result } from "./result";

export interface ProfileEndpoint {
  /** Uppercase. */
  method: string;
  /** As produced by `normalizeRoute`. */
  route: string;
  /** Request media types seen for this endpoint. Absent: not known, so content type is never judged. */
  contentTypes?: string[];
  /** Largest request body seen, in bytes. Absent: not known, so body size is never judged. */
  maxBodySize?: number;
}

export interface AppProfile {
  endpoints: ProfileEndpoint[];
  /**
   * "complete": the list is the whole application (a code manifest, or a learned profile an operator
   * accepted), so anything outside it is an unknown endpoint. "partial": absence proves nothing.
   */
  coverage: "complete" | "partial";
  /** Routes that only ever answered 404, from learning. */
  notFoundRoutes?: string[];
  /**
   * The routes are declarations, as in a code manifest: a `:param` segment stands for any one segment and a
   * trailing `*` for the rest of the path. Absent for a learned profile, where `:id` only stands for the id
   * shapes `normalizeRoute` folds and anything else under that prefix is still unknown.
   */
  parameterized?: boolean;
}

const MAX_ROUTE_SEGMENTS = 12;
const MAX_SEGMENT_LENGTH = 64;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NUMERIC = /^\d+$/;
const HEX_HASH = /^[0-9a-f]{16,}$/i;
const TOKEN = /^[A-Za-z0-9_-]{16,}$/;
const STATIC_EXTENSIONS: ReadonlySet<string> = new Set([
  "js",
  "mjs",
  "css",
  "map",
  "png",
  "jpg",
  "jpeg",
  "gif",
  "svg",
  "webp",
  "avif",
  "ico",
  "woff",
  "woff2",
  "ttf",
]);

function isOpaqueToken(segment: string): boolean {
  return TOKEN.test(segment) && /\d/.test(segment) && /[A-Za-z]/.test(segment);
}

function normalizeSegment(segment: string, isLast: boolean): string {
  if (NUMERIC.test(segment) || UUID.test(segment) || HEX_HASH.test(segment) || isOpaqueToken(segment)) {
    return ":id";
  }
  if (isLast) {
    const dot = segment.lastIndexOf(".");
    const extension = dot === -1 ? "" : segment.slice(dot + 1).toLowerCase();
    // One route per asset directory and type: file names (and build hashes in them) change on every deploy.
    if (STATIC_EXTENSIONS.has(extension)) return `*.${extension}`;
  }
  return segment.slice(0, MAX_SEGMENT_LENGTH);
}

/** Case is kept: whether `/Api` and `/api` are the same route depends on the application. */
export function normalizeRoute(path: string): string {
  const segments = splitTarget({ path })
    .path.split("/")
    .filter((segment) => segment.length > 0);
  const kept = segments.slice(0, MAX_ROUTE_SEGMENTS);
  const normalized = kept.map((segment, index) => normalizeSegment(segment, index === segments.length - 1));
  if (segments.length > MAX_ROUTE_SEGMENTS) normalized.push("*");
  return `/${normalized.join("/")}`;
}

export function profileFromManifest(
  endpoints: readonly { method: string; route: string }[],
  coverage: AppProfile["coverage"] = "complete",
): AppProfile {
  return {
    coverage,
    parameterized: true,
    endpoints: endpoints.map((endpoint) => ({
      method: endpoint.method.toUpperCase(),
      route: normalizeRoute(endpoint.route),
    })),
  };
}

export interface RoutePattern {
  route: string;
  segments: string[];
  /** Number of literal segments; the most specific declaration wins when several match. */
  literals: number;
}

export interface CompiledProfile {
  coverage: AppProfile["coverage"];
  /** route → method → endpoint */
  routes: Map<string, Map<string, ProfileEndpoint>>;
  notFoundRoutes: Set<string>;
  /** Declared routes with `:param` or a trailing `*`, most specific first. Empty unless the profile is parameterized. */
  patterns: RoutePattern[];
}

const isParam = (segment: string): boolean => segment.startsWith(":");

export function compileProfile(profile: AppProfile): CompiledProfile {
  const routes = new Map<string, Map<string, ProfileEndpoint>>();
  for (const endpoint of profile.endpoints) {
    const methods = routes.get(endpoint.route) ?? new Map<string, ProfileEndpoint>();
    methods.set(endpoint.method.toUpperCase(), endpoint);
    routes.set(endpoint.route, methods);
  }
  const patterns: RoutePattern[] = [];
  if (profile.parameterized === true) {
    for (const route of routes.keys()) {
      const segments = route.split("/").filter((segment) => segment.length > 0);
      if (!segments.some(isParam) && segments[segments.length - 1] !== "*") continue;
      patterns.push({ route, segments, literals: segments.filter((s) => !isParam(s) && s !== "*").length });
    }
    patterns.sort((a, b) => b.literals - a.literals || b.segments.length - a.segments.length || a.route.localeCompare(b.route));
  }
  return { coverage: profile.coverage, routes, notFoundRoutes: new Set(profile.notFoundRoutes ?? []), patterns };
}

function matchesPattern(pattern: RoutePattern, segments: readonly string[]): boolean {
  const last = pattern.segments.length - 1;
  const wildcard = pattern.segments[last] === "*";
  if (wildcard ? segments.length < last : segments.length !== pattern.segments.length) return false;
  for (let index = 0; index < (wildcard ? last : pattern.segments.length); index++) {
    const declared = pattern.segments[index];
    if (declared === undefined || (!isParam(declared) && declared !== segments[index])) return false;
  }
  return true;
}

/**
 * The profile route a request path belongs to: its normalized form when the profile knows it, otherwise the
 * most specific declared pattern that matches the path as sent, otherwise the normalized form.
 */
export function resolveRoute(profile: CompiledProfile, path: string): string {
  const normalized = normalizeRoute(path);
  if (profile.patterns.length === 0 || profile.routes.has(normalized)) return normalized;
  const segments = splitTarget({ path })
    .path.split("/")
    .filter((segment) => segment.length > 0);
  if (segments.length > MAX_ROUTE_SEGMENTS) return normalized;
  return profile.patterns.find((pattern) => matchesPattern(pattern, segments))?.route ?? normalized;
}

export interface LearnerConfig {
  /** Successful (2xx/3xx) responses an endpoint needs before it is known. */
  minResponses: number;
  /** Distinct client IPs those responses must come from. */
  minDistinctIps: number;
  /** 404 responses, with no successful one on any method, that mark a route as nonexistent. */
  sustainedNotFound: number;
  /** Upper bound of tracked method+route pairs; later ones are counted in `dropped` and not learned. */
  maxEndpoints: number;
  /** Distinct IPs remembered per endpoint; only has to reach `minDistinctIps`. */
  maxIpsPerEndpoint: number;
  maxContentTypesPerEndpoint: number;
}

export const DEFAULT_LEARNER_CONFIG: LearnerConfig = {
  minResponses: 5,
  minDistinctIps: 3,
  sustainedNotFound: 5,
  maxEndpoints: 5000,
  maxIpsPerEndpoint: 16,
  maxContentTypesPerEndpoint: 8,
};

interface EndpointStats {
  method: string;
  route: string;
  succeeded: number;
  notFound: number;
  ips: Set<string>;
  contentTypes: Set<string>;
  maxBodySize: number;
}

export interface LearnerState {
  endpoints: Map<string, EndpointStats>;
  observed: number;
  dropped: number;
}

export function createLearnerState(): LearnerState {
  return { endpoints: new Map(), observed: 0, dropped: 0 };
}

/**
 * Only 2xx/3xx count as evidence that an endpoint exists. Counting every non-404 would let a scanner teach
 * the profile its own probes: a firewall answers them 403 and many applications answer 401 or 500.
 * Mutates `state`. Requests without a status are ignored.
 */
export function observeRequest(
  state: LearnerState,
  request: FunnelRequest,
  config: LearnerConfig = DEFAULT_LEARNER_CONFIG,
): void {
  // Not `=== undefined`: a null or NaN status would fall through every comparison below and count as a success.
  if (typeof request.status !== "number" || Number.isNaN(request.status)) return;
  state.observed += 1;
  const method = request.method.toUpperCase();
  const route = normalizeRoute(request.path);
  const key = `${method} ${route}`;
  let stats = state.endpoints.get(key);
  if (stats === undefined) {
    if (state.endpoints.size >= config.maxEndpoints) {
      state.dropped += 1;
      return;
    }
    stats = {
      method,
      route,
      succeeded: 0,
      notFound: 0,
      ips: new Set(),
      contentTypes: new Set(),
      maxBodySize: 0,
    };
    state.endpoints.set(key, stats);
  }
  if (request.status === 404) {
    stats.notFound += 1;
    return;
  }
  if (request.status >= 400) return;
  stats.succeeded += 1;
  if (stats.ips.size < config.maxIpsPerEndpoint) stats.ips.add(request.ip);
  const media = mediaType(request.contentType);
  if (media !== undefined && stats.contentTypes.size < config.maxContentTypesPerEndpoint) {
    stats.contentTypes.add(media);
  }
  // Anything but a whole number of bytes is not a size, and would make the state impossible to snapshot.
  if (Number.isSafeInteger(request.bodySize) && request.bodySize !== undefined && request.bodySize > stats.maxBodySize) {
    stats.maxBodySize = request.bodySize;
  }
}

export function buildProfile(
  state: LearnerState,
  config: LearnerConfig = DEFAULT_LEARNER_CONFIG,
  coverage: AppProfile["coverage"] = "partial",
): AppProfile {
  const endpoints: ProfileEndpoint[] = [];
  const succeededRoutes = new Set<string>();
  const notFoundByRoute = new Map<string, number>();
  for (const stats of state.endpoints.values()) {
    if (stats.succeeded > 0) succeededRoutes.add(stats.route);
    notFoundByRoute.set(stats.route, (notFoundByRoute.get(stats.route) ?? 0) + stats.notFound);
    if (stats.succeeded < config.minResponses || stats.ips.size < config.minDistinctIps) continue;
    endpoints.push({
      method: stats.method,
      route: stats.route,
      contentTypes: [...stats.contentTypes].sort(),
      maxBodySize: stats.maxBodySize,
    });
  }
  const notFoundRoutes = [...notFoundByRoute]
    .filter(([route, count]) => count >= config.sustainedNotFound && !succeededRoutes.has(route))
    .map(([route]) => route)
    .sort();
  endpoints.sort((a, b) => a.route.localeCompare(b.route) || a.method.localeCompare(b.method));
  return { endpoints, coverage, notFoundRoutes };
}

const count = z.number().int().nonnegative();
const learnerSnapshotSchema = z.object({
  version: z.literal(1),
  observed: count,
  dropped: count,
  endpoints: z.array(
    z.object({
      method: z.string(),
      route: z.string(),
      succeeded: count,
      notFound: count,
      ips: z.array(z.string()),
      contentTypes: z.array(z.string()),
      maxBodySize: count,
    }),
  ),
});

/** JSON-safe. */
export type LearnerSnapshot = z.infer<typeof learnerSnapshotSchema>;

export function snapshotLearnerState(state: LearnerState): LearnerSnapshot {
  return {
    version: 1,
    observed: state.observed,
    dropped: state.dropped,
    endpoints: [...state.endpoints.values()].map((stats) => ({
      ...stats,
      ips: [...stats.ips],
      contentTypes: [...stats.contentTypes],
    })),
  };
}

export function restoreLearnerState(snapshot: unknown): Result<LearnerState, "invalid_snapshot"> {
  const parsed = learnerSnapshotSchema.safeParse(snapshot);
  if (!parsed.success) return { ok: false, error: "invalid_snapshot" };
  const state = createLearnerState();
  state.observed = parsed.data.observed;
  state.dropped = parsed.data.dropped;
  for (const stats of parsed.data.endpoints) {
    state.endpoints.set(`${stats.method} ${stats.route}`, {
      ...stats,
      ips: new Set(stats.ips),
      contentTypes: new Set(stats.contentTypes),
    });
  }
  return { ok: true, value: state };
}
