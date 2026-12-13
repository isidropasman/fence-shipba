import type { SecurityPolicy } from "@immune/enforcer-sdk";
import { translateVercel } from "@immune/enforcer-vercel";
import type { AppMethod, EndpointSpec } from "./app-manifest";
import type { Result } from "./result";

export const POLICY_ID_PREFIX = "bench-vercel-";

export const PROBE_BROWSER_USER_AGENT =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/** OPTIONS is left alone (CORS preflight) and HEAD follows GET in the enforcer. */
const CANDIDATE_METHODS: readonly AppMethod[] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/**
 * Paths that scanners request and that no deployment of this kind of app serves. Generic on purpose: it is
 * not built from the benchmark's own probe list, so probes outside it stay unblocked and show up as such.
 */
const WELL_KNOWN_PROBE_ROUTES: readonly string[] = [
  "/.env*",
  "/.git/*",
  "/.aws/*",
  "/.ssh/*",
  "/.DS_Store",
  "/wp-login.php",
  "/wp-admin/*",
  "/wp-content/*",
  "/xmlrpc.php",
  "/phpmyadmin/*",
  "/phpinfo.php",
  "/server-status",
  "/actuator/*",
];

export interface ProbeRequest {
  method: string;
  path: string;
  userAgent: string;
}

export interface BenchmarkPolicy {
  policy: SecurityPolicy;
  rationale: string;
  /** A request this policy, and none of the others, must stop: used to detect when the rule is in effect. */
  probe: ProbeRequest;
}

type Translation = ReturnType<typeof translateVercel>;
export type EdgeGroups = Extract<Translation, { status: "translated" }>["groups"];

const routeToRegex = (route: string) =>
  new RegExp(
    `^${route
      .split("/")
      .map((segment) => (segment.startsWith(":") ? "[^/]+" : segment.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")))
      .join("/")}/?$`,
    "i",
  );

/** True when a deny pattern would also catch a path the app serves. */
function overlapsManifest(pattern: string, manifest: readonly EndpointSpec[]): boolean {
  const prefix = pattern.endsWith("*");
  const literal = (prefix ? pattern.slice(0, -1) : pattern).toLowerCase();
  return manifest.some(({ route }) =>
    prefix ? route.toLowerCase().startsWith(literal) : routeToRegex(route).test(literal),
  );
}

const base = (id: string, title: string): Pick<SecurityPolicy, "id" | "revision" | "title" | "mode" | "priority" | "onMissingContext"> => ({
  id: `${POLICY_ID_PREFIX}${id}`,
  revision: 1,
  title,
  mode: "enforce",
  priority: 500,
  onMissingContext: "no-match",
});

export interface DeriveOptions {
  /** Substrings of scanner user agents seen in traffic. In production these come from the log-drain detector. */
  scannerUserAgents: readonly string[];
}

/**
 * No policy here uses `request.ip`, `request.country` or `request.asn`: the whole benchmark leaves from the
 * operator's single address, so an origin rule would either block every request or none.
 */
export function derivePolicies(
  manifest: readonly EndpointSpec[],
  options: DeriveOptions,
): Result<BenchmarkPolicy[]> {
  const derived: BenchmarkPolicy[] = [];

  const probeRoutes = WELL_KNOWN_PROBE_ROUTES.filter((route) => !overlapsManifest(route, manifest));
  const firstProbeRoute = probeRoutes[0];
  if (firstProbeRoute)
    derived.push({
      policy: {
        ...base("sensitive-paths", "Block well-known sensitive file and CMS probes the app does not serve"),
        category: "application",
        scope: { routes: probeRoutes },
        action: { type: "deny" },
      },
      rationale: "None of these paths is in the endpoint manifest; a request for them is reconnaissance.",
      probe: { method: "GET", path: firstProbeRoute.replace(/\*$/, ""), userAgent: PROBE_BROWSER_USER_AGENT },
    });

  for (const token of options.scannerUserAgents) {
    const slug = token.toLowerCase().replace(/[^a-z0-9]+/g, "-");
    derived.push({
      policy: {
        ...base(`scanner-ua-${slug}`, `Block the "${token}" scanner user agent`),
        category: "application",
        scope: {},
        conditions: { field: "request.userAgent", operator: "contains", value: token },
        action: { type: "deny" },
      },
      rationale: `Requests announcing "${token}" are automated scanning, whatever endpoint they hit.`,
      probe: { method: "GET", path: "/api/health", userAgent: `${token}/probe` },
    });
  }

  const byDenied = new Map<string, { methods: AppMethod[]; routes: string[] }>();
  for (const endpoint of manifest) {
    const denied = CANDIDATE_METHODS.filter((m) => !endpoint.methods.includes(m));
    if (!denied.length) continue;
    const key = denied.join("-");
    const group = byDenied.get(key) ?? { methods: denied, routes: [] };
    group.routes.push(endpoint.route);
    byDenied.set(key, group);
  }
  const methodGroups = [...byDenied.values()].sort((a, b) => b.routes.length - a.routes.length);
  for (const { methods, routes } of methodGroups) {
    const probeRoute = routes[0];
    const probeMethod = methods[0];
    if (!probeRoute || !probeMethod) continue;
    derived.push({
      policy: {
        ...base(
          `methods-${methods.join("-").toLowerCase()}`,
          `Block ${methods.join(", ")} on endpoints that do not declare them`,
        ),
        category: "application",
        scope: { methods, routes },
        action: { type: "deny" },
      },
      rationale: `The manifest declares none of ${methods.join(", ")} for ${routes.join(", ")}.`,
      probe: {
        method: probeMethod,
        path: probeRoute.replace(/:[^/]+/g, "probe"),
        userAgent: PROBE_BROWSER_USER_AGENT,
      },
    });
  }

  for (const { policy } of derived) {
    const translation = translateVercel(policy);
    if (translation.status !== "translated")
      return { ok: false, error: `Policy ${policy.id} is not expressible at the Vercel edge: ${translation.reasons.join(", ")}` };
  }
  return { ok: true, value: derived };
}

export function edgeGroups(policy: SecurityPolicy): EdgeGroups | undefined {
  const translation = translateVercel(policy);
  return translation.status === "translated" ? translation.groups : undefined;
}

export interface EdgeRequest {
  method: string;
  path: string;
  userAgent: string;
}

/**
 * Local reading of the condition groups the enforcer sends to Vercel, for the three condition types these
 * policies produce. An origin condition (IP, country, AS number) never matches here: it cannot be evaluated
 * without the edge, and the benchmark derives none.
 */
export function matchesGroups(groups: EdgeGroups, request: EdgeRequest): boolean {
  const pathname = request.path.split("?")[0] ?? request.path;
  return groups.some((group) =>
    group.conditions.every((condition) => {
      const { type, op, value } = condition;
      if (type === "path" && op === "re" && typeof value === "string") return new RegExp(value).test(pathname);
      if (type === "method" && op === "inc" && Array.isArray(value)) return value.includes(request.method.toUpperCase());
      if (type === "user_agent" && typeof value === "string") {
        const agent = request.userAgent.toLowerCase();
        if (op === "sub") return agent.includes(value.toLowerCase());
        if (op === "eq") return agent === value.toLowerCase();
      }
      return false;
    }),
  );
}
