import { lowest } from "./chain";
import type { BodyKind, Confidence, Endpoint, HttpMethod, Manifest } from "./contract";

export type RuleKind = "method-allowlist" | "content-type-allowlist" | "require-credentials" | "unlisted-route";

/**
 * Plain data for whoever turns it into a firewall rule.
 * - method-allowlist: `methods` are the ones to allow on `route`; anything else gets `suggestedAction`.
 * - content-type-allowlist: on `route` + `methods`, a request that carries a Content-Type outside `contentTypes` gets it.
 * - require-credentials: on `route` + `methods`, a request with neither Cookie nor Authorization gets it.
 * - unlisted-route: a request under `route` (a `/prefix/*` pattern) matching none of `exceptRoutes` gets it.
 */
export type RuleProposal = {
  kind: RuleKind;
  route: string;
  methods?: HttpMethod[];
  contentTypes?: string[];
  exceptRoutes?: string[];
  suggestedAction: "deny" | "log";
  requiresReview: boolean;
  confidence: Confidence;
  rationale: string;
  source: { file: string; line: number };
};

export type ProposeOptions = {
  /** Off by default. For each prefix, proposes logging requests to routes under it that the manifest does not know. */
  unlistedRoutePrefixes?: string[];
};

const CONTENT_TYPES: Partial<Record<BodyKind, string>> = {
  json: "application/json",
  form: "application/x-www-form-urlencoded",
  multipart: "multipart/form-data",
};
const METHOD_ORDER: HttpMethod[] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "ALL"];

/** True when some request path can match both patterns (`:param` is one segment, `*` is the rest). */
export function routesOverlap(a: string, b: string): boolean {
  const left = a.split("/").filter(Boolean);
  const right = b.split("/").filter(Boolean);
  for (let index = 0; index < Math.max(left.length, right.length); index++) {
    const l = left[index];
    const r = right[index];
    if (l === "*" || r === "*") return true;
    if (l === undefined || r === undefined) return false;
    if (l !== r && !l.startsWith(":") && !r.startsWith(":")) return false;
  }
  return true;
}

function ordered(methods: Iterable<HttpMethod>): HttpMethod[] {
  const set = new Set(methods);
  return METHOD_ORDER.filter((method) => set.has(method));
}

export function proposeRules(manifest: Manifest, options: ProposeOptions = {}): RuleProposal[] {
  const proposals: RuleProposal[] = [];
  const filesWithUnresolved = new Set(manifest.unresolved.map((entry) => entry.file));
  const routes = new Map<string, Endpoint[]>();
  for (const endpoint of manifest.endpoints) routes.set(endpoint.route, [...(routes.get(endpoint.route) ?? []), endpoint]);

  // A deny must never rest on an endpoint the scan is unsure about, nor on a file that declares routes it could not read.
  const action = (involved: Endpoint[]): "deny" | "log" =>
    manifest.stats.truncated ||
    involved.some((endpoint) => endpoint.confidence === "low" || filesWithUnresolved.has(endpoint.source.file))
      ? "log"
      : "deny";
  const caveat = (involved: Endpoint[]): string =>
    action(involved) === "log" ? " Suggested as log only: the scan left something unresolved for this route or its source file." : "";

  for (const [route, endpoints] of routes) {
    const [first] = endpoints;
    if (!first) continue;
    const overlapping = manifest.endpoints.filter((other) => other.route !== route && routesOverlap(route, other.route));
    const involved = [...endpoints, ...overlapping];
    const overlapNote =
      overlapping.length > 0
        ? ` Includes methods of overlapping routes (${[...new Set(overlapping.map((other) => other.route))].join(", ")}).`
        : "";

    if (!involved.some((endpoint) => endpoint.method === "ALL")) {
      const declared = new Set(involved.map((endpoint) => endpoint.method));
      // Frameworks answer HEAD for GET routes, and CORS preflights arrive as OPTIONS without a declared route.
      if (declared.has("GET")) declared.add("HEAD");
      declared.add("OPTIONS");
      proposals.push({
        kind: "method-allowlist",
        route,
        methods: ordered(declared),
        suggestedAction: action(involved),
        requiresReview: false,
        confidence: lowest(involved.map((endpoint) => endpoint.confidence)),
        rationale: `The code declares ${ordered(endpoints.map((endpoint) => endpoint.method)).join(", ")} for ${route}; block any other method.${overlapNote}${caveat(involved)}`,
        source: first.source,
      });
    }

    const sameMethod = (endpoint: Endpoint): Endpoint[] =>
      overlapping.filter((other) => other.method === endpoint.method || other.method === "ALL");

    const byContentTypes = new Map<string, { methods: HttpMethod[]; involved: Endpoint[] }>();
    for (const endpoint of endpoints) {
      if (endpoint.method === "ALL") continue;
      const sharing = [endpoint, ...sameMethod(endpoint)];
      const kinds = new Set(sharing.flatMap((other) => other.bodyKinds));
      const own = endpoint.bodyKinds.filter((kind) => CONTENT_TYPES[kind] !== undefined);
      if (own.length === 0 || kinds.has("unknown")) continue;
      const types = [...kinds].flatMap((kind) => CONTENT_TYPES[kind] ?? []).sort();
      const group = byContentTypes.get(types.join(",")) ?? { methods: [], involved: [] };
      group.methods.push(endpoint.method);
      group.involved.push(...sharing);
      byContentTypes.set(types.join(","), group);
    }
    for (const [types, group] of byContentTypes) {
      proposals.push({
        kind: "content-type-allowlist",
        route,
        methods: ordered(group.methods),
        contentTypes: types.split(","),
        suggestedAction: action(group.involved),
        requiresReview: false,
        confidence: lowest(group.involved.map((endpoint) => endpoint.confidence)),
        rationale: `The handler reads its body as ${types.split(",").join(" or ")}; block requests that carry any other Content-Type. Requests without a body are not affected.${caveat(group.involved)}`,
        source: group.involved[0]?.source ?? first.source,
      });
    }

    const guarded = endpoints.filter(
      (endpoint) =>
        endpoint.method !== "ALL" &&
        endpoint.auth === "required" &&
        sameMethod(endpoint).every((other) => other.auth === "required"),
    );
    const [firstGuarded] = guarded;
    if (firstGuarded) {
      const related = [...guarded, ...guarded.flatMap(sameMethod)];
      proposals.push({
        kind: "require-credentials",
        route,
        methods: ordered(guarded.map((endpoint) => endpoint.method)),
        suggestedAction: action(related),
        requiresReview: true,
        confidence: lowest(related.map((endpoint) => endpoint.confidence)),
        rationale: `The code requires authentication here (${firstGuarded.authEvidence ?? "no evidence recorded"}); block requests with neither a Cookie nor an Authorization header. The edge cannot validate the session, and the credential may travel elsewhere (custom header, query string): confirm before enforcing.${caveat(related)}`,
        source: firstGuarded.source,
      });
    }
  }

  for (const prefix of options.unlistedRoutePrefixes ?? []) {
    const base = `/${prefix.split("/").filter(Boolean).join("/")}`;
    const known = manifest.endpoints.filter((endpoint) => endpoint.route === base || endpoint.route.startsWith(`${base}/`));
    const [first] = known;
    if (!first) continue;
    proposals.push({
      kind: "unlisted-route",
      route: `${base === "/" ? "" : base}/*`,
      exceptRoutes: [...new Set(known.map((endpoint) => endpoint.route))].sort(),
      suggestedAction: "log",
      requiresReview: true,
      confidence: lowest(known.map((endpoint) => endpoint.confidence)),
      rationale: `Requests under ${base} that match none of the ${known.length} endpoints found in the code are probing or come from routes the scan could not see; log them.`,
      source: first.source,
    });
  }
  return proposals;
}
