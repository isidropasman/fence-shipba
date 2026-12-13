import { userAgentFamily } from "@fence/log-drain/detector";
import { validatePolicyStatic } from "@fence/policy-engine";
import { type BundledPolicy, type ConditionLeaf, type ConditionNode, type PolicyProposal, PolicyProposalSchema } from "@fence/policy-schema";
import { canonicalPath, canonicalText, percentDecode } from "@fence/traffic-funnel/canonical";
import { normalizeRoute } from "@fence/traffic-funnel/profile";
import { splitTarget } from "@fence/traffic-funnel/request";
import { matchSignatures, STATIC_SIGNATURES, type StaticSignature } from "@fence/traffic-funnel/signatures";
import { canonicalKey, signatureRuleOf } from "./index";
import type { AlarmEntry, Trigger } from "./types";

/**
 * A deterministic, already validated policy the agent may pick. The LLM never writes a condition: it chooses one of
 * these by index (or none), so whatever it says, the policy language stays what this file produced.
 */
export interface Candidate {
  proposal: PolicyProposal;
  /** Set when the candidate is a hardened revision of an active policy (A6). */
  supersedes?: string;
  /** One line on what in the window the candidate is built from. */
  basis: string;
}

export interface ActivePolicy extends BundledPolicy {
  status: string;
}

const MAX_LEAVES = 16;
const QUERY_KEY = /^[a-zA-Z0-9_.-]{1,64}$/;
const PRINTABLE = /^[\x20-\x7e]{1,256}$/;
const BROWSER_FAMILIES = new Set(["mozilla", "chrome", "firefox", "safari", "edg", "opr"]);
const DOMINANT = 0.8;
const CASE_LIMITATION = "Policy conditions compare the request as received and are case-sensitive; the literal is the lower-case canonical form the funnel matched, so differently cased or encoded variants may not match.";

function leafKey(leaf: ConditionLeaf): string {
  return JSON.stringify([leaf.field, leaf.operator, leaf.value]);
}

function anyOf(leaves: ConditionLeaf[]): ConditionNode | undefined {
  const unique = [...new Map(leaves.map((l) => [leafKey(l), l])).values()].slice(0, MAX_LEAVES);
  if (unique.length === 0) return undefined;
  if (unique.length === 1) return unique[0];
  return { any: unique };
}

function needleIn(signature: StaticSignature, text: string): string | undefined {
  const m = signature.match;
  if (m.kind === "contains") return m.needles.find((n) => text.includes(n));
  if (m.kind === "phrase") return m.phrases.find((p) => text.includes(p));
  if (m.kind === "suffix") return m.suffixes.find((s) => text.endsWith(s));
  const segment = text.split("/").find((s) => m.equals.includes(s) || m.startsWith.some((p) => s.startsWith(p)));
  return segment === undefined ? undefined : `/${segment}`;
}

/** The condition that names what a stage-1 signature saw in this entry: the parameter and needle, or the path / user-agent needle. */
export function signatureLeaves(entry: AlarmEntry): ConditionLeaf[] {
  const hit = matchSignatures(entry);
  if (!hit) return [];
  const signature = STATIC_SIGNATURES.find((s) => s.id === hit.id);
  if (!signature || signature.raw === true) return [];
  if (hit.target === "query") {
    const out: ConditionLeaf[] = [];
    for (const pair of splitTarget(entry).query.split("&")) {
      const eq = pair.indexOf("=");
      if (eq === -1) continue;
      const key = percentDecode(pair.slice(0, eq));
      if (!QUERY_KEY.test(key) || !matchSignatures({ path: "/", query: pair })) continue;
      const needle = needleIn(signature, canonicalText(pair.slice(eq + 1)));
      if (needle && PRINTABLE.test(needle)) out.push({ field: `request.query.${key}`, operator: "contains", value: needle });
    }
    return out;
  }
  if (hit.target === "path") {
    const needle = needleIn(signature, canonicalPath(splitTarget(entry).path));
    if (!needle || !PRINTABLE.test(needle)) return [];
    return [{ field: "request.path", operator: signature.match.kind === "suffix" ? "ends-with" : "contains", value: needle }];
  }
  const needle = needleIn(signature, (entry.userAgent ?? "").toLowerCase());
  return needle && PRINTABLE.test(needle) ? [{ field: "request.userAgent", operator: "contains", value: needle }] : [];
}

/** The user-agent token shared by at least 80% of the entries, when it is not a mainstream browser. Original case kept. */
export function dominantAutomationAgent(entries: readonly AlarmEntry[]): string | undefined {
  if (entries.length === 0) return undefined;
  const counts = new Map<string, number>();
  for (const e of entries) {
    const family = userAgentFamily(e.userAgent);
    counts.set(family, (counts.get(family) ?? 0) + 1);
  }
  const [family, n] = [...counts.entries()].sort((a, b) => b[1] - a[1])[0] ?? ["", 0];
  if (family.length < 3 || BROWSER_FAMILIES.has(family) || n / entries.length < DOMINANT) return undefined;
  const sample = entries.find((e) => userAgentFamily(e.userAgent) === family)?.userAgent ?? "";
  const at = sample.toLowerCase().indexOf(family);
  const token = at === -1 ? family : sample.slice(at, at + family.length);
  return PRINTABLE.test(token) ? token : undefined;
}

function dominant<T>(values: readonly T[]): T | undefined {
  const counts = new Map<T, number>();
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1);
  const [value, n] = [...counts.entries()].sort((a, b) => b[1] - a[1])[0] ?? [undefined, 0];
  return value !== undefined && n / Math.max(1, values.length) >= DOMINANT ? value : undefined;
}

function evidence(trigger: Trigger, ref: string): PolicyProposal["evidence"] {
  return [{ kind: "runtime", summary: `${trigger.alarm}: ${trigger.reason}. Window ${new Date(trigger.window.from).toISOString()} to ${new Date(trigger.window.to).toISOString()}, ${trigger.window.entries.length} entries.`.slice(0, 2000), ref }];
}

/** Parses and statically validates in shadow mode; a candidate the compiler would reject is never offered. */
function valid(raw: unknown): PolicyProposal | null {
  const parsed = PolicyProposalSchema.safeParse(raw);
  if (!parsed.success) return null;
  const p = { ...parsed.data, suggestedMode: "shadow" as const };
  const checked = validatePolicyStatic({ id: "pol_candidate", revision: 1, category: p.category, title: p.title, scope: p.scope, conditions: p.conditions, onMissingContext: p.onMissingContext, action: p.action, priority: p.priority, expiresAt: p.expiresAt, mode: "shadow" });
  return checked.ok ? p : null;
}

interface Draft {
  title: string;
  explanation: string;
  scope?: PolicyProposal["scope"];
  conditions?: ConditionNode;
  action: PolicyProposal["action"];
  category?: PolicyProposal["category"];
  confidence: number;
  limitations?: string[];
  basis: string;
  supersedes?: string;
}

function build(trigger: Trigger, ref: string, d: Draft): Candidate | null {
  const proposal = valid({
    category: d.category ?? "application",
    title: d.title.slice(0, 200),
    explanation: d.explanation.slice(0, 4000),
    scope: d.scope ?? {},
    ...(d.conditions ? { conditions: d.conditions } : {}),
    action: d.action,
    evidence: evidence(trigger, ref),
    confidence: d.confidence,
    suggestedMode: "shadow",
    limitations: d.limitations ?? [],
    requiredVerification: ["Run in shadow mode and check matches against legitimate traffic before enforcing."],
  });
  if (!proposal) return null;
  return { proposal, basis: d.basis, ...(d.supersedes ? { supersedes: d.supersedes } : {}) };
}

function signatureCandidate(trigger: Trigger, ref: string, entries: readonly AlarmEntry[], route: string | undefined): Candidate | null {
  const conditions = anyOf(entries.filter((e) => signatureRuleOf(e) !== undefined).flatMap(signatureLeaves));
  if (!conditions) return null;
  return build(trigger, ref, {
    title: route ? `Block the observed attack payload on ${route}` : "Block the observed attack payload",
    explanation: "Denies requests carrying the payload that matched the funnel's stage-1 signatures in the alarm window.",
    scope: route ? { routes: [route] } : {},
    conditions,
    action: { type: "deny" },
    confidence: 0.7,
    limitations: [CASE_LIMITATION],
    basis: "stage-1 signature matches in the window",
  });
}

function agentCandidate(trigger: Trigger, ref: string, entries: readonly AlarmEntry[]): Candidate | null {
  const agent = dominantAutomationAgent(entries);
  if (!agent) return null;
  const route = dominant(entries.map((e) => normalizeRoute(e.path)));
  const method = dominant(entries.map((e) => e.method));
  return build(trigger, ref, {
    title: `Block user agent "${agent}"${route ? ` on ${route}` : ""}`,
    explanation: `At least 80% of the window's requests came from the "${agent}" user agent, which is not a mainstream browser.`,
    scope: { ...(route ? { routes: [route] } : {}), ...(route && method ? { methods: [method] } : {}) },
    conditions: { field: "request.userAgent", operator: "contains", value: agent },
    action: { type: "deny" },
    confidence: 0.6,
    limitations: ["A user agent is chosen by the client and trivially changed."],
    basis: `dominant user agent ${agent}`,
  });
}

function missingPathCandidate(trigger: Trigger, ref: string, entries: readonly AlarmEntry[]): Candidate | null {
  const ok = new Set(entries.filter((e) => e.status < 400).map((e) => prefixOf(e.path)));
  const counts = new Map<string, number>();
  for (const e of entries) {
    if (!(e.status === 404 || e.status === 405 || e.funnel?.reason === "unknown-endpoint")) continue;
    const prefix = prefixOf(e.path);
    if (prefix === "/" || ok.has(prefix)) continue;
    counts.set(prefix, (counts.get(prefix) ?? 0) + 1);
  }
  const prefixes = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([p]) => p);
  const conditions = anyOf(prefixes.filter((p) => PRINTABLE.test(p)).map((p) => ({ field: "request.path", operator: "starts-with" as const, value: p })));
  if (!conditions) return null;
  return build(trigger, ref, {
    title: "Block the probed path patterns",
    explanation: `Denies the path prefixes the actor probed that answered 404/405 or are outside the application profile (${prefixes.slice(0, 5).join(", ")}${prefixes.length > 5 ? ", ..." : ""}). None of them answered successfully in the window.`,
    conditions,
    action: { type: "deny" },
    confidence: 0.5,
    limitations: ["Only prefixes seen in the window; a scanner's next list differs.", "A prefix that later becomes a real route would be blocked."],
    basis: `${prefixes.length} probed path prefixes`,
  });
}

function prefixOf(path: string): string {
  const segments = splitTarget({ path }).path.split("/").filter((s) => s.length > 0);
  return `/${segments[0] ?? ""}`;
}

function credentialCandidates(trigger: Trigger, ref: string): Candidate[] {
  const route = trigger.key;
  const failures = trigger.window.entries.filter((e) => e.status === 401 || e.status === 403);
  const out: (Candidate | null)[] = [];
  const agent = dominantAutomationAgent(failures);
  if (agent)
    out.push(build(trigger, ref, {
      title: `Step-up authentication on ${route} for user agent "${agent}"`,
      explanation: `Most failed logins on ${route} came from the "${agent}" user agent.`,
      scope: { routes: [route] },
      conditions: { field: "request.userAgent", operator: "contains", value: agent },
      action: { type: "require-step-up-auth", fallback: "deny" },
      confidence: 0.6,
      basis: `dominant user agent ${agent} among failures`,
    }));
  const asns = new Map<number, number>();
  for (const e of failures) if (e.asn !== undefined) asns.set(e.asn, (asns.get(e.asn) ?? 0) + 1);
  const top: string[] = [];
  let covered = 0;
  for (const [asn, n] of [...asns.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5)) {
    if (covered / Math.max(1, failures.length) >= 0.5) break;
    top.push(String(asn));
    covered += n;
  }
  if (top.length > 0 && covered / Math.max(1, failures.length) >= 0.5)
    out.push(build(trigger, ref, {
      title: `Step-up authentication on ${route} from AS ${top.join(", ")}`,
      explanation: `AS ${top.join(", ")} account for ${covered} of ${failures.length} failed logins on ${route} in the window.`,
      scope: { routes: [route] },
      conditions: { field: "request.asn", operator: "in", value: top },
      action: { type: "require-step-up-auth", fallback: "deny" },
      confidence: 0.5,
      basis: `top ASNs covering ${covered}/${failures.length} failures`,
    }));
  out.push(build(trigger, ref, {
    title: `Step-up authentication for every request to ${route}`,
    explanation: `No single user agent or network explains the failures on ${route}; this challenges every client of the route.`,
    scope: { routes: [route] },
    action: { type: "require-step-up-auth", fallback: "deny" },
    confidence: 0.4,
    limitations: ["Affects every legitimate user of the route."],
    basis: "route-wide step-up",
  }));
  return out.filter((c): c is Candidate => c !== null);
}

function quarantineCandidate(trigger: Trigger, ref: string): Candidate | null {
  return build(trigger, ref, {
    category: "endpoint-quarantine",
    title: `Quarantine ${trigger.key}`,
    explanation: `${trigger.reason}. Quarantining the route stops whatever is making it fail until it is understood.`,
    scope: { routes: [trigger.key] },
    action: { type: "quarantine" },
    confidence: 0.4,
    limitations: ["Takes the route offline for every client."],
    basis: "route 5xx spike with reviewed requests",
  });
}

function alertCandidate(trigger: Trigger, ref: string): Candidate | null {
  const route = dominant(trigger.window.entries.map((e) => normalizeRoute(e.path)));
  if (!route) return null;
  return build(trigger, ref, {
    title: `Alert on review traffic to ${route}`,
    explanation: `Most requests sent to review in the window target ${route}. This only raises alerts; it blocks nothing.`,
    scope: { routes: [route] },
    action: { type: "alert" },
    confidence: 0.3,
    basis: `review traffic concentrated on ${route}`,
  });
}

/** Paths and methods of the variants that slipped past the block (decoded, case kept: what scope routes compare). */
function variantsOf(trigger: Trigger): { paths: string[]; methods: string[] } {
  const target = canonicalKey({ path: String(trigger.metrics.blockedPath ?? ""), query: undefined });
  const variants = trigger.window.entries.filter((e) => canonicalKey({ path: e.path, query: undefined }) === target);
  const paths = [...new Set([String(trigger.metrics.blockedPath ?? ""), ...variants.map((e) => e.path)].map((p) => percentDecode(splitTarget({ path: p }).path)))].filter((p) => p.startsWith("/") && !/[\s?#]/.test(p));
  return { paths: paths.slice(0, 32), methods: [...new Set([String(trigger.metrics.blockedMethod ?? ""), ...variants.map((e) => e.method)])].filter((m) => /^[A-Z]+$/.test(m)) };
}

const lowerPath = (p: string): string => canonicalPath(p).replace(/\/$/, "");

/** Case-insensitive variant of each string path leaf: adds the variant's own casing next to the original literal. */
function widenLeaves(node: ConditionNode, paths: readonly string[]): ConditionNode {
  if ("all" in node) return { all: node.all.map((n) => widenLeaves(n, paths)) };
  if ("any" in node) return { any: node.any.map((n) => widenLeaves(n, paths)) };
  if ("not" in node) return node;
  if (node.field !== "request.path" || typeof node.value !== "string" || !["contains", "starts-with", "equals", "ends-with"].includes(node.operator)) return node;
  const literal = node.value;
  const extra: ConditionLeaf[] = [];
  for (const p of paths) {
    const at = p.toLowerCase().indexOf(literal.toLowerCase());
    if (at === -1) continue;
    const variant = p.slice(at, at + literal.length);
    if (variant !== literal) extra.push({ ...node, value: variant });
  }
  return extra.length === 0 ? node : (anyOf([node, ...extra]) ?? node);
}

function hardenCandidates(trigger: Trigger, ref: string, active: readonly ActivePolicy[]): Candidate[] {
  const { paths, methods } = variantsOf(trigger);
  const blockedPath = lowerPath(String(trigger.metrics.blockedPath ?? ""));
  const out: (Candidate | null)[] = [];
  for (const policy of active) {
    if (policy.action.type !== "deny" && policy.action.type !== "quarantine") continue;
    const routes = policy.scope.routes ?? [];
    const coversRoute = routes.some((r) => (r.endsWith("*") ? blockedPath.startsWith(lowerPath(r.slice(0, -1))) : lowerPath(r) === blockedPath));
    const mentions = JSON.stringify(policy.conditions ?? {}).toLowerCase().includes(blockedPath.split("/").filter(Boolean).pop() ?? "\u0000");
    if (!coversRoute && !mentions) continue;
    const widenedRoutes = routes.length === 0 ? undefined : [...new Set([...routes, ...paths])].slice(0, 64);
    const widenedMethods = policy.scope.methods?.length ? [...new Set([...policy.scope.methods, ...methods])].slice(0, 10) : undefined;
    out.push(build(trigger, ref, {
      category: policy.category,
      title: `Harden "${policy.title}" against case, encoding and method variants`.slice(0, 200),
      explanation: `Revision of ${policy.id}: adds the variants that followed the block (${paths.slice(0, 4).join(", ")}; methods ${methods.join(", ")}) so the same request is caught however it is spelled.`,
      scope: { ...policy.scope, ...(widenedRoutes ? { routes: widenedRoutes } : {}), ...(widenedMethods ? { methods: widenedMethods } : {}) },
      ...(policy.conditions ? { conditions: widenLeaves(policy.conditions, paths) } : {}),
      action: policy.action,
      confidence: 0.7,
      basis: `hardened revision of active policy ${policy.id}`,
      supersedes: policy.id,
    }));
  }
  if (out.length === 0 && paths.length > 0)
    out.push(build(trigger, ref, {
      title: `Block every spelling of ${String(trigger.metrics.blockedPath ?? "the blocked request")}`.slice(0, 200),
      explanation: `The request was blocked (${String(trigger.metrics.blockedBy ?? "")}) and then retried as ${paths.length} spellings with methods ${methods.join(", ")}. No active Fence policy covers it, so this names each spelling.`,
      scope: { routes: paths, methods },
      action: { type: "deny" },
      confidence: 0.6,
      limitations: ["Lists the spellings seen; a new spelling needs another revision."],
      basis: "variants of a request blocked outside Fence",
    }));
  return out.filter((c): c is Candidate => c !== null);
}

/** The candidates an alarm's agent chooses from. `ref` names the firing in each candidate's evidence. */
export function candidatesFor(trigger: Trigger, ref: string, active: readonly ActivePolicy[] = []): Candidate[] {
  const entries = trigger.window.entries;
  const list: (Candidate | null)[] = [];
  switch (trigger.alarm) {
    case "A1":
      list.push(signatureCandidate(trigger, ref, entries, undefined), agentCandidate(trigger, ref, entries), missingPathCandidate(trigger, ref, entries));
      break;
    case "A2": {
      const route = trigger.key.slice(trigger.key.indexOf(" ") + 1);
      list.push(signatureCandidate(trigger, ref, entries, route), signatureCandidate(trigger, ref, entries, undefined));
      break;
    }
    case "A3":
      list.push(...credentialCandidates(trigger, ref));
      break;
    case "A4":
      list.push(missingPathCandidate(trigger, ref, entries), agentCandidate(trigger, ref, entries));
      break;
    case "A5":
      list.push(quarantineCandidate(trigger, ref), signatureCandidate(trigger, ref, entries, trigger.key));
      break;
    case "A6":
      list.push(...hardenCandidates(trigger, ref, active));
      break;
    case "A7":
      list.push(alertCandidate(trigger, ref));
      break;
  }
  const seen = new Set<string>();
  return list.filter((c): c is Candidate => {
    if (!c) return false;
    const key = JSON.stringify([c.proposal.scope, c.proposal.conditions, c.proposal.action, c.supersedes]);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
