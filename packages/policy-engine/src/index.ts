import {
  type ActionType,
  type BundledPolicy,
  BundledPolicySchema,
  type Cidr,
  type ConditionLeaf,
  type ConditionNode,
  type Decision,
  type EvaluationContext,
  type FieldSpec,
  HOOKS,
  type Hook,
  MAX_CONDITION_DEPTH,
  MAX_CONDITION_LEAVES,
  OPERATORS_BY_TYPE,
  POLICY_CATEGORIES,
  type PolicyCategory,
  type PolicyMatch,
  type ValidationIssue,
  cidrContains,
  parseCidr,
  parseIp,
  resolveField,
} from "@immune/policy-schema";

export { createRateLimiter, type RateLimiter } from "./rate-limiter";
import type { RateLimiter } from "./rate-limiter";

type Scalar = string | number | boolean;
type FieldValue = Scalar | readonly string[] | undefined;
type Predicate = (ctx: EvaluationContext) => boolean | undefined;

const HOOK_ORDER: Record<Hook, number> = { request: 0, identity: 1, operation: 2 };

const ACTION_RANK: Record<ActionType, number> = {
  allow: 0,
  observe: 1,
  "collect-telemetry": 1,
  alert: 2,
  "rate-limit": 3,
  "restrict-session": 4,
  "require-step-up-auth": 5,
  deny: 6,
  quarantine: 7,
};

const CATEGORY_RANK: Record<PolicyCategory, number> = Object.fromEntries(
  POLICY_CATEGORIES.map((c, i) => [c, POLICY_CATEGORIES.length - i]),
) as Record<PolicyCategory, number>;

const EXEMPTIBLE: ReadonlySet<PolicyCategory> = new Set(["behavioral", "application"]);

// Query, header and counter names come from the policy: without the own-property check, `constructor` or
// `__proto__` would read Object.prototype and a field the request never carried would count as present.
function own<V>(record: Record<string, V> | undefined, key: string): V | undefined {
  return record !== undefined && Object.hasOwn(record, key) ? record[key] : undefined;
}

function readField(ctx: EvaluationContext, field: string): FieldValue {
  switch (field) {
    case "request.method":
      return ctx.request.method;
    case "request.path":
      return ctx.request.path;
    case "request.route":
      return ctx.request.route;
    case "request.contentType":
      return ctx.request.contentType;
    case "request.bodySize":
      return ctx.request.bodySize;
    case "request.bodyKeys":
      return ctx.request.bodyKeys;
    case "request.queryKeys":
      return ctx.request.queryKeys;
    case "request.ip":
      return ctx.request.ip;
    case "request.country":
      return ctx.request.country?.toUpperCase();
    case "request.asn":
      return ctx.request.asn;
    case "request.userAgent":
      return ctx.request.userAgent ?? ctx.request.headers?.["user-agent"];
    case "identity.authenticated":
      return ctx.identity?.authenticated;
    case "identity.userId":
      return ctx.identity?.userId;
    case "identity.sessionId":
      return ctx.identity?.sessionId;
    case "identity.role":
      return ctx.identity?.role;
    case "identity.tenantId":
      return ctx.identity?.tenantId;
    case "identity.actorType":
      return ctx.identity?.actorType;
    case "session.riskLevel":
      return ctx.session?.riskLevel;
    case "session.riskScore":
      return ctx.session?.riskScore;
    case "operation.action":
      return ctx.operation?.action;
    case "operation.sensitivity":
      return ctx.operation?.sensitivity;
    case "operation.resourceType":
      return ctx.operation?.resourceType;
    case "operation.resourceTenantId":
      return ctx.operation?.resourceTenantId;
    case "deployment.id":
      return ctx.deployment?.id;
    case "deployment.version":
      return ctx.deployment?.version;
  }
  if (field.startsWith("request.query.")) return own(ctx.request.query, field.slice(14));
  if (field.startsWith("request.headers.")) return own(ctx.request.headers, field.slice(16).toLowerCase());
  if (field.startsWith("session.counters.")) return own(ctx.session?.counters, field.slice(17));
  return undefined;
}

/** Returns undefined when the field is absent from context, so the policy's onMissingContext rule decides. */
function compileLeaf(leaf: ConditionLeaf): Predicate {
  const { field, operator, value } = leaf;
  const set = Array.isArray(value) ? new Set(value) : undefined;
  const cidrs: Cidr[] = [];
  if (operator === "in-cidr" && Array.isArray(value))
    for (const v of value) {
      const parsed = parseCidr(v);
      if (parsed.ok) cidrs.push(parsed.value);
    }
  return (ctx) => {
    const actual = readField(ctx, field);
    if (operator === "exists") return actual !== undefined;
    if (actual === undefined) return undefined;
    switch (operator) {
      case "equals":
        return actual === value;
      case "not-equals":
        return actual !== value;
      case "in":
        return typeof actual === "string" && (set?.has(actual) ?? false);
      case "not-in":
        return typeof actual === "string" && !(set?.has(actual) ?? false);
      case "gt":
        return typeof actual === "number" && typeof value === "number" && actual > value;
      case "gte":
        return typeof actual === "number" && typeof value === "number" && actual >= value;
      case "lt":
        return typeof actual === "number" && typeof value === "number" && actual < value;
      case "lte":
        return typeof actual === "number" && typeof value === "number" && actual <= value;
      case "contains":
        if (typeof value !== "string") return false;
        return typeof actual === "string" ? actual.includes(value) : Array.isArray(actual) && actual.includes(value);
      case "starts-with":
        return typeof actual === "string" && typeof value === "string" && actual.startsWith(value);
      case "ends-with":
        return typeof actual === "string" && typeof value === "string" && actual.endsWith(value);
      case "intersects":
        return Array.isArray(actual) && set !== undefined && actual.some((v) => set.has(v));
      case "in-cidr": {
        // An address we cannot parse tells us nothing about its network, which is unknown rather than "outside".
        const ip = typeof actual === "string" ? parseIp(actual) : undefined;
        return ip && cidrs.some((c) => cidrContains(c, ip));
      }
    }
  };
}

/** Kleene three-valued logic: `undefined` = unknown because required context is missing. */
function compileNode(node: ConditionNode): Predicate {
  if ("all" in node) {
    const parts = node.all.map(compileNode);
    return (ctx) => {
      let unknown = false;
      for (const p of parts) {
        const r = p(ctx);
        if (r === false) return false;
        if (r === undefined) unknown = true;
      }
      return unknown ? undefined : true;
    };
  }
  if ("any" in node) {
    const parts = node.any.map(compileNode);
    return (ctx) => {
      let unknown = false;
      for (const p of parts) {
        const r = p(ctx);
        if (r === true) return true;
        if (r === undefined) unknown = true;
      }
      return unknown ? undefined : false;
    };
  }
  if ("not" in node) {
    const inner = compileNode(node.not);
    return (ctx) => {
      const r = inner(ctx);
      return r === undefined ? undefined : !r;
    };
  }
  return compileLeaf(node);
}

function walkLeaves(node: ConditionNode, depth: number, visit: (leaf: ConditionLeaf, depth: number) => void): number {
  if ("all" in node) return Math.max(...node.all.map((n) => walkLeaves(n, depth + 1, visit)));
  if ("any" in node) return Math.max(...node.any.map((n) => walkLeaves(n, depth + 1, visit)));
  if ("not" in node) return walkLeaves(node.not, depth + 1, visit);
  visit(node, depth);
  return depth;
}

/** Case-insensitive and trailing-slash tolerant, matching the default behaviour of Express/Fastify routers. */
export function compileRoutePattern(pattern: string): RegExp {
  const wildcard = pattern.endsWith("*");
  const body = (wildcard ? pattern.slice(0, -1) : pattern.replace(/\/+$/, ""))
    .split("/")
    .map((seg) => (seg.startsWith(":") ? "[^/]+" : seg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")))
    .join("/");
  return new RegExp(`^${body}${wildcard ? ".*" : "/?"}$`, "i");
}

const NEEDS_CANONICALIZATION = /%|\/\/|\/\.|\\|;/;

/**
 * Policies must see the path the way the most permissive router would resolve it, otherwise `/API//x/%2e%2e/y`
 * reaches a handler that a deny policy for `/api/y` never matched. Over-matching is the safe direction here:
 * allow actions cannot grant access, they can only exempt behavioral policies.
 */
export function canonicalizePath(path: string): string {
  if (!NEEDS_CANONICALIZATION.test(path)) return path;
  let p = path;
  for (let i = 0; i < 2 && p.includes("%"); i++) {
    try {
      const decoded = decodeURIComponent(p);
      if (decoded === p) break;
      p = decoded;
    } catch {
      break;
    }
  }
  const out: string[] = [];
  for (const raw of p.replace(/\\/g, "/").split("/")) {
    const seg = raw.split(";")[0] ?? "";
    if (seg === "" || seg === ".") continue;
    if (seg === "..") out.pop();
    else out.push(seg);
  }
  return `/${out.join("/")}`;
}

const METHOD_OVERRIDE_HEADERS = ["x-http-method-override", "x-http-method", "x-method-override"] as const;
const KNOWN_METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);

/**
 * Every method the host may end up dispatching this request as: routers serve HEAD from GET handlers, and
 * method-override middleware rewrites the verb after our listener hook has already run.
 */
export function effectiveMethods(request: EvaluationContext["request"]): string[] {
  const methods = [request.method.toUpperCase()];
  const add = (m: string | undefined) => {
    const upper = m?.toUpperCase();
    if (upper && KNOWN_METHODS.has(upper) && !methods.includes(upper)) methods.push(upper);
  };
  if (methods[0] === "HEAD") add("GET");
  for (const h of METHOD_OVERRIDE_HEADERS) add(request.headers?.[h]);
  add(request.query?._method);
  return methods;
}

export interface StaticValidation {
  ok: boolean;
  issues: ValidationIssue[];
  /** Earliest hook at which every referenced field can be present. */
  hook: Hook;
  requiredFields: string[];
  /** True when every referenced field and scope dimension is representable at an HTTP edge. */
  edgeRepresentable: boolean;
}

// Far above MAX_CONDITION_DEPTH and far below what the recursive schema parse can take before the stack runs out.
const MAX_PARSED_NESTING = 64;

/** Iterative on purpose: this is the guard for the recursive code that follows. */
function nestsDeeperThan(conditions: unknown, limit: number): boolean {
  let level: unknown[] = [conditions];
  for (let depth = 0; level.length > 0; depth++) {
    if (depth > limit) return true;
    const next: unknown[] = [];
    for (const node of level) {
      if (typeof node !== "object" || node === null) continue;
      for (const child of Object.values(node)) {
        if (Array.isArray(child)) for (const item of child) next.push(item);
        else next.push(child);
      }
    }
    level = next;
  }
  return false;
}

export function validatePolicyStatic(input: unknown): StaticValidation {
  const issues: ValidationIssue[] = [];
  const err = (code: string, message: string, path?: string) => issues.push({ code, message, path, severity: "error" });
  if (typeof input === "object" && input !== null && "conditions" in input && nestsDeeperThan(input.conditions, MAX_PARSED_NESTING)) {
    err("complexity", `Condition depth exceeds ${MAX_CONDITION_DEPTH}`, "conditions");
    return { ok: false, issues, hook: "request", requiredFields: [], edgeRepresentable: false };
  }
  const parsed = BundledPolicySchema.safeParse(input);
  if (!parsed.success) {
    for (const i of parsed.error.issues) err("schema", i.message, i.path.join("."));
    return { ok: false, issues, hook: "request", requiredFields: [], edgeRepresentable: false };
  }
  const policy = parsed.data;
  let hook: Hook = "request";
  let edge = true;
  const raise = (h: Hook) => {
    if (HOOK_ORDER[h] > HOOK_ORDER[hook]) hook = h;
  };
  const required = new Set<string>();
  let leaves = 0;

  if (policy.conditions) {
    const depth = walkLeaves(policy.conditions, 1, (leaf) => {
      leaves++;
      const spec: FieldSpec | undefined = resolveField(leaf.field);
      // `resolveField` indexes a plain object, so "__proto__" or "constructor" come back as something that is
      // not a spec; the operator table has no entry for it.
      const operators: readonly string[] | undefined = spec ? OPERATORS_BY_TYPE[spec.type] : undefined;
      if (!spec || !operators) return err("unknown-field", `Unsupported field "${leaf.field}"`, leaf.field);
      required.add(leaf.field);
      raise(spec.hook);
      if (!spec.edge) edge = false;
      if (!operators.includes(leaf.operator))
        return err("operator-type", `Operator "${leaf.operator}" is not valid for ${spec.type} field "${leaf.field}"`, leaf.field);
      if (leaf.operator === "exists") return;
      const v = leaf.value;
      const needsList = leaf.operator === "in" || leaf.operator === "not-in" || leaf.operator === "intersects" || leaf.operator === "in-cidr";
      if (v === undefined) return err("missing-value", `Operator "${leaf.operator}" requires a value`, leaf.field);
      if (needsList !== Array.isArray(v)) return err("value-shape", `Operator "${leaf.operator}" expects ${needsList ? "a list" : "a scalar"}`, leaf.field);
      if (!needsList) {
        const expected = spec.type === "string-set" || spec.type === "ip" ? "string" : spec.type;
        const actual: string = typeof v;
        if (actual !== expected) return err("value-type", `Field "${leaf.field}" expects a ${expected} value`, leaf.field);
      }
      const literals = Array.isArray(v) ? v : typeof v === "string" ? [v] : [];
      if (leaf.operator === "in-cidr") {
        if (!literals.length) return err("value-format", `Operator "in-cidr" needs at least one CIDR range`, leaf.field);
        for (const literal of literals) {
          const cidr = parseCidr(literal);
          if (!cidr.ok) err("value-format", `"${literal}" is not a valid CIDR range: ${cidr.error}`, leaf.field);
        }
        return;
      }
      const grammar = spec.value;
      if (grammar)
        for (const literal of literals)
          if (!grammar.test(literal)) err("value-format", `Field "${leaf.field}" expects ${grammar.hint}`, leaf.field);
    });
    if (depth > MAX_CONDITION_DEPTH) err("complexity", `Condition depth ${depth} exceeds ${MAX_CONDITION_DEPTH}`);
    if (leaves > MAX_CONDITION_LEAVES) err("complexity", `Condition has ${leaves} leaves, max ${MAX_CONDITION_LEAVES}`);
  }

  const s = policy.scope;
  if (s.roles?.length || s.tenantIds?.length || s.sessionIds?.length) {
    raise("identity");
    edge = false;
  }
  if (s.operations?.length) {
    raise("operation");
    edge = false;
  }
  if (s.deploymentIds?.length) edge = false;

  const a = policy.action;
  if (a.type === "rate-limit" && !a.rateLimit) err("action", "rate-limit requires action.rateLimit");
  if (a.type !== "rate-limit" && a.rateLimit) err("action", "action.rateLimit is only valid for rate-limit");
  if (a.type === "rate-limit" && a.rateLimit && a.rateLimit.key !== "ip" && a.rateLimit.key !== "global") raise("identity");
  if (a.type === "restrict-session") raise("identity");
  if (a.exempts && (a.type !== "allow" || policy.category !== "customer-exception"))
    err("action", "action.exempts is only valid on allow actions of customer-exception policies");
  if (a.type === "allow" && policy.category !== "customer-exception")
    err("authority", "Only customer-exception policies may allow; Immune never grants access on its own");
  if (policy.category === "customer-exception" && a.type !== "allow")
    err("authority", "customer-exception policies must use the allow action");
  if (policy.category === "customer-exception" && !a.exempts?.length)
    err("scope", "customer-exception must list the policy ids it exempts (bounded scope)");
  if (a.type === "quarantine" && policy.category !== "endpoint-quarantine")
    err("action", "quarantine action requires category endpoint-quarantine");
  if (policy.category === "endpoint-quarantine") {
    if (a.type !== "quarantine") err("action", "endpoint-quarantine policies must use the quarantine action");
    const scoped = s.routes?.length || s.operations?.length || s.sessionIds?.length || s.roles?.length || s.tenantIds?.length;
    if (!scoped) err("scope", "A quarantine must name routes, operations, sessions, roles or tenants; application-wide is not allowed here");
  }
  for (const r of s.routes ?? []) if (r === "/*" && policy.category !== "endpoint-quarantine" && ACTION_RANK[a.type] >= ACTION_RANK.deny)
    issues.push({ code: "blast-radius", message: "Blocking policy matches every route", path: "scope.routes", severity: "warning" });

  return { ok: !issues.some((i) => i.severity === "error"), issues, hook, requiredFields: [...required], edgeRepresentable: edge };
}

interface CompiledPolicy {
  policy: BundledPolicy;
  hook: Hook;
  methods?: Set<string>;
  routes?: RegExp[];
  operations?: Set<string>;
  deploymentIds?: Set<string>;
  tenantIds?: Set<string>;
  roles?: Set<string>;
  sessionIds?: Set<string>;
  predicate?: Predicate;
}

export interface CompiledPolicySet {
  size: number;
  rejected: { policyId: string; issues: ValidationIssue[] }[];
  /** hook -> method ("*" = any) -> candidates. Keeps per-request work proportional to applicable policies. */
  index: Record<Hook, Map<string, CompiledPolicy[]>>;
}

const toSet = (v?: string[]) => (v?.length ? new Set(v) : undefined);

/** Invalid policies are dropped and reported, never thrown: a malformed bundle entry must not crash the host app. */
export function compilePolicies(policies: readonly unknown[]): CompiledPolicySet {
  const index = Object.fromEntries(HOOKS.map((h) => [h, new Map<string, CompiledPolicy[]>()])) as CompiledPolicySet["index"];
  const rejected: CompiledPolicySet["rejected"] = [];
  let size = 0;
  for (const raw of policies) {
    const v = validatePolicyStatic(raw);
    if (!v.ok) {
      const id = typeof raw === "object" && raw !== null && "id" in raw ? String(raw.id) : "<unknown>";
      rejected.push({ policyId: id, issues: v.issues });
      continue;
    }
    const policy = BundledPolicySchema.parse(raw);
    const compiled: CompiledPolicy = {
      policy,
      hook: v.hook,
      methods: toSet(policy.scope.methods),
      routes: policy.scope.routes?.length ? policy.scope.routes.map(compileRoutePattern) : undefined,
      operations: toSet(policy.scope.operations),
      deploymentIds: toSet(policy.scope.deploymentIds),
      tenantIds: toSet(policy.scope.tenantIds),
      roles: toSet(policy.scope.roles),
      sessionIds: toSet(policy.scope.sessionIds),
      predicate: policy.conditions ? compileNode(policy.conditions) : undefined,
    };
    const byMethod = index[v.hook];
    for (const m of compiled.methods ?? ["*"]) {
      const list = byMethod.get(m);
      if (list) list.push(compiled);
      else byMethod.set(m, [compiled]);
    }
    size++;
  }
  return { size, rejected, index };
}

function inScope(c: CompiledPolicy, ctx: EvaluationContext, path: string): boolean | undefined {
  const route = ctx.request.route;
  if (c.routes && !c.routes.some((r) => r.test(path) || (route !== undefined && r.test(route)))) return false;
  if (c.deploymentIds && !(ctx.deployment?.id !== undefined && c.deploymentIds.has(ctx.deployment.id))) return false;
  let unknown = false;
  const dim = (set: Set<string> | undefined, value: string | undefined) => {
    if (!set) return true;
    if (value === undefined) {
      unknown = true;
      return true;
    }
    return set.has(value);
  };
  if (!dim(c.operations, ctx.operation?.action)) return false;
  if (!dim(c.tenantIds, ctx.identity?.tenantId)) return false;
  if (!dim(c.roles, ctx.identity?.role)) return false;
  if (!dim(c.sessionIds, ctx.identity?.sessionId)) return false;
  return unknown ? undefined : true;
}

function rateKey(c: CompiledPolicy, ctx: EvaluationContext): string | undefined {
  const k = c.policy.action.rateLimit?.key;
  const subject =
    k === "global" ? "*" : k === "ip" ? ctx.request.ip : k === "user" ? ctx.identity?.userId : ctx.identity?.sessionId;
  return subject === undefined ? undefined : `${c.policy.id}:${subject}`;
}

export interface EvaluateOptions {
  rateLimiter?: RateLimiter;
  /** Actions the calling hook can actually carry out. Unsupported actions use `action.fallback`. */
  supportsStepUp?: boolean;
}

const ALLOW: Decision = Object.freeze({ action: "allow", matches: [] }) as Decision;

/**
 * Evaluates the policies whose earliest hook is exactly `hook`. Callers invoke once per hook as context
 * becomes available, so a policy is never evaluated twice for one request.
 */
export function evaluate(set: CompiledPolicySet, ctx: EvaluationContext, hook: Hook, opts: EvaluateOptions = {}): Decision {
  const byMethod = set.index[hook];
  if (byMethod.size === 0) return ALLOW;
  const path = canonicalizePath(ctx.request.path);
  const canonical: EvaluationContext = path === ctx.request.path ? ctx : { ...ctx, request: { ...ctx.request, path } };

  const matched: CompiledPolicy[] = [];
  const seen = new Set<CompiledPolicy>();
  for (const method of [...effectiveMethods(ctx.request), "*"]) {
    const list = byMethod.get(method);
    if (!list) continue;
    for (const c of list) {
      if (seen.has(c)) continue;
      seen.add(c);
      if (c.policy.expiresAt !== undefined && c.policy.expiresAt <= ctx.now) continue;
      const scope = inScope(c, canonical, path);
      if (scope === false) continue;
      const cond = c.predicate ? c.predicate(canonical) : true;
      if (cond === false) continue;
      if ((scope === undefined || cond === undefined) && c.policy.onMissingContext !== "match") continue;
      matched.push(c);
    }
  }
  if (matched.length === 0) return ALLOW;

  const exempted = new Map<string, string>();
  for (const c of matched) {
    if (c.policy.category !== "customer-exception" || c.policy.mode !== "enforce") continue;
    for (const id of c.policy.action.exempts ?? []) exempted.set(id, c.policy.id);
  }

  const matches: PolicyMatch[] = [];
  let winner: { c: CompiledPolicy; action: ActionType; retryAfter?: number } | undefined;
  for (const c of matched) {
    const p = c.policy;
    const suppressedBy = EXEMPTIBLE.has(p.category) ? exempted.get(p.id) : undefined;
    let action: ActionType = p.action.type;
    let retryAfter: number | undefined;

    if (!suppressedBy && action === "rate-limit" && p.action.rateLimit) {
      const key = rateKey(c, canonical);
      if (key === undefined || !opts.rateLimiter) continue;
      // Shadow policies still count, so the shadow report reflects what enforcement would have done.
      const r = opts.rateLimiter.hit(key, p.action.rateLimit.limit, p.action.rateLimit.windowSeconds, ctx.now);
      if (r.allowed) continue;
      retryAfter = r.retryAfterSeconds;
    }
    if (action === "require-step-up-auth" && !opts.supportsStepUp) action = p.action.fallback === "observe" ? "observe" : "deny";

    matches.push({ policyId: p.id, revision: p.revision, category: p.category, action, mode: p.mode, incidentId: p.incidentId, suppressedBy });
    if (suppressedBy || p.mode !== "enforce") continue;

    const better =
      !winner ||
      ACTION_RANK[action] > ACTION_RANK[winner.action] ||
      (ACTION_RANK[action] === ACTION_RANK[winner.action] &&
        (CATEGORY_RANK[p.category] > CATEGORY_RANK[winner.c.policy.category] ||
          (CATEGORY_RANK[p.category] === CATEGORY_RANK[winner.c.policy.category] &&
            (p.priority > winner.c.policy.priority ||
              (p.priority === winner.c.policy.priority && p.id < winner.c.policy.id)))));
    if (better) winner = { c, action, retryAfter };
  }

  if (!winner) return { action: "allow", matches };
  const p = winner.c.policy;
  return {
    action: winner.action,
    policyId: p.id,
    policyRevision: p.revision,
    incidentId: p.incidentId,
    retryAfterSeconds: winner.retryAfter,
    restrictSessionSeconds: winner.action === "restrict-session" ? (p.action.durationSeconds ?? 900) : undefined,
    matches,
  };
}

export const BLOCKING_ACTIONS: ReadonlySet<ActionType> = new Set(["deny", "quarantine", "rate-limit", "restrict-session", "require-step-up-auth"]);

export function isBlocking(decision: Decision): boolean {
  return BLOCKING_ACTIONS.has(decision.action);
}

/** Conflicts the compiler reports before a policy may be approved. */
export function findConflicts(candidate: BundledPolicy, existing: readonly BundledPolicy[]): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  if (candidate.category === "customer-exception") {
    for (const id of candidate.action.exempts ?? []) {
      const target = existing.find((p) => p.id === id);
      if (!target) issues.push({ code: "exempt-unknown", message: `Exempted policy "${id}" does not exist`, severity: "error" });
      else if (!EXEMPTIBLE.has(target.category))
        issues.push({ code: "exempt-mandatory", message: `Policy "${id}" (${target.category}) is a mandatory restriction and cannot be exempted`, severity: "error" });
    }
  }
  if (existing.some((p) => p.id === candidate.id && p.revision >= candidate.revision))
    issues.push({ code: "revision", message: `Revision ${candidate.revision} is not newer than the existing revision`, severity: "error" });
  return issues;
}
