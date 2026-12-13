import { canonicalPath, canonicalText } from "@fence/traffic-funnel/canonical";
import { matchSignatures } from "@fence/traffic-funnel/signatures";
import {
  ALARM_GOALS,
  ALARM_SEVERITY,
  type AlarmConfig,
  type AlarmEntry,
  type AlarmId,
  type AlarmKeyKind,
  type BaselineWindow,
  DEFAULT_ALARM_CONFIG,
  type InactiveAlarm,
  type SourceCapabilities,
  type Trigger,
} from "./types";
import { buildWindow, type Item, lowerBound, toItems, upperBound } from "./window";

export interface EvaluateInput {
  /** Entries already in the raw buffer before this batch (any order; older than the buffer TTL may be included). */
  history: readonly AlarmEntry[];
  /** The batch being ingested. Only these entries can trigger. */
  fresh: readonly AlarmEntry[];
  /** Closed traffic-funnel windows, oldest first. */
  baseline: readonly BaselineWindow[];
  capabilities: SourceCapabilities;
}

export interface EvaluateOutput {
  triggers: Trigger[];
  /** Alarms that could not be evaluated for this batch, and why: a zero is then not "nothing happened". */
  inactive: InactiveAlarm[];
}

/** Firewall actions after which the request never reached the application. */
const WAF_STOPPED = new Set(["deny", "challenge", "rate_limit"]);
const stoppedByWaf = (e: AlarmEntry): boolean => e.wafAction !== undefined && WAF_STOPPED.has(e.wafAction);
/**
 * A stage-1 signature match. Once the funnel bans an address it reports "ip-banned" first, which would hide a payload
 * the banned address still got through; the signatures are re-run for those.
 */
export function signatureRuleOf(e: AlarmEntry): string | undefined {
  if (e.funnel?.reason === "static-signature") return e.funnel.ruleId ?? "static-signature";
  if (e.funnel?.reason === "ip-banned") return matchSignatures(e)?.id;
  return undefined;
}
const is2xx = (s: number) => s >= 200 && s < 300;
const is5xx = (s: number) => s >= 500 && s < 600;

function groupBy(items: readonly Item[], key: (i: Item) => string | null): Map<string, Item[]> {
  const out = new Map<string, Item[]>();
  for (const item of items) {
    const k = key(item);
    if (k === null) continue;
    const list = out.get(k);
    if (list) list.push(item);
    else out.set(k, [item]);
  }
  return out;
}

function trigger(alarm: AlarmId, key: string, keyKind: AlarmKeyKind, anchor: Item, windowItems: readonly Item[], reason: string, metrics: Trigger["metrics"], config: AlarmConfig): Trigger {
  return {
    alarm,
    key,
    keyKind,
    severity: ALARM_SEVERITY[alarm],
    at: anchor.e.timestamp,
    reason,
    metrics,
    goal: ALARM_GOALS[alarm],
    window: buildWindow(windowItems, anchor, config.window),
    openIncident: alarm === "A2",
  };
}

/**
 * First fresh qualifying item at which `test` holds over the qualifying items in [ts - span, ts]. Scans each fresh
 * anchor once; `test` sees the slice, so callers keep it linear in the slice.
 */
function firstCrossing(qualifying: readonly Item[], spanMs: number, test: (slice: readonly Item[]) => boolean): Item | null {
  for (let i = 0; i < qualifying.length; i++) {
    const anchor = qualifying[i];
    if (!anchor?.fresh) continue;
    const start = lowerBound(qualifying, anchor.e.timestamp - spanMs);
    const end = upperBound(qualifying, anchor.e.timestamp);
    if (test(qualifying.slice(start, end))) return anchor;
  }
  return null;
}

function distinct(slice: readonly Item[], key: (i: Item) => string): Map<string, number> {
  const counts = new Map<string, number>();
  for (const i of slice) counts.set(key(i), (counts.get(key(i)) ?? 0) + 1);
  return counts;
}

/* ───────────── A1: firewall rate limit ───────────── */

function rateLimitBlock(byNetwork: Map<string, Item[]>, config: AlarmConfig): Trigger[] {
  const out: Trigger[] = [];
  const { spanMs, minRateLimited } = config.rateLimit;
  for (const [network, all] of byNetwork) {
    const limited = all.filter((i) => i.e.wafAction === "rate_limit");
    const anchor = firstCrossing(limited, spanMs, (slice) => slice.length >= minRateLimited);
    if (!anchor) continue;
    const count = upperBound(limited, anchor.e.timestamp) - lowerBound(limited, anchor.e.timestamp - spanMs);
    out.push(trigger("A1", network, "network", anchor, all, `${count} requests from ${network} were rate-limited by the firewall within ${spanMs / 1000}s`, { rateLimited: count, spanSeconds: spanMs / 1000, wafRuleId: anchor.e.wafRuleId ?? "" }, config));
  }
  return out;
}

/* ───────────── A2: signature reached the application ───────────── */

function signatureReached(byNetwork: Map<string, Item[]>, config: AlarmConfig): Trigger[] {
  const out: Trigger[] = [];
  for (const [network, all] of byNetwork) {
    const hits = all.filter((i) => signatureRuleOf(i.e) !== undefined && !stoppedByWaf(i.e) && (is2xx(i.e.status) || is5xx(i.e.status)));
    for (const [route, routeHits] of groupBy(hits, (i) => i.route)) {
      const anchor = routeHits.find((i) => i.fresh && routeHits.indexOf(i) + 1 >= config.signatureReached.minHits);
      if (!anchor) continue;
      const routeItems = all.filter((i) => i.route === route);
      out.push(
        trigger("A2", `${network} ${route}`, "network+route", anchor, routeItems, `${anchor.e.method} ${route} from ${network} matched signature ${signatureRuleOf(anchor.e) ?? "?"} and was answered ${anchor.e.status}`, {
          hits: routeHits.length,
          answered2xx: routeHits.filter((i) => is2xx(i.e.status)).length,
          answered5xx: routeHits.filter((i) => is5xx(i.e.status)).length,
          ruleId: signatureRuleOf(anchor.e) ?? "",
        }, config),
      );
    }
  }
  return out;
}

/* ───────────── A3: distributed credential stuffing ───────────── */

export function isAuthRoute(route: string, tokens: readonly string[]): boolean {
  return route
    .toLowerCase()
    .split("/")
    .some((segment) => tokens.some((t) => segment === t || segment.startsWith(`${t}.`) || segment.startsWith(`${t}-`) || segment.endsWith(`-${t}`) || segment.endsWith(`_${t}`)));
}

function credentialStuffing(items: readonly Item[], config: AlarmConfig): Trigger[] {
  const c = config.credentialStuffing;
  const failures = items.filter((i) => (i.e.status === 401 || i.e.status === 403) && !stoppedByWaf(i.e) && isAuthRoute(i.route, c.authRouteTokens));
  const out: Trigger[] = [];
  for (const [route, routeFailures] of groupBy(failures, (i) => i.route)) {
    let stats = { ips: 0, top: 0 };
    const anchor = firstCrossing(routeFailures, c.spanMs, (slice) => {
      if (slice.length < c.minFailures) return false;
      const perIp = distinct(slice, (i) => i.e.ip);
      const top = Math.max(...perIp.values());
      stats = { ips: perIp.size, top };
      return perIp.size >= c.minDistinctIps && top / slice.length <= c.maxTopIpShare;
    });
    if (!anchor) continue;
    const count = upperBound(routeFailures, anchor.e.timestamp) - lowerBound(routeFailures, anchor.e.timestamp - c.spanMs);
    out.push(
      trigger("A3", route, "route", anchor, items.filter((i) => i.route === route), `${count} authentication failures on ${route} from ${stats.ips} addresses within ${c.spanMs / 1000}s; the busiest address sent ${stats.top}`, {
        failures: count,
        distinctIps: stats.ips,
        topIpFailures: stats.top,
        spanSeconds: c.spanMs / 1000,
      }, config),
    );
  }
  return out;
}

/* ───────────── A4: scanning / enumeration ───────────── */

const SCAN_REASONS = new Set(["unknown-endpoint", "unexpected-method"]);

function scanning(byNetwork: Map<string, Item[]>, config: AlarmConfig): Trigger[] {
  const c = config.scanning;
  const out: Trigger[] = [];
  for (const [network, all] of byNetwork) {
    const misses = all.filter((i) => i.e.status === 404 || i.e.status === 405 || SCAN_REASONS.has(i.e.funnel?.reason ?? ""));
    let paths = 0;
    const anchor = firstCrossing(misses, c.spanMs, (slice) => {
      if (slice.length < c.minHits) return false;
      paths = distinct(slice, (i) => i.e.path).size;
      return paths >= c.minDistinctPaths;
    });
    if (!anchor) continue;
    const count = upperBound(misses, anchor.e.timestamp) - lowerBound(misses, anchor.e.timestamp - c.spanMs);
    out.push(trigger("A4", network, "network", anchor, all, `${count} requests from ${network} to ${paths} distinct missing or unexpected paths within ${c.spanMs / 1000}s`, { misses: count, distinctPaths: paths, spanSeconds: c.spanMs / 1000 }, config));
  }
  return out;
}

/* ───────────── A5: route 5xx spike vs baseline ───────────── */

interface RouteBaseline {
  windows: number;
  total: number;
  errors: number;
}

function routeBaseline(baseline: readonly BaselineWindow[], route: string, before: number): RouteBaseline {
  const out = { windows: 0, total: 0, errors: 0 };
  for (const w of baseline) {
    if (w.end > before || w.routes === undefined) continue;
    out.windows += 1;
    const r = w.routes[route];
    if (r) {
      out.total += r.total;
      out.errors += r.errors5xx;
    }
  }
  return out;
}

function errorSpike(items: readonly Item[], baseline: readonly BaselineWindow[], config: AlarmConfig, inactive: InactiveAlarm[]): Trigger[] {
  const c = config.errorSpike;
  const out: Trigger[] = [];
  const thin: string[] = [];
  for (const [route, routeItems] of groupBy(items, (i) => i.route)) {
    const errors = routeItems.filter((i) => is5xx(i.e.status));
    let detail = { errors: 0, total: 0, review: 0, rate: 0, baseRate: 0, baseWindows: 0 };
    const anchor = firstCrossing(errors, c.spanMs, (slice) => {
      if (slice.length < c.minErrors) return false;
      const last = slice[slice.length - 1];
      if (!last) return false;
      const from = last.e.timestamp - c.spanMs;
      const span = routeItems.slice(lowerBound(routeItems, from), upperBound(routeItems, last.e.timestamp));
      const review = span.filter((i) => i.e.funnel?.verdict === "review").length;
      const base = routeBaseline(baseline, route, from);
      const rate = slice.length / Math.max(1, span.length);
      if (base.windows < c.minBaselineWindows || base.total < c.minBaselineRequests) {
        if (!thin.includes(route)) thin.push(route);
        return false;
      }
      const baseRate = base.errors / base.total;
      detail = { errors: slice.length, total: span.length, review, rate, baseRate, baseWindows: base.windows };
      return review >= c.minReviewCooccurring && rate >= Math.max(baseRate * c.factor, baseRate + c.minDelta);
    });
    if (!anchor) continue;
    out.push(
      trigger("A5", route, "route", anchor, routeItems, `${route}: ${detail.errors} of ${detail.total} requests answered 5xx within ${c.spanMs / 1000}s (${(detail.rate * 100).toFixed(1)}% vs baseline ${(detail.baseRate * 100).toFixed(1)}% over ${detail.baseWindows} windows), with ${detail.review} requests sent to review`, {
        errors5xx: detail.errors,
        requests: detail.total,
        rate: Number(detail.rate.toFixed(4)),
        baselineRate: Number(detail.baseRate.toFixed(4)),
        baselineWindows: detail.baseWindows,
        reviewed: detail.review,
      }, config),
    );
  }
  if (thin.length > 0) inactive.push({ alarm: "A5", why: `A 5xx burst was seen on ${thin.slice(0, 5).join(", ")} but the route has fewer than ${c.minBaselineWindows} baseline windows or ${c.minBaselineRequests} baseline requests; not fired.` });
  return out;
}

/* ───────────── A6: evasion after block ───────────── */

const blocked = (e: AlarmEntry): boolean =>
  (e.wafAction !== undefined && (e.wafAction === "deny" || e.wafAction === "challenge")) || ((e.status === 403 || e.status === 406) && signatureRuleOf(e) !== undefined);

export const canonicalKey = (e: Pick<AlarmEntry, "path" | "query">): string => `${canonicalPath(e.path)}?${canonicalText(e.query ?? "")}`;
export const rawKey = (e: Pick<AlarmEntry, "method" | "path" | "query">): string => `${e.method} ${e.path}?${e.query ?? ""}`;

function evasion(byNetwork: Map<string, Item[]>, config: AlarmConfig): Trigger[] {
  const c = config.evasion;
  const out: Trigger[] = [];
  for (const [network, all] of byNetwork) {
    let fired: Trigger | null = null;
    for (let b = 0; b < all.length && !fired; b++) {
      const block = all[b];
      if (!block || !blocked(block.e)) continue;
      const target = canonicalKey(block.e);
      const original = rawKey(block.e);
      const variants = new Set<string>();
      let reached = 0;
      const end = upperBound(all, block.e.timestamp + c.afterBlockMs);
      for (let i = b + 1; i < end; i++) {
        const item = all[i];
        if (!item) continue;
        const raw = rawKey(item.e);
        if (raw === original || canonicalKey(item.e) !== target || variants.has(raw)) continue;
        variants.add(raw);
        if (is2xx(item.e.status)) reached += 1;
        if (variants.size >= c.minVariants && item.fresh) {
          fired = trigger("A6", network, "network", item, all, `${network} sent ${variants.size} variants of a request blocked at ${new Date(block.e.timestamp).toISOString()} (${block.e.method} ${block.e.path}); ${reached} were answered 2xx`, {
            variants: variants.size,
            answered2xx: reached,
            blockedAt: block.e.timestamp,
            blockedMethod: block.e.method,
            blockedPath: block.e.path,
            blockedBy: block.e.wafAction ? `waf:${block.e.wafAction}${block.e.wafRuleId ? `:${block.e.wafRuleId}` : ""}` : `status:${block.e.status}`,
          }, config);
          break;
        }
      }
    }
    if (fired) out.push(fired);
  }
  return out;
}

/* ───────────── A7: review-rate spike vs baseline ───────────── */

function reviewSpike(items: readonly Item[], baseline: readonly BaselineWindow[], config: AlarmConfig, inactive: InactiveAlarm[]): Trigger[] {
  const c = config.reviewSpike;
  const reviews = items.filter((i) => i.e.funnel?.verdict === "review");
  let detail = { review: 0, total: 0, rate: 0, baseRate: 0, windows: 0 };
  let thin = false;
  const anchor = firstCrossing(reviews, c.spanMs, (slice) => {
    if (slice.length < c.minReview) return false;
    const last = slice[slice.length - 1];
    if (!last) return false;
    const from = last.e.timestamp - c.spanMs;
    const total = upperBound(items, last.e.timestamp) - lowerBound(items, from);
    if (total < c.minTotal) return false;
    const before = baseline.filter((w) => w.end <= from);
    const baseTotal = before.reduce((s, w) => s + w.total, 0);
    if (before.length < c.minBaselineWindows || baseTotal < c.minBaselineRequests) {
      thin = true;
      return false;
    }
    const baseRate = before.reduce((s, w) => s + w.review, 0) / baseTotal;
    const rate = slice.length / total;
    detail = { review: slice.length, total, rate, baseRate, windows: before.length };
    return rate >= Math.max(baseRate * c.factor, baseRate + c.minDelta);
  });
  if (thin && !anchor) inactive.push({ alarm: "A7", why: `The review rate rose but the funnel has fewer than ${c.minBaselineWindows} closed windows or ${c.minBaselineRequests} requests of baseline; not fired.` });
  if (!anchor) return [];
  return [
    trigger("A7", "app", "app", anchor, reviews, `${detail.review} of ${detail.total} requests sent to review within ${c.spanMs / 1000}s (${(detail.rate * 100).toFixed(1)}% vs baseline ${(detail.baseRate * 100).toFixed(1)}% over ${detail.windows} windows)`, {
      reviewed: detail.review,
      requests: detail.total,
      rate: Number(detail.rate.toFixed(4)),
      baselineRate: Number(detail.baseRate.toFixed(4)),
      baselineWindows: detail.windows,
    }, config),
  ];
}

/** Alarms a source can never evaluate, independent of the traffic. */
export function staticInactive(capabilities: SourceCapabilities): InactiveAlarm[] {
  const out: InactiveAlarm[] = [];
  if (!capabilities.wafAction) out.push({ alarm: "A1", why: "This source does not carry the firewall action (Vercel `proxy.wafAction`); a bare 429 is never read as a firewall rate limit." });
  if (!capabilities.wafAction) out.push({ alarm: "A6", why: "Partial: without the firewall action only requests answered 403/406 that matched a stage-1 signature count as blocked." });
  if (!capabilities.review) {
    out.push({ alarm: "A5", why: "The funnel cannot send requests to stage-3 review with this source and profile, and A5 requires reviewed requests on the route." });
    out.push({ alarm: "A7", why: "The funnel cannot send requests to stage-3 review with this source and profile." });
  }
  if (!capabilities.query) out.push({ alarm: "A2", why: "Partial: this source has no query string, so only path and user-agent signatures can match." });
  return out;
}

/**
 * Pure and deterministic: no clock, no I/O, no LLM. Every window is anchored on event timestamps, and only entries
 * of the fresh batch can trigger, so re-evaluating the buffer does not re-fire old evidence (the caller's cooldown
 * is the second line).
 */
export function evaluateAlarms(input: EvaluateInput, config: AlarmConfig = DEFAULT_ALARM_CONFIG): EvaluateOutput {
  const inactive = staticInactive(input.capabilities);
  if (input.fresh.length === 0) return { triggers: [], inactive };
  const items = toItems(input.history, input.fresh, config);
  const byNetwork = groupBy(items, (i) => i.network);
  const triggers: Trigger[] = [];
  if (input.capabilities.wafAction) triggers.push(...rateLimitBlock(byNetwork, config));
  triggers.push(...signatureReached(byNetwork, config));
  triggers.push(...credentialStuffing(items, config));
  triggers.push(...scanning(byNetwork, config));
  if (input.capabilities.review) {
    triggers.push(...errorSpike(items, input.baseline, config, inactive));
    triggers.push(...reviewSpike(items, input.baseline, config, inactive));
  }
  triggers.push(...evasion(byNetwork, config));
  return { triggers, inactive };
}

