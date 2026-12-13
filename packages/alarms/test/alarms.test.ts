import { describe, expect, it } from "vitest";
import { candidatesFor } from "../src/candidates";
import { evaluateAlarms, type EvaluateInput } from "../src/index";
import { redactEntry, redactQuery } from "../src/redact";
import { type AlarmEntry, type BaselineWindow, DEFAULT_ALARM_CONFIG, type SourceCapabilities } from "../src/types";

const T0 = 1_800_000_000_000;
const ALL: SourceCapabilities = { wafAction: true, query: true, review: true };

function entry(over: Partial<AlarmEntry> = {}): AlarmEntry {
  return { timestamp: T0, ip: "203.0.113.7", method: "GET", path: "/", status: 200, userAgent: "Mozilla/5.0 Chrome/131.0", funnel: { stage: 2, verdict: "allow", reason: "expected" }, ...over };
}

function run(fresh: AlarmEntry[], over: Partial<EvaluateInput> = {}) {
  return evaluateAlarms({ history: [], fresh, baseline: [], capabilities: ALL, ...over });
}

const alarms = (fresh: AlarmEntry[], over: Partial<EvaluateInput> = {}) => run(fresh, over).triggers.map((t) => t.alarm);

describe("A1 rate-limit block", () => {
  const limited = (i: number, over: Partial<AlarmEntry> = {}) => entry({ timestamp: T0 + i * 1000, path: "/api/search", query: `q=item${i}`, status: 429, wafAction: "rate_limit", wafRuleId: "rule_x", userAgent: "python-requests/2.31", ...over });

  it("fires on firewall rate-limit actions against one network, keyed by the /24", () => {
    const out = run([entry({ timestamp: T0 - 5000, path: "/api/search", userAgent: "python-requests/2.31" }), limited(1), limited(2, { ip: "203.0.113.9" }), limited(3)]);
    const t = out.triggers.find((x) => x.alarm === "A1");
    expect(t?.key).toBe("203.0.113.0/24");
    expect(t?.at).toBe(T0 + 3000);
    expect(t?.metrics.rateLimited).toBe(3);
    // max(10s, time since the actor's first entry in the last 2 min) before the trigger.
    expect(t?.window.from).toBe(T0 + 3000 - 10_000);
    expect(t?.window.entries).toHaveLength(4);
  });

  it("never reads a bare 429 as a firewall rate limit", () => {
    expect(alarms([1, 2, 3, 4, 5].map((i) => limited(i, { wafAction: undefined })))).not.toContain("A1");
  });

  it("is inactive for a source without the firewall action", () => {
    const out = run([1, 2, 3].map((i) => limited(i)), { capabilities: { ...ALL, wafAction: false } });
    expect(out.triggers.map((t) => t.alarm)).not.toContain("A1");
    expect(out.inactive.map((i) => i.alarm)).toContain("A1");
  });

  it("only fires from the fresh batch: buffered history alone does not re-fire", () => {
    const history = [1, 2, 3].map((i) => limited(i));
    expect(alarms([entry({ timestamp: T0 + 4000, ip: "198.51.100.1" })], { history })).not.toContain("A1");
    // A delayed batch is evaluated on event time: the window is the same as if it had come on time.
    const late = run([limited(3)], { history: [limited(1), limited(2)] }).triggers.find((t) => t.alarm === "A1");
    expect(late?.window.to).toBe(T0 + 3000);
  });

  it("offers a content-based candidate, never an IP ban", () => {
    const out = run([1, 2, 3].map((i) => limited(i)));
    const t = out.triggers.find((x) => x.alarm === "A1");
    if (!t) throw new Error("no trigger");
    const candidates = candidatesFor(t, "alarm:test");
    expect(candidates.length).toBeGreaterThan(0);
    expect(JSON.stringify(candidates)).not.toContain("request.ip");
    expect(candidates[0]?.proposal.conditions).toEqual({ field: "request.userAgent", operator: "contains", value: "python-requests" });
    expect(candidates.every((c) => c.proposal.suggestedMode === "shadow")).toBe(true);
  });
});

describe("A2 signature reached the application", () => {
  const sqli = (over: Partial<AlarmEntry> = {}) => entry({ path: "/api/items", query: "id=1%27%20union%20select%20password%20from%20users", status: 200, funnel: { stage: 1, verdict: "block", reason: "static-signature", ruleId: "sqli.union-select" }, ...over });

  it("fires on a stage-1 match answered 2xx or 5xx, keyed by network and route, and opens an incident", () => {
    const out = run([sqli()]);
    const t = out.triggers.find((x) => x.alarm === "A2");
    expect(t?.key).toBe("203.0.113.0/24 /api/items");
    expect(t?.severity).toBe("critical");
    expect(t?.openIncident).toBe(true);
    expect(alarms([sqli({ status: 500 })])).toContain("A2");
  });

  it("still sees the payload of an address the funnel has already banned", () => {
    expect(alarms([sqli({ funnel: { stage: 1, verdict: "block", reason: "ip-banned", ruleId: "ban.active" } })])).toContain("A2");
    expect(alarms([entry({ path: "/api/items", query: "id=7", funnel: { stage: 1, verdict: "block", reason: "ip-banned", ruleId: "ban.active" } })])).not.toContain("A2");
  });

  it("does not fire when the request was refused", () => {
    expect(alarms([sqli({ status: 403 })])).not.toContain("A2");
    expect(alarms([sqli({ status: 200, wafAction: "deny" })])).not.toContain("A2");
  });

  it("offers a payload rule scoped to the route", () => {
    const t = run([sqli()]).triggers.find((x) => x.alarm === "A2");
    if (!t) throw new Error("no trigger");
    const [first] = candidatesFor(t, "alarm:test");
    expect(first?.proposal.scope.routes).toEqual(["/api/items"]);
    expect(first?.proposal.conditions).toEqual({ field: "request.query.id", operator: "contains", value: "union select" });
  });
});

describe("A3 distributed credential stuffing", () => {
  const fail = (i: number, over: Partial<AlarmEntry> = {}) => entry({ timestamp: T0 + i * 2000, ip: `198.51.${i}.10`, method: "POST", path: "/api/login", status: 401, userAgent: "okhttp/4.9", asn: 64500 + (i % 2), ...over });

  it("fires on many low-volume addresses failing on an auth route", () => {
    const out = run(Array.from({ length: 24 }, (_, i) => fail(i)));
    const t = out.triggers.find((x) => x.alarm === "A3");
    expect(t?.key).toBe("/api/login");
    expect(t?.metrics.distinctIps).toBeGreaterThanOrEqual(8);
    if (!t) throw new Error("no trigger");
    const candidates = candidatesFor(t, "alarm:test");
    expect(candidates.map((c) => c.proposal.action.type)).toEqual(["require-step-up-auth", "require-step-up-auth", "require-step-up-auth"]);
    expect(candidates[1]?.proposal.conditions).toEqual({ field: "request.asn", operator: "in", value: ["64500"] });
  });

  it("does not fire when one address does most of it (that is brute force, A1/A4 territory)", () => {
    expect(alarms(Array.from({ length: 24 }, (_, i) => fail(i, { ip: i < 16 ? "198.51.0.10" : `198.51.${i}.10` })))).not.toContain("A3");
  });

  it("ignores routes that are not auth-like", () => {
    expect(alarms(Array.from({ length: 24 }, (_, i) => fail(i, { path: "/api/items" })))).not.toContain("A3");
  });
});

describe("A4 scanning", () => {
  const probe = (i: number, over: Partial<AlarmEntry> = {}) => entry({ timestamp: T0 + i * 500, path: `/probe${i}/.env`, status: 404, userAgent: "Mozilla/5.0 zgrab/0.x", ...over });

  it("fires on a burst of misses to distinct paths from one network", () => {
    const out = run(Array.from({ length: 22 }, (_, i) => probe(i)));
    const t = out.triggers.find((x) => x.alarm === "A4");
    expect(t?.key).toBe("203.0.113.0/24");
    if (!t) throw new Error("no trigger");
    const candidates = candidatesFor(t, "alarm:test");
    expect(candidates[0]?.basis).toContain("probed path prefixes");
    expect(JSON.stringify(candidates)).not.toContain("request.ip");
  });

  it("does not fire on repeated misses of one path", () => {
    expect(alarms(Array.from({ length: 30 }, (_, i) => probe(i, { path: "/favicon.ico" })))).not.toContain("A4");
  });
});

describe("A5 route 5xx spike", () => {
  const baseline = (routes: Record<string, { total: number; errors5xx: number }>, n = 4): BaselineWindow[] =>
    Array.from({ length: n }, (_, i) => ({ start: T0 - (n - i + 1) * 300_000, end: T0 - (n - i) * 300_000, total: 400, review: 4, routes }));
  const burst = () => [
    ...Array.from({ length: 12 }, (_, i) => entry({ timestamp: T0 + i * 1000, path: "/api/report", status: 500 })),
    entry({ timestamp: T0 + 500, path: "/api/report", funnel: { stage: 3, verdict: "review", reason: "rare-route" } }),
  ];

  it("fires against a baseline and with reviewed requests on the route", () => {
    const t = run(burst(), { baseline: baseline({ "/api/report": { total: 100, errors5xx: 1 } }) }).triggers.find((x) => x.alarm === "A5");
    expect(t?.key).toBe("/api/report");
    if (!t) throw new Error("no trigger");
    expect(candidatesFor(t, "alarm:test")[0]?.proposal.category).toBe("endpoint-quarantine");
  });

  it("reports itself inactive instead of firing on a thin baseline", () => {
    const out = run(burst(), { baseline: baseline({ "/api/report": { total: 100, errors5xx: 1 } }, 2) });
    expect(out.triggers.map((t) => t.alarm)).not.toContain("A5");
    expect(out.inactive.find((i) => i.alarm === "A5")?.why).toContain("baseline");
  });

  it("is inactive when the funnel cannot review anything from this source", () => {
    const out = run(burst(), { capabilities: { ...ALL, review: false }, baseline: baseline({ "/api/report": { total: 100, errors5xx: 1 } }) });
    expect(out.triggers.map((t) => t.alarm)).not.toContain("A5");
    expect(out.inactive.map((i) => i.alarm)).toEqual(expect.arrayContaining(["A5", "A7"]));
  });
});

describe("A6 evasion after block", () => {
  it("fires when the blocked request comes back in other spellings", () => {
    const blocked = entry({ path: "/admin/export", status: 403, wafAction: "deny", wafRuleId: "rule_admin" });
    const variants = [
      entry({ timestamp: T0 + 1000, path: "/Admin/export", status: 403 }),
      entry({ timestamp: T0 + 2000, path: "/%61dmin/export", status: 200 }),
      entry({ timestamp: T0 + 3000, method: "POST", path: "/admin/export", status: 200 }),
    ];
    const t = run(variants, { history: [blocked] }).triggers.find((x) => x.alarm === "A6");
    expect(t?.metrics.variants).toBe(3);
    expect(t?.metrics.answered2xx).toBe(2);
    if (!t) throw new Error("no trigger");
    const active = [{ id: "pol_admin", revision: 1, category: "application" as const, title: "Block admin export", scope: { routes: ["/admin/export"], methods: ["GET"] }, onMissingContext: "no-match" as const, action: { type: "deny" as const }, mode: "enforce" as const, priority: 500, status: "ENFORCING" }];
    const [hardened] = candidatesFor(t, "alarm:test", active);
    expect(hardened?.supersedes).toBe("pol_admin");
    expect(hardened?.proposal.scope.routes).toEqual(expect.arrayContaining(["/admin/export", "/Admin/export"]));
    expect(hardened?.proposal.scope.methods).toEqual(expect.arrayContaining(["GET", "POST"]));
  });

  it("does not fire on plain retries of the same request", () => {
    const blocked = entry({ path: "/admin/export", status: 403, wafAction: "deny" });
    expect(alarms([1, 2, 3, 4].map((i) => entry({ timestamp: T0 + i * 1000, path: "/admin/export", status: 403 })), { history: [blocked] })).not.toContain("A6");
  });
});

describe("A7 review-rate spike", () => {
  const traffic = () =>
    Array.from({ length: 60 }, (_, i) => entry({ timestamp: T0 + i * 1000, ip: `192.0.2.${i}`, path: i % 3 === 0 ? "/api/new-thing" : "/", funnel: i % 3 === 0 ? { stage: 3, verdict: "review", reason: "rare-route" } : { stage: 2, verdict: "allow", reason: "expected" } }));
  const baseline = (n: number): BaselineWindow[] => Array.from({ length: n }, (_, i) => ({ start: T0 - (n - i + 1) * 300_000, end: T0 - (n - i) * 300_000, total: 200, review: 2 }));

  it("fires against the funnel windows' baseline", () => {
    const t = run(traffic(), { baseline: baseline(4) }).triggers.find((x) => x.alarm === "A7");
    expect(t?.key).toBe("app");
    expect(t?.window.entries.every((e) => e.funnel?.verdict === "review")).toBe(true);
  });

  it("is inactive on a thin baseline", () => {
    const out = run(traffic(), { baseline: baseline(1) });
    expect(out.triggers.map((t) => t.alarm)).not.toContain("A7");
    expect(out.inactive.map((i) => i.alarm)).toContain("A7");
  });
});

describe("windows", () => {
  it("caps the window at the configured entry count, newest kept", () => {
    const all = Array.from({ length: 150 }, (_, i) => entry({ timestamp: T0 + i * 100, path: `/x${i}`, status: 404 }));
    const t = run(all.slice(140), { history: all.slice(0, 140) }).triggers.find((x) => x.alarm === "A4");
    expect(t?.window.entries).toHaveLength(DEFAULT_ALARM_CONFIG.window.maxEntries);
    expect(t?.window.entries.at(-1)?.timestamp).toBe(t?.at);
  });
});

describe("redaction", () => {
  it("drops query values unless they are the attack payload, and masks secrets inside", () => {
    expect(redactQuery("token=abc123&page=2&q=hello")).toBe("token=[redacted:6]&page=[redacted:1]&q=[redacted:5]");
    expect(redactQuery("id=1%27%20union%20select%20x%20from%20users--%20eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig")).toBe("id=1' union select x from users-- [jwt]");
  });

  it("shows the actor as its network", () => {
    const r = redactEntry(entry({ query: "email=a@b.co" }), DEFAULT_ALARM_CONFIG);
    expect(r.network).toBe("203.0.113.0/24");
    expect(JSON.stringify(r)).not.toContain("203.0.113.7");
    expect(r.query).toBe("email=[redacted:6]");
  });
});
