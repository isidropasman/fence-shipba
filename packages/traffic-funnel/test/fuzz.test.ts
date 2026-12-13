import { describe, expect, it } from "vitest";
import { MAX_INSPECTED_LENGTH } from "../src/canonical";
import {
  type FunnelDecision,
  classifyRequest,
  createFunnelState,
  restoreFunnelState,
  snapshotFunnelState,
  summarizeFunnel,
} from "../src/index";
import {
  type CompiledProfile,
  buildProfile,
  compileProfile,
  createLearnerState,
  normalizeRoute,
  observeRequest,
  profileFromManifest,
  resolveRoute,
  restoreLearnerState,
  snapshotLearnerState,
} from "../src/profile";
import type { FunnelRequest } from "../src/request";
import { matchSignatures } from "../src/signatures";
import { CHROME, T0, request, shopTraffic } from "./fixtures";

type Rng = () => number;

function mulberry32(seed: number): Rng {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const int = (rng: Rng, max: number): number => Math.floor(rng() * max);

function pick<T>(rng: Rng, items: readonly T[]): T {
  if (items.length === 0) throw new Error("pick from an empty list");
  return items[int(rng, items.length)] as T;
}

const IPS = [
  "190.0.0.1",
  "190.0.0.2",
  "10.0.0.0/8",
  "0.0.0.0/0",
  "255.255.255.255/32",
  "999.1.1.1",
  "1.2.3",
  "",
  " 1.1.1.1 ",
  "::1",
  "::ffff:190.0.0.1",
  "fe80::1%eth0",
  "2001:db8::/129",
  "__proto__",
  "constructor",
  "\u0000",
  "1.1.1.1\r\nX-Forwarded-For: 2.2.2.2",
  "🙂",
  "9".repeat(5000),
];
const METHODS = ["GET", "POST", "get", "Post", "DELETE", "", "PROPFIND", "GET\r\nX: y", "__proto__", "ＧＥＴ"];
const SEGMENTS = [
  "api",
  "products",
  "login",
  "assets",
  "42",
  "app.3f3a9.js",
  "..",
  ".",
  "%2e%2e",
  "%252e%252e",
  "..;",
  "",
  "\\",
  "%",
  "%zz",
  "%c0%ae",
  "%00",
  "\u0000",
  ".env",
  ".git",
  "__proto__",
  "constructor",
  ":id",
  "*",
  "ñandú",
  "\ud800",
  "a b",
  "\t\r\n",
  "550e8400-e29b-41d4-a716-446655440000",
  "A".repeat(5000),
];
const QUERIES = [
  undefined,
  "",
  "?",
  "page=1",
  "?page=1",
  "q=%",
  "q=%zz%4",
  "f=../../etc/passwd",
  "q=1'+OR+'1'='1",
  "a=\u0000",
  "ñ=🙂",
  `pad=${"a".repeat(100_000)}`,
];
const USER_AGENTS = [
  undefined,
  CHROME,
  "",
  "   ",
  "sqlmap/1.8",
  "Mozilla\u0000\u0007\u001b[31m",
  "ＳＱＬＭＡＰ",
  "\ud83d",
  " \t curl/8.0 \r\n",
  "x".repeat(100_000),
];
const CONTENT_TYPES = [
  undefined,
  "application/json",
  "APPLICATION/JSON; charset=utf-8",
  ";",
  " ; ",
  "",
  "text/html\u0000",
  "multipart/form-data; boundary=\r\n",
  "x/".repeat(50_000),
];
const BODY_SIZES = [
  undefined,
  0,
  60,
  5000,
  -1,
  1.5,
  Number.NaN,
  Number.POSITIVE_INFINITY,
  Number.MAX_SAFE_INTEGER,
];
const STATUSES = [undefined, 200, 200, 200, 301, 404, 404, 403, 401, 500, 0, -1, 404.5, Number.NaN, 99_999];
const ODD_TIMESTAMPS = [
  0,
  -1,
  Number.NaN,
  Number.POSITIVE_INFINITY,
  Number.NEGATIVE_INFINITY,
  8.64e15,
  1.7e18,
  Number.MAX_VALUE,
];

function fuzzPath(rng: Rng): string {
  const count = int(rng, 16);
  const separator = rng() < 0.15 ? "//" : rng() < 0.1 ? "\\" : "/";
  const parts = Array.from({ length: count }, () => pick(rng, SEGMENTS));
  const path = (rng() < 0.9 ? "/" : "") + parts.join(separator);
  return rng() < 0.1 ? `${path}?${pick(rng, QUERIES) ?? ""}` : path;
}

function fuzzRequest(rng: Rng, oddTimestamps: boolean): FunnelRequest {
  const out: FunnelRequest = {
    timestamp:
      oddTimestamps && rng() < 0.08 ? pick(rng, ODD_TIMESTAMPS) : T0 + int(rng, 7_200_000) - 3_600_000,
    ip: pick(rng, IPS),
    method: pick(rng, METHODS),
    path: rng() < 0.3 ? pick(rng, ["/", "/api/products", "/api/products/7", "/api/login"]) : fuzzPath(rng),
  };
  const query = pick(rng, QUERIES);
  const status = pick(rng, STATUSES);
  const userAgent = pick(rng, USER_AGENTS);
  const contentType = pick(rng, CONTENT_TYPES);
  const bodySize = pick(rng, BODY_SIZES);
  // Half the time the key is left out and half it is present with `undefined`: both are "absent" for the type.
  if (query !== undefined || rng() < 0.5) out.query = query;
  if (status !== undefined || rng() < 0.5) out.status = status;
  if (userAgent !== undefined || rng() < 0.5) out.userAgent = userAgent;
  if (contentType !== undefined || rng() < 0.5) out.contentType = contentType;
  if (bodySize !== undefined || rng() < 0.5) out.bodySize = bodySize;
  return out;
}

function learnedShopProfile(): CompiledProfile {
  const learner = createLearnerState();
  for (const entry of shopTraffic()) observeRequest(learner, entry);
  return compileProfile(buildProfile(learner));
}

const MANIFEST = compileProfile(
  profileFromManifest([
    { method: "GET", route: "/" },
    { method: "GET", route: "/api/products" },
    { method: "GET", route: "/api/products/:id" },
    { method: "POST", route: "/api/login" },
    { method: "GET", route: "/files/*" },
  ]),
);
const PROFILES: readonly CompiledProfile[] = [
  learnedShopProfile(),
  MANIFEST,
  compileProfile({ endpoints: [], coverage: "partial" }),
  compileProfile({ endpoints: [], coverage: "complete", notFoundRoutes: ["/", "/__proto__"] }),
];

const STAGE_REASONS: Record<number, readonly string[]> = {
  1: ["ip-banned", "static-signature"],
  2: ["expected", "unknown-endpoint", "unexpected-method"],
  3: ["rare-route", "unusual-content-type", "unusual-body-size"],
};

function assertWellFormed(decision: FunnelDecision): void {
  expect([1, 2, 3]).toContain(decision.stage);
  expect(STAGE_REASONS[decision.stage]).toContain(decision.reason);
  expect(typeof decision.detail).toBe("string");
  if (decision.stage === 1) expect(decision.verdict).toBe("block");
  if (decision.stage === 3) expect(decision.verdict).toBe("review");
  if (decision.stage === 2) expect(decision.verdict).toBe(decision.reason === "expected" ? "allow" : "block");
  expect(decision.ruleId === undefined).toBe(decision.stage !== 1);
}

const RUNS = 200;
const REQUESTS_PER_RUN = 60;

describe("classifyRequest under adversarial input", () => {
  it(`never throws and always returns a well-formed decision (${RUNS} runs x ${REQUESTS_PER_RUN} requests)`, () => {
    for (let seed = 1; seed <= RUNS; seed++) {
      const rng = mulberry32(seed);
      const profile = pick(rng, PROFILES);
      const state = createFunnelState();
      for (let index = 0; index < REQUESTS_PER_RUN; index++) {
        const entry = fuzzRequest(rng, true);
        let decision: FunnelDecision | undefined;
        expect(() => {
          decision = classifyRequest(state, entry, profile);
        }, `seed ${seed} request ${index}: ${JSON.stringify(entry).slice(0, 300)}`).not.toThrow();
        if (decision !== undefined) assertWellFormed(decision);
      }
      const summary = summarizeFunnel(state);
      expect(summary.total).toBe(REQUESTS_PER_RUN);
      expect(
        summary.stage1.blocked + summary.stage2.allowed + summary.stage2.flagged + summary.stage3.review,
      ).toBe(REQUESTS_PER_RUN);
    }
  });

  it(`is deterministic: the same sequence gives the same decisions and state (${RUNS} runs)`, () => {
    for (let seed = 1; seed <= RUNS; seed++) {
      const rng = mulberry32(seed * 7919);
      const profile = pick(rng, PROFILES);
      const entries = Array.from({ length: REQUESTS_PER_RUN }, () => fuzzRequest(rng, false));
      const first = createFunnelState();
      const second = createFunnelState();
      const a = entries.map((entry) => classifyRequest(first, entry, profile));
      const b = entries.map((entry) => classifyRequest(second, structuredClone(entry), profile));
      expect(a).toEqual(b);
      expect(snapshotFunnelState(first)).toEqual(snapshotFunnelState(second));
    }
  });

  it("a request that carries a signature is never classified by the application profile", () => {
    let withSignature = 0;
    for (let seed = 1; seed <= RUNS; seed++) {
      const rng = mulberry32(seed * 104_729);
      const profile = pick(rng, PROFILES);
      const state = createFunnelState();
      for (let index = 0; index < REQUESTS_PER_RUN; index++) {
        const entry = fuzzRequest(rng, false);
        const decision = classifyRequest(state, entry, profile);
        if (matchSignatures(entry) === undefined) continue;
        withSignature += 1;
        expect(decision.stage, `seed ${seed} request ${index}`).toBe(1);
      }
    }
    expect(withSignature).toBeGreaterThan(1000);
  });

  it("survives a banned IP whose timestamps are outside the range of Date (nanoseconds)", () => {
    for (const timestamp of [1.7e18, 8.64e15]) {
      const state = createFunnelState();
      const decisions = Array.from({ length: 12 }, () =>
        classifyRequest(state, request({ timestamp, path: "/nope", status: 404 }), MANIFEST),
      );
      expect(decisions[9]?.banStarted).toBeDefined();
      expect(decisions[11]).toMatchObject({ stage: 1, reason: "ip-banned" });
    }
  });

  it("treats a null optional field from a JSON source as absent", () => {
    const fromJson: unknown = JSON.parse(
      '{"timestamp":1,"ip":"190.0.0.1","method":"POST","path":"/api/login","query":null,"status":null,"userAgent":null,"contentType":null,"bodySize":null,"country":null}',
    );
    const entry = fromJson as FunnelRequest;
    expect(classifyRequest(createFunnelState(), entry, MANIFEST)).toMatchObject({
      stage: 2,
      reason: "expected",
    });
    const learner = createLearnerState();
    expect(() => observeRequest(learner, entry)).not.toThrow();
    expect(learner.endpoints.size).toBe(0);
  });
});

const hex = (code: number): string => `%${code.toString(16).padStart(2, "0")}`;

function percentEncodeSome(rng: Rng, text: string, rate: number): string {
  let out = "";
  for (const char of text) out += char.charCodeAt(0) < 128 && rng() < rate ? hex(char.charCodeAt(0)) : char;
  return out;
}

function randomCase(rng: Rng, text: string): string {
  let out = "";
  for (const char of text) out += rng() < 0.5 ? char.toUpperCase() : char;
  return out;
}

/** Only evasions the canonical form promises to undo: case, up to two rounds of percent-encoding, backslashes. */
function disguise(rng: Rng, payload: string, target: "path" | "query"): string {
  let out = randomCase(rng, payload);
  if (target === "path" && rng() < 0.3) out = out.replaceAll("/", "\\");
  if (rng() < 0.7) out = percentEncodeSome(rng, out, rng());
  if (rng() < 0.4) out = percentEncodeSome(rng, out, rng());
  return out;
}

const PATH_ATTACKS = [
  "/../../etc/passwd",
  "/..",
  "/.env",
  "/.env.production",
  "/.git/config",
  "/wp-login.php",
  "/x\u0000.png",
  "/dump.sql",
  "/<script>alert(1)</script>",
  "/1' or 1=1--",
];
const QUERY_ATTACKS = [
  "f=../../etc/passwd",
  "f=..;/admin",
  "q=<script>alert(1)</script>",
  "q=1' or '1'='1",
  "id=1 union select password from users",
  "id=1'; drop table users",
  "q=x\u0000",
  "img=x onerror=alert(1)",
  "t=information_schema.tables",
  "id=1 and sleep(5)",
];
const SCANNER_AGENTS = ["sqlmap/1.8.2#stable", "Mozilla/5.0 (Nikto/2.5.0)", "Nuclei - Open-source project", "gobuster/3.6"];
const KNOWN_ROUTES = [
  { method: "GET", path: "/api/products" },
  { method: "GET", path: "/api/products/7" },
  { method: "POST", path: "/api/login" },
  { method: "GET", path: "/" },
];

function attackRequest(rng: Rng): FunnelRequest {
  const base = pick(rng, KNOWN_ROUTES);
  const entry = request({ ...base, ip: pick(rng, IPS), timestamp: T0 + int(rng, 3_600_000) });
  const where = int(rng, 3);
  if (where === 0) {
    const prefix = base.path === "/" ? "" : base.path;
    entry.path = prefix + disguise(rng, pick(rng, PATH_ATTACKS), "path");
  } else if (where === 1) {
    const attack = disguise(rng, pick(rng, QUERY_ATTACKS), "query");
    const query = rng() < 0.5 ? `page=1&${attack}` : attack;
    if (rng() < 0.5) entry.query = rng() < 0.5 ? `?${query}` : query;
    else entry.path = `${base.path}?${query}`;
  } else {
    entry.userAgent = randomCase(rng, pick(rng, SCANNER_AGENTS));
  }
  return entry;
}

const ATTACKS = 5000;

describe("floor 1 takes precedence over the application profile", () => {
  it(`blocks ${ATTACKS} disguised attacks aimed at known endpoints at floor 1, never "expected"`, () => {
    const rng = mulberry32(20_261_213);
    for (const profile of PROFILES.slice(0, 2)) {
      const state = createFunnelState();
      for (let index = 0; index < ATTACKS / 2; index++) {
        const entry = attackRequest(rng);
        const decision = classifyRequest(state, entry, profile);
        expect(decision.stage, `attack ${index}: ${JSON.stringify(entry)}`).toBe(1);
        expect(decision.verdict).toBe("block");
      }
      expect(summarizeFunnel(state).stage2.allowed).toBe(0);
    }
  });

  it("the unmodified requests those attacks are built on are expected", () => {
    for (const profile of PROFILES.slice(0, 2)) {
      for (const base of KNOWN_ROUTES) {
        expect(classifyRequest(createFunnelState(), request(base), profile).reason).toBe("expected");
      }
    }
  });

  // Known gap, left visible on purpose: signatures only look at the first MAX_INSPECTED_LENGTH characters, so
  // padding pushes an attack out of view. Closing it needs a new review reason, which the control plane lists.
  it.fails("an attack placed after the inspected window is not let through as expected", () => {
    const padding = "a".repeat(MAX_INSPECTED_LENGTH);
    const decision = classifyRequest(
      createFunnelState(),
      request({ path: "/api/products", query: `pad=${padding}&q=<script>alert(1)</script>` }),
      MANIFEST,
    );
    expect(decision.reason).not.toBe("expected");
  });

  it("every request from a banned IP is blocked until the ban ends, whatever it asks for (model check)", () => {
    for (let seed = 1; seed <= 100; seed++) {
      const rng = mulberry32(seed * 31);
      const state = createFunnelState();
      const bans = new Map<string, number>();
      let now = T0;
      for (let index = 0; index < 300; index++) {
        now += int(rng, 20_000);
        const ip = pick(rng, IPS.slice(0, 6));
        const entry = request({
          ip,
          timestamp: now,
          path: pick(rng, ["/", "/api/products", "/nope", "/.env"]),
          status: pick(rng, [200, 200, 404, 403, 500]),
        });
        const decision = classifyRequest(state, entry, MANIFEST);
        const until = bans.get(ip);
        const banned = until !== undefined && until > now;
        expect(decision.reason === "ip-banned", `seed ${seed} request ${index}`).toBe(banned);
        if (decision.banStarted !== undefined) {
          expect(decision.banStarted.ip).toBe(ip);
          bans.set(ip, decision.banStarted.until);
        }
      }
    }
  });
});

describe("state snapshots", () => {
  it(`funnel state survives JSON at any point, odd timestamps included (${RUNS} runs)`, () => {
    for (let seed = 1; seed <= RUNS; seed++) {
      const rng = mulberry32(seed * 613);
      const profile = pick(rng, PROFILES);
      const entries = Array.from({ length: REQUESTS_PER_RUN }, () => fuzzRequest(rng, true));
      const cut = int(rng, REQUESTS_PER_RUN);
      const original = createFunnelState();
      for (const entry of entries.slice(0, cut)) classifyRequest(original, entry, profile);

      const snapshot = snapshotFunnelState(original);
      const restored = restoreFunnelState(JSON.parse(JSON.stringify(snapshot)));
      expect(restored.ok, `seed ${seed}`).toBe(true);
      if (!restored.ok) continue;
      expect(snapshotFunnelState(restored.value)).toEqual(snapshot);

      for (const entry of entries.slice(cut)) {
        expect(classifyRequest(restored.value, entry, profile)).toEqual(
          classifyRequest(original, entry, profile),
        );
      }
      expect(summarizeFunnel(restored.value)).toEqual(summarizeFunnel(original));
      expect(snapshotFunnelState(restored.value)).toEqual(snapshotFunnelState(original));
    }
  });

  it(`learner state survives JSON at any point, odd body sizes included (${RUNS} runs)`, () => {
    for (let seed = 1; seed <= RUNS; seed++) {
      const rng = mulberry32(seed * 1777);
      const entries = Array.from({ length: REQUESTS_PER_RUN }, () => fuzzRequest(rng, true));
      const cut = int(rng, REQUESTS_PER_RUN);
      const original = createLearnerState();
      for (const entry of entries.slice(0, cut)) observeRequest(original, entry);

      const snapshot = snapshotLearnerState(original);
      const restored = restoreLearnerState(JSON.parse(JSON.stringify(snapshot)));
      expect(restored.ok, `seed ${seed}`).toBe(true);
      if (!restored.ok) continue;
      expect(snapshotLearnerState(restored.value)).toEqual(snapshot);

      for (const entry of entries.slice(cut)) {
        observeRequest(original, entry);
        observeRequest(restored.value, entry);
      }
      expect(buildProfile(restored.value)).toEqual(buildProfile(original));
    }
  });

  it("rejects anything that is not a snapshot instead of throwing", () => {
    const junk: unknown[] = [null, undefined, 0, "", [], {}, { version: 2 }, { version: 1, failures: "x" }];
    junk.push({ ...snapshotFunnelState(createFunnelState()), bans: [["1.1.1.1", Number.NaN]] });
    for (const value of junk) {
      expect(restoreFunnelState(value)).toEqual({ ok: false, error: "invalid_snapshot" });
      expect(restoreLearnerState(value)).toEqual({ ok: false, error: "invalid_snapshot" });
    }
  });
});

describe("profile under adversarial input", () => {
  it("normalizeRoute is total, bounded and deterministic (5000 paths)", () => {
    const rng = mulberry32(42);
    for (let index = 0; index < 5000; index++) {
      const path = fuzzPath(rng);
      const route = normalizeRoute(path);
      expect(route.startsWith("/")).toBe(true);
      expect(route.includes("?")).toBe(false);
      const segments = route.split("/").slice(1);
      expect(segments.length).toBeLessThanOrEqual(13);
      for (const segment of segments) expect(segment.length).toBeLessThanOrEqual(64);
      expect(normalizeRoute(path)).toBe(route);
      for (const profile of PROFILES) expect(typeof resolveRoute(profile, path)).toBe("string");
    }
  });

  it("what the learner accepted is classified as expected, and nothing an attacker probed is learned", () => {
    for (let seed = 1; seed <= 50; seed++) {
      const rng = mulberry32(seed * 97);
      const learner = createLearnerState();
      const samples = new Map<string, FunnelRequest>();
      const paths = Array.from({ length: 8 }, () => fuzzPath(rng));
      const probes = Array.from({ length: 8 }, () => `/probe-${int(rng, 1000)}/${fuzzPath(rng)}`);
      for (let index = 0; index < 400; index++) {
        const method = pick(rng, ["GET", "POST", "put"]);
        const legit = rng() < 0.7;
        const entry = request({
          ip: `190.0.${int(rng, 20)}.1`,
          method,
          path: pick(rng, legit ? paths : probes),
          status: legit ? pick(rng, [200, 204, 302]) : pick(rng, [401, 403, 404, 500]),
          contentType: pick(rng, [undefined, "application/json", "text/plain; charset=utf-8"]),
          bodySize: pick(rng, [undefined, 0, 10, 900]),
        });
        observeRequest(learner, entry);
        if (legit) samples.set(`${method.toUpperCase()} ${normalizeRoute(entry.path)}`, entry);
      }
      const built = buildProfile(learner);
      const profile = compileProfile(built);
      const probeRoutes = new Set(probes.map(normalizeRoute));
      const legitRoutes = new Set(paths.map(normalizeRoute));
      for (const endpoint of built.endpoints) {
        if (!legitRoutes.has(endpoint.route)) expect(probeRoutes.has(endpoint.route)).toBe(false);
        const sample = samples.get(`${endpoint.method} ${endpoint.route}`);
        expect(sample, `${endpoint.method} ${endpoint.route}`).toBeDefined();
        if (sample === undefined || matchSignatures(sample) !== undefined) continue;
        expect(classifyRequest(createFunnelState(), sample, profile).reason).toBe("expected");
      }
    }
  });
});
