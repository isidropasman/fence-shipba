import { describe, expect, it } from "vitest";
import { classifyRequest, createFunnelState } from "../src/index";
import {
  DEFAULT_LEARNER_CONFIG,
  buildProfile,
  compileProfile,
  createLearnerState,
  normalizeRoute,
  observeRequest,
  profileFromManifest,
  restoreLearnerState,
  snapshotLearnerState,
} from "../src/profile";
import { request, shopTraffic } from "./fixtures";

function learnedShop() {
  const learner = createLearnerState();
  for (const entry of shopTraffic()) observeRequest(learner, entry);
  return learner;
}

describe("route normalization", () => {
  it.each([
    ["/", "/"],
    ["/api/products/", "/api/products"],
    ["/api/products/42", "/api/products/:id"],
    ["/api/orders/3f2b8c1e-9a4d-4e21-b7aa-0c1d2e3f4a5b/items/7", "/api/orders/:id/items/:id"],
    ["/files/5d41402abc4b2a76b9719d911017c592", "/files/:id"],
    ["/reviews/N4x95xeHArQu9raTK", "/reviews/:id"],
    ["/assets/main.3f9a2c.js", "/assets/*.js"],
    ["/assets/img/apple_juice.jpg", "/assets/img/*.jpg"],
    ["/api/Products?x=1", "/api/Products"],
    ["/internationalization", "/internationalization"],
  ])("%s → %s", (path, route) => {
    expect(normalizeRoute(path)).toBe(route);
  });

  it("bounds the depth of a route", () => {
    expect(normalizeRoute(`/${"a/".repeat(50)}`).split("/").length).toBe(14);
  });
});

describe("learning", () => {
  it("knows an endpoint only after enough successful responses from enough IPs", () => {
    const profile = buildProfile(learnedShop());
    expect(profile.coverage).toBe("partial");
    expect(profile.endpoints.map((endpoint) => `${endpoint.method} ${endpoint.route}`)).toEqual([
      "GET /",
      "POST /api/login",
      "GET /api/products",
      "GET /api/products/:id",
      "GET /assets/*.js",
    ]);
    const login = profile.endpoints.find((endpoint) => endpoint.route === "/api/login");
    expect(login).toMatchObject({ contentTypes: ["application/json"], maxBodySize: 99 });
  });

  it("does not learn from one IP repeating a request, nor from error responses", () => {
    const learner = createLearnerState();
    for (let i = 0; i < 50; i++) observeRequest(learner, request({ ip: "6.6.6.6", path: "/backdoor" }));
    for (let i = 0; i < 50; i++) {
      observeRequest(learner, request({ ip: `6.6.6.${i}`, path: "/admin", status: i % 2 === 0 ? 403 : 500 }));
    }
    expect(buildProfile(learner).endpoints).toEqual([]);
  });

  it("lists routes that only ever answered 404", () => {
    const learner = learnedShop();
    for (let i = 0; i < 5; i++) observeRequest(learner, request({ path: "/old-page", status: 404 }));
    for (let i = 0; i < 5; i++) observeRequest(learner, request({ path: "/api/products/9999", status: 404 }));
    expect(buildProfile(learner).notFoundRoutes).toEqual(["/old-page"]);
  });

  it("stops tracking new endpoints at the bound", () => {
    const learner = createLearnerState();
    const config = { ...DEFAULT_LEARNER_CONFIG, maxEndpoints: 10 };
    for (let i = 0; i < 100; i++)
      observeRequest(learner, request({ path: `/page-${"x".repeat(i + 1)}` }), config);
    expect(learner.endpoints.size).toBe(10);
    expect(learner.dropped).toBe(90);
  });

  it("round-trips through JSON", () => {
    const learner = learnedShop();
    const restored = restoreLearnerState(JSON.parse(JSON.stringify(snapshotLearnerState(learner))));
    expect(restored.ok && buildProfile(restored.value)).toEqual(buildProfile(learner));
    expect(restoreLearnerState({ version: 2 })).toEqual({ ok: false, error: "invalid_snapshot" });
  });
});

describe("stage 2", () => {
  const learned = compileProfile(buildProfile(learnedShop()));

  it("allows a known route and method", () => {
    const decision = classifyRequest(createFunnelState(), request({ path: "/api/products/31337" }), learned);
    expect(decision).toMatchObject({ stage: 2, verdict: "allow", reason: "expected" });
  });

  it("flags a method never seen on a known route", () => {
    const decision = classifyRequest(
      createFunnelState(),
      request({ method: "delete", path: "/api/products/3", status: 200 }),
      learned,
    );
    expect(decision).toMatchObject({ stage: 2, verdict: "block", reason: "unexpected-method" });
    expect(decision.detail).toContain("GET, not DELETE");
  });

  it("flags a route that answers 404", () => {
    const decision = classifyRequest(
      createFunnelState(),
      request({ path: "/backup.zip", status: 404 }),
      learned,
    );
    expect(decision).toMatchObject({ stage: 2, verdict: "block", reason: "unknown-endpoint" });
  });

  it("flags anything outside a manifest, whatever the status", () => {
    const manifest = compileProfile(
      profileFromManifest([
        { method: "get", route: "/api/products/:id" },
        { method: "POST", route: "/api/login" },
      ]),
    );
    const state = createFunnelState();
    expect(classifyRequest(state, request({ path: "/api/products/8" }), manifest).reason).toBe("expected");
    expect(classifyRequest(state, request({ path: "/console", status: 200 }), manifest)).toMatchObject({
      stage: 2,
      verdict: "block",
      reason: "unknown-endpoint",
    });
    expect(classifyRequest(state, request({ method: "PUT", path: "/api/login" }), manifest).reason).toBe(
      "unexpected-method",
    );
  });

  it("matches a declared parameter against any single segment, most specific route first", () => {
    const manifest = compileProfile(
      profileFromManifest([
        { method: "GET", route: "/api/invoices/:invoiceId" },
        { method: "GET", route: "/api/invoices/export" },
        { method: "POST", route: "/api/invoices/export" },
        { method: "GET", route: "/files/*" },
      ]),
    );
    const state = createFunnelState();
    const classify = (method: string, path: string) => classifyRequest(state, request({ method, path }), manifest);
    expect(classify("GET", "/api/invoices/inv_1001")).toMatchObject({ verdict: "allow", reason: "expected" });
    expect(classify("GET", "/api/invoices/42").reason).toBe("expected");
    expect(classify("POST", "/api/invoices/export").reason).toBe("expected");
    const wrongMethod = classify("POST", "/api/invoices/inv_1001");
    expect(wrongMethod).toMatchObject({ stage: 2, verdict: "block", reason: "unexpected-method" });
    expect(wrongMethod.detail).toContain("/api/invoices/:invoiceId is known for GET");
    expect(classify("GET", "/api/invoices/inv_1001/lines").reason).toBe("unknown-endpoint");
    expect(classify("GET", "/api/invoices").reason).toBe("unknown-endpoint");
    expect(classify("GET", "/files/a/b/c.txt").reason).toBe("expected");
  });

  it("keeps a learned :id to the id shapes it was learned from", () => {
    expect(learned.patterns).toEqual([]);
  });
});
