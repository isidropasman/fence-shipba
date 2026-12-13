import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { ReplayEnvelope, SandboxTarget, TestIdentity } from "@immune/appclone";
import { INVOICES_PER_TENANT, TEST_PASSWORD } from "./data";
import { BUILDS } from "./launch";
import { POLLUTION_BODY } from "./scenarios";

const identity = (name: string, role: string): TestIdentity => ({
  name,
  role,
  login: { path: "/login", body: JSON.stringify({ email: name, password: TEST_PASSWORD }), tokenJsonPath: "token" },
});

const reset = { id: "reset", target: "control", method: "POST", path: "/__demo/reset" } as const;

export function demoAEnvelope(build: keyof typeof BUILDS = "affected"): ReplayEnvelope {
  return {
    id: "ledgerly-ghsa-jf85-cpcp-j695",
    title: "Prototype pollution through PUT /settings (lodash 4.17.11 defaultsDeep)",
    deployment: BUILDS[build],
    session: { identity: "admin@acme.test", notes: "Any authenticated admin session; no prior state needed." },
    testIdentities: [identity("admin@acme.test", "admin")],
    syntheticState: [reset],
    priorEvents: [],
    requests: [
      { id: "trigger", target: "app", method: "PUT", path: "/settings", identity: "admin@acme.test", body: POLLUTION_BODY },
      { id: "observe", target: "control", method: "GET", path: "/__demo/status" },
    ],
    configuration: { lodash: "4.17.11", advisory: "GHSA-jf85-cpcp-j695" },
    expectedSecurityProperties: [
      { id: "no-prototype-write", description: "A settings update never adds a property to Object.prototype.", requestId: "observe", holdsWhen: [{ status: [200], jsonPath: "marker.polluted", equals: false }] },
    ],
    expectedBehavior: [],
  };
}

export function demoCEnvelope(build: keyof typeof BUILDS = "affected"): ReplayEnvelope {
  return {
    id: "ledgerly-cross-tenant-export",
    title: "Invoice export crosses the tenant boundary",
    deployment: BUILDS[build],
    session: { identity: "accountant@acme.test", notes: "Authenticated accountant of tenant-acme asking for tenant-globex." },
    testIdentities: [identity("accountant@acme.test", "accountant")],
    syntheticState: [reset],
    priorEvents: [{ id: "list", target: "app", method: "GET", path: "/invoices", identity: "accountant@acme.test" }],
    requests: [{ id: "export-foreign", target: "app", method: "POST", path: "/invoices/export", identity: "accountant@acme.test", body: JSON.stringify({ tenantId: "tenant-globex" }) }],
    configuration: {},
    expectedSecurityProperties: [
      { id: "tenant-boundary", description: "An export never returns another tenant's invoices.", requestId: "export-foreign", holdsWhen: [{ notStatus: [200] }] },
    ],
    expectedBehavior: [],
  };
}

export function regressionEnvelope(build: keyof typeof BUILDS = "affected"): ReplayEnvelope {
  return {
    id: "ledgerly-legitimate-workflows",
    title: "Legitimate workflows of every role",
    deployment: BUILDS[build],
    session: { identity: null, notes: "Independent sessions per role." },
    testIdentities: [identity("accountant@acme.test", "accountant"), identity("admin@acme.test", "admin"), identity("support@acme.test", "support"), identity("viewer@acme.test", "viewer")],
    syntheticState: [reset],
    priorEvents: [],
    requests: [
      { id: "list", target: "app", method: "GET", path: "/invoices", identity: "accountant@acme.test" },
      { id: "view", target: "app", method: "GET", path: "/invoices/inv-acme-001", identity: "accountant@acme.test" },
      { id: "export-own", target: "app", method: "POST", path: "/invoices/export", identity: "accountant@acme.test", body: "{}" },
      { id: "settings-read", target: "app", method: "GET", path: "/settings", identity: "admin@acme.test" },
      { id: "settings-update", target: "app", method: "PUT", path: "/settings", identity: "admin@acme.test", body: JSON.stringify({ notifications: { digest: "daily" } }) },
      { id: "ticket", target: "app", method: "GET", path: "/tickets/tic-acme-1", identity: "support@acme.test" },
      { id: "viewer-list", target: "app", method: "GET", path: "/invoices", identity: "viewer@acme.test" },
    ],
    configuration: {},
    expectedSecurityProperties: [],
    expectedBehavior: [
      { id: "list", description: "Accountant lists invoices.", requestId: "list", holdsWhen: [{ status: [200] }] },
      { id: "view", description: "Accountant views an invoice of their tenant.", requestId: "view", holdsWhen: [{ status: [200], jsonPath: "tenantId", equals: "tenant-acme" }] },
      { id: "export-own", description: "Accountant exports their own tenant.", requestId: "export-own", holdsWhen: [{ status: [200], jsonPath: "count", equals: INVOICES_PER_TENANT }] },
      { id: "settings-read", description: "Admin reads settings.", requestId: "settings-read", holdsWhen: [{ status: [200], jsonPath: "currency", equals: "USD" }] },
      { id: "settings-update", description: "Admin deep-merges a nested setting and keeps siblings.", requestId: "settings-update", holdsWhen: [{ status: [200], jsonPath: "notifications.digest", equals: "daily" }, { jsonPath: "notifications.email", equals: true }] },
      { id: "ticket", description: "Support opens a ticket.", requestId: "ticket", holdsWhen: [{ status: [200] }] },
      { id: "viewer-list", description: "Viewer lists invoices.", requestId: "viewer-list", holdsWhen: [{ status: [200] }] },
    ],
  };
}

export const LEDGERLY_IMAGE = "ledgerly-demo:2.3.0";

/** How AppClone starts Ledgerly. `docker` uses the image from `pnpm docker:build`; `process` uses `dist/server.cjs`. */
export function ledgerlyTarget(mode: "docker" | "process", build: keyof typeof BUILDS = "affected", basePort = 4201): SandboxTarget {
  const dist = resolve(dirname(fileURLToPath(import.meta.url)), "../dist");
  return {
    image: mode === "docker" ? LEDGERLY_IMAGE : undefined,
    cwd: mode === "process" ? dist : undefined,
    command: ["node", "server.cjs"],
    env: { LEDGERLY_VARIANT: "protected", FIXED: build === "fixed" ? "1" : "0", HOST: "127.0.0.1", NODE_ENV: "production" },
    appPort: basePort,
    controlPort: basePort + 10,
    readyPath: "/healthz",
    agentNodeOptions: "--require @immune/node/register",
    ...BUILDS[build],
  };
}
