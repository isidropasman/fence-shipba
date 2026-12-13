import express, { type Express } from "express";
import { type AppState, markerPolluted, resetState } from "./app";
import { immune } from "./immune";
import { runAnomalousSession, runCrossTenantExport, runLegitCheck, runLegitTraffic, runPrototypePollution } from "./scenarios";

export const SCENARIOS = [
  { id: "legit-traffic", method: "POST", path: "/__demo/scenarios/legit-traffic", demo: "A,B,C", summary: "Replays normal role-based sessions." },
  { id: "legit-check", method: "POST", path: "/__demo/scenarios/legit-check", demo: "A,C", summary: "Deterministic regression suite over legitimate workflows." },
  { id: "prototype-pollution", method: "POST", path: "/__demo/scenarios/prototype-pollution", demo: "A", summary: "Controlled test for GHSA-jf85-cpcp-j695; observable is a harmless marker." },
  { id: "anomalous-session", method: "POST", path: "/__demo/scenarios/anomalous-session", demo: "B", summary: "Authenticated session with rapid enumeration and bulk export." },
  { id: "cross-tenant-export", method: "POST", path: "/__demo/scenarios/cross-tenant-export", demo: "C", summary: "Export request that crosses the tenant boundary." },
] as const;

function numberField(body: unknown, key: string): number | undefined {
  if (typeof body !== "object" || body === null) return undefined;
  const value: unknown = (body as Record<string, unknown>)[key];
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

export function createControlApp(state: AppState, appBaseUrl: string): Express {
  const control = express();
  control.disable("x-powered-by");
  control.use((req, res, next) => {
    // Local demo control surface, called cross-origin by the dashboard's /demo page.
    res.setHeader("access-control-allow-origin", "*");
    res.setHeader("access-control-allow-methods", "GET,POST,OPTIONS");
    res.setHeader("access-control-allow-headers", "content-type");
    if (req.method === "OPTIONS") {
      res.status(204).end();
      return;
    }
    next();
  });
  control.use(express.json({ limit: "16kb" }));

  let lastScenario: { id: string; at: number; result: unknown } | null = null;
  let running: string | null = null;

  const status = () => ({
    app: {
      name: "ledgerly",
      variant: state.config.variant,
      baseUrl: appBaseUrl,
      appVersion: state.config.appVersion,
      deploymentId: state.config.deploymentId,
      fixed: state.config.fixed,
      lodashVersion: "4.17.11",
    },
    immune: { loaded: immune.loaded(), agent: immune.status() },
    marker: { key: "ledgerlyDemoMarker", polluted: markerPolluted() },
    counters: state.counters,
    activeSessions: state.sessions.size,
    running,
    lastScenario,
  });

  control.get("/__demo/status", (_req, res) => {
    res.json(status());
  });
  control.get("/__demo/scenarios", (_req, res) => {
    res.json({ items: SCENARIOS });
  });
  control.post("/__demo/reset", (_req, res) => {
    resetState(state);
    lastScenario = null;
    res.json({ reset: true, status: status() });
  });

  const scenario = (id: (typeof SCENARIOS)[number]["id"], run: (body: unknown) => Promise<unknown>) => {
    control.post(`/__demo/scenarios/${id}`, async (req, res) => {
      if (running) {
        res.status(409).json({ error: "scenario_running", running });
        return;
      }
      running = id;
      try {
        const result = await run(req.body);
        lastScenario = { id, at: Date.now(), result };
        res.json({ scenario: id, variant: state.config.variant, result });
      } finally {
        running = null;
      }
    });
  };

  scenario("legit-traffic", (body) => runLegitTraffic(appBaseUrl, { sessions: numberField(body, "sessions"), seed: numberField(body, "seed"), thinkMs: numberField(body, "thinkMs") }));
  scenario("legit-check", () => runLegitCheck(appBaseUrl));
  scenario("prototype-pollution", () => runPrototypePollution(appBaseUrl, async () => markerPolluted()));
  scenario("anomalous-session", (body) => runAnomalousSession(appBaseUrl, { reads: numberField(body, "reads"), exports: numberField(body, "exports") }));
  scenario("cross-tenant-export", () => runCrossTenantExport(appBaseUrl));

  return control;
}
