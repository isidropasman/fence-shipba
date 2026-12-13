import { closeWindow, createDetectorState, ingestEntries } from "@immune/log-drain/detector";
import { describe, expect, it } from "vitest";
import { pullDatadogLogs } from "../src/datadog";
import type { FieldMapping } from "../src/fields";
import { parseGenericLogs } from "../src/generic";
import {
  API_KEY,
  APP_KEY,
  CHROME,
  type EventFields,
  T0,
  WINDOW_MS,
  datadogEvent,
  fakeFetch,
  page,
} from "./fake-datadog";

const BASELINE_WINDOWS = 13;
const NORMAL_PER_WINDOW = 100;
const SPIKE = 150;
const SCANNER = "sqlmap/1.8.2#stable (https://sqlmap.org)";

function normalWindow(windowIndex: number): EventFields[] {
  const start = T0 + windowIndex * WINDOW_MS;
  return Array.from({ length: NORMAL_PER_WINDOW }, (_, i) => ({
    timestamp: start + i * 2000,
    ip: `192.0.2.${(i % 100) + 1}`,
    userAgent: CHROME,
    path: `/productos/${i % 5}`,
    status: i % 50 === 0 ? 404 : 200,
  }));
}

function traffic(): EventFields[] {
  const requests: EventFields[] = [];
  for (let w = 0; w <= BASELINE_WINDOWS; w++) requests.push(...normalWindow(w));
  const attackStart = T0 + BASELINE_WINDOWS * WINDOW_MS;
  for (let i = 0; i < SPIKE; i++) {
    requests.push({
      timestamp: attackStart + i * 1000,
      ip: `198.51.100.${(i % 40) + 1}`,
      userAgent: SCANNER,
      path: i % 2 === 0 ? "/.env" : "/wp-login.php",
      status: 404,
    });
  }
  return requests;
}

const NOW = T0 + (BASELINE_WINDOWS + 1) * WINDOW_MS;

function expectSpikeFindings(findings: ReturnType<typeof closeWindow>): void {
  const attackStart = T0 + BASELINE_WINDOWS * WINDOW_MS;
  const network = findings.filter((finding) => finding.kind === "cidr");
  expect(network.map((finding) => finding.rule)).toEqual([
    "new-origin",
    "error-concentration",
    "sensitive-path-concentration",
  ]);
  expect(network.every((finding) => finding.key === "198.51.100.0/24")).toBe(true);
  expect(network[0]?.proposal).toMatchObject({
    kind: "cidr",
    value: "198.51.100.0/24",
    suggestedAction: "challenge",
    evidence: {
      windowStart: attackStart,
      windowEnd: attackStart + WINDOW_MS,
      observed: { requests: SPIKE, total: SPIKE + NORMAL_PER_WINDOW },
      baseline: { requests: 0, total: BASELINE_WINDOWS * NORMAL_PER_WINDOW, windows: BASELINE_WINDOWS },
    },
  });
  expect(network[2]?.proposal).toMatchObject({
    suggestedAction: "deny",
    scope: { routes: ["/.env", "/wp-login.php"] },
  });
  expect(findings.some((finding) => finding.kind === "user-agent" && finding.key === "sqlmap")).toBe(true);
  expect(findings.every((finding) => finding.key !== "192.0.2.0/24" && finding.key !== "chrome")).toBe(true);
}

describe("log sources end to end", () => {
  it("pulls a synthetic spike from Datadog page by page and the detector proposes its network", async () => {
    // Datadog returns ascending pages; the fake serves the generated traffic the same way.
    const events = traffic()
      .sort((a, b) => a.timestamp - b.timestamp)
      .map(datadogEvent);
    const pageSize = 500;
    const { fetch, calls } = fakeFetch(
      Array.from({ length: Math.ceil(events.length / pageSize) }, (_, index) => () => {
        const slice = events.slice(index * pageSize, (index + 1) * pageSize);
        return page(slice, (index + 1) * pageSize < events.length ? `cursor-${index + 1}` : undefined);
      }),
    );
    const pulled = await pullDatadogLogs(
      { site: "datadoghq.com", apiKey: API_KEY, applicationKey: APP_KEY, fetch, pageLimit: pageSize },
      { query: "immune_synthetic:true", from: T0, to: NOW },
      {},
      { now: NOW },
    );
    if (!pulled.ok) throw new Error(pulled.error.code);
    expect(calls).toHaveLength(4);
    expect(pulled.value).toMatchObject({ received: 1550, skipped: {}, truncated: null });
    expect(pulled.value.entries).toHaveLength(1550);

    const state = createDetectorState();
    const findings = [...ingestEntries(state, pulled.value.entries), ...closeWindow(state)];
    expectSpikeFindings(findings);
  });

  it("reaches the same findings through the generic NDJSON source", () => {
    const mapping: FieldMapping = {
      timestamp: "t",
      timestampFormat: "epoch-seconds",
      ip: "remote",
      method: "verb",
      path: "uri",
      status: "code",
      userAgent: "ua",
    };
    const body = traffic()
      .map((request) =>
        JSON.stringify({
          t: request.timestamp / 1000,
          remote: request.ip,
          verb: "GET",
          uri: `${request.path}?utm=x`,
          code: request.status,
          ua: request.userAgent,
        }),
      )
      .join("\n");
    const parsed = parseGenericLogs(body, mapping, { normalize: { now: NOW } });
    if (!parsed.ok) throw new Error(parsed.error.code);
    expect(parsed.value.entries).toHaveLength(1550);

    const state = createDetectorState();
    const ordered = [...parsed.value.entries].sort((a, b) => a.timestamp - b.timestamp);
    expectSpikeFindings([...ingestEntries(state, ordered), ...closeWindow(state)]);
  });
});
