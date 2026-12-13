import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { closeWindow, createDetectorState } from "../src/detector";
import { createLocalRangeGeoResolver } from "../src/geo.local-adapter";
import { ingestVercelDrain } from "../src/index";
import { CHROME, T0, WINDOW_MS } from "./fixtures";

const SECRET = "whsec_test_drain";
const sign = (body: string) => createHmac("sha1", SECRET).update(body).digest("hex");

let sequence = 0;
function drainRecord(
  timestamp: number,
  clientIp: string,
  userAgent: string,
  path: string,
  statusCode: number,
): string {
  sequence += 1;
  return JSON.stringify({
    id: `log-${sequence}`,
    deploymentId: "dpl_test",
    source: "edge",
    host: "tienda.example.com.ar",
    timestamp,
    projectId: "prj_test",
    level: "info",
    requestId: `req-${sequence}`,
    proxy: {
      timestamp,
      method: "GET",
      host: "tienda.example.com.ar",
      path,
      userAgent: [userAgent],
      region: "gru1",
      statusCode,
      clientIp,
    },
  });
}

function normalLines(windowIndex: number): string[] {
  const start = T0 + windowIndex * WINDOW_MS;
  return Array.from({ length: 200 }, (_, i) =>
    drainRecord(
      start + i * 1000,
      `190.0.${i % 20}.${(i % 200) + 1}`,
      CHROME,
      `/productos/${i % 5}?ref=home`,
      200,
    ),
  );
}

describe("log drain end to end", () => {
  it("turns a signed Vercel NDJSON drain into a country proposal backed by the logs", () => {
    const geo = createLocalRangeGeoResolver([
      { cidr: "190.0.0.0/16", country: "AR", asn: 7303 },
      { cidr: "45.5.0.0/16", country: "BR", asn: 28573 },
    ]);
    if (!geo.ok) throw new Error("fixture ranges must be valid");
    const state = createDetectorState();
    const send = (lines: string[]) => {
      const rawBody = `${lines.join("\n")}\n`;
      return ingestVercelDrain({
        rawBody,
        signatureHeader: sign(rawBody),
        secret: SECRET,
        state,
        geo: geo.value,
      });
    };

    const baselineWindows = 13;
    for (let w = 0; w < baselineWindows; w++) {
      const result = send(normalLines(w));
      if (!result.ok) throw new Error(`batch ${w} rejected: ${result.error.code}`);
      expect(result.value).toMatchObject({ format: "ndjson", received: 200, accepted: 200, findings: [] });
    }

    const attackStart = T0 + baselineWindows * WINDOW_MS;
    const attack = Array.from({ length: 150 }, (_, i) =>
      drainRecord(
        attackStart + i * 1000,
        `45.5.${i % 3}.${i + 1}`,
        "python-requests/2.31.0",
        "/api/precios",
        200,
      ),
    );
    const noise = [
      "{broken",
      JSON.stringify({ id: "b", source: "build", timestamp: attackStart, message: "Build done" }),
    ];
    const mixed = send([...normalLines(baselineWindows), ...attack, ...noise]);
    if (!mixed.ok) throw new Error(`attack batch rejected: ${mixed.error.code}`);
    expect(mixed.value.received).toBe(352);
    expect(mixed.value.accepted).toBe(350);
    expect(mixed.value.skipped).toMatchObject({ invalid: 1, nonRequest: 1 });

    const findings = [...mixed.value.findings, ...closeWindow(state)];
    const country = findings.find((f) => f.kind === "country");
    expect(country?.proposal).toMatchObject({
      kind: "country",
      value: "BR",
      suggestedAction: "challenge",
      evidence: {
        windowStart: attackStart,
        windowEnd: attackStart + WINDOW_MS,
        observed: { requests: 150, total: 350 },
        baseline: { requests: 0, total: baselineWindows * 200, windows: baselineWindows },
        sampleCount: 150,
      },
    });
    expect(findings.find((f) => f.kind === "user-agent")?.proposal).toMatchObject({
      value: "python-requests",
      suggestedAction: "challenge",
    });
    // 150 requests spread over three /24 networks stay under the per-network floor.
    expect(findings.filter((f) => f.kind === "cidr")).toEqual([]);
  });

  it("rejects an unsigned or tampered batch before touching the detector", () => {
    const state = createDetectorState();
    const rawBody = `${normalLines(0).join("\n")}\n`;
    expect(ingestVercelDrain({ rawBody, signatureHeader: undefined, secret: SECRET, state })).toEqual({
      ok: false,
      error: { code: "signature", reason: "missing_header" },
    });
    expect(
      ingestVercelDrain({ rawBody: `${rawBody}x`, signatureHeader: sign(rawBody), secret: SECRET, state }),
    ).toEqual({
      ok: false,
      error: { code: "signature", reason: "mismatch" },
    });
    expect(state.windowStart).toBeNull();
  });
});
