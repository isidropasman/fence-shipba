import {
  DEFAULT_DETECTOR_CONFIG,
  type DetectorConfig,
  type DetectorState,
  type Finding,
  ingestEntries,
} from "./detector";
import { type GeoResolver, enrichWithGeo } from "./geo";
import type { Result } from "./result";
import { type DrainSignatureError, verifyDrainSignature } from "./signature";
import {
  DEFAULT_DRAIN_PARSE_LIMITS,
  type DrainParseError,
  type DrainParseLimits,
  type DrainParseReport,
  parseVercelLogDrain,
} from "./vercel";

export interface VercelDrainBatch {
  rawBody: string;
  signatureHeader: string | null | undefined;
  secret: string;
  /** Mutated in place; persist it with `snapshotDetectorState` from `@immune/log-drain/detector`. */
  state: DetectorState;
  geo?: GeoResolver;
  detector?: DetectorConfig;
  limits?: DrainParseLimits;
}

export type VercelDrainError = { code: "signature"; reason: DrainSignatureError } | DrainParseError;

export interface VercelDrainOutcome {
  format: DrainParseReport["format"];
  received: number;
  accepted: number;
  skipped: DrainParseReport["skipped"];
  findings: Finding[];
}

export function ingestVercelDrain(batch: VercelDrainBatch): Result<VercelDrainOutcome, VercelDrainError> {
  const signature = verifyDrainSignature(batch.rawBody, batch.signatureHeader, batch.secret);
  if (!signature.ok) return { ok: false, error: { code: "signature", reason: signature.error } };
  const parsed = parseVercelLogDrain(batch.rawBody, batch.limits ?? DEFAULT_DRAIN_PARSE_LIMITS);
  if (!parsed.ok) return parsed;
  const entries =
    batch.geo === undefined ? parsed.value.entries : enrichWithGeo(parsed.value.entries, batch.geo);
  // Batches are not guaranteed to be time-ordered, and the detector closes a window on the first later entry.
  const ordered = [...entries].sort((a, b) => a.timestamp - b.timestamp);
  const findings = ingestEntries(batch.state, ordered, batch.detector ?? DEFAULT_DETECTOR_CONFIG);
  return {
    ok: true,
    value: {
      format: parsed.value.format,
      received: parsed.value.received,
      accepted: entries.length,
      skipped: parsed.value.skipped,
      findings,
    },
  };
}
