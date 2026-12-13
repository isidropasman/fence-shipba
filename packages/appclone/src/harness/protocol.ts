import type { ReplayEnvelope } from "../envelope";

export const PLAN_ENV = "APPCLONE_PLAN_B64";
export const RESULT_PREFIX = "APPCLONE_RESULT ";

export interface HarnessAgentPlan {
  /** Signed bundle exactly as a control plane would serve it. */
  signedBundle: unknown;
  trustedKeys: Record<string, { alg: string; publicKeyPem: string }>;
  tenantId: string;
  applicationId: string;
  revision: number;
  /** Synthetic agent key; never a real control-plane credential. */
  apiKey: string;
  /** Value appended to NODE_OPTIONS of the application process. */
  nodeOptions: string;
  stubPort: number;
}

export interface HarnessPlan {
  app: { command: string[]; env: Record<string, string>; appPort: number; controlPort: number; readyPath: string };
  agent?: HarnessAgentPlan;
  envelopes: ReplayEnvelope[];
  startTimeoutMs: number;
  requestTimeoutMs: number;
}

export interface PropertyOutcome {
  id: string;
  kind: "security" | "behavior";
  description: string;
  holds: boolean;
  observed: string;
}

export interface EnvelopeOutcome {
  id: string;
  /** False when a setup step failed, i.e. the scenario itself could not be staged. */
  staged: boolean;
  requests: { id: string; status: number }[];
  properties: PropertyOutcome[];
  problems: string[];
}

export interface HarnessResult {
  appStarted: boolean;
  agent: { requested: boolean; registered: boolean; acks: { revision: number; status: string; reason?: string }[]; enforcementRecords: number };
  envelopes: EnvelopeOutcome[];
  problems: string[];
}
