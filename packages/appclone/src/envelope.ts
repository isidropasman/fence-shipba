/**
 * Replay envelope (SPEC §16 "Contextual replay"): everything a sandbox needs to re-create one scenario without
 * production data. Requests are normalized and carry test identities only; credentials are never part of it.
 */
export interface ReplayCheck {
  /** Response status must be one of these. */
  status?: number[];
  /** Response status must be none of these. */
  notStatus?: number[];
  /** Dot path into the JSON response body. */
  jsonPath?: string;
  equals?: string | number | boolean | null;
  notEquals?: string | number | boolean | null;
}

export interface ReplayRequest {
  id: string;
  /** `app` = the application port, `control` = the application's synthetic-state/observability port. */
  target: "app" | "control";
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  /** Name of a test identity from `testIdentities`; its session token is attached as a bearer token. */
  identity?: string;
  /** Exact request body bytes (kept as text so key order and unusual keys survive). */
  body?: string;
  contentType?: string;
}

export interface TestIdentity {
  name: string;
  role: string;
  login: { path: string; body: string; tokenJsonPath: string };
}

export interface ExpectedProperty {
  id: string;
  description: string;
  /** Request whose response is inspected. */
  requestId: string;
  /** The property holds when every check passes. */
  holdsWhen: ReplayCheck[];
}

export interface ReplayEnvelope {
  id: string;
  title: string;
  deployment: { appVersion: string; deploymentId: string };
  /** Session context: which identity drives the scenario and what makes the session relevant. */
  session: { identity: string | null; notes: string };
  testIdentities: TestIdentity[];
  /** Requests that put the synthetic resources into a known state (run first). */
  syntheticState: ReplayRequest[];
  /** Earlier events of the session that the scenario depends on. */
  priorEvents: ReplayRequest[];
  /** The normalized request(s) under test. */
  requests: ReplayRequest[];
  /** Non-secret configuration the scenario depends on. */
  configuration: Record<string, string>;
  expectedSecurityProperties: ExpectedProperty[];
  expectedBehavior: ExpectedProperty[];
}
