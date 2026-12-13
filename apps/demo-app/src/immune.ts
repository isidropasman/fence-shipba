/**
 * Integration seam with @immune/node. The agent publishes itself on a global symbol when it was preloaded with
 * `--require @immune/node/register`; when it was not, every call here is a no-op, so the same application code
 * runs unchanged on the unprotected instance.
 */
export interface ImmuneIdentity {
  authenticated: boolean;
  userId: string;
  sessionId: string;
  role: string;
  tenantId: string;
  actorType: "human" | "agent" | "service";
  authenticationOutcome?: "success" | "failure";
}

export interface ImmuneBusinessEvent {
  action: string;
  resourceId?: string;
  resourceType?: string;
  resourceTenantId?: string;
  sensitivity?: "low" | "medium" | "high" | "critical";
  authorizationOutcome?: "allowed" | "denied";
}

interface AgentLike {
  setIdentity(identity: ImmuneIdentity): void;
  recordBusinessEvent(event: ImmuneBusinessEvent): void;
  status?: () => unknown;
}

const AGENT_KEY = Symbol.for("@immune/node/agent/v1");

function isAgent(value: unknown): value is AgentLike {
  if (typeof value !== "object" || value === null) return false;
  return (
    "setIdentity" in value && typeof value.setIdentity === "function" && "recordBusinessEvent" in value && typeof value.recordBusinessEvent === "function"
  );
}

function agent(): AgentLike | undefined {
  const candidate: unknown = (globalThis as Record<symbol, unknown>)[AGENT_KEY];
  return isAgent(candidate) ? candidate : undefined;
}

export const immune = {
  loaded(): boolean {
    return agent() !== undefined;
  },
  setIdentity(identity: ImmuneIdentity): void {
    agent()?.setIdentity(identity);
  },
  recordBusinessEvent(event: ImmuneBusinessEvent): void {
    agent()?.recordBusinessEvent(event);
  },
  status(): unknown {
    const current = agent();
    if (!current || typeof current.status !== "function") return null;
    try {
      return current.status();
    } catch {
      return null;
    }
  },
};

export function isImmuneBlock(error: unknown): boolean {
  return error instanceof Error && Symbol.for("@immune/node/blocked") in error;
}
