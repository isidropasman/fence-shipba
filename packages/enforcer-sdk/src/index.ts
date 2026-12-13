import type { ActionType, BundledPolicy } from "@immune/policy-schema";

export type SecurityPolicy = BundledPolicy;
export type ApprovedSecurityPolicy = BundledPolicy;

export interface EnforcementCapabilities {
  provider: string;
  fields: readonly string[];
  actions: readonly ActionType[];
  ruleLimit: number | null;
  limitations: readonly string[];
  permissions: readonly string[];
  propagation: "immediate" | "eventual" | "unknown";
  rollback: boolean;
  ownership: string;
}

export type ValidationResult =
  | { status: "supported" }
  | { status: "unsupported" | "invalid"; reasons: [string, ...string[]] };

export type DeploymentReceipt =
  | { ok: true; policyId: string; revision: number; resourceId: string; status: "pending" | "active" }
  | { ok: false; error: string };

export interface PolicyDeploymentStatus {
  policyId: string;
  status: "absent" | "pending" | "active" | "drifted" | "unknown";
  revision?: number;
  resourceId?: string;
  error?: string;
}

export type RollbackReceipt = { ok: true; policyId: string } | { ok: false; error: string };

export interface SecurityEnforcer {
  capabilities(): Promise<EnforcementCapabilities>;
  /** Return unsupported with reasons whenever translation cannot preserve all policy semantics. */
  validatePolicy(policy: SecurityPolicy): Promise<ValidationResult>;
  deployPolicy(policy: ApprovedSecurityPolicy): Promise<DeploymentReceipt>;
  getPolicyStatus(policyId: string): Promise<PolicyDeploymentStatus>;
  rollbackPolicy(policyId: string): Promise<RollbackReceipt>;
}
