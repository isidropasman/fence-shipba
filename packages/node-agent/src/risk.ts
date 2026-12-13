import { createSessionRiskScorer } from "@immune/behavioral-engine/runtime";
import type { BehaviorProfile } from "@immune/policy-schema";

export function riskEngine(profile?: BehaviorProfile) {
  if (profile) return createSessionRiskScorer(profile);
}
