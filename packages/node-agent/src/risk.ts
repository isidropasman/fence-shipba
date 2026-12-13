import { createSessionRiskScorer } from "@fence/behavioral-engine/runtime";
import type { BehaviorProfile } from "@fence/policy-schema";

export function riskEngine(profile?: BehaviorProfile) {
  if (profile) return createSessionRiskScorer(profile);
}
