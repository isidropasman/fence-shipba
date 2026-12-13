import { describe, expect, it } from "vitest";
import { discoverByBehavior, renderDiscovery } from "../src/discover-by-behavior";

describe("discoverByBehavior", () => {
  it("surfaces the planted next-resume header with no CVE input", () => {
    const outcome = discoverByBehavior(1);
    expect(outcome.result.ok).toBe(true);
    const f = outcome.discoveredAttackHeader;
    expect(f).not.toBeNull();
    if (f === null) throw new Error("no finding");
    expect(f.header).toBe(outcome.stream.attackHeader);
    expect(f.novelty).toBeGreaterThan(0.95);
    expect(f.bodyRatio ?? 0).toBeGreaterThan(1);
    expect(f.proposedRule.id).toBe("anomaly.header:next-resume");
    expect(f.proposedRule.bornShadow).toBe(true);
  });

  it("is deterministic and renders a report naming the rule", () => {
    const a = renderDiscovery(discoverByBehavior(1));
    const b = renderDiscovery(discoverByBehavior(1));
    expect(a).toBe(b);
    expect(a).toContain("anomaly.header:next-resume");
    expect(a).toContain("born shadow");
  });
});
