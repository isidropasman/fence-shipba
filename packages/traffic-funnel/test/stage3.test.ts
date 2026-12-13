import { describe, expect, it } from "vitest";
import { classifyRequest, createFunnelState } from "../src/index";
import { buildProfile, compileProfile, createLearnerState, observeRequest } from "../src/profile";
import { request, shopTraffic } from "./fixtures";

const learner = createLearnerState();
for (const entry of shopTraffic()) observeRequest(learner, entry);
const profile = compileProfile(buildProfile(learner));

describe("stage 3", () => {
  it("sends a route seen too rarely to review, with the reason", () => {
    const decision = classifyRequest(createFunnelState(), request({ path: "/api/export" }), profile);
    expect(decision).toMatchObject({ stage: 3, verdict: "review", reason: "rare-route" });
    expect(decision.detail).toContain("GET /api/export");
  });

  it("sends a content type never seen on a known endpoint to review", () => {
    const decision = classifyRequest(
      createFunnelState(),
      request({ method: "POST", path: "/api/login", contentType: "application/xml", bodySize: 80 }),
      profile,
    );
    expect(decision).toMatchObject({ stage: 3, verdict: "review", reason: "unusual-content-type" });
    expect(decision.detail).toContain("application/xml");
  });

  it("sends a body far above the largest seen to review, and tolerates ordinary growth", () => {
    const post = { method: "POST", path: "/api/login", contentType: "application/json" };
    expect(classifyRequest(createFunnelState(), request({ ...post, bodySize: 900 }), profile).reason).toBe(
      "expected",
    );
    expect(
      classifyRequest(createFunnelState(), request({ ...post, bodySize: 200_000 }), profile),
    ).toMatchObject({ stage: 3, verdict: "review", reason: "unusual-body-size" });
  });

  it("does not judge shape when the source carries none (plain access logs)", () => {
    const decision = classifyRequest(
      createFunnelState(),
      request({ method: "POST", path: "/api/login" }),
      profile,
    );
    expect(decision).toMatchObject({ stage: 2, verdict: "allow" });
  });
});
