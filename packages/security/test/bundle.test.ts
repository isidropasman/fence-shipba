import type { PolicyBundle } from "@fence/policy-schema";
import { describe, expect, it } from "vitest";
import { generateSigningKey, newNonce, pseudonymize, redact, signBundle, verifyBundle } from "../src/index";

const key = generateSigningKey();
const bundle = (revision: number): PolicyBundle => ({
  schemaVersion: 1,
  tenantId: "t1",
  applicationId: "app1",
  revision,
  issuedAt: 1000,
  notBefore: 1000,
  expiresAt: 2000,
  minAgentVersion: "0.1.0",
  nonce: newNonce(),
  policies: [],
  protectionPaused: false,
});
const expect0 = { trustedKeys: { [key.keyId]: { alg: key.alg, publicKeyPem: key.publicKeyPem } }, applicationId: "app1", tenantId: "t1", activeRevision: 0, now: 1500, agentVersion: "0.1.0" };

describe("signed bundles", () => {
  it("verifies a genuine bundle, even past expiry (last-known-good)", () => {
    const r = verifyBundle(signBundle(bundle(1), key), { ...expect0, now: 9999 });
    expect(r.ok && r.value.revision).toBe(1);
  });
  it("still verifies inside a process whose Object.prototype was polluted", () => {
    const signed = JSON.parse(JSON.stringify(signBundle(bundle(1), key)));
    const proto = Object.prototype as Record<string, unknown>;
    proto.polluted = true;
    try {
      expect(verifyBundle(signed, expect0).ok).toBe(true);
    } finally {
      Reflect.deleteProperty(proto, "polluted");
    }
  });
  it("rejects tampering, unknown keys, algorithm substitution, replay and cross-tenant bundles", () => {
    const signed = signBundle(bundle(5), key);
    const tampered = { ...signed, payload: Buffer.from(JSON.stringify({ ...bundle(5), revision: 6 })).toString("base64url") };
    expect(verifyBundle(tampered, expect0)).toEqual({ ok: false, error: "bad-signature" });
    expect(verifyBundle({ ...signed, keyId: "other" }, expect0)).toEqual({ ok: false, error: "unknown-key" });
    expect(verifyBundle({ ...signed, alg: "ml-dsa-87" }, expect0)).toEqual({ ok: false, error: "unknown-key" });
    expect(verifyBundle({ ...signed, keyId: "__proto__" }, expect0)).toEqual({ ok: false, error: "unknown-key" });
    expect(verifyBundle(signed, { ...expect0, activeRevision: 5 })).toEqual({ ok: false, error: "replayed-or-stale-revision" });
    expect(verifyBundle(signed, { ...expect0, applicationId: "app2" })).toEqual({ ok: false, error: "wrong-application" });
    expect(verifyBundle(signed, { ...expect0, tenantId: "t2" })).toEqual({ ok: false, error: "wrong-tenant" });
    expect(verifyBundle(signed, { ...expect0, agentVersion: "0.0.9" })).toEqual({ ok: false, error: "incompatible-agent" });
    expect(verifyBundle("garbage", expect0)).toEqual({ ok: false, error: "malformed-envelope" });
  });
  it("pseudonyms are stable per key and differ across tenants; redact strips secrets", () => {
    expect(pseudonymize("u1", "k1")).toBe(pseudonymize("u1", "k1"));
    expect(pseudonymize("u1", "k1")).not.toBe(pseudonymize("u1", "k2"));
    expect(redact({ a: { password: "x", ok: 1 }, Authorization: "y" })).toEqual({ a: { password: "[REDACTED]", ok: 1 }, Authorization: "[REDACTED]" });
  });
});
