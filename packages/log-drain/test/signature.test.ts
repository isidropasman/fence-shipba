import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { verifyDrainSignature } from "../src/signature";

const secret = "drain-secret";
const body = '{"id":"1"}\n{"id":"2"}\n';
const sign = (payload: string | Uint8Array, key = secret) =>
  createHmac("sha1", key).update(payload).digest("hex");

describe("verifyDrainSignature", () => {
  it("accepts the HMAC-SHA1 hex digest of the raw body", () => {
    expect(verifyDrainSignature(body, sign(body), secret)).toEqual({ ok: true, value: true });
    expect(verifyDrainSignature(body, sign(body).toUpperCase(), secret).ok).toBe(true);
  });

  it("accepts a raw byte body", () => {
    const bytes = new TextEncoder().encode('{"m":"ñandú"}');
    expect(verifyDrainSignature(bytes, sign(bytes), secret).ok).toBe(true);
  });

  it("rejects a signature made with another secret or over another body", () => {
    expect(verifyDrainSignature(body, sign(body, "other"), secret)).toEqual({ ok: false, error: "mismatch" });
    expect(verifyDrainSignature(`${body} `, sign(body), secret)).toEqual({ ok: false, error: "mismatch" });
  });

  it("rejects an absent header", () => {
    expect(verifyDrainSignature(body, undefined, secret)).toEqual({ ok: false, error: "missing_header" });
    expect(verifyDrainSignature(body, null, secret)).toEqual({ ok: false, error: "missing_header" });
    expect(verifyDrainSignature(body, "", secret)).toEqual({ ok: false, error: "missing_header" });
  });

  it("rejects a header that is not a SHA-1 hex digest", () => {
    expect(verifyDrainSignature(body, "sha1=abc", secret)).toEqual({ ok: false, error: "malformed_header" });
    expect(verifyDrainSignature(body, sign(body).slice(0, 39), secret)).toEqual({
      ok: false,
      error: "malformed_header",
    });
  });

  it("refuses to verify against an empty secret", () => {
    expect(verifyDrainSignature(body, sign(body, ""), "")).toEqual({ ok: false, error: "missing_secret" });
  });
});
