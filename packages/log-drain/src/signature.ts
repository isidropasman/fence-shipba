import { createHmac, timingSafeEqual } from "node:crypto";
import type { Result } from "./result";

export const DRAIN_SIGNATURE_HEADER = "x-vercel-signature";

export type DrainSignatureError = "missing_secret" | "missing_header" | "malformed_header" | "mismatch";

const SHA1_HEX = /^[0-9a-f]{40}$/i;

export function verifyDrainSignature(
  rawBody: string | Uint8Array,
  header: string | null | undefined,
  secret: string,
): Result<true, DrainSignatureError> {
  if (secret.length === 0) return { ok: false, error: "missing_secret" };
  if (header === null || header === undefined || header.length === 0) {
    return { ok: false, error: "missing_header" };
  }
  if (!SHA1_HEX.test(header)) return { ok: false, error: "malformed_header" };
  const expected = createHmac("sha1", secret).update(rawBody).digest();
  const received = Buffer.from(header, "hex");
  if (!timingSafeEqual(expected, received)) return { ok: false, error: "mismatch" };
  return { ok: true, value: true };
}
