import { type KeyPairKeyObjectResult, createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, timingSafeEqual, verify } from "node:crypto";
import {
  type PolicyBundle,
  PolicyBundleSchema,
  type SignatureAlgorithm,
  type SignedBundle,
  SignedBundleSchema,
} from "@fence/policy-schema";

export type Result<T, E> = { ok: true; value: T } | { ok: false; error: E };

/** Deterministic JSON: sorted keys, no undefined. Signer and verifier must agree byte-for-byte. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

export interface SigningKey {
  keyId: string;
  alg: SignatureAlgorithm;
  privateKeyPem: string;
  publicKeyPem: string;
}

export interface TrustedKey {
  alg: SignatureAlgorithm;
  publicKeyPem: string;
}

const DIGEST: Record<SignatureAlgorithm, string | null> = { "ecdsa-p384-sha384": "sha384", "ml-dsa-87": null };

export function supportsAlgorithm(alg: SignatureAlgorithm): boolean {
  if (alg === "ecdsa-p384-sha384") return true;
  try {
    // Key type is absent from older @types/node and older runtimes alike.
    (generateKeyPairSync as unknown as (type: string) => unknown)("ml-dsa-87");
    return true;
  } catch {
    return false;
  }
}

export function generateSigningKey(alg: SignatureAlgorithm = "ecdsa-p384-sha384", keyId = `k_${randomBytes(6).toString("hex")}`): SigningKey {
  const pair: KeyPairKeyObjectResult =
    alg === "ecdsa-p384-sha384"
      ? generateKeyPairSync("ec", { namedCurve: "P-384" })
      : (generateKeyPairSync as unknown as (type: string) => KeyPairKeyObjectResult)("ml-dsa-87");
  return {
    keyId,
    alg,
    privateKeyPem: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

export function signBundle(bundle: PolicyBundle, key: Pick<SigningKey, "keyId" | "alg" | "privateKeyPem">): SignedBundle {
  const bytes = Buffer.from(canonicalJson(PolicyBundleSchema.parse(bundle)), "utf8");
  const signature = sign(DIGEST[key.alg], bytes, createPrivateKey(key.privateKeyPem));
  return { payload: bytes.toString("base64url"), signature: signature.toString("base64url"), keyId: key.keyId, alg: key.alg };
}

export type BundleRejection =
  | "malformed-envelope"
  | "unknown-key"
  | "bad-signature"
  | "malformed-payload"
  | "wrong-tenant"
  | "wrong-application"
  | "replayed-or-stale-revision"
  | "not-yet-valid"
  | "incompatible-agent";

export interface VerifyExpectations {
  /** Rotation = ship the new key here before the control plane starts signing with it. */
  trustedKeys: Readonly<Record<string, TrustedKey>>;
  tenantId?: string;
  applicationId: string;
  /** Revision currently active on this agent; anything <= is refused (replay / rollback protection). */
  activeRevision: number;
  now: number;
  agentVersion?: string;
  clockSkewMs?: number;
}

function semverGte(a: string, b: string): boolean {
  const pa = a.split(/[.-]/).map((n) => Number.parseInt(n, 10) || 0);
  const pb = b.split(/[.-]/).map((n) => Number.parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d > 0;
  }
  return true;
}

/**
 * JSON.parse into null-prototype objects. The agent runs inside the protected process: if that process's
 * Object.prototype is polluted, inherited keys would otherwise fail every strict schema and lock the agent
 * out of the very bundle that blocks the attack.
 */
export function parseOwnJson(text: string): unknown {
  return JSON.parse(text, (_key, value: unknown) =>
    value !== null && typeof value === "object" && !Array.isArray(value) ? Object.assign(Object.create(null), value) : value,
  );
}

/**
 * The signature is checked over the exact received bytes before anything is parsed, so no attacker-controlled
 * structure reaches the schema validator unauthenticated. An expired bundle still verifies: staleness is a
 * reporting concern (`bundle.expiresAt`), not a reason to drop protection.
 */
export function verifyBundle(input: unknown, expect: VerifyExpectations): Result<PolicyBundle, BundleRejection> {
  // Re-read through parseOwnJson so a caller holding a plain object is just as safe from inherited keys.
  let own: unknown;
  try {
    own = parseOwnJson(JSON.stringify(input) ?? "null");
  } catch {
    return { ok: false, error: "malformed-envelope" };
  }
  const env = SignedBundleSchema.safeParse(own);
  if (!env.success) return { ok: false, error: "malformed-envelope" };
  const trusted = Object.hasOwn(expect.trustedKeys, env.data.keyId) ? expect.trustedKeys[env.data.keyId] : undefined;
  // The algorithm comes from the trusted key, never from the envelope: prevents algorithm-substitution.
  if (!trusted || trusted.alg !== env.data.alg) return { ok: false, error: "unknown-key" };
  const bytes = Buffer.from(env.data.payload, "base64url");
  let valid = false;
  try {
    valid = verify(DIGEST[trusted.alg], bytes, createPublicKey(trusted.publicKeyPem), Buffer.from(env.data.signature, "base64url"));
  } catch {
    valid = false;
  }
  if (!valid) return { ok: false, error: "bad-signature" };

  let json: unknown;
  try {
    json = parseOwnJson(bytes.toString("utf8"));
  } catch {
    return { ok: false, error: "malformed-payload" };
  }
  const parsed = PolicyBundleSchema.safeParse(json);
  if (!parsed.success) return { ok: false, error: "malformed-payload" };
  const b = parsed.data;
  if (expect.tenantId !== undefined && b.tenantId !== expect.tenantId) return { ok: false, error: "wrong-tenant" };
  if (b.applicationId !== expect.applicationId) return { ok: false, error: "wrong-application" };
  if (b.revision <= expect.activeRevision) return { ok: false, error: "replayed-or-stale-revision" };
  if (b.notBefore > expect.now + (expect.clockSkewMs ?? 60_000)) return { ok: false, error: "not-yet-valid" };
  if (expect.agentVersion && !semverGte(expect.agentVersion, b.minAgentVersion)) return { ok: false, error: "incompatible-agent" };
  return { ok: true, value: b };
}

export function newNonce(): string {
  return randomBytes(16).toString("base64url");
}

/** Keyed, per-tenant pseudonym: stable for correlation, not reversible without the tenant key. */
export function pseudonymize(value: string, key: string, namespace = "id"): string {
  return `p_${createHmac("sha256", key).update(`${namespace}\0${value}`).digest("base64url").slice(0, 22)}`;
}

export function generateToken(prefix: "fence_ak" | "fence_ut" | "fence_mcp"): string {
  return `${prefix}_${randomBytes(24).toString("base64url")}`;
}

/** Tokens are high-entropy random strings, so a fast hash is appropriate for lookup. Never store the raw token. */
export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function safeEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

const SECRET_KEY = /pass(word)?|secret|token|authorization|cookie|api[-_]?key|credential|session[-_]?id|card|cvv|ssn/i;

/** Defense in depth for logs and evidence payloads; telemetry itself never carries these fields by construction. */
export function redact<T>(value: T, depth = 0): T {
  if (depth > 8 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((v) => redact(v, depth + 1)) as T;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) out[k] = SECRET_KEY.test(k) ? "[REDACTED]" : redact(v, depth + 1);
  return out as T;
}
