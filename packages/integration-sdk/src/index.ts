import { inspect } from "node:util";
import { type Result, err, ok } from "@immune/shared-types";

export type IntegrationKind = "slack" | "github" | "cloudflare" | "vercel";

/** Where a secret lives. This is what gets stored, logged and returned by APIs — never the secret itself. */
export interface CredentialRef {
  store: "env" | "database" | "vault";
  /** Env var name, row id or vault path. */
  ref: string;
}

/**
 * Wrapper that keeps a secret out of JSON, string interpolation, console and util.inspect output.
 * The raw value is reachable only through `reveal()`, at the call site that hands it to the vendor SDK.
 */
export class SecretValue {
  readonly #value: string;

  constructor(value: string) {
    this.#value = value;
  }

  reveal(): string {
    return this.#value;
  }

  toJSON(): string {
    return "[SECRET]";
  }

  toString(): string {
    return "[SECRET]";
  }

  [inspect.custom](): string {
    return "[SECRET]";
  }
}

export type CredentialError = { code: "credential-unavailable"; ref: CredentialRef };
export type CredentialResolver = (ref: CredentialRef) => Promise<Result<SecretValue, CredentialError>>;

export const envCredentialResolver =
  (env: Record<string, string | undefined> = process.env): CredentialResolver =>
  async (ref) => {
    const value = ref.store === "env" ? env[ref.ref] : undefined;
    return value ? ok(new SecretValue(value)) : err({ code: "credential-unavailable", ref });
  };

export interface RequestedPermission {
  /** Vendor's own name for the permission (Slack scope, GitHub App permission, …). */
  name: string;
  access: "read" | "write";
  /** Shown to the customer on the connect screen. */
  reason: string;
  optional?: boolean;
}

export interface IntegrationStatus {
  kind: IntegrationKind;
  connected: boolean;
  /** `local-adapter` = a labelled in-process stand-in is answering, not the vendor. */
  mode: "live" | "local-adapter";
  detail?: string;
  checkedAt: number;
}

export interface Integration {
  readonly kind: IntegrationKind;
  readonly requestedPermissions: readonly RequestedPermission[];
  status(): Promise<IntegrationStatus>;
}
