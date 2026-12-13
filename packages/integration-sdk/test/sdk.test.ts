import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import { SecretValue, envCredentialResolver } from "../src/index";

describe("SecretValue", () => {
  it("never leaks through JSON, template strings or inspect", () => {
    const secret = new SecretValue("xoxb-very-secret");
    const holder = { token: secret, nested: [secret] };
    expect(JSON.stringify(holder)).not.toContain("xoxb");
    expect(`${secret}`).toBe("[SECRET]");
    expect(inspect(holder, { depth: 5 })).not.toContain("xoxb");
    expect(Object.keys(secret)).toEqual([]);
    expect(secret.reveal()).toBe("xoxb-very-secret");
  });
});

describe("envCredentialResolver", () => {
  it("resolves env refs and reports missing ones without throwing", async () => {
    const resolve = envCredentialResolver({ SLACK_BOT_TOKEN: "xoxb-1" });
    const found = await resolve({ store: "env", ref: "SLACK_BOT_TOKEN" });
    expect(found.ok && found.value.reveal()).toBe("xoxb-1");
    expect(await resolve({ store: "env", ref: "NOPE" })).toEqual({ ok: false, error: { code: "credential-unavailable", ref: { store: "env", ref: "NOPE" } } });
    expect((await resolve({ store: "vault", ref: "SLACK_BOT_TOKEN" })).ok).toBe(false);
  });
});
