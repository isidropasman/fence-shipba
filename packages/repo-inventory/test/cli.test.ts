import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { type IncomingHttpHeaders, type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type CliEnv, runCli } from "../src/commands";
import { CodeInventoryPublishSchema, ManifestDiffSchema, ManifestSchema } from "../src/contract";

const here = dirname(fileURLToPath(import.meta.url));
const scratch = mkdtempSync(join(tmpdir(), "repo-inventory-cli-"));
const API_KEY = "immune_ak_test_0123456789abcdef";

type Received = { method: string; url: string; headers: IncomingHttpHeaders; body: string };
const received: Received[] = [];
let respondWith = 202;
let hang = false;
let server: Server;
let baseUrl = "";

beforeAll(async () => {
  server = createServer((request, response) => {
    let body = "";
    request.on("data", (chunk: Buffer) => {
      body += chunk.toString("utf8");
    });
    request.on("end", () => {
      received.push({ method: request.method ?? "", url: request.url ?? "", headers: request.headers, body });
      if (hang) return;
      response.statusCode = respondWith;
      response.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
  rmSync(scratch, { recursive: true, force: true });
});

async function run(argv: string[], env: CliEnv = {}): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = "";
  let stderr = "";
  const code = await runCli(argv, env, {
    stdout: (text) => {
      stdout += text;
    },
    stderr: (text) => {
      stderr += text;
    },
  });
  return { code, stdout, stderr };
}

const expressManifest = join(scratch, "express.json");
const fastifyManifest = join(scratch, "fastify.json");
const publishEnv = (): CliEnv => ({
  IMMUNE_API_KEY: API_KEY,
  IMMUNE_CONTROL_PLANE_URL: baseUrl,
  IMMUNE_APP_ID: "app_123",
  GITHUB_SHA: "0123456789abcdef0123456789abcdef01234567",
  GITHUB_REF: "refs/heads/main",
  GITHUB_REPOSITORY: "acme/ledger",
});

describe("scan", () => {
  it("writes a valid manifest and a summary on stderr", async () => {
    const result = await run(["scan", join(here, "fixtures", "express-app"), "--out", expressManifest]);
    expect(result.code).toBe(0);
    expect(result.stdout).toBe("");
    expect(result.stderr).toBe("scanned 13 files: 19 endpoints (auth required 10, unknown 7, none 2), 5 unresolved\n");
    expect(ManifestSchema.parse(JSON.parse(readFileSync(expressManifest, "utf8"))).endpoints.length).toBe(19);
    expect((await run(["scan", join(here, "fixtures", "fastify-app"), "--out", fastifyManifest])).code).toBe(0);
  });

  it("prints the manifest on stdout without --out", async () => {
    const result = await run(["scan", join(here, "fixtures", "next-app")]);
    expect(result.code).toBe(0);
    expect(ManifestSchema.parse(JSON.parse(result.stdout)).endpoints.length).toBe(13);
  });

  it("fails on a missing directory and on bad usage", async () => {
    expect((await run(["scan", join(scratch, "nope")])).code).toBe(1);
    expect((await run(["scan"])).code).toBe(2);
    expect((await run(["scan", ".", "--max-files", "zero"])).code).toBe(2);
    expect((await run(["frobnicate"])).code).toBe(2);
    expect((await run([])).code).toBe(2);
  });
});

describe("diff and rules", () => {
  it("diffs two manifests as JSON and as markdown", async () => {
    const json = await run(["diff", expressManifest, fastifyManifest]);
    expect(json.code).toBe(0);
    const diff = ManifestDiffSchema.parse(JSON.parse(json.stdout));
    expect(diff.added.length).toBeGreaterThan(0);
    expect(diff.removed.length).toBeGreaterThan(0);
    const markdown = await run(["diff", expressManifest, fastifyManifest, "--format", "markdown"]);
    expect(markdown.stdout).toContain("### Endpoint changes");
    expect(markdown.stdout).toContain("`/api/accounts`");
  });

  it("rejects a file that is not a manifest", async () => {
    const bogus = join(scratch, "bogus.json");
    writeFileSync(bogus, JSON.stringify({ endpoints: "nope" }));
    const result = await run(["diff", bogus, expressManifest]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("previous manifest is not valid");
  });

  it("proposes rules, optionally limited to what changed since a previous manifest", async () => {
    const all = await run(["rules", expressManifest]);
    expect(all.code).toBe(0);
    const proposals: { kind: string; route: string }[] = JSON.parse(all.stdout);
    expect(proposals.some((proposal) => proposal.kind === "unlisted-route")).toBe(false);

    const withPrefix = await run(["rules", expressManifest, "--api-prefix", "/api"]);
    expect(JSON.parse(withPrefix.stdout).some((proposal: { kind: string }) => proposal.kind === "unlisted-route")).toBe(true);

    const unchanged = await run(["rules", expressManifest, "--since", expressManifest]);
    expect(JSON.parse(unchanged.stdout)).toEqual([]);

    const markdown = await run(["rules", expressManifest, "--format", "markdown"]);
    expect(markdown.stdout).toContain("### Proposed firewall rules");
  });
});

describe("publish", () => {
  it("posts the contract body with the bearer token and never prints the token", async () => {
    received.length = 0;
    respondWith = 202;
    const diffFile = join(scratch, "diff.json");
    expect((await run(["diff", fastifyManifest, expressManifest, "--out", diffFile])).code).toBe(0);
    const result = await run(["publish", expressManifest, "--diff", diffFile], publishEnv());
    expect(result.code).toBe(0);
    expect(result.stderr).toBe("published 19 endpoints (HTTP 202, attempt 1)\n");
    expect(result.stdout + result.stderr).not.toContain(API_KEY);

    expect(received.length).toBe(1);
    const [request] = received;
    expect(request?.method).toBe("POST");
    expect(request?.url).toBe("/v1/applications/app_123/code-inventory");
    expect(request?.headers.authorization).toBe(`Bearer ${API_KEY}`);
    expect(request?.headers["content-type"]).toBe("application/json");
    const body = CodeInventoryPublishSchema.parse(JSON.parse(request?.body ?? ""));
    expect(body.commit).toBe("0123456789abcdef0123456789abcdef01234567");
    expect(body.ref).toBe("refs/heads/main");
    expect(body.repository).toBe("acme/ledger");
    expect(body.manifest.endpoints.length).toBe(19);
    expect(body.diff?.added.length).toBeGreaterThan(0);
  });

  it("exits non-zero when the control plane rejects it, and zero with --soft-fail", async () => {
    received.length = 0;
    respondWith = 401;
    const hard = await run(["publish", expressManifest], publishEnv());
    expect(hard.code).toBe(1);
    expect(hard.stderr).toContain("publish failed: control plane answered 401");
    expect(hard.stderr).not.toContain(API_KEY);
    expect(received.length).toBe(1);

    const soft = await run(["publish", expressManifest, "--soft-fail"], publishEnv());
    expect(soft.code).toBe(0);
    expect(soft.stderr).toContain("(ignored: --soft-fail)");
  });

  it("gives up after the timeout", async () => {
    received.length = 0;
    hang = true;
    const result = await run(["publish", expressManifest, "--timeout", "100"], publishEnv());
    hang = false;
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("control plane did not answer in time");
    expect(received.length).toBe(3);
  });

  it("does not send anything without a token, an https URL or commit metadata", async () => {
    received.length = 0;
    const noKey = await run(["publish", expressManifest], { ...publishEnv(), IMMUNE_API_KEY: undefined });
    expect(noKey.code).toBe(1);
    expect(noKey.stderr).toContain("IMMUNE_API_KEY is not set");
    expect((await run(["publish", expressManifest, "--soft-fail"], { ...publishEnv(), IMMUNE_API_KEY: "" })).code).toBe(0);

    const insecure = await run(["publish", expressManifest], { ...publishEnv(), IMMUNE_CONTROL_PLANE_URL: "http://example.com" });
    expect(insecure.code).toBe(1);
    expect(insecure.stderr).toContain("must be https");

    const noCommit = await run(["publish", expressManifest], { ...publishEnv(), GITHUB_SHA: undefined });
    expect(noCommit.code).toBe(1);
    expect(noCommit.stderr).toContain("commit");
    expect(received.length).toBe(0);
  });

  it("has no flag that takes the token", async () => {
    const result = await run(["publish", expressManifest, "--api-key", API_KEY], publishEnv());
    expect(result.code).toBe(2);
    expect(result.stderr).not.toContain(API_KEY);
  });
});
