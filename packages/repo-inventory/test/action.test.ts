import { execFile } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { type Server, createServer } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { CodeInventoryPublishSchema } from "../src/contract";

const here = dirname(fileURLToPath(import.meta.url));
const actionDir = join(here, "..", "..", "..", "integrations", "github-action");
const scratch = mkdtempSync(join(tmpdir(), "repo-inventory-action-"));
const actionPath = join(scratch, "action");
const repo = join(scratch, "repo");
const API_KEY = "immune_ak_action_0123456789";

const received: { url: string; authorization: string | undefined; body: string }[] = [];
let respondWith = 202;
let server: Server;
let baseUrl = "";
let firstCommit = "";
let secondCommit = "";

function sh(file: string, args: string[], options: { cwd?: string; env?: NodeJS.ProcessEnv } = {}) {
  return new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
    execFile(file, args, { ...options, encoding: "utf8" }, (error, stdout, stderr) => {
      resolve({ code: error ? (typeof error.code === "number" ? error.code : 1) : 0, stdout, stderr });
    });
  });
}

async function git(...args: string[]): Promise<string> {
  const result = await sh(
    "git",
    ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", ...args],
    { cwd: repo },
  );
  if (result.code !== 0) throw new Error(`git ${args.join(" ")} failed: ${result.stderr}`);
  return result.stdout.trim();
}

let runCount = 0;
async function runAction(env: Record<string, string>) {
  const summaryFile = join(scratch, `summary-${runCount++}.md`);
  writeFileSync(summaryFile, "");
  const result = await sh("bash", [join(actionPath, "run.sh")], {
    cwd: repo,
    env: {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      RUNNER_TEMP: scratch,
      GITHUB_WORKSPACE: repo,
      GITHUB_STEP_SUMMARY: summaryFile,
      GITHUB_REPOSITORY: "acme/ledger",
      GITHUB_SHA: secondCommit,
      GITHUB_REF: "refs/heads/main",
      IMMUNE_ACTION_PATH: actionPath,
      IMMUNE_DEFAULT_BRANCH: "main",
      IMMUNE_CONTROL_PLANE_URL: baseUrl,
      IMMUNE_APP_ID: "app_123",
      IMMUNE_WORKING_DIRECTORY: ".",
      IMMUNE_SOFT_FAIL: "false",
      ...env,
    },
  });
  return { ...result, summary: readFileSync(summaryFile, "utf8") };
}

const appSource = (extra: string): string =>
  `import express from "express";\nconst app = express();\napp.use(express.json());\napp.get("/invoices", (_req, res) => res.end());\n${extra}`;

beforeAll(async () => {
  // run.sh runs `dist/cli.cjs`, a bundle that is not built during tests: this stand-in loads the same CLI from source.
  const require = createRequire(import.meta.url);
  mkdirSync(join(actionPath, "dist"), { recursive: true });
  copyFileSync(join(actionDir, "run.sh"), join(actionPath, "run.sh"));
  writeFileSync(
    join(actionPath, "dist", "cli.cjs"),
    `require(${JSON.stringify(require.resolve("tsx/cjs"))});\nrequire(${JSON.stringify(join(here, "..", "src", "cli.ts"))});\n`,
  );

  mkdirSync(join(repo, "src"), { recursive: true });
  await git("init", "--quiet", "--initial-branch=main");
  writeFileSync(join(repo, "package.json"), "{}");
  writeFileSync(join(repo, "src", "app.ts"), appSource(""));
  await git("add", "package.json", "src/app.ts");
  await git("commit", "--quiet", "-m", "first");
  firstCommit = await git("rev-parse", "HEAD");
  writeFileSync(
    join(repo, "src", "app.ts"),
    appSource('app.post("/payments", (req, res) => res.json({ amount: req.body.amount }));\n'),
  );
  await git("commit", "--quiet", "-am", "second");
  secondCommit = await git("rev-parse", "HEAD");

  server = createServer((request, response) => {
    let body = "";
    request.on("data", (chunk: Buffer) => {
      body += chunk.toString("utf8");
    });
    request.on("end", () => {
      received.push({ url: request.url ?? "", authorization: request.headers.authorization, body });
      response.statusCode = respondWith;
      response.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}, 30_000);

beforeEach(() => {
  received.length = 0;
  respondWith = 202;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
  rmSync(scratch, { recursive: true, force: true });
});

describe("github action run.sh", { timeout: 30_000 }, () => {
  it("on a pull request, summarises the endpoint diff and the rules, and does not publish", async () => {
    const result = await runAction({
      GITHUB_EVENT_NAME: "pull_request",
      GITHUB_REF: "refs/pull/7/merge",
      IMMUNE_BASE_SHA: firstCommit,
      IMMUNE_API_KEY: API_KEY,
    });
    expect(result.code).toBe(0);
    expect(result.summary).toContain("## Immune code inventory");
    expect(result.summary).toContain("2 endpoints");
    expect(result.summary).toContain(`Compared against ${firstCommit}.`);
    expect(result.summary).toContain("1 added, 0 removed, 0 changed.");
    expect(result.summary).toMatch(/\| `POST` \| `\/payments` \|.*\| added \|/);
    expect(result.summary).toContain("### Proposed firewall rules");
    expect(result.summary).toMatch(/\| content-type-allowlist \| `\/payments` \| POST \| application\/json \| deny \|/);
    expect(result.summary).not.toContain("`/invoices`");
    expect(received).toEqual([]);
    expect((await git("worktree", "list")).split("\n").length).toBe(1);
  });

  it("on a pull request without a reachable base, still reports the scan", async () => {
    const result = await runAction({ GITHUB_EVENT_NAME: "pull_request", IMMUNE_BASE_SHA: "a".repeat(40) });
    expect(result.code).toBe(0);
    expect(result.summary).toContain("2 endpoints");
    expect(result.summary).toContain("No base commit to compare against");
  });

  it("on a push to the default branch, publishes the manifest with the diff", async () => {
    const result = await runAction({ GITHUB_EVENT_NAME: "push", IMMUNE_BEFORE_SHA: firstCommit, IMMUNE_API_KEY: API_KEY });
    expect(result.code).toBe(0);
    expect(result.stdout + result.stderr).not.toContain(API_KEY);
    expect(result.summary).toContain("Published to the control plane.");
    expect(received.length).toBe(1);
    expect(received[0]?.url).toBe("/v1/applications/app_123/code-inventory");
    expect(received[0]?.authorization).toBe(`Bearer ${API_KEY}`);
    const body = CodeInventoryPublishSchema.parse(JSON.parse(received[0]?.body ?? ""));
    expect(body.commit).toBe(secondCommit);
    expect(body.ref).toBe("refs/heads/main");
    expect(body.repository).toBe("acme/ledger");
    expect(body.manifest.endpoints.map((endpoint) => endpoint.route)).toEqual(["/invoices", "/payments"]);
    expect(body.diff?.added.map((endpoint) => endpoint.route)).toEqual(["/payments"]);
  });

  it("skips publishing cleanly when there is no api key", async () => {
    const result = await runAction({ GITHUB_EVENT_NAME: "push", IMMUNE_BEFORE_SHA: firstCommit, IMMUNE_API_KEY: "" });
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("::warning title=Immune code inventory::api-key is empty");
    expect(received).toEqual([]);
  });

  it("does not publish from a branch other than the default one", async () => {
    const result = await runAction({
      GITHUB_EVENT_NAME: "push",
      GITHUB_REF: "refs/heads/feature",
      IMMUNE_BEFORE_SHA: firstCommit,
      IMMUNE_API_KEY: API_KEY,
    });
    expect(result.code).toBe(0);
    expect(received).toEqual([]);
  });

  it("fails the step when the control plane rejects the publish, unless soft-fail is set", async () => {
    respondWith = 403;
    const env = { GITHUB_EVENT_NAME: "push", IMMUNE_BEFORE_SHA: "0".repeat(40), IMMUNE_API_KEY: API_KEY };
    const hard = await runAction(env);
    expect(hard.code).toBe(1);
    expect(hard.stdout).toContain("::error title=Immune code inventory::immune-inventory: publish failed: control plane answered 403");
    expect(hard.stdout + hard.stderr).not.toContain(API_KEY);

    const soft = await runAction({ ...env, IMMUNE_SOFT_FAIL: "true" });
    expect(soft.code).toBe(0);
    expect(soft.stdout).toContain("::warning title=Immune code inventory::");
    expect(received.length).toBe(2);
    expect(received.every((request) => !request.body.includes('"diff"'))).toBe(true);
  });

  it("treats inputs as data, not as shell source", async () => {
    const marker = join(scratch, "pwned");
    const result = await runAction({
      GITHUB_EVENT_NAME: "pull_request",
      IMMUNE_WORKING_DIRECTORY: `$(touch ${marker})`,
      IMMUNE_BASE_SHA: `$(touch ${marker})`,
    });
    expect(result.code).toBe(1);
    expect(existsSync(marker)).toBe(false);

    const escaping = await runAction({ GITHUB_EVENT_NAME: "pull_request", IMMUNE_WORKING_DIRECTORY: "../outside" });
    expect(escaping.code).toBe(1);
    expect(escaping.stdout).toContain("working-directory must be a relative path inside the workspace");
  });
});
