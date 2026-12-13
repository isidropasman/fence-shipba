import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { runCommand } from "./src/process";
import { type Sandbox, createSandbox, removeSandbox } from "./src/sandbox";

const PUBLIC_EXPORTS = ["ImmuneBlockedError", "immune"];
const PUBLIC_METHODS = [
  "expressMiddleware",
  "initialize",
  "protect",
  "recordBusinessEvent",
  "setIdentity",
  "shutdown",
  "status",
  "wrapListener",
];
const where = `[@immune/node tarball · node ${process.version}]`;

function parse(output: string): Record<string, unknown> {
  const value: unknown = JSON.parse(output);
  if (!value || typeof value !== "object") throw new Error(`${where} unexpected loader output: ${output}`);
  return { ...value };
}

describe("@immune/node packed tarball", () => {
  let sandbox: Sandbox | undefined;
  const tarball = inject("agentTarball");

  const node = async (args: string[]) => {
    if (!sandbox) throw new Error(`${where} sandbox was not created`);
    const result = await runCommand(process.execPath, args, { cwd: sandbox.dir, timeoutMs: 30_000 });
    if (!result.ok)
      throw new Error(
        `${where} node ${args.join(" ")} failed (${result.error.reason}, exit ${result.error.exitCode}):\n${result.error.output}`,
      );
    return result.value;
  };

  beforeAll(async () => {
    const created = await createSandbox({
      label: "tarball",
      tarball,
      packages: [],
      fixtureDir: fileURLToPath(new URL("./fixtures/tarball", import.meta.url)),
    });
    if (!created.ok) throw new Error(`${where} ${created.error}`);
    sandbox = created.value;
  });
  afterAll(() => removeSandbox(sandbox));

  it("ships only the manifest and the dual build, with no workspace references", async () => {
    const listed = await runCommand("tar", ["-tzf", tarball], { cwd: process.cwd(), timeoutMs: 30_000 });
    if (!listed.ok) throw new Error(`${where} could not list ${basename(tarball)}: ${listed.error.output}`);
    const files = listed.value.split("\n").filter(Boolean).sort();
    expect(files, `${where} tarball contents`).toEqual([
      "package/README.md",
      "package/dist/index.cjs",
      "package/dist/index.d.cts",
      "package/dist/index.d.ts",
      "package/dist/index.js",
      "package/dist/register.cjs",
      "package/dist/register.d.cts",
      "package/dist/register.d.ts",
      "package/dist/register.js",
      "package/package.json",
    ]);
    const manifest = await node([
      "-e",
      "process.stdout.write(require('node:fs').readFileSync('node_modules/@immune/node/package.json','utf8'))",
    ]);
    expect(manifest, `${where} the packed manifest still has workspace: ranges`).not.toContain("workspace:");
  });

  it("installs without pulling runtime dependencies", async () => {
    const installed = await node([
      "-e",
      "process.stdout.write(JSON.stringify(require('node:fs').readdirSync('node_modules').filter((n) => !n.startsWith('.'))))",
    ]);
    expect(JSON.parse(installed), `${where} node_modules of a consumer that only installs the agent`).toEqual(
      ["@immune"],
    );
  });

  it.each([
    ["require (CJS)", "load.cjs", join("dist", "index.cjs"), join("dist", "register.cjs")],
    ["import (ESM)", "load.mjs", join("dist", "index.js"), join("dist", "register.js")],
  ])("loads and exposes the public API through %s", async (_label, script, entry, register) => {
    const loaded = parse(await node([script]));
    expect(loaded.exports, `${where} ${script} exports`).toEqual(PUBLIC_EXPORTS);
    expect(loaded.methods, `${where} ${script} immune methods`).toEqual(
      expect.arrayContaining(PUBLIC_METHODS),
    );
    expect(loaded.blockedIsError, `${where} ${script} ImmuneBlockedError`).toBe(true);
    expect(loaded.registered, `${where} ${script} status() before initialize`).toBe(false);
    expect(String(loaded.entry).endsWith(entry), `${where} ${script} resolved ${loaded.entry}`).toBe(true);
    expect(String(loaded.register).endsWith(register), `${where} ${script} resolved ${loaded.register}`).toBe(
      true,
    );
  });

  it("shares one agent between the CJS and ESM builds in the same process", async () => {
    expect(parse(await node(["both.mjs"])), `${where} dual-package hazard`).toEqual({
      sameAgent: true,
      crossFormatInstanceof: true,
    });
  });

  it.each(["--require", "--import"])("preloads @immune/node/register with %s", async (flag) => {
    const output = await node([
      flag,
      "@immune/node/register",
      "-e",
      "process.stdout.write('preloaded');process.exit(0)",
    ]);
    expect(output, `${where} ${flag} @immune/node/register`).toContain("preloaded");
  });
});
