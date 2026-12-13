import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Result } from "@immune/shared-types";
import { runCommand } from "./process";

export interface Sandbox {
  dir: string;
  versions: Record<string, string>;
}

function packageName(spec: string) {
  const at = spec.lastIndexOf("@");
  return at > 0 ? spec.slice(0, at) : spec;
}

async function installedVersion(dir: string, name: string): Promise<Result<string, string>> {
  try {
    const manifest: unknown = JSON.parse(
      await readFile(join(dir, "node_modules", name, "package.json"), "utf8"),
    );
    if (
      manifest &&
      typeof manifest === "object" &&
      "version" in manifest &&
      typeof manifest.version === "string"
    )
      return { ok: true, value: manifest.version };
    return { ok: false, error: `${name} has no version in its package.json` };
  } catch (error) {
    return {
      ok: false,
      error: `${name} is not installed: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

export async function createSandbox(input: {
  label: string;
  tarball: string;
  packages: string[];
  fixtureDir: string;
}): Promise<Result<Sandbox, string>> {
  let dir: string;
  try {
    dir = await mkdtemp(join(tmpdir(), `immune-compat-${input.label}-`));
    await cp(input.fixtureDir, dir, { recursive: true });
    await writeFile(
      join(dir, "package.json"),
      JSON.stringify({ name: `immune-compat-${input.label}`, version: "0.0.0", private: true }),
    );
  } catch (error) {
    return {
      ok: false,
      error: `could not prepare the sandbox: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
  const installed = await runCommand(
    "npm",
    ["install", "--no-audit", "--no-fund", "--loglevel=error", "--save", input.tarball, ...input.packages],
    { cwd: dir, timeoutMs: 300_000 },
  );
  if (!installed.ok)
    return {
      ok: false,
      error: `npm install ${input.packages.join(" ")} failed (${installed.error.reason}, exit ${installed.error.exitCode}):\n${installed.error.output}`,
    };
  const versions: Record<string, string> = {};
  for (const name of ["@immune/node", ...input.packages.map(packageName)]) {
    const version = await installedVersion(dir, name);
    if (!version.ok) return version;
    versions[name] = version.value;
  }
  return { ok: true, value: { dir, versions } };
}

export async function removeSandbox(sandbox: Sandbox | undefined) {
  if (sandbox) await rm(sandbox.dir, { recursive: true, force: true, maxRetries: 3 });
}
