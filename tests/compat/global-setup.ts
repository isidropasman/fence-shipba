import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { GlobalSetupContext } from "vitest/node";
import { runCommand } from "./src/process";

declare module "vitest" {
  export interface ProvidedContext {
    agentTarball: string;
  }
}

const agentDir = fileURLToPath(new URL("../../packages/node-agent", import.meta.url));

export default async function setup({ provide }: GlobalSetupContext) {
  const dir = await mkdtemp(join(tmpdir(), "immune-compat-pack-"));
  const packed = await runCommand("pnpm", ["pack", "--pack-destination", dir], {
    cwd: agentDir,
    timeoutMs: 180_000,
  });
  if (!packed.ok)
    throw new Error(`pnpm pack of @immune/node failed (${packed.error.reason}):\n${packed.error.output}`);
  const tarball = (await readdir(dir)).find((file) => file.endsWith(".tgz"));
  if (!tarball) throw new Error(`pnpm pack of @immune/node produced no tarball in ${dir}:\n${packed.value}`);
  provide("agentTarball", join(dir, tarball));
  return async () => {
    await rm(dir, { recursive: true, force: true });
  };
}
