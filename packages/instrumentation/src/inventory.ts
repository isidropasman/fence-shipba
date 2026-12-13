import { readFile, realpath } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import type { AgentRegisterRequest, Dependency } from "@immune/shared-types";

async function manifest(file: string) {
  try {
    const data: unknown = JSON.parse(await readFile(file, "utf8"));
    if (data && typeof data === "object") return data as Record<string, unknown>;
  } catch {}
}
async function locate(start: string, name: string) {
  let dir = start;
  while (true) {
    try {
      return await realpath(join(dir, "node_modules", name, "package.json"));
    } catch {}
    if (dirname(dir) === dir) return;
    dir = dirname(dir);
  }
}

export async function inventory(entry = process.argv[1] ?? "index.js") {
  let dir = dirname(resolve(entry));
  let root = await manifest(join(dir, "package.json"));
  while (!root && dirname(dir) !== dir) {
    dir = dirname(dir);
    root = await manifest(join(dir, "package.json"));
  }
  const moduleSystem: AgentRegisterRequest["moduleSystem"] = entry.endsWith(".mjs")
    ? "esm"
    : entry.endsWith(".cjs")
      ? "commonjs"
      : root?.type === "module"
        ? "esm"
        : root
          ? "commonjs"
          : "unknown";
  const dependencies: Dependency[] = [];
  const frameworks: AgentRegisterRequest["frameworks"] = [];
  const seen = new Set<string>();
  const pending = [{ dir, pkg: root, direct: true }];
  for (const { dir, pkg, direct } of pending) {
    if (!pkg) continue;
    const names = new Set<string>();
    for (const record of [
      pkg.dependencies,
      pkg.optionalDependencies,
      pkg.peerDependencies,
      direct ? pkg.devDependencies : undefined,
    ]) {
      if (record && typeof record === "object")
        for (const key of Object.keys(record))
          if (
            !direct ||
            record !== pkg.devDependencies ||
            ["express", "fastify", "next", "koa"].includes(key)
          )
            names.add(key);
    }
    for (const name of names) {
      if (dependencies.length >= 5000) break;
      if (!/^(?:@[\w.-]+\/)?[\w.-]+$/.test(name) || name.length > 214 || name === "..") continue;
      const file = await locate(dir, name);
      if (!file || seen.has(file)) continue;
      seen.add(file);
      const child = await manifest(file);
      const version = child?.version;
      if (typeof version !== "string" || version.length > 64) continue;
      const actual = typeof child?.name === "string" && child.name.length <= 214 ? child.name : name;
      dependencies.push({ name: actual, version, direct, source: "runtime", ecosystem: "npm" });
      if (
        ["express", "fastify", "next", "koa", "@nestjs/core", "hapi", "hono"].includes(actual) &&
        frameworks.length < 16
      )
        frameworks.push({ name: actual, version });
      pending.push({ dir: dirname(file), pkg: child, direct: false });
    }
  }
  return {
    moduleSystem,
    dependencies,
    frameworks,
    appVersion: typeof root?.version === "string" ? root.version : undefined,
  };
}
