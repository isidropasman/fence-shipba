import { readFile, realpath } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join, resolve, sep } from "node:path";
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

const FRAMEWORKS = ["express", "fastify", "next", "koa", "@nestjs/core", "hapi", "hono"];

/** Package directories of the frameworks CommonJS has already loaded, whatever package.json declares them. */
function loadedFrameworks(from: string) {
  const dirs = new Map<string, string>();
  let files: string[];
  try {
    files = Object.keys(createRequire(join(from, "noop.js")).cache);
  } catch {
    return dirs;
  }
  for (const file of files) {
    for (const name of FRAMEWORKS) {
      if (dirs.has(name)) continue;
      const marker = `${sep}node_modules${sep}${name.replace("/", sep)}${sep}`;
      const at = file.lastIndexOf(marker);
      if (at >= 0) dirs.set(name, file.slice(0, at + marker.length - 1));
    }
  }
  return dirs;
}

export async function inventory(entry = process.argv[1] ?? "index.js", cwd = process.cwd()) {
  const script = resolve(entry);
  // Launchers such as `next start`, `nest start` or `tsx` make argv[1] a dependency's own binary; walking
  // up from it lands on that dependency's package.json instead of the application's.
  const launcher = script.split(sep).includes("node_modules");
  let dir = launcher ? resolve(cwd) : dirname(script);
  let root = await manifest(join(dir, "package.json"));
  while (!root && dirname(dir) !== dir) {
    dir = dirname(dir);
    root = await manifest(join(dir, "package.json"));
  }
  const moduleSystem: AgentRegisterRequest["moduleSystem"] =
    !launcher && entry.endsWith(".mjs")
      ? "esm"
      : !launcher && entry.endsWith(".cjs")
        ? "commonjs"
        : root?.type === "module"
          ? "esm"
          : root
            ? "commonjs"
            : "unknown";
  const dependencies: Dependency[] = [];
  const frameworks: AgentRegisterRequest["frameworks"] = [];
  const seen = new Set<string>();
  const report = (name: string, version: unknown) => {
    if (!FRAMEWORKS.includes(name) || frameworks.length >= 16 || frameworks.some((f) => f.name === name))
      return;
    frameworks.push({
      name,
      version: typeof version === "string" && version.length <= 64 ? version : "unknown",
    });
  };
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
      const actual = typeof child?.name === "string" && child.name.length <= 214 ? child.name : name;
      report(actual, version);
      if (typeof version !== "string" || version.length > 64) continue;
      dependencies.push({ name: actual, version, direct, source: "runtime", ecosystem: "npm" });
      pending.push({ dir: dirname(file), pkg: child, direct: false });
    }
  }
  for (const [name, dir] of loadedFrameworks(resolve(cwd)))
    report(name, (await manifest(join(dir, "package.json")))?.version);
  return {
    moduleSystem,
    dependencies,
    frameworks,
    appVersion: typeof root?.version === "string" ? root.version : undefined,
  };
}
