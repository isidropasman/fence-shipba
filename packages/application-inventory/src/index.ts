import { DependencySchema, type Dependency, type Result } from "@immune/shared-types";
import { parse } from "yaml";
import { z } from "zod";

export type InventoryFormat =
  | "package-lock"
  | "package-lock.json"
  | "pnpm-lock.yaml"
  | "yarn.lock"
  | "cyclonedx";
const refs = z.record(z.unknown()).optional();
const manifest = z.object({
  dependencies: refs,
  devDependencies: refs,
  optionalDependencies: refs,
  peerDependencies: refs,
});
function directNames(m: z.infer<typeof manifest>) {
  return Object.keys({
    ...m.dependencies,
    ...m.devDependencies,
    ...m.optionalDependencies,
    ...m.peerDependencies,
  });
}
const npm = z.object({
  lockfileVersion: z.union([z.literal(2), z.literal(3)]),
  packages: z.record(manifest.extend({ name: z.string().optional(), version: z.string().optional() })),
});
const pnpm = manifest.extend({
  packages: z.record(z.unknown()).default({}),
  importers: z.record(manifest).optional(),
  lockfileVersion: z.union([z.string(), z.number()]),
});
const component = z.object({
  name: z.string(),
  group: z.string().optional(),
  version: z.string().optional(),
  purl: z.string().optional(),
  "bom-ref": z.string().optional(),
});
const bom = z.object({
  bomFormat: z.literal("CycloneDX"),
  metadata: z.object({ component: z.object({ "bom-ref": z.string().optional() }).optional() }).optional(),
  components: z.array(component),
  dependencies: z.array(z.object({ ref: z.string(), dependsOn: z.array(z.string()).optional() })).optional(),
});
export function parseInventory(
  format: InventoryFormat,
  input: unknown,
  rootNames?: string[],
): Result<Dependency[], string> {
  const rows: Dependency[] = [];
  function add(name: string, version: string, direct?: boolean) {
    rows.push(
      DependencySchema.parse({ name, version, direct, source: format === "cyclonedx" ? "sbom" : "lockfile" }),
    );
  }
  try {
    if (format === "yarn.lock") {
      if (typeof input !== "string") return { ok: false, error: "Expected yarn.lock text" };
      for (const block of input.split(/\n(?=[^\s#])/)) {
        const selector = block.split("\n")[0]?.match(/^["']?((?:@[^/]+\/)?[^@"'\s]+)@/);
        const version = block.match(/^\s+version:?\s+["']?([^\s"']+)/m)?.[1];
        if (selector?.[1] && version && !block.includes("@workspace:"))
          add(selector[1], version, rootNames?.includes(selector[1]));
      }
      if (!rows.length && !input.includes("yarn lockfile") && !input.includes("__metadata:"))
        return { ok: false, error: "Invalid yarn lockfile" };
    } else if (format === "pnpm-lock.yaml") {
      const data = pnpm.parse(typeof input === "string" ? parse(input, { maxAliasCount: 50 }) : input);
      const roots = new Set<string>();
      for (const importer of data.importers ? Object.values(data.importers) : [data]) {
        for (const group of [
          importer.dependencies,
          importer.devDependencies,
          importer.optionalDependencies,
          importer.peerDependencies,
        ]) {
          for (const [name, entry] of Object.entries(group ?? {})) {
            const ref =
              typeof entry === "string"
                ? entry
                : z.object({ version: z.string() }).safeParse(entry).data?.version;
            if (ref) roots.add(`${name}@${ref.split(/[(_]/)[0]}`);
          }
        }
      }
      for (const key of Object.keys(data.packages)) {
        const [, name, version] = key.replace(/^\//, "").match(/^((?:@[^/]+\/)?[^/@]+)[@/]([^(_]+)/) ?? [];
        if (name && version) add(name, version, rootNames?.includes(name) ?? roots.has(`${name}@${version}`));
      }
    } else if (format === "package-lock.json" || format === "package-lock") {
      const { packages } = npm.parse(typeof input === "string" ? JSON.parse(input) : input);
      const roots = rootNames ?? directNames(packages[""] ?? {});
      for (const [path, pkg] of Object.entries(packages)) {
        if (!path.includes("node_modules/") || !pkg.version) continue;
        const alias = path.split("node_modules/").at(-1);
        if (alias)
          add(pkg.name ?? alias, pkg.version, path === `node_modules/${alias}` && roots.includes(alias));
      }
    } else if (format === "cyclonedx") {
      const data = bom.parse(typeof input === "string" ? JSON.parse(input) : input);
      const root = data.metadata?.component?.["bom-ref"];
      const direct = data.dependencies?.find((d) => d.ref === root)?.dependsOn;
      for (const c of data.components) {
        if (!c.version || (c.purl && !c.purl.startsWith("pkg:npm/"))) continue;
        const name = c.purl
          ? decodeURIComponent(
              c.purl
                .slice(8)
                .split(/[?#]/)[0]
                ?.replace(/@[^/]+$/, "") ?? "",
            )
          : c.group
            ? `${c.group}/${c.name}`
            : c.name;
        if (name)
          add(name, c.version, c["bom-ref"] ? direct?.includes(c["bom-ref"]) : rootNames?.includes(name));
      }
    } else return { ok: false, error: "Unknown inventory format" };
    return { ok: true, value: mergeInventory([], rows) };
  } catch {
    return { ok: false, error: `Invalid ${format}` };
  }
}

export function mergeInventory(runtime: Dependency[], imported: Dependency[]): Dependency[] {
  const unique = new Map<string, Dependency>();
  for (const d of [...runtime, ...imported]) {
    const key = JSON.stringify([d.ecosystem, d.name, d.version]);
    const prev = unique.get(key);
    if (
      !prev ||
      (prev.source !== "runtime" && d.source === "runtime") ||
      (prev.source === d.source && d.direct && !prev.direct)
    )
      unique.set(key, d);
  }
  return [...unique.values()];
}

export function applicationDNA(
  dependencies: Dependency[],
  context: { runtime?: string; frameworks?: string[]; instrumentationCoverage?: number } = {},
) {
  const unknowns = Object.keys({ runtime: null, frameworks: null, instrumentationCoverage: null }).filter(
    (k) => context[k as keyof typeof context] === undefined,
  );
  if (dependencies.some((d) => d.source !== "runtime")) unknowns.push("deployment of imported dependencies");
  return {
    runtime: context.runtime ?? null,
    frameworks: context.frameworks ?? null,
    instrumentationCoverage: context.instrumentationCoverage ?? null,
    unknowns,
    dependencyCounts: {
      total: dependencies.length,
      runtime: dependencies.filter((d) => d.source === "runtime").length,
      direct: dependencies.filter((d) => d.direct).length,
      transitive: dependencies.filter((d) => d.direct === false).length,
      unknown: dependencies.filter((d) => d.direct === undefined).length,
    },
  };
}
