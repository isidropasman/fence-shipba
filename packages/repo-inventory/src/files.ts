import { type Dirent, readFileSync, readdirSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import type { Unresolved } from "./contract";
import type { Result } from "./result";

export type ScanLimits = { maxFiles: number; maxFileBytes: number; ignoreDirs: string[] };
export type CollectedFile = { file: string; text: string };
export type Collected = {
  files: CollectedFile[];
  projectRoots: string[];
  skipped: Unresolved[];
  truncated: boolean;
};

export const DEFAULT_LIMITS: ScanLimits = {
  maxFiles: 5000,
  maxFileBytes: 512 * 1024,
  ignoreDirs: [
    "node_modules",
    "dist",
    "build",
    "out",
    "coverage",
    "test",
    "tests",
    "__tests__",
    "__mocks__",
    "vendor",
  ],
};

const SOURCE_EXTENSIONS = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];
const PROJECT_MARKER = /^(package\.json|vercel\.json|next\.config\.(js|mjs|cjs|ts))$/;
const TEST_FILE = /\.(test|spec)\.[a-z]+$/;

function isInside(root: string, candidate: string): boolean {
  const rel = relative(root, candidate);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function isSourceFile(name: string): boolean {
  if (name.endsWith(".d.ts") || name.endsWith(".d.mts") || name.endsWith(".d.cts")) return false;
  if (TEST_FILE.test(name)) return false;
  return SOURCE_EXTENSIONS.some((extension) => name.endsWith(extension));
}

export function collectSourceFiles(root: string, limits: ScanLimits): Result<Collected, string> {
  let realRoot: string;
  try {
    realRoot = realpathSync(root);
    if (!statSync(realRoot).isDirectory()) return { ok: false, error: "scan root is not a directory" };
  } catch {
    return { ok: false, error: "scan root cannot be read" };
  }

  const collected: Collected = { files: [], projectRoots: [], skipped: [], truncated: false };
  const ignored = new Set(limits.ignoreDirs);
  const visited = new Set<string>([realRoot]);
  const pending: { real: string; rel: string }[] = [{ real: realRoot, rel: "" }];

  while (pending.length > 0 && !collected.truncated) {
    const dir = pending.pop();
    if (!dir) break;
    let entries: Dirent[];
    try {
      entries = readdirSync(dir.real, { withFileTypes: true });
    } catch {
      collected.skipped.push({ file: dir.rel || ".", line: 0, reason: "directory cannot be read" });
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const subdirectories: { real: string; rel: string }[] = [];

    for (const entry of entries) {
      const rel = dir.rel ? `${dir.rel}/${entry.name}` : entry.name;
      let real = join(dir.real, entry.name);
      let isDirectory = entry.isDirectory();
      let isFile = entry.isFile();

      if (entry.isSymbolicLink()) {
        try {
          real = realpathSync(real);
          if (!isInside(realRoot, real)) {
            collected.skipped.push({ file: rel, line: 0, reason: "symlink leaves the scan root; not followed" });
            continue;
          }
          const target = statSync(real);
          isDirectory = target.isDirectory();
          isFile = target.isFile();
        } catch {
          continue;
        }
      }

      if (isDirectory) {
        if (entry.name.startsWith(".") || ignored.has(entry.name) || visited.has(real)) continue;
        visited.add(real);
        subdirectories.push({ real, rel });
        continue;
      }
      if (!isFile) continue;
      if (PROJECT_MARKER.test(entry.name)) {
        if (!collected.projectRoots.includes(dir.rel)) collected.projectRoots.push(dir.rel);
        continue;
      }
      if (!isSourceFile(entry.name)) continue;
      if (collected.files.length >= limits.maxFiles) {
        collected.truncated = true;
        collected.skipped.push({
          file: rel,
          line: 0,
          reason: `file cap of ${limits.maxFiles} reached; the rest of the tree was not scanned`,
        });
        break;
      }
      try {
        if (statSync(real).size > limits.maxFileBytes) {
          collected.skipped.push({
            file: rel,
            line: 0,
            reason: `file is larger than ${limits.maxFileBytes} bytes; not parsed`,
          });
          continue;
        }
        collected.files.push({ file: rel, text: readFileSync(real, "utf8") });
      } catch {
        collected.skipped.push({ file: rel, line: 0, reason: "file cannot be read" });
      }
    }
    pending.push(...subdirectories.reverse());
  }

  collected.files.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  collected.projectRoots.sort();
  return { ok: true, value: collected };
}
