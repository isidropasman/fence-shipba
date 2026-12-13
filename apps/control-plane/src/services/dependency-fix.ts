import { type Result, err, ok } from "@immune/shared-types";

export interface FileChange {
  path: string;
  before: string;
  after: string;
}

export type FixPlanError =
  | { code: "not-a-dependency"; message: string }
  | { code: "already-fixed"; message: string }
  | { code: "unsupported-range"; message: string }
  | { code: "invalid-manifest"; message: string };

export type ManifestSection = "dependencies" | "devDependencies" | "optionalDependencies";

export interface ManifestBump {
  change: FileChange;
  section: ManifestSection;
  from: string;
  to: string;
}

export type LockOutcome =
  | { status: "updated"; change: FileChange; entries: string[] }
  | { status: "needs-regeneration"; reason: string };

export interface RegistryVersion {
  tarball: string;
  integrity: string;
  dependencies: Record<string, string>;
  peerDependencies: Record<string, string>;
  optionalDependencies: Record<string, string>;
  engines: Record<string, string> | null;
  license: string | null;
}

const MANIFEST_SECTIONS: readonly ManifestSection[] = ["dependencies", "devDependencies", "optionalDependencies"];

type Version = readonly [number, number, number];
type Span = { start: number; end: number };
type Edit = Span & { text: string };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseJson(text: string): Result<unknown, string> {
  try {
    return ok(JSON.parse(text));
  } catch {
    return err("not valid JSON");
  }
}

/* ───────────── versions ─────────────
 * `semver` is not a dependency of this app, so only plain `x.y.z` and the four range shapes below are
 * understood. Everything else is reported as unknown and the callers fall back instead of guessing.
 */

const PLAIN_VERSION = /^(\d{1,9})\.(\d{1,9})\.(\d{1,9})$/;
const SIMPLE_RANGE = /^((?:\^|~|>=|=)?\s*)(\d{1,9}\.\d{1,9}\.\d{1,9})$/;

function parseVersion(text: string): Version | null {
  const match = PLAIN_VERSION.exec(text);
  return match ? [Number(match[1]), Number(match[2]), Number(match[3])] : null;
}

function compareVersions(a: Version, b: Version): number {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

function satisfies(version: Version, range: string): boolean | null {
  const trimmed = range.trim();
  if (trimmed === "" || trimmed === "*") return true;
  const match = SIMPLE_RANGE.exec(trimmed);
  const base = match?.[2] === undefined ? null : parseVersion(match[2]);
  if (!match || !base) return null;
  const operator = (match[1] ?? "").trim();
  const order = compareVersions(version, base);
  if (operator === "" || operator === "=") return order === 0;
  if (operator === ">=") return order >= 0;
  if (order < 0) return false;
  if (operator === "~") return version[0] === base[0] && version[1] === base[1];
  if (base[0] > 0) return version[0] === base[0];
  if (base[1] > 0) return version[0] === 0 && version[1] === base[1];
  return order === 0;
}

/* ───────────── text-preserving JSON edits ─────────────
 * Files are edited by replacing the exact span of a value, so indentation, key order, line endings and the
 * trailing newline survive by construction. The scanner assumes text that `JSON.parse` already accepted.
 */

function skipWhitespace(text: string, from: number): number {
  let index = from;
  while (index < text.length && " \t\r\n".includes(text.charAt(index))) index++;
  return index;
}

function endOfString(text: string, from: number): number {
  let index = from + 1;
  while (index < text.length && text.charAt(index) !== '"') index += text.charAt(index) === "\\" ? 2 : 1;
  return index + 1;
}

function endOfValue(text: string, from: number): number {
  const first = text.charAt(from);
  if (first === '"') return endOfString(text, from);
  if (first === "{" || first === "[") {
    let depth = 0;
    let index = from;
    while (index < text.length) {
      const char = text.charAt(index);
      if (char === '"') {
        index = endOfString(text, index);
        continue;
      }
      if (char === "{" || char === "[") depth++;
      if (char === "}" || char === "]") depth--;
      index++;
      if (depth === 0) return index;
    }
    return index;
  }
  let index = from;
  while (index < text.length && !",}] \t\r\n".includes(text.charAt(index))) index++;
  return index;
}

function locateValue(text: string, path: readonly string[]): Span | null {
  let index = skipWhitespace(text, 0);
  for (const key of path) {
    if (text.charAt(index) !== "{") return null;
    index = skipWhitespace(text, index + 1);
    // JSON.parse keeps the last of duplicated keys, so the last one is the one to edit.
    let hit = -1;
    while (index < text.length && text.charAt(index) === '"') {
      const keyEnd = endOfString(text, index);
      const parsedKey = parseJson(text.slice(index, keyEnd));
      index = skipWhitespace(text, keyEnd);
      if (text.charAt(index) !== ":") return null;
      index = skipWhitespace(text, index + 1);
      if (parsedKey.ok && parsedKey.value === key) hit = index;
      index = skipWhitespace(text, endOfValue(text, index));
      if (text.charAt(index) === ",") index = skipWhitespace(text, index + 1);
    }
    if (hit < 0) return null;
    index = hit;
  }
  return { start: index, end: endOfValue(text, index) };
}

function applyEdits(text: string, edits: readonly Edit[]): string {
  let result = text;
  for (const edit of [...edits].sort((a, b) => b.start - a.start)) {
    result = result.slice(0, edit.start) + edit.text + result.slice(edit.end);
  }
  return result;
}

function renderObject(value: Record<string, string>, text: string, at: number): string {
  const unit = /\n(\t+| +)"/.exec(text)?.[1];
  if (unit === undefined) return JSON.stringify(value);
  const lineStart = text.lastIndexOf("\n", at - 1) + 1;
  const base = /^[ \t]*/.exec(text.slice(lineStart, at))?.[0] ?? "";
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  return JSON.stringify(value, null, unit).split("\n").join(eol + base);
}

/* ───────────── package.json ───────────── */

export function planManifestBump(input: {
  path: string;
  text: string;
  packageName: string;
  fixedVersion: string;
}): Result<ManifestBump, FixPlanError> {
  const { path, text, packageName, fixedVersion } = input;
  const parsed = parseJson(text);
  if (!parsed.ok || !isRecord(parsed.value)) {
    return err({ code: "invalid-manifest", message: `${path} is not a JSON object` });
  }
  const manifest = parsed.value;
  const sections = MANIFEST_SECTIONS.filter((name) => {
    const section = manifest[name];
    return isRecord(section) && Object.hasOwn(section, packageName);
  });
  const [section] = sections;
  if (section === undefined) {
    return err({ code: "not-a-dependency", message: `${packageName} is not declared in ${path}` });
  }
  if (sections.length > 1) {
    return err({
      code: "unsupported-range",
      message: `${packageName} is declared in ${sections.join(" and ")}; which one applies is not decided here`,
    });
  }
  const declared = manifest[section];
  const from = isRecord(declared) ? declared[packageName] : undefined;
  if (typeof from !== "string") {
    return err({ code: "invalid-manifest", message: `${section}.${packageName} is not a string` });
  }
  const fixed = parseVersion(fixedVersion);
  if (!fixed) {
    return err({ code: "unsupported-range", message: "the fixed version is not a plain x.y.z version" });
  }
  const match = SIMPLE_RANGE.exec(from);
  const current = match?.[2] === undefined ? null : parseVersion(match[2]);
  if (!match || !current) {
    return err({
      code: "unsupported-range",
      message: `${section}.${packageName} is not an exact, ^, ~ or >= range on a plain x.y.z version`,
    });
  }
  if (compareVersions(current, fixed) >= 0) {
    return err({ code: "already-fixed", message: `${section}.${packageName} already requires ${fixedVersion} or later` });
  }
  const to = `${match[1] ?? ""}${fixedVersion}`;
  const span = locateValue(text, [section, packageName]);
  if (!span || text.slice(span.start, span.end) !== JSON.stringify(from)) {
    return err({ code: "invalid-manifest", message: `${section}.${packageName} could not be located in the text` });
  }
  const after = applyEdits(text, [{ ...span, text: JSON.stringify(to) }]);
  return ok({ change: { path, before: text, after }, section, from, to });
}

/* ───────────── package-lock.json ───────────── */

const LOCK_RANGE_FIELDS = ["dependencies", "optionalDependencies", "peerDependencies", "devDependencies"] as const;
// Anything outside this list (bin, funding, deprecated, os, cpu, hasInstallScript, link, an alias `name`, …)
// describes the old tarball and cannot be recomputed from the registry fields this planner receives.
const KNOWN_ENTRY_KEYS = new Set([
  "version",
  "resolved",
  "integrity",
  "dev",
  "optional",
  "devOptional",
  "peer",
  "license",
  "engines",
  "dependencies",
  "peerDependencies",
  "optionalDependencies",
]);

function rangesOf(value: unknown): Record<string, string> | null {
  if (value === undefined) return {};
  if (!isRecord(value)) return null;
  const ranges: Record<string, string> = {};
  for (const [name, range] of Object.entries(value)) {
    if (typeof range !== "string") return null;
    ranges[name] = range;
  }
  return ranges;
}

function sameRanges(a: Record<string, string>, b: Record<string, string>): boolean {
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((key) => Object.hasOwn(b, key) && a[key] === b[key]);
}

function without(ranges: Record<string, string>, excluded: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(ranges).filter(([name]) => !Object.hasOwn(excluded, name)));
}

function originOf(url: string): string | null {
  const match = /^(https?:\/\/[^/?#]+)\//.exec(url);
  return match?.[1]?.toLowerCase() ?? null;
}

function installedKey(fromKey: string, packageName: string, packages: Record<string, unknown>): string | null {
  let base = fromKey;
  for (;;) {
    const candidate = base === "" ? `node_modules/${packageName}` : `${base}/node_modules/${packageName}`;
    if (Object.hasOwn(packages, candidate)) return candidate;
    if (base === "") return null;
    const nested = base.lastIndexOf("/node_modules/");
    base = nested >= 0 ? base.slice(0, nested) : "";
  }
}

function legacyPath(key: string): string[] | null {
  if (!key.startsWith("node_modules/")) return null;
  const names = key.slice("node_modules/".length).split("/node_modules/");
  return names.flatMap((name) => ["dependencies", name]);
}

function valueAt(root: unknown, path: readonly string[]): unknown {
  let current = root;
  for (const key of path) {
    if (!isRecord(current) || !Object.hasOwn(current, key)) return undefined;
    current = current[key];
  }
  return current;
}

/**
 * Rewrites the lock entries of one package in place, and only when that is provably what a reinstall would
 * produce for them: same dependency sets (so the tree does not change), same registry origin, every dependent
 * range still satisfied. Any doubt returns `needs-regeneration`; a guessed lockfile would fail `npm ci` in the
 * customer's pipeline, or worse, install something nobody reviewed.
 */
export function planNpmLockBump(input: {
  path: string;
  text: string;
  packageName: string;
  fixedVersion: string;
  registry: RegistryVersion;
  /** New range of the root manifest, mirrored into `packages[""]`. */
  manifestRange?: string;
}): LockOutcome {
  const { path, text, packageName, fixedVersion, registry, manifestRange } = input;
  const regenerate = (reason: string): LockOutcome => ({ status: "needs-regeneration", reason });

  const parsed = parseJson(text);
  if (!parsed.ok || !isRecord(parsed.value)) return regenerate(`${path} is not a JSON object`);
  const lock = parsed.value;
  const lockfileVersion = lock.lockfileVersion;
  if (lockfileVersion !== 2 && lockfileVersion !== 3) {
    return regenerate("only lockfileVersion 2 and 3 are rewritten in place");
  }
  const packages = lock.packages;
  if (!isRecord(packages)) return regenerate("the lockfile has no packages map");
  const fixed = parseVersion(fixedVersion);
  if (!fixed) return regenerate("the fixed version is not a plain x.y.z version");
  const newOrigin = originOf(registry.tarball);
  if (newOrigin === null) return regenerate("the registry tarball is not an http(s) URL");

  const suffix = `/node_modules/${packageName}`;
  const installed = Object.keys(packages).filter((key) => key === suffix.slice(1) || key.endsWith(suffix));
  if (installed.length === 0) return regenerate(`${packageName} has no entry in the lockfile`);

  const edits: Edit[] = [];
  const replace = (valuePath: readonly string[], replacement: (at: number) => string): boolean => {
    const span = locateValue(text, valuePath);
    if (!span) return false;
    edits.push({ ...span, text: replacement(span.start) });
    return true;
  };
  const replaceString = (valuePath: readonly string[], value: string): boolean =>
    replace(valuePath, () => JSON.stringify(value));

  const targets: string[] = [];
  for (const key of installed) {
    const entry = packages[key];
    if (!isRecord(entry)) return regenerate(`${key} is not an object`);
    const version = typeof entry.version === "string" ? parseVersion(entry.version) : null;
    if (!version) return regenerate(`${key} has no plain x.y.z version`);
    if (compareVersions(version, fixed) >= 0) continue;

    const unknownKey = Object.keys(entry).find((name) => !KNOWN_ENTRY_KEYS.has(name));
    if (unknownKey !== undefined) {
      return regenerate(`${key} carries "${unknownKey}", which cannot be recomputed for ${fixedVersion}`);
    }
    if (typeof entry.resolved !== "string" || typeof entry.integrity !== "string") {
      return regenerate(`${key} has no resolved URL or integrity to replace`);
    }
    if (originOf(entry.resolved) !== newOrigin) {
      return regenerate(`${key} was resolved from a different registry than the one that was queried`);
    }
    const dependencies = rangesOf(entry.dependencies);
    const optional = rangesOf(entry.optionalDependencies);
    const peer = rangesOf(entry.peerDependencies);
    if (!dependencies || !optional || !peer) return regenerate(`${key} has dependency sets that are not range maps`);
    // Registry metadata of older publishes repeats optional dependencies under `dependencies`; lockfiles do not.
    const sameTree =
      sameRanges(without(dependencies, optional), without(registry.dependencies, registry.optionalDependencies)) &&
      sameRanges(optional, registry.optionalDependencies) &&
      sameRanges(peer, registry.peerDependencies);
    if (!sameTree) {
      return regenerate(`${packageName}@${fixedVersion} does not declare the same dependencies as ${key}`);
    }

    const base = ["packages", key];
    let located =
      replaceString([...base, "version"], fixedVersion) &&
      replaceString([...base, "resolved"], registry.tarball) &&
      replaceString([...base, "integrity"], registry.integrity);
    if (Object.hasOwn(entry, "license") && entry.license !== registry.license) {
      if (registry.license === null) return regenerate(`${key} has a license and the registry reports none`);
      located = located && replaceString([...base, "license"], registry.license);
    }
    if (Object.hasOwn(entry, "engines")) {
      const engines = rangesOf(entry.engines);
      const next = registry.engines;
      if (!engines || next === null) return regenerate(`${key} has engines that cannot be compared with the registry`);
      if (!sameRanges(engines, next)) {
        located = located && replace([...base, "engines"], (at) => renderObject(next, text, at));
      }
    }
    if (!located) return regenerate(`${key} could not be located in the text`);

    if (lockfileVersion === 2) {
      const legacy = legacyPath(key);
      const node = legacy ? valueAt(lock, legacy) : undefined;
      if (!legacy || !isRecord(node)) return regenerate(`${key} has no matching entry in the legacy dependencies block`);
      if (node.version !== entry.version || node.resolved !== entry.resolved || node.integrity !== entry.integrity) {
        return regenerate(`the legacy dependencies block disagrees with ${key}`);
      }
      const legacyLocated =
        replaceString([...legacy, "version"], fixedVersion) &&
        replaceString([...legacy, "resolved"], registry.tarball) &&
        replaceString([...legacy, "integrity"], registry.integrity);
      if (!legacyLocated) return regenerate(`the legacy entry of ${key} could not be located in the text`);
    }
    targets.push(key);
  }

  for (const [key, entry] of Object.entries(packages)) {
    if (!isRecord(entry)) continue;
    for (const field of LOCK_RANGE_FIELDS) {
      const ranges = entry[field];
      if (!isRecord(ranges) || !Object.hasOwn(ranges, packageName)) continue;
      const range = ranges[packageName];
      const where = `${key === "" ? "the root package" : key} (${field})`;
      if (typeof range !== "string") return regenerate(`${where} has a range on ${packageName} that is not a string`);
      if (key === "" && manifestRange !== undefined) {
        if (satisfies(fixed, manifestRange) !== true) {
          return regenerate(`the new manifest range "${manifestRange}" is not known to admit ${fixedVersion}`);
        }
        if (range !== manifestRange && !replaceString(["packages", "", field, packageName], manifestRange)) {
          return regenerate("the root range could not be located in the text");
        }
        continue;
      }
      const resolved = installedKey(key, packageName, packages);
      if (resolved === null || !targets.includes(resolved)) continue;
      const admitted = satisfies(fixed, range);
      if (admitted === null) return regenerate(`${where} requires "${range}", which is not a range this planner can check`);
      if (!admitted) return regenerate(`${where} requires "${range}", which does not admit ${fixedVersion}`);
    }
  }

  return { status: "updated", change: { path, before: text, after: applyEdits(text, edits) }, entries: targets };
}

/* ───────────── pull request text ─────────────
 * Advisory summaries, routes, file names and source expressions come from outside (advisory feeds, the
 * customer's repository). Rendered as-is they could mention users, cross-link issues or inject markup into a
 * pull request opened with the customer's own credentials.
 */

const ZERO_WIDTH_SPACE = "\u200b";
const MAX_LISTED_ENDPOINTS = 20;
const MAX_ADVISORIES = 10;

function flatten(value: string, max: number): string {
  const flat = value
    .replace(/[\p{Cc}\p{Cf}\u2028\u2029]+/gu, " ")
    .replace(/`/g, "'")
    .replace(/\s+/g, " ")
    .trim();
  return flat.length > max ? `${flat.slice(0, Math.max(0, max - 3))}...` : flat;
}

function defuse(value: string): string {
  return value
    .replace(/@/g, `@${ZERO_WIDTH_SPACE}`)
    .replace(/#/g, `#${ZERO_WIDTH_SPACE}`)
    .replace(/\bGH-(?=\d)/gi, (prefix) => `${prefix}${ZERO_WIDTH_SPACE}`)
    .replace(/:\/\//g, `:${ZERO_WIDTH_SPACE}//`)
    .replace(/\bwww\./gi, (prefix) => `${prefix.slice(0, 3)}${ZERO_WIDTH_SPACE}.`);
}

function prose(value: string, max: number): string {
  return defuse(flatten(value, max).replace(/[\\[\]<>*_~|!()&]/g, "\\$&"));
}

function code(value: string, max: number): string {
  const flat = flatten(value, max);
  return `\`${flat === "" ? "(empty)" : flat}\``;
}

function branchPart(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, "-")
    .replace(/\.{2,}/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "")
    .slice(0, 80)
    .replace(/\.lock$/, "-lock")
    .replace(/[-.]+$/, "");
}

export function fixPullRequestText(input: {
  packageName: string;
  from: string;
  to: string;
  advisoryIds: string[];
  summary: string;
  endpoints: { method: string; route: string; file: string; line: number; expression: string }[];
  lock: LockOutcome["status"];
  lockReason?: string;
  containment?: { provider: string; ruleId: string | null; routes: string[] };
}): { title: string; body: string; branch: string } {
  const { packageName, from, to, endpoints, containment } = input;
  const advisories = input.advisoryIds
    .map((id) => flatten(id, 64))
    .filter((id) => /^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(id))
    .slice(0, MAX_ADVISORIES)
    .map(defuse);

  const titleBase = `Upgrade ${flatten(packageName, 80)} from ${flatten(from, 40)} to ${flatten(to, 40)}`;
  const titleIds = advisories.slice(0, 3).join(", ");
  const title = defuse(titleIds ? `${titleBase} (${titleIds})` : titleBase);

  const lines: string[] = [];
  lines.push(`Upgrades ${code(packageName, 120)} from ${code(from, 60)} to ${code(to, 60)}.`, "");

  lines.push("## Why", "");
  lines.push(advisories.length > 0 ? `Advisories: ${advisories.join(", ")}` : "Advisories: none were attached to this fix.");
  const summary = prose(input.summary, 300);
  if (summary !== "") lines.push("", summary);
  lines.push("");

  lines.push("## Endpoints found calling the package", "");
  if (endpoints.length === 0) {
    lines.push(
      "No endpoint handler was found calling this package directly. The search reads route handlers only, so this does not show that the package is unreachable.",
    );
  } else {
    for (const endpoint of endpoints.slice(0, MAX_LISTED_ENDPOINTS)) {
      const line = Number.isFinite(endpoint.line) ? `:${Math.trunc(endpoint.line)}` : "";
      lines.push(
        `- ${code(`${endpoint.method} ${endpoint.route}`, 160)} at ${code(`${endpoint.file}${line}`, 200)}: ${code(endpoint.expression, 200)}`,
      );
    }
    if (endpoints.length > MAX_LISTED_ENDPOINTS) {
      lines.push(`- and ${endpoints.length - MAX_LISTED_ENDPOINTS} more`);
    }
    lines.push("", "Found by reading the route handlers. Calls made through helpers or other modules are not listed.");
  }
  lines.push("");

  if (containment) {
    const rule = containment.ruleId === null ? "rule id not reported" : `rule ${code(containment.ruleId, 80)}`;
    const routes = containment.routes.slice(0, MAX_LISTED_ENDPOINTS).map((route) => code(route, 160));
    lines.push("## What Immune did at the firewall meanwhile", "");
    lines.push(
      `Immune applied a containment rule at ${code(containment.provider, 40)} (${rule})${
        routes.length > 0 ? ` for ${routes.join(", ")}` : ""
      }. It limits exposure while this upgrade is pending; it does not fix the dependency.`,
    );
    lines.push("");
  }

  lines.push("## What changed", "");
  lines.push(`- The declared range of ${code(packageName, 120)} now starts at ${code(to, 60)}.`);
  if (input.lock === "updated") {
    lines.push("- The lockfile entries of the package were set to that version (version, resolved URL, integrity).");
  } else {
    lines.push("- The lockfile was not changed.");
  }
  lines.push("");

  lines.push("## Before merging", "");
  lines.push("- Run the test suite. Immune has not run it.");
  if (input.lock === "needs-regeneration") {
    const reason = prose(input.lockReason ?? "", 300);
    lines.push(
      `- Regenerate the lockfile with your package manager and commit it to this branch.${
        reason === "" ? "" : ` Immune did not rewrite it because: ${reason}`
      }`,
    );
  } else {
    lines.push("- Confirm that a clean install from the lockfile succeeds.");
  }
  lines.push(`- Read the release notes of the package between ${code(from, 60)} and ${code(to, 60)}.`);
  lines.push("", "Opened by Immune. Review before merging.");

  return {
    title,
    body: lines.join("\n"),
    branch: `immune/fix-${branchPart(packageName) || "package"}-${branchPart(to) || "version"}`,
  };
}
