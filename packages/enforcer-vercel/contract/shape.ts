export type Kind = "string" | "number" | "boolean" | "object" | "array" | "null";

/**
 * `required`: our parser rejects the response without it. `optional`: read when present. `known`:
 * documented by the provider and deliberately not read. Anything else that shows up is an unknown field.
 */
export type FieldUse = "required" | "optional" | "known";

export interface FieldSpec {
  /** Dotted path from the response root; `[]` stands for every element of an array. */
  path: string;
  kinds: readonly Kind[];
  use: FieldUse;
  purpose: string;
  /** Contents are provider- or customer-defined: the walk stops here. */
  opaque?: boolean;
}

export interface ShapeIssue {
  path: string;
  expected: string;
  found: string;
}

export interface ShapeReport {
  missing: ShapeIssue[];
  mistyped: ShapeIssue[];
  unknown: ShapeIssue[];
}

export function kindOf(value: unknown): Kind | "undefined" {
  if (value === undefined) return "undefined";
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  const type = typeof value;
  return type === "string" || type === "number" || type === "boolean" ? type : "object";
}

const isRecord = (value: unknown): value is Record<string, unknown> => kindOf(value) === "object";

function parentOf(path: string): string {
  const cut = path.lastIndexOf(".");
  return cut === -1 ? "" : path.slice(0, cut);
}

export function checkShape(spec: readonly FieldSpec[], root: unknown): ShapeReport {
  const report: ShapeReport = { missing: [], mistyped: [], unknown: [] };
  const byPath = new Map(spec.map((field) => [field.path, field]));
  const childrenOf = new Map<string, FieldSpec[]>();
  for (const field of spec) {
    const parent = parentOf(field.path);
    childrenOf.set(parent, [...(childrenOf.get(parent) ?? []), field]);
  }
  const join = (parent: string, key: string): string => (parent === "" ? key : `${parent}.${key}`);

  const walkObject = (value: Record<string, unknown>, specPath: string, concrete: string): void => {
    for (const field of childrenOf.get(specPath) ?? []) {
      const key = field.path.slice(specPath === "" ? 0 : specPath.length + 1);
      if (field.use === "required" && value[key] === undefined) {
        report.missing.push({ path: join(concrete, key), expected: field.kinds.join("|"), found: "undefined" });
      }
    }
    for (const [key, child] of Object.entries(value)) {
      if (child === undefined) continue;
      const field = byPath.get(join(specPath, key));
      const at = join(concrete, key);
      if (field === undefined) {
        report.unknown.push({ path: at, expected: "not in contract", found: kindOf(child) });
        continue;
      }
      const kind = kindOf(child);
      if (kind === "undefined" || !field.kinds.includes(kind)) {
        report.mistyped.push({ path: at, expected: field.kinds.join("|"), found: kind });
        continue;
      }
      if (field.opaque) continue;
      if (isRecord(child)) walkObject(child, field.path, at);
      else if (Array.isArray(child)) walkArray(child, field.path, at);
    }
  };

  const walkArray = (items: readonly unknown[], specPath: string, concrete: string): void => {
    const elementPath = `${specPath}[]`;
    if (!childrenOf.has(elementPath)) return;
    items.forEach((item, index) => {
      const at = `${concrete}[${index}]`;
      if (isRecord(item)) walkObject(item, elementPath, at);
      else report.mistyped.push({ path: at, expected: "object", found: kindOf(item) });
    });
  };

  if (isRecord(root)) walkObject(root, "", "");
  else report.mistyped.push({ path: "(root)", expected: "object", found: kindOf(root) });
  return report;
}

export const isBroken = (report: ShapeReport): boolean => report.missing.length > 0 || report.mistyped.length > 0;

export function mergeReports(reports: readonly ShapeReport[]): ShapeReport {
  return {
    missing: reports.flatMap((r) => r.missing),
    mistyped: reports.flatMap((r) => r.mistyped),
    unknown: reports.flatMap((r) => r.unknown),
  };
}

export function prefixReport(report: ShapeReport, prefix: string): ShapeReport {
  const move = (issue: ShapeIssue): ShapeIssue => ({ ...issue, path: `${prefix}.${issue.path}` });
  return { missing: report.missing.map(move), mistyped: report.mistyped.map(move), unknown: report.unknown.map(move) };
}

/** Paths and kinds only: values can carry customer data and never reach the output. */
export function formatReport(report: ShapeReport): string[] {
  const lines: string[] = [];
  for (const issue of report.missing) lines.push(`- MISSING  ${issue.path} (expected ${issue.expected})`);
  for (const issue of report.mistyped) {
    lines.push(`~ MISTYPED ${issue.path} (expected ${issue.expected}, found ${issue.found})`);
  }
  for (const issue of report.unknown) lines.push(`+ UNKNOWN  ${issue.path} (${issue.found}, not in contract)`);
  return lines;
}

export function deleteAt(root: unknown, path: string): unknown {
  return editAt(root, path, (holder, key) => {
    delete holder[key];
  });
}

export function setAt(root: unknown, path: string, value: unknown): unknown {
  return editAt(root, path, (holder, key) => {
    holder[key] = value;
  });
}

/** Applies the edit to a deep copy, on every array element a `[]` segment crosses. */
function editAt(root: unknown, path: string, edit: (holder: Record<string, unknown>, key: string) => void): unknown {
  const copy: unknown = structuredClone(root);
  const segments = path.split(".");
  const last = segments.pop();
  if (last === undefined) throw new Error("empty path");
  let holders: unknown[] = [copy];
  const step = (segment: string): void => {
    const array = segment.endsWith("[]");
    const key = array ? segment.slice(0, -2) : segment;
    holders = holders.flatMap((holder) => {
      const next = isRecord(holder) ? holder[key] : undefined;
      return array ? (Array.isArray(next) ? next : []) : [next];
    });
  };
  for (const segment of segments) step(segment);
  const targets = holders.filter(isRecord);
  if (targets.length === 0) throw new Error(`path ${path} does not exist in the fixture`);
  for (const holder of targets) edit(holder, last);
  return copy;
}
