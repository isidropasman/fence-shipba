import {
  DEFAULT_AUTH_IDENTIFIERS,
  DEFAULT_PUBLIC_IDENTIFIERS,
  type Extraction,
} from "./chain";
import { type Endpoint, MAX_ENDPOINTS, MAX_UNRESOLVED, type Manifest, type Unresolved } from "./contract";
import { extractExpress } from "./express";
import { extractFastify } from "./fastify";
import { type CollectedFile, DEFAULT_LIMITS, collectSourceFiles } from "./files";
import type { AuthConfig } from "./handler";
import { type Project, parseModule } from "./module";
import { extractNext } from "./next";
import type { Result } from "./result";
import { extractVercelFunctions } from "./vercel";

export type ScanOptions = {
  maxFiles?: number;
  maxFileBytes?: number;
  ignoreDirs?: string[];
  /** Replaces the default list of middleware/helper names that count as evidence of required auth. */
  authIdentifiers?: string[];
  /** Replaces the default list of middleware names that explicitly mark a route as public. */
  publicIdentifiers?: string[];
};

function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function endpointOrder(a: Endpoint, b: Endpoint): number {
  return (
    compare(a.route, b.route) ||
    compare(a.method, b.method) ||
    compare(a.source.file, b.source.file) ||
    a.source.line - b.source.line
  );
}

function unresolvedOrder(a: Unresolved, b: Unresolved): number {
  return compare(a.file, b.file) || a.line - b.line || compare(a.reason, b.reason);
}

function distinct<T>(items: T[]): T[] {
  const seen = new Set<string>();
  return items.filter((item) => {
    const key = JSON.stringify(item);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Extraction over sources already in memory. `projectRoots` are directories holding a package.json, vercel.json or next.config. */
export function scanSources(files: CollectedFile[], options: ScanOptions = {}, projectRoots: string[] = [""]): Extraction {
  const project: Project = { modules: new Map(), projectRoots };
  for (const { file, text } of files) project.modules.set(file, parseModule(file, text));
  const auth: AuthConfig = {
    authIdentifiers: options.authIdentifiers ?? DEFAULT_AUTH_IDENTIFIERS,
    publicIdentifiers: options.publicIdentifiers ?? DEFAULT_PUBLIC_IDENTIFIERS,
  };
  const parts = [extractExpress(project, auth), extractNext(project, auth), extractFastify(project, auth),
    extractVercelFunctions(project, auth),
  ];
  return {
    endpoints: distinct(parts.flatMap((part) => part.endpoints)).sort(endpointOrder),
    unresolved: distinct(parts.flatMap((part) => part.unresolved)).sort(unresolvedOrder),
  };
}

/** Static scan of a checkout. Files are parsed, never imported or executed. */
export function scanRepository(root: string, options: ScanOptions = {}): Result<Manifest, string> {
  const collected = collectSourceFiles(root, {
    maxFiles: options.maxFiles ?? DEFAULT_LIMITS.maxFiles,
    maxFileBytes: options.maxFileBytes ?? DEFAULT_LIMITS.maxFileBytes,
    ignoreDirs: options.ignoreDirs ?? DEFAULT_LIMITS.ignoreDirs,
  });
  if (!collected.ok) return collected;
  const { files, projectRoots, skipped, truncated } = collected.value;
  const extraction = scanSources(files, options, projectRoots);
  const unresolved = [...skipped, ...extraction.unresolved].sort(unresolvedOrder);
  const overflow = extraction.endpoints.length > MAX_ENDPOINTS || unresolved.length > MAX_UNRESOLVED;
  return {
    ok: true,
    value: {
      schemaVersion: 1,
      endpoints: extraction.endpoints.slice(0, MAX_ENDPOINTS),
      unresolved: unresolved.slice(0, MAX_UNRESOLVED),
      stats: { filesScanned: files.length, filesSkipped: skipped.length, truncated: truncated || overflow },
    },
  };
}
