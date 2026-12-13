import ts from "typescript";
import { type Extraction, authFrom, describeMiddleware, publicComment, resolveHandler, sortedKeys, uniqueKinds } from "./chain";
import { type BodyKind, type Confidence, type Endpoint, HTTP_METHODS, type HttpMethod } from "./contract";
import { type AuthConfig, type HandlerFacts, analyzeHandler } from "./handler";
import { type Project, type SourceModule, lineOf, objectProperty, resolveExport, resolveValue } from "./module";

const ROUTE_FILE = /^route\.(ts|tsx|js|jsx|mjs|cjs)$/;
export const APP_ROUTER_METHODS: HttpMethod[] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

type Located = { segments: string[]; anchored: boolean };

/** Splits a file path at the Next directory (`app` or `pages`), preferring one that sits at a project root. */
function locate(project: Project, file: string, directory: "app" | "pages"): Located | undefined {
  const parts = file.split("/");
  const anchoredAt = (index: number): boolean => {
    const before = parts.slice(0, index);
    if (before[before.length - 1] === "src") before.pop();
    return project.projectRoots.includes(before.join("/"));
  };
  const candidates = parts.flatMap((part, index) => (part === directory && index < parts.length - 1 ? [index] : []));
  const anchored = candidates.find(anchoredAt);
  const index = anchored ?? candidates[0];
  if (index === undefined) return undefined;
  return { segments: parts.slice(index + 1), anchored: anchored !== undefined };
}

export function routeFromSegments(segments: string[]): string | undefined {
  const route: string[] = [];
  for (const segment of segments) {
    if (segment.startsWith("_")) return undefined;
    if (segment.startsWith("@") || /^\(.*\)$/.test(segment)) continue;
    if (/^\[\[?\.\.\..+\]\]?$/.test(segment)) {
      route.push("*");
      continue;
    }
    const dynamic = /^\[(.+)\]$/.exec(segment);
    route.push(dynamic ? `:${dynamic[1]}` : segment);
  }
  return `/${route.join("/")}`;
}

export function fetchBodyKinds(facts: HandlerFacts | undefined): BodyKind[] {
  if (!facts) return ["unknown"];
  const kinds: BodyKind[] = [];
  if (facts.readers.has("json")) kinds.push("json");
  // formData() accepts both encodings; the handler does not say which one the client sends.
  if (facts.readers.has("formData")) kinds.push("form", "multipart");
  if (facts.readers.has("other")) kinds.push("unknown");
  if (kinds.length > 0) return uniqueKinds(kinds);
  return facts.requestEscapes ? ["unknown"] : ["none"];
}

function bodyParserDisabled(project: Project, mod: SourceModule): boolean {
  const config = resolveExport(project, mod, "config");
  const value = config ? resolveValue(project, config.mod, config.node) : undefined;
  if (!value || !ts.isObjectLiteralExpression(value.node)) return false;
  const api = objectProperty(value.node, "api");
  if (!api || !ts.isObjectLiteralExpression(api)) return false;
  return objectProperty(api, "bodyParser")?.kind === ts.SyntaxKind.FalseKeyword;
}

function exportStatement(project: Project, mod: SourceModule, name: string): ts.Node {
  const exported = resolveExport(project, mod, name);
  return exported && exported.mod === mod ? exported.node : mod.sf;
}

export function describeExport(
  project: Project,
  auth: AuthConfig,
  mod: SourceModule,
  exportName: string,
  style: "node" | "fetch",
) {
  const exported = resolveExport(project, mod, exportName);
  if (!exported) return undefined;
  const target = ts.isVariableDeclaration(exported.node) ? exported.node.initializer : exported.node;
  if (!target || !(ts.isExpression(target) || ts.isFunctionDeclaration(target))) return undefined;
  const resolved = ts.isFunctionDeclaration(target)
    ? { fn: { mod: exported.mod, node: target }, wrappers: [] }
    : resolveHandler(project, exported.mod, target);
  const facts = resolved.fn ? analyzeHandler(project, resolved.fn, style, auth) : undefined;
  const wrappers = resolved.wrappers.map((wrapper) => describeMiddleware(project, wrapper.mod, wrapper.node, auth));
  const statement = exportStatement(project, mod, exportName);
  const marker = statement === mod.sf ? undefined : publicComment(mod, statement);
  return {
    facts,
    wrapperCalls: resolved.wrappers,
    line: statement === mod.sf ? 1 : lineOf(mod, statement),
    authentication: authFrom(wrappers, marker, facts?.authEvidence),
  };
}

export function extractNext(project: Project, auth: AuthConfig): Extraction {
  const extraction: Extraction = { endpoints: [], unresolved: [] };
  const describe = (mod: SourceModule, exportName: string, style: "node" | "fetch") =>
    describeExport(project, auth, mod, exportName, style);

  const push = (endpoint: Endpoint, facts: HandlerFacts | undefined): void => {
    const queryParams = sortedKeys(facts?.queryParams);
    const bodyKeys = sortedKeys(facts?.bodyKeys);
    if (queryParams) endpoint.queryParams = queryParams;
    if (bodyKeys) endpoint.bodyKeys = bodyKeys;
    extraction.endpoints.push(endpoint);
  };

  for (const mod of project.modules.values()) {
    const name = mod.file.slice(mod.file.lastIndexOf("/") + 1);

    const appRoute = ROUTE_FILE.test(name) ? locate(project, mod.file, "app") : undefined;
    const route = appRoute ? routeFromSegments(appRoute.segments.slice(0, -1)) : undefined;
    if (appRoute && route) {
      const confidence: Confidence = appRoute.anchored ? "high" : "medium";
      for (const method of APP_ROUTER_METHODS) {
        const handler = describe(mod, method, "fetch");
        if (!handler) continue;
        const { facts, line, authentication } = handler;
        push(
          {
            method,
            route,
            source: { file: mod.file, line },
            framework: "next-app-router",
            bodyKinds: fetchBodyKinds(facts),
            ...authentication,
            confidence,
          },
          facts,
        );
      }
      continue;
    }

    const page = locate(project, mod.file, "pages");
    if (!page || page.segments[0] !== "api") continue;
    const segments = [...page.segments];
    const last = (segments.pop() ?? "").replace(/\.[a-z]+$/, "");
    if (last !== "index") segments.push(last);
    const pageRoute = routeFromSegments(segments);
    const handler = pageRoute ? describe(mod, "default", "node") : undefined;
    if (!pageRoute || !handler) continue;
    const { facts, line, authentication } = handler;
    const declared = [...(facts?.methods ?? [])].flatMap((candidate): HttpMethod[] => {
      const method = HTTP_METHODS.find((known) => known === candidate && known !== "ALL");
      return method ? [method] : [];
    });
    let bodyKinds: BodyKind[] = ["unknown"];
    if (facts?.bodyUsed) bodyKinds = bodyParserDisabled(project, mod) ? ["unknown"] : ["json", "form"];
    else if (facts) bodyKinds = facts.requestEscapes ? ["unknown"] : ["none"];
    // A method compared inside the handler may be a branch (`if (req.method === "POST") … else …`), not the
    // only one served, so a list inferred that way must never back a deny.
    let confidence: Confidence = page.anchored ? "high" : "medium";
    if (declared.length > 0) confidence = "low";
    for (const method of declared.length > 0 ? declared.sort() : (["ALL"] as const)) {
      push(
        {
          method,
          route: pageRoute,
          source: { file: mod.file, line },
          framework: "next-pages-api",
          bodyKinds,
          ...authentication,
          confidence,
        },
        facts,
      );
    }
  }
  return extraction;
}
