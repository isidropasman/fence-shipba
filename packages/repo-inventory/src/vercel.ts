import ts from "typescript";
import { type Extraction, sortedKeys } from "./chain";
import { type BodyKind, type Confidence, type Endpoint, HTTP_METHODS, type HttpMethod } from "./contract";
import type { AuthConfig, HandlerFacts } from "./handler";
import { type Located, type Project, type SourceModule, resolveExport, resolveValue, unwrap } from "./module";
import { APP_ROUTER_METHODS, describeExport, fetchBodyKinds, routeFromSegments } from "./next";

/** `endpoint(["GET", "POST"], handler)`: a literal list of HTTP methods handed to the wrapper of the handler. */
function wrapperMethods(project: Project, wrappers: Located<ts.CallExpression>[]): HttpMethod[] {
  for (const wrapper of wrappers) {
    for (const argument of wrapper.node.arguments) {
      const located = resolveValue(project, wrapper.mod, argument);
      const list = located && ts.isExpression(located.node) ? unwrap(located.node) : undefined;
      if (!list || !ts.isArrayLiteralExpression(list) || list.elements.length === 0) continue;
      const methods = list.elements.flatMap((element): HttpMethod[] => {
        const method = ts.isStringLiteralLike(element)
          ? HTTP_METHODS.find((known) => known === element.text.toUpperCase() && known !== "ALL")
          : undefined;
        return method ? [method] : [];
      });
      if (methods.length === list.elements.length) return methods;
    }
  }
  return [];
}

function comparedMethods(facts: HandlerFacts | undefined): HttpMethod[] {
  return [...(facts?.methods ?? [])].flatMap((candidate): HttpMethod[] => {
    const method = HTTP_METHODS.find((known) => known === candidate && known !== "ALL");
    return method ? [method] : [];
  });
}

/**
 * Vercel Functions: every source file under an `api/` directory at a project root is a route
 * (`api/invoices/[id].js` -> `/api/invoices/:id`). Files and directories starting with `_` are helpers.
 */
export function extractVercelFunctions(project: Project, auth: AuthConfig): Extraction {
  const extraction: Extraction = { endpoints: [], unresolved: [] };

  const push = (endpoint: Endpoint, facts: HandlerFacts | undefined): void => {
    const queryParams = sortedKeys(facts?.queryParams);
    const bodyKeys = sortedKeys(facts?.bodyKeys);
    if (queryParams) endpoint.queryParams = queryParams;
    if (bodyKeys) endpoint.bodyKeys = bodyKeys;
    extraction.endpoints.push(endpoint);
  };

  for (const mod of project.modules.values()) {
    const parts = mod.file.split("/");
    const index = parts.findIndex(
      (part, position) => part === "api" && project.projectRoots.includes(parts.slice(0, position).join("/")),
    );
    if (index === -1 || index === parts.length - 1) continue;
    // An `api/` directory with its own package.json is a standalone service, not a folder of functions.
    if (project.projectRoots.includes(parts.slice(0, index + 1).join("/"))) continue;

    const segments = parts.slice(index);
    const last = (segments.pop() ?? "").replace(/\.[a-z]+$/, "");
    if (last !== "index") segments.push(last);
    const route = routeFromSegments(segments);
    if (!route) continue;

    const webHandlers = APP_ROUTER_METHODS.flatMap((method) => {
      const handler = describeExport(project, auth, mod, method, "fetch");
      return handler ? [{ method, handler }] : [];
    });
    for (const { method, handler } of webHandlers) {
      push(
        {
          method,
          route,
          source: { file: mod.file, line: handler.line },
          framework: "vercel-functions",
          bodyKinds: fetchBodyKinds(handler.facts),
          ...handler.authentication,
          confidence: "high",
        },
        handler.facts,
      );
    }
    if (webHandlers.length > 0) continue;

    const handler = describeExport(project, auth, mod, "default", "node");
    if (!handler || (!handler.facts && handler.wrapperCalls.length === 0)) {
      if (resolveExport(project, mod, "default")) {
        extraction.unresolved.push({
          file: mod.file,
          line: handler?.line ?? 1,
          reason: "default export of a file under api/ does not resolve to a handler function; the route is not in this manifest",
        });
      }
      continue;
    }
    const { facts, line, authentication } = handler;
    const listed = wrapperMethods(project, handler.wrapperCalls);
    const compared = listed.length > 0 ? [] : comparedMethods(facts);

    let bodyKinds: BodyKind[] = ["unknown"];
    // The Node.js helpers fill `req.body` from JSON and urlencoded payloads alike.
    if (facts?.bodyUsed) bodyKinds = ["json", "form"];
    else if (facts) bodyKinds = facts.requestEscapes ? ["unknown"] : ["none"];

    // A method list on a wrapper is a convention this scan cannot verify, and a method compared inside the
    // handler may be a branch rather than the only one served: the second must never back a deny.
    let confidence: Confidence = "high";
    if (listed.length > 0) confidence = "medium";
    if (compared.length > 0) confidence = "low";

    const methods: HttpMethod[] = listed.length > 0 ? listed : compared.length > 0 ? compared.sort() : ["ALL"];
    for (const method of methods) {
      push(
        {
          method,
          route,
          source: { file: mod.file, line },
          framework: "vercel-functions",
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
