import ts from "typescript";
import type { BodyKind, Confidence, Endpoint, Unresolved } from "./contract";
import { type AuthConfig, type HandlerFacts, matchesName, topLevelAuthCall } from "./handler";
import {
  type FunctionNode,
  type Located,
  type Project,
  type SourceModule,
  dottedName,
  isFunctionNode,
  lineOf,
  requireSpecifier,
  resolveValue,
  unwrap,
} from "./module";

export type Middleware = {
  name: string | undefined;
  parser: "json" | "form" | "multipart" | undefined;
  authEvidence: string | undefined;
  publicEvidence: string | undefined;
};

export type Extraction = { endpoints: Endpoint[]; unresolved: Unresolved[] };

export const DEFAULT_AUTH_IDENTIFIERS = [
  "auth",
  "authenticate",
  "authenticated",
  "authMiddleware",
  "requireAuth",
  "requiresAuth",
  "isAuthenticated",
  "ensureAuthenticated",
  "ensureLoggedIn",
  "passport.authenticate",
  "verifyToken",
  "verifyJwt",
  "jwtVerify",
  "jwt",
  "expressjwt",
  "checkJwt",
  "basicAuth",
  "requireSession",
  "checkSession",
  "verifySession",
  "validateSession",
  "requireUser",
  "requireLogin",
  "withAuth",
  "withApiAuthRequired",
  "getServerSession",
  "getSession",
  "getToken",
  "currentUser",
];

export const DEFAULT_PUBLIC_IDENTIFIERS = ["allowAnonymous", "publicRoute", "isPublic", "noAuth", "skipAuth"];

export const PUBLIC_COMMENT_MARKER = "@immune-public";

const MULTER_METHODS = new Set(["single", "array", "fields", "any", "none"]);

function parserOf(project: Project, mod: SourceModule, expression: ts.Expression): Middleware["parser"] {
  const direct = unwrap(expression);
  const resolved = ts.isCallExpression(direct) ? { mod, node: direct } : resolveValue(project, mod, direct);
  if (!resolved || !ts.isCallExpression(resolved.node)) return undefined;
  const callee = unwrap(resolved.node.expression);
  const name = dottedName(callee)?.toLowerCase();
  if (name === "json" || name?.endsWith(".json")) return "json";
  if (name === "urlencoded" || name?.endsWith(".urlencoded")) return "form";
  if (ts.isPropertyAccessExpression(callee) && MULTER_METHODS.has(callee.name.text)) {
    const factory = resolveValue(project, resolved.mod, callee.expression);
    const created = factory && ts.isCallExpression(factory.node) ? unwrap(factory.node.expression) : undefined;
    if (created && ts.isIdentifier(created) && factory?.mod.imports.get(created.text)?.specifier === "multer") {
      return "multipart";
    }
  }
  return undefined;
}

export function describeMiddleware(
  project: Project,
  mod: SourceModule,
  expression: ts.Expression,
  auth: AuthConfig,
): Middleware {
  const inner = unwrap(expression);
  const call = ts.isCallExpression(inner) ? inner : undefined;
  const name = dottedName(call ? call.expression : inner);
  const at = `${mod.file}:${lineOf(mod, inner)}`;
  const middleware: Middleware = {
    name,
    parser: parserOf(project, mod, inner),
    authEvidence: undefined,
    publicEvidence: undefined,
  };

  if (name !== undefined && matchesName(name, auth.publicIdentifiers)) {
    middleware.publicEvidence = `middleware ${name} (${at})`;
    return middleware;
  }
  const [strategy] = call?.arguments ?? [];
  // passport's "local" strategy verifies submitted credentials; it is the login itself, not a session check.
  const isCredentialLogin =
    name?.toLowerCase().endsWith("passport.authenticate") === true &&
    strategy !== undefined &&
    ts.isStringLiteralLike(strategy) &&
    strategy.text === "local";
  if (name !== undefined && !isCredentialLogin && matchesName(name, auth.authIdentifiers)) {
    middleware.authEvidence = `middleware ${name} (${at})`;
    return middleware;
  }
  if (call) return middleware;
  const target = isFunctionNode(inner) ? { mod, node: inner } : resolveValue(project, mod, inner);
  if (target && isFunctionNode(target.node)) middleware.authEvidence = topLevelAuthCall(target.mod, target.node, auth);
  return middleware;
}

export function resolveHandler(
  project: Project,
  mod: SourceModule,
  expression: ts.Expression | ts.MethodDeclaration,
): { fn: Located<FunctionNode> | undefined; wrappers: Located<ts.CallExpression>[] } {
  const wrappers: Located<ts.CallExpression>[] = [];
  let current: Located = { mod, node: ts.isMethodDeclaration(expression) ? expression : unwrap(expression) };
  for (let depth = 0; depth < 8; depth++) {
    const node = current.node;
    if (isFunctionNode(node)) return { fn: { mod: current.mod, node }, wrappers };
    if (ts.isCallExpression(node) && requireSpecifier(node) === undefined) {
      const candidates = node.arguments.map(unwrap);
      const [only] = candidates;
      const wrapped = candidates.find(isFunctionNode) ?? (candidates.length === 1 && only && ts.isIdentifier(only) ? only : undefined);
      if (!wrapped) break;
      wrappers.push({ mod: current.mod, node });
      current = { mod: current.mod, node: wrapped };
      continue;
    }
    const next = resolveValue(project, current.mod, node);
    if (!next || next.node === node) break;
    current = next;
  }
  return { fn: undefined, wrappers };
}

/** `@immune-public` in the comment right above a route registration or handler export. */
export function publicComment(mod: SourceModule, node: ts.Node): string | undefined {
  let statement = node;
  while (statement.parent && !ts.isSourceFile(statement.parent) && !ts.isBlock(statement.parent)) {
    statement = statement.parent;
  }
  const text = mod.sf.text;
  for (const range of ts.getLeadingCommentRanges(text, statement.getFullStart()) ?? []) {
    if (text.slice(range.pos, range.end).includes(PUBLIC_COMMENT_MARKER)) {
      return `${PUBLIC_COMMENT_MARKER} comment (${mod.file}:${lineOf(mod, statement)})`;
    }
  }
  return undefined;
}

export function normalizeRoute(prefix: string, path: string): { route: string; exotic: boolean } {
  let exotic = false;
  const segments = `${prefix}/${path}`
    .split("/")
    .filter((segment) => segment.length > 0)
    .map((segment) => {
      if (segment.includes("*")) {
        if (!/^\*\w*$/.test(segment)) exotic = true;
        return "*";
      }
      const parameter = /^:([A-Za-z0-9_]+)(.*)$/.exec(segment);
      if (parameter) {
        if (parameter[2]) exotic = true;
        return `:${parameter[1]}`;
      }
      if (/[()?+{}:[\]]/.test(segment)) exotic = true;
      return segment;
    });
  return { route: `/${segments.join("/")}`, exotic };
}

export function pathHasPrefix(path: string, prefix: string): boolean {
  const normalized = normalizeRoute("", prefix).route;
  if (normalized === "/") return true;
  const candidate = normalizeRoute("", path).route;
  return candidate === normalized || candidate.startsWith(`${normalized}/`);
}

export function authFrom(
  chain: Middleware[],
  extraPublic: string | undefined,
  extraAuth: string | undefined,
): Pick<Endpoint, "auth" | "authEvidence"> {
  const publicEvidence = extraPublic ?? chain.find((middleware) => middleware.publicEvidence)?.publicEvidence;
  if (publicEvidence) return { auth: "none", authEvidence: publicEvidence };
  const authEvidence = chain.find((middleware) => middleware.authEvidence)?.authEvidence ?? extraAuth;
  return authEvidence ? { auth: "required", authEvidence } : { auth: "unknown" };
}

export function sortedKeys(keys: Set<string> | undefined): string[] | undefined {
  return keys && keys.size > 0 ? [...keys].sort() : undefined;
}

export function uniqueKinds(kinds: BodyKind[]): BodyKind[] {
  const order: BodyKind[] = ["json", "form", "multipart", "none", "unknown"];
  return order.filter((kind) => kinds.includes(kind));
}

/** Body kinds for frameworks where a mounted parser decides what `req.body` can hold. */
export function bodyKindsFromParsers(facts: HandlerFacts | undefined, parsers: BodyKind[]): BodyKind[] {
  if (!facts) return ["unknown"];
  const acceptsUpload = parsers.includes("multipart") || facts.multipart;
  if (facts.bodyUsed) return parsers.length > 0 ? uniqueKinds(parsers) : ["unknown"];
  if (acceptsUpload) return ["multipart"];
  return facts.requestEscapes ? ["unknown"] : ["none"];
}

export function lowest(levels: Confidence[]): Confidence {
  if (levels.includes("low")) return "low";
  return levels.includes("medium") ? "medium" : "high";
}
