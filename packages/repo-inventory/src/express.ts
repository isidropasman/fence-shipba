import ts from "typescript";
import {
  type Extraction,
  type Middleware,
  authFrom,
  bodyKindsFromParsers,
  describeMiddleware,
  normalizeRoute,
  pathHasPrefix,
  publicComment,
  resolveHandler,
  sortedKeys,
} from "./chain";
import type { BodyKind, Confidence, Endpoint, HttpMethod } from "./contract";
import { type AuthConfig, analyzeHandler, matchesName } from "./handler";
import {
  type FunctionNode,
  type Located,
  type Project,
  type SourceModule,
  dottedName,
  findDeclaration,
  isFunctionNode,
  lineOf,
  resolveString,
  resolveValue,
  unwrap,
  walk,
} from "./module";

type RouterKind = "app" | "router" | "param";
type RouterInfo = { key: ts.Node; mod: SourceModule; kind: RouterKind; routes: RouteReg[]; uses: UseReg[] };
type RouteReg = {
  mod: SourceModule;
  call: ts.CallExpression;
  pos: number;
  line: number;
  method: HttpMethod;
  path: ts.Expression;
  handlers: ts.Expression[];
};
type UseReg = { mod: SourceModule; pos: number; path: string | undefined; middlewares: Middleware[] };
type Mount = {
  parent: RouterInfo;
  child: RouterInfo;
  prefix: string | undefined;
  mod: SourceModule;
  pos: number;
  middlewares: Middleware[];
};
type Context = { prefix: string; inherited: Middleware[]; low: boolean };

const ROUTE_METHODS = new Map<string, HttpMethod>([
  ["get", "GET"],
  ["head", "HEAD"],
  ["post", "POST"],
  ["put", "PUT"],
  ["patch", "PATCH"],
  ["delete", "DELETE"],
  ["options", "OPTIONS"],
  ["all", "ALL"],
]);
const ROUTER_TYPES = new Set(["Express", "Application", "Router", "IRouter"]);
const EXPRESS_PACKAGES = new Set(["express", "express-promise-router"]);
const MAX_CONTEXTS = 64;

function creatorKind(mod: SourceModule, initializer: ts.Expression): RouterKind | undefined {
  const expression = unwrap(initializer);
  if (!ts.isCallExpression(expression) && !ts.isNewExpression(expression)) return undefined;
  const callee = unwrap(expression.expression);
  if (ts.isIdentifier(callee)) {
    const binding = mod.imports.get(callee.text);
    if (!binding || !EXPRESS_PACKAGES.has(binding.specifier)) return undefined;
    if (binding.imported === "Router") return "router";
    if (binding.imported !== "default" && binding.imported !== "*") return undefined;
    return binding.specifier === "express" ? "app" : "router";
  }
  if (ts.isPropertyAccessExpression(callee) && callee.name.text === "Router" && ts.isIdentifier(callee.expression)) {
    return mod.imports.get(callee.expression.text)?.specifier === "express" ? "router" : undefined;
  }
  return undefined;
}

function typedAsRouter(parameter: ts.ParameterDeclaration): boolean {
  if (!parameter.type || !ts.isTypeReferenceNode(parameter.type)) return false;
  const name = parameter.type.typeName;
  return ROUTER_TYPES.has(ts.isIdentifier(name) ? name.text : name.right.text);
}

function flatten(expressions: readonly ts.Expression[]): ts.Expression[] {
  return expressions.flatMap((expression) => {
    const inner = unwrap(expression);
    return ts.isArrayLiteralExpression(inner) ? flatten(inner.elements) : [expression];
  });
}

function rootIdentifier(expression: ts.Expression): ts.Identifier | undefined {
  let current = unwrap(expression);
  while (ts.isPropertyAccessExpression(current)) current = unwrap(current.expression);
  return ts.isIdentifier(current) ? current : undefined;
}

export function extractExpress(project: Project, auth: AuthConfig): Extraction {
  const extraction: Extraction = { endpoints: [], unresolved: [] };
  const routers = new Map<ts.Node, RouterInfo>();
  const mounts: Mount[] = [];
  const expressModules = [...project.modules.values()].filter((mod) =>
    [...mod.imports.values()].some((binding) => EXPRESS_PACKAGES.has(binding.specifier)),
  );

  const addRouter = (key: ts.Node, mod: SourceModule, kind: RouterKind): void => {
    if (!routers.has(key)) routers.set(key, { key, mod, kind, routes: [], uses: [] });
  };

  for (const mod of expressModules) {
    walk(mod.sf, (node) => {
      if (ts.isVariableDeclaration(node) && node.initializer) {
        const kind = creatorKind(mod, node.initializer);
        if (kind) addRouter(node, mod, kind);
      } else if (ts.isParameter(node) && typedAsRouter(node)) {
        addRouter(node, mod, "param");
      }
    });
  }
  if (routers.size === 0) return extraction;

  const routerOfCreator = (node: ts.Node): RouterInfo | undefined => {
    let current = node;
    while (
      ts.isParenthesizedExpression(current.parent) ||
      ts.isAsExpression(current.parent) ||
      ts.isSatisfiesExpression(current.parent) ||
      ts.isNonNullExpression(current.parent)
    ) {
      current = current.parent;
    }
    return routers.get(current.parent);
  };

  const routerOf = (mod: SourceModule, expression: ts.Expression): RouterInfo | undefined => {
    const inner = unwrap(expression);
    if (!ts.isIdentifier(inner)) return undefined;
    const declaration = findDeclaration(inner);
    const direct = declaration ? routers.get(declaration) : undefined;
    if (direct) return direct;
    const located = resolveValue(project, mod, inner);
    return located ? routerOfCreator(located.node) : undefined;
  };

  const resolveFunction = (mod: SourceModule, expression: ts.Expression): Located<FunctionNode> | undefined => {
    const located = resolveValue(project, mod, expression);
    return located && isFunctionNode(located.node) ? { mod: located.mod, node: located.node } : undefined;
  };

  const returnedRouter = (fn: FunctionNode): RouterInfo | undefined => {
    let found: RouterInfo | undefined;
    const visit = (node: ts.Node): void => {
      if (found || (isFunctionNode(node) && node !== fn)) return;
      if (ts.isReturnStatement(node) && node.expression) {
        const returned = unwrap(node.expression);
        const declaration = ts.isIdentifier(returned) ? findDeclaration(returned) : undefined;
        found = declaration ? routers.get(declaration) : undefined;
      }
      ts.forEachChild(node, visit);
    };
    if (fn.body) visit(fn.body);
    return found;
  };

  const routerFromArgument = (mod: SourceModule, argument: ts.Expression): RouterInfo | undefined => {
    const direct = routerOf(mod, argument);
    if (direct) return direct;
    const located = resolveValue(project, mod, argument);
    if (!located) return undefined;
    const created = routerOfCreator(located.node);
    if (created) return created;
    if (!ts.isCallExpression(located.node)) return undefined;
    const factory = resolveFunction(located.mod, located.node.expression);
    return factory ? returnedRouter(factory.node) : undefined;
  };

  const isRouterMember = (call: ts.CallExpression, mod: SourceModule): boolean =>
    ts.isPropertyAccessExpression(call.expression) && routerOf(mod, call.expression.expression) !== undefined;

  // A router handed to `registerRoutes(app)` is the same router inside that function, under its parameter name.
  const callSiteMounts = new Map<ts.CallExpression, Mount[]>();
  for (let pass = 0; pass < 6; pass++) {
    const before = routers.size;
    callSiteMounts.clear();
    for (const mod of project.modules.values()) {
      walk(mod.sf, (node) => {
        if (!ts.isCallExpression(node) || isRouterMember(node, mod)) return;
        node.arguments.forEach((argument, index) => {
          const parent = ts.isIdentifier(unwrap(argument)) ? routerOf(mod, argument) : undefined;
          if (!parent) return;
          const callee = resolveFunction(mod, node.expression);
          const parameter = callee?.node.parameters[index];
          if (!callee || !parameter || !ts.isIdentifier(parameter.name)) return;
          addRouter(parameter, callee.mod, "param");
          const child = routers.get(parameter);
          if (!child || child === parent) return;
          const found = callSiteMounts.get(node) ?? [];
          found.push({ parent, child, prefix: "", mod, pos: node.getStart(mod.sf), middlewares: [] });
          callSiteMounts.set(node, found);
        });
      });
    }
    if (routers.size === before) break;
  }
  for (const found of callSiteMounts.values()) mounts.push(...found);

  const routeChain = (mod: SourceModule, expression: ts.Expression): { router: RouterInfo; path: ts.Expression } | undefined => {
    let current = unwrap(expression);
    for (let depth = 0; depth < 16 && ts.isCallExpression(current); depth++) {
      const callee = unwrap(current.expression);
      if (!ts.isPropertyAccessExpression(callee)) return undefined;
      const [path] = current.arguments;
      if (callee.name.text === "route") {
        const router = routerOf(mod, callee.expression);
        return router && path ? { router, path } : undefined;
      }
      if (!ROUTE_METHODS.has(callee.name.text)) return undefined;
      current = unwrap(callee.expression);
    }
    return undefined;
  };

  const isAmbiguousFirstArgument = (mod: SourceModule, argument: ts.Expression): boolean => {
    const inner = unwrap(argument);
    if (!ts.isIdentifier(inner) && !ts.isPropertyAccessExpression(inner)) return false;
    if (routerFromArgument(mod, inner)) return false;
    const name = dottedName(inner);
    if (name && matchesName(name, [...auth.authIdentifiers, ...auth.publicIdentifiers])) return false;
    const root = rootIdentifier(inner);
    if (root && mod.imports.has(root.text)) return false;
    const located = resolveValue(project, mod, inner);
    if (located && located.node !== inner) return !isFunctionNode(located.node) && !ts.isCallExpression(located.node);
    return true;
  };

  const addUse = (router: RouterInfo, mod: SourceModule, call: ts.CallExpression): void => {
    const [first, ...others] = call.arguments;
    if (!first) return;
    let path: string | undefined = "";
    let rest = [...call.arguments];
    const literal = resolveString(project, mod, first);
    const shapedLikePath = (expression: ts.Expression): boolean => {
      const inner = unwrap(expression);
      return (
        ts.isTemplateExpression(inner) ||
        ts.isBinaryExpression(inner) ||
        ts.isArrayLiteralExpression(inner) ||
        ts.isRegularExpressionLiteral(inner)
      );
    };
    if (literal !== undefined) {
      path = literal;
      rest = others;
    } else if (shapedLikePath(first) || (others.length > 0 && isAmbiguousFirstArgument(mod, first))) {
      path = undefined;
      rest = others;
    }

    const use: UseReg = { mod, pos: call.getStart(mod.sf), path, middlewares: [] };
    const mounted: RouterInfo[] = [];
    for (const argument of flatten(rest)) {
      const child = routerFromArgument(mod, argument);
      if (child && child !== router) {
        mounted.push(child);
        continue;
      }
      use.middlewares.push(describeMiddleware(project, mod, argument, auth));
      const root = rootIdentifier(argument);
      const importedFrom = root ? mod.imports.get(root.text)?.specifier : undefined;
      if (!importedFrom?.startsWith(".")) continue;
      const located = resolveValue(project, mod, argument);
      const isLocalFactoryCall =
        located !== undefined &&
        ts.isCallExpression(located.node) &&
        resolveFunction(located.mod, located.node.expression) !== undefined;
      if (!located || isLocalFactoryCall || ts.isSourceFile(located.node)) {
        extraction.unresolved.push({
          file: mod.file,
          line: lineOf(mod, argument),
          reason: `value passed to use() comes from "${importedFrom}" and does not resolve to a router or a middleware function; routes mounted here may be missing`,
        });
      }
    }
    if (path === undefined) {
      extraction.unresolved.push({
        file: mod.file,
        line: lineOf(mod, call),
        reason:
          mounted.length > 0
            ? "mount prefix passed to use() is not a static string; routes of the mounted router are reported without it"
            : "path passed to use() is not a static string; its middleware is not attributed to any route",
      });
    }
    router.uses.push(use);
    for (const child of mounted) {
      mounts.push({ parent: router, child, prefix: path, mod, pos: use.pos, middlewares: use.middlewares });
    }
  };

  for (const mod of project.modules.values()) {
    walk(mod.sf, (node) => {
      if (!ts.isCallExpression(node)) return;
      const callee = unwrap(node.expression);
      if (ts.isElementAccessExpression(callee) && routerOf(mod, callee.expression)) {
        extraction.unresolved.push({
          file: mod.file,
          line: lineOf(mod, node),
          reason: "route registered through a computed method name",
        });
        return;
      }
      if (!ts.isPropertyAccessExpression(callee)) return;
      const method = ROUTE_METHODS.get(callee.name.text);
      const [path, ...handlers] = node.arguments;
      if (method) {
        const direct = routerOf(mod, callee.expression);
        // `app.get("setting")` with a single argument reads an application setting.
        if (direct && path && handlers.length > 0) {
          direct.routes.push({ mod, call: node, pos: node.getStart(mod.sf), line: lineOf(mod, callee.name), method, path, handlers });
          return;
        }
        const chain = direct ? undefined : routeChain(mod, callee.expression);
        if (chain && node.arguments.length > 0) {
          chain.router.routes.push({
            mod,
            call: node,
            pos: node.getStart(mod.sf),
            line: lineOf(mod, callee.name),
            method,
            path: chain.path,
            handlers: [...node.arguments],
          });
        }
        return;
      }
      if (callee.name.text === "use") {
        const router = routerOf(mod, callee.expression);
        if (router) addUse(router, mod, node);
      }
    });
  }

  const mountsByChild = new Map<RouterInfo, Mount[]>();
  for (const mount of mounts) mountsByChild.set(mount.child, [...(mountsByChild.get(mount.child) ?? []), mount]);

  const usesBefore = (router: RouterInfo, mod: SourceModule, pos: number, path: string): Middleware[] =>
    router.uses
      .filter((use) => use.mod === mod && use.pos < pos && use.path !== undefined && pathHasPrefix(path, use.path))
      .flatMap((use) => use.middlewares);

  const contextsOf = (router: RouterInfo, stack: Set<RouterInfo>): Context[] => {
    const parents = mountsByChild.get(router);
    if (!parents || stack.has(router)) return [{ prefix: "", inherited: [], low: false }];
    const contexts: Context[] = [];
    const nested = new Set(stack).add(router);
    for (const mount of parents) {
      for (const outer of contextsOf(mount.parent, nested)) {
        if (contexts.length >= MAX_CONTEXTS) return contexts;
        contexts.push({
          prefix: `${outer.prefix}/${mount.prefix ?? ""}`,
          inherited: [
            ...outer.inherited,
            ...usesBefore(mount.parent, mount.mod, mount.pos, mount.prefix ?? ""),
            ...mount.middlewares,
          ],
          low: outer.low || mount.prefix === undefined,
        });
      }
    }
    return contexts;
  };

  const resolvePaths = (route: RouteReg): string[] => {
    const inner = unwrap(route.path);
    const fail = (reason: string): string[] => {
      extraction.unresolved.push({ file: route.mod.file, line: route.line, reason });
      return [];
    };
    if (ts.isRegularExpressionLiteral(inner)) return fail(`${route.method} route is declared with a regular expression`);
    const candidates = ts.isArrayLiteralExpression(inner) ? [...inner.elements] : [inner];
    const paths: string[] = [];
    for (const candidate of candidates) {
      const resolved = resolveString(project, route.mod, candidate);
      if (resolved === undefined) return fail(`${route.method} route path is not a static string`);
      paths.push(resolved);
    }
    return paths;
  };

  for (const router of routers.values()) {
    if (router.routes.length === 0) continue;
    const isMounted = mountsByChild.has(router);
    if (!isMounted && router.kind !== "app") {
      extraction.unresolved.push({
        file: router.mod.file,
        line: lineOf(router.mod, router.key),
        reason:
          router.kind === "param"
            ? "router is received as a parameter and no call site resolves it; its routes are reported without a mount prefix"
            : "router is never mounted through a statically resolvable use(); its routes are reported without a mount prefix",
      });
    }
    const contexts = contextsOf(router, new Set());

    for (const route of router.routes) {
      const paths = resolvePaths(route);
      const handlers = flatten(route.handlers);
      const last = handlers[handlers.length - 1];
      if (!last) continue;
      const routeMiddlewares = handlers.map((handler) => describeMiddleware(project, route.mod, handler, auth));
      const resolved = resolveHandler(project, route.mod, last);
      const wrapperMiddlewares = resolved.wrappers.map((wrapper) => describeMiddleware(project, wrapper.mod, wrapper.node, auth));
      const facts = resolved.fn ? analyzeHandler(project, resolved.fn, "node", auth) : undefined;
      const marker = publicComment(route.mod, route.call);

      for (const path of paths) {
        for (const context of contexts) {
          const chain = [
            ...context.inherited,
            ...usesBefore(router, route.mod, route.pos, path),
            ...routeMiddlewares,
            ...wrapperMiddlewares,
          ];
          const { route: normalized, exotic } = normalizeRoute(context.prefix, path);
          const parsers = chain.flatMap((middleware): BodyKind[] => (middleware.parser ? [middleware.parser] : []));
          let confidence: Confidence = "high";
          if (exotic || (!isMounted && router.kind !== "app")) confidence = "medium";
          if (context.low) confidence = "low";
          const endpoint: Endpoint = {
            method: route.method,
            route: normalized,
            source: { file: route.mod.file, line: route.line },
            framework: "express",
            bodyKinds: bodyKindsFromParsers(facts, parsers),
            ...authFrom(chain, marker, facts?.authEvidence),
            confidence,
          };
          const queryParams = sortedKeys(facts?.queryParams);
          const bodyKeys = sortedKeys(facts?.bodyKeys);
          if (queryParams) endpoint.queryParams = queryParams;
          if (bodyKeys) endpoint.bodyKeys = bodyKeys;
          extraction.endpoints.push(endpoint);
        }
      }
    }
  }
  return extraction;
}
