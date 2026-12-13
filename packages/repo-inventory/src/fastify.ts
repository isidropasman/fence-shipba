import ts from "typescript";
import {
  type Extraction,
  type Middleware,
  authFrom,
  describeMiddleware,
  normalizeRoute,
  publicComment,
  resolveHandler,
  sortedKeys,
  uniqueKinds,
} from "./chain";
import { type BodyKind, type Confidence, type Endpoint, HTTP_METHODS, type HttpMethod } from "./contract";
import { type AuthConfig, type HandlerFacts, analyzeHandler, schemaKeys } from "./handler";
import {
  type FunctionNode,
  type Located,
  type Project,
  type SourceModule,
  findDeclaration,
  lineOf,
  objectProperty,
  resolveString,
  resolveValue,
  unwrap,
  walk,
} from "./module";

type InstanceKind = "root" | "plugin";
type Instance = { key: ts.Node; mod: SourceModule; kind: InstanceKind; routes: RouteReg[]; hooks: HookReg[] };
type RouteReg = {
  mod: SourceModule;
  call: ts.CallExpression;
  pos: number;
  methods: HttpMethod[];
  path: ts.Expression | undefined;
  options: ts.ObjectLiteralExpression | undefined;
  handler: ts.Expression | ts.MethodDeclaration | undefined;
};
type HookReg = { mod: SourceModule; pos: number; middleware: Middleware };
type Registration = { parent: Instance; child: Instance; prefix: string | undefined; mod: SourceModule; pos: number };
type Context = { prefix: string; inherited: Middleware[]; low: boolean };

const SHORTHAND_METHODS = new Map<string, HttpMethod>([
  ["get", "GET"],
  ["head", "HEAD"],
  ["post", "POST"],
  ["put", "PUT"],
  ["patch", "PATCH"],
  ["delete", "DELETE"],
  ["options", "OPTIONS"],
  ["all", "ALL"],
]);
const AUTH_HOOKS = ["onRequest", "preParsing", "preValidation", "preHandler"];
const FORM_PLUGINS = new Set(["@fastify/formbody", "fastify-formbody"]);
const AUTOLOAD_PLUGINS = new Set(["@fastify/autoload", "fastify-autoload"]);
const MAX_CONTEXTS = 64;

function isFastifyFactory(mod: SourceModule, initializer: ts.Expression): boolean {
  const expression = unwrap(initializer);
  if (!ts.isCallExpression(expression)) return false;
  const callee = unwrap(expression.expression);
  if (!ts.isIdentifier(callee)) return false;
  const binding = mod.imports.get(callee.text);
  return binding?.specifier === "fastify" && ["default", "*", "fastify"].includes(binding.imported);
}

function typedAsInstance(parameter: ts.ParameterDeclaration): boolean {
  if (!parameter.type || !ts.isTypeReferenceNode(parameter.type)) return false;
  const name = parameter.type.typeName;
  return (ts.isIdentifier(name) ? name.text : name.right.text) === "FastifyInstance";
}

function flatten(expression: ts.Expression): ts.Expression[] {
  const inner = unwrap(expression);
  return ts.isArrayLiteralExpression(inner) ? inner.elements.flatMap(flatten) : [expression];
}

function handlerNode(node: ts.Node | undefined): ts.Expression | ts.MethodDeclaration | undefined {
  return node && (ts.isExpression(node) || ts.isMethodDeclaration(node)) ? node : undefined;
}

function isFalse(node: ts.Node | undefined): boolean {
  return node?.kind === ts.SyntaxKind.FalseKeyword;
}

export function extractFastify(project: Project, auth: AuthConfig): Extraction {
  const extraction: Extraction = { endpoints: [], unresolved: [] };
  const instances = new Map<ts.Node, Instance>();
  const flags = { form: false };

  const addInstance = (key: ts.Node, mod: SourceModule, kind: InstanceKind): void => {
    if (!instances.has(key)) instances.set(key, { key, mod, kind, routes: [], hooks: [] });
  };

  for (const mod of project.modules.values()) {
    walk(mod.sf, (node) => {
      if (ts.isVariableDeclaration(node) && node.initializer && isFastifyFactory(mod, node.initializer)) {
        addInstance(node, mod, "root");
      } else if (ts.isParameter(node) && typedAsInstance(node) && node.parent.parameters[0] === node) {
        addInstance(node, mod, "plugin");
      }
    });
  }
  if (instances.size === 0) return extraction;

  const instanceOf = (mod: SourceModule, expression: ts.Expression): Instance | undefined => {
    const inner = unwrap(expression);
    if (!ts.isIdentifier(inner)) return undefined;
    const declaration = findDeclaration(inner);
    const direct = declaration ? instances.get(declaration) : undefined;
    if (direct) return direct;
    const located = resolveValue(project, mod, inner);
    return located?.node.parent ? instances.get(located.node.parent) : undefined;
  };

  const literalOptions = (mod: SourceModule, expression: ts.Expression | undefined): ts.ObjectLiteralExpression | undefined => {
    if (!expression) return undefined;
    const located = resolveValue(project, mod, expression);
    return located && located.mod === mod && ts.isObjectLiteralExpression(located.node) ? located.node : undefined;
  };

  const pluginFunction = (mod: SourceModule, argument: ts.Expression): Located<FunctionNode> | undefined =>
    resolveHandler(project, mod, argument).fn;

  type RegisterCall = { parent: Instance; mod: SourceModule; call: ts.CallExpression };
  const collectRegisterCalls = (): RegisterCall[] => {
    const calls: RegisterCall[] = [];
    for (const mod of project.modules.values()) {
      walk(mod.sf, (node) => {
        if (!ts.isCallExpression(node)) return;
        const callee = unwrap(node.expression);
        if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== "register") return;
        const parent = instanceOf(mod, callee.expression);
        if (parent) calls.push({ parent, mod, call: node });
      });
    }
    return calls;
  };

  // A plugin's first parameter only becomes a known instance once its register() call is seen, so nested
  // plugins need one pass per nesting level.
  let registerCalls = collectRegisterCalls();
  for (let pass = 0; pass < 8; pass++) {
    const before = instances.size;
    for (const { mod, call } of registerCalls) {
      const [plugin] = call.arguments;
      const fn = plugin ? pluginFunction(mod, plugin) : undefined;
      const parameter = fn?.node.parameters[0];
      if (fn && parameter) addInstance(parameter, fn.mod, "plugin");
    }
    if (instances.size === before) break;
    registerCalls = collectRegisterCalls();
  }

  const registrations: Registration[] = [];
  for (const { parent, mod, call } of registerCalls) {
    const [plugin, options] = call.arguments;
    if (!plugin) continue;
    const fn = pluginFunction(mod, plugin);
    const parameter = fn?.node.parameters[0];
    const child = parameter ? instances.get(parameter) : undefined;
    if (!child) {
      const inner = unwrap(plugin);
      const specifier = ts.isIdentifier(inner) ? mod.imports.get(inner.text)?.specifier : undefined;
      if (specifier !== undefined && FORM_PLUGINS.has(specifier)) flags.form = true;
      const isLibrary = specifier !== undefined && !specifier.startsWith(".");
      if (specifier !== undefined && AUTOLOAD_PLUGINS.has(specifier)) {
        extraction.unresolved.push({
          file: mod.file,
          line: lineOf(mod, call),
          reason: "routes loaded by @fastify/autoload are discovered at runtime and are not in this manifest",
        });
      } else if (!isLibrary && !fn) {
        extraction.unresolved.push({
          file: mod.file,
          line: lineOf(mod, call),
          reason: "plugin passed to register() does not resolve to a function in the scanned files; its routes may be missing",
        });
      }
      continue;
    }
    const literal = literalOptions(mod, options);
    const prefixNode = literal ? objectProperty(literal, "prefix") : undefined;
    let prefix: string | undefined = "";
    if (prefixNode && ts.isExpression(prefixNode)) prefix = resolveString(project, mod, prefixNode);
    else if (options && !literal) prefix = undefined;
    if (prefix === undefined) {
      extraction.unresolved.push({
        file: mod.file,
        line: lineOf(mod, call),
        reason: "prefix passed to register() is not a static string; routes of the plugin are reported without it",
      });
    }
    registrations.push({ parent, child, prefix, mod, pos: call.getStart(mod.sf) });
  }

  const hookMiddlewares = (mod: SourceModule, options: ts.ObjectLiteralExpression | undefined): Middleware[] => {
    if (!options) return [];
    return AUTH_HOOKS.flatMap((hook) => {
      const value = objectProperty(options, hook);
      if (!value || !ts.isExpression(value)) return [];
      return flatten(value).map((expression) => describeMiddleware(project, mod, expression, auth));
    });
  };

  for (const mod of project.modules.values()) {
    walk(mod.sf, (node) => {
      if (!ts.isCallExpression(node)) return;
      const callee = unwrap(node.expression);
      if (!ts.isPropertyAccessExpression(callee)) return;
      const name = callee.name.text;
      const shorthand = SHORTHAND_METHODS.get(name);
      if (!shorthand && name !== "route" && name !== "addHook") return;
      const instance = instanceOf(mod, callee.expression);
      if (!instance) return;
      const pos = node.getStart(mod.sf);
      const [first, second, third] = node.arguments;

      if (name === "addHook") {
        if (first && second && ts.isStringLiteralLike(first) && AUTH_HOOKS.includes(first.text)) {
          instance.hooks.push({ mod, pos, middleware: describeMiddleware(project, mod, second, auth) });
        }
        return;
      }
      if (shorthand) {
        if (!first || !second) return;
        const options = third || ts.isObjectLiteralExpression(unwrap(second)) ? literalOptions(mod, second) : undefined;
        const inline = options ? objectProperty(options, "handler") : undefined;
        const handler = third ?? (options ? handlerNode(inline) : second);
        instance.routes.push({ mod, call: node, pos, methods: [shorthand], path: first, options, handler });
        return;
      }
      const options = literalOptions(mod, first);
      if (!options) {
        extraction.unresolved.push({ file: mod.file, line: lineOf(mod, node), reason: "route() options are not a literal object" });
        return;
      }
      const methodNode = objectProperty(options, "method");
      const declared = methodNode && ts.isExpression(methodNode) ? flatten(methodNode) : [];
      const methods = declared.flatMap((candidate): HttpMethod[] => {
        const resolved = resolveString(project, mod, candidate)?.toUpperCase();
        const method = HTTP_METHODS.find((known) => known === resolved);
        return method ? [method] : [];
      });
      if (methods.length === 0 || methods.length !== declared.length) {
        extraction.unresolved.push({ file: mod.file, line: lineOf(mod, node), reason: "route() method is not a static string" });
        return;
      }
      const url = objectProperty(options, "url") ?? objectProperty(options, "path");
      instance.routes.push({
        mod,
        call: node,
        pos,
        methods,
        path: url && ts.isExpression(url) ? url : undefined,
        options,
        handler: handlerNode(objectProperty(options, "handler")),
      });
    });
  }

  const byChild = new Map<Instance, Registration[]>();
  for (const registration of registrations) {
    byChild.set(registration.child, [...(byChild.get(registration.child) ?? []), registration]);
  }

  const hooksBefore = (instance: Instance, mod: SourceModule, pos: number): Middleware[] =>
    instance.hooks.filter((hook) => hook.mod === mod && hook.pos < pos).map((hook) => hook.middleware);

  const contextsOf = (instance: Instance, stack: Set<Instance>): Context[] => {
    const parents = byChild.get(instance);
    if (!parents || stack.has(instance)) return [{ prefix: "", inherited: [], low: false }];
    const contexts: Context[] = [];
    const nested = new Set(stack).add(instance);
    for (const registration of parents) {
      for (const outer of contextsOf(registration.parent, nested)) {
        if (contexts.length >= MAX_CONTEXTS) return contexts;
        contexts.push({
          prefix: `${outer.prefix}/${registration.prefix ?? ""}`,
          inherited: [...outer.inherited, ...hooksBefore(registration.parent, registration.mod, registration.pos)],
          low: outer.low || registration.prefix === undefined,
        });
      }
    }
    return contexts;
  };

  const bodyKinds = (facts: HandlerFacts | undefined, hasBodySchema: boolean): BodyKind[] => {
    const kinds: BodyKind[] = [];
    if (hasBodySchema || facts?.bodyUsed) kinds.push("json", ...(flags.form ? (["form"] as const) : []));
    if (facts?.multipart) kinds.push("multipart");
    if (kinds.length > 0) return uniqueKinds(kinds);
    if (!facts) return ["unknown"];
    return facts.requestEscapes ? ["unknown"] : ["none"];
  };

  for (const instance of instances.values()) {
    if (instance.routes.length === 0) continue;
    const isRegistered = byChild.has(instance);
    if (!isRegistered && instance.kind === "plugin") {
      extraction.unresolved.push({
        file: instance.mod.file,
        line: lineOf(instance.mod, instance.key),
        reason: "plugin is never passed to a statically resolvable register(); its routes are reported without a prefix",
      });
    }
    const contexts = contextsOf(instance, new Set());

    for (const route of instance.routes) {
      const path = route.path ? resolveString(project, route.mod, route.path) : undefined;
      if (path === undefined) {
        extraction.unresolved.push({
          file: route.mod.file,
          line: lineOf(route.mod, route.call),
          reason: `${route.methods.join("/")} route path is not a static string`,
        });
        continue;
      }
      const schemaNode = route.options ? objectProperty(route.options, "schema") : undefined;
      const schema = schemaNode ? resolveValue(project, route.mod, schemaNode) : undefined;
      const schemaObject = schema && ts.isObjectLiteralExpression(schema.node) ? schema.node : undefined;
      const bodySchema = schemaObject ? objectProperty(schemaObject, "body") : undefined;
      const querySchema = schemaObject ? (objectProperty(schemaObject, "querystring") ?? objectProperty(schemaObject, "query")) : undefined;
      const resolved = route.handler ? resolveHandler(project, route.mod, route.handler) : undefined;
      const facts = resolved?.fn ? analyzeHandler(project, resolved.fn, "node", auth) : undefined;
      const bodyKeys = new Set([...(facts?.bodyKeys ?? []), ...((bodySchema && schema && schemaKeys(project, schema.mod, bodySchema)) || [])]);
      const queryParams = new Set([...(facts?.queryParams ?? []), ...((querySchema && schema && schemaKeys(project, schema.mod, querySchema)) || [])]);

      const config = route.options ? objectProperty(route.options, "config") : undefined;
      const configObject = config ? resolveValue(project, route.mod, config) : undefined;
      const declaredPublic =
        configObject && ts.isObjectLiteralExpression(configObject.node)
          ? isFalse(objectProperty(configObject.node, "auth")) ||
            objectProperty(configObject.node, "public")?.kind === ts.SyntaxKind.TrueKeyword
          : false;
      const marker =
        publicComment(route.mod, route.call) ??
        (declaredPublic ? `route config marks it public (${route.mod.file}:${lineOf(route.mod, route.call)})` : undefined);
      const routeHooks = hookMiddlewares(route.mod, route.options);
      const wrappers = (resolved?.wrappers ?? []).map((wrapper) => describeMiddleware(project, wrapper.mod, wrapper.node, auth));

      for (const context of contexts) {
        const chain = [...context.inherited, ...hooksBefore(instance, route.mod, route.pos), ...routeHooks, ...wrappers];
        const { route: normalized, exotic } = normalizeRoute(context.prefix, path);
        let confidence: Confidence = "high";
        if (exotic || (!isRegistered && instance.kind === "plugin")) confidence = "medium";
        if (context.low) confidence = "low";
        for (const method of route.methods) {
          const endpoint: Endpoint = {
            method,
            route: normalized,
            source: { file: route.mod.file, line: lineOf(route.mod, route.call) },
            framework: "fastify",
            bodyKinds: bodyKinds(facts, bodySchema !== undefined),
            ...authFrom(chain, marker, facts?.authEvidence),
            confidence,
          };
          const query = sortedKeys(queryParams);
          const body = sortedKeys(bodyKeys);
          if (query) endpoint.queryParams = query;
          if (body) endpoint.bodyKeys = body;
          extraction.endpoints.push(endpoint);
        }
      }
    }
  }
  return extraction;
}
