import ts from "typescript";
import type { Endpoint } from "./contract";
import {
  type FunctionNode,
  type ImportBinding,
  type SourceModule,
  findDeclaration,
  isFunctionNode,
  lineOf,
  parseModule,
  unwrap,
  walk,
} from "./module";

export interface PackageUsage {
  endpoint: Endpoint;
  file: string;
  line: number;
  expression: string;
  member: string | null;
}

const MAX_EXPRESSION_LENGTH = 200;

function hasSyntaxErrors(sf: ts.SourceFile): boolean {
  // The parser is error-tolerant and always returns a tree; its diagnostics are the only sign that the text is
  // not the language we think it is (Flow annotations, a template, a truncated download).
  const diagnostics: unknown = Reflect.get(sf, "parseDiagnostics");
  return Array.isArray(diagnostics) && diagnostics.length > 0;
}

function parse(file: string, text: string): SourceModule | undefined {
  try {
    const mod = parseModule(file, text);
    return hasSyntaxErrors(mod.sf) ? undefined : mod;
  } catch {
    return undefined;
  }
}

function fromPackage(binding: ImportBinding, packageName: string): boolean {
  return binding.specifier === packageName || binding.specifier.startsWith(`${packageName}/`);
}

function subpathMember(binding: ImportBinding, packageName: string): string | undefined {
  if (binding.specifier === packageName) return undefined;
  const last = binding.specifier.slice(binding.specifier.lastIndexOf("/") + 1);
  return last.replace(/\.(js|mjs|cjs)$/, "") || undefined;
}

function routeCall(mod: SourceModule, endpoint: Endpoint): ts.CallExpression | undefined {
  const methodName = endpoint.method.toLowerCase();
  const candidates: ts.CallExpression[] = [];
  walk(mod.sf, (node) => {
    if (!ts.isCallExpression(node)) return;
    const callee = unwrap(node.expression);
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== methodName) return;
    if (lineOf(mod, callee.name) === endpoint.source.line) candidates.push(node);
  });
  if (candidates.length <= 1) return candidates[0];
  const byPath = candidates.filter((call) => {
    const [first] = call.arguments;
    return first !== undefined && ts.isStringLiteralLike(first) && endpoint.route.endsWith(first.text);
  });
  return byPath.length === 1 ? byPath[0] : undefined;
}

function flatten(expressions: readonly ts.Expression[]): ts.Expression[] {
  return expressions.flatMap((expression) => {
    const inner = unwrap(expression);
    return ts.isArrayLiteralExpression(inner) ? flatten(inner.elements) : [inner];
  });
}

function handlersOf(call: ts.CallExpression): FunctionNode[] {
  const handlers: FunctionNode[] = [];
  for (const argument of flatten(call.arguments)) {
    if (ts.isArrowFunction(argument) || ts.isFunctionExpression(argument)) {
      handlers.push(argument);
      continue;
    }
    if (!ts.isIdentifier(argument)) continue;
    const declaration = findDeclaration(argument);
    if (!declaration) continue;
    if (ts.isFunctionDeclaration(declaration)) {
      handlers.push(declaration);
    } else if (ts.isVariableDeclaration(declaration) && declaration.initializer) {
      const initializer = unwrap(declaration.initializer);
      if (ts.isArrowFunction(initializer) || ts.isFunctionExpression(initializer)) handlers.push(initializer);
    }
  }
  return handlers;
}

function isReference(identifier: ts.Identifier): boolean {
  const parent = identifier.parent;
  if (ts.isPropertyAccessExpression(parent)) return parent.expression === identifier;
  if (ts.isPropertyAssignment(parent)) return parent.initializer === identifier;
  if (ts.isBindingElement(parent)) return parent.initializer === identifier;
  if (ts.isVariableDeclaration(parent) || ts.isParameter(parent)) return parent.initializer === identifier;
  if (ts.isArrowFunction(parent)) return parent.body === identifier;
  if (isFunctionNode(parent) || ts.isClassLike(parent)) return false;
  if (ts.isJsxAttribute(parent)) return parent.name !== identifier;
  if (ts.isMethodSignature(parent) || ts.isPropertyDeclaration(parent)) return false;
  if (ts.isLabeledStatement(parent) || ts.isBreakOrContinueStatement(parent)) return false;
  return true;
}

function bindsName(binding: ts.BindingName, name: string): boolean {
  if (ts.isIdentifier(binding)) return binding.text === name;
  return binding.elements.some((element) => !ts.isOmittedExpression(element) && bindsName(element.name, name));
}

function declaresName(list: ts.Node | undefined, name: string): boolean {
  if (!list || !ts.isVariableDeclarationList(list)) return false;
  return list.declarations.some((declaration) => bindsName(declaration.name, name));
}

function isShadowed(identifier: ts.Identifier): boolean {
  const name = identifier.text;
  for (let scope: ts.Node | undefined = identifier.parent; scope; scope = scope.parent) {
    if (ts.isForStatement(scope) || ts.isForOfStatement(scope) || ts.isForInStatement(scope)) {
      if (declaresName(scope.initializer, name)) return true;
    }
    if (ts.isCatchClause(scope) && scope.variableDeclaration && bindsName(scope.variableDeclaration.name, name)) {
      return true;
    }
    if (ts.isFunctionExpression(scope) && scope.name?.text === name) return true;
  }
  const declaration = findDeclaration(identifier);
  if (!declaration) return true;
  for (let node: ts.Node | undefined = declaration; node; node = node.parent) {
    if (ts.isFunctionLike(node) || ts.isBlock(node)) return true;
  }
  return false;
}

type Reference = { node: ts.Node; member: string | null; names: string[] };

function referenceOf(identifier: ts.Identifier, binding: ImportBinding, packageName: string): Reference {
  const parent = identifier.parent;
  let node: ts.Node = identifier;
  let accessed: string | undefined;
  if (ts.isPropertyAccessExpression(parent) && parent.expression === identifier) {
    node = parent;
    accessed = parent.name.text;
  } else if (
    ts.isElementAccessExpression(parent) &&
    parent.expression === identifier &&
    ts.isStringLiteralLike(parent.argumentExpression)
  ) {
    node = parent;
    accessed = parent.argumentExpression.text;
  }
  const wholeModule = binding.imported === "default" || binding.imported === "*";
  const subpath = subpathMember(binding, packageName);
  let member: string | null;
  let names: string[];
  if (!wholeModule) {
    member = binding.imported;
    names = [binding.imported];
    node = identifier;
  } else if (subpath !== undefined) {
    member = subpath;
    names = accessed === undefined ? [subpath] : [subpath, accessed];
  } else {
    member = accessed ?? null;
    names = accessed === undefined ? [] : [accessed];
  }
  const outer = node.parent;
  if (outer && ts.isCallExpression(outer) && outer.expression === node) node = outer;
  return { node, member, names };
}

function firstUsage(
  mod: SourceModule,
  handler: FunctionNode,
  packageName: string,
  members: readonly string[] | undefined,
): Reference | undefined {
  let hit: Reference | undefined;
  const visit = (node: ts.Node): void => {
    if (hit || ts.isTypeNode(node)) return;
    if (ts.isIdentifier(node)) {
      const binding = mod.imports.get(node.text);
      if (!binding || !fromPackage(binding, packageName)) return;
      if (!isReference(node) || isShadowed(node)) return;
      const reference = referenceOf(node, binding, packageName);
      if (members && !reference.names.some((name) => members.includes(name))) return;
      hit = reference;
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(handler);
  return hit;
}

/**
 * Reports the endpoints whose own handler code references a binding imported from `packageName`.
 *
 * The answer is deliberately an under-approximation, because it is shown to a developer as evidence of
 * exposure and a wrong "this endpoint calls lodash" is worse than a missing one:
 * - Only registrations written as `<router>.<method>(…)` are located (that is what `source.line` points at for
 *   Express and the Fastify shorthand). Next.js route files, `fastify.route({…})` and Vercel functions are not.
 * - Only inline handlers and handlers declared in the same file are read, one level deep. There is no call
 *   graph: a handler that reaches the package through a helper, a service or an imported handler is not
 *   reported, so an empty result never proves the package is unreachable.
 * - There is no data flow. `const merge = lodash.defaultsDeep` at module level, re-exports, `require()` written
 *   inside the handler and chained wrappers (`_(x).defaultsDeep()`) are not seen; with `members`, a reference
 *   whose member cannot be read from the syntax does not count.
 * - Shadowing is detected for parameters, block-level declarations, `for` initialisers, `catch` bindings and
 *   named function expressions. A `var` or function declaration hoisted out of a nested block is not.
 * When several handlers of one registration match, the first in argument order is reported.
 */
export function endpointsUsingPackage(input: {
  files: ReadonlyMap<string, string>;
  endpoints: readonly Endpoint[];
  packageName: string;
  members?: readonly string[];
}): PackageUsage[] {
  const modules = new Map<string, SourceModule | undefined>();
  const moduleOf = (file: string): SourceModule | undefined => {
    if (modules.has(file)) return modules.get(file);
    const text = input.files.get(file);
    const mod = text === undefined ? undefined : parse(file, text);
    modules.set(file, mod);
    return mod;
  };

  const usages: PackageUsage[] = [];
  for (const endpoint of input.endpoints) {
    const mod = moduleOf(endpoint.source.file);
    if (!mod) continue;
    if (![...mod.imports.values()].some((binding) => fromPackage(binding, input.packageName))) continue;
    const call = routeCall(mod, endpoint);
    if (!call) continue;
    for (const handler of handlersOf(call)) {
      const reference = firstUsage(mod, handler, input.packageName, input.members);
      if (!reference) continue;
      usages.push({
        endpoint,
        file: mod.file,
        line: lineOf(mod, reference.node),
        expression: reference.node.getText(mod.sf).slice(0, MAX_EXPRESSION_LENGTH),
        member: reference.member,
      });
      break;
    }
  }
  return usages;
}
