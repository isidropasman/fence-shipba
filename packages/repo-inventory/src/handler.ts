import ts from "typescript";
import {
  type FunctionNode,
  type Located,
  type Project,
  type SourceModule,
  dottedName,
  isFunctionNode,
  lineOf,
  objectProperty,
  resolveValue,
  unwrap,
} from "./module";

export type AuthConfig = { authIdentifiers: string[]; publicIdentifiers: string[] };

export type HandlerFacts = {
  bodyUsed: boolean;
  requestEscapes: boolean;
  bodyKeys: Set<string>;
  queryParams: Set<string>;
  readers: Set<"json" | "formData" | "other">;
  multipart: boolean;
  methods: Set<string>;
  authEvidence: string | undefined;
};

/** "node": Express, Fastify and Next pages (`req.body`). "fetch": Next App Router (`request.json()`). */
export type RequestStyle = "node" | "fetch";

const PARSE_CALLS = new Set(["parse", "parseAsync", "safeParse", "safeParseAsync"]);
const ALIASING_PARSE_CALLS = new Set(["parse", "parseAsync"]);
const LOOKUP_CALLS = new Set(["get", "getAll", "has"]);
const MULTIPART_CALLS = new Set(["file", "files", "parts", "saveRequestFiles"]);
const OPAQUE_READERS = new Set(["text", "arrayBuffer", "blob", "bytes"]);

export function matchesName(name: string, identifiers: string[]): boolean {
  const lower = name.toLowerCase();
  const last = lower.slice(lower.lastIndexOf(".") + 1);
  return identifiers.some((identifier) => {
    const candidate = identifier.toLowerCase();
    return candidate === lower || candidate === last;
  });
}

function propertyKeys(object: ts.ObjectLiteralExpression): string[] {
  const keys: string[] = [];
  for (const property of object.properties) {
    if (property.name && (ts.isIdentifier(property.name) || ts.isStringLiteralLike(property.name))) {
      keys.push(property.name.text);
    }
  }
  return keys;
}

export function zodObjectKeys(project: Project, mod: SourceModule, schema: ts.Node): string[] | undefined {
  let located = resolveValue(project, mod, schema);
  const keys: string[] = [];
  let found = false;
  for (let depth = 0; depth < 12 && located && ts.isCallExpression(located.node); depth++) {
    const callee = unwrap(located.node.expression);
    if (!ts.isPropertyAccessExpression(callee)) break;
    const [argument] = located.node.arguments;
    const shape = argument ? unwrap(argument) : undefined;
    const method = callee.name.text;
    const declaresShape = method === "object" || method === "strictObject" || method === "extend";
    if (declaresShape && shape && ts.isObjectLiteralExpression(shape)) {
      keys.push(...propertyKeys(shape));
      found = true;
      if (method !== "extend") break;
    }
    const base = unwrap(callee.expression);
    located = ts.isIdentifier(base) ? resolveValue(project, located.mod, base) : { mod: located.mod, node: base };
  }
  return found ? keys : undefined;
}

/** Keys of a literal JSON schema (`{ properties: {...} }`) or of a zod object used in its place. */
export function schemaKeys(project: Project, mod: SourceModule, schema: ts.Node): string[] | undefined {
  const located = resolveValue(project, mod, schema);
  if (located && ts.isObjectLiteralExpression(located.node)) {
    const properties = objectProperty(located.node, "properties");
    const resolved = properties ? resolveValue(project, located.mod, properties) : undefined;
    return resolved && ts.isObjectLiteralExpression(resolved.node) ? propertyKeys(resolved.node) : undefined;
  }
  return zodObjectKeys(project, mod, schema);
}

function callsOutsideNestedFunctions(node: ts.Node, visit: (call: ts.CallExpression) => void): void {
  if (isFunctionNode(node)) return;
  if (ts.isCallExpression(node)) visit(node);
  ts.forEachChild(node, (child) => callsOutsideNestedFunctions(child, visit));
}

/**
 * An auth helper called from the handler's own top-level statements. Calls nested inside branches or
 * callbacks are ignored: they do not show that every request goes through the check.
 */
export function topLevelAuthCall(mod: SourceModule, fn: FunctionNode, auth: AuthConfig): string | undefined {
  if (!fn.body) return undefined;
  const roots: ts.Node[] = [];
  if (ts.isBlock(fn.body)) {
    for (const statement of fn.body.statements) {
      if (ts.isIfStatement(statement)) roots.push(statement.expression);
      else if (ts.isVariableStatement(statement) || ts.isExpressionStatement(statement) || ts.isReturnStatement(statement)) {
        roots.push(statement);
      }
    }
  } else {
    roots.push(fn.body);
  }
  let evidence: string | undefined;
  for (const root of roots) {
    callsOutsideNestedFunctions(root, (call) => {
      const name = dottedName(call.expression);
      if (evidence === undefined && name !== undefined && matchesName(name, auth.authIdentifiers)) {
        evidence = `call to ${name}() (${mod.file}:${lineOf(mod, call)})`;
      }
    });
  }
  return evidence;
}

export function analyzeHandler(
  project: Project,
  handler: Located<FunctionNode>,
  style: RequestStyle,
  auth: AuthConfig,
): HandlerFacts {
  const { mod, node: fn } = handler;
  const facts: HandlerFacts = {
    bodyUsed: false,
    requestEscapes: false,
    bodyKeys: new Set(),
    queryParams: new Set(),
    readers: new Set(),
    multipart: false,
    methods: new Set(),
    authEvidence: topLevelAuthCall(mod, fn, auth),
  };
  const [parameter] = fn.parameters;
  if (!parameter || !fn.body) return facts;

  const aliases = { body: new Set<string>(), query: new Set<string>(), form: new Set<string>(), method: new Set<string>() };
  const requestName = ts.isIdentifier(parameter.name) ? parameter.name.text : undefined;

  const bindRequestPattern = (pattern: ts.ObjectBindingPattern): void => {
    for (const element of pattern.elements) {
      const property = element.propertyName ?? element.name;
      if (element.dotDotDotToken || !ts.isIdentifier(property)) {
        facts.requestEscapes = true;
        continue;
      }
      if (property.text !== "body" && property.text !== "query" && property.text !== "method") continue;
      if (property.text === "body") facts.bodyUsed = true;
      if (ts.isIdentifier(element.name)) aliases[property.text].add(element.name.text);
      else if (ts.isObjectBindingPattern(element.name) && property.text !== "method") {
        addBindingKeys(element.name, property.text === "body" ? facts.bodyKeys : facts.queryParams);
      }
    }
  };

  const addBindingKeys = (pattern: ts.ObjectBindingPattern, target: Set<string>): void => {
    for (const element of pattern.elements) {
      if (element.dotDotDotToken) continue;
      const property = element.propertyName ?? element.name;
      if (ts.isIdentifier(property) || ts.isStringLiteralLike(property)) target.add(property.text);
    }
  };

  if (ts.isObjectBindingPattern(parameter.name)) bindRequestPattern(parameter.name);
  else if (requestName === undefined) facts.requestEscapes = true;

  const isRequest = (expression: ts.Expression): boolean => {
    const inner = unwrap(expression);
    return requestName !== undefined && ts.isIdentifier(inner) && inner.text === requestName;
  };

  const classify = (expression: ts.Expression): "body" | "query" | "form" | undefined => {
    const inner = unwrap(expression);
    if (ts.isIdentifier(inner)) {
      if (aliases.body.has(inner.text)) return "body";
      if (aliases.query.has(inner.text)) return "query";
      return aliases.form.has(inner.text) ? "form" : undefined;
    }
    if (ts.isPropertyAccessExpression(inner) && style === "node" && isRequest(inner.expression)) {
      if (inner.name.text === "body") return "body";
      return inner.name.text === "query" ? "query" : undefined;
    }
    if (ts.isCallExpression(inner)) {
      const callee = unwrap(inner.expression);
      if (!ts.isPropertyAccessExpression(callee)) return undefined;
      if (style === "fetch" && isRequest(callee.expression)) {
        if (callee.name.text === "json") return "body";
        return callee.name.text === "formData" ? "form" : undefined;
      }
      const [argument] = inner.arguments;
      if (argument && ALIASING_PARSE_CALLS.has(callee.name.text)) {
        const kind = classify(argument);
        return kind === "form" ? undefined : kind;
      }
    }
    return undefined;
  };

  const isMethodExpression = (expression: ts.Expression): boolean => {
    const inner = unwrap(expression);
    if (ts.isIdentifier(inner)) return aliases.method.has(inner.text);
    return ts.isPropertyAccessExpression(inner) && inner.name.text === "method" && isRequest(inner.expression);
  };

  const keysFor = (kind: "body" | "query" | "form" | undefined): Set<string> | undefined => {
    if (kind === "body") return facts.bodyKeys;
    return kind === "query" ? facts.queryParams : undefined;
  };

  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node) && node.text === requestName && node !== parameter.name) {
      const parent = node.parent;
      const isMemberBase = ts.isPropertyAccessExpression(parent) && parent.expression === node;
      const isMemberName = ts.isPropertyAccessExpression(parent) && parent.name === node;
      const isPropertyKey = ts.isPropertyAssignment(parent) && parent.name === node;
      if (ts.isVariableDeclaration(parent) && parent.initializer === node && ts.isObjectBindingPattern(parent.name)) {
        bindRequestPattern(parent.name);
      } else if (!isMemberBase && !isMemberName && !isPropertyKey) {
        facts.requestEscapes = true;
      }
    }

    if (ts.isPropertyAccessExpression(node)) {
      const isCallee = ts.isCallExpression(node.parent) && node.parent.expression === node;
      const keys = isCallee ? undefined : keysFor(classify(node.expression));
      if (keys) keys.add(node.name.text);
      if (isRequest(node.expression)) {
        const name = node.name.text;
        if (style === "node" && name === "body") facts.bodyUsed = true;
        if (style === "fetch" && name === "body") facts.readers.add("other");
      }
    }

    if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) {
      keysFor(classify(node.expression))?.add(node.argumentExpression.text);
    }

    if (ts.isVariableDeclaration(node) && node.initializer) {
      const kind = classify(node.initializer);
      if (kind && ts.isIdentifier(node.name)) aliases[kind].add(node.name.text);
      const keys = keysFor(kind);
      if (keys && ts.isObjectBindingPattern(node.name)) addBindingKeys(node.name, keys);
    }

    if (ts.isCallExpression(node)) {
      const callee = unwrap(node.expression);
      const [argument] = node.arguments;
      if (ts.isPropertyAccessExpression(callee)) {
        const name = callee.name.text;
        if (isRequest(callee.expression)) {
          if (style === "fetch" && name === "json") facts.readers.add("json");
          else if (style === "fetch" && name === "formData") facts.readers.add("formData");
          else if (style === "fetch" && OPAQUE_READERS.has(name)) facts.readers.add("other");
          else if (style === "node" && MULTIPART_CALLS.has(name)) facts.multipart = true;
        }
        if (argument && LOOKUP_CALLS.has(name) && ts.isStringLiteralLike(argument)) {
          const base = unwrap(callee.expression);
          const baseName = ts.isIdentifier(base) ? base.text : ts.isPropertyAccessExpression(base) ? base.name.text : "";
          if (classify(callee.expression) === "form") facts.bodyKeys.add(argument.text);
          else if (baseName === "searchParams") facts.queryParams.add(argument.text);
        }
        if (argument && PARSE_CALLS.has(name)) {
          const keys = keysFor(classify(argument));
          const schema = keys ? zodObjectKeys(project, mod, callee.expression) : undefined;
          for (const key of schema ?? []) keys?.add(key);
        }
      }
    }

    if (ts.isBinaryExpression(node)) {
      const operator = node.operatorToken.kind;
      const isComparison =
        operator === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        operator === ts.SyntaxKind.EqualsEqualsToken ||
        operator === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
        operator === ts.SyntaxKind.ExclamationEqualsToken;
      if (isComparison) {
        const literal = [node.left, node.right].map(unwrap).find(ts.isStringLiteralLike);
        if (literal && (isMethodExpression(node.left) || isMethodExpression(node.right))) {
          facts.methods.add(literal.text.toUpperCase());
        }
      }
    }

    if (ts.isSwitchStatement(node) && isMethodExpression(node.expression)) {
      for (const clause of node.caseBlock.clauses) {
        if (ts.isCaseClause(clause) && ts.isStringLiteralLike(clause.expression)) {
          facts.methods.add(clause.expression.text.toUpperCase());
        }
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(fn.body);
  if (facts.readers.size > 0) facts.bodyUsed = true;
  return facts;
}
