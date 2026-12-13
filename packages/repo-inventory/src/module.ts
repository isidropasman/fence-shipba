import { posix } from "node:path";
import ts from "typescript";

export type ImportBinding = { specifier: string; imported: string };
export type SourceModule = { file: string; sf: ts.SourceFile; imports: Map<string, ImportBinding> };
export type Project = { modules: Map<string, SourceModule>; projectRoots: string[] };
export type Located<T extends ts.Node = ts.Node> = { mod: SourceModule; node: T };
export type FunctionNode = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration;

const EXTENSIONS = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];
const MAX_RESOLUTION_DEPTH = 12;

function scriptKindOf(file: string): ts.ScriptKind {
  if (file.endsWith(".tsx")) return ts.ScriptKind.TSX;
  if (file.endsWith(".ts")) return ts.ScriptKind.TS;
  // JSX is a superset of what plain .js files can contain, and some projects keep JSX in .js.
  return ts.ScriptKind.JSX;
}

export function parseModule(file: string, text: string): SourceModule {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, scriptKindOf(file));
  return { file, sf, imports: collectImports(sf) };
}

export function unwrap(node: ts.Expression): ts.Expression {
  let current = node;
  while (
    ts.isParenthesizedExpression(current) ||
    ts.isAsExpression(current) ||
    ts.isSatisfiesExpression(current) ||
    ts.isNonNullExpression(current) ||
    ts.isTypeAssertionExpression(current) ||
    ts.isAwaitExpression(current)
  ) {
    current = current.expression;
  }
  return current;
}

export function isFunctionNode(node: ts.Node): node is FunctionNode {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node)
  );
}

export function walk(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walk(child, visit));
}

export function lineOf(mod: SourceModule, node: ts.Node): number {
  return mod.sf.getLineAndCharacterOfPosition(node.getStart(mod.sf)).line + 1;
}

export function dottedName(node: ts.Expression): string | undefined {
  const expression = unwrap(node);
  if (ts.isIdentifier(expression)) return expression.text;
  if (expression.kind === ts.SyntaxKind.ThisKeyword) return "this";
  if (ts.isPropertyAccessExpression(expression)) {
    const base = dottedName(expression.expression);
    return base === undefined ? undefined : `${base}.${expression.name.text}`;
  }
  return undefined;
}

export function requireSpecifier(node: ts.Expression): string | undefined {
  if (!ts.isCallExpression(node)) return undefined;
  const [argument] = node.arguments;
  if (!argument || !ts.isStringLiteralLike(argument)) return undefined;
  if (ts.isIdentifier(node.expression) && node.expression.text === "require") return argument.text;
  if (node.expression.kind === ts.SyntaxKind.ImportKeyword) return argument.text;
  return undefined;
}

function collectImports(sf: ts.SourceFile): Map<string, ImportBinding> {
  const imports = new Map<string, ImportBinding>();
  for (const statement of sf.statements) {
    if (ts.isImportDeclaration(statement) && ts.isStringLiteral(statement.moduleSpecifier)) {
      const specifier = statement.moduleSpecifier.text;
      const clause = statement.importClause;
      if (!clause) continue;
      if (clause.name) imports.set(clause.name.text, { specifier, imported: "default" });
      const bindings = clause.namedBindings;
      if (bindings && ts.isNamespaceImport(bindings)) imports.set(bindings.name.text, { specifier, imported: "*" });
      if (bindings && ts.isNamedImports(bindings)) {
        for (const element of bindings.elements) {
          imports.set(element.name.text, { specifier, imported: (element.propertyName ?? element.name).text });
        }
      }
    } else if (
      ts.isImportEqualsDeclaration(statement) &&
      ts.isExternalModuleReference(statement.moduleReference) &&
      ts.isStringLiteral(statement.moduleReference.expression)
    ) {
      imports.set(statement.name.text, { specifier: statement.moduleReference.expression.text, imported: "*" });
    } else if (ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (!declaration.initializer) continue;
        let initializer = unwrap(declaration.initializer);
        let member: string | undefined;
        if (ts.isPropertyAccessExpression(initializer)) {
          member = initializer.name.text;
          initializer = unwrap(initializer.expression);
        }
        const specifier = requireSpecifier(initializer);
        if (specifier === undefined) continue;
        if (ts.isIdentifier(declaration.name)) {
          imports.set(declaration.name.text, { specifier, imported: member ?? "*" });
        } else if (ts.isObjectBindingPattern(declaration.name) && member === undefined) {
          for (const element of declaration.name.elements) {
            const property = element.propertyName ?? element.name;
            if (ts.isIdentifier(element.name) && ts.isIdentifier(property)) {
              imports.set(element.name.text, { specifier, imported: property.text });
            }
          }
        }
      }
    }
  }
  return imports;
}

function findInBinding(binding: ts.BindingName, name: string, owner: ts.Node): ts.Node | undefined {
  if (ts.isIdentifier(binding)) return binding.text === name ? owner : undefined;
  for (const element of binding.elements) {
    if (ts.isOmittedExpression(element)) continue;
    const hit = findInBinding(element.name, name, element);
    if (hit) return hit;
  }
  return undefined;
}

function findInStatement(statement: ts.Statement, name: string): ts.Node | undefined {
  if (ts.isVariableStatement(statement)) {
    for (const declaration of statement.declarationList.declarations) {
      const hit = findInBinding(declaration.name, name, declaration);
      if (hit) return hit;
    }
    return undefined;
  }
  if (ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement)) {
    return statement.name?.text === name ? statement : undefined;
  }
  if (ts.isImportEqualsDeclaration(statement)) return statement.name.text === name ? statement : undefined;
  if (ts.isImportDeclaration(statement)) {
    const clause = statement.importClause;
    if (!clause) return undefined;
    if (clause.name?.text === name) return clause;
    const bindings = clause.namedBindings;
    if (bindings && ts.isNamespaceImport(bindings)) return bindings.name.text === name ? bindings : undefined;
    if (bindings) return bindings.elements.find((element) => element.name.text === name);
  }
  return undefined;
}

export function findDeclaration(identifier: ts.Identifier): ts.Node | undefined {
  const name = identifier.text;
  let scope: ts.Node | undefined = identifier.parent;
  while (scope) {
    if (ts.isFunctionLike(scope)) {
      for (const parameter of scope.parameters) {
        const hit = findInBinding(parameter.name, name, parameter);
        if (hit) return hit;
      }
    }
    if (
      ts.isSourceFile(scope) ||
      ts.isBlock(scope) ||
      ts.isModuleBlock(scope) ||
      ts.isCaseClause(scope) ||
      ts.isDefaultClause(scope)
    ) {
      for (const statement of scope.statements) {
        const hit = findInStatement(statement, name);
        if (hit) return hit;
      }
    }
    scope = scope.parent;
  }
  return undefined;
}

function isImportBindingNode(node: ts.Node): boolean {
  return (
    ts.isImportClause(node) ||
    ts.isNamespaceImport(node) ||
    ts.isImportSpecifier(node) ||
    ts.isImportEqualsDeclaration(node)
  );
}

export function resolveSpecifier(project: Project, fromFile: string, specifier: string): SourceModule | undefined {
  if (!specifier.startsWith(".")) return undefined;
  const base = posix.normalize(posix.join(posix.dirname(fromFile), specifier));
  const stripped = base.replace(/\.(js|mjs|cjs|jsx)$/, "");
  const candidates = [base];
  for (const stem of stripped === base ? [base] : [stripped, base]) {
    for (const extension of EXTENSIONS) candidates.push(`${stem}${extension}`);
    for (const extension of EXTENSIONS) candidates.push(`${stem}/index${extension}`);
  }
  for (const candidate of candidates) {
    const found = project.modules.get(candidate);
    if (found) return found;
  }
  return undefined;
}

export function objectProperty(object: ts.ObjectLiteralExpression, name: string): ts.Node | undefined {
  for (const property of object.properties) {
    if (!property.name) continue;
    const key = ts.isIdentifier(property.name) || ts.isStringLiteralLike(property.name) ? property.name.text : undefined;
    if (key !== name) continue;
    if (ts.isPropertyAssignment(property)) return property.initializer;
    if (ts.isShorthandPropertyAssignment(property)) return property.name;
    if (ts.isMethodDeclaration(property)) return property;
  }
  return undefined;
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  return ts.canHaveModifiers(node) && (ts.getModifiers(node)?.some((modifier) => modifier.kind === kind) ?? false);
}

function commonJsTarget(left: ts.Expression): string | undefined {
  const name = dottedName(left);
  if (name === "module.exports") return "default";
  if (name?.startsWith("module.exports.")) return name.slice("module.exports.".length);
  if (name?.startsWith("exports.")) return name.slice("exports.".length);
  return undefined;
}

export function resolveExport(project: Project, mod: SourceModule, name: string, depth = 0): Located | undefined {
  if (depth > MAX_RESOLUTION_DEPTH) return undefined;
  let commonJsDefault: ts.Expression | undefined;
  for (const statement of mod.sf.statements) {
    if (ts.isExportAssignment(statement)) {
      if (name === "default") return { mod, node: statement.expression };
      continue;
    }
    if (ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement)) {
      if (!hasModifier(statement, ts.SyntaxKind.ExportKeyword)) continue;
      const isDefault = hasModifier(statement, ts.SyntaxKind.DefaultKeyword);
      if ((isDefault && name === "default") || (!isDefault && statement.name?.text === name)) return { mod, node: statement };
      continue;
    }
    if (ts.isVariableStatement(statement)) {
      if (!hasModifier(statement, ts.SyntaxKind.ExportKeyword)) continue;
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name) && declaration.name.text === name) return { mod, node: declaration };
      }
      continue;
    }
    if (ts.isExportDeclaration(statement)) {
      const target =
        statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)
          ? resolveSpecifier(project, mod.file, statement.moduleSpecifier.text)
          : undefined;
      if (!statement.exportClause) {
        const forwarded = target ? resolveExport(project, target, name, depth + 1) : undefined;
        if (forwarded) return forwarded;
        continue;
      }
      if (!ts.isNamedExports(statement.exportClause)) continue;
      for (const element of statement.exportClause.elements) {
        if (element.name.text !== name) continue;
        const local = element.propertyName ?? element.name;
        if (statement.moduleSpecifier) return target ? resolveExport(project, target, local.text, depth + 1) : undefined;
        return ts.isIdentifier(local) ? { mod, node: local } : undefined;
      }
      continue;
    }
    if (ts.isExpressionStatement(statement) && ts.isBinaryExpression(statement.expression)) {
      const assignment = statement.expression;
      if (assignment.operatorToken.kind !== ts.SyntaxKind.EqualsToken) continue;
      const exported = commonJsTarget(assignment.left);
      if (exported === undefined) continue;
      if (exported === "default") commonJsDefault = assignment.right;
      else if (exported === name) return { mod, node: assignment.right };
    }
  }
  if (!commonJsDefault) return undefined;
  if (name === "default") return { mod, node: commonJsDefault };
  const object = unwrap(commonJsDefault);
  if (!ts.isObjectLiteralExpression(object)) return undefined;
  const member = objectProperty(object, name);
  return member ? { mod, node: member } : undefined;
}

function resolveModuleValue(project: Project, target: SourceModule, imported: string, depth: number): Located | undefined {
  if (imported === "*") {
    // `require("./x")` yields module.exports when the file is CommonJS and the namespace otherwise.
    const whole = resolveExport(project, target, "default", depth + 1);
    const isCommonJs = whole && !ts.isExportAssignment(whole.node.parent) && !ts.isFunctionDeclaration(whole.node);
    return isCommonJs ? resolveValue(project, whole.mod, whole.node, depth + 1) : { mod: target, node: target.sf };
  }
  const exported = resolveExport(project, target, imported, depth + 1);
  return exported ? resolveValue(project, exported.mod, exported.node, depth + 1) : undefined;
}

/**
 * Follows identifiers, imports and member accesses to the expression or declaration that defines a value.
 * A namespace is represented by its SourceFile. Returns undefined when the chain leaves the scanned tree.
 */
export function resolveValue(project: Project, mod: SourceModule, input: ts.Node, depth = 0): Located | undefined {
  if (depth > MAX_RESOLUTION_DEPTH) return undefined;
  if (ts.isVariableDeclaration(input)) {
    return input.initializer ? resolveValue(project, mod, input.initializer, depth + 1) : undefined;
  }
  if (ts.isBindingElement(input) || ts.isParameter(input)) return undefined;
  const node = ts.isExpression(input) ? unwrap(input) : input;

  if (ts.isIdentifier(node)) {
    const declaration = findDeclaration(node);
    if (!declaration) return undefined;
    if (ts.isFunctionDeclaration(declaration) || ts.isClassDeclaration(declaration)) return { mod, node: declaration };
    if (isImportBindingNode(declaration) || isTopLevelRequireElement(declaration)) {
      const binding = mod.imports.get(node.text);
      const target = binding ? resolveSpecifier(project, mod.file, binding.specifier) : undefined;
      return binding && target ? resolveModuleValue(project, target, binding.imported, depth) : undefined;
    }
    if (ts.isVariableDeclaration(declaration)) return resolveValue(project, mod, declaration, depth + 1);
    return undefined;
  }

  if (ts.isCallExpression(node)) {
    const specifier = requireSpecifier(node);
    if (specifier === undefined) return { mod, node };
    const target = resolveSpecifier(project, mod.file, specifier);
    if (!target) return undefined;
    const isDynamicImport = node.expression.kind === ts.SyntaxKind.ImportKeyword;
    return resolveModuleValue(project, target, isDynamicImport ? "default" : "*", depth);
  }

  if (ts.isPropertyAccessExpression(node)) {
    const base = resolveValue(project, mod, node.expression, depth + 1);
    if (base && ts.isSourceFile(base.node)) {
      const exported = resolveExport(project, base.mod, node.name.text, depth + 1);
      return exported ? resolveValue(project, exported.mod, exported.node, depth + 1) : undefined;
    }
    if (base && ts.isObjectLiteralExpression(base.node)) {
      const member = objectProperty(base.node, node.name.text);
      return member ? resolveValue(project, base.mod, member, depth + 1) : undefined;
    }
    return { mod, node };
  }

  return { mod, node };
}

function isTopLevelRequireElement(node: ts.Node): boolean {
  if (!ts.isBindingElement(node)) return false;
  const declaration = node.parent.parent;
  return ts.isVariableDeclaration(declaration) && ts.isSourceFile(declaration.parent.parent.parent);
}

function isConstDeclaration(node: ts.Node): boolean {
  return (
    ts.isVariableDeclaration(node) &&
    ts.isVariableDeclarationList(node.parent) &&
    (node.parent.flags & ts.NodeFlags.Const) !== 0
  );
}

export function resolveString(project: Project, mod: SourceModule, input: ts.Expression, depth = 0): string | undefined {
  if (depth > MAX_RESOLUTION_DEPTH) return undefined;
  const node = unwrap(input);
  if (ts.isStringLiteralLike(node) || ts.isNumericLiteral(node)) return node.text;
  if (ts.isTemplateExpression(node)) {
    let text = node.head.text;
    for (const span of node.templateSpans) {
      const value = resolveString(project, mod, span.expression, depth + 1);
      if (value === undefined) return undefined;
      text += value + span.literal.text;
    }
    return text;
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = resolveString(project, mod, node.left, depth + 1);
    const right = resolveString(project, mod, node.right, depth + 1);
    return left === undefined || right === undefined ? undefined : left + right;
  }
  if (ts.isIdentifier(node)) {
    const declaration = findDeclaration(node);
    // A `let` can be reassigned between its declaration and the route registration.
    if (declaration && ts.isVariableDeclaration(declaration) && !isConstDeclaration(declaration)) return undefined;
  }
  if (ts.isIdentifier(node) || ts.isPropertyAccessExpression(node)) {
    const located = resolveValue(project, mod, node);
    if (!located || located.node === node || !ts.isExpression(located.node)) return undefined;
    return resolveString(project, located.mod, located.node, depth + 1);
  }
  return undefined;
}
