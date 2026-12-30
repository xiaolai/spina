/**
 * Pure-JS TypeScript AST scanner for JS/TS/TSX/JSX/MJS/CJS/MTS/CTS/ETS consumption checks.
 * Lazy-loads vendored standalone `typescript@5.9.3` (Apache-2.0) on first parse so non-JS commands pay 0 ms.
 */

import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const JS_AST_EXT_RE = /\.(?:[cm]?[jt]s|[jt]sx|ets)$/i;
const TS_AST_EXT_RE = /\.(?:[cm]?ts|tsx|ets)$/i;
const DECL_FILE_RE = /\.d\.[cm]?ts$/i;
const ETS_EXT_RE = /\.ets$/i;

let cachedTs = null;

export function loadTs() {
  if (!cachedTs) cachedTs = require('../vendor/typescript.cjs');
  return cachedTs;
}

export function isJsAstPath(rel) {
  return JS_AST_EXT_RE.test(rel);
}

export function isDeclarationFile(rel) {
  return DECL_FILE_RE.test(rel);
}

function scriptKindForPath(ts, rel) {
  const lower = rel.toLowerCase();
  if (lower.endsWith('.tsx')) return ts.ScriptKind.TSX;
  if (lower.endsWith('.jsx')) return ts.ScriptKind.JSX;
  if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

function parseSourceFile(ts, rel, raw) {
  const kind = scriptKindForPath(ts, rel);
  let sf = ts.createSourceFile(rel, raw, ts.ScriptTarget.Latest, true, kind);
  if (!ETS_EXT_RE.test(rel) || sf.parseDiagnostics.length === 0) return sf;

  let text = raw;
  for (let pass = 0; pass < 4 && sf.parseDiagnostics.length > 0; pass++) {
    const spans = [];
    const stmts = sf.statements;
    for (let i = 0; i < stmts.length - 2; i++) {
      const st = stmts[i];
      if (!(ts.isExpressionStatement(st) || ts.isExportAssignment(st))) continue;
      if (!ts.isIdentifier(st.expression) || st.expression.text !== 'struct') continue;
      const stNext = stmts[i + 1];
      if (!ts.isExpressionStatement(stNext) || !ts.isIdentifier(stNext.expression)) continue;
      const stAfter = stmts[i + 2];
      const okAfter = ts.isBlock(stAfter)
        || (ts.isExpressionStatement(stAfter) && ts.isIdentifier(stAfter.expression) && stAfter.expression.text === 'implements');
      if (!okAfter) continue;
      spans.push([st.expression.getStart(sf), st.expression.getEnd()]);
    }
    if (spans.length === 0) break;
    for (let k = spans.length - 1; k >= 0; k--) {
      const [s, e] = spans[k];
      text = `${text.slice(0, s)}class${text.slice(e)}`;
    }
    sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, kind);
  }
  return sf;
}

function hasDeclareModifier(ts, node) {
  return ts.canHaveModifiers(node)
    && Boolean(ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.DeclareKeyword));
}

function collectNamedBindings(elements) {
  if (elements.length === 0) return [];
  const names = [];
  for (const el of elements) {
    if (el.isTypeOnly) continue;
    names.push(el.propertyName ? el.propertyName.text : el.name.text);
  }
  return names.length > 0 ? names : null;
}

/** Extract runtime module imports, value-position identifiers, and ArkTS `$r()` keys from JS/TS/ETS source. */
export function extractJsAstFacts(rel, raw) {
  const ts = loadTs();
  const isTs = TS_AST_EXT_RE.test(rel);
  const sf = parseSourceFile(ts, rel, raw);
  const runtimeImports = [];
  const runtimeIdentifiers = new Map();
  const dollarRCalls = [];

  const visitDecorators = (node) => {
    if (!ts.canHaveDecorators(node)) return;
    for (const d of ts.getDecorators(node) ?? []) visit(d);
  };

  const visitNameIfComputedOrPattern = (name) => {
    if (!name) return;
    if (ts.isComputedPropertyName(name)) visit(name.expression);
    else if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) visit(name);
  };

  function visit(node) {
    if (ts.isImportDeclaration(node)) {
      if (ts.isStringLiteral(node.moduleSpecifier)) {
        const clause = node.importClause;
        if (!clause?.isTypeOnly) {
          const specifier = node.moduleSpecifier.text;
          if (!clause || clause.name || (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings))) {
            runtimeImports.push({ specifier, importedNames: null });
          } else if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
            const importedNames = collectNamedBindings(clause.namedBindings.elements);
            if (importedNames !== null) runtimeImports.push({ specifier, importedNames });
          }
        }
      }
      return;
    }
    if (ts.isExportDeclaration(node)) {
      if (node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier) && !node.isTypeOnly) {
        const specifier = node.moduleSpecifier.text;
        const ec = node.exportClause;
        if (!ec || ts.isNamespaceExport(ec)) {
          runtimeImports.push({ specifier, importedNames: null });
        } else if (ts.isNamedExports(ec)) {
          const importedNames = collectNamedBindings(ec.elements);
          if (importedNames !== null) runtimeImports.push({ specifier, importedNames });
        }
      }
      return;
    }
    if (ts.isImportEqualsDeclaration(node)) {
      if (!node.isTypeOnly && ts.isExternalModuleReference(node.moduleReference) && ts.isStringLiteral(node.moduleReference.expression)) {
        runtimeImports.push({ specifier: node.moduleReference.expression.text, importedNames: null });
      }
      return;
    }
    if (
      ts.isTypeAliasDeclaration(node)
      || ts.isInterfaceDeclaration(node)
      || ts.isTypeParameterDeclaration(node)
      || hasDeclareModifier(ts, node)
      || (ts.isHeritageClause(node) && node.token === ts.SyntaxKind.ImplementsKeyword)
      || ts.isBreakOrContinueStatement(node)
      || ts.isJsxClosingElement(node)
      || ts.isMetaProperty(node)
    ) {
      return;
    }
    if (ts.isExpressionWithTypeArguments(node)) {
      visit(node.expression);
      return;
    }
    if (ts.isTypeNode(node)) {
      return;
    }
    if (ts.isIdentifier(node)) {
      runtimeIdentifiers.set(node.text, (runtimeIdentifiers.get(node.text) ?? 0) + 1);
      return;
    }
    if (ts.isCallExpression(node)) {
      if (node.arguments.length >= 1 && ts.isStringLiteralLike(node.arguments[0])) {
        if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
          runtimeImports.push({ specifier: node.arguments[0].text, importedNames: null });
        } else if (ts.isIdentifier(node.expression) && node.expression.text === 'require') {
          runtimeImports.push({ specifier: node.arguments[0].text, importedNames: null });
        } else if (ts.isIdentifier(node.expression) && node.expression.text === '$r') {
          dollarRCalls.push(node.arguments[0].text);
        }
      }
      visit(node.expression);
      for (const arg of node.arguments) visit(arg);
      return;
    }
    if (ts.isAsExpression(node) || ts.isSatisfiesExpression(node) || ts.isTypeAssertionExpression(node) || ts.isPropertyAccessExpression(node)) {
      visit(node.expression);
      return;
    }
    if (ts.isNewExpression(node)) {
      visit(node.expression);
      for (const arg of node.arguments ?? []) visit(arg);
      return;
    }
    if (ts.isTaggedTemplateExpression(node)) {
      visit(node.tag);
      visit(node.template);
      return;
    }
    if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
      visit(node.tagName);
      visit(node.attributes);
      return;
    }
    if (ts.isJsxAttribute(node)) {
      if (node.initializer) visit(node.initializer);
      return;
    }
    if (ts.isPropertyAssignment(node)) {
      if (ts.isComputedPropertyName(node.name)) visit(node.name.expression);
      visit(node.initializer);
      return;
    }
    if (ts.isShorthandPropertyAssignment(node)) {
      visit(node.name);
      if (node.objectAssignmentInitializer) visit(node.objectAssignmentInitializer);
      return;
    }
    if (ts.isLabeledStatement(node)) {
      visit(node.statement);
      return;
    }
    if (ts.isBindingElement(node)) {
      if (node.propertyName && ts.isComputedPropertyName(node.propertyName)) visit(node.propertyName.expression);
      if (ts.isObjectBindingPattern(node.name) || ts.isArrayBindingPattern(node.name)) visit(node.name);
      if (node.initializer) visit(node.initializer);
      return;
    }
    if (ts.isVariableDeclaration(node)) {
      visitNameIfComputedOrPattern(node.name);
      if (node.initializer) visit(node.initializer);
      return;
    }
    if (ts.isParameter(node)) {
      visitDecorators(node);
      visitNameIfComputedOrPattern(node.name);
      if (node.initializer) visit(node.initializer);
      return;
    }
    if (ts.isPropertyDeclaration(node)) {
      visitDecorators(node);
      if (ts.isComputedPropertyName(node.name)) visit(node.name.expression);
      if (node.initializer) visit(node.initializer);
      return;
    }
    if (ts.isClassLike(node)) {
      visitDecorators(node);
      for (const h of node.heritageClauses ?? []) visit(h);
      for (const m of node.members) visit(m);
      return;
    }
    if (ts.isFunctionLikeDeclaration(node)) {
      visitDecorators(node);
      if (node.name && ts.isComputedPropertyName(node.name)) visit(node.name.expression);
      for (const param of node.parameters) visit(param);
      if (node.body) visit(node.body);
      return;
    }
    if (ts.isEnumDeclaration(node)) {
      visitDecorators(node);
      for (const m of node.members) visit(m);
      return;
    }
    if (ts.isEnumMember(node)) {
      if (ts.isComputedPropertyName(node.name)) visit(node.name.expression);
      if (node.initializer) visit(node.initializer);
      return;
    }
    if (ts.isModuleDeclaration(node)) {
      visitDecorators(node);
      if (node.body) visit(node.body);
      return;
    }
    ts.forEachChild(node, visit);
  }

  visit(sf);
  return { isTs, runtimeImports, runtimeIdentifiers, dollarRCalls };
}
