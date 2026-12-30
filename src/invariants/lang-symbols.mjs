/**
 * Polyglot zero-dep symbol/import extractor & diff engine (W4).
 * Dispatches TS/JS/ArkTS via vendored TypeScript AST and native languages via scanners.
 */

import { sha256String } from '../kernel/hash.mjs';
import { loadTs } from '../kernel/js-ast.mjs';
import { extractGoImports, stripComments } from '../kernel/lexer.mjs';
import { cmpCodeUnit } from '../kernel/utils.mjs';
import {
  CSHARP_RE,
  ETS_RE,
  GO_RE,
  KOTLIN_RE,
  RUST_RE,
  SWIFT_RE,
  TS_JS_RE,
  UI_SHELL_IMPORT_RE,
  hashTokenSlice,
  isUiShellImport,
  symbolLangForPath,
  tokenizeCode,
} from './lang-symbols-lex.mjs';
import { scanCSharp, scanGo, scanKotlin, scanRust, scanSwift } from './lang-symbols-native.mjs';

export { UI_SHELL_IMPORT_RE, isUiShellImport, symbolLangForPath };

function extractTsSymbols(rel, rawSrc, lang) {
  const ts = loadTs();
  const lower = rel.toLowerCase();
  const kind = lower.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : lower.endsWith('.jsx')
      ? ts.ScriptKind.JSX
      : /\.(?:[cm]?js)$/.test(lower)
        ? ts.ScriptKind.JS
        : ts.ScriptKind.TS;
  let sf = ts.createSourceFile(rel, rawSrc, ts.ScriptTarget.Latest, true, kind);
  if (lang === 'ets' && sf.parseDiagnostics.length > 0) {
    let text = rawSrc;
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
  }
  const fallbackUsed = Boolean(sf.parseDiagnostics && sf.parseDiagnostics.length > 0);
  const imports = [];
  const symbols = [];
  const types = [];
  const fields = [];
  const remainderParts = [];

  const hasMod = (node, sk) => ts.canHaveModifiers(node) && Boolean(ts.getModifiers(node)?.some((m) => m.kind === sk));
  const lineOf = (pos) => sf.getLineAndCharacterOfPosition(pos).line + 1;

  const measureAstMetrics = (node) => {
    let statementCount = 0;
    let cyclomatic = 1;
    const walk = (n) => {
      if (!n) return;
      if (ts.isStatement(n) && !ts.isBlock(n) && !ts.isEmptyStatement(n)) statementCount++;
      if (
        ts.isIfStatement(n) || ts.isForStatement(n) || ts.isForInStatement(n) || ts.isForOfStatement(n)
        || ts.isWhileStatement(n) || ts.isDoStatement(n) || ts.isCaseClause(n) || ts.isCatchClause(n)
        || ts.isConditionalExpression(n)
      ) cyclomatic++;
      if (ts.isBinaryExpression(n) && (
        n.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken
        || n.operatorToken.kind === ts.SyntaxKind.BarBarToken
        || n.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
      )) cyclomatic++;
      ts.forEachChild(n, walk);
    };
    if (node.body) walk(node.body);
    return { statementCount, cyclomatic };
  };

  const hashAstNode = (node, excludedMemberSet = null) => {
    const parts = [];
    const emit = (n) => {
      if (!n) return;
      if (excludedMemberSet && excludedMemberSet.has(n)) {
        const mName = n.name?.getText?.(sf) ?? 'member';
        parts.push(`<SYM:${mName}>`);
        return;
      }
      if (ts.isTypeAliasDeclaration(n) || ts.isInterfaceDeclaration(n) || ts.isTypeParameterDeclaration(n) || (ts.isTypeNode(n) && !ts.isExpressionWithTypeArguments(n))) return;
      if (ts.isHeritageClause(n) && n.token === ts.SyntaxKind.ImplementsKeyword) return;
      if (ts.isExpressionWithTypeArguments(n)) {
        parts.push('EXT(');
        emit(n.expression);
        parts.push(')');
        return;
      }
      if (ts.isJsxText(n)) {
        if (n.containsOnlyTriviaWhiteSpaces) return;
        parts.push(`JT(${JSON.stringify(n.text)})`);
        return;
      }
      if (ts.isAsExpression(n) || ts.isSatisfiesExpression(n) || ts.isTypeAssertionExpression(n) || ts.isNonNullExpression(n)) {
        emit(n.expression);
        return;
      }
      if (n.kind === ts.SyntaxKind.SemicolonToken) return;
      const kids = n.getChildren(sf);
      if (kids.length === 0) {
        if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) parts.push(`S(${JSON.stringify(n.text)})`);
        else parts.push(n.getText(sf));
        return;
      }
      for (const ch of kids) {
        if (ch.kind === ts.SyntaxKind.SyntaxList) {
          for (const sub of ch.getChildren(sf)) emit(sub);
          continue;
        }
        if (ts.isParameter(n) || ts.isVariableDeclaration(n) || ts.isPropertyDeclaration(n) || ts.isFunctionLikeDeclaration(n)) {
          if (n.type && ch.pos >= n.type.pos && ch.end <= n.type.end) continue;
          if (ch.kind === ts.SyntaxKind.ColonToken) continue;
        }
        emit(ch);
      }
    };
    emit(node);
    return sha256String(parts.join('\x1f'));
  };

  const collectRuntimeCalls = (rootNode) => {
    const walk = (n) => {
      if (!n) return;
      if (ts.isCallExpression(n) && n.arguments.length >= 1 && ts.isStringLiteralLike(n.arguments[0])) {
        if (n.expression.kind === ts.SyntaxKind.ImportKeyword) {
          imports.push(n.arguments[0].text);
        } else if (ts.isIdentifier(n.expression) && n.expression.text === 'require') {
          imports.push(n.arguments[0].text);
        }
      }
      ts.forEachChild(n, walk);
    };
    walk(rootNode);
  };
  collectRuntimeCalls(sf);

  const importAliases = new Map();
  // Pre-pass so hoisted imports declared below a subclass still resolve aliases.
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || st.importClause?.isTypeOnly || !ts.isStringLiteral(st.moduleSpecifier)) continue;
    const nb = st.importClause?.namedBindings;
    if (nb && ts.isNamedImports(nb)) {
      for (const el of nb.elements) {
        if (!el.isTypeOnly && el.propertyName) {
          importAliases.set(el.name.text, el.propertyName.text);
        }
      }
    }
  }
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st)) {
      if (!st.importClause?.isTypeOnly && ts.isStringLiteral(st.moduleSpecifier)) {
        imports.push(st.moduleSpecifier.text);
        remainderParts.push(hashAstNode(st));
      }
      continue;
    }
    if (ts.isInterfaceDeclaration(st) || ts.isTypeAliasDeclaration(st) || hasMod(st, ts.SyntaxKind.DeclareKeyword)) {
      continue;
    }
    if (ts.isFunctionDeclaration(st) && st.name) {
      const name = st.name.text;
      const m = measureAstMetrics(st);
      symbols.push({
        name,
        qualifiedName: name,
        kind: 'function',
        bodyHash: hashAstNode(st),
        startLine: lineOf(st.getStart(sf)),
        endLine: lineOf(st.getEnd()),
        exported: hasMod(st, ts.SyntaxKind.ExportKeyword),
        receiver: null,
        statementCount: m.statementCount,
        cyclomatic: m.cyclomatic,
      });
      continue;
    }
    if (ts.isClassDeclaration(st) && st.name) {
      const clsName = st.name.text;
      const supers = [];
      for (const hc of st.heritageClauses ?? []) {
        if (hc.token === ts.SyntaxKind.ExtendsKeyword) {
          for (const t of hc.types) {
            if (ts.isIdentifier(t.expression)) supers.push(importAliases.get(t.expression.text) ?? t.expression.text);
            else if (ts.isPropertyAccessExpression(t.expression)) supers.push(t.expression.name.text);
          }
        }
      }
      types.push({ name: clsName, qualifiedName: clsName, isExtension: false, extendsOrImplements: supers });
      const excludedMembers = new Set();
      for (const mem of st.members) {
        if (ts.isMethodDeclaration(mem) || ts.isGetAccessorDeclaration(mem) || ts.isSetAccessorDeclaration(mem) || ts.isConstructorDeclaration(mem)) {
          excludedMembers.add(mem);
          if (ts.isConstructorDeclaration(mem)) {
            for (const param of mem.parameters) {
              const isParamProp = hasMod(param, ts.SyntaxKind.PublicKeyword)
                || hasMod(param, ts.SyntaxKind.PrivateKeyword)
                || hasMod(param, ts.SyntaxKind.ProtectedKeyword);
              if (isParamProp && !hasMod(param, ts.SyntaxKind.ReadonlyKeyword) && ts.isIdentifier(param.name)) {
                fields.push({ name: param.name.text, owner: clsName, mutable: true, line: lineOf(param.getStart(sf)) });
              }
            }
          }
          const mName = ts.isConstructorDeclaration(mem) ? 'constructor' : (mem.name?.getText?.(sf) ?? 'anonymous');
          const qualified = `${clsName}.${mName}`;
          const m = measureAstMetrics(mem);
          const isPriv = hasMod(mem, ts.SyntaxKind.PrivateKeyword) || (mem.name && ts.isPrivateIdentifier(mem.name));
          symbols.push({
            name: mName,
            qualifiedName: qualified,
            kind: 'method',
            bodyHash: hashAstNode(mem),
            startLine: lineOf(mem.getStart(sf)),
            endLine: lineOf(mem.getEnd()),
            exported: !isPriv,
            receiver: clsName,
            statementCount: m.statementCount,
            cyclomatic: m.cyclomatic,
          });
        } else if (ts.isPropertyDeclaration(mem)) {
          const pName = mem.name?.getText?.(sf) ?? '';
          const init = mem.initializer;
          if (init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
            excludedMembers.add(mem);
            const m = measureAstMetrics(init);
            const isPriv = hasMod(mem, ts.SyntaxKind.PrivateKeyword) || (mem.name && ts.isPrivateIdentifier(mem.name));
            symbols.push({
              name: pName,
              qualifiedName: `${clsName}.${pName}`,
              kind: 'method',
              bodyHash: hashAstNode(mem),
              startLine: lineOf(mem.getStart(sf)),
              endLine: lineOf(mem.getEnd()),
              exported: !isPriv,
              receiver: clsName,
              statementCount: m.statementCount,
              cyclomatic: m.cyclomatic,
            });
          } else if (!hasMod(mem, ts.SyntaxKind.ReadonlyKeyword) && !hasMod(mem, ts.SyntaxKind.StaticKeyword)) {
            fields.push({ name: pName, owner: clsName, mutable: true, line: lineOf(mem.getStart(sf)) });
          }
        }
      }
      symbols.push({
        name: clsName,
        qualifiedName: clsName,
        kind: 'class',
        bodyHash: hashAstNode(st, excludedMembers),
        startLine: lineOf(st.getStart(sf)),
        endLine: lineOf(st.getEnd()),
        exported: hasMod(st, ts.SyntaxKind.ExportKeyword),
        receiver: null,
        statementCount: 0,
        cyclomatic: 1,
      });
      continue;
    }
    if (ts.isEnumDeclaration(st)) {
      const eName = st.name.text;
      symbols.push({
        name: eName,
        qualifiedName: eName,
        kind: 'enum',
        bodyHash: hashAstNode(st),
        startLine: lineOf(st.getStart(sf)),
        endLine: lineOf(st.getEnd()),
        exported: hasMod(st, ts.SyntaxKind.ExportKeyword),
        receiver: null,
        statementCount: 0,
        cyclomatic: 1,
      });
      continue;
    }
    if (ts.isVariableStatement(st)) {
      const isExp = hasMod(st, ts.SyntaxKind.ExportKeyword);
      const decls = st.declarationList.declarations;
      if (decls.length === 1 && ts.isIdentifier(decls[0].name)) {
        const d = decls[0];
        const vName = d.name.text;
        const init = d.initializer;
        const isFn = init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init));
        const m = isFn ? measureAstMetrics(init) : { statementCount: 0, cyclomatic: 1 };
        symbols.push({
          name: vName,
          qualifiedName: vName,
          kind: isFn ? 'function' : 'variable',
          bodyHash: hashAstNode(st),
          startLine: lineOf(st.getStart(sf)),
          endLine: lineOf(st.getEnd()),
          exported: isExp,
          receiver: null,
          statementCount: m.statementCount,
          cyclomatic: m.cyclomatic,
        });
        // Preserve top-level initialization order of non-function statements in remainder hash.
        if (!isFn) remainderParts.push(`<VAR:${vName}>`);
        continue;
      }
    }
    remainderParts.push(hashAstNode(st));
  }

  return {
    language: lang,
    namespace: null,
    imports: [...new Set(imports)].sort(cmpCodeUnit),
    types,
    fields,
    symbols,
    topLevelRemainderHash: sha256String(remainderParts.join('\n')),
    fallbackUsed,
  };
}

/** Extract symbols, imports, types, fields, and formatting-invariant metrics for `rel`. */
export function extractLangSymbols(rel, src) {
  const lang = symbolLangForPath(rel);
  if (!lang || typeof src !== 'string') {
    return {
      language: lang,
      namespace: null,
      imports: [],
      types: [],
      fields: [],
      symbols: [],
      topLevelRemainderHash: null,
      fallbackUsed: true,
    };
  }
  if (lang === 'ts' || lang === 'ets') {
    return extractTsSymbols(rel, src, lang);
  }
  const tokens = tokenizeCode(src, lang);
  const imports = [];
  const symbols = [];
  const types = [];
  const fields = [];
  const coveredSpans = [];
  const topInfo = { fallback: false };
  const meta = { namespace: null };

  if (lang === 'swift') scanSwift(tokens, imports, symbols, types, fields, coveredSpans, topInfo);
  else if (lang === 'kotlin') scanKotlin(tokens, imports, symbols, types, fields, coveredSpans, topInfo, meta);
  else if (lang === 'csharp') scanCSharp(tokens, imports, symbols, types, fields, coveredSpans, topInfo, meta);
  else if (lang === 'go') scanGo(src, tokens, imports, symbols, types, fields, coveredSpans, topInfo, meta);
  else if (lang === 'rust') scanRust(tokens, imports, symbols, types, fields, coveredSpans, topInfo);

  // Strip internal tokenizer indices before exposing public result.
  const cleanSymbols = symbols.map(({ _parent, _startTok, _endTok, ...rest }) => rest);
  const topLevelRemainderHash = hashTokenSlice(tokens, 0, tokens.length, coveredSpans);

  return {
    language: lang,
    namespace: meta.namespace,
    imports: [...new Set(imports)].sort(cmpCodeUnit),
    types,
    fields,
    symbols: cleanSymbols,
    topLevelRemainderHash,
    fallbackUsed: topInfo.fallback,
  };
}

/** Extract unique sorted import specifiers from any of the 6 supported languages. */
export function extractLangImports(rel, src) {
  const lang = symbolLangForPath(rel);
  if (!lang || typeof src !== 'string') return [];
  if (lang === 'go') return [...new Set(extractGoImports(src))].sort(cmpCodeUnit);
  if (lang === 'ts' || lang === 'ets') return extractTsSymbols(rel, src, lang).imports;
  return extractLangSymbols(rel, src).imports;
}

function groupSymbolsByQualifiedName(symbols) {
  const map = new Map();
  for (const s of symbols) {
    let list = map.get(s.qualifiedName);
    if (!list) { list = []; map.set(s.qualifiedName, list); }
    list.push(s.bodyHash);
  }
  const digestMap = new Map();
  for (const [k, hashes] of map.entries()) {
    digestMap.set(k, hashes.length === 1 ? hashes[0] : sha256String([...hashes].sort(cmpCodeUnit).join('|')));
  }
  return digestMap;
}

/**
 * Diff two revisions of a source file at `file#Symbol` granularity.
 * Fails closed (`topLevelChanged: true` / `fallback: true`) on parse issues or
 * unsupported extensions so callers never silently drop a real change.
 */
export function diffLangSymbols(rel, beforeText, afterText) {
  const lang = symbolLangForPath(rel);
  if (!lang) {
    return { supported: false, language: null, changed: [], added: [], deleted: [], anchors: [], topLevelChanged: true, fallback: true };
  }
  const before = extractLangSymbols(rel, beforeText ?? '');
  const after = extractLangSymbols(rel, afterText ?? '');
  const fallback = Boolean(before.fallbackUsed || after.fallbackUsed);
  const bMap = groupSymbolsByQualifiedName(before.symbols);
  const aMap = groupSymbolsByQualifiedName(after.symbols);

  const added = [];
  const deleted = [];
  const changed = [];
  const allKeys = new Set([...bMap.keys(), ...aMap.keys()]);
  for (const k of [...allKeys].sort(cmpCodeUnit)) {
    const inB = bMap.has(k);
    const inA = aMap.has(k);
    if (!inB && inA) added.push(k);
    else if (inB && !inA) deleted.push(k);
    else if (bMap.get(k) !== aMap.get(k)) changed.push(k);
  }
  const allTouched = [...new Set([...added, ...deleted, ...changed])].sort(cmpCodeUnit);
  const topLevelChanged = fallback || before.topLevelRemainderHash !== after.topLevelRemainderHash;
  return {
    supported: true,
    language: lang,
    changed,
    added,
    deleted,
    anchors: allTouched.map((sym) => `${rel}#${sym}`),
    touched: allTouched,
    topLevelChanged,
    fallback,
  };
}

/** Re-export comment stripper check helper used by tests. */
export { stripComments };
