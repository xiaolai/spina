/**
 * Deterministic source normalizers (JSON/CSS/XML/PO/JS/TS/code) for causal diffing.
 */

import { langForPath, stripComments } from '../kernel/lexer.mjs';
import { loadTs } from '../kernel/js-ast.mjs';
import { cmpCodeUnit, isPlainObject } from '../kernel/utils.mjs';

const JS_TS_EXT_RE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
const ETS_EXT_RE = /\.ets$/i;
const CSS_EXT_RE = /\.css$/i;
const XML_EXT_RE = /\.(?:xml|xaml|resw|axaml)$/i;
const PO_EXT_RE = /\.po$/i;
const JSON_EXT_RE = /\.(?:json|xcstrings)$/i;
const CODE_NORM_EXT_RE = /\.(?:swift|kt|kts|ets|cs|rs|go|c|cc|cpp|h|hpp|m|mm|java)$/i;

export function canonicalJsonString(val) {
  if (Array.isArray(val)) return `[${val.map(canonicalJsonString).join(',')}]`;
  if (isPlainObject(val)) {
    const keys = Object.keys(val).sort(cmpCodeUnit);
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonString(val[k])}`).join(',')}}`;
  }
  return JSON.stringify(val);
}

const FALLBACK_REGEX_PREV_KW = new Set(['return', 'throw', 'case', 'delete', 'void', 'typeof', 'yield', 'await', 'in', 'of', 'new', 'else', 'do']);
const FALLBACK_CTRL_KW = new Set(['if', 'for', 'while', 'with']);

/** String-preserving whitespace normalizer over comment-stripped source text. */
export function collapseWhitespacePreservingStrings(src, { lang = 'c' } = {}) {
  const tokens = [];
  const n = src.length;
  let i = 0;
  let prevSig = '';
  let prevWord = '';
  let lastWordBeforeParen = '';
  const parenStack = [];
  let afterCtrlParen = false;
  while (i < n) {
    const ch = src[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\v') {
      i++;
      continue;
    }
    // JS regex literal guard (prevents `/'/g` from corrupting the fallback tokenizer).
    if (lang === 'js' && ch === '/' && src[i + 1] !== '/' && src[i + 1] !== '*'
      && (prevSig === '' || '=(,[{:!&|?};+-*%^~<>'.includes(prevSig) || FALLBACK_REGEX_PREV_KW.has(prevWord) || afterCtrlParen)) {
      const start = i++;
      let inCls = false;
      while (i < n && src[i] !== '\n' && src[i] !== '\r') {
        if (src[i] === '\\' && i + 1 < n) { i += 2; continue; }
        const rc = src[i++];
        if (rc === '[') inCls = true;
        else if (rc === ']') inCls = false;
        else if (rc === '/' && !inCls) break;
      }
      while (i < n && /[a-z]/i.test(src[i])) i++;
      tokens.push(src.slice(start, i));
      prevSig = '/'; prevWord = ''; afterCtrlParen = false;
      continue;
    }
    // Rust raw strings `r#"..."#` / `br#"..."#`
    if (lang === 'rust' && (ch === 'r' || (ch === 'b' && src[i + 1] === 'r'))) {
      let j = ch === 'b' ? i + 2 : i + 1;
      let hashes = 0;
      while (j < n && src[j] === '#') { hashes++; j++; }
      if (src[j] === '"') {
        const close = '"' + '#'.repeat(hashes);
        const end = src.indexOf(close, j + 1);
        const sliceEnd = end === -1 ? n : end + close.length;
        tokens.push(src.slice(i, sliceEnd));
        i = sliceEnd;
        continue;
      }
    }
    // Swift raw strings `#"..."#`
    if (lang === 'swift' && ch === '#') {
      let j = i;
      while (j < n && src[j] === '#') j++;
      if (src[j] === '"') {
        const isMulti = src.startsWith('"""', j) && (src[j + 3] === '\n' || src[j + 3] === '\r');
        const openLen = isMulti ? 3 : 1;
        const close = '"'.repeat(openLen) + '#'.repeat(j - i);
        const end = src.indexOf(close, j + openLen);
        const sliceEnd = end === -1 ? n : end + close.length;
        tokens.push(src.slice(i, sliceEnd));
        i = sliceEnd;
        continue;
      }
    }
    // Swift/Kotlin triple-quoted strings
    if ((lang === 'swift' || lang === 'kotlin') && src.startsWith('"""', i)) {
      const end = src.indexOf('"""', i + 3);
      const sliceEnd = end === -1 ? n : end + 3;
      tokens.push(src.slice(i, sliceEnd));
      i = sliceEnd;
      continue;
    }
    // C# verbatim strings `@"..."`
    if (ch === '@' && src[i + 1] === '"') {
      const start = i;
      i += 2;
      while (i < n) {
        if (src[i] === '"' && src[i + 1] === '"') { i += 2; continue; }
        if (src[i++] === '"') break;
      }
      tokens.push(src.slice(start, i));
      continue;
    }
    // Quoted or backtick strings
    if (ch === '"' || ch === "'" || ch === '`') {
      const q = ch;
      const start = i++;
      while (i < n) {
        if (q !== '`' && src[i] === '\\' && i + 1 < n) { i += 2; continue; }
        if (q === '`' && lang === 'js' && src[i] === '\\' && i + 1 < n) { i += 2; continue; }
        if (src[i++] === q) break;
      }
      tokens.push(src.slice(start, i));
      continue;
    }
    // Identifier / number word
    if (/[A-Za-z0-9_$]/.test(ch)) {
      const start = i;
      while (i < n && /[A-Za-z0-9_$]/.test(src[i])) i++;
      const word = src.slice(start, i);
      tokens.push(word);
      prevWord = word;
      lastWordBeforeParen = word;
      prevSig = word[word.length - 1];
      afterCtrlParen = false;
      continue;
    }
    if (lang === 'js') {
      if (ch === '(') { parenStack.push(FALLBACK_CTRL_KW.has(lastWordBeforeParen)); lastWordBeforeParen = ''; afterCtrlParen = false; }
      else if (ch === ')') { afterCtrlParen = Boolean(parenStack.pop()); }
      else { lastWordBeforeParen = ''; afterCtrlParen = false; }
    }
    prevSig = ch; prevWord = '';
    tokens.push(ch);
    i++;
  }
  return tokens.join('\x1f');
}

/** State-machine CSS normalizer: strips comments & collapses whitespace; preserves BOM-safety and descendant combinators. */
export function normalizeCss(src) {
  const tokens = [];
  const n = src.length;
  let i = 0;
  let pendingSpace = false;
  const NO_SPACE_PUNCT = new Set(['{', '}', ';', ',', ':']);
  const isCssWs = (c) => /\s/.test(c) || c === '\uFEFF';
  while (i < n) {
    const ch = src[i];
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i++;
      i += 2;
      pendingSpace = true;
      continue;
    }
    if (isCssWs(ch)) {
      i++;
      pendingSpace = true;
      continue;
    }
    const prevTok = tokens.length > 0 ? tokens[tokens.length - 1] : '';
    const needSpace = pendingSpace && tokens.length > 0 && !NO_SPACE_PUNCT.has(prevTok) && prevTok !== '(';
    if (ch === '"' || ch === "'") {
      const q = ch;
      const start = i++;
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) { i += 2; continue; }
        if (src[i++] === q) break;
      }
      if (needSpace) tokens.push(' ');
      tokens.push(src.slice(start, i));
      pendingSpace = false;
      continue;
    }
    if (ch === '{' || ch === '}' || ch === ':' || ch === ';' || ch === ',' || ch === '(' || ch === ')') {
      if (ch === ';' && prevTok === ';') { i++; pendingSpace = false; continue; }
      if ((ch === '(' || ch === ':') && needSpace) tokens.push(' ');
      tokens.push(ch);
      pendingSpace = false;
      i++;
      continue;
    }
    const start = i;
    while (i < n && !isCssWs(src[i]) && !'{}:;,()"'.includes(src[i]) && src[i] !== "'" && !(src[i] === '/' && src[i + 1] === '*')) i++;
    const word = src.slice(start, i);
    if (needSpace) tokens.push(' ');
    tokens.push(word);
    pendingSpace = false;
  }
  return tokens.join('').trim();
}

/** State-machine XML/XAML/resw normalizer: strips comments & inter-tag whitespace, sorts attributes. */
export function normalizeXml(src) {
  const parts = [];
  const n = src.length;
  let i = 0;
  const parseAttrs = (raw) => {
    const attrs = [];
    let k = 0;
    while (k < raw.length) {
      while (k < raw.length && /\s/.test(raw[k])) k++;
      if (k >= raw.length) break;
      const nameStart = k;
      while (k < raw.length && !/[\s=/>]/.test(raw[k])) k++;
      const name = raw.slice(nameStart, k);
      while (k < raw.length && /\s/.test(raw[k])) k++;
      if (raw[k] !== '=') { if (name) attrs.push(name); continue; }
      k++;
      while (k < raw.length && /\s/.test(raw[k])) k++;
      let val = '';
      if (raw[k] === '"' || raw[k] === "'") {
        const q = raw[k++];
        const vStart = k;
        while (k < raw.length && raw[k] !== q) k++;
        val = raw.slice(vStart, k);
        if (k < raw.length) k++;
      } else {
        const vStart = k;
        while (k < raw.length && !/[\s>]/.test(raw[k])) k++;
        val = raw.slice(vStart, k);
      }
      attrs.push(`${name}=${JSON.stringify(val)}`);
    }
    return attrs.sort(cmpCodeUnit).join(' ');
  };
  while (i < n) {
    if (src.startsWith('<!--', i)) {
      const end = src.indexOf('-->', i + 4);
      i = end === -1 ? n : end + 3;
      continue;
    }
    if (src.startsWith('<![CDATA[', i)) {
      const end = src.indexOf(']]>', i + 9);
      const body = src.slice(i + 9, end === -1 ? n : end);
      parts.push(`CDATA:${JSON.stringify(body)}`);
      i = end === -1 ? n : end + 3;
      continue;
    }
    if (src.startsWith('<?', i)) {
      const end = src.indexOf('?>', i + 2);
      const body = src.slice(i + 2, end === -1 ? n : end).trim().replace(/\s+/g, ' ');
      parts.push(`PI:${body}`);
      i = end === -1 ? n : end + 2;
      continue;
    }
    if (src[i] === '<') {
      let j = i + 1;
      let quote = null;
      while (j < n) {
        const c = src[j];
        if (quote) { if (c === quote) quote = null; }
        else if (c === '"' || c === "'") quote = c;
        else if (c === '>') break;
        j++;
      }
      const inside = src.slice(i + 1, j).trim();
      i = j < n ? j + 1 : n;
      if (inside.startsWith('/')) {
        parts.push(`</${inside.slice(1).trim()}>`);
      } else {
        const selfClose = inside.endsWith('/');
        const body = selfClose ? inside.slice(0, -1).trim() : inside;
        const spIdx = body.search(/\s/);
        const tag = spIdx === -1 ? body : body.slice(0, spIdx);
        const attrStr = spIdx === -1 ? '' : parseAttrs(body.slice(spIdx + 1));
        parts.push(`<${tag}${attrStr ? ' ' + attrStr : ''}${selfClose ? '/' : ''}>`);
      }
      continue;
    }
    const nextLt = src.indexOf('<', i);
    const text = src.slice(i, nextLt === -1 ? n : nextLt);
    i = nextLt === -1 ? n : nextLt;
    if (text.trim() !== '') {
      parts.push(`T:${JSON.stringify(text)}`);
    }
  }
  return parts.join('\n');
}

/** State-machine gettext PO normalizer (ignores `#` comments and line-number refs). */
export function normalizePo(src) {
  const entries = [];
  let cur = {};
  let activeKey = null;
  const flush = () => {
    if (cur.msgid !== undefined || cur.msgstr !== undefined || cur['msgstr[0]'] !== undefined) {
      entries.push(canonicalJsonString(cur));
    }
    cur = {};
    activeKey = null;
  };
  const decodePoStr = (quoted) => {
    try { return JSON.parse(quoted); } catch { return quoted; }
  };
  for (const rawLine of src.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) { flush(); continue; }
    if (line.startsWith('#')) continue;
    if (line.startsWith('"')) {
      if (activeKey) cur[activeKey] = (cur[activeKey] ?? '') + decodePoStr(line);
      continue;
    }
    const sp = line.search(/\s/);
    if (sp === -1) continue;
    const kw = line.slice(0, sp);
    const rest = line.slice(sp).trim();
    if (kw === 'msgctxt' || kw === 'msgid' || kw === 'msgid_plural' || kw === 'msgstr' || kw.startsWith('msgstr[')) {
      activeKey = kw;
      cur[kw] = decodePoStr(rest);
    }
  }
  flush();
  return entries.sort(cmpCodeUnit).join('\n');
}

/**
 * Pure-JS TS 5.9.3 AST normalizer for JS/TS/TSX/JSX/MJS/CJS.
 * Drops comments, whitespace, formatting, type-only imports/exports/declarations/annotations,
 * and canonically sorts runtime import declarations while preserving statement execution order.
 * Returns `{ normalized, runtimeExports, fallbackUsed }`.
 */
export function normalizeJsTs(rel, src) {
  const ts = loadTs();
  const lower = rel.toLowerCase();
  const kind = lower.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : lower.endsWith('.jsx')
      ? ts.ScriptKind.JSX
      : /\.(?:[cm]?js)$/.test(lower)
        ? ts.ScriptKind.JS
        : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true, kind);
  if (sf.parseDiagnostics && sf.parseDiagnostics.length > 0) {
    // Fail closed via comment-stripped string-preserving normalizer when syntax cannot cleanly parse.
    return {
      normalized: collapseWhitespacePreservingStrings(stripComments(src, { lang: 'js' }), { lang: 'js' }),
      runtimeExports: new Set(),
      fallbackUsed: true,
    };
  }

  const runtimeExports = new Set();
  const hasModifier = (node, syntaxKind) => (
    ts.canHaveModifiers(node) && Boolean(ts.getModifiers(node)?.some((m) => m.kind === syntaxKind))
  );

  const normalizeImportDecl = (node) => {
    if (!ts.isStringLiteral(node.moduleSpecifier)) return null;
    const spec = node.moduleSpecifier.text;
    const clause = node.importClause;
    if (clause?.isTypeOnly) return null;
    if (!clause) return `import ${JSON.stringify(spec)}`;
    const parts = [];
    if (clause.name) parts.push(`default:${clause.name.text}`);
    if (clause.namedBindings) {
      if (ts.isNamespaceImport(clause.namedBindings)) {
        parts.push(`*:${clause.namedBindings.name.text}`);
      } else if (ts.isNamedImports(clause.namedBindings)) {
        const elems = [];
        for (const el of clause.namedBindings.elements) {
          if (el.isTypeOnly) continue;
          elems.push(el.propertyName ? `${el.propertyName.text}->${el.name.text}` : el.name.text);
        }
        if (elems.length === 0 && !clause.name) return null;
        if (elems.length > 0) parts.push(`{${elems.sort(cmpCodeUnit).join(',')}}`);
      }
    }
    if (parts.length === 0) return null;
    return `import ${parts.join(',')} from ${JSON.stringify(spec)}`;
  };

  const serializeNode = (node) => {
    if (!node) return '';
    if (ts.isExpressionWithTypeArguments(node)) {
      return `EXT(${serializeNode(node.expression)})`;
    }
    if (
      ts.isTypeAliasDeclaration(node)
      || ts.isInterfaceDeclaration(node)
      || ts.isTypeParameterDeclaration(node)
      || ts.isTypeNode(node)
      || hasModifier(node, ts.SyntaxKind.DeclareKeyword)
      || (ts.isHeritageClause(node) && node.token === ts.SyntaxKind.ImplementsKeyword)
    ) {
      return '';
    }
    if (ts.isImportDeclaration(node)) return normalizeImportDecl(node) ?? '';
    if (ts.isExportDeclaration(node)) {
      if (node.isTypeOnly) return '';
      if (node.exportClause && ts.isNamedExports(node.exportClause)) {
        const elems = [];
        for (const el of node.exportClause.elements) {
          if (el.isTypeOnly) continue;
          runtimeExports.add(el.name.text);
          elems.push(el.propertyName ? `${el.propertyName.text}->${el.name.text}` : el.name.text);
        }
        if (elems.length === 0) return '';
        const spec = node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)
          ? ` from ${JSON.stringify(node.moduleSpecifier.text)}`
          : '';
        return `export {${elems.sort(cmpCodeUnit).join(',')}}${spec}`;
      }
      if (node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
        return `export * from ${JSON.stringify(node.moduleSpecifier.text)}`;
      }
    }
    if (ts.isImportEqualsDeclaration(node) && node.isTypeOnly) return '';
    if (ts.isAsExpression(node) || ts.isSatisfiesExpression(node) || ts.isTypeAssertionExpression(node)) {
      return serializeNode(node.expression);
    }
    if (ts.isNonNullExpression(node)) {
      return serializeNode(node.expression);
    }
    if (ts.isExportAssignment(node)) {
      runtimeExports.add('default');
    } else if (hasModifier(node, ts.SyntaxKind.ExportKeyword)) {
      if (hasModifier(node, ts.SyntaxKind.DefaultKeyword)) runtimeExports.add('default');
      if (ts.isVariableStatement(node)) {
        const collectBindingNames = (nameNode) => {
          if (ts.isIdentifier(nameNode)) runtimeExports.add(nameNode.text);
          else if (ts.isObjectBindingPattern(nameNode) || ts.isArrayBindingPattern(nameNode)) {
            for (const el of nameNode.elements) {
              if (ts.isBindingElement(el)) collectBindingNames(el.name);
            }
          }
        };
        for (const d of node.declarationList.declarations) {
          collectBindingNames(d.name);
        }
      } else if (node.name && ts.isIdentifier(node.name)) {
        runtimeExports.add(node.name.text);
      }
    }
    if (ts.isIdentifier(node)) return `I(${node.text})`;
    if (ts.isPrivateIdentifier(node)) return `PI(${node.text})`;
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return `S(${JSON.stringify(node.text)})`;
    if (ts.isNumericLiteral(node)) return `N(${node.text})`;
    if (ts.isBigIntLiteral(node)) return `BI(${node.text})`;
    if (ts.isRegularExpressionLiteral(node)) return `RX(${node.text})`;
    if (ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) {
      return `T(${node.kind}:${JSON.stringify(node.text)})`;
    }
    if (ts.isJsxText(node)) {
      if (node.containsOnlyTriviaWhiteSpaces) return '';
      return `JT(${JSON.stringify(node.text)})`;
    }
    const children = [];
    const skipTypeChildren = (child) => {
      if (ts.isExpressionWithTypeArguments(child)) return true;
      if (ts.isTypeNode(child) || ts.isTypeParameterDeclaration(child)) return false;
      if (ts.isHeritageClause(child) && child.token === ts.SyntaxKind.ImplementsKeyword) return false;
      if (child.kind === ts.SyntaxKind.ExclamationToken && ts.isParameter(node)) return false;
      if (child.kind === ts.SyntaxKind.QuestionToken && (ts.isParameter(node) || ts.isPropertyDeclaration(node) || ts.isPropertySignature(node))) {
        return true;
      }
      return true;
    };
    const kids = node.getChildren(sf);
    if (kids.length === 0) {
      return `K(${node.kind}:${node.getText(sf)})`;
    }
    // Emit AST-semantic child list ignoring SyntaxList wrappers, type nodes, and trivia tokens.
    const emitSub = (ch) => {
      if (!ts.isExpressionWithTypeArguments(ch) && (ch.kind === ts.SyntaxKind.TypeReference || ts.isTypeNode(ch) || ts.isTypeParameterDeclaration(ch))) return;
      if (ch.kind === ts.SyntaxKind.SyntaxList) {
        for (const sub of ch.getChildren(sf)) emitSub(sub);
        return;
      }
      if (ch.kind === ts.SyntaxKind.ColonToken && (ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isFunctionLikeDeclaration(node) || ts.isPropertyDeclaration(node))) return;
      if (ch.kind === ts.SyntaxKind.LessThanToken && (ts.isCallExpression(node) || ts.isNewExpression(node)) && node.typeArguments?.length) return;
      if (ch.kind === ts.SyntaxKind.GreaterThanToken && (ts.isCallExpression(node) || ts.isNewExpression(node)) && node.typeArguments?.length) return;
      if (node.typeArguments && ch.pos >= node.typeArguments.pos && ch.end <= node.typeArguments.end) return;
      if (ts.isParameter(node) || ts.isVariableDeclaration(node) || ts.isPropertyDeclaration(node) || ts.isFunctionLikeDeclaration(node)) {
        if (node.type && ch.pos >= node.type.pos && ch.end <= node.type.end) return;
      }
      if (!skipTypeChildren(ch)) return;
      if (ch.kind === ts.SyntaxKind.SemicolonToken) return;
      const s = serializeNode(ch);
      if (s) children.push(s);
    };
    for (const k of kids) emitSub(k);
    if (children.length === 0) return '';
    return `${node.kind}[${children.join(',')}]`;
  };

  const imports = [];
  const body = [];
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st)) {
      const imp = normalizeImportDecl(st);
      if (imp) imports.push(imp);
      continue;
    }
    const s = serializeNode(st);
    if (s) body.push(s);
  }
  imports.sort(cmpCodeUnit);
  return {
    normalized: [...imports, '---', ...body].join('\n'),
    runtimeExports,
    fallbackUsed: false,
  };
}

/** Normalize a file based on its extension using Stage 3 state-machine/AST normalizers. */
export function normalizeSourceForDiff(rel, raw) {
  if (raw === null || raw === undefined) return { tier: 'absent', normalized: null, runtimeExports: new Set(), jsonObj: null };
  if (JS_TS_EXT_RE.test(rel)) {
    const res = normalizeJsTs(rel, raw);
    return { tier: res.fallbackUsed ? 'lexer_fallback' : 'ts_ast', ...res, jsonObj: null };
  }
  if (CSS_EXT_RE.test(rel)) {
    return { tier: 'css_tok', normalized: normalizeCss(raw), runtimeExports: new Set(), jsonObj: null };
  }
  if (XML_EXT_RE.test(rel)) {
    return { tier: 'xml_tok', normalized: normalizeXml(raw), runtimeExports: new Set(), jsonObj: null };
  }
  if (PO_EXT_RE.test(rel)) {
    return { tier: 'po_struct', normalized: normalizePo(raw), runtimeExports: new Set(), jsonObj: null };
  }
  if (JSON_EXT_RE.test(rel)) {
    try {
      const obj = JSON.parse(raw);
      return { tier: 'json_struct', normalized: canonicalJsonString(obj), runtimeExports: new Set(), jsonObj: obj };
    } catch {
      return { tier: 'raw_fail_closed', normalized: raw, runtimeExports: new Set(), jsonObj: null };
    }
  }
  if (CODE_NORM_EXT_RE.test(rel) || ETS_EXT_RE.test(rel)) {
    const lang = langForPath(rel);
    return {
      tier: 'lexer_norm',
      normalized: collapseWhitespacePreservingStrings(stripComments(raw, { lang }), { lang }),
      runtimeExports: new Set(),
      jsonObj: null,
    };
  }
  return { tier: 'raw_fail_closed', normalized: raw, runtimeExports: new Set(), jsonObj: null };
}

