/**
 * 4-Stage Deterministic UI/UX Change Classifier (RFC §4.2).
 *
 * Stage 1: Ownership Graph Lookup (fail closed on ERR_UNMAPPED_SURFACE_FILE)
 * Stage 2: Deterministic Non-UI Path Classification (auto-exempt test/gen/docs/journal/lockfile)
 * Stage 3: Language-Aware State-Machine Normalization (TS 5.9.3 AST, CSS/XML/PO/JSON, lexer.mjs)
 *          — ZERO regex semantic AST parsing!
 * Stage 4: Taxonomy & Fail-Closed Obligation Emission (behavior_unproven => tracked UI change)
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_PLATFORMS,
  DEFAULT_PATHS,
  TUI_EXEMPT_TOKEN_GROUPS,
  contractsDirRel,
  isUnderContractsDir,
  resolvePaths,
} from '../kernel/constants.mjs';
import { gitCatFileBatch, resolveCommit } from '../kernel/git.mjs';
import { cmpCodeUnit } from '../kernel/hash.mjs';
import { loadTs } from '../kernel/js-ast.mjs';
import { diffLangSymbols, symbolLangForPath } from './lang-symbols.mjs';
import { langForPath, stripComments } from '../kernel/lexer.mjs';
import { cleanGitEnv } from '../kernel/lifecycle.mjs';
import {
  buildOwnershipGraph,
  getPlatformModality,
  isExternalLockfile,
  isGeneratedManagedPath,
  isTestOnlyPath,
  parseFileSymbolRef,
  tokenOwnedByGroup,
} from './ownership.mjs';
import { isPixelOnlyTuiExempt } from './ui-bookkeeping.mjs';
import { isPlainObject } from '../kernel/utils.mjs';

const JS_TS_EXT_RE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
const ETS_EXT_RE = /\.ets$/i;
const CSS_EXT_RE = /\.css$/i;
const XML_EXT_RE = /\.(?:xml|xaml|resw|axaml)$/i;
const PO_EXT_RE = /\.po$/i;
const JSON_EXT_RE = /\.(?:json|xcstrings)$/i;
const CODE_NORM_EXT_RE = /\.(?:swift|kt|kts|ets|cs|rs|go|c|cc|cpp|h|hpp|m|mm|java)$/i;
const TUI_EXEMPT_SET = new Set(TUI_EXEMPT_TOKEN_GROUPS);

function normPosix(rel) {
  return path.posix.normalize(String(rel).replace(/\\/g, '/')).replace(/\/+$/, '');
}

/** Batch-read regular-file blobs from `ref` via 1 `git ls-tree` + 1 `git cat-file --batch` (fail-closed on errors). */
function batchReadGitBlobs(repoRoot, ref, relPaths, env) {
  const result = new Map();
  const unique = [...new Set(relPaths.filter(Boolean))];
  if (unique.length === 0) return { ok: true, blobs: result, error: null };
  const specsToRead = [];
  const specToRel = new Map();
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'ls-tree', '-z', ref, '--', ...unique], {
      env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
    for (const rec of out.split('\0')) {
      if (!rec) continue;
      const tabIdx = rec.indexOf('\t');
      if (tabIdx === -1) continue;
      const [mode, type] = rec.slice(0, tabIdx).split(/\s+/);
      const rel = normPosix(rec.slice(tabIdx + 1));
      if (type !== 'blob' || (mode !== '100644' && mode !== '100755')) {
        result.set(rel, { exists: true, text: null, nonRegular: true });
        continue;
      }
      const spec = `${ref}:./${rel}`;
      specsToRead.push(spec);
      specToRel.set(spec, rel);
    }
    if (specsToRead.length > 0) {
      const batch = gitCatFileBatch(repoRoot, specsToRead, { env });
      for (const [spec, entry] of batch.entries()) {
        const rel = specToRel.get(spec);
        if (!rel) continue;
        if (!entry || !entry.exists || entry.type !== 'blob') {
          return { ok: false, blobs: result, error: `git blob missing or unreadable for "${spec}"` };
        }
        result.set(rel, { exists: true, text: entry.text });
      }
      if (batch.size !== specsToRead.length) {
        return { ok: false, blobs: result, error: `git cat-file --batch returned ${batch.size}/${specsToRead.length} objects at ${String(ref).slice(0, 12)}` };
      }
    }
    return { ok: true, blobs: result, error: null };
  } catch (err) {
    return { ok: false, blobs: result, error: `git blob batch read failed at ${String(ref).slice(0, 12)}: ${err.message}` };
  }
}

function readWorkingTreeFile(repoRoot, rel, ctx = null) {
  const abs = path.join(repoRoot, rel);
  try {
    const st = fs.lstatSync(abs);
    if (!st.isFile()) return { exists: false, text: null };
    return { exists: true, text: ctx ? ctx.readText(abs) : fs.readFileSync(abs, 'utf8') };
  } catch {
    return { exists: false, text: null };
  }
}

/** Collect diff entries `{ status, path }` via `git diff --no-renames --name-status -z`. */
function collectGitDiffEntries(repoRoot, baseSha, headSha, includeWorkingTree, env) {
  const raw = execFileSync(
    'git',
    ['-C', repoRoot, '-c', 'diff.relative=false', 'diff', '--no-relative', '--no-renames', '--name-status', '-z', baseSha, headSha, '--', '.'],
    { env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  let gitPrefix = '';
  try {
    gitPrefix = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--show-prefix'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).replace(/\r?\n$/, '');
  } catch {}
  const strip = (p) => {
    if (!gitPrefix) return p;
    return p.startsWith(gitPrefix) ? p.slice(gitPrefix.length) : null;
  };
  const map = new Map();
  const parts = raw.split('\0');
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const st = parts[i];
    const rel = strip(parts[i + 1]);
    if (!st || !rel) continue;
    map.set(normPosix(rel), st[0]);
  }
  if (includeWorkingTree) {
    const stRaw = execFileSync(
      'git',
      ['-C', repoRoot, 'status', '--porcelain=v1', '-z', '--untracked-files=all', '--', '.'],
      { env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] },
    );
    const sp = stRaw.split('\0');
    for (let i = 0; i < sp.length; i++) {
      const ent = sp[i];
      if (!ent || ent.length < 4) continue;
      const code = ent.slice(0, 2);
      const x = code[0];
      const y = code[1];
      const newRel = strip(ent.slice(3));
      if (x === 'R' || x === 'C' || y === 'R' || y === 'C') {
        const oldRel = i + 1 < sp.length ? strip(sp[++i]) : null;
        if (oldRel && (x === 'R' || y === 'R')) {
          const oldNorm = normPosix(oldRel);
          if (map.get(oldNorm) === 'A') map.delete(oldNorm);
          else map.set(oldNorm, 'D');
        }
        if (newRel) map.set(normPosix(newRel), 'A');
        continue;
      }
      if (!newRel) continue;
      const nr = normPosix(newRel);
      const existsNow = fs.existsSync(path.join(repoRoot, nr));
      if (x === 'D' || y === 'D' || !existsNow) {
        if (x === 'A' && y === 'D' && !map.has(nr)) {
          // Staged addition deleted from disk before commit: absent in both base and working tree.
          continue;
        }
        if (map.get(nr) === 'A') map.delete(nr);
        else map.set(nr, 'D');
      } else if (code === '??' || x === 'A' || y === 'A') {
        map.set(nr, 'A');
      } else if (!map.has(nr)) {
        map.set(nr, 'M');
      }
    }
  }
  return [...map.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0])).map(([p, status]) => ({ path: p, status }));
}

// ---------------------------------------------------------------------------
// Stage 3 Language-Aware State-Machine Normalizers (zero regex AST parsing)
// ---------------------------------------------------------------------------

/** Canonical sorted-key JSON serializer. */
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

function flattenLeafKeysForDiff(obj, prefix, target) {
  if (isPlainObject(obj)) {
    const keys = Object.keys(obj).sort(cmpCodeUnit);
    if (keys.length === 0) { if (prefix) target.push(prefix); return; }
    for (const k of keys) {
      const next = prefix ? `${prefix}.${k}` : k;
      flattenLeafKeysForDiff(obj[k], next, target);
    }
    return;
  }
  if (prefix) target.push(prefix);
}

function diffJsonLeafPaths(a, b, prefix = '', out = { added: [], deleted: [], changed: [] }) {
  if (a === b) return out;
  if (isPlainObject(a) && isPlainObject(b)) {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const k of [...keys].sort(cmpCodeUnit)) {
      const next = prefix ? `${prefix}.${k}` : k;
      if (!Object.hasOwn(a, k)) flattenLeafKeysForDiff(b[k], next, out.added);
      else if (!Object.hasOwn(b, k)) flattenLeafKeysForDiff(a[k], next, out.deleted);
      else diffJsonLeafPaths(a[k], b[k], next, out);
    }
    return out;
  }
  if (canonicalJsonString(a) !== canonicalJsonString(b)) {
    out.changed.push(prefix || '$');
  }
  return out;
}

function extractRouteIdSet(doc) {
  const ids = new Set();
  const list = Array.isArray(doc) ? doc : (isPlainObject(doc) && Array.isArray(doc.routes) ? doc.routes : null);
  if (list) {
    for (const r of list) {
      if (typeof r === 'string' && r.trim()) ids.add(r.trim());
      else if (isPlainObject(r) && typeof r.id === 'string' && r.id.trim()) ids.add(r.id.trim());
      else if (isPlainObject(r) && typeof r.name === 'string' && r.name.trim()) ids.add(r.name.trim());
    }
    return ids;
  }
  if (isPlainObject(doc)) {
    for (const k of Object.keys(doc)) {
      if (!k.startsWith('$') && k !== 'schema' && k !== 'schema_version' && k !== 'version') ids.add(k);
    }
  }
  return ids;
}

function extractTokenGroupFromKey(keyPath) {
  const first = String(keyPath).split('.')[0] ?? '';
  return first.toLowerCase();
}

function platformForPath(rel, config) {
  const p = resolvePaths(config);
  const hits = new Set();
  if (rel.startsWith(`${p.apple}/`)) {
    const segs = rel.slice(p.apple.length + 1).split('/').slice(0, -1).map((s) => s.toLowerCase());
    if (segs.includes('ios') && !segs.includes('macos')) hits.add('ios');
    else if (segs.includes('macos') && !segs.includes('ios')) hits.add('macos');
    else {
      for (const pl of ['macos', 'ios']) if (config.platforms.includes(pl)) hits.add(pl);
    }
    return [...hits];
  }
  for (const pl of ['android', 'harmony', 'windows', 'linux', 'web', 'tui']) {
    if (rel.startsWith(`${p[pl]}/`)) {
      hits.add(pl);
      return [...hits];
    }
  }
  if (p.apple === DEFAULT_PATHS.apple) {
    if (rel.startsWith('macos/')) return ['macos'];
    if (rel.startsWith('ios/')) return ['ios'];
  }
  return [...hits];
}

function inferTaxonomyForFile(rel, jsonDiff) {
  const tax = new Set();
  if (/^contracts\/tokens/.test(rel) || CSS_EXT_RE.test(rel) || /theme|token|color|style/i.test(path.posix.basename(rel))) {
    tax.add('visual_tokens');
  }
  if (/^contracts\/i18n\//.test(rel) || PO_EXT_RE.test(rel) || /(?:strings\.xml|Resources\.resw|Localizable\.xcstrings)$/i.test(rel)) {
    tax.add('copy_a11y_input');
  }
  if (/^contracts\/routes\.json$/.test(rel) || /^contracts\/adaptive/.test(rel) || /^contracts\/ui-spec\//.test(rel)) {
    tax.add('structure_layout');
  }
  if (tax.size === 0) {
    if (XML_EXT_RE.test(rel)) tax.add('structure_layout');
    else if (JS_TS_EXT_RE.test(rel) || CODE_NORM_EXT_RE.test(rel)) tax.add('flow_interaction');
    else tax.add('structure_layout');
  }
  if (jsonDiff && /^contracts\/tokens/.test(rel)) tax.add('visual_tokens');
  return [...tax].sort(cmpCodeUnit);
}

/** Read capability manifest file mappings directly from `baseSha` so deleted files keep original owners even if manifest entry was removed in the same diff. */
function loadBaseDirectFileCaps(repoRoot, baseSha, capDirRel, env) {
  const map = new Map();
  let out;
  try {
    out = execFileSync('git', ['-C', repoRoot, 'ls-tree', '-r', '-z', '--name-only', baseSha, '--', capDirRel], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    return { ok: false, map, error: `git ls-tree failed for ${capDirRel} at ${String(baseSha).slice(0, 12)}: ${err.message}` };
  }
  const capPaths = out.split('\0').filter((s) => s.endsWith('.json'));
  const blobRes = batchReadGitBlobs(repoRoot, baseSha, capPaths, env);
  if (!blobRes.ok) return { ok: false, map, error: blobRes.error };
  for (const rel of capPaths) {
    const blob = blobRes.blobs.get(normPosix(rel));
    if (!blob?.exists || !blob.text) continue;
    try {
      const doc = JSON.parse(blob.text);
      if (!isPlainObject(doc) || typeof doc.id !== 'string' || !isPlainObject(doc.files)) continue;
      for (const flist of Object.values(doc.files)) {
        if (!Array.isArray(flist)) continue;
        for (const f of flist) {
          const parsed = parseFileSymbolRef(f);
          if (!parsed) continue;
          if (!map.has(parsed.file)) map.set(parsed.file, new Set());
          map.get(parsed.file).add(doc.id);
        }
      }
    } catch (err) {
      return { ok: false, map, error: `Invalid base capability manifest ${rel}: ${err.message}` };
    }
  }
  return { ok: true, map, error: null };
}

/**
 * Narrow capability attribution to exact `file#Symbol` owners when a modified
 * source file isolates changes to symbol-anchored declarations. Always fails
 * closed to all file owners on top-level/import edits, parse fallback,
 * additions/deletions, or unmatched symbol changes.
 */
function resolveSymbolAttribution(rel, status, disp, beforeText, afterText, graph) {
  const fileCapIds = disp?.capabilities?.length ? disp.capabilities : [];
  if (!symbolLangForPath(rel)) {
    return { capIds: fileCapIds, changedSymbols: [], symbolAnchors: [], anchorsByCap: null, mode: null };
  }
  const symDiff = diffLangSymbols(rel, beforeText, afterText);
  const touched = symDiff.touched ?? [];
  const anchors = symDiff.anchors ?? [];
  const symMap = graph.direct_file_symbol_caps?.get(rel);
  if (!symMap || symMap.size === 0 || fileCapIds.length === 0) {
    return { capIds: fileCapIds, changedSymbols: touched, symbolAnchors: anchors, anchorsByCap: null, mode: null };
  }
  if (status === 'A' || status === 'D' || !symDiff.supported || symDiff.fallback || symDiff.topLevelChanged || touched.length === 0) {
    return { capIds: fileCapIds, changedSymbols: touched, symbolAnchors: anchors, anchorsByCap: null, mode: 'fallback_file_level' };
  }
  const wholeCaps = graph.direct_file_whole_caps?.get(rel) ?? new Set();
  const matchedCaps = new Set(wholeCaps);
  const anchorsByCap = new Map();
  const addCapAnchor = (cid, sym) => {
    let set = anchorsByCap.get(cid);
    if (!set) { set = new Set(); anchorsByCap.set(cid, set); }
    set.add(`${rel}#${sym}`);
  };
  for (const cid of wholeCaps) {
    for (const sym of touched) addCapAnchor(cid, sym);
  }
  for (const sym of touched) {
    let matchedThis = wholeCaps.size > 0;
    for (const [anchor, ownerSet] of symMap.entries()) {
      // Exact match, child of anchored container, or parent container state change affecting anchored child.
      if (sym === anchor || sym.startsWith(`${anchor}.`) || anchor.startsWith(`${sym}.`)) {
        for (const cid of ownerSet) {
          matchedCaps.add(cid);
          addCapAnchor(cid, sym);
        }
        matchedThis = true;
      }
    }
    if (!matchedThis) {
      return { capIds: fileCapIds, changedSymbols: touched, symbolAnchors: anchors, anchorsByCap: null, mode: 'fallback_unmatched_symbol' };
    }
  }
  if (matchedCaps.size === 0) {
    return { capIds: fileCapIds, changedSymbols: touched, symbolAnchors: anchors, anchorsByCap: null, mode: 'fallback_file_level' };
  }
  return {
    capIds: [...matchedCaps].sort(cmpCodeUnit),
    changedSymbols: touched,
    symbolAnchors: anchors,
    anchorsByCap,
    mode: 'exact_symbol',
  };
}

/**
 * Execute the full 4-stage `spina classify` pipeline over `base..head` (+ optional working tree).
 */
export function runClassify(repoRoot, config, { base, head = 'HEAD', includeWorkingTree = false, ownershipGraph = null, inventory = null, ctx = null } = {}) {
  const env = cleanGitEnv();
  const baseRes = resolveCommit(repoRoot, base, '--base', env);
  if (!baseRes.ok) return { ok: false, errors: [baseRes.error], files: [], obligations: [], diff_facts: null };
  const headRes = resolveCommit(repoRoot, head, '--head', env);
  if (!headRes.ok) return { ok: false, errors: [headRes.error], files: [], obligations: [], diff_facts: null };

  const graph = ownershipGraph ?? buildOwnershipGraph(repoRoot, config, { mode: 'dev', inventory, ctx });
  const cDir = contractsDirRel(config);
  const escapedCDir = cDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const tokensRelRe = new RegExp(`^${escapedCDir}/tokens`);
  const journalDir = normPosix(config?.journal?.dir ?? '.spina/journal');
  const journalCacheDir = normPosix(config?.journal?.cache_dir ?? '.spina/cache');
  const routesRel = normPosix(config?.ownership?.routes_file ?? `${cDir}/routes.json`);
  const capDirRel = normPosix(config?.ownership?.capabilities_dir ?? `${cDir}/capabilities`);

  let entries;
  try {
    entries = collectGitDiffEntries(repoRoot, baseRes.sha, headRes.sha, includeWorkingTree, env);
  } catch (err) {
    return { ok: false, errors: [`git diff failed: ${err.message}`], files: [], obligations: [], diff_facts: null };
  }
  const baseCapRes = entries.some((e) => e.status === 'D')
    ? loadBaseDirectFileCaps(repoRoot, baseRes.sha, capDirRel, env)
    : { ok: true, map: new Map(), error: null };
  if (!baseCapRes.ok) {
    return { ok: false, errors: [baseCapRes.error], files: [], obligations: [], diff_facts: null };
  }
  const baseDirectCaps = baseCapRes.map;
  // Filter to Stage-3 candidates before batching so huge exempt assets never blow the batch buffer.
  const isStage3Candidate = (rel, status) => {
    if (rel === journalDir || rel.startsWith(`${journalDir}/`) || rel === journalCacheDir || rel.startsWith(`${journalCacheDir}/`)) return false;
    if (rel.toLowerCase().endsWith('.md')) return false;
    if (isExternalLockfile(rel) || isGeneratedManagedPath(rel, config)) return false;
    const rawDisp = graph.file_dispositions.get(rel);
    if (isTestOnlyPath(rel) && (!rawDisp || rawDisp.disposition === 'test_only')) return false;
    if (rawDisp?.disposition === 'explicit_infra') return false;
    const inSurface = graph.surface_roots.some((r) => rel === r || rel.startsWith(`${r}/`));
    if (status !== 'D' && inSurface && (!rawDisp || rawDisp.disposition === 'unmapped')) return false;
    return inSurface || isUnderContractsDir(rel, config);
  };
  const stage3Entries = entries.filter((e) => isStage3Candidate(e.path, e.status));
  const baseBatchRes = batchReadGitBlobs(repoRoot, baseRes.sha, stage3Entries.filter((e) => e.status !== 'A').map((e) => e.path), env);
  if (!baseBatchRes.ok) {
    return { ok: false, errors: [baseBatchRes.error], files: [], obligations: [], diff_facts: null };
  }
  const headBatchRes = includeWorkingTree
    ? { ok: true, blobs: new Map(), error: null }
    : batchReadGitBlobs(repoRoot, headRes.sha, stage3Entries.filter((e) => e.status !== 'D').map((e) => e.path), env);
  if (!headBatchRes.ok) {
    return { ok: false, errors: [headBatchRes.error], files: [], obligations: [], diff_facts: null };
  }
  const baseBlobCache = baseBatchRes.blobs;
  const headBlobCache = headBatchRes.blobs;

  const errors = [];
  for (const ge of graph.errors ?? []) {
    if (!ge.startsWith('ERR_UNMAPPED_SURFACE_FILE:')) errors.push(ge);
  }
  const fileResults = [];
  const changedPlatforms = new Set();
  const touchedCaps = new Map(); // capId -> { taxonomy: Set, platforms: Set, files: Set, changedTokenGroups: Set, behaviorUnproven: boolean }
  const diffFacts = {
    added_files: 0,
    deleted_files: 0,
    added_routes: 0,
    deleted_routes: 0,
    added_i18n_keys: 0,
    deleted_i18n_keys: 0,
    added_exports: 0,
    deleted_exports: 0,
    deleted_capabilities: 0,
    changed_files: [],
    changed_token_groups: [],
  };
  const changedTokenGroupsSet = new Set();

  const recordCapTouch = (capId, taxList, plats, fileRel, behaviorUnproven, tokenGroups = [], symbolAnchors = []) => {
    if (!touchedCaps.has(capId)) {
      touchedCaps.set(capId, {
        taxonomy: new Set(),
        origin_platforms: new Set(),
        files: new Set(),
        symbol_anchors: new Set(),
        changed_token_groups: new Set(),
        behavior_unproven: false,
      });
    }
    const rec = touchedCaps.get(capId);
    for (const t of taxList) rec.taxonomy.add(t);
    for (const pl of plats) rec.origin_platforms.add(pl);
    rec.files.add(fileRel);
    for (const a of symbolAnchors) rec.symbol_anchors.add(a);
    for (const g of tokenGroups) rec.changed_token_groups.add(g);
    if (behaviorUnproven) rec.behavior_unproven = true;
  };

  for (const { path: rel, status } of entries) {
    // Stage 2 fast-path for journal/cache/docs/lockfiles/managed/test files (never fail unmapped on these!).
    if (rel === journalDir || rel.startsWith(`${journalDir}/`) || rel === journalCacheDir || rel.startsWith(`${journalCacheDir}/`)) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'journal_event', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }
    if (rel.toLowerCase().endsWith('.md')) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'docs_md', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }
    if (isExternalLockfile(rel)) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'external_lockfile', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }
    if (isGeneratedManagedPath(rel, config)) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'generated_managed', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }

    // Stage 1: Ownership Graph lookup (fall back to current OR base manifest direct_file_caps for deleted files!).
    const rawDisp = graph.file_dispositions.get(rel);
    const fallbackCapSet = status === 'D'
      ? (graph.direct_file_caps?.get(rel) ?? baseDirectCaps.get(rel) ?? null)
      : null;
    const deletedCaps = fallbackCapSet ? [...fallbackCapSet].sort(cmpCodeUnit) : null;
    const disp = rawDisp ?? (deletedCaps ? { disposition: 'capability_mapped', capabilities: deletedCaps, platforms: platformForPath(rel, config) } : undefined);
    const inSurface = graph.surface_roots.some((r) => rel === r || rel.startsWith(`${r}/`));
    if (isTestOnlyPath(rel) && (!disp || disp.disposition === 'test_only')) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'test_only', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }
    if (status !== 'D' && inSurface && (!disp || disp.disposition === 'unmapped')) {
      errors.push(`ERR_UNMAPPED_SURFACE_FILE: changed surface file "${rel}" has no declared owner`);
      fileResults.push({ path: rel, status, stage: 'stage1_ownership', reason: 'unmapped_surface_file', classification: 'UNMAPPED', capabilities: [] });
      continue;
    }
    if (disp && disp.disposition === 'explicit_infra') {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: disp.auto_reason ?? 'explicit_infra', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }
    if (!inSurface && !isUnderContractsDir(rel, config)) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'outside_surface_roots', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }

    // Stage 3: Language-aware state-machine normalization.
    const beforeBlob = status === 'A' ? { exists: false, text: null } : (baseBlobCache.get(rel) ?? { exists: false, text: null });
    const afterBlob = status === 'D'
      ? { exists: false, text: null }
      : includeWorkingTree
        ? readWorkingTreeFile(repoRoot, rel, ctx)
        : (headBlobCache.get(rel) ?? { exists: false, text: null });

    const beforeNorm = normalizeSourceForDiff(rel, beforeBlob.text);
    const afterNorm = normalizeSourceForDiff(rel, afterBlob.text);

    if (status !== 'A' && status !== 'D' && beforeNorm.normalized === afterNorm.normalized) {
      fileResults.push({
        path: rel,
        status,
        stage: 'stage3_normalized',
        normalizer: afterNorm.tier,
        classification: 'NOISE_FORMATTING_OR_COMMENTS',
        capabilities: disp?.capabilities ?? [],
      });
      continue;
    }

    // Track structural diff facts for INV_NO_FAKE_WAIVER.
    if (status === 'A') diffFacts.added_files++;
    if (status === 'D') diffFacts.deleted_files++;
    diffFacts.changed_files.push(rel);
    if (rel.startsWith(`${capDirRel}/`) && status === 'D') diffFacts.deleted_capabilities++;

    if (JS_TS_EXT_RE.test(rel)) {
      for (const ex of afterNorm.runtimeExports) {
        if (!beforeNorm.runtimeExports.has(ex)) diffFacts.added_exports++;
      }
      for (const ex of beforeNorm.runtimeExports) {
        if (!afterNorm.runtimeExports.has(ex)) diffFacts.deleted_exports++;
      }
    }

    let jsonDiff = null;
    const tokenGroups = [];
    if (JSON_EXT_RE.test(rel) && (beforeNorm.jsonObj !== null || afterNorm.jsonObj !== null)) {
      jsonDiff = diffJsonLeafPaths(beforeNorm.jsonObj ?? {}, afterNorm.jsonObj ?? {});
      if (rel === routesRel || /^contracts\/(?:faber\.)?routes[^/]*\.json$/.test(rel)) {
        const beforeRoutes = extractRouteIdSet(beforeNorm.jsonObj ?? {});
        const afterRoutes = extractRouteIdSet(afterNorm.jsonObj ?? {});
        for (const id of afterRoutes) if (!beforeRoutes.has(id)) diffFacts.added_routes++;
        for (const id of beforeRoutes) if (!afterRoutes.has(id)) diffFacts.deleted_routes++;
      }
      if (rel.startsWith(`${cDir}/i18n/`)) {
        diffFacts.added_i18n_keys += jsonDiff.added.length;
        diffFacts.deleted_i18n_keys += jsonDiff.deleted.length;
      }
      if (tokensRelRe.test(rel)) {
        for (const pth of [...jsonDiff.added, ...jsonDiff.deleted, ...jsonDiff.changed]) {
          const g = extractTokenGroupFromKey(pth);
          if (g && !g.startsWith('$')) {
            tokenGroups.push(g);
            changedTokenGroupsSet.add(g);
          }
        }
      }
    }

    // Stage 4: Taxonomy, `file#Symbol` causal diff attribution & fail-closed obligation emission.
    const plats = disp?.platforms?.length ? disp.platforms : platformForPath(rel, config);
    const taxonomy = inferTaxonomyForFile(rel, jsonDiff);
    const behaviorUnproven = !JSON_EXT_RE.test(rel) && !CSS_EXT_RE.test(rel) && !PO_EXT_RE.test(rel);
    const symAttr = resolveSymbolAttribution(rel, status, disp, beforeBlob.text, afterBlob.text, graph);
    let capIds = symAttr.capIds;

    // Shared contracts (tokens/i18n/routes) map to capabilities claiming them (or DESIGN_SYSTEM).
    if (capIds.length === 0 && isUnderContractsDir(rel, config)) {
      if (rel === routesRel) {
        capIds = [...graph.capabilities.values()].filter((c) => c.routes.length > 0).map((c) => c.id);
      } else if (rel.startsWith(`${cDir}/i18n/`)) {
        const changedKeys = jsonDiff ? [...jsonDiff.added, ...jsonDiff.deleted, ...jsonDiff.changed] : [];
        capIds = [...graph.capabilities.values()]
          .filter((c) => changedKeys.some((k) => c.i18n_prefixes.some((pf) => k === pf || k.startsWith(pf))))
          .map((c) => c.id);
      } else if (tokensRelRe.test(rel)) {
        const changedKeys = jsonDiff ? [...jsonDiff.added, ...jsonDiff.deleted, ...jsonDiff.changed] : [];
        capIds = [...graph.capabilities.values()]
          .filter((c) => changedKeys.some((k) => c.token_groups.some((g) => tokenOwnedByGroup(k, g))))
          .map((c) => c.id);
        if (capIds.length === 0) capIds = ['DESIGN_SYSTEM'];
      }
      if (capIds.length === 0 && graph.capabilities.size > 0) capIds = ['DESIGN_SYSTEM'];
    }
    if (capIds.length === 0 && !isUnderContractsDir(rel, config)) capIds = ['DESIGN_SYSTEM'];
    capIds = [...new Set(capIds)].sort(cmpCodeUnit);

    const emittedPlats = new Set();
    for (const cid of capIds) {
      const capAnchors = symAttr.anchorsByCap?.get(cid)
        ? [...symAttr.anchorsByCap.get(cid)].sort(cmpCodeUnit)
        : symAttr.symbolAnchors;
      let capPlats = plats;
      if (symAttr.mode === 'exact_symbol') {
        const cap = graph.capabilities.get(cid);
        const fps = cap?.file_platform_symbols && Object.hasOwn(cap.file_platform_symbols, rel)
          ? cap.file_platform_symbols[rel]
          : null;
        if (fps && typeof fps === 'object') {
          const ownPlats = new Set();
          if (Object.hasOwn(fps, '*') && Array.isArray(fps['*'])) {
            for (const pl of fps['*']) ownPlats.add(pl);
          }
          const touchedSyms = capAnchors
            .map((a) => (a.startsWith(`${rel}#`) ? a.slice(rel.length + 1) : null))
            .filter(Boolean);
          for (const [sym, pList] of Object.entries(fps)) {
            if (sym === '*' || !Array.isArray(pList)) continue;
            if (touchedSyms.some((ts) => ts === sym || ts.startsWith(`${sym}.`) || sym.startsWith(`${ts}.`))) {
              for (const pl of pList) ownPlats.add(pl);
            }
          }
          if (ownPlats.size > 0) capPlats = [...ownPlats].sort(cmpCodeUnit);
        } else if (cap && isPlainObject(cap.files)) {
          const ownPlats = Object.entries(cap.files)
            .filter(([, flist]) => Array.isArray(flist) && flist.includes(rel))
            .map(([pl]) => pl);
          if (ownPlats.length > 0) capPlats = ownPlats;
        }
      }
      for (const pl of capPlats) emittedPlats.add(pl);
      recordCapTouch(cid, taxonomy, capPlats, rel, behaviorUnproven, tokenGroups, capAnchors);
    }
    const effectiveFilePlats = symAttr.mode === 'exact_symbol' && emittedPlats.size > 0
      ? [...emittedPlats].sort(cmpCodeUnit)
      : plats;
    for (const pl of effectiveFilePlats) changedPlatforms.add(pl);

    fileResults.push({
      path: rel,
      status,
      stage: 'stage4_ui_change',
      normalizer: afterNorm.tier,
      classification: 'UI_CHANGE',
      behavior_unproven: behaviorUnproven,
      taxonomy,
      platforms: effectiveFilePlats,
      capabilities: capIds,
      ...(symAttr.changedSymbols.length ? { changed_symbols: symAttr.changedSymbols, symbol_anchors: symAttr.symbolAnchors } : {}),
      ...(symAttr.mode ? { symbol_attribution: symAttr.mode } : {}),
      ...(tokenGroups.length ? { changed_token_groups: [...new Set(tokenGroups)].sort(cmpCodeUnit) } : {}),
    });
  }

  diffFacts.changed_token_groups = [...changedTokenGroupsSet].sort(cmpCodeUnit);

  // Build per-capability required platform obligations (excluding updated platforms & tui pixel-only auto-exemptions).
  const obligations = [];
  for (const [capId, info] of [...touchedCaps.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
    const cap = graph.capabilities.get(capId);
    const applicable = cap ? cap.applicable_platforms : [...config.platforms];
    const origin = [...info.origin_platforms].sort(cmpCodeUnit);
    const taxList = [...info.taxonomy].sort(cmpCodeUnit);
    const tokGroups = [...info.changed_token_groups].sort(cmpCodeUnit);
    const required = [];
    const autoExempt = {};
    for (const plat of ALL_PLATFORMS) {
      if (!applicable.includes(plat)) continue;
      if (info.origin_platforms.has(plat)) continue;
      const mod = getPlatformModality(plat, config);
      // TUI auto-exempts ONLY when all changes are visual_tokens AND every changed token group is pixel-only.
      if (
        mod === 'tui'
        && taxList.length === 1
        && taxList[0] === 'visual_tokens'
        && tokGroups.length > 0
        && tokGroups.every((g) => TUI_EXEMPT_SET.has(g))
      ) {
        const ex = isPixelOnlyTuiExempt(plat, mod, tokGroups[0]);
        autoExempt[plat] = `${ex.os_boundary}:${tokGroups.join(',')}`;
        continue;
      }
      required.push(plat);
    }
    obligations.push({
      capability_id: capId,
      tier: cap?.tier ?? 'P1-Consumer',
      scope: cap?.scope ?? 'cross_platform',
      taxonomy: taxList,
      origin_platforms: origin,
      required_platforms: required,
      auto_exempt_platforms: autoExempt,
      files: [...info.files].sort(cmpCodeUnit),
      ...(info.symbol_anchors.size ? { symbol_anchors: [...info.symbol_anchors].sort(cmpCodeUnit) } : {}),
      behavior_unproven: info.behavior_unproven,
      changed_token_groups: tokGroups,
      spec_refs: cap?.spec_refs ?? [],
    });
  }

  return {
    ok: errors.length === 0,
    base: baseRes.sha,
    head: headRes.sha,
    files: fileResults,
    changed_platforms: [...changedPlatforms].sort(cmpCodeUnit),
    obligations,
    has_ui_change: obligations.length > 0,
    diff_facts: diffFacts,
    errors,
  };
}
