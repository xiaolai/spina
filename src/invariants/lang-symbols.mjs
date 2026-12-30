/**
 * Pure-Node zero-native-dep polyglot symbol, import & semantic metric extractor (W4).
 *
 * Supported languages (6):
 *   - Swift  (.swift)
 *   - Kotlin (.kt, .kts)
 *   - C#     (.cs)
 *   - Go     (.go)
 *   - Rust   (.rs)
 *   - TS/JS/ArkTS (.ts, .tsx, .mts, .cts, .js, .jsx, .mjs, .cjs, .ets) — via vendored TypeScript 5.9.3 AST
 *
 * Provides:
 *   - `symbolLangForPath(rel)`
 *   - `extractLangImports(rel, src)`
 *   - `extractLangSymbols(rel, src)`
 *   - `diffLangSymbols(rel, beforeText, afterText)`
 *   - `isUiShellImport(specifier)`
 */

import { cmpCodeUnit, sha256String } from '../kernel/hash.mjs';
import { loadTs } from '../kernel/js-ast.mjs';
import { extractGoImports, stripComments } from '../kernel/lexer.mjs';

const SWIFT_RE = /\.swift$/i;
const KOTLIN_RE = /\.kts?$/i;
const CSHARP_RE = /\.cs$/i;
const GO_RE = /\.go$/i;
const RUST_RE = /\.rs$/i;
const ETS_RE = /\.ets$/i;
const TS_JS_RE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;

export const UI_SHELL_IMPORT_RE = /^(?:SwiftUI|UIKit|AppKit|WatchKit|WidgetKit|androidx\.compose|android\.widget|android\.view|Microsoft\.UI\.Xaml|System\.Windows\.Controls|gtk4|libadwaita|adw|relm4|react|react-dom|vue|svelte|@ohos\.arkui)(?:[./]|$)/i;

export function isUiShellImport(specifier) {
  return typeof specifier === 'string' && UI_SHELL_IMPORT_RE.test(specifier.trim());
}

export function symbolLangForPath(rel) {
  const s = String(rel ?? '');
  if (SWIFT_RE.test(s)) return 'swift';
  if (KOTLIN_RE.test(s)) return 'kotlin';
  if (CSHARP_RE.test(s)) return 'csharp';
  if (GO_RE.test(s)) return 'go';
  if (RUST_RE.test(s)) return 'rust';
  if (ETS_RE.test(s)) return 'ets';
  if (TS_JS_RE.test(s)) return 'ts';
  return null;
}

const isIdentStart = (cc) => (cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122) || cc === 95 || cc === 36;
const isIdentCont = (cc) => isIdentStart(cc) || (cc >= 48 && cc <= 57);

/**
 * Comment-stripping, string-aware tokenizer for brace-delimited languages.
 * Preserves raw string literal text in `tok.val` (for accurate body hashing) while
 * using `tok.normVal = '""'` for structural matching and metric counting.
 */
function tokenizeCode(src, lang) {
  const tokens = [];
  const n = src.length;
  const nestComments = lang === 'rust' || lang === 'swift' || lang === 'kotlin';
  let i = 0;
  let line = 1;
  let pendingNewline = false;

  const push = (type, val, normVal, start, end, tokLine) => {
    tokens.push({ type, val, normVal, start, end, line: tokLine, newlineBefore: pendingNewline });
    pendingNewline = false;
  };

  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];

    if (ch === '\n') { line++; pendingNewline = true; i++; continue; }
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\f' || ch === '\v' || ch === '\uFEFF') { i++; continue; }

    // Line comment
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    // Block comment (nested for Rust/Swift/Kotlin)
    if (ch === '/' && next === '*') {
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (nestComments && src[i] === '/' && src[i + 1] === '*') { depth++; i += 2; }
        else if (src[i] === '*' && src[i + 1] === '/') { depth--; i += 2; }
        else { if (src[i] === '\n') { line++; pendingNewline = true; } i++; }
      }
      continue;
    }
    // Rust raw strings `r#"..."#` / `br#"..."#`
    if (lang === 'rust' && (ch === 'r' || (ch === 'b' && next === 'r'))) {
      let j = ch === 'b' ? i + 2 : i + 1;
      let hashes = 0;
      while (j < n && src[j] === '#') { hashes++; j++; }
      if (src[j] === '"') {
        const start = i;
        const tokLine = line;
        const close = '"' + '#'.repeat(hashes);
        const endIdx = src.indexOf(close, j + 1);
        const end = endIdx === -1 ? n : endIdx + close.length;
        for (let k = start; k < end; k++) if (src[k] === '\n') line++;
        push('str', src.slice(start, end), '""', start, end, tokLine);
        i = end;
        continue;
      }
    }
    // Swift raw strings `#"..."#` and `#"""..."""#`
    if (lang === 'swift' && ch === '#') {
      let j = i;
      while (j < n && src[j] === '#') j++;
      if (src[j] === '"') {
        const start = i;
        const tokLine = line;
        const hashes = j - i;
        const isMulti = src.startsWith('"""', j) && (src[j + 3] === '\n' || src[j + 3] === '\r');
        const openLen = isMulti ? 3 : 1;
        const close = '"'.repeat(openLen) + '#'.repeat(hashes);
        const endIdx = src.indexOf(close, j + openLen);
        const end = endIdx === -1 ? n : endIdx + close.length;
        for (let k = start; k < end; k++) if (src[k] === '\n') line++;
        push('str', src.slice(start, end), '""', start, end, tokLine);
        i = end;
        continue;
      }
    }
    // C# verbatim / interpolated-verbatim strings `@"..."` / `$@"..."` / `@$"..."`
    if (lang === 'csharp' && ((ch === '@' && next === '"') || (ch === '$' && next === '@' && src[i + 2] === '"') || (ch === '@' && next === '$' && src[i + 2] === '"'))) {
      const start = i;
      const tokLine = line;
      i += ch === '@' && next === '"' ? 2 : 3;
      while (i < n) {
        if (src[i] === '"' && src[i + 1] === '"') { i += 2; continue; }
        if (src[i] === '\n') line++;
        if (src[i++] === '"') break;
      }
      push('str', src.slice(start, i), '""', start, i, tokLine);
      continue;
    }
    // Swift / Kotlin / C# triple-quoted strings `"""..."""`
    if ((lang === 'swift' || lang === 'kotlin' || lang === 'csharp') && src.startsWith('"""', i)) {
      const start = i;
      const tokLine = line;
      const endIdx = src.indexOf('"""', i + 3);
      const end = endIdx === -1 ? n : endIdx + 3;
      for (let k = start; k < end; k++) if (src[k] === '\n') line++;
      push('str', src.slice(start, end), '""', start, end, tokLine);
      i = end;
      continue;
    }
    // Backtick strings (Go raw string or Swift/Kotlin escaped identifier!)
    if (ch === '`') {
      const start = i;
      const tokLine = line;
      i++;
      while (i < n && src[i] !== '`') {
        if (src[i] === '\n') line++;
        i++;
      }
      if (i < n) i++;
      if (lang === 'go') {
        push('str', src.slice(start, i), '""', start, i, tokLine);
      } else {
        const inner = src.slice(start + 1, Math.max(start + 1, i - 1));
        push('ident', inner, inner, start, i, tokLine);
      }
      continue;
    }
    // Quoted string literal
    if (ch === '"') {
      const start = i;
      const tokLine = line;
      i++;
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) {
          if (src[i + 1] === '\n') line++;
          i += 2;
          continue;
        }
        if (src[i] === '\n') line++;
        if (src[i++] === '"') break;
      }
      push('str', src.slice(start, i), '""', start, i, tokLine);
      continue;
    }
    // Char literal or Rust lifetime
    if (ch === "'") {
      if (lang === 'rust') {
        if (next === '\\') {
          let j = i + 2;
          while (j < n && j < i + 12 && src[j] !== "'" && src[j] !== '\n') j++;
          if (j < n && src[j] === "'") {
            push('str', src.slice(i, j + 1), "''", i, j + 1, line);
            i = j + 1;
            continue;
          }
        } else if (i + 2 < n && src[i + 2] === "'") {
          push('str', src.slice(i, i + 3), "''", i, i + 3, line);
          i += 3;
          continue;
        }
        push('punct', "'", "'", i, i + 1, line);
        i++;
        continue;
      }
      const start = i++;
      const tokLine = line;
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) { i += 2; continue; }
        if (src[i] === '\n' || src[i++] === "'") break;
      }
      push('str', src.slice(start, i), "''", start, i, tokLine);
      continue;
    }
    // Identifier
    const cc = ch.charCodeAt(0);
    if (isIdentStart(cc)) {
      const start = i;
      let j = i + 1;
      while (j < n && isIdentCont(src.charCodeAt(j))) j++;
      const word = src.slice(start, j);
      push('ident', word, word, start, j, line);
      i = j;
      continue;
    }
    // Number
    if (cc >= 48 && cc <= 57) {
      const start = i;
      let j = i + 1;
      while (j < n && /[0-9a-fA-FxXoObB._]/.test(src[j])) j++;
      const num = src.slice(start, j);
      push('num', num, num, start, j, line);
      i = j;
      continue;
    }
    // Multi-char punctuation
    const two = src.slice(i, i + 2);
    if (two === '->' || two === '=>' || two === '&&' || two === '||' || two === '??' || two === '?:' || two === '::' || two === '==' || two === '!=' || two === '<=' || two === '>=') {
      push('punct', two, two, i, i + 2, line);
      i += 2;
      continue;
    }
    push('punct', ch, ch, i, i + 1, line);
    i++;
  }
  return tokens;
}

function findMatchingDelim(tokens, openIdx, openChar, closeChar) {
  let depth = 0;
  for (let i = openIdx; i < tokens.length; i++) {
    const v = tokens[i].normVal;
    if (v === openChar) depth++;
    else if (v === closeChar) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function hashTokenSlice(tokens, start, end, excludedSpans = []) {
  const sorted = excludedSpans.length > 0
    ? [...excludedSpans].filter((s) => s.end > start && s.start < end).sort((a, b) => a.start - b.start)
    : [];
  const parts = [];
  let spanIdx = 0;
  for (let i = start; i < end; i++) {
    while (spanIdx < sorted.length && sorted[spanIdx].end <= i) spanIdx++;
    if (spanIdx < sorted.length && i >= sorted[spanIdx].start && i < sorted[spanIdx].end) {
      parts.push(`<SYM:${sorted[spanIdx].name}>`);
      i = sorted[spanIdx].end - 1;
      continue;
    }
    parts.push(tokens[i].val);
  }
  return sha256String(parts.join('\x1f'));
}

const CONTINUATION_PREV = new Set([
  '.', ',', '=', '+', '-', '*', '/', '%', ':', '?', '->', '=>', '&&', '||', '??', '?:', '::',
  '==', '!=', '<', '>', '<=', '>=', '&', '|', '^', '!', '~', '(', '[', '{',
]);
const CONTINUATION_NEXT = new Set([
  '.', ',', '=', '+', '/', '%', '->', '=>', '&&', '||', '??', '?:', '::', '==', '!=', '<=', '>=', '?', ':',
  ')', ']', '}', 'else', 'catch', 'finally',
]);
const CONTROL_HEADER_ONLY = new Set(['else', 'do', 'try', 'repeat', 'finally']);

const CYC_KEYWORDS = {
  swift: new Set(['if', 'for', 'while', 'guard', 'case', 'catch']),
  kotlin: new Set(['if', 'for', 'while', 'catch']),
  csharp: new Set(['if', 'for', 'foreach', 'while', 'case', 'catch']),
  go: new Set(['if', 'for', 'case']),
  rust: new Set(['if', 'for', 'while', 'loop']),
};
const CYC_OPS = {
  swift: new Set(['&&', '||', '??']),
  kotlin: new Set(['&&', '||', '?:']),
  csharp: new Set(['&&', '||', '??']),
  go: new Set(['&&', '||']),
  rust: new Set(['&&', '||', '=>']),
};

/**
 * Formatting-invariant statement count & cyclomatic complexity for brace languages.
 * Collapsing multi-line statements onto a single `;`-separated line produces identical counts.
 */
function measureTokenRangeMetrics(tokens, start, end, lang) {
  let statementCount = 0;
  let cyclomatic = 1;
  let parenDepth = 0;
  let bracketDepth = 0;
  let segTokens = [];
  const cycKw = CYC_KEYWORDS[lang] ?? CYC_KEYWORDS.swift;
  const cycOp = CYC_OPS[lang] ?? CYC_OPS.swift;

  const flushSegment = () => {
    if (segTokens.length === 0) return;
    if (segTokens.length === 1 && CONTROL_HEADER_ONLY.has(segTokens[0])) {
      segTokens = [];
      return;
    }
    statementCount++;
    segTokens = [];
  };

  let prevNorm = '';
  for (let i = start; i < end; i++) {
    const tok = tokens[i];
    const nv = tok.normVal;

    if (tok.type === 'ident' && cycKw.has(nv)) {
      cyclomatic++;
    } else if (tok.type === 'punct' && cycOp.has(nv)) {
      cyclomatic++;
    }

    const isBinaryMinusCont = nv === '-' && tokens[i + 1] && tokens[i + 1].start > tok.end;
    if (
      tok.newlineBefore
      && parenDepth === 0
      && bracketDepth === 0
      && segTokens.length > 0
      && !CONTINUATION_PREV.has(prevNorm)
      && !CONTINUATION_NEXT.has(nv)
      && !isBinaryMinusCont
    ) {
      flushSegment();
    }

    if (nv === '(') parenDepth++;
    else if (nv === ')') parenDepth = Math.max(0, parenDepth - 1);
    else if (nv === '[') bracketDepth++;
    else if (nv === ']') bracketDepth = Math.max(0, bracketDepth - 1);

    if (parenDepth === 0 && bracketDepth === 0 && (nv === ';' || nv === '{' || nv === '}')) {
      flushSegment();
      prevNorm = nv;
      continue;
    }
    segTokens.push(nv);
    prevNorm = nv;
  }
  flushSegment();
  return { statementCount, cyclomatic };
}

function readDottedIdent(tokens, idx) {
  if (idx >= tokens.length || tokens[idx].type !== 'ident') return { value: '', next: idx };
  let val = tokens[idx].val;
  let j = idx + 1;
  while (j + 1 < tokens.length && tokens[j].normVal === '.' && (tokens[j + 1].type === 'ident' || tokens[j + 1].normVal === '*')) {
    val += `.${tokens[j + 1].val}`;
    j += 2;
  }
  return { value: val, next: j };
}

function readRustPath(tokens, idx) {
  let j = idx;
  let out = '';
  let expectSeg = true;
  while (j < tokens.length) {
    const t = tokens[j];
    if (expectSeg && (t.type === 'ident' || t.normVal === '*')) {
      if (t.normVal === 'for' || t.normVal === 'where' || t.normVal === 'as' || t.normVal === 'in') break;
      out += t.val;
      expectSeg = false;
      j++;
    } else if (!expectSeg && (t.normVal === '::' || t.normVal === '.')) {
      out += t.val;
      expectSeg = true;
      j++;
    } else {
      break;
    }
  }
  return { value: out, next: j };
}

function skipGenericArgs(tokens, idx) {
  if (idx >= tokens.length || tokens[idx].normVal !== '<') return idx;
  let depth = 0;
  for (let i = idx; i < tokens.length; i++) {
    if (tokens[i].normVal === '<') depth++;
    else if (tokens[i].normVal === '>') {
      depth--;
      if (depth === 0) return i + 1;
    }
  }
  return idx;
}

function skipAttributes(tokens, idx, lang) {
  let j = idx;
  while (j < tokens.length) {
    if (lang === 'rust' && tokens[j].normVal === '#' && tokens[j + 1]?.normVal === '[') {
      const end = findMatchingDelim(tokens, j + 1, '[', ']');
      j = end === -1 ? j + 1 : end + 1;
      continue;
    }
    if (lang === 'csharp' && tokens[j].normVal === '[') {
      const end = findMatchingDelim(tokens, j, '[', ']');
      if (end !== -1) { j = end + 1; continue; }
    }
    if ((lang === 'swift' || lang === 'kotlin') && tokens[j].normVal === '@') {
      j++;
      const d = readDottedIdent(tokens, j);
      j = d.next;
      if (tokens[j]?.normVal === '(') {
        const end = findMatchingDelim(tokens, j, '(', ')');
        if (end !== -1) j = end + 1;
      }
      continue;
    }
    break;
  }
  return j;
}

const MODIFIER_WORDS = new Set([
  'public', 'private', 'fileprivate', 'internal', 'protected', 'open', 'static', 'final', 'abstract',
  'override', 'virtual', 'sealed', 'partial', 'async', 'unsafe', 'const', 'extern', 'pub', 'mutating',
  'nonmutating', 'inline', 'suspend', 'operator', 'infix', 'tailrec', 'reified', 'data', 'enum', 'annotation',
  'convenience', 'required', 'dynamic', 'lazy', 'weak', 'unowned', 'mut', 'class', 'new', 'readonly', 'volatile',
]);

function findPrevLineModifiers(tokens, declIdx, lookback = 10) {
  const mods = new Set();
  const minI = Math.max(0, declIdx - lookback);
  for (let j = declIdx - 1; j >= minI; j--) {
    const tok = tokens[j];
    const v = tok.normVal;
    if (v === ';' || v === '{' || v === '}') break;
    // Never cross a line boundary unless the previous token is itself a modifier or attribute end.
    if (tokens[j + 1]?.newlineBefore && !(tok.type === 'ident' && MODIFIER_WORDS.has(v)) && v !== ')' && v !== ']' && v !== '@') {
      break;
    }
    if (tok.type === 'ident') {
      if (!MODIFIER_WORDS.has(v)) {
        // Stop at non-modifier identifier (e.g., field name, expression value, or `pub(crate)` handled below).
        break;
      }
      mods.add(v);
    } else if (v === ')') {
      let d = 1;
      j--;
      while (j >= minI && d > 0) {
        if (tokens[j].normVal === ')') d++;
        else if (tokens[j].normVal === '(') d--;
        j--;
      }
      j++;
    } else if (v === ']' || v === '@') {
      continue;
    } else if (v === '(') {
      break;
    }
  }
  return mods;
}

function lastTypeSegment(raw) {
  const clean = String(raw ?? '').replace(/[?*!]+$/, '').trim();
  const parts = clean.split(/[.:]/).filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : clean;
}

function isExportedIdent(name) {
  return typeof name === 'string' && /^[A-Z]/.test(name);
}

/** Check if a Swift `var` declaration with a `{ ... }` body is a computed getter (not stored mutable state). */
function isSwiftComputedVar(tokens, braceOpenIdx, braceCloseIdx) {
  let depth = 0;
  for (let i = braceOpenIdx + 1; i < braceCloseIdx; i++) {
    const v = tokens[i].normVal;
    if (v === '{') depth++;
    else if (v === '}') depth = Math.max(0, depth - 1);
    else if (depth === 0 && (v === 'set' || v === 'willSet' || v === 'didSet')) {
      return false;
    }
  }
  return true;
}

function scanSwift(tokens, imports, symbols, types, fields, coveredSpans, topContainerInfo) {
  const n = tokens.length;
  const parseScope = (start, end, ownerType, depth) => {
    let i = start;
    while (i < end) {
      const tok = tokens[i];
      if (tok.normVal === 'import') {
        let j = i + 1;
        if (['typealias', 'struct', 'class', 'enum', 'protocol', 'let', 'var', 'func'].includes(tokens[j]?.normVal)) j++;
        const id = readDottedIdent(tokens, j);
        if (id.value) imports.push(id.value);
        i = Math.max(i + 1, id.next);
        continue;
      }
      if (depth === 0 && tok.normVal === 'extension') {
        let j = skipGenericArgs(tokens, i + 1);
        const tId = readDottedIdent(tokens, j);
        j = skipGenericArgs(tokens, tId.next);
        while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') j++;
        if (tokens[j]?.normVal === '{') {
          const close = findMatchingDelim(tokens, j, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          const targetName = lastTypeSegment(tId.value);
          types.push({ name: targetName, isExtension: true, extendsOrImplements: [] });
          const beforeCount = symbols.length;
          parseScope(j + 1, close, targetName, depth + 1);
          // Cover only child method/type spans so non-method changes (e.g. computed vars) stay in topLevelRemainderHash.
          for (let k = beforeCount; k < symbols.length; k++) {
            if (symbols[k]._parent === targetName && depth === 0) {
              coveredSpans.push({ start: symbols[k]._startTok, end: symbols[k]._endTok, name: symbols[k].qualifiedName });
            }
          }
          i = close + 1;
          continue;
        }
      }
      if (
        ['class', 'struct', 'enum', 'actor', 'protocol'].includes(tok.normVal)
        && tokens[i - 1]?.normVal !== 'import'
        && tokens[i - 1]?.normVal !== '.'
        && !(tok.normVal === 'class' && ['func', 'var', 'let', 'subscript', 'init'].includes(tokens[i + 1]?.normVal))
      ) {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        let j = i + 1;
        if (tokens[j]?.type === 'ident') {
          const typeName = tokens[j].val;
          const qualified = ownerType ? `${ownerType}.${typeName}` : typeName;
          j = skipGenericArgs(tokens, j + 1);
          const supers = [];
          if (tokens[j]?.normVal === ':') {
            j++;
            while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== 'where') {
              if (tokens[j].type === 'ident') {
                const sId = readDottedIdent(tokens, j);
                supers.push(lastTypeSegment(sId.value));
                j = skipGenericArgs(tokens, sId.next);
              } else j++;
            }
          }
          while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') j++;
          if (tokens[j]?.normVal === '{') {
            const close = findMatchingDelim(tokens, j, '{', '}');
            if (close === -1) { topContainerInfo.fallback = true; return; }
            const beforeCount = symbols.length;
            parseScope(j + 1, close, qualified, depth + 1);
            const childSpans = [];
            for (let k = beforeCount; k < symbols.length; k++) {
              if (symbols[k]._parent === qualified) {
                childSpans.push({ start: symbols[k]._startTok, end: symbols[k]._endTok, name: symbols[k].qualifiedName });
              }
            }
            const bodyHash = hashTokenSlice(tokens, declStart, close + 1, childSpans);
            const isPub = !mods.has('private') && !mods.has('fileprivate');
            types.push({ name: typeName, qualifiedName: qualified, isExtension: false, extendsOrImplements: supers });
            symbols.push({
              name: typeName,
              qualifiedName: qualified,
              kind: tok.normVal,
              bodyHash,
              startLine: tok.line,
              endLine: tokens[close].line,
              exported: isPub,
              receiver: ownerType,
              statementCount: 0,
              cyclomatic: 1,
              _parent: ownerType,
              _startTok: declStart,
              _endTok: close + 1,
            });
            if (depth === 0) coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
            i = close + 1;
            continue;
          }
        }
      }
      if ((tok.normVal === 'func' || tok.normVal === 'init' || tok.normVal === 'subscript') && tokens[i - 1]?.normVal !== 'import' && tokens[i - 1]?.normVal !== '.') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        let name = tok.normVal;
        let j = i + 1;
        if (tok.normVal === 'func') {
          if (tokens[j]?.type === 'ident') { name = tokens[j].val; j++; }
          else { i++; continue; }
        }
        j = skipGenericArgs(tokens, j);
        if (tokens[j]?.normVal === '?') j++;
        if (tokens[j]?.normVal === '(') {
          const pClose = findMatchingDelim(tokens, j, '(', ')');
          if (pClose !== -1) j = pClose + 1;
        }
        let bodyOpen = -1;
        while (j < end) {
          const v = tokens[j].normVal;
          if (v === '{') { bodyOpen = j; break; }
          if (v === ';' || (tokens[j].newlineBefore && !CONTINUATION_PREV.has(tokens[j - 1]?.normVal) && !CONTINUATION_NEXT.has(v) && v !== 'where' && v !== 'throws' && v !== 'rethrows' && v !== 'async')) break;
          j++;
        }
        if (bodyOpen !== -1) {
          const bodyClose = findMatchingDelim(tokens, bodyOpen, '{', '}');
          if (bodyClose === -1) { topContainerInfo.fallback = true; return; }
          const qualified = ownerType ? `${ownerType}.${name}` : name;
          const metrics = measureTokenRangeMetrics(tokens, bodyOpen + 1, bodyClose, 'swift');
          const isPub = !mods.has('private') && !mods.has('fileprivate');
          symbols.push({
            name,
            qualifiedName: qualified,
            kind: ownerType ? 'method' : 'function',
            bodyHash: hashTokenSlice(tokens, declStart, bodyClose + 1),
            startLine: tok.line,
            endLine: tokens[bodyClose].line,
            exported: isPub,
            receiver: ownerType,
            statementCount: metrics.statementCount,
            cyclomatic: metrics.cyclomatic,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: bodyClose + 1,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: bodyClose + 1, name: qualified });
          i = bodyClose + 1;
          continue;
        }
      }
      if (tok.normVal === 'var' && depth >= 1 && tokens[i + 1]?.type === 'ident') {
        const mods = findPrevLineModifiers(tokens, i);
        const fieldName = tokens[i + 1].val;
        let j = i + 2;
        let isComputed = false;
        while (j < end) {
          const v = tokens[j].normVal;
          if (v === '=') break;
          if (v === '{') {
            const close = findMatchingDelim(tokens, j, '{', '}');
            if (close !== -1) isComputed = isSwiftComputedVar(tokens, j, close);
            break;
          }
          if (v === ';' || (tokens[j].newlineBefore && !CONTINUATION_PREV.has(tokens[j - 1]?.normVal))) break;
          j++;
        }
        if (!isComputed && !mods.has('static')) {
          fields.push({ name: fieldName, owner: ownerType, mutable: true, line: tok.line });
        }
      }
      if (tok.normVal === '{') {
        const close = findMatchingDelim(tokens, i, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        i = close + 1;
        continue;
      }
      i++;
    }
  };
  parseScope(0, n, null, 0);
}

function scanKotlin(tokens, imports, symbols, types, fields, coveredSpans, topContainerInfo, meta) {
  const n = tokens.length;
  const parseScope = (start, end, ownerType, depth) => {
    let i = start;
    while (i < end) {
      const tok = tokens[i];
      if (depth === 0 && tok.normVal === 'package') {
        const pId = readDottedIdent(tokens, i + 1);
        if (pId.value) meta.namespace = pId.value;
        i = Math.max(i + 1, pId.next);
        continue;
      }
      if (tok.normVal === 'import') {
        const id = readDottedIdent(tokens, i + 1);
        if (id.value) imports.push(id.value);
        i = Math.max(i + 1, id.next);
        continue;
      }
      if (['class', 'object', 'interface'].includes(tok.normVal) && tokens[i - 1]?.normVal !== '.' && tokens[i - 1]?.normVal !== '::') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        if (tokens[i + 1]?.type === 'ident') {
          const typeName = tokens[i + 1].val;
          const qualified = ownerType ? `${ownerType}.${typeName}` : typeName;
          let j = skipGenericArgs(tokens, i + 2);
          // Skip optional annotations, visibility modifiers, and explicit `constructor` keyword.
          j = skipAttributes(tokens, j, 'kotlin');
          while (j < end && ['public', 'internal', 'protected', 'private'].includes(tokens[j]?.normVal)) j++;
          if (tokens[j]?.normVal === 'constructor') j++;
          // Primary constructor params can declare `var` mutable fields!
          if (tokens[j]?.normVal === '(') {
            const pClose = findMatchingDelim(tokens, j, '(', ')');
            if (pClose !== -1) {
              for (let k = j + 1; k < pClose; k++) {
                if (tokens[k].normVal === 'var' && tokens[k + 1]?.type === 'ident') {
                  fields.push({ name: tokens[k + 1].val, owner: qualified, mutable: true, line: tokens[k].line });
                }
              }
              j = pClose + 1;
            }
          }
          const supers = [];
          if (tokens[j]?.normVal === ':') {
            j++;
            while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') {
              if (tokens[j].normVal === '(') {
                const pClose = findMatchingDelim(tokens, j, '(', ')');
                if (pClose !== -1) { j = pClose + 1; continue; }
              }
              if (tokens[j].type === 'ident' && (!tokens[j].newlineBefore || tokens[j - 1]?.normVal === ':' || tokens[j - 1]?.normVal === ',')) {
                const sId = readDottedIdent(tokens, j);
                supers.push(lastTypeSegment(sId.value));
                j = skipGenericArgs(tokens, sId.next);
              } else if (tokens[j].newlineBefore && tokens[j - 1]?.normVal !== ',' && tokens[j - 1]?.normVal !== ':') {
                break;
              } else {
                j++;
              }
            }
          }
          types.push({ name: typeName, qualifiedName: qualified, isExtension: false, extendsOrImplements: supers });
          if (tokens[j]?.normVal === '{') {
            const close = findMatchingDelim(tokens, j, '{', '}');
            if (close === -1) { topContainerInfo.fallback = true; return; }
            const beforeCount = symbols.length;
            parseScope(j + 1, close, qualified, depth + 1);
            const childSpans = [];
            for (let k = beforeCount; k < symbols.length; k++) {
              if (symbols[k]._parent === qualified) {
                childSpans.push({ start: symbols[k]._startTok, end: symbols[k]._endTok, name: symbols[k].qualifiedName });
              }
            }
            symbols.push({
              name: typeName,
              qualifiedName: qualified,
              kind: tok.normVal,
              bodyHash: hashTokenSlice(tokens, declStart, close + 1, childSpans),
              startLine: tok.line,
              endLine: tokens[close].line,
              exported: !mods.has('private'),
              receiver: ownerType,
              statementCount: 0,
              cyclomatic: 1,
              _parent: ownerType,
              _startTok: declStart,
              _endTok: close + 1,
            });
            if (depth === 0) coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
            i = close + 1;
            continue;
          }
          symbols.push({
            name: typeName,
            qualifiedName: qualified,
            kind: tok.normVal,
            bodyHash: hashTokenSlice(tokens, declStart, j),
            startLine: tok.line,
            endLine: tokens[Math.max(declStart, j - 1)].line,
            exported: !mods.has('private'),
            receiver: ownerType,
            statementCount: 0,
            cyclomatic: 1,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: j,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: j, name: qualified });
          i = j;
          continue;
        }
      }
      if (tok.normVal === 'fun') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        let j = skipGenericArgs(tokens, i + 1);
        let receiver = ownerType;
        const firstId = readDottedIdent(tokens, j);
        if (!firstId.value) { i++; continue; }
        let name = firstId.value;
        j = skipGenericArgs(tokens, firstId.next);
        // Handle `fun Receiver<T>.method(...)` extension functions!
        if (tokens[j]?.normVal === '.' && tokens[j + 1]?.type === 'ident') {
          receiver = lastTypeSegment(firstId.value);
          name = tokens[j + 1].val;
          j = j + 2;
          types.push({ name: receiver, isExtension: true, extendsOrImplements: [] });
        } else if (firstId.value.includes('.')) {
          const idx = firstId.value.lastIndexOf('.');
          receiver = lastTypeSegment(firstId.value.slice(0, idx));
          name = firstId.value.slice(idx + 1);
          types.push({ name: receiver, isExtension: true, extendsOrImplements: [] });
        }
        j = skipGenericArgs(tokens, j);
        if (tokens[j]?.normVal === '(') {
          const pClose = findMatchingDelim(tokens, j, '(', ')');
          if (pClose !== -1) j = pClose + 1;
        }
        let bodyOpen = -1;
        let exprEq = -1;
        while (j < end) {
          const v = tokens[j].normVal;
          if (v === '{') { bodyOpen = j; break; }
          if (v === '=') { exprEq = j; break; }
          if (v === ';' || (tokens[j].newlineBefore && !CONTINUATION_PREV.has(tokens[j - 1]?.normVal))) break;
          j++;
        }
        const qualified = receiver ? `${receiver}.${name}` : name;
        if (bodyOpen !== -1) {
          const bodyClose = findMatchingDelim(tokens, bodyOpen, '{', '}');
          if (bodyClose === -1) { topContainerInfo.fallback = true; return; }
          const metrics = measureTokenRangeMetrics(tokens, bodyOpen + 1, bodyClose, 'kotlin');
          symbols.push({
            name,
            qualifiedName: qualified,
            kind: receiver ? 'method' : 'function',
            bodyHash: hashTokenSlice(tokens, declStart, bodyClose + 1),
            startLine: tok.line,
            endLine: tokens[bodyClose].line,
            exported: !mods.has('private'),
            receiver,
            statementCount: metrics.statementCount,
            cyclomatic: metrics.cyclomatic,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: bodyClose + 1,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: bodyClose + 1, name: qualified });
          i = bodyClose + 1;
          continue;
        }
        if (exprEq !== -1) {
          let eEnd = exprEq + 1;
          let pd = 0;
          let bd = 0;
          while (eEnd < end) {
            const v = tokens[eEnd].normVal;
            if (v === '(') pd++;
            else if (v === ')') pd = Math.max(0, pd - 1);
            else if (v === '{') {
              const c = findMatchingDelim(tokens, eEnd, '{', '}');
              eEnd = c === -1 ? end : c + 1;
              continue;
            } else if (v === '[') bd++;
            else if (v === ']') bd = Math.max(0, bd - 1);
            else if (pd === 0 && bd === 0 && (v === ';' || (tokens[eEnd].newlineBefore && !CONTINUATION_PREV.has(tokens[eEnd - 1]?.normVal) && !CONTINUATION_NEXT.has(v)))) break;
            eEnd++;
          }
          const metrics = measureTokenRangeMetrics(tokens, exprEq + 1, eEnd, 'kotlin');
          symbols.push({
            name,
            qualifiedName: qualified,
            kind: receiver ? 'method' : 'function',
            bodyHash: hashTokenSlice(tokens, declStart, eEnd),
            startLine: tok.line,
            endLine: tokens[Math.max(declStart, eEnd - 1)].line,
            exported: !mods.has('private'),
            receiver,
            statementCount: Math.max(1, metrics.statementCount),
            cyclomatic: metrics.cyclomatic,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: eEnd,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: eEnd, name: qualified });
          i = eEnd;
          continue;
        }
      }
      if (tok.normVal === 'var' && depth >= 1 && tokens[i + 1]?.type === 'ident') {
        fields.push({ name: tokens[i + 1].val, owner: ownerType, mutable: true, line: tok.line });
      }
      if (tok.normVal === '{') {
        const close = findMatchingDelim(tokens, i, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        i = close + 1;
        continue;
      }
      i++;
    }
  };
  parseScope(0, n, null, 0);
}

function findSameLineMods(tokens, declIdx, lookback = 14) {
  const mods = new Set();
  for (let j = declIdx - 1; j >= Math.max(0, declIdx - lookback); j--) {
    const tv = tokens[j].normVal;
    if (tv === ';' || tv === '{' || tv === '}') break;
    if (tokens[j].type === 'ident') mods.add(tv);
    if (tokens[j].newlineBefore) break;
  }
  return mods;
}

const CSHARP_CTRL_KEYWORDS = new Set(['if', 'else', 'for', 'foreach', 'while', 'do', 'switch', 'case', 'catch', 'finally', 'using', 'lock', 'new', 'return', 'throw', 'when', 'nameof', 'typeof', 'sizeof']);

function scanCSharp(tokens, imports, symbols, types, fields, coveredSpans, topContainerInfo, meta) {
  const n = tokens.length;
  const parseScope = (start, end, ownerType, depth) => {
    let i = start;
    while (i < end) {
      const tok = tokens[i];
      if (tok.normVal === 'namespace') {
        const ns = readDottedIdent(tokens, i + 1);
        if (ns.value) meta.namespace = ns.value;
        i = Math.max(i + 1, ns.next);
        if (tokens[i]?.normVal === '{') {
          const close = findMatchingDelim(tokens, i, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          parseScope(i + 1, close, ownerType, depth);
          i = close + 1;
        }
        continue;
      }
      if (tok.normVal === 'using' && tokens[i + 1]?.normVal !== '(' && tokens[i - 1]?.normVal !== 'await') {
        let j = i + 1;
        if (tokens[j]?.normVal === 'static') j++;
        const first = readDottedIdent(tokens, j);
        if (tokens[first.next]?.normVal === '=') {
          const target = readDottedIdent(tokens, first.next + 1);
          if (target.value) imports.push(target.value);
          i = Math.max(i + 1, target.next);
        } else if (first.value) {
          imports.push(first.value);
          i = Math.max(i + 1, first.next);
        } else {
          i++;
        }
        continue;
      }
      if (['class', 'struct', 'record', 'interface', 'enum'].includes(tok.normVal) && tokens[i - 1]?.normVal !== '.') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        let j = i + 1;
        if (tok.normVal === 'record' && (tokens[j]?.normVal === 'class' || tokens[j]?.normVal === 'struct')) j++;
        if (tokens[j]?.type === 'ident') {
          const typeName = tokens[j].val;
          const qualified = ownerType ? `${ownerType}.${typeName}` : typeName;
          j = skipGenericArgs(tokens, j + 1);
          if (tokens[j]?.normVal === '(') {
            const pClose = findMatchingDelim(tokens, j, '(', ')');
            if (pClose !== -1) j = pClose + 1;
          }
          const supers = [];
          if (tokens[j]?.normVal === ':') {
            j++;
            while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';' && tokens[j].normVal !== 'where') {
              if (tokens[j].type === 'ident') {
                const sId = readDottedIdent(tokens, j);
                supers.push(lastTypeSegment(sId.value));
                j = skipGenericArgs(tokens, sId.next);
              } else j++;
            }
          }
          while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') j++;
          types.push({ name: typeName, qualifiedName: qualified, isExtension: mods.has('partial'), extendsOrImplements: supers });
          if (tokens[j]?.normVal === '{') {
            const close = findMatchingDelim(tokens, j, '{', '}');
            if (close === -1) { topContainerInfo.fallback = true; return; }
            const beforeCount = symbols.length;
            parseScope(j + 1, close, qualified, depth + 1);
            const childSpans = [];
            for (let k = beforeCount; k < symbols.length; k++) {
              if (symbols[k]._parent === qualified) {
                childSpans.push({ start: symbols[k]._startTok, end: symbols[k]._endTok, name: symbols[k].qualifiedName });
              }
            }
            symbols.push({
              name: typeName,
              qualifiedName: qualified,
              kind: tok.normVal,
              bodyHash: hashTokenSlice(tokens, declStart, close + 1, childSpans),
              startLine: tok.line,
              endLine: tokens[close].line,
              exported: !mods.has('private'),
              receiver: ownerType,
              statementCount: 0,
              cyclomatic: 1,
              _parent: ownerType,
              _startTok: declStart,
              _endTok: close + 1,
            });
            if (depth === 0) coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
            i = close + 1;
            continue;
          }
          i = j + 1;
          continue;
        }
      }
      // Method detection inside type body: `Name(...) { ... }` or `Name(...) => ...;`
      if (ownerType && tok.type === 'ident' && !CSHARP_CTRL_KEYWORDS.has(tok.normVal) && tokens[i + 1]?.normVal === '(' && tokens[i - 1]?.normVal !== '.' && tokens[i - 1]?.normVal !== 'new') {
        const pClose = findMatchingDelim(tokens, i + 1, '(', ')');
        if (pClose !== -1) {
          let k = pClose + 1;
          while (k < end && tokens[k].normVal === 'where') {
            while (k < end && tokens[k].normVal !== '{' && tokens[k].normVal !== '=>') k++;
          }
          const mods = findSameLineMods(tokens, i);
          if (tokens[k]?.normVal === '{') {
            const close = findMatchingDelim(tokens, k, '{', '}');
            if (close === -1) { topContainerInfo.fallback = true; return; }
            const qualified = `${ownerType}.${tok.val}`;
            const metrics = measureTokenRangeMetrics(tokens, k + 1, close, 'csharp');
            symbols.push({
              name: tok.val,
              qualifiedName: qualified,
              kind: 'method',
              bodyHash: hashTokenSlice(tokens, i, close + 1),
              startLine: tok.line,
              endLine: tokens[close].line,
              exported: !mods.has('private'),
              receiver: ownerType,
              statementCount: metrics.statementCount,
              cyclomatic: metrics.cyclomatic,
              _parent: ownerType,
              _startTok: i,
              _endTok: close + 1,
            });
            i = close + 1;
            continue;
          }
          if (tokens[k]?.normVal === '=>') {
            let eEnd = k + 1;
            while (eEnd < end && tokens[eEnd].normVal !== ';') eEnd++;
            const qualified = `${ownerType}.${tok.val}`;
            const metrics = measureTokenRangeMetrics(tokens, k + 1, eEnd, 'csharp');
            symbols.push({
              name: tok.val,
              qualifiedName: qualified,
              kind: 'method',
              bodyHash: hashTokenSlice(tokens, i, Math.min(end, eEnd + 1)),
              startLine: tok.line,
              endLine: tokens[Math.min(end - 1, eEnd)].line,
              exported: !mods.has('private'),
              receiver: ownerType,
              statementCount: Math.max(1, metrics.statementCount),
              cyclomatic: metrics.cyclomatic,
              _parent: ownerType,
              _startTok: i,
              _endTok: Math.min(end, eEnd + 1),
            });
            i = eEnd + 1;
            continue;
          }
        }
      }
      // Mutable fields & `{ get; set; }` properties directly inside a type body
      if (ownerType && tok.type === 'ident' && !CSHARP_CTRL_KEYWORDS.has(tok.normVal) && tokens[i - 1]?.normVal !== '.' && tokens[i - 1]?.normVal !== '=') {
        if (tokens[i + 1]?.normVal === '{') {
          const close = findMatchingDelim(tokens, i + 1, '{', '}');
          if (close !== -1) {
            let hasSet = false;
            for (let k = i + 2; k < close; k++) if (tokens[k].normVal === 'set') hasSet = true;
            if (hasSet) fields.push({ name: tok.val, owner: ownerType, mutable: true, line: tok.line });
            i = close + 1;
            continue;
          }
        } else if (tokens[i + 1]?.normVal === ';' || tokens[i + 1]?.normVal === '=') {
          const mods = findSameLineMods(tokens, i);
          if (!mods.has('readonly') && !mods.has('const') && !mods.has('static') && !mods.has('return') && (tokens[i - 1]?.type === 'ident' || tokens[i - 1]?.normVal === '>' || tokens[i - 1]?.normVal === ']' || tokens[i - 1]?.normVal === '?')) {
            fields.push({ name: tok.val, owner: ownerType, mutable: true, line: tok.line });
          }
        }
      }
      if (tok.normVal === '{') {
        const close = findMatchingDelim(tokens, i, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        i = close + 1;
        continue;
      }
      i++;
    }
  };
  parseScope(0, n, null, 0);
}

function scanGo(rawSrc, tokens, imports, symbols, types, fields, coveredSpans, topContainerInfo, meta) {
  for (const imp of extractGoImports(rawSrc)) imports.push(imp);
  const n = tokens.length;
  let i = 0;
  while (i < n) {
    const tok = tokens[i];
    if (tok.normVal === 'package' && tokens[i + 1]?.type === 'ident') {
      meta.namespace = tokens[i + 1].val;
      i += 2;
      continue;
    }
    if (tok.normVal === 'type' && tokens[i + 1]?.type === 'ident') {
      const declStart = i;
      const typeName = tokens[i + 1].val;
      const kind = tokens[i + 2]?.normVal === 'struct' ? 'struct' : (tokens[i + 2]?.normVal === 'interface' ? 'interface' : 'type');
      types.push({ name: typeName, qualifiedName: typeName, isExtension: false, extendsOrImplements: [] });
      if (tokens[i + 3]?.normVal === '{') {
        const close = findMatchingDelim(tokens, i + 3, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        if (kind === 'struct') {
          let fd = 0;
          for (let k = i + 4; k < close; k++) {
            const kt = tokens[k];
            if (kt.normVal === '{' || kt.normVal === '(' || kt.normVal === '[') fd++;
            else if (kt.normVal === '}' || kt.normVal === ')' || kt.normVal === ']') fd = Math.max(0, fd - 1);
            else if (fd === 0 && kt.type === 'ident' && (k === i + 4 || kt.newlineBefore || tokens[k - 1]?.normVal === ';')) {
              fields.push({ name: kt.val, owner: typeName, mutable: true, line: kt.line });
            }
          }
        }
        symbols.push({
          name: typeName,
          qualifiedName: typeName,
          kind,
          bodyHash: hashTokenSlice(tokens, declStart, close + 1),
          startLine: tok.line,
          endLine: tokens[close].line,
          exported: isExportedIdent(typeName),
          receiver: null,
          statementCount: 0,
          cyclomatic: 1,
          _parent: null,
          _startTok: declStart,
          _endTok: close + 1,
        });
        coveredSpans.push({ start: declStart, end: close + 1, name: typeName });
        i = close + 1;
        continue;
      }
    }
    if (tok.normVal === 'func') {
      const declStart = i;
      let j = i + 1;
      let receiver = null;
      if (tokens[j]?.normVal === '(') {
        const rClose = findMatchingDelim(tokens, j, '(', ')');
        if (rClose !== -1) {
          for (let k = rClose - 1; k > j; k--) {
            if (tokens[k].type === 'ident') { receiver = tokens[k].val; break; }
          }
          j = rClose + 1;
        }
      }
      if (tokens[j]?.type !== 'ident') { i++; continue; }
      const name = tokens[j].val;
      j = skipGenericArgs(tokens, j + 1);
      if (tokens[j]?.normVal === '(') {
        const pClose = findMatchingDelim(tokens, j, '(', ')');
        if (pClose !== -1) j = pClose + 1;
      }
      let bodyOpen = -1;
      while (j < n) {
        if (tokens[j].normVal === '{') { bodyOpen = j; break; }
        if (tokens[j].newlineBefore && !CONTINUATION_PREV.has(tokens[j - 1]?.normVal)) break;
        j++;
      }
      if (bodyOpen !== -1) {
        const close = findMatchingDelim(tokens, bodyOpen, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        const qualified = receiver ? `${receiver}.${name}` : name;
        if (receiver) types.push({ name: receiver, isExtension: true, extendsOrImplements: [] });
        const metrics = measureTokenRangeMetrics(tokens, bodyOpen + 1, close, 'go');
        symbols.push({
          name,
          qualifiedName: qualified,
          kind: receiver ? 'method' : 'function',
          bodyHash: hashTokenSlice(tokens, declStart, close + 1),
          startLine: tok.line,
          endLine: tokens[close].line,
          exported: isExportedIdent(name),
          receiver,
          statementCount: metrics.statementCount,
          cyclomatic: metrics.cyclomatic,
          _parent: null,
          _startTok: declStart,
          _endTok: close + 1,
        });
        coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
        i = close + 1;
        continue;
      }
    }
    i++;
  }
}

function scanRust(tokens, imports, symbols, types, fields, coveredSpans, topContainerInfo) {
  const n = tokens.length;
  const parseScope = (start, end, ownerType, depth) => {
    let i = start;
    while (i < end) {
      const tok = tokens[i];
      if (tok.normVal === 'use') {
        const pRes = readRustPath(tokens, i + 1);
        if (pRes.value) imports.push(pRes.value);
        i = Math.max(i + 1, pRes.next);
        continue;
      }
      if (tok.normVal === 'mod' && tokens[i + 1]?.type === 'ident') {
        const modName = tokens[i + 1].val;
        if (tokens[i + 2]?.normVal === ';') {
          imports.push(`mod::${modName}`);
          i += 3;
          continue;
        }
        if (tokens[i + 2]?.normVal === '{') {
          const close = findMatchingDelim(tokens, i + 2, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          parseScope(i + 3, close, ownerType, depth);
          i = close + 1;
          continue;
        }
      }
      if (tok.normVal === 'impl' && depth === 0) {
        const declStart = i;
        let j = skipGenericArgs(tokens, i + 1);
        let first = readRustPath(tokens, j);
        j = skipGenericArgs(tokens, first.next);
        let targetRaw = first.value;
        if (tokens[j]?.normVal === 'for') {
          const second = readRustPath(tokens, j + 1);
          targetRaw = second.value;
          j = skipGenericArgs(tokens, second.next);
        }
        while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') j++;
        if (tokens[j]?.normVal === '{') {
          const close = findMatchingDelim(tokens, j, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          const targetName = lastTypeSegment(targetRaw);
          types.push({ name: targetName, isExtension: true, extendsOrImplements: [] });
          parseScope(j + 1, close, targetName, depth + 1);
          coveredSpans.push({ start: declStart, end: close + 1, name: `impl:${targetName}` });
          i = close + 1;
          continue;
        }
      }
      if (['struct', 'enum', 'trait'].includes(tok.normVal) && tokens[i + 1]?.type === 'ident') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        const typeName = tokens[i + 1].val;
        const qualified = ownerType ? `${ownerType}.${typeName}` : typeName;
        let j = skipGenericArgs(tokens, i + 2);
        while (j < end && tokens[j].normVal !== '{' && tokens[j].normVal !== ';') j++;
        types.push({ name: typeName, qualifiedName: qualified, isExtension: false, extendsOrImplements: [] });
        if (tokens[j]?.normVal === '{') {
          const close = findMatchingDelim(tokens, j, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          if (tok.normVal === 'struct') {
            let fd = 0;
            for (let k = j + 1; k < close; k++) {
              const kt = tokens[k];
              if (kt.normVal === '{' || kt.normVal === '(' || kt.normVal === '[' || kt.normVal === '<') fd++;
              else if (kt.normVal === '}' || kt.normVal === ')' || kt.normVal === ']' || kt.normVal === '>') fd = Math.max(0, fd - 1);
              else if (fd === 0 && kt.type === 'ident' && tokens[k + 1]?.normVal === ':') {
                fields.push({ name: kt.val, owner: qualified, mutable: true, line: kt.line });
              }
            }
          }
          const beforeCount = symbols.length;
          if (tok.normVal === 'trait') parseScope(j + 1, close, qualified, depth + 1);
          const childSpans = [];
          for (let k = beforeCount; k < symbols.length; k++) {
            if (symbols[k]._parent === qualified) {
              childSpans.push({ start: symbols[k]._startTok, end: symbols[k]._endTok, name: symbols[k].qualifiedName });
            }
          }
          symbols.push({
            name: typeName,
            qualifiedName: qualified,
            kind: tok.normVal,
            bodyHash: hashTokenSlice(tokens, declStart, close + 1, childSpans),
            startLine: tok.line,
            endLine: tokens[close].line,
            exported: mods.has('pub'),
            receiver: ownerType,
            statementCount: 0,
            cyclomatic: 1,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: close + 1,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
          i = close + 1;
          continue;
        }
        symbols.push({
          name: typeName,
          qualifiedName: qualified,
          kind: tok.normVal,
          bodyHash: hashTokenSlice(tokens, declStart, Math.min(end, j + 1)),
          startLine: tok.line,
          endLine: tokens[Math.min(end - 1, j)].line,
          exported: mods.has('pub'),
          receiver: ownerType,
          statementCount: 0,
          cyclomatic: 1,
          _parent: ownerType,
          _startTok: declStart,
          _endTok: Math.min(end, j + 1),
        });
        if (depth === 0) coveredSpans.push({ start: declStart, end: Math.min(end, j + 1), name: qualified });
        i = j + 1;
        continue;
      }
      if (tok.normVal === 'fn' && tokens[i + 1]?.type === 'ident') {
        const mods = findPrevLineModifiers(tokens, i);
        const declStart = i;
        const name = tokens[i + 1].val;
        let j = skipGenericArgs(tokens, i + 2);
        if (tokens[j]?.normVal === '(') {
          const pClose = findMatchingDelim(tokens, j, '(', ')');
          if (pClose !== -1) j = pClose + 1;
        }
        let bodyOpen = -1;
        while (j < end) {
          if (tokens[j].normVal === '{') { bodyOpen = j; break; }
          if (tokens[j].normVal === ';') break;
          j++;
        }
        if (bodyOpen !== -1) {
          const close = findMatchingDelim(tokens, bodyOpen, '{', '}');
          if (close === -1) { topContainerInfo.fallback = true; return; }
          const qualified = ownerType ? `${ownerType}.${name}` : name;
          const metrics = measureTokenRangeMetrics(tokens, bodyOpen + 1, close, 'rust');
          symbols.push({
            name,
            qualifiedName: qualified,
            kind: ownerType ? 'method' : 'function',
            bodyHash: hashTokenSlice(tokens, declStart, close + 1),
            startLine: tok.line,
            endLine: tokens[close].line,
            exported: mods.has('pub'),
            receiver: ownerType,
            statementCount: metrics.statementCount,
            cyclomatic: metrics.cyclomatic,
            _parent: ownerType,
            _startTok: declStart,
            _endTok: close + 1,
          });
          if (depth === 0) coveredSpans.push({ start: declStart, end: close + 1, name: qualified });
          i = close + 1;
          continue;
        }
      }
      if (tok.normVal === '{') {
        const close = findMatchingDelim(tokens, i, '{', '}');
        if (close === -1) { topContainerInfo.fallback = true; return; }
        i = close + 1;
        continue;
      }
      i++;
    }
  };
  parseScope(0, n, null, 0);
}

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
