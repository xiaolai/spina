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

export const SWIFT_RE = /\.swift$/i;
export const KOTLIN_RE = /\.kts?$/i;
export const CSHARP_RE = /\.cs$/i;
export const GO_RE = /\.go$/i;
export const RUST_RE = /\.rs$/i;
export const ETS_RE = /\.ets$/i;
export const TS_JS_RE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;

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
export function tokenizeCode(src, lang) {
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

export function findMatchingDelim(tokens, openIdx, openChar, closeChar) {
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

export function hashTokenSlice(tokens, start, end, excludedSpans = []) {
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

export const CONTINUATION_PREV = new Set([
  '.', ',', '=', '+', '-', '*', '/', '%', ':', '?', '->', '=>', '&&', '||', '??', '?:', '::',
  '==', '!=', '<', '>', '<=', '>=', '&', '|', '^', '!', '~', '(', '[', '{',
]);
export const CONTINUATION_NEXT = new Set([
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
export function measureTokenRangeMetrics(tokens, start, end, lang) {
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

export function readDottedIdent(tokens, idx) {
  if (idx >= tokens.length || tokens[idx].type !== 'ident') return { value: '', next: idx };
  let val = tokens[idx].val;
  let j = idx + 1;
  while (j + 1 < tokens.length && tokens[j].normVal === '.' && (tokens[j + 1].type === 'ident' || tokens[j + 1].normVal === '*')) {
    val += `.${tokens[j + 1].val}`;
    j += 2;
  }
  return { value: val, next: j };
}

export function readRustPath(tokens, idx) {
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

export function skipGenericArgs(tokens, idx) {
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

export function skipAttributes(tokens, idx, lang) {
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

export const MODIFIER_WORDS = new Set([
  'public', 'private', 'fileprivate', 'internal', 'protected', 'open', 'static', 'final', 'abstract',
  'override', 'virtual', 'sealed', 'partial', 'async', 'unsafe', 'const', 'extern', 'pub', 'mutating',
  'nonmutating', 'inline', 'suspend', 'operator', 'infix', 'tailrec', 'reified', 'data', 'enum', 'annotation',
  'convenience', 'required', 'dynamic', 'lazy', 'weak', 'unowned', 'mut', 'class', 'new', 'readonly', 'volatile',
]);

export function findPrevLineModifiers(tokens, declIdx, lookback = 10) {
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

export function lastTypeSegment(raw) {
  const clean = String(raw ?? '').replace(/[?*!]+$/, '').trim();
  const parts = clean.split(/[.:]/).filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : clean;
}

export function isExportedIdent(name) {
  return typeof name === 'string' && /^[A-Z]/.test(name);
}

/** Check if a Swift `var` declaration with a `{ ... }` body is a computed getter (not stored mutable state). */
export function isSwiftComputedVar(tokens, braceOpenIdx, braceCloseIdx) {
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

