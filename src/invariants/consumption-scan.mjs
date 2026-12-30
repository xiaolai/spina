/**
 * Polyglot comment stripping, Apple `#if os(...)` directive filtering,
 * and string literal scanning for `INV_CONTRACT_CONSUMPTION`.
 */

import { langForPath, maskStrings, stripComments } from '../kernel/lexer.mjs';

export const POLICY_MAP = Object.freeze({ unprovisioned: 0, warn: 1, enforce: 2 });
export const GENERATED_DIR_RE = /(?:^|\/)[Gg]enerated\//;
export const TEST_DIR_RE = /(?:^|\/)(?:tests?|__tests__|androidTest|cypress|e2e|integrationTest|uiTest|ohosTest)\//i;
export const TEST_FILE_RE = /(?:\.(?:test|spec|cy|e2e)\.[cm]?[jt]sx?|(?:Tests?|Test)\.(?:swift|kt|java|cs|ets)|_test\.(?:go|rs))$/;
export const SCANNABLE_EXT_RE = /\.(?:swift|m|mm|h|hpp|c|cpp|cc|kt|java|xml|gradle|kts|ets|ts|mts|cts|tsx|js|jsx|mjs|cjs|css|html|json|json5|cs|xaml|csproj|props|rs|go|toml|po|resw)$/;
export const CODE_LANG_EXT_RE = /\.(?:swift|m|mm|h|hpp|c|cpp|cc|kt|kts|java|gradle|ets|ts|mts|cts|tsx|js|jsx|mjs|cjs|cs|rs|go)$/;
export const APPLE_CODE_EXT_RE = /\.(?:swift|m|mm|h|hpp)$/;
export const XML_EXT_RE = /\.(?:xml|xaml|html|csproj|props|resw)$/;

function stripCssComments(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  let quote = '';
  while (i < n) {
    const ch = src[i];
    if (quote) {
      out += ch;
      if (ch === '\\' && i + 1 < n) { out += src[++i]; }
      else if (ch === quote) quote = '';
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      i++;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        if (src[i] === '\n') out += '\n';
        i++;
      }
      i += 2;
      out += ' ';
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function stripTomlComments(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    if (src.startsWith('"""', i)) {
      const end = src.indexOf('"""', i + 3);
      const stop = end === -1 ? n : end + 3;
      out += src.slice(i, stop);
      i = stop;
      continue;
    }
    if (src.startsWith("'''", i)) {
      const end = src.indexOf("'''", i + 3);
      const stop = end === -1 ? n : end + 3;
      out += src.slice(i, stop);
      i = stop;
      continue;
    }
    const ch = src[i];
    if (ch === '"') {
      out += src[i++];
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) { out += src[i] + src[i + 1]; i += 2; continue; }
        const c = src[i++];
        out += c;
        if (c === '"') break;
      }
      continue;
    }
    if (ch === "'") {
      out += src[i++];
      while (i < n) {
        const c = src[i++];
        out += c;
        if (c === "'" || c === '\n') break;
      }
      continue;
    }
    if (ch === '#') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    out += src[i++];
  }
  return out;
}

function stripPoComments(src) {
  return src.split(/\r?\n/).map((line) => (/^\s*#/.test(line) ? '' : line)).join('\n');
}

function langForConsumption(rel) {
  if (rel.endsWith('.kts')) return 'kotlin';
  if (rel.endsWith('.gradle') || rel.endsWith('.json5')) return 'c';
  return langForPath(rel);
}

function maskCssStrings(src, { keepImportUrls = true } = {}) {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === '"' || ch === "'") {
      const q = ch;
      const start = i;
      const before = src.slice(Math.max(0, start - 32), start);
      const keep = keepImportUrls && (/@import\s+$/i.test(before) || /(?:@import\s+)?url\s*\(\s*$/i.test(before));
      let j = i + 1;
      while (j < n) {
        if (src[j] === '\\' && j + 1 < n) { j += 2; continue; }
        if (src[j++] === q) break;
      }
      out += keep ? src.slice(start, j) : `${q}${q}`;
      i = j;
      continue;
    }
    out += src[i++];
  }
  return out;
}

export function stripForConsumption(rel, raw) {
  if (CODE_LANG_EXT_RE.test(rel)) {
    const lang = langForConsumption(rel);
    const stripped = stripComments(raw, { lang });
    return { stripped, codeOnly: maskStrings(stripped, { lang }), lang };
  }
  if (rel.endsWith('.json5')) {
    return { stripped: stripComments(raw, { lang: 'c' }), codeOnly: '', lang: 'c' };
  }
  if (rel.endsWith('.toml')) {
    return { stripped: stripTomlComments(raw), codeOnly: '', lang: 'toml' };
  }
  if (rel.endsWith('.po')) {
    return { stripped: stripPoComments(raw), codeOnly: '', lang: 'po' };
  }
  if (rel.endsWith('.css')) {
    const rawCss = stripCssComments(raw);
    return { stripped: maskCssStrings(rawCss, { keepImportUrls: true }), codeOnly: maskCssStrings(rawCss, { keepImportUrls: false }), lang: 'css' };
  }
  if (XML_EXT_RE.test(rel)) {
    return { stripped: raw.replace(/<!--[\s\S]*?-->/g, ' '), codeOnly: '', lang: 'xml' };
  }
  return { stripped: raw, codeOnly: '', lang: 'data' };
}

function evalAppleCondExpr(expr, targetPlatform) {
  const tokens = [];
  let i = 0;
  while (i < expr.length) {
    if (/\s/.test(expr[i])) { i++; continue; }
    if (expr.startsWith('&&', i)) { tokens.push('&&'); i += 2; continue; }
    if (expr.startsWith('||', i)) { tokens.push('||'); i += 2; continue; }
    if ('()!'.includes(expr[i])) { tokens.push(expr[i++]); continue; }
    const m = /^[A-Za-z_][A-Za-z0-9_]*(?:\s*\(\s*[A-Za-z0-9_]+\s*\))?/.exec(expr.slice(i));
    if (m) { tokens.push(m[0].replace(/\s+/g, '')); i += m[0].length; continue; }
    return null;
  }
  let pos = 0;
  const evalAtom = (tok) => {
    const osM = /^os\(([A-Za-z0-9_]+)\)$/.exec(tok);
    if (osM) {
      const name = osM[1];
      if (name === 'macOS' || name === 'OSX') return targetPlatform === 'macos';
      if (name === 'iOS') return targetPlatform === 'ios';
      if (['tvOS', 'watchOS', 'visionOS', 'Linux', 'Windows', 'Android'].includes(name)) return false;
      return null;
    }
    if (tok === 'TARGET_OS_OSX') return targetPlatform === 'macos';
    if (tok === 'TARGET_OS_IOS' || tok === 'TARGET_OS_IPHONE') return targetPlatform === 'ios';
    if (['TARGET_OS_TV', 'TARGET_OS_WATCH', 'TARGET_OS_VISION'].includes(tok)) return false;
    return null;
  };
  const parsePrimary = () => {
    const t = tokens[pos++];
    if (t === '(') {
      const v = parseOr();
      if (tokens[pos] === ')') pos++;
      return v;
    }
    if (t === '!') {
      const v = parsePrimary();
      return v === null ? null : !v;
    }
    if (!t) return null;
    return evalAtom(t);
  };
  const parseAnd = () => {
    let left = parsePrimary();
    while (tokens[pos] === '&&') {
      pos++;
      const right = parsePrimary();
      if (left === false || right === false) left = false;
      else if (left === true && right === true) left = true;
      else left = null;
    }
    return left;
  };
  const parseOr = () => {
    let left = parseAnd();
    while (tokens[pos] === '||') {
      pos++;
      const right = parseAnd();
      if (left === true || right === true) left = true;
      else if (left === false && right === false) left = false;
      else left = null;
    }
    return left;
  };
  const res = parseOr();
  return pos === tokens.length ? res : null;
}

export function filterApplePlatformDirectives(src, targetPlatform) {
  const lines = src.split('\n');
  const stack = [];
  const isParentActive = () => stack.every((f) => f.branchActive);
  const out = [];
  for (const line of lines) {
    const trimmed = line.trim();
    const ifM = /^#(if|ifdef|ifndef)\s+(.+)$/.exec(trimmed);
    if (ifM) {
      const kw = ifM[1];
      const rawExpr = ifM[2].trim();
      const parentOn = isParentActive();
      const cond = kw === 'ifdef'
        ? evalAppleCondExpr(rawExpr, targetPlatform)
        : kw === 'ifndef'
          ? (() => { const v = evalAppleCondExpr(rawExpr, targetPlatform); return v === null ? null : !v; })()
          : evalAppleCondExpr(rawExpr, targetPlatform);
      const branchActive = parentOn && cond !== false;
      stack.push({ parentOn, anyTaken: cond === true, indeterminate: cond === null, branchActive });
      continue;
    }
    const elifM = /^#(?:elseif|elif)\s+(.+)$/.exec(trimmed);
    if (elifM && stack.length > 0) {
      const top = stack[stack.length - 1];
      const cond = evalAppleCondExpr(elifM[1].trim(), targetPlatform);
      if (top.anyTaken) {
        top.branchActive = false;
      } else {
        top.branchActive = top.parentOn && cond !== false;
        if (cond === true) top.anyTaken = true;
        else if (cond === null) top.indeterminate = true;
      }
      continue;
    }
    if (/^#else\b/.test(trimmed) && stack.length > 0) {
      const top = stack[stack.length - 1];
      top.branchActive = top.parentOn && !top.anyTaken;
      continue;
    }
    if (/^#endif\b/.test(trimmed) && stack.length > 0) {
      stack.pop();
      continue;
    }
    if (isParentActive()) out.push(line);
  }
  return out.join('\n');
}

function unescapeLiteral(raw) {
  return raw.replace(/\\(['"\\nrt])/g, (_, c) => ({ n: '\n', r: '\r', t: '\t' })[c] ?? c);
}

/**
 * Scan comment-stripped source at code level (skipping inert string & template literals)
 * and collect `{ before, stmtBefore, value, after }` for quoted string literals in code expressions.
 */
export function scanCodeStringLiterals(src, lang) {
  const hits = [];
  let i = 0;
  let stmtStart = 0;
  let braceDepth = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === ';' || ((ch === '{' || ch === '}') && lang !== 'swift')) {
      if (ch === '{') {
        const prevStmt = src.slice(stmtStart, i).trimStart();
        braceDepth++;
        if (!/^(?:import|export)\b/.test(prevStmt)) stmtStart = i + 1;
      } else if (ch === '}') {
        if (braceDepth > 0) braceDepth--;
        if (!/^\s*from\b/.test(src.slice(i + 1, i + 24))) stmtStart = i + 1;
      } else {
        stmtStart = i + 1;
      }
      i++;
      continue;
    }
    if (ch === '\n' && braceDepth === 0) {
      // Advance statement boundary unless line ends mid-import/export or next line begins with `from`.
      const tail = src.slice(stmtStart, i).trim();
      const nextLineStartsFrom = /^\s*from\b/.test(src.slice(i + 1, i + 24));
      if (tail && !nextLineStartsFrom && !/\b(?:import|export|from)\s*$/.test(tail) && !/[{,]$/.test(tail)) {
        stmtStart = i + 1;
      }
      i++;
      continue;
    }
    if (ch === '`') {
      i++;
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) { i += 2; continue; }
        if (src[i] === '`') { i++; break; }
        i++;
      }
      continue;
    }
    if (lang === 'swift' && ch === '#') {
      let j = i;
      while (j < n && src[j] === '#') j++;
      if (src[j] === '"') {
        const isMulti = src.startsWith('"""', j) && (src[j + 3] === '\n' || src[j + 3] === '\r');
        const close = '"'.repeat(isMulti ? 3 : 1) + '#'.repeat(j - i);
        const end = src.indexOf(close, j + (isMulti ? 3 : 1));
        i = end === -1 ? n : end + close.length;
        continue;
      }
    }
    if (ch === '"' || ch === "'") {
      if (lang === 'rust' && ch === "'" && i + 2 < n && src[i + 2] !== "'" && src[i + 1] !== '\\') {
        i++;
        continue;
      }
      const q = ch;
      const start = i;
      i++;
      let raw = '';
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) { raw += src[i] + src[i + 1]; i += 2; continue; }
        if (src[i] === q) { i++; break; }
        if (src[i] === '\n') break;
        raw += src[i++];
      }
      const before = src.slice(Math.max(0, start - 256), start);
      const stmtBefore = src.slice(stmtStart, start);
      const after = src.slice(i, Math.min(n, i + 32));
      hits.push({ before, stmtBefore, value: unescapeLiteral(raw), after, quote: q });
      continue;
    }
    i++;
  }
  return hits;
}

