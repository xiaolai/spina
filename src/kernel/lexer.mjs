/**
 * Shared string- and comment-aware lexer for JS/TS/Swift/Kotlin/ArkTS/C#/C/C++/Rust/Go.
 * Handles nested comments (Rust/Swift/Kotlin), Rust/Swift raw strings, JS regex/template
 * literals and line terminators, Go backtick/interpreted imports, and rune literals.
 */

export function langForPath(p) {
  if (p.endsWith('.rs')) return 'rust';
  if (p.endsWith('.go')) return 'go';
  if (p.endsWith('.swift')) return 'swift';
  if (p.endsWith('.kt')) return 'kotlin';
  if (/\.(?:js|mjs|cjs|jsx|ts|tsx|ets)$/.test(p)) return 'js';
  return 'c';
}

const isJsTerm = (c) => c === '\n' || c === '\r' || c === '\u2028' || c === '\u2029';
const isIdentCode = (cc) => (cc >= 48 && cc <= 57) || (cc >= 65 && cc <= 90) || (cc >= 97 && cc <= 122) || cc === 95 || cc === 36;
const isIdentCh = (c) => c !== undefined && isIdentCode(c.charCodeAt(0));
const isWsCode = (cc) => cc === 32 || cc === 9 || cc === 10 || cc === 13 || cc === 12 || cc === 11 || cc === 160 || cc === 0x2028 || cc === 0x2029 || cc === 0xfeff;
const isWsCh = (c) => {
  const cc = c.charCodeAt(0);
  return cc <= 160 ? isWsCode(cc) : /\s/.test(c);
};
const REGEX_PREV_KW = new Set(['return', 'throw', 'case', 'typeof', 'void', 'delete', 'in', 'of', 'new', 'await', 'yield', 'else', 'do']);
const CTRL_COND_KW = new Set(['if', 'while', 'for', 'with']);

export function stripComments(src, { lang = 'c' } = {}) {
  const chunks = [];
  let flushFrom = 0;
  let i = 0;
  const n = src.length;
  const nestComments = lang === 'rust' || lang === 'swift' || lang === 'kotlin';
  let prevSig = '';
  let prevWord = '';
  let lastWordBeforeParen = '';
  const parenStack = [];
  let afterCtrlParen = false;
  const tplStack = [];

  const replaceSpan = (start, end, replacement = '') => {
    if (start > flushFrom) chunks.push(src.slice(flushFrom, start));
    if (replacement) chunks.push(replacement);
    flushFrom = end;
  };

  const scanTemplate = () => {
    while (i < n) {
      if (lang === 'js' && src[i] === '\\' && i + 1 < n) { i += 2; continue; }
      if (lang === 'js' && src[i] === '$' && src[i + 1] === '{') { i += 2; tplStack.push(0); prevSig = '{'; prevWord = ''; return; }
      const c = src[i++];
      if (c === '`') { prevSig = '`'; prevWord = ''; return; }
    }
  };

  const readQuoted = (q, stopAtNl) => {
    i++;
    while (i < n) {
      if (src[i] === '\\' && i + 1 < n) { i += 2; continue; }
      const c = src[i++];
      if (c === q || (stopAtNl && c === '\n')) break;
    }
    prevSig = q;
    prevWord = '';
  };

  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];

    if (ch === '/' && next === '/') {
      const cStart = i;
      while (i < n && !(lang === 'js' ? isJsTerm(src[i]) : src[i] === '\n')) i++;
      replaceSpan(cStart, i);
      continue;
    }
    if (ch === '/' && next === '*') {
      const cStart = i;
      i += 2;
      let depth = 1;
      const kept = [];
      while (i < n && depth > 0) {
        if (nestComments && src[i] === '/' && src[i + 1] === '*') { depth++; i += 2; }
        else if (src[i] === '*' && src[i + 1] === '/') { depth--; i += 2; }
        else { if (lang === 'js' ? isJsTerm(src[i]) : src[i] === '\n') kept.push(src[i]); i++; }
      }
      kept.push(' ');
      replaceSpan(cStart, i, kept.join(''));
      continue;
    }
    // Rust raw strings `r#"..."#` / `br#"..."#`
    if (lang === 'rust' && (ch === 'r' || (ch === 'b' && next === 'r'))) {
      let j = ch === 'b' ? i + 2 : i + 1;
      let hashes = 0;
      while (j < n && src[j] === '#') { hashes++; j++; }
      if (src[j] === '"') {
        const close = '"' + '#'.repeat(hashes);
        const end = src.indexOf(close, j + 1);
        i = end === -1 ? n : end + close.length;
        prevSig = '"';
        prevWord = '';
        continue;
      }
    }
    // Swift raw strings `#"..."#` and multiline `#"""..."""#`
    if (lang === 'swift' && ch === '#') {
      let j = i;
      while (j < n && src[j] === '#') j++;
      if (src[j] === '"') {
        const isMulti = src.startsWith('"""', j) && (src[j + 3] === '\n' || src[j + 3] === '\r');
        const openLen = isMulti ? 3 : 1;
        const close = '"'.repeat(openLen) + '#'.repeat(j - i);
        const end = src.indexOf(close, j + openLen);
        i = end === -1 ? n : end + close.length;
        prevSig = '"'; prevWord = '';
        continue;
      }
    }
    // C# verbatim strings `@"..."` (doubled quotes, no backslash escapes)
    if (ch === '@' && next === '"') {
      i += 2;
      while (i < n) {
        if (src[i] === '"' && src[i + 1] === '"') { i += 2; continue; }
        const c = src[i++];
        if (c === '"') break;
      }
      prevSig = '"'; prevWord = ''; afterCtrlParen = false;
      continue;
    }
    // Swift/Kotlin triple-quoted strings `"""..."""`
    if ((lang === 'swift' || lang === 'kotlin') && src.startsWith('"""', i)) {
      const end = src.indexOf('"""', i + 3);
      i = end === -1 ? n : end + 3;
      prevSig = '"'; prevWord = ''; afterCtrlParen = false;
      continue;
    }
    // JS regex literal after expression-prefix punctuation/keyword or control-flow `if (...)`
    if (lang === 'js' && ch === '/' && next !== '/' && next !== '*'
      && (prevSig === '' || '=(,[{:!&|?};+-*%^~<>'.includes(prevSig) || REGEX_PREV_KW.has(prevWord) || afterCtrlParen)) {
      afterCtrlParen = false;
      i++;
      let inCls = false;
      while (i < n && !isJsTerm(src[i])) {
        if (src[i] === '\\' && i + 1 < n) { i += 2; continue; }
        const c = src[i++];
        if (c === '[') inCls = true;
        else if (c === ']') inCls = false;
        else if (c === '/' && !inCls) break;
      }
      prevSig = '/';
      prevWord = '';
      continue;
    }
    if (ch === '"') { readQuoted('"', false); continue; }
    if (ch === '`') { i++; scanTemplate(); continue; }
    if (lang === 'js' && tplStack.length > 0) {
      if (ch === '{') tplStack[tplStack.length - 1]++;
      else if (ch === '}') {
        if (tplStack[tplStack.length - 1] === 0) { tplStack.pop(); i++; scanTemplate(); continue; }
        tplStack[tplStack.length - 1]--;
      }
    }
    if (ch === "'") {
      if (lang === 'rust') {
        if (next === '\\') {
          let j = i + 2;
          while (j < n && j < i + 10 && src[j] !== "'" && src[j] !== '\n') j++;
          if (j < n && src[j] === "'") { i = j + 1; prevSig = "'"; prevWord = ''; continue; }
        } else if (i + 2 < n && src[i + 2] === "'") {
          i += 3; prevSig = "'"; prevWord = ''; continue;
        }
        i++; prevSig = "'"; prevWord = ''; continue;
      }
      readQuoted("'", true);
      continue;
    }
    if (isIdentCh(ch)) {
      let j = i;
      while (j < n && isIdentCh(src[j])) j++;
      prevWord = src.slice(i, j);
      lastWordBeforeParen = prevWord;
      prevSig = prevWord[prevWord.length - 1];
      afterCtrlParen = false;
      i = j;
      continue;
    }
    if (lang === 'js') {
      if (ch === '(') { parenStack.push(CTRL_COND_KW.has(lastWordBeforeParen)); lastWordBeforeParen = ''; afterCtrlParen = false; }
      else if (ch === ')') { afterCtrlParen = Boolean(parenStack.pop()); }
      else if (!isWsCh(ch)) { lastWordBeforeParen = ''; afterCtrlParen = false; }
    }
    if (!isWsCh(ch)) { prevSig = ch; prevWord = ''; }
    i++;
  }
  if (flushFrom === 0) return src;
  if (n > flushFrom) chunks.push(src.slice(flushFrom, n));
  return chunks.join('');
}

function decodeGoString(lit) {
  if (lit.startsWith('`')) return lit.slice(1, -1);
  const raw = lit.slice(1, -1);
  const bytes = [];
  const pushStr = (s) => { for (const b of Buffer.from(s, 'utf8')) bytes.push(b); };
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] !== '\\' || i + 1 >= raw.length) {
      const cp = raw.codePointAt(i);
      pushStr(String.fromCodePoint(cp));
      if (cp > 0xffff) i++;
      continue;
    }
    const c = raw[++i];
    if (c === 'x' && /^[0-9A-Fa-f]{2}/.test(raw.slice(i + 1))) { bytes.push(parseInt(raw.slice(i + 1, i + 3), 16)); i += 2; }
    else if (/[0-7]/.test(c) && /^[0-7]{2}/.test(raw.slice(i + 1))) { bytes.push(parseInt(raw.slice(i, i + 3), 8)); i += 2; }
    else if (c === 'u' && /^[0-9A-Fa-f]{4}/.test(raw.slice(i + 1))) { pushStr(String.fromCharCode(parseInt(raw.slice(i + 1, i + 5), 16))); i += 4; }
    else if (c === 'U' && /^[0-9A-Fa-f]{8}/.test(raw.slice(i + 1))) {
      const cp = parseInt(raw.slice(i + 1, i + 9), 16);
      pushStr(cp <= 0x10ffff ? String.fromCodePoint(cp) : '\\U' + raw.slice(i + 1, i + 9));
      i += 8;
    } else pushStr(({ n: '\n', r: '\r', t: '\t', '\\': '\\', '"': '"' })[c] ?? c);
  }
  return Buffer.from(bytes).toString('utf8');
}

/** Extract unique decoded Go import paths from actual Go tokens (never inside strings). */
export function extractGoImports(goSource) {
  const s = stripComments(goSource, { lang: 'go' });
  const imports = [];
  let i = 0;
  const n = s.length;
  const skipWs = () => { while (i < n && (s[i] === ' ' || s[i] === '\t' || s[i] === '\r')) i++; };
  const readLit = () => {
    const q = s[i];
    if (q !== '"' && q !== '`') return null;
    const start = i++;
    while (i < n) {
      if (q === '"' && s[i] === '\\' && i + 1 < n) { i += 2; continue; }
      if (s[i++] === q) return s.slice(start, i);
    }
    return null;
  };
  let atStmtStart = true;
  while (i < n) {
    const ch = s[i];
    if (ch === '\n' || ch === ';') { atStmtStart = true; i++; continue; }
    if (ch === ' ' || ch === '\t' || ch === '\r') { i++; continue; }
    if (ch === '"' || ch === '`') { readLit(); atStmtStart = false; continue; }
    if (ch === "'") { i++; while (i < n) { if (s[i] === '\\') i += 2; else if (s[i++] === "'") break; } atStmtStart = false; continue; }
    if (atStmtStart && s.startsWith('import', i) && !/[\p{L}\p{N}_]/u.test(s[i + 6] ?? '')) {
      i += 6;
      skipWs();
      if (s[i] === '(') {
        i++;
        while (i < n) {
          skipWs();
          if (s[i] === ')') break;
          if (s[i] === '"' || s[i] === '`') { const lit = readLit(); if (lit) imports.push(decodeGoString(lit)); }
          else i++;
        }
        if (s[i] === ')') i++;
      } else {
        if (s[i] === '.') i++;
        else if (/[\p{L}_]/u.test(s[i] ?? '')) { while (i < n && /[\p{L}\p{N}_]/u.test(s[i])) i++; }
        skipWs();
        const lit = readLit();
        if (lit) imports.push(decodeGoString(lit));
      }
      atStmtStart = false;
      continue;
    }
    atStmtStart = false;
    i++;
  }
  return [...new Set(imports)];
}

/** Replace quoted/template string literal contents while keeping executable interpolations, Rust lifetimes, and JS regex literals intact. */
export function maskStrings(s, { lang = 'c' } = {}) {
  const outChunks = [];
  let flushFrom = 0;
  const replaceSpan = (start, end, replacement = '') => {
    if (start > flushFrom) outChunks.push(s.slice(flushFrom, start));
    if (replacement) outChunks.push(replacement);
    flushFrom = end;
  };
  let prevSig = '';
  let prevWord = '';
  let lastWordBeforeParen = '';
  const parenStack = [];
  let afterCtrlParen = false;
  const n = s.length;
  let i = 0;

  const scanInterp = (closeChar, startIdx) => {
    let j = startIdx;
    let d = 1;
    let pSig = '';
    let pWord = '';
    let lastWordBeforeP = '';
    const pStack = [];
    let afterCtrlP = false;
    while (j < n && d > 0) {
      const c = s[j];
      const c1 = s[j + 1];
      if (c === '/' && c1 === '/') { while (j < n && s[j] !== '\n') j++; continue; }
      if (c === '/' && c1 === '*') { j += 2; while (j < n && !(s[j] === '*' && s[j + 1] === '/')) j++; j += 2; continue; }
      // JS regex literal inside `${ ... }` interpolation.
      if (lang === 'js' && c === '/' && c1 !== '/' && c1 !== '*'
        && (pSig === '' || '=(,[{:!&|?};+-*%^~<>'.includes(pSig) || REGEX_PREV_KW.has(pWord) || afterCtrlP)) {
        afterCtrlP = false;
        j++;
        let inCls = false;
        while (j < n && !isJsTerm(s[j])) {
          if (s[j] === '\\' && j + 1 < n) { j += 2; continue; }
          const rc = s[j++];
          if (rc === '[') inCls = true;
          else if (rc === ']') inCls = false;
          else if (rc === '/' && !inCls) break;
        }
        pSig = '/'; pWord = '';
        continue;
      }
      // Rust raw strings `r#"..."#` / `br#"..."#` inside interpolation.
      if (lang === 'rust' && (c === 'r' || (c === 'b' && c1 === 'r'))) {
        let k = c === 'b' ? j + 2 : j + 1;
        let hashes = 0;
        while (k < n && s[k] === '#') { hashes++; k++; }
        if (s[k] === '"') {
          const close = '"' + '#'.repeat(hashes);
          const end = s.indexOf(close, k + 1);
          j = end === -1 ? n : end + close.length;
          pSig = '"'; pWord = ''; afterCtrlP = false;
          continue;
        }
      }
      // Swift raw strings `#"..."#` and `#"""..."""#` inside interpolation (supports nested `\#(...)`).
      if (lang === 'swift' && c === '#') {
        let k = j;
        while (k < n && s[k] === '#') k++;
        if (s[k] === '"') {
          const hashes = k - j;
          const isMulti = s.startsWith('"""', k) && (s[k + 3] === '\n' || s[k + 3] === '\r');
          const openLen = isMulti ? 3 : 1;
          const close = '"'.repeat(openLen) + '#'.repeat(hashes);
          const interpOpen = '\\' + '#'.repeat(hashes) + '(';
          j = k + openLen;
          while (j < n) {
            if (s.startsWith(interpOpen, j)) {
              const r = scanInterp(')', j + interpOpen.length);
              j = r.next;
              continue;
            }
            if (s.startsWith(close, j)) { j += close.length; break; }
            j++;
          }
          pSig = '"'; pWord = ''; afterCtrlP = false;
          continue;
        }
      }
      if (c === '"') {
        const prev1 = j > 0 ? s[j - 1] : '';
        const prev2 = j > 1 ? s[j - 2] : '';
        const isCsharpInterp = lang === 'c' && (prev1 === '$' || (prev1 === '@' && prev2 === '$'));
        const isCsharpVerbatim = lang === 'c' && (prev1 === '@' || (prev1 === '$' && prev2 === '@'));
        j++;
        while (j < n) {
          if (isCsharpVerbatim && s[j] === '"' && s[j + 1] === '"') { j += 2; continue; }
          if (!isCsharpVerbatim && s[j] === '\\') {
            if (lang === 'swift' && s[j + 1] === '(') {
              const r = scanInterp(')', j + 2);
              j = r.next;
              continue;
            }
            j += 2;
            continue;
          }
          if (lang === 'kotlin' && s[j] === '$' && s[j + 1] === '{') {
            const r = scanInterp('}', j + 2);
            j = r.next;
            continue;
          }
          if (isCsharpInterp && s[j] === '{') {
            if (s[j + 1] === '{') { j += 2; continue; }
            const r = scanInterp('}', j + 1);
            j = r.next;
            continue;
          }
          if (s[j++] === '"') break;
        }
        pSig = '"'; pWord = ''; afterCtrlP = false;
        continue;
      }
      if (c === "'") {
        j++;
        while (j < n) { if (s[j] === '\\') j += 2; else if (s[j++] === "'") break; }
        pSig = "'"; pWord = ''; afterCtrlP = false;
        continue;
      }
      if (c === '`') {
        j++;
        while (j < n) {
          if (s[j] === '\\') { j += 2; continue; }
          if (s[j] === '$' && s[j + 1] === '{') {
            const r = scanInterp('}', j + 2);
            j = r.next;
            continue;
          }
          if (s[j++] === '`') break;
        }
        pSig = '`'; pWord = ''; afterCtrlP = false;
        continue;
      }
      if (isIdentCh(c)) {
        let k = j;
        while (k < n && isIdentCh(s[k])) k++;
        pWord = s.slice(j, k);
        lastWordBeforeP = pWord;
        pSig = pWord[pWord.length - 1];
        afterCtrlP = false;
        j = k;
        continue;
      }
      if (lang === 'js') {
        if (c === '(') { pStack.push(CTRL_COND_KW.has(lastWordBeforeP)); lastWordBeforeP = ''; afterCtrlP = false; }
        else if (c === ')') { afterCtrlP = Boolean(pStack.pop()); }
        else if (!isWsCh(c)) { lastWordBeforeP = ''; afterCtrlP = false; }
      }
      if (!isWsCh(c)) { pSig = c; pWord = ''; }
      if (c === (closeChar === ')' ? '(' : '{')) d++;
      else if (c === closeChar) d--;
      j++;
    }
    return { next: j, inner: s.slice(startIdx, Math.max(startIdx, j - 1)) };
  };

  while (i < n) {
    const q = s[i];
    const next = s[i + 1];
    // JS regex literal (prevents `/'/g` from acting as an opening quote).
    if (lang === 'js' && q === '/' && next !== '/' && next !== '*'
      && (prevSig === '' || '=(,[{:!&|?};+-*%^~<>'.includes(prevSig) || REGEX_PREV_KW.has(prevWord) || afterCtrlParen)) {
      afterCtrlParen = false;
      i++;
      let inCls = false;
      while (i < n && !isJsTerm(s[i])) {
        if (s[i] === '\\' && i + 1 < n) { i += 2; continue; }
        const c = s[i++];
        if (c === '[') inCls = true;
        else if (c === ']') inCls = false;
        else if (c === '/' && !inCls) break;
      }
      prevSig = '/';
      prevWord = '';
      continue;
    }
    // Swift raw strings `#"..."#` and multiline `#"""..."""#` (only `\#(...)` interpolates; plain `\(` is literal).
    if (lang === 'swift' && q === '#') {
      let j = i;
      while (j < n && s[j] === '#') j++;
      if (s[j] === '"') {
        const spanStart = i;
        const hashes = j - i;
        const isMulti = s.startsWith('"""', j) && (s[j + 3] === '\n' || s[j + 3] === '\r');
        const openLen = isMulti ? 3 : 1;
        const close = '"'.repeat(openLen) + '#'.repeat(hashes);
        const interpOpen = '\\' + '#'.repeat(hashes) + '(';
        const chunks = [];
        i = j + openLen;
        while (i < n) {
          if (s.startsWith(interpOpen, i)) {
            const r = scanInterp(')', i + interpOpen.length);
            chunks.push(maskStrings(r.inner, { lang }));
            i = r.next;
            continue;
          }
          if (s.startsWith(close, i)) { i += close.length; break; }
          i++;
        }
        replaceSpan(spanStart, i, chunks.length > 0 ? `"" ${chunks.join(' ')} ` : '""');
        prevSig = '"'; prevWord = ''; afterCtrlParen = false;
        continue;
      }
    }
    if (q === '"') {
      const spanStart = i;
      const prev1 = i > 0 ? s[i - 1] : '';
      const prev2 = i > 1 ? s[i - 2] : '';
      const isCsharpInterp = lang === 'c' && (prev1 === '$' || (prev1 === '@' && prev2 === '$'));
      const isCsharpVerbatim = lang === 'c' && (prev1 === '@' || (prev1 === '$' && prev2 === '@'));
      const allowDollarBrace = lang === 'kotlin';
      const allowSwiftInterp = lang === 'swift';
      const allowCsharpBrace = isCsharpInterp;
      i++;
      const chunks = [];
      while (i < n) {
        if (isCsharpVerbatim && s[i] === '"' && s[i + 1] === '"') { i += 2; continue; }
        if (!isCsharpVerbatim && s[i] === '\\') {
          if (allowSwiftInterp && s[i + 1] === '(') {
            const r = scanInterp(')', i + 2);
            chunks.push(maskStrings(r.inner, { lang }));
            i = r.next;
            continue;
          }
          i += 2;
          continue;
        }
        if (allowDollarBrace && s[i] === '$' && s[i + 1] === '{') {
          const r = scanInterp('}', i + 2);
          chunks.push(maskStrings(r.inner, { lang }));
          i = r.next;
          continue;
        }
        if (allowCsharpBrace && s[i] === '{') {
          if (s[i + 1] === '{') { i += 2; continue; }
          const r = scanInterp('}', i + 1);
          chunks.push(maskStrings(r.inner, { lang }));
          i = r.next;
          continue;
        }
        if (s[i] === '"') { i++; break; }
        i++;
      }
      replaceSpan(spanStart, i, chunks.length > 0 ? `"" ${chunks.join(' ')} ` : '""');
      prevSig = '"'; prevWord = ''; afterCtrlParen = false;
      continue;
    }
    if (q === "'") {
      if (lang === 'rust') {
        // Distinguish Rust char literals ('a', '\n', '\x41', '\u{1f}') from lifetimes ('static).
        if (next === '\\') {
          let j = i + 2;
          while (j < n && j < i + 10 && s[j] !== "'" && s[j] !== '\n') j++;
          if (j < n && s[j] === "'") { replaceSpan(i, j + 1, '""'); i = j + 1; prevSig = "'"; prevWord = ''; continue; }
        } else if (i + 2 < n && s[i + 2] === "'") {
          replaceSpan(i, i + 3, '""'); i += 3; prevSig = "'"; prevWord = ''; continue; }
        i++; prevSig = "'"; prevWord = ''; continue;
      }
      const spanStart = i++;
      while (i < n) {
        if (s[i] === '\\') i += 2;
        else if (s[i] === "'" || s[i] === '\n') { i++; break; }
        else i++;
      }
      replaceSpan(spanStart, i, '""');
      prevSig = "'"; prevWord = ''; afterCtrlParen = false;
      continue;
    }
    if (q === '`') {
      const spanStart = i++;
      const chunks = [];
      while (i < n) {
        if (s[i] === '\\') { i += 2; continue; }
        if (s[i] === '`') { i++; break; }
        if (s[i] === '$' && s[i + 1] === '{') {
          const r = scanInterp('}', i + 2);
          chunks.push(maskStrings(r.inner, { lang }));
          i = r.next;
          continue;
        }
        i++;
      }
      replaceSpan(spanStart, i, chunks.length > 0 ? `"" ${chunks.join(' ')} ` : ' ');
      prevSig = '`'; prevWord = ''; afterCtrlParen = false;
      continue;
    }
    if (isIdentCh(q)) {
      let j = i;
      while (j < n && isIdentCh(s[j])) j++;
      prevWord = s.slice(i, j);
      lastWordBeforeParen = prevWord;
      prevSig = prevWord[prevWord.length - 1];
      afterCtrlParen = false;
      i = j;
      continue;
    }
    if (lang === 'js') {
      if (q === '(') { parenStack.push(CTRL_COND_KW.has(lastWordBeforeParen)); lastWordBeforeParen = ''; afterCtrlParen = false; }
      else if (q === ')') { afterCtrlParen = Boolean(parenStack.pop()); }
      else if (!isWsCh(q)) { lastWordBeforeParen = ''; afterCtrlParen = false; }
    }
    if (!isWsCh(q)) { prevSig = q; prevWord = ''; }
    i++;
  }
  if (flushFrom === 0) return s;
  if (n > flushFrom) outChunks.push(s.slice(flushFrom, n));
  return outChunks.join('');
}

/**
 * Fold adjacent quoted string literal concatenations (including mixed quotes: `"user" + 'Agent'`)
 * strictly at code token boundaries — never mutates text inside an enclosing string literal.
 */
export function foldStrConcat(s, { lang = 'c' } = {}) {
  const readLit = (src, start) => {
    const q = src[start];
    let j = start + 1;
    const parts = [];
    let partStart = j;
    while (j < src.length) {
      if (src[j] === '\\' && j + 1 < src.length) { j += 2; continue; }
      if (src[j] === q) {
        if (j > partStart) parts.push(src.slice(partStart, j));
        return { q, val: parts.join(''), end: j + 1 };
      }
      j++;
    }
    return null;
  };
  let cur = s;
  for (let pass = 0; pass < 16; pass++) {
    const outChunks = [];
    let flushFrom = 0;
    const replaceSpan = (start, end, replacement = '') => {
      if (start > flushFrom) outChunks.push(cur.slice(flushFrom, start));
      if (replacement) outChunks.push(replacement);
      flushFrom = end;
    };
    let changed = false;
    let i = 0;
    let prevSig = '';
    let prevWord = '';
    let lastWordBeforeParen = '';
    const parenStack = [];
    const tplStack = [];
    let afterCtrlParen = false;
    const scanTemplate = () => {
      while (i < cur.length) {
        if (lang === 'js' && cur[i] === '\\' && i + 1 < cur.length) { i += 2; continue; }
        if (lang === 'js' && cur[i] === '$' && cur[i + 1] === '{') { i += 2; tplStack.push(0); prevSig = '{'; prevWord = ''; return; }
        const c = cur[i++];
        if (c === '`') { prevSig = '`'; prevWord = ''; afterCtrlParen = false; return; }
      }
    };
    while (i < cur.length) {
      const ch = cur[i];
      const nextCh = cur[i + 1];
      if (ch === '`') { i++; scanTemplate(); continue; }
      if (lang === 'js' && tplStack.length > 0) {
        if (ch === '{') { tplStack[tplStack.length - 1]++; i++; prevSig = '{'; prevWord = ''; continue; }
        if (ch === '}') {
          if (tplStack[tplStack.length - 1] === 0) { tplStack.pop(); i++; scanTemplate(); continue; }
          tplStack[tplStack.length - 1]--;
          i++; prevSig = '}'; prevWord = ''; continue;
        }
      }
      if (lang === 'js' && ch === '/' && nextCh !== '/' && nextCh !== '*'
        && (prevSig === '' || '=(,[{:!&|?};+-*%^~<>'.includes(prevSig) || REGEX_PREV_KW.has(prevWord) || afterCtrlParen)) {
        afterCtrlParen = false;
        i++;
        let inCls = false;
        while (i < cur.length && !isJsTerm(cur[i])) {
          if (cur[i] === '\\' && i + 1 < cur.length) { i += 2; continue; }
          const c = cur[i++];
          if (c === '[') inCls = true;
          else if (c === ']') inCls = false;
          else if (c === '/' && !inCls) break;
        }
        prevSig = '/'; prevWord = '';
        continue;
      }
      if (ch === '"' || ch === "'") {
        const first = readLit(cur, i);
        if (!first) { i++; prevSig = ch; prevWord = ''; continue; }
        let accChunks = null;
        let end = first.end;
        let qStyle = first.q;
        let k = end;
        while (k < cur.length) {
          let w = k;
          while (w < cur.length && isWsCh(cur[w])) w++;
          if (cur[w] !== '+') break;
          w++;
          while (w < cur.length && isWsCh(cur[w])) w++;
          if (cur[w] !== '"' && cur[w] !== "'") break;
          const next = readLit(cur, w);
          if (!next) break;
          const normNext = next.val.replace(/(\\*)(["'])/g, (m, bs, ch) => (ch === qStyle && bs.length % 2 === 0 ? `${bs}\\${ch}` : m));
          if (!accChunks) accChunks = [first.val];
          accChunks.push(normNext);
          end = next.end;
          k = end;
          changed = true;
        }
        if (accChunks !== null) {
          replaceSpan(i, end, `${qStyle}${accChunks.join('')}${qStyle}`);
        }
        i = end;
        prevSig = qStyle; prevWord = ''; afterCtrlParen = false;
        continue;
      }
      if (isIdentCh(ch)) {
        let j = i;
        while (j < cur.length && isIdentCh(cur[j])) j++;
        prevWord = cur.slice(i, j);
        lastWordBeforeParen = prevWord;
        prevSig = prevWord[prevWord.length - 1];
        afterCtrlParen = false;
        i = j;
        continue;
      }
      if (lang === 'js') {
        if (ch === '(') { parenStack.push(CTRL_COND_KW.has(lastWordBeforeParen)); lastWordBeforeParen = ''; afterCtrlParen = false; }
        else if (ch === ')') { afterCtrlParen = Boolean(parenStack.pop()); }
        else if (!/\s/.test(ch)) { lastWordBeforeParen = ''; afterCtrlParen = false; }
      }
      if (!/\s/.test(ch)) { prevSig = ch; prevWord = ''; }
      i++;
    }
    if (!changed) break;
    if (cur.length > flushFrom) outChunks.push(cur.slice(flushFrom));
    cur = outChunks.join('');
  }
  return cur;
}
