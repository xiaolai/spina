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
const isIdentCh = (c) => c !== undefined && /[A-Za-z0-9_$]/.test(c);
const REGEX_PREV_KW = new Set(['return', 'throw', 'case', 'typeof', 'void', 'delete', 'in', 'of', 'new', 'await', 'yield', 'else', 'do']);
const CTRL_COND_KW = new Set(['if', 'while', 'for', 'with']);

export function stripComments(src, { lang = 'c' } = {}) {
  let out = '';
  let i = 0;
  const n = src.length;
  const nestComments = lang === 'rust' || lang === 'swift' || lang === 'kotlin';
  let prevSig = '';
  let prevWord = '';
  let lastWordBeforeParen = '';
  const parenStack = [];
  let afterCtrlParen = false;
  const tplStack = [];

  const scanTemplate = () => {
    while (i < n) {
      if (lang === 'js' && src[i] === '\\' && i + 1 < n) { out += src[i] + src[i + 1]; i += 2; continue; }
      if (lang === 'js' && src[i] === '$' && src[i + 1] === '{') { out += '${'; i += 2; tplStack.push(0); prevSig = '{'; prevWord = ''; return; }
      const c = src[i++];
      out += c;
      if (c === '`') { prevSig = '`'; prevWord = ''; return; }
    }
  };

  const readQuoted = (q, stopAtNl) => {
    out += src[i++];
    while (i < n) {
      if (src[i] === '\\' && i + 1 < n) { out += src[i] + src[i + 1]; i += 2; continue; }
      const c = src[i++];
      out += c;
      if (c === q || (stopAtNl && c === '\n')) break;
    }
    prevSig = q;
    prevWord = '';
  };

  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];

    if (ch === '/' && next === '/') {
      while (i < n && !(lang === 'js' ? isJsTerm(src[i]) : src[i] === '\n')) i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (nestComments && src[i] === '/' && src[i + 1] === '*') { depth++; i += 2; }
        else if (src[i] === '*' && src[i + 1] === '/') { depth--; i += 2; }
        else { if (lang === 'js' ? isJsTerm(src[i]) : src[i] === '\n') out += src[i]; i++; }
      }
      out += ' ';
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
        const sliceEnd = end === -1 ? n : end + close.length;
        out += src.slice(i, sliceEnd);
        i = sliceEnd;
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
        const sliceEnd = end === -1 ? n : end + close.length;
        out += src.slice(i, sliceEnd);
        i = sliceEnd;
        prevSig = '"'; prevWord = '';
        continue;
      }
    }
    // C# verbatim strings `@"..."` (doubled quotes, no backslash escapes)
    if (ch === '@' && next === '"') {
      out += '@"'; i += 2;
      while (i < n) {
        if (src[i] === '"' && src[i + 1] === '"') { out += '""'; i += 2; continue; }
        const c = src[i++]; out += c;
        if (c === '"') break;
      }
      prevSig = '"'; prevWord = ''; afterCtrlParen = false;
      continue;
    }
    // Swift/Kotlin triple-quoted strings `"""..."""`
    if ((lang === 'swift' || lang === 'kotlin') && src.startsWith('"""', i)) {
      const end = src.indexOf('"""', i + 3);
      const sliceEnd = end === -1 ? n : end + 3;
      out += src.slice(i, sliceEnd);
      i = sliceEnd;
      prevSig = '"'; prevWord = ''; afterCtrlParen = false;
      continue;
    }
    // JS regex literal after expression-prefix punctuation/keyword or control-flow `if (...)`
    if (lang === 'js' && ch === '/' && next !== '/' && next !== '*'
      && (prevSig === '' || '=(,[{:!&|?};+-*%^~<>'.includes(prevSig) || REGEX_PREV_KW.has(prevWord) || afterCtrlParen)) {
      afterCtrlParen = false;
      out += src[i++];
      let inCls = false;
      while (i < n && !isJsTerm(src[i])) {
        if (src[i] === '\\' && i + 1 < n) { out += src[i] + src[i + 1]; i += 2; continue; }
        const c = src[i++];
        out += c;
        if (c === '[') inCls = true;
        else if (c === ']') inCls = false;
        else if (c === '/' && !inCls) break;
      }
      prevSig = '/';
      prevWord = '';
      continue;
    }
    if (ch === '"') { readQuoted('"', false); continue; }
    if (ch === '`') { out += src[i++]; scanTemplate(); continue; }
    if (lang === 'js' && tplStack.length > 0) {
      if (ch === '{') tplStack[tplStack.length - 1]++;
      else if (ch === '}') {
        if (tplStack[tplStack.length - 1] === 0) { tplStack.pop(); out += src[i++]; scanTemplate(); continue; }
        tplStack[tplStack.length - 1]--;
      }
    }
    if (ch === "'") {
      if (lang === 'rust') {
        if (next === '\\') {
          let j = i + 2;
          while (j < n && j < i + 10 && src[j] !== "'" && src[j] !== '\n') j++;
          if (j < n && src[j] === "'") { out += src.slice(i, j + 1); i = j + 1; prevSig = "'"; prevWord = ''; continue; }
        } else if (i + 2 < n && src[i + 2] === "'") {
          out += src.slice(i, i + 3); i += 3; prevSig = "'"; prevWord = ''; continue;
        }
        out += src[i++]; prevSig = "'"; prevWord = ''; continue;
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
      out += prevWord;
      i = j;
      continue;
    }
    if (lang === 'js') {
      if (ch === '(') { parenStack.push(CTRL_COND_KW.has(lastWordBeforeParen)); lastWordBeforeParen = ''; afterCtrlParen = false; }
      else if (ch === ')') { afterCtrlParen = Boolean(parenStack.pop()); }
      else if (!/\s/.test(ch)) { lastWordBeforeParen = ''; afterCtrlParen = false; }
    }
    if (!/\s/.test(ch)) { prevSig = ch; prevWord = ''; }
    out += src[i++];
  }
  return out;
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
  let out = '';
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
    while (j < n && d > 0) {
      const c = s[j];
      if (c === '"' || c === "'") {
        j++;
        while (j < n) { if (s[j] === '\\') j += 2; else if (s[j++] === c) break; }
        continue;
      }
      if (c === '`') {
        j++;
        while (j < n) { if (s[j] === '\\') j += 2; else if (s[j++] === '`') break; }
        continue;
      }
      if (c === '/' && s[j + 1] === '/') { while (j < n && s[j] !== '\n') j++; continue; }
      if (c === '/' && s[j + 1] === '*') { j += 2; while (j < n && !(s[j] === '*' && s[j + 1] === '/')) j++; j += 2; continue; }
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
      out += s[i++];
      let inCls = false;
      while (i < n && !isJsTerm(s[i])) {
        if (s[i] === '\\' && i + 1 < n) { out += s[i] + s[i + 1]; i += 2; continue; }
        const c = s[i++];
        out += c;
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
        out += chunks.length > 0 ? `"" ${chunks.join(' ')} ` : '""';
        prevSig = '"'; prevWord = ''; afterCtrlParen = false;
        continue;
      }
    }
    if (q === '"') {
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
      out += chunks.length > 0 ? `"" ${chunks.join(' ')} ` : '""';
      prevSig = '"'; prevWord = ''; afterCtrlParen = false;
      continue;
    }
    if (q === "'") {
      if (lang === 'rust') {
        // Distinguish Rust char literals ('a', '\n', '\x41', '\u{1f}') from lifetimes ('static).
        if (next === '\\') {
          let j = i + 2;
          while (j < n && j < i + 10 && s[j] !== "'" && s[j] !== '\n') j++;
          if (j < n && s[j] === "'") { out += '""'; i = j + 1; prevSig = "'"; prevWord = ''; continue; }
        } else if (i + 2 < n && s[i + 2] === "'") {
          out += '""'; i += 3; prevSig = "'"; prevWord = ''; continue;
        }
        out += s[i++]; prevSig = "'"; prevWord = ''; continue;
      }
      i++;
      while (i < n) {
        if (s[i] === '\\') i += 2;
        else if (s[i] === "'" || s[i] === '\n') { i++; break; }
        else i++;
      }
      out += '""';
      prevSig = "'"; prevWord = ''; afterCtrlParen = false;
      continue;
    }
    if (q === '`') {
      i++;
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
      out += chunks.length > 0 ? `"" ${chunks.join(' ')} ` : ' ';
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
      out += prevWord;
      i = j;
      continue;
    }
    if (lang === 'js') {
      if (q === '(') { parenStack.push(CTRL_COND_KW.has(lastWordBeforeParen)); lastWordBeforeParen = ''; afterCtrlParen = false; }
      else if (q === ')') { afterCtrlParen = Boolean(parenStack.pop()); }
      else if (!/\s/.test(q)) { lastWordBeforeParen = ''; afterCtrlParen = false; }
    }
    if (!/\s/.test(q)) { prevSig = q; prevWord = ''; }
    out += s[i++];
  }
  return out;
}

/**
 * Fold adjacent quoted string literal concatenations (including mixed quotes: `"user" + 'Agent'`)
 * strictly at code token boundaries — never mutates text inside an enclosing string literal.
 */
export function foldStrConcat(s, { lang = 'c' } = {}) {
  const readLit = (src, start) => {
    const q = src[start];
    let j = start + 1;
    let val = '';
    while (j < src.length) {
      if (src[j] === '\\' && j + 1 < src.length) { val += src[j] + src[j + 1]; j += 2; continue; }
      if (src[j] === q) return { q, val, end: j + 1 };
      val += src[j++];
    }
    return null;
  };
  let cur = s;
  for (let pass = 0; pass < 16; pass++) {
    let out = '';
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
        if (lang === 'js' && cur[i] === '\\' && i + 1 < cur.length) { out += cur[i] + cur[i + 1]; i += 2; continue; }
        if (lang === 'js' && cur[i] === '$' && cur[i + 1] === '{') { out += '${'; i += 2; tplStack.push(0); prevSig = '{'; prevWord = ''; return; }
        const c = cur[i++];
        out += c;
        if (c === '`') { prevSig = '`'; prevWord = ''; afterCtrlParen = false; return; }
      }
    };
    while (i < cur.length) {
      const ch = cur[i];
      const nextCh = cur[i + 1];
      if (ch === '`') { out += cur[i++]; scanTemplate(); continue; }
      if (lang === 'js' && tplStack.length > 0) {
        if (ch === '{') { tplStack[tplStack.length - 1]++; out += cur[i++]; prevSig = '{'; prevWord = ''; continue; }
        if (ch === '}') {
          if (tplStack[tplStack.length - 1] === 0) { tplStack.pop(); out += cur[i++]; scanTemplate(); continue; }
          tplStack[tplStack.length - 1]--;
          out += cur[i++]; prevSig = '}'; prevWord = ''; continue;
        }
      }
      if (lang === 'js' && ch === '/' && nextCh !== '/' && nextCh !== '*'
        && (prevSig === '' || '=(,[{:!&|?};+-*%^~<>'.includes(prevSig) || REGEX_PREV_KW.has(prevWord) || afterCtrlParen)) {
        afterCtrlParen = false;
        out += cur[i++];
        let inCls = false;
        while (i < cur.length && !isJsTerm(cur[i])) {
          if (cur[i] === '\\' && i + 1 < cur.length) { out += cur[i] + cur[i + 1]; i += 2; continue; }
          const c = cur[i++];
          out += c;
          if (c === '[') inCls = true;
          else if (c === ']') inCls = false;
          else if (c === '/' && !inCls) break;
        }
        prevSig = '/'; prevWord = '';
        continue;
      }
      if (ch === '"' || ch === "'") {
        const first = readLit(cur, i);
        if (!first) { out += ch; i++; prevSig = ch; prevWord = ''; continue; }
        let acc = first.val;
        let end = first.end;
        let qStyle = first.q;
        let k = end;
        while (k < cur.length) {
          let w = k;
          while (w < cur.length && /\s/.test(cur[w])) w++;
          if (cur[w] !== '+') break;
          w++;
          while (w < cur.length && /\s/.test(cur[w])) w++;
          if (cur[w] !== '"' && cur[w] !== "'") break;
          const next = readLit(cur, w);
          if (!next) break;
          const normNext = qStyle === '"' ? next.val.replace(/(?<!\\)"/g, '\\"') : next.val.replace(/(?<!\\)'/g, "\\'");
          acc += normNext;
          end = next.end;
          k = end;
          changed = true;
        }
        out += changed && k !== first.end ? `${qStyle}${acc}${qStyle}` : cur.slice(i, first.end);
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
        out += prevWord;
        i = j;
        continue;
      }
      if (lang === 'js') {
        if (ch === '(') { parenStack.push(CTRL_COND_KW.has(lastWordBeforeParen)); lastWordBeforeParen = ''; afterCtrlParen = false; }
        else if (ch === ')') { afterCtrlParen = Boolean(parenStack.pop()); }
        else if (!/\s/.test(ch)) { lastWordBeforeParen = ''; afterCtrlParen = false; }
      }
      if (!/\s/.test(ch)) { prevSig = ch; prevWord = ''; }
      out += ch;
      i++;
    }
    cur = out;
    if (!changed) break;
  }
  return cur;
}
