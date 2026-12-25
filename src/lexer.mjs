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
  if (/\.(?:js|mjs|cjs|ts|tsx|ets)$/.test(p)) return 'js';
  return 'c';
}

const isJsTerm = (c) => c === '\n' || c === '\r' || c === '\u2028' || c === '\u2029';
const isIdentCh = (c) => c !== undefined && /[A-Za-z0-9_$]/.test(c);
const REGEX_PREV_KW = new Set(['return', 'throw', 'case', 'typeof', 'void', 'delete', 'in', 'of', 'new', 'await', 'yield', 'else', 'do']);

export function stripComments(src, { lang = 'c' } = {}) {
  let out = '';
  let i = 0;
  const n = src.length;
  const nestComments = lang === 'rust' || lang === 'swift' || lang === 'kotlin';
  let prevSig = '';
  let prevWord = '';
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
    // JS regex literal after expression-prefix punctuation/keyword
    if (lang === 'js' && ch === '/' && next !== '/' && next !== '*'
      && (prevSig === '' || '=(,[{:!&|?};+-*%^~<>'.includes(prevSig) || REGEX_PREV_KW.has(prevWord))) {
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
      prevSig = prevWord[prevWord.length - 1];
      out += prevWord;
      i = j;
      continue;
    }
    if (!/\s/.test(ch)) { prevSig = ch; prevWord = ''; }
    out += src[i++];
  }
  return out;
}

function decodeGoString(lit) {
  if (lit.startsWith('`')) return lit.slice(1, -1);
  return lit.slice(1, -1).replace(/\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|([0-7]{3})|(.))/g, (_, hx, hu, hU, oct, ch) => {
    if (hx) return String.fromCharCode(parseInt(hx, 16));
    if (hu) return String.fromCharCode(parseInt(hu, 16));
    if (hU) { const cp = parseInt(hU, 16); return cp <= 0x10ffff ? String.fromCodePoint(cp) : '\\U' + hU; }
    if (oct) return String.fromCharCode(parseInt(oct, 8));
    return ({ n: '\n', r: '\r', t: '\t', '\\': '\\', '"': '"' })[ch] ?? ch;
  });
}

/** Extract unique decoded Go import paths (supports aliases, `;`, `_`, compact `import"..."`, escapes). */
export function extractGoImports(goSource) {
  const cleaned = stripComments(goSource, { lang: 'go' });
  const imports = [];
  const litPat = '(?:"(?:\\\\.|[^"\\\\])*"|`[^`]*`)';
  const blockRe = /\bimport\s*\(([\s\S]*?)\)/g;
  let m;
  while ((m = blockRe.exec(cleaned)) !== null) {
    for (const sm of m[1].matchAll(new RegExp(litPat, 'g'))) imports.push(decodeGoString(sm[0]));
  }
  const singleRe = new RegExp(`(?:^|[;\\n])\\s*import(?:\\s+(?:[\\p{L}_][\\p{L}\\p{N}_]*|\\.)\\s*|\\s*)(${litPat})`, 'gu');
  while ((m = singleRe.exec(cleaned)) !== null) imports.push(decodeGoString(m[1]));
  return [...new Set(imports)];
}
