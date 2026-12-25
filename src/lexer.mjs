/**
 * Shared string- and comment-aware lexer for JS/TS/Swift/Kotlin/ArkTS/C#/C/C++/Rust/Go.
 * Replaces all ad-hoc regex comment strippers across guards so `"/*"`, Go backtick raw
 * strings, and rune literals (`'"'`, ``'`'``, `'/'`) never corrupt scanning.
 */

export function stripComments(src, { lang = 'c' } = {}) {
  let out = '';
  let i = 0;
  const n = src.length;

  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];

    // Line comment
    if (ch === '/' && next === '/') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }

    // Block comment (nested in Rust)
    if (ch === '/' && next === '*') {
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (lang === 'rust' && src[i] === '/' && src[i + 1] === '*') {
          depth++;
          i += 2;
        } else if (src[i] === '*' && src[i + 1] === '/') {
          depth--;
          i += 2;
        } else {
          if (src[i] === '\n') out += '\n';
          i++;
        }
      }
      out += ' ';
      continue;
    }

    // Double-quoted string literal
    if (ch === '"') {
      out += src[i++];
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) {
          out += src[i] + src[i + 1];
          i += 2;
        } else {
          const c = src[i++];
          out += c;
          if (c === '"') break;
        }
      }
      continue;
    }

    // Raw backtick string literal (Go / JS template)
    if (ch === '`') {
      out += src[i++];
      while (i < n) {
        const c = src[i++];
        out += c;
        if (c === '`') break;
      }
      continue;
    }

    // Single-quoted char/rune/string literal (avoids confusing Rust lifetimes `'a`)
    if (ch === "'") {
      if (lang === 'rust') {
        if (src[i + 1] === '\\') {
          let j = i + 2;
          while (j < n && j < i + 10 && src[j] !== "'" && src[j] !== '\n') j++;
          if (j < n && src[j] === "'") {
            out += src.slice(i, j + 1);
            i = j + 1;
            continue;
          }
        } else if (i + 2 < n && src[i + 2] === "'") {
          out += src.slice(i, i + 3);
          i += 3;
          continue;
        }
        out += src[i++];
        continue;
      }
      out += src[i++];
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) {
          out += src[i] + src[i + 1];
          i += 2;
        } else {
          const c = src[i++];
          out += c;
          if (c === "'" || c === '\n') break;
        }
      }
      continue;
    }

    out += src[i++];
  }

  return out;
}

/** Extract unique Go import paths safely using the shared comment/string-aware lexer. */
export function extractGoImports(goSource) {
  const cleaned = stripComments(goSource, { lang: 'go' });
  const imports = [];
  const blockRe = /\bimport\s*\(([\s\S]*?)\)/g;
  let m;
  while ((m = blockRe.exec(cleaned)) !== null) {
    for (const sm of m[1].matchAll(/["`]([^"`]+)["`]/g)) {
      imports.push(sm[1]);
    }
  }
  const singleRe = /^\s*import\s+(?:[a-zA-Z0-9_.]+\s+)?["`]([^"`]+)["`]/gm;
  while ((m = singleRe.exec(cleaned)) !== null) {
    imports.push(m[1]);
  }
  return [...new Set(imports)];
}
