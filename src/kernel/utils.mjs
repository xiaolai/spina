/**
 * Shared helpers, identifier sanitizers, safe JSON readers, escaping, and atomic writes.
 * Consolidates duplicated logic across generators and guards (Task #3095 Simplify).
 */

import fs from 'node:fs';
import path from 'node:path';

export const HARMONY_HEX_RE = /['"]#[0-9A-Fa-f]{6,8}['"]/;
export const HARMONY_OHOS_RE = /\bohos_id_[a-zA-Z0-9_]+\b/;

export const KOTLIN_KEYWORDS = new Set([
  'as', 'break', 'class', 'continue', 'do', 'else', 'false', 'for', 'fun', 'if',
  'in', 'interface', 'is', 'null', 'object', 'package', 'return', 'super', 'this',
  'throw', 'true', 'try', 'typealias', 'typeof', 'val', 'var', 'when', 'while',
]);

export const IDENT_KEYWORDS = new Set([
  ...KOTLIN_KEYWORDS,
  'fn', 'let', 'mut', 'pub', 'use', 'mod', 'struct', 'enum', 'impl', 'trait',
  'type', 'const', 'static', 'default', 'switch', 'case', 'func', 'go', 'map',
  'chan', 'defer', 'select', 'range', 'public', 'private', 'internal', 'namespace',
  'export', 'import', 'extends', 'implements', 'void', 'new', 'readonly', 'self',
  'match', 'crate', 'unsafe', 'fallthrough', 'goto',
  'init', 'guard', 'protocol', 'repeat', 'extension', 'catch', 'operator', 'where',
  'deinit', 'fileprivate', 'inout', 'subscript', 'associatedtype', 'rethrows', 'Self', 'nil',
  'event', 'object', 'string', 'int', 'out', 'ref', 'params', 'lock', 'checked',
  'override', 'virtual', 'sealed', 'async', 'await', 'box', 'dyn', 'extern', 'loop', 'move', 'union', 'yield',
]);

export const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
export const cmpCodeUnit = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** Strict YYYY-MM-DD calendar date validation (rejects 2026-02-30 etc.). */
export function isStrictIsoDate(val) {
  if (typeof val !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(val)) return false;
  const [y, m, d] = val.split('-').map((n) => Number.parseInt(n, 10));
  if (m < 1 || m > 12 || d < 1 || d > 31) return false;
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

export const camelToKebab = (s) => s.replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase();
export const camelToSnake = (s) => s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
export const camelToPascal = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);

export function sanitizeSegment(seg) {
  return seg.replace(/^-(\d)/, 'neg_$1').replace(/[^a-zA-Z0-9]+/g, '_');
}

export function toPascal(key) {
  return key.split('.').map(sanitizeSegment).join('_')
    .split(/[^a-zA-Z0-9]+/).filter(Boolean)
    .map((p) => p[0].toUpperCase() + p.slice(1)).join('');
}

export function toCamel(key) {
  const p = toPascal(key);
  const out = p ? p[0].toLowerCase() + p.slice(1) : 'value';
  return IDENT_KEYWORDS.has(out) || /^\d/.test(out) ? `v_${out}` : out;
}

export function toSnakeUpper(key) {
  const out = key.split('.').map((s) => camelToSnake(sanitizeSegment(s))).join('_')
    .replace(/_+/g, '_').replace(/^_|_$/g, '').toUpperCase();
  return /^\d/.test(out) ? `V_${out}` : out;
}

export function safeIdent(raw, fallback = 'value') {
  const s = raw || fallback;
  return IDENT_KEYWORDS.has(s) || IDENT_KEYWORDS.has(s.toLowerCase()) || /^\d/.test(s) ? `k_${s}` : s;
}

export function safeKotlinPkg(appName) {
  const raw = appName.replace(/[^a-z0-9]/g, '');
  if (!raw || /^\d/.test(raw) || KOTLIN_KEYWORDS.has(raw)) {
    return `app_${raw || 'core'}`;
  }
  return raw;
}

export function safeAppPrefix(appName) {
  return appName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'spina-app';
}

export function safeTypeName(appName) {
  const raw = appName.split(/[^a-zA-Z0-9]+/).filter(Boolean)
    .map((p) => p[0].toUpperCase() + p.slice(1)).join('');
  return !raw || /^\d/.test(raw) || IDENT_KEYWORDS.has(raw.toLowerCase()) ? `App${raw}` : raw;
}

/** Escape string literal safely across Rust/Swift (`\u{X}`), Kotlin (`\uXXXX` + `\$`), C#/TS/JS (`\uXXXX`). */
export function escapeTargetString(s, target) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const cu = s.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new Error(`Unpaired UTF-16 high surrogate in string default`);
      }
      const cp = s.codePointAt(i);
      out += target === 'rust' || target === 'swift'
        ? `\\u{${cp.toString(16)}}`
        : target === 'go'
          ? `\\U${cp.toString(16).padStart(8, '0')}`
          : `\\u${cu.toString(16).padStart(4, '0')}\\u${next.toString(16).padStart(4, '0')}`;
      i++;
      continue;
    }
    if (cu >= 0xdc00 && cu <= 0xdfff) {
      throw new Error(`Unpaired UTF-16 low surrogate in string default`);
    }
    const ch = s[i];
    if (ch === '\\') out += '\\\\';
    else if (ch === '"') out += '\\"';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (target === 'kotlin' && ch === '$') out += '\\$';
    else if (cu < 0x20 || cu === 0x7f || cu === 0x0085 || cu === 0x061c || cu === 0x200e || cu === 0x200f || (cu >= 0x2028 && cu <= 0x202e) || (cu >= 0x2066 && cu <= 0x2069) || cu === 0xfeff) {
      out += target === 'rust' || target === 'swift'
        ? `\\u{${cu.toString(16)}}`
        : `\\u${cu.toString(16).padStart(4, '0')}`;
    } else {
      out += ch;
    }
  }
  return out + '"';
}

/** Detect duplicate JSON object keys at any nesting depth. */
export function findDuplicateJsonKey(text) {
  let i = 0;
  const n = text.length;
  const ws = () => { while (i < n && /\s/.test(text[i])) i++; };
  const readStr = () => {
    const start = i++;
    while (i < n) {
      if (text[i] === '\\') i += 2;
      else if (text[i++] === '"') return JSON.parse(text.slice(start, i));
    }
    throw new Error('Unterminated JSON string');
  };
  const walk = () => {
    ws();
    const c = text[i];
    if (c === '"') { readStr(); return; }
    if (c === '{') {
      i++;
      const seen = new Set();
      ws();
      if (text[i] === '}') { i++; return; }
      while (i < n) {
        ws();
        const k = readStr();
        if (seen.has(k)) return k;
        seen.add(k);
        ws();
        if (text[i] !== ':') throw new Error('Expected ":" in JSON object');
        i++;
        const dup = walk();
        if (dup !== undefined) return dup;
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === '}') { i++; return; }
        throw new Error('Expected "," or "}" in JSON object');
      }
    }
    if (c === '[') {
      i++;
      ws();
      if (text[i] === ']') { i++; return; }
      while (i < n) {
        const dup = walk();
        if (dup !== undefined) return dup;
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === ']') { i++; return; }
        throw new Error('Expected "," or "]" in JSON array');
      }
    }
    while (i < n && !/[\s,\]}]/.test(text[i])) i++;
  };
  return walk() ?? null;
}

/** Safe JSON file loader rejecting symlinks, directories, non-objects, and optional duplicate keys. */
export function readJsonSafe(absPath, label, { requireObject = true, rejectDuplicateKeys = false, allowMissing = false } = {}) {
  let st;
  try {
    st = fs.lstatSync(absPath);
  } catch (err) {
    if (allowMissing && err && err.code === 'ENOENT') return { ok: true, missing: true, value: null };
    return { ok: false, error: `${label}: cannot stat (${err.message})` };
  }
  if (st.isSymbolicLink()) return { ok: false, error: `${label}: symlink rejected` };
  if (!st.isFile()) return { ok: false, error: `${label}: expected regular file` };
  let raw;
  try {
    raw = fs.readFileSync(absPath, 'utf8');
  } catch (err) {
    return { ok: false, error: `${label}: read failed (${err.message})` };
  }
  if (rejectDuplicateKeys) {
    try {
      const dup = findDuplicateJsonKey(raw);
      if (dup !== null) return { ok: false, error: `${label}: duplicate JSON key "${dup}"` };
    } catch (err) {
      return { ok: false, error: `${label}: invalid JSON (${err.message})` };
    }
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    return { ok: false, error: `${label}: invalid JSON (${err.message})` };
  }
  if (requireObject && !isPlainObject(parsed)) {
    return { ok: false, error: `${label}: must be a JSON object` };
  }
  return { ok: true, missing: false, value: parsed };
}

/** Atomic file write using `O_CREAT | O_EXCL | O_WRONLY` temp file + rename. */
export function writeFileAtomicExcl(absPath, content) {
  const dir = path.dirname(absPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.spina-tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`);
  let fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o644);
  try {
    if (Buffer.isBuffer(content)) fs.writeFileSync(fd, content);
    else fs.writeFileSync(fd, content, 'utf8');
    const toClose = fd;
    fd = null;
    fs.closeSync(toClose);
    fs.renameSync(tmp, absPath);
  } catch (err) {
    if (fd !== null) { const toClose = fd; fd = null; try { fs.closeSync(toClose); } catch {} }
    try { fs.rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

export function renderCssVars(parsed, prefix, { parsePx, parseMs, parseHex, darkWindowSelector = null, colorScheme = null }) {
  const rootBlock = [
    ':root {',
    ...(colorScheme ? [`  color-scheme: ${colorScheme};`] : []),
    ...parsed.space.map(([k, v]) => `  --${prefix}-space-${camelToKebab(k)}: ${parsePx(v, `space.${k}`)}px;`),
    ...parsed.radius.map(([k, v]) => `  --${prefix}-radius-${camelToKebab(k)}: ${parsePx(v, `radius.${k}`)}px;`),
    ...parsed.shadow.map(([k, v]) => `  --${prefix}-shadow-${camelToKebab(k)}: ${parsePx(v, `shadow.${k}`)}px;`),
    ...parsed.fontSize.map(([k, v]) => `  --${prefix}-font-size-${camelToKebab(k)}: ${parsePx(v, `fontSize.${k}`)}px;`),
    ...parsed.motion.map(([k, v]) => `  --${prefix}-motion-${camelToKebab(k)}: ${parseMs(v, `motion.${k}`)}ms;`),
    ...parsed.lightColors.map(([k, v]) => `  --${prefix}-color-${camelToKebab(k)}: ${parseHex(v, `color.light.${k}`)};`),
    '}',
  ];
  if (darkWindowSelector) {
    return [
      ...rootBlock,
      `${darkWindowSelector} {`,
      ...parsed.darkColors.map(([k, v]) => `  --${prefix}-color-${camelToKebab(k)}: ${parseHex(v, `color.dark.${k}`)};`),
      '}',
      '',
    ];
  }
  return [
    ...rootBlock,
    '',
    ...(colorScheme ? [':root[data-theme="light"] {', '  color-scheme: light;', '}', ''] : []),
    ':root[data-theme="dark"] {',
    ...(colorScheme ? ['  color-scheme: dark;'] : []),
    ...parsed.darkColors.map(([k, v]) => `  --${prefix}-color-${camelToKebab(k)}: ${parseHex(v, `color.dark.${k}`)};`),
    '}',
    '',
    '@media (prefers-color-scheme: dark) {',
    '  :root:not([data-theme="light"]) {',
    ...(colorScheme ? ['    color-scheme: dark;'] : []),
    ...parsed.darkColors.map(([k, v]) => `    --${prefix}-color-${camelToKebab(k)}: ${parseHex(v, `color.dark.${k}`)};`),
    '  }',
    '}',
    '',
  ];
}
