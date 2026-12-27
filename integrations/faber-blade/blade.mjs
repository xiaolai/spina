#!/usr/bin/env node
/**
 * Faber Thin Out-of-Process Blade: `spina.contracts`
 * Single self-contained zero-dependency Node ESM file (zero relative imports, zero subprocesses).
 * Designed for maximum macOS Seatbelt lockdown:
 *   permissions: { fs: "read-packet-only", network: false, exec: false }
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const BLADE_ID = 'spina.contracts';
const MAX_ARTIFACT_BYTES = 8 * 1024 * 1024;
const MAX_JSON_DEPTH = 64;
const MAX_ANCHOR_BYTES = 512;
const MAX_OVERLAYS = 200;
const HEX64_RE = /^[0-9a-f]{64}$/;
const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const VARIANCE_ID_RE = /^[a-z0-9][a-z0-9._-]{2,63}$/;
const CONTRACT_KEY_RE = /^[a-zA-Z0-9_.-]+$/;
const GLOB_META_RE = /[*?[\]{}]/;

const TOML_TOP_LEVEL_KEYS = new Set([
  'schema_version', 'spina_version', 'app_name', 'archetype', 'platforms',
  'core', 'contracts', 'guards', 'adaptive', 'viewports', 'ui_surfaces', 'renderers', 'evidence', 'evidence_targets', 'paths',
]);
const TOML_SECTION_KEYS = {
  core: new Set(['bridge', 'audio_rt', 'transport', 'macos_unified_tcc', 'timeline_diff']),
  contracts: new Set(['tokens', 'i18n', 'schema']),
  guards: new Set(['ratchet_file', 'leak_patterns_ref']),
  adaptive: new Set(['enabled', 'contract', 'compact_height_max']),
  evidence: new Set(['strict']),
  paths: new Set(['apple', 'android', 'harmony', 'windows', 'linux', 'web', 'core', 'core_rt', 'daemon']),
};
const RENDERER_KEYS = new Set(['consumption_check', 'test_cmd']);
const ALLOWED_CONSUMPTION_POLICIES = new Set(['unprovisioned', 'warn', 'enforce']);
const VIEWPORT_SLUG_RE = /^[a-z][a-z0-9_-]*$/;
const DOTTED_TABLE_PARENTS = new Set(['renderers', 'evidence_targets']);
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/;
const ALLOWED_BRIDGES = new Set(['cabi-bytes', 'uniffi']);
const ALLOWED_TRANSPORTS = new Set(['loopback-http', 'uds']);
const ALLOWED_TIMELINE_DIFFS = new Set(['none', 'vector-diff']);
const ALLOWED_TOKENS = new Set(['dtcg', 'none']);
const ALLOWED_I18N = new Set(['json', 'none']);
const ALLOWED_SCHEMAS = new Set(['json-lossless', 'protobuf']);
const ALL_PLATFORMS = new Set(['macos', 'ios', 'android', 'harmony', 'windows', 'linux', 'web']);
const DEFAULT_PLATFORMS = ['macos', 'ios', 'android', 'web'];
const CELL_COUNT_KEYS = ['total', 'pass', 'fail', 'not_applicable', 'unprovisioned'];
const KNOWN_INVARIANTS = [
  'INV_SPINA_CLEAN_GEN',
  'INV_ONE_OWNER_RATCHET',
  'INV_RT_AND_WIRING_ISOLATION',
  'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
  'INV_ADAPTIVE_NO_DEVICE_HARDCODE',
  'INV_VARIANCE_HONESTY',
  'INV_CONTRACT_CONSUMPTION',
  'INV_NO_SILENT_SKIP',
];
const COMPARE_MODES = new Set(['single', 'side-by-side', 'overlay', 'wipe', 'a-b-audio', 'structural', 'playback']);
const RECEIPT_REQUIRED_KEYS = [
  'schema_version', 'repo_sha', 'dirty', 'spina_version', 'contract_sha256',
  'mode', 'verdict', 'invariant_fail', 'cell_counts', 'unprovisioned_cells', 'digest_sha256',
];
const RECEIPT_ALLOWED_KEYS = new Set([...RECEIPT_REQUIRED_KEYS, 'renderer_tests', 'evidence_targets', 'coverage']);
const GATE_VERDICTS = new Set(['PASS', 'FAIL', 'PASS_WITH_UNPROVISIONED']);
const RATCHET_ALLOWED_KEYS = new Set(['schema_version', 'store_files', 'store_aggregates', 'go_files']);
const RATCHET_CEILINGS = { store_files: 500, store_aggregates: 1200, go_files: 1000 };
const VARIANCE_TOP_KEYS = new Set(['schema_version', 'variances']);
const VARIANCE_ENTRY_KEYS = new Set(['id', 'platform', 'files', 'contract_key', 'reason', 'permanent', 'review_by']);

const BINARY_PREFIXES = [
  Buffer.from([0x7f, 0x45, 0x4c, 0x46]), // ELF
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), // PNG
  Buffer.from('%PDF-', 'ascii'),
  Buffer.from('GIF8', 'ascii'),
  Buffer.from([0xff, 0xd8, 0xff]), // JPEG
  Buffer.from([0x50, 0x4b, 0x03, 0x04]), // ZIP
  Buffer.from([0xfe, 0xed, 0xfa, 0xce]), // Mach-O BE 32
  Buffer.from([0xce, 0xfa, 0xed, 0xfe]), // Mach-O LE 32
  Buffer.from([0xfe, 0xed, 0xfa, 0xcf]), // Mach-O BE 64
  Buffer.from([0xcf, 0xfa, 0xed, 0xfe]), // Mach-O LE 64
  Buffer.from([0xca, 0xfe, 0xba, 0xbe]), // Mach-O Fat
  Buffer.from('icns', 'ascii'),
  Buffer.from('RIFF', 'ascii'),
  Buffer.from('fLaC', 'ascii'),
  Buffer.from('MThd', 'ascii'),
];
const POLYGLOT_MARKERS = [
  Buffer.from('%PDF-', 'ascii'),
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
];

const MANIFEST = JSON.parse(fs.readFileSync(new URL('./blade.json', import.meta.url), 'utf8'));
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

class BladeError extends Error {
  constructor(code, message, exitCode = 1) {
    super(message);
    this.code = code;
    this.exitCode = exitCode;
  }
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function sha256Bytes(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function sha256String(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function canonicalize(value, depth = 0) {
  if (depth > MAX_JSON_DEPTH) throw new Error('JSON nesting exceeds max depth.');
  if (Array.isArray(value)) return value.map((item) => canonicalize(item, depth + 1));
  if (isPlainObject(value)) {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      const v = value[k];
      if (v !== undefined) out[k] = canonicalize(v, depth + 1);
    }
    return out;
  }
  return value;
}

function canonicalJsonDigest(value) {
  return sha256String(JSON.stringify(canonicalize(value)));
}

function findDuplicateJsonKey(text) {
  let i = 0;
  const n = text.length;
  const ws = () => {
    while (i < n && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r' || text[i] === '\n')) i++;
  };
  const readStr = () => {
    const start = i++;
    while (i < n) {
      const ch = text[i];
      if (ch === '\\') {
        i += 2;
      } else if (ch === '"') {
        i++;
        return JSON.parse(text.slice(start, i));
      } else {
        i++;
      }
    }
    throw new Error('Unterminated JSON string');
  };
  const walk = (depth) => {
    if (depth > MAX_JSON_DEPTH) throw new Error('JSON nesting exceeds max depth');
    ws();
    const c = text[i];
    if (c === '"') {
      readStr();
      return null;
    }
    if (c === '{') {
      i++;
      const seen = new Set();
      ws();
      if (text[i] === '}') {
        i++;
        return null;
      }
      while (i < n) {
        ws();
        if (text[i] !== '"') throw new Error('Expected string key in JSON object');
        const k = readStr();
        if (seen.has(k)) return k;
        seen.add(k);
        ws();
        if (text[i] !== ':') throw new Error('Expected ":" in JSON object');
        i++;
        const dup = walk(depth + 1);
        if (dup !== null) return dup;
        ws();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === '}') {
          i++;
          return null;
        }
        throw new Error('Expected "," or "}" in JSON object');
      }
      throw new Error('Unterminated JSON object');
    }
    if (c === '[') {
      i++;
      ws();
      if (text[i] === ']') {
        i++;
        return null;
      }
      while (i < n) {
        const dup = walk(depth + 1);
        if (dup !== null) return dup;
        ws();
        if (text[i] === ',') {
          i++;
          continue;
        }
        if (text[i] === ']') {
          i++;
          return null;
        }
        throw new Error('Expected "," or "]" in JSON array');
      }
      throw new Error('Unterminated JSON array');
    }
    while (i < n && !/[\s,\]}]/.test(text[i])) i++;
    return null;
  };
  return walk(0);
}

function isBinarySpoof(buf) {
  if (!buf || buf.length === 0) return true;
  if (buf.includes(0x00)) return true;
  for (const prefix of BINARY_PREFIXES) {
    if (buf.length >= prefix.length && buf.subarray(0, prefix.length).equals(prefix)) return true;
  }
  if (buf.length >= 4 && buf[0] === 0x4d && buf[1] === 0x5a) return true; // MZ
  const head128 = buf.subarray(0, Math.min(buf.length, 128));
  for (const marker of POLYGLOT_MARKERS) {
    if (head128.includes(marker)) return true;
  }
  const head512 = buf.subarray(0, Math.min(buf.length, 512)).toString('latin1').toLowerCase();
  if (head512.includes('<script')) return true;
  return false;
}

function safeReadArtifact(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath || rawPath.includes('\0')) {
    return { ok: false, reason: 'missing' };
  }
  let st;
  try {
    st = fs.lstatSync(rawPath);
  } catch {
    return { ok: false, reason: 'missing' };
  }
  if (st.isSymbolicLink()) return { ok: false, reason: 'symlink' };
  if (!st.isFile()) return { ok: false, reason: 'not_regular_file' };
  if (st.size === 0) return { ok: false, reason: 'empty' };
  if (st.size > MAX_ARTIFACT_BYTES) return { ok: false, reason: 'too_large' };
  let buf;
  try {
    buf = fs.readFileSync(rawPath);
  } catch {
    return { ok: false, reason: 'unreadable' };
  }
  if (isBinarySpoof(buf)) return { ok: false, reason: 'binary_spoof' };
  let text;
  try {
    text = UTF8_DECODER.decode(buf);
  } catch {
    return { ok: false, reason: 'invalid_utf8' };
  }
  return { ok: true, path: path.resolve(rawPath), name: path.basename(rawPath), size: buf.length, buf, text };
}

function safeRelPath(raw) {
  if (typeof raw !== 'string' || !raw || raw.length > 420) return false;
  if (raw.startsWith('/') || raw.startsWith('-') || raw.endsWith('/') || raw.includes('\0') || raw.includes('\\')) return false;
  if (/^[a-zA-Z]:/.test(raw)) return false;
  if (/[\x00-\x1f\x7f]/.test(raw)) return false;
  const parts = raw.split('/');
  return parts.every((p) => p !== '' && p !== '.' && p !== '..');
}

function sanitizeAnchorSeg(raw, fallback = 'unknown') {
  const s = String(raw ?? fallback)
    .replace(/[\x00-\x1f\x7f\\]/g, '_')
    .replace(/\.\./g, '__')
    .replace(/\s+/g, '_')
    .replace(/^\/+/, '');
  return (s || fallback).slice(0, 120);
}

function clampAnchor(uri, fallback = `ext:${BLADE_ID}:artifact`) {
  const clean = String(uri).replace(/[\x00-\x1f\x7f]/g, '_');
  if (Buffer.byteLength(clean, 'utf8') <= MAX_ANCHOR_BYTES) return clean;
  // Truncate UTF-8 cleanly to stay within MAX_ANCHOR_BYTES.
  let out = '';
  for (const ch of clean) {
    if (Buffer.byteLength(out + ch, 'utf8') > MAX_ANCHOR_BYTES - 3) break;
    out += ch;
  }
  return out || fallback;
}

function extAnchor(rest) {
  return clampAnchor(`ext:${BLADE_ID}:${rest}`);
}

function codeAnchor(relPath, line = 1) {
  const safeLine = Number.isInteger(line) && line >= 1 ? line : 1;
  if (!safeRelPath(relPath) || relPath.includes(':')) return null;
  const candidate = `code:${relPath}:${safeLine}-${safeLine}`;
  if (Buffer.byteLength(candidate, 'utf8') > MAX_ANCHOR_BYTES) return null;
  return candidate;
}

function parseFileAnchorFromError(errText, fallbackAnchor) {
  const msg = String(errText || '');
  const driftMatch = /^Byte-diff drift in generated artifact:\s*(.+)$/.exec(msg);
  if (driftMatch) {
    const rel = driftMatch[1].trim();
    const c = codeAnchor(rel, 1);
    if (c) return { anchor: c, relPath: rel, kind: 'drift' };
  }
  const secretMatch = /pattern\s+"[^"]+"\s+matched\s+in\s+(.+)$/.exec(msg);
  if (secretMatch) {
    const rel = secretMatch[1].trim();
    const c = codeAnchor(rel, 1);
    if (c) return { anchor: c, relPath: rel, kind: 'secret-scan' };
  }
  const lineMatch = /\bin\s+([^\s:()"']+\/[^\s:()"']+|[^\s:()"']+\.[a-zA-Z0-9]{1,12}):(\d+)\b/.exec(msg);
  if (lineMatch) {
    const rel = lineMatch[1].replace(/[.,;]+$/, '');
    const ln = Number(lineMatch[2]);
    const c = codeAnchor(rel, ln);
    if (c) return { anchor: c, relPath: rel, kind: 'file' };
  }
  const inFileMatch = /\bin\s+([^\s()"']+\/[^\s()"']+)\b/.exec(msg);
  if (inFileMatch) {
    const rel = inFileMatch[1].replace(/[.,;]+$/, '');
    const c = codeAnchor(rel, 1);
    if (c) return { anchor: c, relPath: rel, kind: 'file' };
  }
  return { anchor: fallbackAnchor, relPath: null, kind: 'invariant' };
}

function isStrictIsoDate(str) {
  if (typeof str !== 'string') return false;
  const m = ISO_DATE_RE.exec(str);
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

function stripTomlComment(line) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote === '"') {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') quote = null;
    } else if (quote === "'") {
      if (ch === "'") quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function splitTomlArrayItems(inner) {
  const items = [];
  let cur = '';
  let quote = null;
  let escaped = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote === '"') {
      cur += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') quote = null;
    } else if (quote === "'") {
      cur += ch;
      if (ch === "'") quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
    } else if (ch === ',') {
      const trimmed = cur.trim();
      if (trimmed) items.push(trimmed);
      cur = '';
    } else {
      cur += ch;
    }
  }
  const tail = cur.trim();
  if (tail) items.push(tail);
  return items;
}

function parseTomlScalar(raw) {
  const s = raw.trim();
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^[+-]?\d+$/.test(s)) return Number(s);
  if (s.startsWith('"') && s.endsWith('"')) return JSON.parse(s);
  if (s.startsWith("'") && s.endsWith("'")) return s.slice(1, -1);
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitTomlArrayItems(inner).map(parseTomlScalar);
  }
  throw new Error(`Unsupported TOML value: ${s.slice(0, 48)}`);
}

function isBalancedGlob(g) {
  let braceDepth = 0;
  let inBracket = false;
  let clsChars = '';
  let sawNeg = false;
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (inBracket) {
      if (c === ']' && clsChars.length > 0) {
        for (let k = 0; k < clsChars.length; k++) {
          if (k + 2 < clsChars.length && clsChars[k + 1] === '-') {
            if (clsChars.charCodeAt(k) > clsChars.charCodeAt(k + 2)) return false;
            k += 2;
          }
        }
        inBracket = false;
        clsChars = '';
      } else if (clsChars.length === 0 && !sawNeg && (c === '!' || c === '^')) {
        sawNeg = true;
      } else {
        clsChars += c;
      }
      continue;
    }
    if (c === '[') { inBracket = true; clsChars = ''; sawNeg = false; }
    else if (c === ']') return false;
    else if (c === '{') braceDepth++;
    else if (c === '}') { if (braceDepth === 0) return false; braceDepth--; }
  }
  return !inBracket && braceDepth === 0;
}

function isValidUiSurfaceGlob(g) {
  if (
    typeof g !== 'string' || g.trim() === '' || g !== g.trim()
    || g.includes('\0') || g.includes('\\') || g.startsWith('/') || g.startsWith('-')
    || g.endsWith('/') || /^[a-zA-Z]:/.test(g)
  ) {
    return false;
  }
  const parts = g.split('/');
  if (parts.some((seg) => seg === '' || seg === '.' || seg === '..')) return false;
  return isBalancedGlob(g);
}

function parseSimpleToml(text) {
  const root = {};
  let section = root;
  const seenTables = new Set();
  const implicitParents = new Set();
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  for (let idx = 0; idx < lines.length; idx++) {
    let line = stripTomlComment(lines[idx]).trim();
    if (!line) continue;
    if (line.startsWith('[')) {
      const m = /^\[([a-zA-Z0-9_.-]+)\]$/.exec(line);
      if (!m) return { ok: false, error: `Line ${idx + 1}: invalid TOML table header` };
      const tableName = m[1];
      if (tableName.includes('.')) {
        const parts = tableName.split('.');
        if (
          parts.length !== 2
          || !/^[a-zA-Z0-9_-]+$/.test(parts[0])
          || !/^[a-zA-Z0-9_-]+$/.test(parts[1])
          || parts[0] === '__proto__' || parts[0] === 'constructor' || parts[0] === 'prototype'
          || parts[1] === '__proto__' || parts[1] === 'constructor' || parts[1] === 'prototype'
          || !DOTTED_TABLE_PARENTS.has(parts[0])
        ) {
          return { ok: false, error: `Line ${idx + 1}: invalid TOML table header [${tableName}]` };
        }
        const [parent, child] = parts;
        if (Object.hasOwn(root, parent) && !implicitParents.has(parent)) {
          return { ok: false, error: `Line ${idx + 1}: duplicate or colliding TOML table [${tableName}]` };
        }
        if (!implicitParents.has(parent)) {
          root[parent] = {};
          implicitParents.add(parent);
        }
        if (Object.hasOwn(root[parent], child)) {
          return { ok: false, error: `Line ${idx + 1}: duplicate TOML table [${tableName}]` };
        }
        seenTables.add(tableName);
        root[parent][child] = {};
        section = root[parent][child];
        continue;
      }
      if (!/^[a-zA-Z0-9_-]+$/.test(tableName) || tableName === '__proto__' || tableName === 'constructor' || tableName === 'prototype') {
        return { ok: false, error: `Line ${idx + 1}: invalid TOML table header [${tableName}]` };
      }
      if (seenTables.has(tableName) || Object.hasOwn(root, tableName)) {
        return { ok: false, error: `Line ${idx + 1}: duplicate TOML table [${tableName}]` };
      }
      seenTables.add(tableName);
      root[tableName] = {};
      section = root[tableName];
      continue;
    }
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) return { ok: false, error: `Line ${idx + 1}: expected key = value` };
    const key = line.slice(0, eqIdx).trim();
    if (!/^[a-zA-Z0-9_-]+$/.test(key) || key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return { ok: false, error: `Line ${idx + 1}: invalid TOML key "${key}"` };
    }
    if (Object.hasOwn(section, key)) return { ok: false, error: `Line ${idx + 1}: duplicate TOML key "${key}"` };
    let valStr = line.slice(eqIdx + 1).trim();
    if (valStr.startsWith('[') && !valStr.includes(']')) {
      while (!valStr.endsWith(']') && idx + 1 < lines.length) {
        idx++;
        const cont = stripTomlComment(lines[idx]).trim();
        if (cont) valStr += ` ${cont}`;
      }
    }
    try {
      section[key] = parseTomlScalar(valStr);
    } catch (err) {
      return { ok: false, error: `Line ${idx + 1}: ${err.message}` };
    }
  }
  return { ok: true, value: root };
}

function tryParseJsonObject(text) {
  let dupKey = null;
  try {
    dupKey = findDuplicateJsonKey(text);
  } catch (err) {
    return { ok: false, error: err.message, dupKey: null };
  }
  try {
    const doc = JSON.parse(text);
    if (!isPlainObject(doc)) return { ok: false, error: 'JSON root must be an object.', dupKey };
    return { ok: true, value: doc, dupKey };
  } catch (err) {
    return { ok: false, error: err.message, dupKey };
  }
}

function isSpinaTomlMarkers(text, baseName) {
  const hasAppName = /(?:^|\n)\s*app_name\s*=/.test(text);
  const markers = [
    /(?:^|\n)\s*app_name\s*=/,
    /(?:^|\n)\s*archetype\s*=/,
    /(?:^|\n)\s*platforms\s*=/,
    /(?:^|\n)\s*spina_version\s*=/,
    /(?:^|\n)\s*\[core\]/,
    /(?:^|\n)\s*\[contracts\]/,
    /(?:^|\n)\s*\[guards\]/,
    /(?:^|\n)\s*\[adaptive\]/,
    /(?:^|\n)\s*\[viewports\]/,
    /(?:^|\n)\s*\[ui_surfaces\]/,
    /(?:^|\n)\s*\[renderers(?:\.[a-z0-9_-]+)?\]/,
  ];
  const hits = markers.filter((re) => re.test(text)).length;
  if (baseName.toLowerCase() === 'spina.toml') return hasAppName || hits >= 2;
  return hits >= 3;
}

function classifyArtifact(fileInfo) {
  const baseName = fileInfo.name.toLowerCase();
  const ext = path.extname(baseName);
  const trimmed = fileInfo.text.trimStart();

  if (ext === '.toml') {
    if (!isSpinaTomlMarkers(fileInfo.text, baseName)) return null;
    const parsed = parseSimpleToml(fileInfo.text);
    return { kind: 'spina-toml', mediaType: 'application/toml', confidence: 95, parsed };
  }

  if (ext === '.json' || ext === '.lock') {
    if (!trimmed.startsWith('{')) return null;
    const parsed = tryParseJsonObject(fileInfo.text);
    if (!parsed.ok) return null;
    const doc = parsed.value;
    const keys = Object.keys(doc);

    if (doc.schema === 'spina.review-snapshot.v1') {
      return {
        kind: 'review-snapshot',
        mediaType: 'application/vnd.spina.review-snapshot+json',
        confidence: 99,
        parsed,
      };
    }

    const hasReceiptMarkers = (
      doc.schema_version === 1
      && Object.hasOwn(doc, 'digest_sha256')
      && Object.hasOwn(doc, 'cell_counts')
      && Object.hasOwn(doc, 'unprovisioned_cells')
      && Object.hasOwn(doc, 'verdict')
      && Object.hasOwn(doc, 'mode')
    );
    if (hasReceiptMarkers || (baseName === 'spina-receipt.json' && (Object.hasOwn(doc, 'digest_sha256') || Object.hasOwn(doc, 'cell_counts')))) {
      return {
        kind: 'gate-receipt',
        mediaType: 'application/vnd.spina.gate-receipt+json',
        confidence: 97,
        parsed,
      };
    }

    const hasLockMarkers = (
      typeof doc.spina_version === 'string'
      && (Object.hasOwn(doc, 'contract_sha256') || isPlainObject(doc.generated))
    );
    if (hasLockMarkers && (baseName === 'spina.lock' || (Object.hasOwn(doc, 'contract_sha256') && isPlainObject(doc.generated)))) {
      return { kind: 'spina-lock', mediaType: 'application/json', confidence: 95, parsed };
    }

    const ratchetSections = ['store_files', 'store_aggregates', 'go_files'].filter((k) => Object.hasOwn(doc, k));
    const isRatchetDoc = (
      keys.every((k) => RATCHET_ALLOWED_KEYS.has(k))
      && ((ratchetSections.length > 0 && (baseName === 'spina.ratchet.json' || doc.schema_version === 1))
        || (baseName === 'spina.ratchet.json' && doc.schema_version === 1))
    );
    if (isRatchetDoc || (baseName === 'spina.ratchet.json' && ratchetSections.length > 0)) {
      return { kind: 'spina-ratchet', mediaType: 'application/json', confidence: 94, parsed };
    }

    const isVariancesDoc = (
      Array.isArray(doc.variances)
      && (baseName === 'variances.json' || (doc.schema_version === 1 && keys.every((k) => VARIANCE_TOP_KEYS.has(k))))
    );
    if (isVariancesDoc) {
      return { kind: 'spina-variances', mediaType: 'application/json', confidence: 94, parsed };
    }
  }

  return null;
}

function buildReceipt(status, findings, summary) {
  const expectedCodes = { PASS: 0, FAIL: 1, SKIPPED: 3 };
  const blocking = findings.filter((f) => f.severity === 'blocking').length;
  const advisory = findings.length - blocking;
  const payload = {
    schema: 'audit-receipt.v2',
    source: BLADE_ID,
    status,
    exitCode: expectedCodes[status],
    blocking,
    advisory,
    summary,
    findings,
  };
  return { ...payload, digest: canonicalJsonDigest(payload) };
}

function buildReviewView({ packet, compareMode, title, subtitle, metrics, items, overlays, controls }) {
  const mode = COMPARE_MODES.has(compareMode) ? compareMode : 'structural';
  return {
    schema: 'review-view.v1',
    bladeId: BLADE_ID,
    packetId: String(packet?.packetId || 'pkt_local'),
    revisionId: String(packet?.revisionId || 'rev_1'),
    surface: 'document',
    compareMode: mode,
    title: String(title || 'Spina Contracts'),
    subtitle: String(subtitle || ''),
    metrics: metrics || [],
    items: items || [],
    overlays: (overlays || []).slice(0, MAX_OVERLAYS),
    controls: controls || ['recheck', 'filter-blocking', 'promote-scar'],
  };
}

function findingToOverlay(f, idx) {
  return {
    id: `ov-${idx + 1}`,
    anchor: f.anchor,
    severity: f.severity,
    label: f.id,
    message: f.detail,
  };
}

function verifySnapshotIntegrity(doc, dupKey) {
  if (dupKey !== null) {
    return { ok: false, id: 'SPINA-DUPLICATE-KEY', detail: `Duplicate JSON key "${dupKey}" in review snapshot.` };
  }
  if (doc.schema !== 'spina.review-snapshot.v1' || doc.schema_version !== 1) {
    return { ok: false, id: 'SPINA-SNAPSHOT-TAMPERED', detail: 'Invalid review snapshot schema or schema_version (expected spina.review-snapshot.v1 / 1).' };
  }
  if (typeof doc.digest_sha256 !== 'string' || !HEX64_RE.test(doc.digest_sha256)) {
    return { ok: false, id: 'SPINA-SNAPSHOT-TAMPERED', detail: 'Missing or malformed digest_sha256 (expected 64 lowercase hex chars).' };
  }
  const { digest_sha256, ...body } = doc;
  let computed;
  try {
    computed = canonicalJsonDigest(body);
  } catch (err) {
    return { ok: false, id: 'SPINA-SNAPSHOT-TAMPERED', detail: `Failed computing snapshot digest: ${err.message}` };
  }
  if (computed !== digest_sha256) {
    return {
      ok: false,
      id: 'SPINA-SNAPSHOT-TAMPERED',
      detail: `Snapshot digest mismatch (recorded ${digest_sha256.slice(0, 12)} != computed ${computed.slice(0, 12)}).`,
    };
  }
  return { ok: true };
}

function verifyGateReceiptIntegrity(doc, dupKey) {
  if (dupKey !== null) {
    return { ok: false, id: 'SPINA-DUPLICATE-KEY', detail: `Duplicate JSON key "${dupKey}" in gate receipt.` };
  }
  const keys = Object.keys(doc);
  if (!keys.every((k) => RECEIPT_ALLOWED_KEYS.has(k))) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Unexpected top-level key(s) in Spina gate receipt.' };
  }
  if (!RECEIPT_REQUIRED_KEYS.every((k) => Object.hasOwn(doc, k))) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Missing required key(s) in Spina gate receipt.' };
  }
  if (doc.schema_version !== 1 || (doc.mode !== 'dev' && doc.mode !== 'release')) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Invalid schema_version or mode in Spina gate receipt.' };
  }
  if (typeof doc.dirty !== 'boolean' || typeof doc.invariant_fail !== 'boolean') {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Invalid boolean fields in Spina gate receipt.' };
  }
  if (typeof doc.spina_version !== 'string' || !GATE_VERDICTS.has(doc.verdict)) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Invalid spina_version or verdict in Spina gate receipt.' };
  }
  if (doc.repo_sha !== null && (typeof doc.repo_sha !== 'string' || !doc.repo_sha)) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Invalid repo_sha in Spina gate receipt (expected null or non-empty string).' };
  }
  if (doc.contract_sha256 !== null && (typeof doc.contract_sha256 !== 'string' || !HEX64_RE.test(doc.contract_sha256))) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Invalid contract_sha256 in Spina gate receipt (expected null or 64 lowercase hex).' };
  }
  if (!isPlainObject(doc.cell_counts) || !Array.isArray(doc.unprovisioned_cells) || !doc.unprovisioned_cells.every(isPlainObject)) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Invalid cell_counts or unprovisioned_cells in Spina gate receipt.' };
  }
  for (const ck of CELL_COUNT_KEYS) {
    if (!Number.isInteger(doc.cell_counts[ck]) || doc.cell_counts[ck] < 0) {
      return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: `Invalid cell_counts.${ck} in Spina gate receipt (expected non-negative integer).` };
    }
  }
  if (Object.hasOwn(doc, 'renderer_tests') && (!Array.isArray(doc.renderer_tests) || !doc.renderer_tests.every(isPlainObject))) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Invalid renderer_tests in Spina gate receipt.' };
  }
  if (Object.hasOwn(doc, 'evidence_targets') && (!Array.isArray(doc.evidence_targets) || !doc.evidence_targets.every(isPlainObject))) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Invalid evidence_targets in Spina gate receipt.' };
  }
  if (Object.hasOwn(doc, 'coverage') && !isPlainObject(doc.coverage)) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Invalid coverage in Spina gate receipt.' };
  }
  if (typeof doc.digest_sha256 !== 'string' || !HEX64_RE.test(doc.digest_sha256)) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: 'Missing or malformed digest_sha256 in Spina gate receipt.' };
  }
  const { digest_sha256, ...body } = doc;
  let computed;
  try {
    computed = canonicalJsonDigest(body);
  } catch (err) {
    return { ok: false, id: 'SPINA-RECEIPT-TAMPERED', detail: `Failed computing receipt digest: ${err.message}` };
  }
  if (computed !== digest_sha256) {
    return {
      ok: false,
      id: 'SPINA-RECEIPT-TAMPERED',
      detail: `Gate receipt digest mismatch (recorded ${digest_sha256.slice(0, 12)} != computed ${computed.slice(0, 12)}).`,
    };
  }
  return { ok: true };
}

function inspectReviewSnapshot(doc, dupKey) {
  const findings = [];
  const integrity = verifySnapshotIntegrity(doc, dupKey);
  if (!integrity.ok) {
    findings.push({
      id: integrity.id,
      anchor: extAnchor('integrity/digest_sha256'),
      severity: 'blocking',
      detail: integrity.detail,
    });
    return {
      status: 'FAIL',
      findings,
      summary: `${integrity.id}: ${integrity.detail}`,
      meta: buildSnapshotMeta(doc, 'FAIL', 1),
      items: [],
    };
  }

  if (!isPlainObject(doc.check) || typeof doc.check.ok !== 'boolean' || !isPlainObject(doc.check.invariants)) {
    findings.push({
      id: 'SPINA-SNAPSHOT-INCOMPLETE',
      anchor: extAnchor('integrity/check'),
      severity: 'blocking',
      detail: 'Snapshot is missing required check.ok boolean or check.invariants object.',
    });
    return {
      status: 'FAIL',
      findings,
      summary: 'SPINA-SNAPSHOT-INCOMPLETE: missing check.ok or check.invariants',
      meta: buildSnapshotMeta(doc, 'FAIL', 1),
      items: [],
    };
  }

  const check = doc.check;
  const mode = check.mode === 'release' ? 'release' : (check.mode === 'dev' ? 'dev' : 'dev');
  const invariants = check.invariants;
  const explanations = isPlainObject(check.explanations) ? check.explanations : {};
  const cellMatrix = isPlainObject(check.cell_matrix) ? check.cell_matrix : {};
  const cells = Array.isArray(cellMatrix.cells) ? cellMatrix.cells : [];
  const statusObj = isPlainObject(doc.status) ? doc.status : {};
  const diffObj = isPlainObject(doc.diff) ? doc.diff : {};
  const ratchetObj = isPlainObject(doc.ratchet) ? doc.ratchet : {};
  const adaptiveObj = isPlainObject(doc.adaptive) ? doc.adaptive : null;
  const variancesObj = isPlainObject(doc.variances) ? doc.variances : null;

  if (check.mode !== 'dev' && check.mode !== 'release') {
    findings.push({
      id: 'SPINA-SNAPSHOT-INCOMPLETE',
      anchor: extAnchor('integrity/mode'),
      severity: 'blocking',
      detail: `Invalid check.mode "${check.mode}" (expected "dev" or "release").`,
    });
  }
  if (!isPlainObject(check.cell_matrix) || !isPlainObject(check.cell_matrix.counts) || !CELL_COUNT_KEYS.every((ck) => Number.isInteger(check.cell_matrix.counts[ck]) && check.cell_matrix.counts[ck] >= 0)) {
    findings.push({
      id: 'SPINA-SNAPSHOT-INCOMPLETE',
      anchor: extAnchor('integrity/cell_matrix'),
      severity: 'blocking',
      detail: 'Snapshot is missing valid non-negative integer check.cell_matrix.counts fields.',
    });
  }

  const orderedInvIds = [
    ...KNOWN_INVARIANTS,
    ...Object.keys(invariants).filter((k) => !KNOWN_INVARIANTS.includes(k)),
  ];

  const items = [];
  let invariantsFailed = 0;

  for (const invId of orderedInvIds) {
    const invAnchor = extAnchor(`invariant/${sanitizeAnchorSeg(invId)}`);
    if (!Object.hasOwn(invariants, invId) || !isPlainObject(invariants[invId])) {
      invariantsFailed++;
      findings.push({
        id: 'SPINA-INVARIANT-MISSING',
        anchor: invAnchor,
        severity: 'blocking',
        detail: `Required invariant ${invId} is missing or malformed in snapshot.`,
      });
      items.push({
        kind: 'invariant',
        id: invId,
        title: invId,
        status: 'MISSING',
        ok: false,
        errorCount: 1,
        explanation: 'Regenerate snapshot with a complete spina check run.',
        anchor: invAnchor,
      });
      continue;
    }
    const inv = invariants[invId];
    if (typeof inv.ok !== 'boolean') {
      invariantsFailed++;
      findings.push({
        id: 'SPINA-INVARIANT-INVALID',
        anchor: invAnchor,
        severity: 'blocking',
        detail: `Invariant ${invId} has non-boolean ok value (${JSON.stringify(inv.ok)}).`,
      });
      items.push({
        kind: 'invariant',
        id: invId,
        title: invId,
        status: 'INVALID',
        ok: false,
        errorCount: 1,
        explanation: 'Invariant ok must be a strict boolean.',
        anchor: invAnchor,
      });
      continue;
    }
    const invErrors = Array.isArray(inv.errors) ? inv.errors : [];
    const invOk = inv.ok;
    const displayStatus = inv.display_status || inv.verdict || (invOk ? 'PASS' : 'FAIL');
    if (!invOk) invariantsFailed++;

    items.push({
      kind: 'invariant',
      id: invId,
      title: invId,
      status: displayStatus,
      ok: invOk,
      errorCount: invErrors.length,
      explanation: typeof explanations[invId] === 'string' ? explanations[invId] : '',
      anchor: invAnchor,
    });

    if (!invOk) {
      if (invErrors.length === 0) {
        findings.push({
          id: invId,
          anchor: invAnchor,
          severity: 'blocking',
          detail: `${invId} failed (${displayStatus}).`,
        });
      } else {
        for (const errMsg of invErrors) {
          const parsed = parseFileAnchorFromError(errMsg, invAnchor);
          findings.push({
            id: invId,
            anchor: parsed.anchor,
            severity: 'blocking',
            detail: String(errMsg),
          });
        }
      }
    }
  }

  // Compact drift summary row in `view.items` (all file-by-file findings & anchors stay in `findings[]` and `overlays[]`).
  const diffEntries = Array.isArray(diffObj.entries) ? diffObj.entries : [];
  const driftedEntries = diffEntries.filter((e) => isPlainObject(e) && e.status && e.status !== 'CLEAN');
  const driftSummaryObj = isPlainObject(diffObj.summary) ? diffObj.summary : (isPlainObject(statusObj.drift_summary) ? statusObj.drift_summary : {});
  const driftCountFromSummary = Object.entries(driftSummaryObj)
    .filter(([k]) => k !== 'CLEAN')
    .reduce((acc, [, v]) => acc + (Number.isInteger(v) ? v : 0), 0);
  const totalDrifted = Math.max(driftedEntries.length, driftCountFromSummary);
  if (totalDrifted > 0) {
    const byStatus = new Map();
    for (const entry of driftedEntries) {
      const st = String(entry.status);
      byStatus.set(st, (byStatus.get(st) || 0) + 1);
    }
    if (byStatus.size === 0) {
      for (const [k, v] of Object.entries(driftSummaryObj)) {
        if (k !== 'CLEAN' && Number.isInteger(v) && v > 0) byStatus.set(k, v);
      }
    }
    const breakdown = [...byStatus.entries()].map(([k, v]) => `${k}: ${v}`).join(', ');
    items.push({
      kind: 'drift',
      id: 'drift:summary',
      title: `${totalDrifted} drifted artifact(s)${breakdown ? ` (${breakdown})` : ''}`,
      status: `${totalDrifted} DRIFTED`,
      count: totalDrifted,
      breakdown: Object.fromEntries(byStatus),
      anchor: extAnchor('drift/summary'),
    });
  }

  // Unprovisioned cells -> all per-cell findings & anchors stay in `findings[]`/`overlays[]`, while `view.items` stays concise.
  const unprovCells = cells.filter((c) => isPlainObject(c) && c.status === 'UNPROVISIONED');
  for (const cell of unprovCells) {
    const row = sanitizeAnchorSeg(cell.row, 'row');
    const col = sanitizeAnchorSeg(cell.col, 'col');
    const cAnchor = extAnchor(`cell/${row}/${col}`);
    const tool = cell.missing_toolchain ? ` (missing ${cell.missing_toolchain})` : '';
    findings.push({
      id: 'SPINA-CELL-UNPROVISIONED',
      anchor: cAnchor,
      severity: mode === 'release' ? 'blocking' : 'advisory',
      detail: `UNPROVISIONED cell ${cell.axis || 'matrix'}:${cell.row}/${cell.col}${tool}.`,
    });
  }
  if (unprovCells.length > 0) {
    const missingTools = [...new Set(unprovCells.map((c) => c.missing_toolchain).filter(Boolean))];
    const toolSuffix = missingTools.length > 0 ? ` — missing: ${missingTools.join(', ')}` : '';
    items.push({
      kind: 'cell',
      id: 'cell:unprovisioned-summary',
      title: `${unprovCells.length} unprovisioned cell(s)${toolSuffix}`,
      status: 'UNPROVISIONED',
      count: unprovCells.length,
      missingToolchains: missingTools,
      anchor: extAnchor('cell/unprovisioned'),
    });
  }

  // Version skew advisory (`cli != lock`).
  const cliVer = statusObj.versions?.cli || doc.spina_version || '';
  const lockVer = statusObj.versions?.lock ?? diffObj.lock_spina_version ?? doc.doctor?.versions?.spina_lock ?? null;
  if (typeof cliVer === 'string' && cliVer && typeof lockVer === 'string' && lockVer && cliVer !== lockVer) {
    findings.push({
      id: 'SPINA-VERSION-SKEW',
      anchor: extAnchor(`version-skew/${sanitizeAnchorSeg(cliVer)}-vs-${sanitizeAnchorSeg(lockVer)}`),
      severity: 'advisory',
      detail: `Spina CLI version (${cliVer}) differs from spina.lock (${lockVer}); run "spina upgrade" or "spina gen".`,
    });
  }

  // Surface adaptive summary & variances entries when present in snapshot.
  if (adaptiveObj) {
    items.push({
      kind: 'adaptive',
      id: 'adaptive:status',
      title: adaptiveObj.enabled ? `Adaptive (${adaptiveObj.contract || 'enabled'})` : 'Adaptive (disabled)',
      status: adaptiveObj.enabled ? (adaptiveObj.ok === false ? 'FAIL' : 'ENABLED') : 'NOT_APPLICABLE',
      hardcodeFindings: Number.isInteger(adaptiveObj.hardcode_findings) ? adaptiveObj.hardcode_findings : 0,
      anchor: extAnchor('adaptive/status'),
    });
  }
  if (variancesObj && Array.isArray(variancesObj.variances)) {
    if (variancesObj.variances.length > 8) {
      items.push({
        kind: 'variance',
        id: 'variance:summary',
        title: `${variancesObj.variances.length} variance waiver(s) declared`,
        status: 'CONFIGURED',
        count: variancesObj.variances.length,
        anchor: extAnchor('variance/summary'),
      });
    } else {
      for (let vi = 0; vi < variancesObj.variances.length; vi++) {
        const ve = variancesObj.variances[vi];
        if (!isPlainObject(ve)) continue;
        const vid = sanitizeAnchorSeg(ve.id, `index-${vi}`);
        items.push({
          kind: 'variance',
          id: `variance:${vid}`,
          title: String(ve.id || `variance[${vi}]`),
          platform: String(ve.platform || ''),
          status: ve.permanent ? 'PERMANENT' : String(ve.review_by || 'TEMP'),
          anchor: extAnchor(`variance/${vid}`),
        });
      }
    }
  } else if (variancesObj && typeof variancesObj._error === 'string') {
    findings.push({
      id: 'INV_VARIANCE_HONESTY',
      anchor: extAnchor('variance/error'),
      severity: 'blocking',
      detail: `Failed loading contracts/variances.json: ${variancesObj._error}`,
    });
  }

  // Tightenable ratchet entries advisory (backed by real measured_loc from snapshot).
  const ratchetEntries = Array.isArray(ratchetObj.entries) ? ratchetObj.entries : [];
  for (const re of ratchetEntries) {
    if (!isPlainObject(re)) continue;
    if (re.status === 'TIGHTENABLE') {
      findings.push({
        id: 'SPINA-RATCHET-TIGHTENABLE',
        anchor: extAnchor(`ratchet/${sanitizeAnchorSeg(re.key)}`),
        severity: 'advisory',
        detail: `Ratchet entry ${re.key} (${re.measured_loc}/${re.cap} LOC) can be tightened by ${re.headroom} LOC.`,
      });
    }
  }

  const matrixFailCells = cells.filter((c) => isPlainObject(c) && c.status === 'FAIL');
  for (const fc of matrixFailCells) {
    const row = sanitizeAnchorSeg(fc.row, 'row');
    const col = sanitizeAnchorSeg(fc.col, 'col');
    findings.push({
      id: 'SPINA-CELL-FAIL',
      anchor: extAnchor(`cell/${row}/${col}`),
      severity: 'blocking',
      detail: `FAIL cell ${fc.axis || 'matrix'}:${fc.row}/${fc.col}.`,
    });
  }
  const countsFail = Number.isInteger(cellMatrix.counts?.fail) ? cellMatrix.counts.fail : 0;
  const countsUnprov = Number.isInteger(cellMatrix.counts?.unprovisioned) ? cellMatrix.counts.unprovisioned : 0;
  if (countsFail > 0 && matrixFailCells.length === 0 && invariants.INV_NO_SILENT_SKIP?.ok === true) {
    findings.push({
      id: 'SPINA-CELL-FAIL',
      anchor: extAnchor('cell/fail'),
      severity: 'blocking',
      detail: `cell_matrix reports ${countsFail} failing cell(s) despite INV_NO_SILENT_SKIP ok=true.`,
    });
  }
  if (countsUnprov !== unprovCells.length) {
    findings.push({
      id: 'SPINA-MATRIX-INCONSISTENT',
      anchor: extAnchor('integrity/cell_matrix'),
      severity: 'blocking',
      detail: `cell_matrix.counts.unprovisioned (${countsUnprov}) does not match unprovisioned cell entries (${unprovCells.length}).`,
    });
  }
  if (mode === 'release' && countsUnprov > 0 && unprovCells.length === 0) {
    findings.push({
      id: 'SPINA-CELL-UNPROVISIONED',
      anchor: extAnchor('cell/unprovisioned'),
      severity: 'blocking',
      detail: `Release snapshot reports ${countsUnprov} UNPROVISIONED cell(s).`,
    });
  }
  const matrixVerdictFail = (
    invariants.INV_NO_SILENT_SKIP?.verdict === 'FAIL'
    || cellMatrix.ok === false
    || cellMatrix.verdict === 'FAIL'
  );
  if ((check.ok === false || matrixVerdictFail) && !findings.some((f) => f.severity === 'blocking')) {
    const fallbackErr = Array.isArray(check.errors) && check.errors.length > 0
      ? check.errors.join('; ')
      : ((cellMatrix.ok === false || cellMatrix.verdict === 'FAIL')
        ? 'cell_matrix reported failure.'
        : (invariants.INV_NO_SILENT_SKIP?.verdict === 'FAIL' ? 'INV_NO_SILENT_SKIP.verdict is FAIL.' : 'Snapshot check.ok is false.'));
    findings.push({
      id: 'SPINA-CHECK-FAIL',
      anchor: extAnchor('integrity/check'),
      severity: 'blocking',
      detail: fallbackErr,
    });
  }

  const hasBlocking = findings.some((f) => f.severity === 'blocking') || check.ok !== true || matrixVerdictFail;
  const rawVerdict = invariants.INV_NO_SILENT_SKIP?.verdict
    ?? (hasBlocking ? 'FAIL' : (unprovCells.length > 0 ? 'PASS_WITH_UNPROVISIONED' : 'PASS'));
  const verdict = hasBlocking ? 'FAIL' : rawVerdict;
  const receiptStatus = hasBlocking ? 'FAIL' : 'PASS';
  const meta = buildSnapshotMeta(doc, verdict, invariantsFailed);
  const summary = `${meta.app_name} (${meta.mode}) ${verdict} — ${invariantsFailed} failed invariant(s), ${meta.drift_files} drifted file(s), ${meta.unprovisioned_cells} unprovisioned cell(s)`;
  return { status: receiptStatus, findings, summary, meta, items };
}

function buildSnapshotMeta(doc, verdict, invariantsFailed) {
  const check = isPlainObject(doc.check) ? doc.check : {};
  const statusObj = isPlainObject(doc.status) ? doc.status : {};
  const diffObj = isPlainObject(doc.diff) ? doc.diff : {};
  const ratchetObj = isPlainObject(doc.ratchet) ? doc.ratchet : {};
  const cellCounts = isPlainObject(check.cell_matrix?.counts) ? check.cell_matrix.counts : {};
  const driftSummary = isPlainObject(diffObj.summary) ? diffObj.summary : (isPlainObject(statusObj.drift_summary) ? statusObj.drift_summary : {});
  const driftFiles = Object.entries(driftSummary)
    .filter(([k]) => k !== 'CLEAN')
    .reduce((acc, [, v]) => acc + (Number.isInteger(v) ? v : 0), 0);
  const contractSha = statusObj.contract_sha256 || diffObj.contract_sha256 || '';
  return {
    app_name: String(doc.app_name || check.app_name || 'unknown'),
    spina_version: String(statusObj.versions?.cli || doc.spina_version || 'unknown'),
    lock_version: String(statusObj.versions?.lock ?? diffObj.lock_spina_version ?? doc.doctor?.versions?.spina_lock ?? 'none'),
    contract_sha256: typeof contractSha === 'string' && contractSha ? contractSha : 'none',
    mode: check.mode === 'release' ? 'release' : 'dev',
    verdict,
    invariants_failed: invariantsFailed,
    drift_files: driftFiles,
    unprovisioned_cells: Number.isInteger(cellCounts.unprovisioned) ? cellCounts.unprovisioned : 0,
    ratchet_over_cap: Number.isInteger(ratchetObj.summary?.over_cap) ? ratchetObj.summary.over_cap : 0,
    cells_pass: Number.isInteger(cellCounts.pass) ? cellCounts.pass : 0,
    cells_fail: Number.isInteger(cellCounts.fail) ? cellCounts.fail : 0,
    repo_sha: typeof doc.repo_sha === 'string' ? doc.repo_sha : '',
    dirty: Boolean(doc.dirty),
  };
}

function inspectGateReceipt(doc, dupKey) {
  const findings = [];
  const integrity = verifyGateReceiptIntegrity(doc, dupKey);
  if (!integrity.ok) {
    findings.push({
      id: integrity.id,
      anchor: extAnchor('integrity/digest_sha256'),
      severity: 'blocking',
      detail: integrity.detail,
    });
    return {
      status: 'FAIL',
      findings,
      summary: `${integrity.id}: ${integrity.detail}`,
      meta: {
        app_name: 'gate-receipt',
        spina_version: typeof doc.spina_version === 'string' ? doc.spina_version : 'unknown',
        lock_version: 'n/a',
        contract_sha256: typeof doc.contract_sha256 === 'string' ? doc.contract_sha256 : 'none',
        mode: doc.mode === 'release' ? 'release' : 'dev',
        verdict: 'FAIL',
        dirty: Boolean(doc.dirty),
        invariants_failed: doc.invariant_fail ? '>=1 (boolean)' : 'unknown',
        drift_files: 0,
        unprovisioned_cells: Array.isArray(doc.unprovisioned_cells) ? doc.unprovisioned_cells.length : 0,
        ratchet_over_cap: 0,
        cells_pass: Number.isInteger(doc.cell_counts?.pass) ? doc.cell_counts.pass : 0,
        cells_fail: Number.isInteger(doc.cell_counts?.fail) ? doc.cell_counts.fail : 0,
      },
      items: [],
    };
  }

  const items = [];
  const cellFailCount = doc.cell_counts.fail;
  const unprovCount = doc.cell_counts.unprovisioned;
  const rendererTests = Array.isArray(doc.renderer_tests) ? doc.renderer_tests : [];
  const rendererStatus = (rt) => {
    if (rt.status === 'UNPROVISIONED') {
      return ((rt.ok === null || rt.ok === undefined) && (rt.exit_code === null || rt.exit_code === undefined))
        ? 'UNPROVISIONED'
        : 'FAIL';
    }
    if (rt.status !== undefined && rt.status !== 'PASS') return 'FAIL';
    if (rt.ok === true && rt.exit_code === 0) return 'PASS';
    return 'FAIL';
  };
  const rendererFail = rendererTests.some((rt) => rendererStatus(rt) === 'FAIL');
  const rendererUnprov = rendererTests.some((rt) => rendererStatus(rt) === 'UNPROVISIONED');
  const evidenceTargets = Array.isArray(doc.evidence_targets) ? doc.evidence_targets : [];
  const requiredTargets = new Set();
  if (Array.isArray(doc.coverage?.capabilities)) {
    for (const cap of doc.coverage.capabilities) {
      if (!isPlainObject(cap) || cap.required === false || !Array.isArray(cap.scopes)) continue;
      for (const sc of cap.scopes) {
        if (!isPlainObject(sc) || sc.supported === false || !Array.isArray(sc.targets)) continue;
        for (const tid of sc.targets) if (typeof tid === 'string') requiredTargets.add(tid);
      }
    }
  }
  const isStrictCov = doc.coverage?.mode === 'strict';
  const evidenceFail = evidenceTargets.some((et) => (
    (et.status === 'pass' && (et.ok !== true || et.executed !== true || et.exit_code !== 0))
    || (et.status !== 'pass' && et.ok === true)
    || (isStrictCov && et.status === 'fail' && requiredTargets.has(et.target_id))
    || (doc.coverage?.strict_coverage === true && et.status !== 'pass' && requiredTargets.has(et.target_id))
  ));
  const evidenceUnprov = isStrictCov
    && doc.coverage?.strict_coverage === false
    && evidenceTargets.some((et) => requiredTargets.has(et.target_id) && et.status === 'skipped');
  const hasAnyUnprov = unprovCount > 0 || doc.unprovisioned_cells.length > 0 || rendererUnprov || evidenceUnprov;
  const expectedFail = cellFailCount > 0 || doc.invariant_fail || rendererFail || evidenceFail || (doc.mode === 'release' && (hasAnyUnprov || doc.dirty));
  const expectedVerdict = expectedFail
    ? 'FAIL'
    : (hasAnyUnprov ? 'PASS_WITH_UNPROVISIONED' : 'PASS');

  if (unprovCount !== doc.unprovisioned_cells.length) {
    findings.push({
      id: 'SPINA-RECEIPT-INCONSISTENT',
      anchor: extAnchor('receipt/unprovisioned_cells'),
      severity: 'blocking',
      detail: `Gate receipt cell_counts.unprovisioned (${unprovCount}) does not match unprovisioned_cells.length (${doc.unprovisioned_cells.length}).`,
    });
  }
  if (cellFailCount > 0) {
    findings.push({
      id: 'SPINA-CELL-FAIL',
      anchor: extAnchor('cell/fail'),
      severity: 'blocking',
      detail: `Gate receipt reports ${cellFailCount} failing cell(s).`,
    });
  }
  if (doc.verdict !== expectedVerdict && !(doc.verdict === 'FAIL' && expectedVerdict !== 'FAIL')) {
    findings.push({
      id: 'SPINA-RECEIPT-INCONSISTENT',
      anchor: extAnchor('receipt/verdict'),
      severity: 'blocking',
      detail: `Gate receipt verdict (${doc.verdict}) contradicts receipt fields (expected ${expectedVerdict}).`,
    });
  }
  if (doc.verdict === 'FAIL' || doc.invariant_fail) {
    findings.push({
      id: 'SPINA-GATE-FAIL',
      anchor: extAnchor(`receipt/${sanitizeAnchorSeg(doc.mode)}`),
      severity: 'blocking',
      detail: `Gate receipt verdict=${doc.verdict} invariant_fail=${doc.invariant_fail} dirty=${doc.dirty} (cell fails=${cellFailCount}).`,
    });
  }
  if (doc.mode === 'release' && doc.dirty) {
    findings.push({
      id: 'SPINA-DIRTY-RELEASE',
      anchor: extAnchor('receipt/dirty'),
      severity: 'blocking',
      detail: 'Release gate receipt was recorded on a dirty working tree.',
    });
  } else if (doc.dirty) {
    findings.push({
      id: 'SPINA-DIRTY-TREE',
      anchor: extAnchor('receipt/dirty'),
      severity: 'advisory',
      detail: 'Gate receipt was recorded on a dirty working tree.',
    });
  }
  for (const cell of doc.unprovisioned_cells) {
    if (!isPlainObject(cell)) continue;
    const row = sanitizeAnchorSeg(cell.row, 'row');
    const col = sanitizeAnchorSeg(cell.col, 'col');
    const cAnchor = extAnchor(`cell/${row}/${col}`);
    findings.push({
      id: 'SPINA-CELL-UNPROVISIONED',
      anchor: cAnchor,
      severity: doc.mode === 'release' ? 'blocking' : 'advisory',
      detail: `UNPROVISIONED cell ${cell.axis || 'matrix'}:${cell.row}/${cell.col}${cell.missing_toolchain ? ` (missing ${cell.missing_toolchain})` : ''}.`,
    });
  }
  if (doc.unprovisioned_cells.length > 0) {
    items.push({
      kind: 'cell',
      id: 'cell:unprovisioned-summary',
      title: `${doc.unprovisioned_cells.length} unprovisioned cell(s)`,
      status: 'UNPROVISIONED',
      count: doc.unprovisioned_cells.length,
      anchor: extAnchor('cell/unprovisioned'),
    });
  }
  for (const rt of doc.renderer_tests || []) {
    const plat = sanitizeAnchorSeg(rt.platform, 'platform');
    const rAnchor = extAnchor(`renderer/${plat}`);
    const status = rendererStatus(rt);
    items.push({ kind: 'renderer', id: `renderer:${plat}`, title: `renderer:${plat}`, status, anchor: rAnchor });
    if (status === 'FAIL') {
      findings.push({
        id: 'SPINA-RENDERER-FAIL',
        anchor: rAnchor,
        severity: 'blocking',
        detail: `Renderer test failed or contradicted itself for ${rt.platform} (ok=${rt.ok}, exit=${rt.exit_code}).`,
      });
    } else if (status === 'UNPROVISIONED') {
      findings.push({
        id: 'SPINA-RENDERER-UNPROVISIONED',
        anchor: rAnchor,
        severity: doc.mode === 'release' ? 'blocking' : 'advisory',
        detail: `Renderer test UNPROVISIONED for ${rt.platform}.`,
      });
    }
  }
  const hasBlocking = findings.some((f) => f.severity === 'blocking');
  const receiptStatus = hasBlocking ? 'FAIL' : 'PASS';
  const safeRepoSha = typeof doc.repo_sha === 'string' ? doc.repo_sha.slice(0, 12) : 'none';
  return {
    status: receiptStatus,
    findings,
    summary: `Gate receipt (${doc.mode}) ${doc.verdict} — sha=${safeRepoSha}, dirty=${doc.dirty}, digest=${doc.digest_sha256.slice(0, 12)}`,
    meta: {
      app_name: 'gate-receipt',
      spina_version: doc.spina_version,
      lock_version: 'n/a',
      contract_sha256: doc.contract_sha256 || 'none',
      mode: doc.mode,
      verdict: hasBlocking ? 'FAIL' : doc.verdict,
      dirty: doc.dirty,
      invariants_failed: doc.invariant_fail ? '>=1 (boolean)' : '0',
      drift_files: 0,
      unprovisioned_cells: doc.unprovisioned_cells.length,
      ratchet_over_cap: 0,
      cells_pass: doc.cell_counts.pass,
      cells_fail: doc.cell_counts.fail,
    },
    items,
  };
}

function staticAdvisory(targetName) {
  return {
    id: 'SPINA-STATIC-ONLY',
    anchor: extAnchor('advisory/static-only'),
    severity: 'advisory',
    detail: `Static read-only inspection of ${targetName}. Run "spina review-snapshot --open" for live repo-wide checks.`,
  };
}

function inspectSpinaToml(parsed, fileName) {
  const findings = [];
  const items = [];
  if (!parsed.ok) {
    findings.push({
      id: 'SPINA-TOML-INVALID',
      anchor: extAnchor('toml/syntax'),
      severity: 'blocking',
      detail: `Failed parsing ${fileName}: ${parsed.error}`,
    });
    return { status: 'FAIL', findings, summary: `Invalid ${fileName}: ${parsed.error}`, meta: { app_name: 'unknown', spina_version: 'unknown', lock_version: 'n/a', contract_sha256: 'none', mode: 'dev', verdict: 'FAIL', invariants_failed: 1, drift_files: 0, unprovisioned_cells: 0, ratchet_over_cap: 0 }, items };
  }
  const cfg = parsed.value;
  for (const tk of Object.keys(cfg)) {
    if (!TOML_TOP_LEVEL_KEYS.has(tk)) {
      findings.push({ id: 'SPINA-TOML-UNKNOWN-KEY', anchor: extAnchor(`toml/${sanitizeAnchorSeg(tk)}`), severity: 'blocking', detail: `Unknown top-level key "${tk}" in spina.toml.` });
    }
  }
  if (Object.hasOwn(cfg, 'schema_version') && cfg.schema_version !== 1) {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/schema_version'), severity: 'blocking', detail: `Unsupported schema_version ${JSON.stringify(cfg.schema_version)} (expected 1).` });
  }
  if (Object.hasOwn(cfg, 'spina_version') && (typeof cfg.spina_version !== 'string' || !SEMVER_RE.test(cfg.spina_version))) {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/spina_version'), severity: 'blocking', detail: `Invalid spina_version pin ${JSON.stringify(cfg.spina_version)}.` });
  }
  for (const [sec, allowed] of Object.entries(TOML_SECTION_KEYS)) {
    if (!Object.hasOwn(cfg, sec)) continue;
    if (!isPlainObject(cfg[sec])) {
      findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/${sec}`), severity: 'blocking', detail: `[${sec}] must be a table.` });
      continue;
    }
    for (const sk of Object.keys(cfg[sec])) {
      if (!allowed.has(sk)) {
        findings.push({ id: 'SPINA-TOML-UNKNOWN-KEY', anchor: extAnchor(`toml/${sec}/${sanitizeAnchorSeg(sk)}`), severity: 'blocking', detail: `Unknown key "${sec}.${sk}" in spina.toml.` });
      }
    }
  }
  const appName = typeof cfg.app_name === 'string' && /^[a-z][a-z0-9_-]*$/.test(cfg.app_name) ? cfg.app_name : null;
  const archetype = Object.hasOwn(cfg, 'archetype') ? cfg.archetype : 'inproc';
  const platforms = Object.hasOwn(cfg, 'platforms') ? cfg.platforms : [...DEFAULT_PLATFORMS];
  const core = isPlainObject(cfg.core) ? cfg.core : {};
  const contracts = isPlainObject(cfg.contracts) ? cfg.contracts : {};
  if (Object.hasOwn(core, 'bridge') && !ALLOWED_BRIDGES.has(core.bridge)) {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/core/bridge'), severity: 'blocking', detail: `Invalid core.bridge "${core.bridge}".` });
  }
  if (Object.hasOwn(core, 'transport') && !ALLOWED_TRANSPORTS.has(core.transport)) {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/core/transport'), severity: 'blocking', detail: `Invalid core.transport "${core.transport}".` });
  }
  if (Object.hasOwn(core, 'timeline_diff') && !ALLOWED_TIMELINE_DIFFS.has(core.timeline_diff)) {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/core/timeline_diff'), severity: 'blocking', detail: `Invalid core.timeline_diff "${core.timeline_diff}".` });
  }
  if (Object.hasOwn(core, 'audio_rt') && typeof core.audio_rt !== 'boolean') {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/core/audio_rt'), severity: 'blocking', detail: 'core.audio_rt must be a boolean.' });
  }
  if (Object.hasOwn(core, 'macos_unified_tcc') && typeof core.macos_unified_tcc !== 'boolean') {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/core/macos_unified_tcc'), severity: 'blocking', detail: 'core.macos_unified_tcc must be a boolean.' });
  }
  if (Object.hasOwn(contracts, 'tokens') && !ALLOWED_TOKENS.has(contracts.tokens)) {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/contracts/tokens'), severity: 'blocking', detail: `Invalid contracts.tokens "${contracts.tokens}".` });
  }
  if (Object.hasOwn(contracts, 'i18n') && !ALLOWED_I18N.has(contracts.i18n)) {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/contracts/i18n'), severity: 'blocking', detail: `Invalid contracts.i18n "${contracts.i18n}".` });
  }
  if (Object.hasOwn(contracts, 'schema') && !ALLOWED_SCHEMAS.has(contracts.schema)) {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/contracts/schema'), severity: 'blocking', detail: `Invalid contracts.schema "${contracts.schema}".` });
  }
  if (!appName) findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/app_name'), severity: 'blocking', detail: 'Missing or invalid app_name in spina.toml (expected lowercase slug).' });
  if (archetype !== 'inproc' && archetype !== 'daemon') {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/archetype'), severity: 'blocking', detail: 'archetype must be "inproc" or "daemon".' });
  }
  if (!Array.isArray(platforms) || platforms.length === 0 || !platforms.every((p) => typeof p === 'string' && ALL_PLATFORMS.has(p))) {
    findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/platforms'), severity: 'blocking', detail: 'platforms must be a non-empty array of supported platforms.' });
  }
  if (archetype === 'inproc') {
    if (Object.hasOwn(core, 'transport') || Object.hasOwn(core, 'macos_unified_tcc')) {
      findings.push({ id: 'SPINA-TOML-ARCHETYPE', anchor: extAnchor('toml/archetype'), severity: 'blocking', detail: 'inproc archetype forbids core.transport and core.macos_unified_tcc.' });
    }
  } else if (archetype === 'daemon') {
    if (Object.hasOwn(core, 'audio_rt') || Object.hasOwn(core, 'bridge')) {
      findings.push({ id: 'SPINA-TOML-ARCHETYPE', anchor: extAnchor('toml/archetype'), severity: 'blocking', detail: 'daemon archetype forbids core.audio_rt and core.bridge.' });
    }
    if (core.macos_unified_tcc === true && (!Array.isArray(platforms) || !platforms.includes('macos'))) {
      findings.push({ id: 'SPINA-TOML-ARCHETYPE', anchor: extAnchor('toml/macos_unified_tcc'), severity: 'blocking', detail: 'core.macos_unified_tcc = true requires "macos" in platforms.' });
    }
  }
  if (Object.hasOwn(cfg, 'viewports')) {
    if (!isPlainObject(cfg.viewports)) {
      findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/viewports'), severity: 'blocking', detail: '[viewports] must be a table.' });
    } else {
      for (const [plat, list] of Object.entries(cfg.viewports)) {
        if (!ALL_PLATFORMS.has(plat)) {
          findings.push({ id: 'SPINA-TOML-UNKNOWN-KEY', anchor: extAnchor(`toml/viewports/${sanitizeAnchorSeg(plat)}`), severity: 'blocking', detail: `Unknown key "viewports.${plat}" in spina.toml.` });
          continue;
        }
        if (Array.isArray(platforms) && !platforms.includes(plat)) {
          findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/viewports/${plat}`), severity: 'blocking', detail: `viewports.${plat} targets platform "${plat}" which is not enabled in platforms.` });
          continue;
        }
        if (!Array.isArray(list) || list.length === 0) {
          findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/viewports/${plat}`), severity: 'blocking', detail: `viewports.${plat} must be a non-empty array of viewport slugs.` });
          continue;
        }
        const seenSlugs = new Set();
        for (const slug of list) {
          if (typeof slug !== 'string' || !VIEWPORT_SLUG_RE.test(slug)) {
            findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/viewports/${plat}`), severity: 'blocking', detail: `Invalid viewport slug ${JSON.stringify(slug)} in viewports.${plat}.` });
          } else if (seenSlugs.has(slug)) {
            findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/viewports/${plat}`), severity: 'blocking', detail: `Duplicate viewport slug ${JSON.stringify(slug)} in viewports.${plat}.` });
          }
          seenSlugs.add(slug);
        }
      }
    }
  }
  if (Object.hasOwn(cfg, 'ui_surfaces')) {
    if (!isPlainObject(cfg.ui_surfaces)) {
      findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/ui_surfaces'), severity: 'blocking', detail: '[ui_surfaces] must be a table.' });
    } else {
      for (const [plat, list] of Object.entries(cfg.ui_surfaces)) {
        if (!ALL_PLATFORMS.has(plat)) {
          findings.push({ id: 'SPINA-TOML-UNKNOWN-KEY', anchor: extAnchor(`toml/ui_surfaces/${sanitizeAnchorSeg(plat)}`), severity: 'blocking', detail: `Unknown key "ui_surfaces.${plat}" in spina.toml.` });
          continue;
        }
        if (Array.isArray(platforms) && !platforms.includes(plat)) {
          findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/ui_surfaces/${plat}`), severity: 'blocking', detail: `ui_surfaces.${plat} targets platform "${plat}" which is not enabled in platforms.` });
          continue;
        }
        if (!Array.isArray(list) || list.length === 0) {
          findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/ui_surfaces/${plat}`), severity: 'blocking', detail: `ui_surfaces.${plat} must be a non-empty array of repo-relative globs.` });
          continue;
        }
        for (const glob of list) {
          if (!isValidUiSurfaceGlob(glob)) {
            findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/ui_surfaces/${plat}`), severity: 'blocking', detail: `Invalid glob ${JSON.stringify(glob)} in ui_surfaces.${plat} (must be a safe repo-relative glob).` });
          }
        }
      }
    }
  }
  if (Object.hasOwn(cfg, 'renderers')) {
    if (!isPlainObject(cfg.renderers)) {
      findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor('toml/renderers'), severity: 'blocking', detail: '[renderers] must be a table.' });
    } else {
      for (const [plat, entry] of Object.entries(cfg.renderers)) {
        if (!ALL_PLATFORMS.has(plat)) {
          findings.push({ id: 'SPINA-TOML-UNKNOWN-KEY', anchor: extAnchor(`toml/renderers/${sanitizeAnchorSeg(plat)}`), severity: 'blocking', detail: `Unknown key "renderers.${plat}" in spina.toml.` });
          continue;
        }
        if (Array.isArray(platforms) && !platforms.includes(plat)) {
          findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/renderers/${plat}`), severity: 'blocking', detail: `renderers.${plat} targets platform "${plat}" which is not enabled in platforms.` });
          continue;
        }
        if (!isPlainObject(entry)) {
          findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/renderers/${plat}`), severity: 'blocking', detail: `[renderers.${plat}] must be a table.` });
          continue;
        }
        for (const rk of Object.keys(entry)) {
          if (!RENDERER_KEYS.has(rk)) {
            findings.push({ id: 'SPINA-TOML-UNKNOWN-KEY', anchor: extAnchor(`toml/renderers/${plat}/${sanitizeAnchorSeg(rk)}`), severity: 'blocking', detail: `Unknown key "renderers.${plat}.${rk}" in spina.toml.` });
          }
        }
        if (Object.hasOwn(entry, 'consumption_check') && (typeof entry.consumption_check !== 'string' || !ALLOWED_CONSUMPTION_POLICIES.has(entry.consumption_check))) {
          findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/renderers/${plat}/consumption_check`), severity: 'blocking', detail: `Invalid renderers.${plat}.consumption_check ${JSON.stringify(entry.consumption_check)} (allowed: unprovisioned, warn, enforce).` });
        }
        if (Object.hasOwn(entry, 'test_cmd') && (typeof entry.test_cmd !== 'string' || entry.test_cmd.trim() === '' || entry.test_cmd.includes('\0'))) {
          findings.push({ id: 'SPINA-TOML-SCHEMA', anchor: extAnchor(`toml/renderers/${plat}/test_cmd`), severity: 'blocking', detail: `renderers.${plat}.test_cmd must be a non-empty string with no NUL bytes.` });
        }
      }
    }
  }
  for (const p of Array.isArray(platforms) ? platforms : []) {
    items.push({ kind: 'platform', id: `platform:${p}`, title: String(p), status: ALL_PLATFORMS.has(p) ? 'CONFIGURED' : 'INVALID', anchor: extAnchor(`platform/${sanitizeAnchorSeg(p)}`) });
  }
  findings.push(staticAdvisory(fileName));
  const hasBlocking = findings.some((f) => f.severity === 'blocking');
  return {
    status: hasBlocking ? 'FAIL' : 'PASS',
    findings,
    summary: `${appName || fileName} (${String(archetype)}) — ${(Array.isArray(platforms) ? platforms : []).length} platform(s) declared`,
    meta: {
      app_name: appName || 'unknown',
      spina_version: typeof cfg.spina_version === 'string' ? cfg.spina_version : 'unpinned',
      lock_version: 'n/a',
      contract_sha256: 'none',
      mode: 'dev',
      verdict: hasBlocking ? 'FAIL' : 'PASS',
      dirty: false,
      invariants_failed: hasBlocking ? '1' : '0',
      drift_files: 0,
      unprovisioned_cells: 0,
      ratchet_over_cap: 0,
    },
    items,
  };
}

function inspectSpinaLock(doc, dupKey, fileName) {
  const findings = [];
  const items = [];
  if (dupKey !== null) {
    findings.push({ id: 'SPINA-DUPLICATE-KEY', anchor: extAnchor('lock/duplicate-key'), severity: 'blocking', detail: `Duplicate JSON key "${dupKey}" in ${fileName}.` });
  }
  if (typeof doc.spina_version !== 'string' || !doc.spina_version) {
    findings.push({ id: 'SPINA-LOCK-SCHEMA', anchor: extAnchor('lock/spina_version'), severity: 'blocking', detail: 'Missing or invalid spina_version in spina.lock.' });
  }
  if (typeof doc.contract_sha256 !== 'string' || !HEX64_RE.test(doc.contract_sha256)) {
    findings.push({ id: 'SPINA-LOCK-SCHEMA', anchor: extAnchor('lock/contract_sha256'), severity: 'blocking', detail: 'Missing or malformed contract_sha256 in spina.lock.' });
  }
  let genCount = 0;
  if (!isPlainObject(doc.generated)) {
    findings.push({ id: 'SPINA-LOCK-SCHEMA', anchor: extAnchor('lock/generated'), severity: 'blocking', detail: 'Missing or non-object "generated" map in spina.lock.' });
  } else {
    const genEntries = Object.entries(doc.generated);
    genCount = genEntries.length;
    let genInvalid = 0;
    for (let i = 0; i < genEntries.length; i++) {
      const [rel, sha] = genEntries[i];
      const validSha = typeof sha === 'string' && HEX64_RE.test(sha);
      if (!validSha) {
        genInvalid++;
        findings.push({ id: 'SPINA-LOCK-HASH', anchor: extAnchor(`lock/${sanitizeAnchorSeg(rel)}`), severity: 'blocking', detail: `Invalid SHA-256 digest for generated entry "${rel}".` });
      }
    }
    items.push({
      kind: 'lock-entry',
      id: 'lock:generated-summary',
      title: `${genCount} generated artifact(s) locked`,
      status: genInvalid > 0 ? 'INVALID' : 'LOCKED',
      count: genCount,
      anchor: extAnchor('lock/generated'),
    });
  }
  for (const mapName of ['domains', 'contracts', 'docs', 'prebuilt_artifacts']) {
    if (!Object.hasOwn(doc, mapName)) continue;
    if (!isPlainObject(doc[mapName])) {
      findings.push({ id: 'SPINA-LOCK-SCHEMA', anchor: extAnchor(`lock/${mapName}`), severity: 'blocking', detail: `Field "${mapName}" in spina.lock must be an object.` });
      continue;
    }
    for (const [k, v] of Object.entries(doc[mapName])) {
      if ((mapName === 'contracts' || mapName === 'docs' || mapName === 'prebuilt_artifacts') && !safeRelPath(k)) {
        findings.push({ id: 'SPINA-LOCK-SCHEMA', anchor: extAnchor(`lock/${mapName}/${sanitizeAnchorSeg(k)}`), severity: 'blocking', detail: `Unsafe repo-relative path "${k}" in ${mapName}.` });
      }
      if (typeof v !== 'string' || !HEX64_RE.test(v)) {
        findings.push({ id: 'SPINA-LOCK-HASH', anchor: extAnchor(`lock/${mapName}/${sanitizeAnchorSeg(k)}`), severity: 'blocking', detail: `Invalid SHA-256 digest in ${mapName}.${k}.` });
      }
    }
  }
  const hasNonEmptyDocs = isPlainObject(doc.docs) && Object.keys(doc.docs).length > 0;
  if (hasNonEmptyDocs && (doc.docs_sha256 === null || doc.docs_sha256 === undefined)) {
    findings.push({ id: 'SPINA-LOCK-SCHEMA', anchor: extAnchor('lock/docs_sha256'), severity: 'blocking', detail: 'Non-empty docs map in spina.lock requires a non-null docs_sha256 digest.' });
  }
  if (Object.hasOwn(doc, 'docs_sha256') && doc.docs_sha256 !== null && (typeof doc.docs_sha256 !== 'string' || !HEX64_RE.test(doc.docs_sha256))) {
    findings.push({ id: 'SPINA-LOCK-HASH', anchor: extAnchor('lock/docs_sha256'), severity: 'blocking', detail: 'Invalid docs_sha256 digest in spina.lock.' });
  }
  findings.push(staticAdvisory(fileName));
  const hasBlocking = findings.some((f) => f.severity === 'blocking');
  return {
    status: hasBlocking ? 'FAIL' : 'PASS',
    findings,
    summary: `spina.lock v${doc.spina_version || 'unknown'} — ${genCount} generated artifact(s), contract=${String(doc.contract_sha256 || '').slice(0, 12)}`,
    meta: {
      app_name: typeof doc.app_name === 'string' ? doc.app_name : 'spina.lock',
      spina_version: 'n/a',
      lock_version: String(doc.spina_version || 'unknown'),
      contract_sha256: typeof doc.contract_sha256 === 'string' ? doc.contract_sha256 : 'none',
      mode: 'dev',
      verdict: hasBlocking ? 'FAIL' : 'PASS',
      invariants_failed: hasBlocking ? 1 : 0,
      drift_files: 0,
      unprovisioned_cells: 0,
      ratchet_over_cap: 0,
    },
    items,
  };
}

function inspectSpinaRatchet(doc, dupKey, fileName) {
  const findings = [];
  const items = [];
  if (dupKey !== null) {
    findings.push({ id: 'SPINA-DUPLICATE-KEY', anchor: extAnchor('ratchet/duplicate-key'), severity: 'blocking', detail: `Duplicate JSON key "${dupKey}" in ${fileName}.` });
  }
  for (const k of Object.keys(doc)) {
    if (!RATCHET_ALLOWED_KEYS.has(k)) {
      findings.push({ id: 'SPINA-RATCHET-SCHEMA', anchor: extAnchor(`ratchet/${sanitizeAnchorSeg(k)}`), severity: 'blocking', detail: `Unexpected top-level key "${k}" in ${fileName}.` });
    }
  }
  if (doc.schema_version !== undefined && doc.schema_version !== 1) {
    findings.push({ id: 'SPINA-RATCHET-SCHEMA', anchor: extAnchor('ratchet/schema_version'), severity: 'blocking', detail: `Unsupported schema_version "${doc.schema_version}" (expected 1).` });
  }
  let entryCount = 0;
  let atOrUnderCeilingCount = 0;
  for (const [sec, ceil] of Object.entries(RATCHET_CEILINGS)) {
    if (!Object.hasOwn(doc, sec)) continue;
    const map = doc[sec];
    if (!isPlainObject(map)) {
      findings.push({ id: 'SPINA-RATCHET-SCHEMA', anchor: extAnchor(`ratchet/${sec}`), severity: 'blocking', detail: `Section "${sec}" must be an object.` });
      continue;
    }
    const seenNorm = new Set();
    for (const [key, cap] of Object.entries(map)) {
      entryCount++;
      const norm = sec === 'store_aggregates' ? key : path.posix.normalize(key.replace(/\\/g, '/'));
      const badRel = sec !== 'store_aggregates' && (norm.startsWith('../') || norm.startsWith('/') || norm === '..' || norm.includes('\0'));
      const a = (sec !== 'store_aggregates' && !badRel && codeAnchor(norm, 1)) || extAnchor(`ratchet/${sec}/${sanitizeAnchorSeg(key)}`);
      if (badRel) {
        findings.push({ id: 'SPINA-RATCHET-SCHEMA', anchor: a, severity: 'blocking', detail: `${sec}.${key} must be a safe repo-relative path.` });
        items.push({ kind: 'ratchet', id: `ratchet:${sec}:${key}`, title: `${sec}:${key}`, status: 'INVALID', cap: String(cap), anchor: a });
        continue;
      }
      if (seenNorm.has(norm)) {
        findings.push({ id: 'SPINA-RATCHET-SCHEMA', anchor: a, severity: 'blocking', detail: `${sec} contains duplicate normalized key "${norm}" (from "${key}").` });
        items.push({ kind: 'ratchet', id: `ratchet:${sec}:${key}`, title: `${sec}:${key}`, status: 'INVALID', cap: String(cap), anchor: a });
        continue;
      }
      seenNorm.add(norm);
      if (typeof cap !== 'number' || !Number.isFinite(cap) || cap < 0) {
        findings.push({ id: 'SPINA-RATCHET-SCHEMA', anchor: a, severity: 'blocking', detail: `Invalid LOC cap "${cap}" for ${sec}.${key} (expected non-negative finite number).` });
        items.push({ kind: 'ratchet', id: `ratchet:${sec}:${key}`, title: `${sec}:${key}`, status: 'INVALID', cap: String(cap), anchor: a });
      } else if (cap <= ceil) {
        atOrUnderCeilingCount++;
        findings.push({ id: 'SPINA-RATCHET-CHECK-CEILING', anchor: a, severity: 'advisory', detail: `${sec}.${key} cap (${cap} LOC) is at/under ceiling (${ceil} LOC); run "spina ratchet status" to inspect measured LOC.` });
        items.push({ kind: 'ratchet', id: `ratchet:${sec}:${key}`, title: `${sec}:${key}`, status: 'AT_OR_UNDER_CEILING', cap, ceiling: ceil, anchor: a });
      } else {
        items.push({ kind: 'ratchet', id: `ratchet:${sec}:${key}`, title: `${sec}:${key}`, status: 'GRANDFATHERED', cap, ceiling: ceil, anchor: a });
      }
    }
  }
  findings.push(staticAdvisory(fileName));
  const hasBlocking = findings.some((f) => f.severity === 'blocking');
  return {
    status: hasBlocking ? 'FAIL' : 'PASS',
    findings,
    summary: `${fileName} — ${entryCount} cap(s), ${atOrUnderCeilingCount} at/under ceiling`,
    meta: {
      app_name: fileName,
      spina_version: 'n/a',
      lock_version: 'n/a',
      contract_sha256: 'none',
      mode: 'dev',
      verdict: hasBlocking ? 'FAIL' : 'PASS',
      invariants_failed: hasBlocking ? 1 : 0,
      drift_files: 0,
      unprovisioned_cells: 0,
      ratchet_over_cap: 0,
    },
    items,
  };
}

function inspectSpinaVariances(doc, dupKey, fileName) {
  const findings = [];
  const items = [];
  if (dupKey !== null) {
    findings.push({ id: 'SPINA-DUPLICATE-KEY', anchor: extAnchor('variances/duplicate-key'), severity: 'blocking', detail: `Duplicate JSON key "${dupKey}" in ${fileName}.` });
  }
  for (const k of Object.keys(doc)) {
    if (!VARIANCE_TOP_KEYS.has(k)) {
      findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: extAnchor(`variance/key/${sanitizeAnchorSeg(k)}`), severity: 'blocking', detail: `Unexpected top-level key "${k}" in variances.json.` });
    }
  }
  if (doc.schema_version !== 1) {
    findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: extAnchor('variance/schema_version'), severity: 'blocking', detail: `variances.json schema_version must be 1 (got ${JSON.stringify(doc.schema_version)}).` });
  }
  const list = Array.isArray(doc.variances) ? doc.variances : [];
  if (!Array.isArray(doc.variances)) {
    findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: extAnchor('variance/list'), severity: 'blocking', detail: 'variances.json "variances" must be an array.' });
  }
  const todayUtc = new Date().toISOString().slice(0, 10);
  const seenIds = new Set();

  for (let i = 0; i < list.length; i++) {
    const entry = list[i];
    if (!isPlainObject(entry)) {
      findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: extAnchor(`variance/index-${i}`), severity: 'blocking', detail: `variances[${i}] must be an object.` });
      continue;
    }
    const vid = typeof entry.id === 'string' && VARIANCE_ID_RE.test(entry.id) ? entry.id : null;
    const vAnchor = extAnchor(`variance/${sanitizeAnchorSeg(vid || `index-${i}`)}`);
    let entryStatus = 'VALID';

    if (!vid) {
      findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: vAnchor, severity: 'blocking', detail: `variances[${i}].id is missing or invalid.` });
      entryStatus = 'INVALID';
    } else if (seenIds.has(vid)) {
      findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: vAnchor, severity: 'blocking', detail: `Duplicate variance id "${vid}".` });
      entryStatus = 'INVALID';
    } else {
      seenIds.add(vid);
    }
    for (const ek of Object.keys(entry)) {
      if (!VARIANCE_ENTRY_KEYS.has(ek)) {
        findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: vAnchor, severity: 'blocking', detail: `Variance "${vid || i}" has unexpected key "${ek}".` });
        entryStatus = 'INVALID';
      }
    }
    if (!ALL_PLATFORMS.has(entry.platform)) {
      findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: vAnchor, severity: 'blocking', detail: `Variance "${vid || i}" has invalid platform "${entry.platform}".` });
      entryStatus = 'INVALID';
    }
    if (!Array.isArray(entry.files) || entry.files.length === 0) {
      findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: vAnchor, severity: 'blocking', detail: `Variance "${vid || i}" must declare non-empty files[].` });
      entryStatus = 'INVALID';
    } else {
      for (const f of entry.files) {
        if (typeof f !== 'string' || GLOB_META_RE.test(f) || !safeRelPath(f)) {
          findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: vAnchor, severity: 'blocking', detail: `Variance "${vid || i}" contains unsafe or wildcard path "${f}".` });
          entryStatus = 'INVALID';
        }
      }
    }
    if (typeof entry.contract_key !== 'string' || !CONTRACT_KEY_RE.test(entry.contract_key)) {
      findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: vAnchor, severity: 'blocking', detail: `Variance "${vid || i}" has invalid contract_key.` });
      entryStatus = 'INVALID';
    }
    if (typeof entry.reason !== 'string' || entry.reason.trim().length < 12) {
      findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: vAnchor, severity: 'blocking', detail: `Variance "${vid || i}" reason must be at least 12 trimmed characters.` });
      entryStatus = 'INVALID';
    }
    if (typeof entry.permanent !== 'boolean') {
      findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: vAnchor, severity: 'blocking', detail: `Variance "${vid || i}" requires boolean permanent.` });
      entryStatus = 'INVALID';
    } else if (entry.permanent) {
      if (Object.hasOwn(entry, 'review_by')) {
        findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: vAnchor, severity: 'blocking', detail: `Variance "${vid || i}" must omit review_by when permanent=true.` });
        entryStatus = 'INVALID';
      }
    } else {
      const fileAnchor = (Array.isArray(entry.files) && entry.files.length > 0 && codeAnchor(entry.files[0], 1)) || vAnchor;
      if (!isStrictIsoDate(entry.review_by)) {
        findings.push({ id: 'INV_VARIANCE_HONESTY', anchor: vAnchor, severity: 'blocking', detail: `Variance "${vid || i}" requires valid YYYY-MM-DD review_by when permanent=false.` });
        entryStatus = 'INVALID';
      } else if (entry.review_by < todayUtc) {
        findings.push({ id: 'SPINA-VARIANCE-EXPIRED', anchor: fileAnchor, severity: 'blocking', detail: `Variance "${vid || i}" expired on ${entry.review_by} (today UTC: ${todayUtc}).` });
        entryStatus = 'EXPIRED';
      }
    }
    items.push({
      kind: 'variance',
      id: `variance:${vid || i}`,
      title: vid || `variance[${i}]`,
      platform: String(entry.platform || ''),
      status: entryStatus,
      reviewBy: typeof entry.review_by === 'string' ? entry.review_by : (entry.permanent ? 'permanent' : ''),
      anchor: vAnchor,
    });
  }

  findings.push(staticAdvisory(fileName));
  const hasBlocking = findings.some((f) => f.severity === 'blocking');
  return {
    status: hasBlocking ? 'FAIL' : 'PASS',
    findings,
    summary: `${fileName} — ${list.length} variance waiver(s), ${hasBlocking ? 'issues detected' : 'schema & expiry valid'}`,
    meta: {
      app_name: fileName,
      spina_version: 'n/a',
      lock_version: 'n/a',
      contract_sha256: 'none',
      mode: 'dev',
      verdict: hasBlocking ? 'FAIL' : 'PASS',
      invariants_failed: hasBlocking ? 1 : 0,
      drift_files: 0,
      unprovisioned_cells: 0,
      ratchet_over_cap: 0,
    },
    items,
  };
}

function evaluateArtifact(fileInfo, classified) {
  switch (classified.kind) {
    case 'review-snapshot':
      return inspectReviewSnapshot(classified.parsed.value, classified.parsed.dupKey);
    case 'gate-receipt':
      return inspectGateReceipt(classified.parsed.value, classified.parsed.dupKey);
    case 'spina-toml':
      return inspectSpinaToml(classified.parsed, fileInfo.name);
    case 'spina-lock':
      return inspectSpinaLock(classified.parsed.value, classified.parsed.dupKey, fileInfo.name);
    case 'spina-ratchet':
      return inspectSpinaRatchet(classified.parsed.value, classified.parsed.dupKey, fileInfo.name);
    case 'spina-variances':
      return inspectSpinaVariances(classified.parsed.value, classified.parsed.dupKey, fileInfo.name);
    default:
      return null;
  }
}

function buildMetricsFromMeta(meta) {
  const verdictStatus = meta.verdict === 'FAIL'
    ? 'fail'
    : ((meta.verdict === 'PASS_WITH_UNPROVISIONED' || meta.verdict === 'UNPROVISIONED') ? 'warn' : 'pass');
  const invFailStr = String(meta.invariants_failed);
  const invFailNum = Number(invFailStr);
  const invFailStatus = (invFailStr === '0' || invFailStr === 'false')
    ? 'pass'
    : ((Number.isFinite(invFailNum) && invFailNum > 0) || invFailStr.startsWith('>=1') || invFailStr === 'unknown' ? 'fail' : 'info');
  return [
    { id: 'app_name', label: 'App', value: String(meta.app_name), status: 'info' },
    { id: 'spina_version', label: 'Spina CLI Version', value: String(meta.spina_version), status: 'info' },
    { id: 'lock_version', label: 'Lock Version', value: String(meta.lock_version), status: meta.lock_version !== 'none' && meta.lock_version !== 'n/a' && meta.spina_version !== 'n/a' && meta.lock_version !== meta.spina_version ? 'warn' : 'info' },
    { id: 'contract_sha256', label: 'Contract SHA-256', value: String(meta.contract_sha256).slice(0, 12), status: 'info' },
    { id: 'mode', label: 'Mode', value: String(meta.mode), status: 'info' },
    { id: 'verdict', label: 'Verdict', value: String(meta.verdict), status: verdictStatus },
    { id: 'dirty', label: 'Dirty Working Tree', value: String(Boolean(meta.dirty)), status: meta.dirty ? (meta.mode === 'release' ? 'fail' : 'warn') : 'pass' },
    { id: 'invariants_failed', label: 'Failed Invariants', value: invFailStr, status: invFailStatus },
    { id: 'drift_files', label: 'Drifted Files', value: String(meta.drift_files), status: meta.drift_files > 0 ? 'warn' : 'pass' },
    { id: 'unprovisioned_cells', label: 'Unprovisioned', value: String(meta.unprovisioned_cells), status: meta.unprovisioned_cells > 0 ? (meta.mode === 'release' ? 'fail' : 'warn') : 'pass' },
    { id: 'ratchet_over_cap', label: 'Ratchet Over Cap', value: String(meta.ratchet_over_cap), status: meta.ratchet_over_cap > 0 ? 'fail' : 'pass' },
  ];
}

function handleMatch(params) {
  const fileInfo = safeReadArtifact(params?.path);
  if (!fileInfo.ok) return { matches: false, confidence: 0, mediaType: '' };
  const classified = classifyArtifact(fileInfo);
  if (!classified) return { matches: false, confidence: 0, mediaType: '' };
  return { matches: true, confidence: classified.confidence, mediaType: classified.mediaType };
}

function handleInspect(params) {
  const fileInfo = safeReadArtifact(params?.sourcePath);
  if (!fileInfo.ok) {
    return buildReceipt('SKIPPED', [], `Spina artifact unavailable (${fileInfo.reason}).`);
  }
  const classified = classifyArtifact(fileInfo);
  if (!classified) {
    return buildReceipt(
      'SKIPPED',
      [{ id: 'SPINA-UNRECOGNIZED', anchor: extAnchor('artifact'), severity: 'advisory', detail: 'Input file did not match a recognized Spina contract artifact.' }],
      'Unrecognized Spina artifact.',
    );
  }
  const evaluated = evaluateArtifact(fileInfo, classified);
  return buildReceipt(evaluated.status, evaluated.findings, evaluated.summary);
}

function handleRender(params) {
  const packet = isPlainObject(params?.packet) ? params.packet : {};
  const fileInfo = safeReadArtifact(params?.sourcePath);
  if (!fileInfo.ok) {
    return buildReviewView({
      packet,
      compareMode: params?.viewMode || 'structural',
      title: 'Spina Contracts',
      subtitle: `Artifact unavailable (${fileInfo.reason}).`,
      metrics: [{ id: 'verdict', label: 'Verdict', value: 'SKIPPED', status: 'warn' }],
      items: [],
      overlays: [],
    });
  }
  const classified = classifyArtifact(fileInfo);
  if (!classified) {
    return buildReviewView({
      packet,
      compareMode: params?.viewMode || 'structural',
      title: fileInfo.name,
      subtitle: 'Unrecognized Spina contract artifact.',
      metrics: [{ id: 'verdict', label: 'Verdict', value: 'SKIPPED', status: 'warn' }],
      items: [],
      overlays: [],
    });
  }
  const evaluated = evaluateArtifact(fileInfo, classified);
  const meta = evaluated.meta;
  const overlays = evaluated.findings.slice(0, MAX_OVERLAYS).map(findingToOverlay);
  return buildReviewView({
    packet,
    compareMode: params?.viewMode || 'structural',
    title: `Spina Contracts — ${meta.app_name} (${meta.mode})`,
    subtitle: evaluated.summary,
    metrics: buildMetricsFromMeta(meta),
    items: evaluated.items,
    overlays,
  });
}

function handleEdit() {
  throw new BladeError('editUnsupported', 'editUnsupported: Spina contract blade is strictly read-only (INV_ZERO_SILENT_MUTATION).', 1);
}

function checkScarRegex(regex, targetPath) {
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch {
    return { matched: false, scanned: 0 };
  }
  if (st.isSymbolicLink()) return { matched: false, scanned: 0 };
  if (st.isFile()) {
    if (st.size === 0 || st.size > MAX_ARTIFACT_BYTES) return { matched: false, scanned: 0 };
    let buf;
    try {
      buf = fs.readFileSync(targetPath);
    } catch {
      return { matched: false, scanned: 0 };
    }
    if (buf.includes(0x00)) return { matched: false, scanned: 0 };
    let text;
    try {
      text = UTF8_DECODER.decode(buf);
    } catch {
      return { matched: false, scanned: 0 };
    }
    return { matched: regex.test(text), scanned: 1 };
  }
  if (st.isDirectory()) {
    let entries;
    try {
      entries = fs.readdirSync(targetPath).sort();
    } catch {
      return { matched: false, scanned: 0 };
    }
    let scanned = 0;
    for (const entry of entries) {
      const sub = checkScarRegex(regex, path.join(targetPath, entry));
      scanned += sub.scanned;
      if (sub.matched) return { matched: true, scanned };
    }
    return { matched: false, scanned };
  }
  return { matched: false, scanned: 0 };
}

function handleScar(params) {
  const issue = isPlainObject(params?.issue) ? params.issue : {};
  const bundle = isPlainObject(params?.fixtureBundle) ? params.fixtureBundle : {};
  const mode = String(bundle.mode || 'check');
  if (mode === 'scaffold') {
    const idTail = String(issue.id || 'NEW').slice(0, 8).toUpperCase();
    return {
      ok: true,
      mode: 'scaffold',
      candidateRule: {
        rule_id: issue.ruleId || `SCAR-${idTail}`,
        blade_id: issue.bladeId || BLADE_ID,
        tier: 'blade',
        rule_tier: issue.ruleTier || 'project_rule',
        detect: issue.detect || '',
        anchor: issue.anchor || '',
        note: issue.note || '',
        badRevisionId: issue.revisionId || '',
      },
    };
  }
  const badPath = bundle.badPath;
  const goodPath = bundle.goodPath;
  const cleanPath = bundle.cleanPath;
  const rule = isPlainObject(bundle.rule) ? bundle.rule : {};
  if (typeof badPath !== 'string' || !badPath || typeof goodPath !== 'string' || !goodPath) {
    return { ok: false, status: 'REJECTED', detail: 'badPath and goodPath are required for Stage B.' };
  }
  if (typeof cleanPath !== 'string' || !cleanPath) {
    return { ok: false, status: 'REJECTED', detail: 'A clean corpus is required for 0 false positives.' };
  }
  let badSt, goodSt, cleanSt;
  try {
    badSt = fs.lstatSync(badPath);
    goodSt = fs.lstatSync(goodPath);
    cleanSt = fs.lstatSync(cleanPath);
  } catch {
    return { ok: false, status: 'REJECTED', detail: 'Fixture path missing.' };
  }
  if (badSt.isSymbolicLink() || goodSt.isSymbolicLink() || cleanSt.isSymbolicLink()) {
    return { ok: false, status: 'REJECTED', detail: 'Symlink fixtures are rejected.' };
  }
  if ((!badSt.isFile() && !badSt.isDirectory()) || (!goodSt.isFile() && !goodSt.isDirectory()) || (!cleanSt.isFile() && !cleanSt.isDirectory())) {
    return { ok: false, status: 'REJECTED', detail: 'Fixtures must be regular files or directories.' };
  }
  const detect = typeof rule.detect === 'string' ? rule.detect : '';
  if (!detect) {
    return { ok: false, status: 'REJECTED', detail: 'rule.detect pattern is required.' };
  }
  let regex;
  try {
    regex = new RegExp(detect);
  } catch (err) {
    return { ok: false, status: 'REJECTED', detail: `Invalid rule.detect regex: ${err.message}` };
  }
  const badRes = checkScarRegex(regex, badPath);
  if (badRes.scanned === 0) return { ok: false, status: 'REJECTED', detail: 'No eligible UTF-8 files evaluated in bad fixture.' };
  if (!badRes.matched) return { ok: false, status: 'REJECTED', detail: 'bad fixture did not fail the candidate rule.' };
  const goodRes = checkScarRegex(regex, goodPath);
  if (goodRes.scanned === 0) return { ok: false, status: 'REJECTED', detail: 'No eligible UTF-8 files evaluated in good fixture.' };
  if (goodRes.matched) return { ok: false, status: 'REJECTED', detail: 'good fixture still failed the candidate rule.' };
  const cleanRes = checkScarRegex(regex, cleanPath);
  if (cleanRes.scanned === 0) return { ok: false, status: 'REJECTED', detail: 'No eligible UTF-8 files evaluated in clean corpus.' };
  if (cleanRes.matched) return { ok: false, status: 'REJECTED', detail: 'clean corpus false positive detected.' };
  return { ok: true, status: 'PROMOTABLE', detail: `Stage B gate passed (bad failed, good passed, clean 0 FP across ${cleanRes.scanned} file(s)).` };
}

const HANDLERS = {
  match: handleMatch,
  inspect: handleInspect,
  render: handleRender,
  edit: handleEdit,
  scar: handleScar,
};

function emitLine(obj, cb) {
  if (cb) process.stdout.write(`${JSON.stringify(obj)}\n`, 'utf8', cb);
  else process.stdout.write(`${JSON.stringify(obj)}\n`);
}

function runCli() {
  const args = process.argv.slice(2);
  if (args[0] === '--manifest') {
    process.stdout.write(`${JSON.stringify(MANIFEST, null, 2)}\n`);
    return;
  }
  if (args[0] === '--call') {
    const method = args[1];
    if (!method) {
      emitLine({ ok: false, code: 'invalidRequest', message: 'Missing method name.' });
      process.exitCode = 2;
      return;
    }
    let rawParams = '{}';
    const pIdx = args.indexOf('--params');
    if (pIdx !== -1 && pIdx + 1 < args.length) rawParams = args[pIdx + 1];
    else if (args.includes('--params-stdin')) rawParams = fs.readFileSync(0, 'utf8');
    try {
      const params = JSON.parse(rawParams);
      if (!isPlainObject(params)) throw new BladeError('invalidRequest', 'params must be a JSON object', 2);
      if (method === 'manifest') emitLine(MANIFEST);
      else if (!Object.hasOwn(HANDLERS, method)) throw new BladeError('methodNotFound', `Unknown blade method '${method}'.`, 2);
      else emitLine(HANDLERS[method](params));
    } catch (err) {
      if (err instanceof BladeError) {
        emitLine({ ok: false, code: err.code, message: err.message });
        process.exitCode = err.exitCode;
      } else {
        emitLine({ ok: false, code: 'failed', message: err.message });
        process.exitCode = 1;
      }
    }
    return;
  }

  let buffer = '';
  let stopped = false;
  const processLine = (rawLine) => {
    if (stopped) return;
    const text = rawLine.trim();
    if (!text) return;
    let req;
    try {
      req = JSON.parse(text);
    } catch (err) {
      emitLine({ jsonrpc: '2.0', id: null, error: { code: -32700, message: `Parse error: ${err.message}` } });
      return;
    }
    if (!isPlainObject(req)) {
      emitLine({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC request.' } });
      return;
    }
    const reqId = req.id ?? null;
    const method = req.method;
    const params = req.params === undefined ? {} : req.params;
    if (typeof method !== 'string' || !isPlainObject(params)) {
      emitLine({ jsonrpc: '2.0', id: reqId, error: { code: -32600, message: 'Invalid JSON-RPC request shape.' } });
      return;
    }
    try {
      if (method === 'manifest') {
        emitLine({ jsonrpc: '2.0', id: reqId, result: MANIFEST });
      } else if (method === 'shutdown') {
        stopped = true;
        process.stdin.pause();
        emitLine({ jsonrpc: '2.0', id: reqId, result: { ok: true } }, () => {
          process.exit(0);
        });
      } else if (!Object.hasOwn(HANDLERS, method)) {
        emitLine({ jsonrpc: '2.0', id: reqId, error: { code: -32601, message: `Unknown method '${method}'` } });
      } else {
        emitLine({ jsonrpc: '2.0', id: reqId, result: HANDLERS[method](params) });
      }
    } catch (err) {
      if (err instanceof BladeError) {
        emitLine({ jsonrpc: '2.0', id: reqId, error: { code: -32000, message: err.message, data: { code: err.code } } });
      } else {
        emitLine({ jsonrpc: '2.0', id: reqId, error: { code: -32603, message: err.message } });
      }
    }
  };

  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => {
    buffer += chunk;
    let nl = buffer.indexOf('\n');
    while (nl !== -1) {
      const line = buffer.slice(0, nl);
      buffer = buffer.slice(nl + 1);
      processLine(line);
      nl = buffer.indexOf('\n');
    }
  });
  process.stdin.on('end', () => {
    if (buffer.trim()) processLine(buffer);
  });
}

runCli();
