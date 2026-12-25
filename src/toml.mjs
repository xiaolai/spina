/**
 * Strict, zero-dependency minimal TOML parser for `spina.toml`.
 * Supports top-level and [section] keys, booleans, integers, basic strings,
 * and string/scalar arrays. Rejects duplicate keys and malformed syntax loudly.
 */

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
    } else if (inSingle) {
      if (ch === "'") inSingle = false;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  if (inSingle || inDouble) {
    throw new Error(`Unterminated string literal: ${line}`);
  }
  return line;
}

function parseArray(raw, lineNo) {
  const inner = raw.slice(1, -1).trim();
  if (inner === '') return [];
  const items = [];
  let buf = '';
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (inDouble) {
      buf += ch;
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inDouble = false;
    } else if (inSingle) {
      buf += ch;
      if (ch === "'") inSingle = false;
    } else if (ch === '[' || ch === ']') {
      throw new Error(`Nested arrays are not supported in spina.toml on line ${lineNo}`);
    } else if (ch === ',') {
      const part = buf.trim();
      if (part !== '') items.push(parseValue(part, lineNo));
      buf = '';
    } else {
      if (ch === '"') inDouble = true;
      else if (ch === "'") inSingle = true;
      buf += ch;
    }
  }
  const tail = buf.trim();
  if (tail !== '') items.push(parseValue(tail, lineNo));
  return items;
}

function parseValue(raw, lineNo) {
  const val = raw.trim();
  if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
    return JSON.parse(val);
  }
  if (val.startsWith("'") && val.endsWith("'") && val.length >= 2) {
    return val.slice(1, -1);
  }
  if (val === 'true') return true;
  if (val === 'false') return false;
  if (/^-?\d+$/.test(val)) return Number.parseInt(val, 10);
  if (val.startsWith('[') && val.endsWith(']')) {
    return parseArray(val, lineNo);
  }
  throw new Error(`Invalid TOML value on line ${lineNo}: ${val}`);
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function parseToml(text) {
  const root = Object.create(null);
  let section = null;
  const lines = text.split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNo = idx + 1;
    const cleaned = stripInlineComment(lines[idx]).trim();
    if (cleaned === '') continue;

    if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
      const name = cleaned.slice(1, -1).trim();
      if (!/^[a-zA-Z0-9_-]+$/.test(name) || FORBIDDEN_KEYS.has(name)) {
        throw new Error(`Invalid TOML section header on line ${lineNo}: [${name}]`);
      }
      if (Object.hasOwn(root, name)) {
        throw new Error(`Duplicate or colliding TOML section header on line ${lineNo}: [${name}]`);
      }
      root[name] = Object.create(null);
      section = name;
      continue;
    }

    const eqIdx = cleaned.indexOf('=');
    if (eqIdx === -1) {
      throw new Error(`Expected key = value on line ${lineNo}: ${cleaned}`);
    }
    const key = cleaned.slice(0, eqIdx).trim();
    const rawVal = cleaned.slice(eqIdx + 1).trim();
    if (!/^[a-zA-Z0-9_-]+$/.test(key) || FORBIDDEN_KEYS.has(key)) {
      throw new Error(`Invalid TOML key on line ${lineNo}: ${key}`);
    }
    if (rawVal === '') {
      throw new Error(`Missing value for key "${key}" on line ${lineNo}`);
    }

    const target = section === null ? root : root[section];
    if (Object.hasOwn(target, key)) {
      throw new Error(`Duplicate TOML key "${section ? `${section}.${key}` : key}" on line ${lineNo}`);
    }
    target[key] = parseValue(rawVal, lineNo);
  }
  return root;
}
