/**
 * `contracts/schema_v1.json` single-owner validator & default-constant emitter.
 * Each setting key MUST declare exactly one `owner: "core" | "shell"` and a
 * typed canonical `default` (INV_ONE_OWNER_RATCHET).
 */

import { generatedBanner } from './hash.mjs';

const VALID_TYPES = new Set(['bool', 'int', 'float', 'string']);
const VALID_OWNERS = new Set(['core', 'shell']);

const SAFE_SETTING_KEY_RE = /^[a-zA-Z_][a-zA-Z0-9_-]*$/;

const JSON_SCHEMA_TYPE_MAP = Object.freeze({
  boolean: 'bool',
  integer: 'int',
  number: 'float',
  string: 'string',
});

function validateTypedDefault(key, type, d) {
  if (type === 'bool' && typeof d !== 'boolean') {
    throw new Error(`schema_v1.json setting "${key}" default must be bool`);
  }
  if (type === 'int' && !Number.isSafeInteger(d)) {
    throw new Error(`schema_v1.json setting "${key}" default must be safe integer`);
  }
  if (type === 'float' && (typeof d !== 'number' || !Number.isFinite(d))) {
    throw new Error(`schema_v1.json setting "${key}" default must be finite float`);
  }
  if (type === 'string' && typeof d !== 'string') {
    throw new Error(`schema_v1.json setting "${key}" default must be string`);
  }
}

function collectDraft2020Entries(props, prefix, inheritedOwner, entries, normSeen) {
  for (const seg of Object.keys(props).sort()) {
    if (!SAFE_SETTING_KEY_RE.test(seg)) {
      throw new Error(`schema_v1.json property key "${prefix}${seg}" is invalid (expected /^[a-zA-Z_][a-zA-Z0-9_-]*$/)`);
    }
    const node = props[seg];
    if (!node || typeof node !== 'object' || Array.isArray(node)) continue;
    const owner = Object.hasOwn(node, 'x-spina-owner') ? node['x-spina-owner'] : inheritedOwner;
    if (Object.hasOwn(node, 'x-spina-owner') && !VALID_OWNERS.has(owner)) {
      throw new Error(`INV_ONE_OWNER_RATCHET: property "${prefix}${seg}" has invalid x-spina-owner ${JSON.stringify(owner)}`);
    }
    const fullKey = `${prefix}${seg}`;
    if (node.properties && typeof node.properties === 'object' && !Array.isArray(node.properties)) {
      collectDraft2020Entries(node.properties, `${fullKey}.`, owner, entries, normSeen);
      continue;
    }
    if (!Object.hasOwn(node, 'default') || node.default === null) continue;
    const mapped = typeof node.type === 'string' && Object.hasOwn(JSON_SCHEMA_TYPE_MAP, node.type)
      ? JSON_SCHEMA_TYPE_MAP[node.type]
      : null;
    if (!mapped) continue;
    if (!VALID_OWNERS.has(owner)) {
      throw new Error(`INV_ONE_OWNER_RATCHET: property "${fullKey}" with default must declare x-spina-owner ("core"|"shell")`);
    }
    const norm = fullKey.replace(/[^a-zA-Z0-9]+/g, '_').toLowerCase();
    if (normSeen.has(norm)) {
      throw new Error(`schema_v1.json setting collision: "${normSeen.get(norm)}" and "${fullKey}"`);
    }
    normSeen.set(norm, fullKey);
    validateTypedDefault(fullKey, mapped, node.default);
    entries.push({ key: fullKey, type: mapped, owner, defaultValue: node.default });
  }
}

export function validateSchemaDoc(schemaDoc) {
  if (!schemaDoc || typeof schemaDoc !== 'object' || Array.isArray(schemaDoc)) {
    throw new Error('contracts/schema_v1.json must be a JSON object');
  }
  const entries = [];
  const normSeen = new Map();
  // Backward-compatible Draft 2020-12 JSON Schema reader (`properties` + `x-spina-owner`).
  if (!Object.hasOwn(schemaDoc, 'settings') && schemaDoc.properties && typeof schemaDoc.properties === 'object' && !Array.isArray(schemaDoc.properties)) {
    const rootOwner = Object.hasOwn(schemaDoc, 'x-spina-owner') ? schemaDoc['x-spina-owner'] : undefined;
    if (rootOwner !== undefined && !VALID_OWNERS.has(rootOwner)) {
      throw new Error(`INV_ONE_OWNER_RATCHET: root x-spina-owner must be "core" or "shell", got ${JSON.stringify(rootOwner)}`);
    }
    collectDraft2020Entries(schemaDoc.properties, '', rootOwner, entries, normSeen);
    if (entries.length === 0) {
      throw new Error('contracts/schema_v1.json Draft 2020-12 schema declares zero typed leaf properties with defaults');
    }
    return entries;
  }
  const settings = schemaDoc.settings;
  if (!settings || typeof settings !== 'object' || Array.isArray(settings)) {
    throw new Error('contracts/schema_v1.json must contain a "settings" object (or Draft 2020-12 "properties")');
  }
  for (const key of Object.keys(settings).sort()) {
    if (!SAFE_SETTING_KEY_RE.test(key)) {
      throw new Error(`schema_v1.json setting key "${key}" is invalid (expected /^[a-zA-Z_][a-zA-Z0-9_-]*$/)`);
    }
    const norm = key.replace(/[^a-zA-Z0-9]+/g, '_').toLowerCase();
    if (normSeen.has(norm)) {
      throw new Error(`schema_v1.json setting collision: "${normSeen.get(norm)}" and "${key}"`);
    }
    normSeen.set(norm, key);
    const spec = settings[key];
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
      throw new Error(`schema_v1.json setting "${key}" must be an object`);
    }
    if (Object.hasOwn(spec, 'owner') && Object.hasOwn(spec, 'owners')) {
      throw new Error(`INV_ONE_OWNER_RATCHET: setting "${key}" declares both "owner" and "owners"`);
    }
    const owners = Array.isArray(spec.owners) ? spec.owners : Object.hasOwn(spec, 'owner') ? [spec.owner] : [];
    if (owners.length !== 1 || !VALID_OWNERS.has(owners[0])) {
      throw new Error(`INV_ONE_OWNER_RATCHET: setting "${key}" must declare exactly one owner ("core"|"shell")`);
    }
    if (!VALID_TYPES.has(spec.type)) {
      throw new Error(`schema_v1.json setting "${key}" has invalid type ${JSON.stringify(spec.type)}`);
    }
    if (!Object.hasOwn(spec, 'default')) {
      throw new Error(`schema_v1.json setting "${key}" is missing canonical default`);
    }
    validateTypedDefault(key, spec.type, spec.default);
    entries.push({ key, type: spec.type, owner: owners[0], defaultValue: spec.default });
  }
  return entries;
}

const toPascal = (k) => k.split(/[^a-zA-Z0-9]+/).filter(Boolean).map((p) => p[0].toUpperCase() + p.slice(1)).join('');
const toCamel = (k) => {
  const p = toPascal(k);
  return p ? p[0].toLowerCase() + p.slice(1) : p;
};
const toSnakeUpper = (k) => k.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[^a-zA-Z0-9]+/g, '_').toUpperCase();
const toSnake = (k) => toSnakeUpper(k).toLowerCase();

function escapeBracedUnicode(s) {
  let out = '"';
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (ch === '\\') out += '\\\\';
    else if (ch === '"') out += '\\"';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (cp < 0x20 || cp === 0x7f) out += `\\u{${cp.toString(16)}}`;
    else out += ch;
  }
  return out + '"';
}

function fmtFloat(val) {
  const s = String(val);
  return s.includes('.') || s.includes('e') || s.includes('E') ? s : `${s}.0`;
}

function fmtKotlinVal(type, val) {
  if (type === 'int') return `${val}L`;
  if (type === 'float') return fmtFloat(val);
  if (type === 'string') return escapeBracedUnicode(val).replace(/\$/g, '\\$');
  return JSON.stringify(val);
}

function fmtRustVal(type, val) {
  if (type === 'bool') return val ? 'true' : 'false';
  if (type === 'int') return String(val);
  if (type === 'float') return fmtFloat(val);
  return escapeBracedUnicode(val);
}

function fmtRustType(type) {
  return { bool: 'bool', int: 'i64', float: 'f64', string: "&'static str" }[type];
}

function fmtSwiftType(type) {
  return { bool: 'Bool', int: 'Int', float: 'Double', string: 'String' }[type];
}

function fmtKotlinType(type) {
  return { bool: 'Boolean', int: 'Long', float: 'Double', string: 'String' }[type];
}

function fmtCsType(type) {
  return { bool: 'bool', int: 'long', float: 'double', string: 'string' }[type];
}

function fmtGoType(type) {
  return { bool: 'bool', int: 'int64', float: 'float64', string: 'string' }[type];
}

function fmtTsType(type) {
  return { bool: 'boolean', int: 'number', float: 'number', string: 'string' }[type];
}

export function generateDefaults(config, schemaDoc, contractSha256) {
  const entries = validateSchemaDoc(schemaDoc);
  const banner = generatedBanner(contractSha256, 'slash');
  const platforms = new Set(config.platforms);
  const outputs = [];

  if (config.archetype === 'inproc') {
    outputs.push({
      relPath: 'core/generated/spina_defaults.rs',
      content: [
        banner,
        ...entries.map((e) => `pub const DEFAULT_${toSnakeUpper(e.key)}: ${fmtRustType(e.type)} = ${fmtRustVal(e.type, e.defaultValue)}; // owner: ${e.owner}`),
        '',
      ].join('\n'),
    });
  } else {
    outputs.push({
      relPath: 'daemon/internal/generated/defaults_gen.go',
      content: [
        banner,
        'package generated',
        '',
        'const (',
        ...entries.map((e) => `\tDefault${toPascal(e.key)} ${fmtGoType(e.type)} = ${JSON.stringify(e.defaultValue)} // owner: ${e.owner}`),
        ')',
        '',
      ].join('\n'),
    });
  }

  if (platforms.has('macos') || platforms.has('ios')) {
    outputs.push({
      relPath: 'apple/Generated/SpinaDefaults.generated.swift',
      content: [
        banner,
        'public enum SpinaDefaults {',
        ...entries.map((e) => `    public static let ${toCamel(e.key)}: ${fmtSwiftType(e.type)} = ${e.type === 'string' ? escapeBracedUnicode(e.defaultValue) : e.type === 'float' ? fmtFloat(e.defaultValue) : JSON.stringify(e.defaultValue)} // owner: ${e.owner}`),
        '}',
        '',
      ].join('\n'),
    });
  }
  if (platforms.has('android')) {
    const pkgSlug = config.app_name.replace(/[^a-z0-9]/g, '');
    outputs.push({
      relPath: 'android/generated/SpinaDefaults.generated.kt',
      content: [
        banner,
        `package com.spina.${pkgSlug}.generated`,
        '',
        'object SpinaDefaults {',
        ...entries.map((e) => `    const val ${toSnakeUpper(e.key)}: ${fmtKotlinType(e.type)} = ${fmtKotlinVal(e.type, e.defaultValue)} // owner: ${e.owner}`),
        '}',
        '',
      ].join('\n'),
    });
  }
  if (platforms.has('harmony')) {
    outputs.push({
      relPath: 'harmony/generated/SpinaDefaults.generated.ets',
      content: [
        banner,
        'export const enum SpinaDefaultsOwner {',
        '  CORE = "core",',
        '  SHELL = "shell",',
        '}',
        'export class SpinaDefaults {',
        ...entries.map((e) => `  static readonly ${toCamel(e.key)}: ${fmtTsType(e.type)} = ${JSON.stringify(e.defaultValue)}; // owner: ${e.owner}`),
        '}',
        '',
      ].join('\n'),
    });
  }
  if (platforms.has('windows')) {
    outputs.push({
      relPath: 'windows/Generated/SpinaDefaults.g.cs',
      content: [
        banner,
        'namespace Spina.Generated;',
        'public static class SpinaDefaults {',
        ...entries.map((e) => `    public const ${fmtCsType(e.type)} ${toPascal(e.key)} = ${JSON.stringify(e.defaultValue)}${e.type === 'int' ? 'L' : ''}; // owner: ${e.owner}`),
        '}',
        '',
      ].join('\n'),
    });
  }
  if (platforms.has('linux')) {
    outputs.push({
      relPath: 'linux/generated/spina_defaults.rs',
      content: [
        banner,
        ...entries.map((e) => `pub const DEFAULT_${toSnakeUpper(e.key)}: ${fmtRustType(e.type)} = ${fmtRustVal(e.type, e.defaultValue)}; // owner: ${e.owner}`),
        '',
      ].join('\n'),
    });
  }
  if (platforms.has('web')) {
    outputs.push({
      relPath: 'web/generated/spina-defaults.generated.ts',
      content: [
        banner,
        'export const SPINA_DEFAULTS = {',
        ...entries.map((e) => `  ${toCamel(e.key)}: ${JSON.stringify(e.defaultValue)}, // owner: ${e.owner}`),
        '} as const;',
        '',
      ].join('\n'),
    });
  }
  return outputs;
}
