/**
 * `contracts/schema_v1.json` single-owner validator & default-constant emitter.
 * Accepts both Spina `{ settings: ... }` and JSON Schema Draft 2020-12 (`properties`
 * + `x-spina-owner`, nullable union types, `minimum`/`maximum`/`enum` constraints).
 */

import { resolvePaths } from '../kernel/constants.mjs';
import { generatedBanner } from '../kernel/hash.mjs';
import {
  escapeTargetString,
  isPlainObject,
  safeKotlinPkg,
  toCamel,
  toPascal,
  toSnakeUpper,
} from '../kernel/utils.mjs';

const VALID_TYPES = new Set(['bool', 'int', 'float', 'string']);
const VALID_OWNERS = new Set(['core', 'shell']);
const SAFE_KEY_RE = /^[a-zA-Z_][a-zA-Z0-9_-]*$/;
const JSON_SCHEMA_TYPE_MAP = Object.freeze({
  boolean: 'bool',
  integer: 'int',
  number: 'float',
  string: 'string',
});

const LANG_TYPES = Object.freeze({
  rust: { bool: 'bool', int: 'i64', float: 'f64', string: "&'static str" },
  swift: { bool: 'Bool', int: 'Int', float: 'Double', string: 'String' },
  kotlin: { bool: 'Boolean', int: 'Long', float: 'Double', string: 'String' },
  cs: { bool: 'bool', int: 'long', float: 'double', string: 'string' },
  go: { bool: 'bool', int: 'int64', float: 'float64', string: 'string' },
  ts: { bool: 'boolean', int: 'number', float: 'number', string: 'string' },
});

function validateTypedDefault(key, type, d, nullable = false, constraints = {}) {
  if (Array.isArray(constraints.enum) && !constraints.enum.includes(d)) {
    throw new Error(`schema_v1.json setting "${key}" default ${JSON.stringify(d)} not in enum`);
  }
  if (d === null) {
    if (!nullable) throw new Error(`schema_v1.json setting "${key}" default cannot be null (non-nullable type "${type}")`);
    return;
  }
  if (type === 'bool' && typeof d !== 'boolean') throw new Error(`schema_v1.json setting "${key}" default must be bool`);
  if (type === 'int' && !Number.isSafeInteger(d)) throw new Error(`schema_v1.json setting "${key}" default must be safe integer`);
  if (type === 'float' && (typeof d !== 'number' || !Number.isFinite(d))) throw new Error(`schema_v1.json setting "${key}" default must be finite float`);
  if (type === 'string' && typeof d !== 'string') throw new Error(`schema_v1.json setting "${key}" default must be string`);
  if ((type === 'int' || type === 'float')) {
    if (typeof constraints.minimum === 'number' && d < constraints.minimum) {
      throw new Error(`schema_v1.json setting "${key}" default ${d} < minimum ${constraints.minimum}`);
    }
    if (typeof constraints.maximum === 'number' && d > constraints.maximum) {
      throw new Error(`schema_v1.json setting "${key}" default ${d} > maximum ${constraints.maximum}`);
    }
  }
}

function resolveSchemaType(rawType) {
  if (typeof rawType === 'string' && Object.hasOwn(JSON_SCHEMA_TYPE_MAP, rawType)) {
    return { type: JSON_SCHEMA_TYPE_MAP[rawType], nullable: false };
  }
  if (Array.isArray(rawType)) {
    const nullable = rawType.includes('null');
    const nonNull = rawType.filter((t) => t !== 'null');
    if (nonNull.length === 1 && typeof nonNull[0] === 'string' && Object.hasOwn(JSON_SCHEMA_TYPE_MAP, nonNull[0])) {
      return { type: JSON_SCHEMA_TYPE_MAP[nonNull[0]], nullable };
    }
  }
  return null;
}

function recordEntry(entries, normSeen, key, type, owner, defaultValue, nullable) {
  const norms = [toCamel(key), toPascal(key), toSnakeUpper(key)];
  for (const n of norms) {
    if (normSeen.has(n) && normSeen.get(n) !== key) {
      throw new Error(`schema_v1.json setting collision: "${normSeen.get(n)}" and "${key}" normalize to "${n}"`);
    }
    normSeen.set(n, key);
  }
  entries.push({ key, type, owner, defaultValue, nullable });
}

function collectDraft2020Entries(props, prefix, inheritedOwner, entries, normSeen) {
  for (const seg of Object.keys(props).sort()) {
    if (!SAFE_KEY_RE.test(seg)) {
      throw new Error(`schema_v1.json property key "${prefix}${seg}" is invalid (expected /^[a-zA-Z_][a-zA-Z0-9_-]*$/)`);
    }
    const node = props[seg];
    if (!isPlainObject(node)) continue;
    const owner = Object.hasOwn(node, 'x-spina-owner') ? node['x-spina-owner'] : inheritedOwner;
    if (Object.hasOwn(node, 'x-spina-owner') && !VALID_OWNERS.has(owner)) {
      throw new Error(`INV_ONE_OWNER_RATCHET: property "${prefix}${seg}" has invalid x-spina-owner ${JSON.stringify(owner)}`);
    }
    const fullKey = `${prefix}${seg}`;
    const isObjType = node.type === undefined || node.type === 'object' || (Array.isArray(node.type) && node.type.includes('object'));
    if (isPlainObject(node.properties) && isObjType && (!Object.hasOwn(node, 'default') || isPlainObject(node.default))) {
      collectDraft2020Entries(node.properties, `${fullKey}.`, owner, entries, normSeen);
      continue;
    }
    if (!Object.hasOwn(node, 'default')) continue;
    const resolved = resolveSchemaType(node.type);
    if (!resolved) {
      throw new Error(`schema_v1.json property "${fullKey}" with default has unsupported type ${JSON.stringify(node.type)}`);
    }
    if (!VALID_OWNERS.has(owner)) {
      throw new Error(`INV_ONE_OWNER_RATCHET: property "${fullKey}" with default must declare x-spina-owner ("core"|"shell")`);
    }
    validateTypedDefault(fullKey, resolved.type, node.default, resolved.nullable, node);
    recordEntry(entries, normSeen, fullKey, resolved.type, owner, node.default, resolved.nullable);
  }
}

export function validateSchemaDoc(schemaDoc) {
  if (!isPlainObject(schemaDoc)) throw new Error('contracts/schema_v1.json must be a JSON object');
  const entries = [];
  const normSeen = new Map();
  if (!Object.hasOwn(schemaDoc, 'settings') && isPlainObject(schemaDoc.properties)) {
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
  if (!isPlainObject(settings)) {
    throw new Error('contracts/schema_v1.json must contain a "settings" object (or Draft 2020-12 "properties")');
  }
  for (const key of Object.keys(settings).sort()) {
    if (!SAFE_KEY_RE.test(key)) {
      throw new Error(`schema_v1.json setting key "${key}" is invalid (expected /^[a-zA-Z_][a-zA-Z0-9_-]*$/)`);
    }
    const spec = settings[key];
    if (!isPlainObject(spec)) throw new Error(`schema_v1.json setting "${key}" must be an object`);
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
    validateTypedDefault(key, spec.type, spec.default, spec.nullable === true, spec);
    recordEntry(entries, normSeen, key, spec.type, owners[0], spec.default, spec.nullable === true);
  }
  return entries;
}

const fmtFloat = (val) => {
  const s = String(val);
  return s.includes('.') || s.includes('e') || s.includes('E') ? s : `${s}.0`;
};

function fmtType(lang, e) {
  const base = LANG_TYPES[lang][e.type];
  if (e.defaultValue !== null) return base;
  if (lang === 'rust') return `Option<${base}>`;
  if (lang === 'go') return `*${base}`;
  if (lang === 'ts') return `${base} | null`;
  return `${base}?`;
}

function fmtVal(lang, type, val) {
  if (val === null) return lang === 'rust' ? 'None' : (lang === 'go' || lang === 'swift') ? 'nil' : 'null';
  if (type === 'bool') return val ? 'true' : 'false';
  if (type === 'int') return lang === 'kotlin' || lang === 'cs' ? `${val}L` : String(val);
  if (type === 'float') return fmtFloat(val);
  return escapeTargetString(val, lang);
}

function renderGoDefaults(entries, banner) {
  return [
    banner,
    'package generated',
    '',
    ...entries.map((e) => `${e.defaultValue === null ? 'var' : 'const'} Default${toPascal(e.key)} ${fmtType('go', e)} = ${fmtVal('go', e.type, e.defaultValue)} // owner: ${e.owner}`),
    '',
  ].join('\n');
}

export function generateDefaults(config, schemaDoc, schemaSha256) {
  const entries = validateSchemaDoc(schemaDoc);
  const banner = generatedBanner(schemaSha256, 'slash', 'schema');
  const platforms = new Set(config.platforms);
  const p = resolvePaths(config);
  const outputs = [];

  if (config.archetype === 'inproc') {
    outputs.push({
      relPath: `${p.core}/generated/spina_defaults.rs`,
      content: [banner, ...entries.map((e) => `pub const DEFAULT_${toSnakeUpper(e.key)}: ${fmtType('rust', e)} = ${fmtVal('rust', e.type, e.defaultValue)}; // owner: ${e.owner}`), ''].join('\n'),
    });
  } else {
    outputs.push({
      relPath: `${p.daemon}/internal/generated/defaults_gen.go`,
      content: renderGoDefaults(entries, banner),
    });
  }
  if (platforms.has('macos') || platforms.has('ios')) {
    outputs.push({
      relPath: `${p.apple}/Generated/SpinaDefaults.generated.swift`,
      content: [banner, 'public enum SpinaDefaults {', ...entries.map((e) => `    public static let ${toCamel(e.key)}: ${fmtType('swift', e)} = ${fmtVal('swift', e.type, e.defaultValue)} // owner: ${e.owner}`), '}', ''].join('\n'),
    });
  }
  if (platforms.has('android')) {
    outputs.push({
      relPath: `${p.android}/generated/SpinaDefaults.generated.kt`,
      content: [banner, `package com.spina.${safeKotlinPkg(config.app_name)}.generated`, '', 'object SpinaDefaults {', ...entries.map((e) => `    ${e.defaultValue === null ? 'val' : 'const val'} ${toSnakeUpper(e.key)}: ${fmtType('kotlin', e)} = ${fmtVal('kotlin', e.type, e.defaultValue)} // owner: ${e.owner}`), '}', ''].join('\n'),
    });
  }
  if (platforms.has('harmony')) {
    outputs.push({
      relPath: `${p.harmony}/generated/SpinaDefaults.generated.ets`,
      content: [banner, "export enum SpinaDefaultsOwner { CORE = 'core', SHELL = 'shell' }", 'export class SpinaDefaults {', ...entries.map((e) => `  static readonly ${toCamel(e.key)}: ${fmtType('ts', e)} = ${fmtVal('ts', e.type, e.defaultValue)}; // owner: ${e.owner}`), '}', ''].join('\n'),
    });
  }
  if (platforms.has('windows')) {
    outputs.push({
      relPath: `${p.windows}/Generated/SpinaDefaults.g.cs`,
      content: [banner, 'namespace Spina.Generated;', 'public static class SpinaDefaults {', ...entries.map((e) => `    public ${e.defaultValue === null && e.type !== 'string' ? 'static readonly' : 'const'} ${fmtType('cs', e)} ${toPascal(e.key)} = ${fmtVal('cs', e.type, e.defaultValue)}; // owner: ${e.owner}`), '}', ''].join('\n'),
    });
  }
  if (platforms.has('linux')) {
    const linuxTarget = config.targets?.linux ?? 'rust';
    if (linuxTarget === 'rust') {
      outputs.push({
        relPath: `${p.linux}/generated/spina_defaults.rs`,
        content: [banner, ...entries.map((e) => `pub const DEFAULT_${toSnakeUpper(e.key)}: ${fmtType('rust', e)} = ${fmtVal('rust', e.type, e.defaultValue)}; // owner: ${e.owner}`), ''].join('\n'),
      });
    } else if (linuxTarget === 'ts') {
      outputs.push({
        relPath: `${p.linux}/generated/spina-defaults.generated.ts`,
        content: [banner, 'export const SPINA_DEFAULTS = {', ...entries.map((e) => `  ${toCamel(e.key)}: ${fmtVal('ts', e.type, e.defaultValue)}, // owner: ${e.owner}`), '} as const;', ''].join('\n'),
      });
    } else if (linuxTarget === 'go') {
      outputs.push({
        relPath: `${p.linux}/generated/spina_defaults.go`,
        content: renderGoDefaults(entries, banner),
      });
    }
  }
  if (platforms.has('web')) {
    outputs.push({
      relPath: `${p.web}/generated/spina-defaults.generated.ts`,
      content: [banner, 'export const SPINA_DEFAULTS = {', ...entries.map((e) => `  ${toCamel(e.key)}: ${fmtVal('ts', e.type, e.defaultValue)}, // owner: ${e.owner}`), '} as const;', ''].join('\n'),
    });
  }
  return outputs;
}
