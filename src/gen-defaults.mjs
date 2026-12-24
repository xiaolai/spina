/**
 * `contracts/schema_v1.json` single-owner validator & default-constant emitter.
 * Each setting key MUST declare exactly one `owner: "core" | "shell"` and a
 * typed canonical `default` (INV_ONE_OWNER_RATCHET).
 */

import { generatedBanner } from './hash.mjs';

const VALID_TYPES = new Set(['bool', 'int', 'float', 'string']);
const VALID_OWNERS = new Set(['core', 'shell']);

export function validateSchemaDoc(schemaDoc) {
  if (!schemaDoc || typeof schemaDoc !== 'object' || Array.isArray(schemaDoc)) {
    throw new Error('contracts/schema_v1.json must be a JSON object');
  }
  const settings = schemaDoc.settings;
  if (!settings || typeof settings !== 'object' || Array.isArray(settings)) {
    throw new Error('contracts/schema_v1.json must contain a "settings" object');
  }
  const entries = [];
  for (const key of Object.keys(settings).sort()) {
    const spec = settings[key];
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
      throw new Error(`schema_v1.json setting "${key}" must be an object`);
    }
    const owners = Array.isArray(spec.owners) ? spec.owners : spec.owner !== undefined ? [spec.owner] : [];
    if (owners.length !== 1 || !VALID_OWNERS.has(owners[0])) {
      throw new Error(`INV_ONE_OWNER_RATCHET: setting "${key}" must declare exactly one owner ("core"|"shell")`);
    }
    if (!VALID_TYPES.has(spec.type)) {
      throw new Error(`schema_v1.json setting "${key}" has invalid type "${String(spec.type)}"`);
    }
    if (!Object.hasOwn(spec, 'default')) {
      throw new Error(`schema_v1.json setting "${key}" is missing canonical default`);
    }
    const d = spec.default;
    if (spec.type === 'bool' && typeof d !== 'boolean') {
      throw new Error(`schema_v1.json setting "${key}" default must be bool`);
    }
    if (spec.type === 'int' && (!Number.isInteger(d))) {
      throw new Error(`schema_v1.json setting "${key}" default must be int`);
    }
    if (spec.type === 'float' && typeof d !== 'number') {
      throw new Error(`schema_v1.json setting "${key}" default must be float`);
    }
    if (spec.type === 'string' && typeof d !== 'string') {
      throw new Error(`schema_v1.json setting "${key}" default must be string`);
    }
    entries.push({ key, type: spec.type, owner: owners[0], defaultValue: d });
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

function fmtRustVal(type, val) {
  if (type === 'bool') return val ? 'true' : 'false';
  if (type === 'int') return String(val);
  if (type === 'float') return Number.isInteger(val) ? `${val}.0` : String(val);
  return JSON.stringify(val);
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
        ...entries.map((e) => `    public static let ${toCamel(e.key)}: ${fmtSwiftType(e.type)} = ${JSON.stringify(e.defaultValue)} // owner: ${e.owner}`),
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
        ...entries.map((e) => `    const val ${toSnakeUpper(e.key)}: ${fmtKotlinType(e.type)} = ${JSON.stringify(e.defaultValue)}${e.type === 'int' ? 'L' : ''} // owner: ${e.owner}`),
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
