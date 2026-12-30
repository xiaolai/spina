/**
 * Layer 2 — Deterministic Property-Based & Differential Fuzzing.
 * Covers all 4 Spina input grammars (spina.toml, tokens.json, i18n/*.json, schema_v1.json)
 * across 5 properties: total error contract, idempotency, canonical SHA invariance,
 * batched real-compiler zero-injection oracle, and parseToml/formatSpinaToml + Python oracle parity.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { validateAndExpandConfig } from '../../../src/kernel/config.mjs';
import { parseToml } from '../../../src/kernel/toml.mjs';
import { formatSpinaToml, hashContractsDir, sha256String } from '../../../src/kernel/hash.mjs';
import { generateTokens } from '../../../src/emitters/gen-tokens.mjs';
import { generateDefaults } from '../../../src/emitters/gen-defaults.mjs';
import { generateI18n } from '../../../src/emitters/gen-i18n.mjs';
import { generateAdaptive } from '../../../src/emitters/gen-adaptive.mjs';
import { findDuplicateJsonKey } from '../../../src/kernel/utils.mjs';
import { createPrng, shrinkCase } from '../lib/prng.mjs';
import { cleanGitEnv, execSafe } from '../lib/proc.mjs';
import { checkFullOracleParity, genAdaptiveCase } from './l2-oracle.mjs';

const KEYWORDS = ['init', 'guard', 'class', 'default', 'protocol', 'self', 'Self', 'event', 'async', 'await', 'type', 'object', 'string', 'int', 'match', 'crate', 'unsafe', 'extension', 'catch', 'where', 'override', 'sealed', 'loop', 'move', 'union', 'yield', 'goto', 'fallthrough'];
const SPECIAL_STRS = [
  'hello', '100% done', 'Value %1$s (%d)', '@leading', '?query', '  spaced  ',
  'a & b < c > d "e" \'f\' \\ g', 'line1\nline2\r\nline3\ttab', 'emoji 👨‍👩‍👧‍👦 ok',
  '中文标题', 'rtl\u202Etxt', 'sep\u2028and\u2029', 'bom\uFEFFhere', 'nel\u0085here',
  'dollar $foo ${bar}', 'lone\uD800surrogate', 'xml\uFFFFbad', 'nul\x00char',
];
const ALL_PLATS = ['macos', 'ios', 'android', 'harmony', 'windows', 'linux', 'web'];

function reorderObject(obj, rng) {
  if (Array.isArray(obj)) return obj.map((v) => reorderObject(v, rng));
  if (!obj || typeof obj !== 'object') return obj;
  const out = {};
  for (const k of rng.shuffle(Object.keys(obj))) out[k] = reorderObject(obj[k], rng);
  return out;
}

function genTomlCase(rng, idx) {
  const mode = idx % 8;
  if (mode === 0) return `schema_version = 1\napp_name = "app${idx}"\narchetype = "inproc"\nplatforms = ["macos","web"]\n`;
  if (mode === 1) return `\uFEFFschema_version = 1\r\napp_name = "d${idx}"\r\narchetype = "daemon"\r\nplatforms = ["macos","linux","web"]\r\n[core]\r\ntransport = "${rng.pick(['loopback-http', 'uds'])}"\r\n`;
  if (mode === 2) return `app_name = "dup"\napp_name = "dup2"\n`;
  if (mode === 3) return `app_name = "bad"\n[__proto__]\npolluted = true\n`;
  if (mode === 4) return `app_name = "bad"\nplatforms = [["web"]]\n`;
  if (mode === 5) return `app_name = "bad"\n[guards]\nratchet_file = "${rng.pick(['../out.json', 'C:../out.json', '-flag', 'a\\b/../../out.json'])}"\n`;
  const arch = rng.pick(['inproc', 'daemon', 'bogus']);
  const plats = rng.shuffle(ALL_PLATS).slice(0, rng.int(0, 4));
  const lines = [`schema_version = 1`, `app_name = "${rng.bool(0.85) ? `f${idx}` : 'BAD!'}"`, `archetype = "${arch}"`, `platforms = [${plats.map((p) => `"${p}"`).join(', ')}]`];
  if (rng.bool(0.6)) {
    lines.push('[core]');
    if (rng.bool(0.4)) lines.push(`bridge = "${rng.pick(['cabi-bytes', 'uniffi', 'invalid'])}"`);
    if (rng.bool(0.4)) lines.push(`audio_rt = ${rng.bool()}`);
    if (rng.bool(0.4)) lines.push(`transport = "${rng.pick(['loopback-http', 'uds', 'grpc'])}"`);
    if (rng.bool(0.3)) lines.push(`macos_unified_tcc = ${rng.bool()}`);
  }
  if (rng.bool(0.2)) lines.push(`unknown_${idx} = 1`);
  return lines.join('\n') + '\n';
}

function genTokensCase(rng, idx) {
  const mkHex = () => '#' + rng.int(0, 0xffffff).toString(16).padStart(6, '0');
  const k1 = rng.bool(0.4) ? rng.pick(KEYWORDS) : rng.alphaStr(2, 7);
  const k2 = rng.bool(0.25) ? `${k1}` : rng.alphaStr(2, 7);
  const dim = () => rng.pick([
    { $value: `${rng.pick(['0px', '-0px', '4px', '12.5px', '-2px', '1e1px'])}`, $type: 'dimension' },
    { $value: { value: rng.pick([0, 8, -0.4, 16]), unit: rng.pick(['px', 'rem']) }, $type: 'dimension' },
  ]);
  const dur = () => rng.pick([
    { $value: `${rng.pick(['0ms', '150ms', '1.5s', '2147483648ms'])}`, $type: 'duration' },
    { $value: { value: rng.pick([0, -0.4, 120]), unit: 'ms' }, $type: 'duration' },
  ]);
  const doc = {
    $schema: 'https://tr.designtokens.org/format/2025.10',
    space: { [k1]: dim(), ...(k2 !== k1 ? { [k2]: dim() } : {}) },
    radius: { sm: { $value: '4px', $type: 'dimension' } },
    shadow: { sm: { $value: '2px', $type: 'dimension' } },
    fontSize: { body: { $value: '14px', $type: 'dimension' } },
    motion: { fast: dur() },
    color: { light: { primary: { $value: mkHex(), $type: 'color' } }, dark: { primary: { $value: rng.bool(0.9) ? mkHex() : 'bad', $type: 'color' } } },
  };
  if (idx % 13 === 0) doc.space.badAlias = { $type: 'dimension', $value: '{color.light.primary}' };
  if (idx % 17 === 0) doc.space.titleBarHeight = { $value: '28px', $type: 'dimension' };
  if (idx % 19 === 0) doc.space.badKey = { $value: '1px', $type: null };
  if (idx % 23 === 0) doc.color.light.a = { $value: '{color.light.b}', $type: 'color' };
  if (idx % 23 === 0) doc.color.light.b = { $value: '{color.light.a}', $type: 'color' };
  if (idx % 23 === 0) { doc.color.dark.a = { $value: mkHex(), $type: 'color' }; doc.color.dark.b = { $value: mkHex(), $type: 'color' }; }
  if (idx % 29 === 0) { doc.color.light.accent = { $value: mkHex(), $type: 'color' }; doc.color.light.dark_accent = { $value: mkHex(), $type: 'color' }; doc.color.dark.accent = { $value: mkHex(), $type: 'color' }; doc.color.dark.dark_accent = { $value: mkHex(), $type: 'color' }; }
  return doc;
}

function genI18nCase(rng, idx) {
  const s = () => rng.bool(0.6) ? rng.pick(SPECIAL_STRS) : `msg_${rng.alphaStr(1, 6)} {n}`, mode = idx % 7;
  if (mode === 0) { const k = rng.pick(KEYWORDS); return { en: { [k]: s(), 'app.title': 'Demo' }, 'zh-Hans': { [k]: s(), 'app.title': '演示' } }; }
  if (mode === 1) return { en: { genres: { '-1': 'Unknown', 0: 'Zero', 1: 'Rock', 10: 'Jazz' } }, 'zh-Hans': { genres: { '-1': '未知', 0: '零', 1: '摇滚', 10: '爵士' } } };
  if (mode === 2) { const v = idx % 14 === 2 ? '{n} items' : rng.pick(SPECIAL_STRS); const zv = idx % 14 === 2 ? '{n} 项' : v; return { en: { items: { $leaf: true, description: 'count', plural: { one: '{n} item', other: v }, value: v } }, 'zh-Hans': { items: { $leaf: true, description: '数量', plural: { one: '{n} 项', other: zv }, value: zv } } }; }
  if (mode === 3) return { en: { meta: { description: 'Desc', value: 'Val' }, nav: { home: 'Home' } }, 'zh-Hans': { meta: { description: '说明', value: '值' }, nav: { home: '首页' } } };
  if (mode === 4) return { en: { items: { $leaf: true, plural: { one: '{n}' }, value: '{n}' } }, 'zh-Hans': { items: { $leaf: true, plural: { one: '{n}' }, value: '{n}' } } };
  if (mode === 5) return { en: { nav: { deep: { a: { b: { c: s() } } } } }, 'zh-Hans': { nav: { deep: { a: { b: { c: s() } } } } } };
  return { en: { greeting: `Hello {name} ${rng.pick(SPECIAL_STRS)}` }, 'zh-Hans': { greeting: `你好 {name} ${rng.pick(SPECIAL_STRS)}` } };
}

function genSchemaCase(rng, idx) {
  const mkKey = () => rng.bool(0.45) ? rng.pick(KEYWORDS) : rng.alphaStr(2, 8);
  const mode = idx % 6;
  if (mode === 0) {
    const k = mkKey();
    const val = rng.pick([true, false, 0, -1, 42, Number.MAX_SAFE_INTEGER, Number.MIN_SAFE_INTEGER, 1.5, rng.pick(SPECIAL_STRS)]);
    const type = typeof val === 'boolean' ? 'bool' : typeof val === 'string' ? 'string' : Number.isInteger(val) ? 'int' : 'float';
    return { schema_version: 1, settings: { [k]: { owner: rng.pick(['core', 'shell']), type, default: val }, extraFlag: { owner: 'core', type: 'bool', default: true } } };
  }
  if (mode === 1) {
    return { type: 'object', 'x-spina-owner': rng.pick(['core', 'shell']), properties: { sub: { type: 'object', properties: { [mkKey()]: { type: rng.pick(['boolean', 'integer', 'number', 'string']), default: rng.pick([true, 7, 2.5, 'ok']) } } } } };
  }
  if (mode === 2) {
    return { schema_version: 1, settings: { opt: { owner: 'core', type: 'int', nullable: true, default: null }, flag: { owner: 'shell', type: 'bool', default: false } } };
  }
  if (mode === 3) {
    return { type: 'object', properties: { bounded: { type: 'integer', default: rng.pick([0, 5, 100]), minimum: 1, maximum: 50, 'x-spina-owner': 'core' } } };
  }
  if (mode === 4) {
    return { schema_version: 1, settings: { bad: { owner: 'core', owners: ['shell'], type: 'bool', default: true } } };
  }
  return { type: 'object', properties: { nullStr: { type: ['string', 'null'], default: null, 'x-spina-owner': 'shell' }, s: { type: 'string', default: rng.pick(SPECIAL_STRS), 'x-spina-owner': 'core' } } };
}

function checkNoStackLeak(errMsg) {
  return typeof errMsg === 'string' && errMsg.trim().length > 0 && !/^\s*at\s+/m.test(errMsg);
}

const VALIDATION_ERR_RE = /(?:Invalid|Duplicate|Unknown|Missing|Unsupported|Incompatible|Cyclic|Tier-2|ambiguous|forbidden|forbids|must |cannot |Expected |CLDR|parity|collision|exceeds|out of range|negative|control char|surrogate|empty|key |type |owner|minimum|maximum|placeholder|Plural-Forms|Nested|section|Unterminated|non-finite|non-negative|overflow|reserved|nullable|alias|enum|unit|duration|dimension|hex|color|violates|monotonic|gap\/overlap)/i;

function isExpectedValidationError(err) {
  if (!(err instanceof Error) || err.constructor !== Error) return false;
  return checkNoStackLeak(err.message) && VALIDATION_ERR_RE.test(err.message);
}

function canonicalJsonSha(val) {
  const norm = (v) => Array.isArray(v) ? v.map(norm) : (v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, norm(v[k])])) : v);
  return sha256String(JSON.stringify(norm(val)));
}

function runBatchCompilers(batches, toolchains) {
  const tools = toolchains.tools;
  const failures = [];
  const executed = [];
  const skipped = [];
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-harness-l2c-'));
  try {
    if (batches.rust.length > 0 && tools.rustc.status === 'FOUND') {
      executed.push('rustc'); const rsFile = path.join(root, 'batch.rs');
      fs.writeFileSync(rsFile, batches.rust.map((b, i) => `#[allow(dead_code)]\npub mod case_${i} {\n${b}\n}`).join('\n') + '\n');
      const r = execSafe('rustc', ['--crate-type', 'lib', '--edition', '2021', '-o', path.join(root, 'batch.rlib'), rsFile], { timeout: 60000 });
      if (!r.ok) failures.push({ tool: 'rustc', count: batches.rust.length, error: (r.stderr || r.stdout).slice(0, 600) });
    } else if (batches.rust.length > 0) skipped.push('rustc');
    if (batches.swift.length > 0 && tools.swiftc.status === 'FOUND') {
      executed.push('swiftc'); const swFile = path.join(root, 'Batch.swift');
      fs.writeFileSync(swFile, 'import CoreGraphics\n' + batches.swift.map((b, i) => `public enum Case_${i} {\n${b.replace(/^\s*import\s+.*$/gm, '').replace(/^\s*\/\/.*$/gm, '')}\n}`).join('\n') + '\n');
      const r = execSafe('swiftc', ['-typecheck', swFile], { timeout: 60000 });
      if (!r.ok) failures.push({ tool: 'swiftc', count: batches.swift.length, error: (r.stderr || r.stdout).slice(0, 600) });
    } else if (batches.swift.length > 0) skipped.push('swiftc');
    if (batches.ts.length > 0 && tools.tsc.status === 'FOUND') {
      executed.push('tsc'); const tsFile = path.join(root, 'batch.ts');
      fs.writeFileSync(tsFile, batches.ts.map((b, i) => `export namespace Case_${i} {\n${b.replace(/^\s*\/\/.*$/gm, '')}\n}`).join('\n') + '\n');
      const r = execSafe('tsc', ['--noEmit', '--strict', '--target', 'ES2022', '--module', 'ESNext', '--lib', 'ES2022', tsFile], { timeout: 60000 });
      if (!r.ok) failures.push({ tool: 'tsc', count: batches.ts.length, error: (r.stdout || r.stderr).slice(0, 600) });
    } else if (batches.ts.length > 0) skipped.push('tsc');
    if (batches.go.length > 0 && tools.go.status === 'FOUND') {
      executed.push('go-vet'); const goDir = path.join(root, 'gobatch');
      fs.mkdirSync(goDir, { recursive: true }); fs.writeFileSync(path.join(goDir, 'go.mod'), 'module example.com/fuzz\n\ngo 1.23\n');
      batches.go.forEach((b, i) => { const d = path.join(goDir, `c${i}`); fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(path.join(d, 'd.go'), b.replace(/^package\s+generated/m, `package c${i}`)); });
      const r = execSafe('go', ['vet', './...'], { cwd: goDir, env: cleanGitEnv({ GOWORK: 'off' }), timeout: 60000 });
      if (!r.ok) failures.push({ tool: 'go-vet', count: batches.go.length, error: (r.stderr || r.stdout).slice(0, 600) });
    } else if (batches.go.length > 0) skipped.push('go-vet');
    if (batches.xml.length > 0 && tools.xmllint.status === 'FOUND') {
      executed.push('xmllint'); let f = 0, sample = '';
      batches.xml.forEach((x, i) => { const xf = path.join(root, `x_${i}.xml`); fs.writeFileSync(xf, x); const r = execSafe('xmllint', ['--noout', xf], { timeout: 10000 }); if (!r.ok) { f++; if (!sample) sample = r.stderr.slice(0, 400); } });
      if (f > 0) failures.push({ tool: 'xmllint', count: f, error: sample });
    } else if (batches.xml.length > 0) skipped.push('xmllint');
    if (batches.po.length > 0 && tools.msgfmt.status === 'FOUND') {
      executed.push('msgfmt'); let f = 0, sample = '';
      batches.po.forEach((p, i) => { const pf = path.join(root, `p_${i}.po`); fs.writeFileSync(pf, p); const r = execSafe('msgfmt', ['--check', '-o', path.join(root, `p_${i}.mo`), pf], { timeout: 10000 }); if (!r.ok) { f++; if (!sample) sample = r.stderr.slice(0, 400); } });
      if (f > 0) failures.push({ tool: 'msgfmt', count: f, error: sample });
    } else if (batches.po.length > 0) skipped.push('msgfmt');
    if (batches.xcstrings.length > 0 && tools.xcstringstool.status === 'FOUND') {
      executed.push('xcstringstool'); let f = 0, sample = '';
      batches.xcstrings.forEach((x, i) => { const xd = path.join(root, `xcs_${i}`); fs.mkdirSync(xd, { recursive: true }); const xf = path.join(xd, 'Localizable.xcstrings'); fs.writeFileSync(xf, x); const r = execSafe('xcrun', ['xcstringstool', 'compile', '--output-directory', xd, xf], { timeout: 15000 }); if (!r.ok) { f++; if (!sample) sample = (r.stderr || r.stdout).slice(0, 400); } });
      if (f > 0) failures.push({ tool: 'xcstringstool', count: f, error: sample });
    } else if (batches.xcstrings.length > 0) skipped.push('xcstringstool');
    if (batches.cs.length > 0 && tools.dotnet.status === 'FOUND') {
      executed.push('dotnet');
      const dDir = path.join(root, 'csbatch'), emptySrc = path.join(dDir, 'empty-nuget');
      fs.mkdirSync(emptySrc, { recursive: true });
      const items = batches.cs.map((src, i) => { const fp = path.join(dDir, `C${i}.cs`); fs.writeFileSync(fp, src.replace(/^namespace Spina\.Generated;/m, `namespace Spina.Generated.C${i};`)); return `    <Compile Include="${fp}" />`; }).join('\n');
      fs.writeFileSync(path.join(dDir, 'Batch.csproj'), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net9.0</TargetFramework><ImplicitUsings>disable</ImplicitUsings><Nullable>enable</Nullable><TreatWarningsAsErrors>true</TreatWarningsAsErrors><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup>\n${items}\n</ItemGroup></Project>\n`);
      const r = execSafe('dotnet', ['build', '--source', emptySrc, '-nologo', '--warnaserror', path.join(dDir, 'Batch.csproj')], { cwd: dDir, env: cleanGitEnv({ DOTNET_NOLOGO: '1', DOTNET_CLI_TELEMETRY_OPTOUT: '1' }), timeout: 60000 });
      if (!r.ok) failures.push({ tool: 'dotnet', count: batches.cs.length, error: (r.stdout || r.stderr).slice(0, 600) });
    } else if (batches.cs.length > 0) skipped.push('dotnet');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
  return { failures, executed, skipped };
}

export function runLayer2({ seed = 0x5f3759df, totalCases = 1250, toolchains }) {
  const t0 = performance.now();
  const rng = createPrng(seed);
  const baseG = Math.floor(totalCases / 5), remG = totalCases % 5;
  const nToml = baseG + (remG > 0 ? 1 : 0), nTok = baseG + (remG > 1 ? 1 : 0), nI18n = baseG + (remG > 2 ? 1 : 0), nSch = baseG + (remG > 3 ? 1 : 0), nAdp = baseG;
  const counts = { total: nToml + nTok + nI18n + nSch + nAdp, fuzz_cases_requested: totalCases, passed: 0, accepted: 0, rejected: 0, crashes: 0, non_idempotent: 0, order_drift: 0, compiler_failures: 0, oracle_divergences: 0 };
  const failures = [];
  const batches = { rust: [], swift: [], ts: [], go: [], cs: [], xml: [], po: [], xcstrings: [] };
  const baseCfg = {
    schema_version: 1, app_name: 'fuzzapp', archetype: 'inproc', platforms: ALL_PLATS,
    core: { bridge: 'cabi-bytes', audio_rt: false, transport: null, macos_unified_tcc: false, timeline_diff: 'none' },
    contracts: { tokens: 'dtcg', i18n: 'json', schema: 'json-lossless' }, guards: { ratchet_file: null, leak_patterns_ref: '$LEGION13_ROOT/scripts/secret_patterns.json' },
  };
  const tmpI18nRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-harness-l2i-'));

  try {
    // 1. spina.toml grammar (track expectValid so valid fixtures cannot silently fail)
    for (let i = 0; i < nToml; i++) {
      const text = genTomlCase(rng, i), m = i % 8;
      const mustParseFail = m === 2 || m === 3, expectValid = m === 0 || m === 1;
      let parsed;
      try { parsed = parseToml(text); } catch (err) {
        if (expectValid) { counts.crashes++; failures.push({ kind: 'toml', id: i, property: 'valid_rejected', reason: String(err?.message).slice(0, 160) }); continue; }
        counts.rejected++;
        if (!isExpectedValidationError(err)) { counts.crashes++; failures.push({ kind: 'toml', id: i, property: 'uncaught', reason: `${err?.name}: ${String(err?.message).slice(0, 160)}` }); }
        else counts.passed++;
        continue;
      }
      if (mustParseFail) { counts.crashes++; failures.push({ kind: 'toml', id: i, property: 'parse_expected_reject', reason: `invalid TOML mode ${m} parsed` }); continue; }
      const res = validateAndExpandConfig(parsed);
      if (!res.ok) {
        if (expectValid) { counts.crashes++; failures.push({ kind: 'toml', id: i, property: 'valid_rejected', reason: res.errors.join('; ') }); continue; }
        counts.rejected++;
        if (!res.errors.every(checkNoStackLeak)) { counts.crashes++; failures.push({ kind: 'toml', id: i, property: 'error_contract', reason: res.errors.join('; ') }); }
        else counts.passed++;
        continue;
      }
      if (m === 4 || m === 5) { counts.crashes++; failures.push({ kind: 'toml', id: i, property: 'invalid_accepted', reason: `invalid TOML mode ${m} accepted` }); continue; }
      try {
        const rt = validateAndExpandConfig(parseToml(formatSpinaToml(res.config)));
        if (!rt.ok || JSON.stringify(rt.config) !== JSON.stringify(res.config)) {
          counts.non_idempotent++;
          failures.push({ kind: 'toml', id: i, property: 'round_trip', reason: shrinkCase(text, (s) => { try { const p = validateAndExpandConfig(parseToml(s)); return p.ok && JSON.stringify(validateAndExpandConfig(parseToml(formatSpinaToml(p.config))).config) !== JSON.stringify(p.config); } catch { return false; } }).slice(0, 140) });
        } else { counts.accepted++; counts.passed++; }
      } catch (err) { counts.crashes++; failures.push({ kind: 'toml', id: i, property: 'round_trip_throw', reason: String(err?.message).slice(0, 160) }); }
    }

    // 2. tokens.json grammar (verifies generated-body byte invariance under JSON key reordering; hashContractsDir hashes raw bytes)
    for (let i = 0; i < nTok; i++) {
      const doc = genTokensCase(rng, i), reDoc = reorderObject(doc, rng);
      const s1 = canonicalJsonSha(doc), s2 = canonicalJsonSha(reDoc);
      const mustFail = i % 13 === 0 || i % 17 === 0 || i % 19 === 0 || i % 23 === 0 || i % 29 === 0 || doc.color.dark.primary.$value === 'bad';
      const isValidDim = ({ $value: v }) => (typeof v === 'string' ? /^\d+(?:\.\d+)?px$/.test(v) : v && typeof v === 'object' && typeof v.value === 'number' && v.value >= 0 && v.unit === 'px');
      const isValidDur = ({ $value: v }) => (typeof v === 'string' ? (/^\d+(?:\.\d+)?(?:ms|s)$/.test(v) && (v.endsWith('s') && !v.endsWith('ms') ? Number.parseFloat(v) * 1000 : Number.parseFloat(v)) <= 2147483647) : v && typeof v === 'object' && typeof v.value === 'number' && v.value >= 0 && (v.unit === 's' ? v.value * 1000 : v.value) <= 2147483647 && (v.unit === 'ms' || v.unit === 's'));
      const spKeys = Object.keys(doc.space), noSpCol = new Set(spKeys.map((k) => k.toLowerCase())).size === spKeys.length;
      const expectValid = !mustFail && noSpCol && doc.color.dark.primary.$value !== 'bad' && Object.values(doc.space).every(isValidDim) && isValidDur(doc.motion.fast);
      let out1;
      try { out1 = generateTokens(baseCfg, doc, s1); } catch (err) {
        if (expectValid) { counts.crashes++; failures.push({ kind: 'tokens', id: i, property: 'valid_rejected', reason: String(err?.message).slice(0, 160) }); continue; }
        counts.rejected++;
        if (!isExpectedValidationError(err)) { counts.crashes++; failures.push({ kind: 'tokens', id: i, property: 'uncaught', reason: `${err?.name}: ${String(err?.message).slice(0, 160)}` }); }
        else counts.passed++;
        continue;
      }
      if (mustFail) { counts.crashes++; failures.push({ kind: 'tokens', id: i, property: 'invalid_accepted', reason: 'invalid token case accepted' }); continue; }
      try {
        const out2 = generateTokens(baseCfg, doc, s1), reordered = generateTokens(baseCfg, reDoc, s2);
        if (JSON.stringify(out1) !== JSON.stringify(out2)) { counts.non_idempotent++; failures.push({ kind: 'tokens', id: i, property: 'idempotency', reason: 'second emit drifted' }); continue; }
        if (s1 !== s2 || JSON.stringify(out1) !== JSON.stringify(reordered)) { counts.order_drift++; failures.push({ kind: 'tokens', id: i, property: 'generated_body_order_invariance', reason: 'reordered keys changed generated artifact bytes' }); continue; }
      } catch (err) { counts.crashes++; failures.push({ kind: 'tokens', id: i, property: 'second_gen_throw', reason: String(err?.message).slice(0, 160) }); continue; }
      for (const o of out1) if (o.relPath.endsWith('.swift')) batches.swift.push(o.content);
      counts.accepted++; counts.passed++;
    }

    // 3. i18n grammar (uses production hashContractsDir; 2nd gen & emitted JSON outside rejection catch)
    for (let i = 0; i < nI18n; i++) {
      const pair = genI18nCase(rng, i);
      const caseDir = path.join(tmpI18nRoot, `i_${i}`);
      fs.mkdirSync(path.join(caseDir, 'contracts/i18n'), { recursive: true });
      fs.writeFileSync(path.join(caseDir, 'contracts/i18n/en.json'), JSON.stringify(pair.en));
      fs.writeFileSync(path.join(caseDir, 'contracts/i18n/zh-Hans.json'), JSON.stringify(pair['zh-Hans']));
      let out1, realSha;
      const expectValidI18n = i % 7 === 1 || i % 14 === 2;
      try {
        realSha = hashContractsDir(caseDir).contractSha256;
        out1 = generateI18n(baseCfg, caseDir, realSha);
      } catch (err) {
        if (expectValidI18n) { counts.crashes++; failures.push({ kind: 'i18n', id: i, property: 'valid_rejected', reason: String(err?.message).slice(0, 160) }); fs.rmSync(caseDir, { recursive: true, force: true }); continue; }
        counts.rejected++;
        if (!isExpectedValidationError(err)) { counts.crashes++; failures.push({ kind: 'i18n', id: i, property: 'uncaught', reason: `${err?.name}: ${String(err?.message).slice(0, 160)}` }); }
        else counts.passed++;
        fs.rmSync(caseDir, { recursive: true, force: true }); continue;
      }
      try {
        const out2 = generateI18n(baseCfg, caseDir, realSha);
        if (JSON.stringify(out1) !== JSON.stringify(out2)) { counts.non_idempotent++; failures.push({ kind: 'i18n', id: i, property: 'idempotency', reason: 'second emit drifted' }); continue; }
      } catch (err) { counts.crashes++; failures.push({ kind: 'i18n', id: i, property: 'second_gen_throw', reason: String(err?.message).slice(0, 160) }); continue; }
      finally { fs.rmSync(caseDir, { recursive: true, force: true }); }
      let outBad = false;
      for (const o of out1) {
        if (o.relPath.endsWith('.xml') || o.relPath.endsWith('.resw')) batches.xml.push(o.content);
        else if (o.relPath.endsWith('.po')) batches.po.push(o.content);
        else if (o.relPath.endsWith('.xcstrings')) batches.xcstrings.push(o.content);
        else if (o.relPath.endsWith('.json')) {
          try {
            if (findDuplicateJsonKey(o.content) !== null) throw new Error(`dup key in ${o.relPath}`);
            const parsed = JSON.parse(o.content);
            if (o.relPath.endsWith('i18n.generated.json')) {
              const flatVal = (obj, pre = '') => Object.entries(obj).flatMap(([k, v]) => v && typeof v === 'object' ? (typeof v.value === 'string' && (v.$leaf || v.plural) ? [[pre ? `${pre}.${k}` : k, v.value]] : flatVal(v, pre ? `${pre}.${k}` : k)) : [[pre ? `${pre}.${k}` : k, v]]);
              for (const loc of Object.keys(pair)) {
                const expected = Object.fromEntries(flatVal(pair[loc]));
                const actual = parsed.messages?.[loc] ?? {};
                if (Object.keys(actual).length !== Object.keys(expected).length) throw new Error(`key count mismatch for ${loc}`);
                for (const [k, v] of Object.entries(expected)) if (actual[k] !== v) throw new Error(`round-trip mismatch for ${loc}:${k}`);
              }
            }
          } catch (err) { outBad = true; counts.crashes++; failures.push({ kind: 'i18n', id: i, property: 'emitted_json_invariant', reason: err.message }); }
        }
      }
      if (!outBad) { counts.accepted++; counts.passed++; }
    }

    // 4. schema_v1.json grammar
    const daemonCfg = { ...baseCfg, archetype: 'daemon', core: { ...baseCfg.core, bridge: null, transport: 'loopback-http', macos_unified_tcc: true } };
    for (let i = 0; i < nSch; i++) {
      const doc = genSchemaCase(rng, i), reDoc = reorderObject(doc, rng), m = i % 6;
      const s1 = canonicalJsonSha(doc), s2 = canonicalJsonSha(reDoc);
      let out1, outD;
      try { out1 = generateDefaults(baseCfg, doc, s1); outD = generateDefaults(daemonCfg, doc, s1); } catch (err) {
        if (m === 2) { counts.crashes++; failures.push({ kind: 'schema', id: i, property: 'valid_rejected', reason: String(err?.message).slice(0, 160) }); continue; }
        counts.rejected++;
        if (!isExpectedValidationError(err)) { counts.crashes++; failures.push({ kind: 'schema', id: i, property: 'uncaught', reason: `${err?.name}: ${String(err?.message).slice(0, 160)}` }); }
        else counts.passed++;
        continue;
      }
      if (m === 4) { counts.crashes++; failures.push({ kind: 'schema', id: i, property: 'invalid_accepted', reason: 'owner+owners conflict accepted' }); continue; }
      try {
        const out2 = generateDefaults(baseCfg, doc, s1), reordered = generateDefaults(baseCfg, reDoc, s2);
        if (JSON.stringify(out1) !== JSON.stringify(out2)) { counts.non_idempotent++; failures.push({ kind: 'schema', id: i, property: 'idempotency', reason: 'second emit drifted' }); continue; }
        if (s1 !== s2 || JSON.stringify(out1) !== JSON.stringify(reordered)) { counts.order_drift++; failures.push({ kind: 'schema', id: i, property: 'generated_body_order_invariance', reason: 'reordered keys changed generated artifact bytes' }); continue; }
        const cnts = ['rs', 'swift', 'ts'].map((ext) => (out1.find((o) => o.relPath.endsWith(`.${ext}`))?.content.match(/owner:\s*(?:core|shell)/g) ?? []).length);
        if (new Set(cnts).size !== 1) { counts.crashes++; failures.push({ kind: 'schema', id: i, property: 'cross_target_parity', reason: `owner decl count mismatch ${cnts}` }); continue; }
      } catch (err) { counts.crashes++; failures.push({ kind: 'schema', id: i, property: 'second_gen_throw', reason: String(err?.message).slice(0, 160) }); continue; }
      for (const o of out1) {
        if (o.relPath === 'core/generated/spina_defaults.rs') batches.rust.push(o.content);
        if (o.relPath.endsWith('.swift')) batches.swift.push(o.content);
        if (o.relPath.endsWith('.ts')) batches.ts.push(o.content);
      }
      for (const o of outD) if (o.relPath.endsWith('.go')) batches.go.push(o.content);
      counts.accepted++; counts.passed++;
    }

    // 5. adaptive.json grammar + dotnet offline batch
    for (let i = 0; i < nAdp; i++) {
      const { doc, expectValid, mustFail } = genAdaptiveCase(rng, i), reDoc = reorderObject(doc, rng);
      const s1 = canonicalJsonSha(doc), s2 = canonicalJsonSha(reDoc);
      let out1;
      try { out1 = generateAdaptive(baseCfg, doc, s1); } catch (err) {
        if (expectValid) { counts.crashes++; failures.push({ kind: 'adaptive', id: i, property: 'valid_rejected', reason: String(err?.message).slice(0, 160) }); continue; }
        counts.rejected++;
        if (!isExpectedValidationError(err)) { counts.crashes++; failures.push({ kind: 'adaptive', id: i, property: 'uncaught', reason: `${err?.name}: ${String(err?.message).slice(0, 160)}` }); } else counts.passed++;
        continue;
      }
      if (mustFail) { counts.crashes++; failures.push({ kind: 'adaptive', id: i, property: 'invalid_accepted', reason: 'invalid adaptive contract accepted' }); continue; }
      try {
        const out2 = generateAdaptive(baseCfg, doc, s1), reordered = generateAdaptive(baseCfg, reDoc, s2);
        if (JSON.stringify(out1) !== JSON.stringify(out2)) { counts.non_idempotent++; failures.push({ kind: 'adaptive', id: i, property: 'idempotency', reason: 'second emit drifted' }); continue; }
        if (s1 !== s2 || JSON.stringify(out1) !== JSON.stringify(reordered)) { counts.order_drift++; failures.push({ kind: 'adaptive', id: i, property: 'generated_body_order_invariance', reason: 'reordered keys drifted' }); continue; }
      } catch (err) { counts.crashes++; failures.push({ kind: 'adaptive', id: i, property: 'second_gen_throw', reason: String(err?.message).slice(0, 160) }); continue; }
      const expPaths = ['apple/Generated/SpinaAdaptive.generated.swift', 'android/generated/SpinaAdaptive.generated.kt', 'harmony/generated/SpinaAdaptive.generated.ets', 'windows/Generated/SpinaAdaptive.generated.cs', 'linux/generated/spina-adaptive.generated.css', 'linux/generated/spina_adaptive.rs', 'web/generated/spina-adaptive.generated.ts', 'web/generated/spina-adaptive.generated.css'];
      if (expPaths.some((rp) => !out1.some((o) => o.relPath === rp && o.content.length > 0))) { counts.crashes++; failures.push({ kind: 'adaptive', id: i, property: 'missing_outputs', reason: 'adaptive generator omitted required outputs' }); continue; }
      for (const o of out1) { if (o.relPath.endsWith('.rs')) batches.rust.push(o.content); if (o.relPath.endsWith('.swift')) batches.swift.push(o.content); if (o.relPath.endsWith('.ts')) batches.ts.push(o.content); if (o.relPath.endsWith('.cs')) batches.cs.push(o.content); }
      counts.accepted++; counts.passed++;
    }

    const batchRes = runBatchCompilers(batches, toolchains);
    counts.compiler_failures = batchRes.failures.length + (batchRes.executed.length === 0 ? 1 : 0);
    if (batchRes.executed.length === 0) failures.push({ kind: 'compiler_batch', id: 'none', property: 'compiler_coverage', reason: 'zero compilers executed' });
    for (const cf of batchRes.failures) failures.push({ kind: 'compiler_batch', id: cf.tool, property: 'zero_injection', reason: cf.error });
    counts.oracle_divergences = checkFullOracleParity(rng);
    if (counts.oracle_divergences > 0) failures.push({ kind: 'oracle', id: 'differential', property: 'python_parity', reason: `${counts.oracle_divergences} divergences` });
    counts.executed_compilers = batchRes.executed.length;
    counts.skipped_compilers = batchRes.skipped.length;
  } finally {
    fs.rmSync(tmpI18nRoot, { recursive: true, force: true });
  }
  const bad = counts.crashes + counts.non_idempotent + counts.order_drift + counts.compiler_failures + counts.oracle_divergences;
  return {
    layer: 2, name: 'Property-Based & Differential Fuzzing',
    status: bad > 0 ? 'FAIL' : (counts.executed_compilers === 0 || counts.skipped_compilers > 0 ? 'UNPROVISIONED' : 'PASS'),
    seed: `0x${(seed >>> 0).toString(16).toUpperCase().padStart(8, '0')}`, counts,
    batch_sizes: Object.fromEntries(Object.entries(batches).map(([k, v]) => [k, v.length])),
    failures: failures.slice(0, 30), duration_ms: Math.round(performance.now() - t0),
  };
}
