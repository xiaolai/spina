/**
 * Invariant `INV_RUNTIME_FLOORS` (`contracts/runtime-floors.json` / `[runtime_floors]`):
 * validates OS/browser/SDK minimum-version declarations against API usages.
 */

import fs from 'node:fs';
import path from 'node:path';
import { ALL_SURFACES, contractsDirRel } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape } from '../kernel/hash.mjs';
import { parseToml } from '../kernel/toml.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe } from '../kernel/utils.mjs';
import { isTestOnlyPath } from './ownership.mjs';
import {
  REGEX_MAX_LEN,
  compileSafeRegex,
  escapeRe,
  isSafeRepoRel,
  listRelFiles,
  normPosix,
  stripFileComments,
} from './guard-helpers.mjs';

const RF_TOP_KEYS = new Set(['schema_version', 'rules']);
const RF_RULE_KEYS = new Set([
  'id',
  'platform',
  'api_symbol',
  'api_pattern',
  'scan_paths',
  'exclude_paths',
  'manifest_file',
  'manifest_format',
  'manifest_key',
  'version_pattern',
  'min_version',
  'always_check',
  'reason',
]);
const RF_FORMATS = new Set(['json', 'webext-gecko', 'toml', 'plist', 'gradle', 'package-swift', 'text']);
const RF_ID_RE = /^[a-z0-9][a-z0-9._-]{1,79}$/;

function parseVersionTuple(raw) {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.trim().replace(/^(?:>=|<=|>|<|=|\^|~|v)+/i, '').trim();
  const m = /^(\d+(?:\.\d+)*)(?:-([A-Za-z0-9.]+))?$/.exec(cleaned);
  if (!m) return null;
  return {
    nums: m[1].split('.').map((s) => Number.parseInt(s, 10)),
    pre: m[2] ?? null,
  };
}

/** Compare two dotted version strings (-1 if a < b, 0 if equal, 1 if a > b, null if unparseable). */
export function compareVersions(actual, required) {
  const va = parseVersionTuple(actual);
  const vb = parseVersionTuple(required);
  if (!va || !vb) return null;
  const len = Math.max(va.nums.length, vb.nums.length);
  for (let i = 0; i < len; i++) {
    const x = va.nums[i] ?? 0;
    const y = vb.nums[i] ?? 0;
    if (x < y) return -1;
    if (x > y) return 1;
  }
  if (va.pre && !vb.pre) return -1;
  if (!va.pre && vb.pre) return 1;
  if (va.pre && vb.pre && va.pre !== vb.pre) return cmpCodeUnit(va.pre, vb.pre);
  return 0;
}

function readDotPath(obj, dotPath) {
  if (typeof dotPath !== 'string' || !dotPath) return undefined;
  let cur = obj;
  for (const seg of dotPath.split('.')) {
    if (!isPlainObject(cur) || !Object.hasOwn(cur, seg)) return undefined;
    cur = cur[seg];
  }
  return cur;
}

function extractManifestVersion(repoRoot, rule) {
  const mRel = normPosix(rule.manifest_file);
  const mAbs = path.join(repoRoot, mRel);
  try { assertNoSymlinkEscape(repoRoot, mAbs); } catch (err) {
    return { ok: false, error: `manifest "${mRel}": ${err.message}` };
  }
  if (!fs.existsSync(mAbs)) return { ok: false, error: `manifest file missing: "${mRel}"` };
  const format = rule.manifest_format ?? (mRel.endsWith('.json') ? 'json' : mRel.endsWith('.toml') ? 'toml' : mRel.endsWith('.plist') ? 'plist' : mRel.endsWith('.gradle') || mRel.endsWith('.kts') ? 'gradle' : path.posix.basename(mRel) === 'Package.swift' ? 'package-swift' : 'text');
  if (format === 'json' || format === 'webext-gecko') {
    const loaded = readJsonSafe(mAbs, mRel, { requireObject: true });
    if (!loaded.ok) return { ok: false, error: loaded.error };
    const key = rule.manifest_key ?? (format === 'webext-gecko' ? 'browser_specific_settings.gecko.strict_min_version' : '');
    const val = readDotPath(loaded.value, key);
    if (val === undefined || val === null || (typeof val !== 'string' && typeof val !== 'number')) {
      return { ok: false, error: `key "${key}" missing or non-scalar in "${mRel}"` };
    }
    return { ok: true, version: String(val), key };
  }
  const raw = fs.readFileSync(mAbs, 'utf8');
  if (format === 'toml') {
    let parsed;
    try { parsed = parseToml(raw); } catch (err) { return { ok: false, error: `failed parsing TOML "${mRel}": ${err.message}` }; }
    const val = readDotPath(parsed, rule.manifest_key);
    if (val === undefined || val === null || (typeof val !== 'string' && typeof val !== 'number')) {
      return { ok: false, error: `key "${rule.manifest_key}" missing or non-scalar in "${mRel}"` };
    }
    return { ok: true, version: String(val), key: rule.manifest_key };
  }
  if (format === 'plist') {
    const key = rule.manifest_key ?? 'LSMinimumSystemVersion';
    const rx = new RegExp(`<key>\\s*${escapeRe(key)}\\s*</key>\\s*<string>\\s*([^<]+?)\\s*</string>`);
    const m = rx.exec(raw);
    return m ? { ok: true, version: m[1].trim(), key } : { ok: false, error: `plist key "${key}" not found in "${mRel}"` };
  }
  if (format === 'gradle') {
    const key = rule.manifest_key ?? 'minSdk';
    const rx = new RegExp(`\\b${escapeRe(key)}(?:Version)?\\s*(?:=|\\s)\\s*["']?([0-9]+(?:\\.[0-9]+)*)["']?`);
    const m = rx.exec(raw);
    return m ? { ok: true, version: m[1], key } : { ok: false, error: `gradle key "${key}" not found in "${mRel}"` };
  }
  if (format === 'package-swift') {
    const key = rule.manifest_key ?? 'macOS';
    const rx = new RegExp(`\\.${escapeRe(key)}\\s*\\(\\s*\\.v([0-9]+(?:_[0-9]+)*|\\d+(?:\\.\\d+)*)\\s*\\)`);
    const m = rx.exec(raw);
    return m ? { ok: true, version: m[1].replace(/_/g, '.'), key } : { ok: false, error: `Package.swift platform ".${key}(.v...)" not found in "${mRel}"` };
  }
  if (format === 'text') {
    const rxRes = compileSafeRegex(rule.version_pattern, 'm');
    if (!rxRes.ok) return { ok: false, error: `invalid version_pattern: ${rxRes.error}` };
    const m = rxRes.rx.exec(raw);
    if (!m || !m[1]) return { ok: false, error: `version_pattern did not match in "${mRel}"` };
    return { ok: true, version: m[1].trim(), key: rule.version_pattern };
  }
  return { ok: false, error: `unsupported manifest_format "${format}"` };
}

/**
 * Invariant `INV_RUNTIME_FLOORS`: enforce OS/browser/SDK minimum-version floors
 * declared in `contracts/runtime-floors.json` (catches `claviger#11`).
 */
export function checkRuntimeFloors(repoRoot, config, { inventory = null, ctx = null } = {}) {
  const rfCfg = config?.runtime_floors ?? {};
  if (rfCfg.enabled === false) {
    return {
      invariant: 'INV_RUNTIME_FLOORS',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: '[runtime_floors] disabled in spina.toml',
      rules: [],
      warnings: [],
      errors: [],
    };
  }
  const rel = normPosix(rfCfg.contract ?? `${contractsDirRel(config)}/runtime-floors.json`);
  const abs = path.join(repoRoot, rel);
  let exists = false;
  try {
    fs.lstatSync(abs);
    exists = true;
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      return { invariant: 'INV_RUNTIME_FLOORS', ok: false, verdict: 'FAIL', rules: [], warnings: [], errors: [`INV_RUNTIME_FLOORS: ${err.message}`] };
    }
  }
  if (!exists) {
    if (rfCfg.enabled === true) {
      return {
        invariant: 'INV_RUNTIME_FLOORS',
        ok: false,
        verdict: 'FAIL',
        rules: [],
        warnings: [],
        errors: [`INV_RUNTIME_FLOORS: [runtime_floors] enabled but missing "${rel}"`],
      };
    }
    return {
      invariant: 'INV_RUNTIME_FLOORS',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: `no ${rel} present`,
      rules: [],
      warnings: [],
      errors: [],
    };
  }

  const errors = [];
  const warnings = [];
  try { assertNoSymlinkEscape(repoRoot, abs); } catch (err) {
    return { invariant: 'INV_RUNTIME_FLOORS', ok: false, verdict: 'FAIL', rules: [], warnings, errors: [`INV_RUNTIME_FLOORS: ${err.message}`] };
  }
  const loaded = readJsonSafe(abs, rel, { requireObject: true, rejectDuplicateKeys: true });
  if (!loaded.ok) {
    return { invariant: 'INV_RUNTIME_FLOORS', ok: false, verdict: 'FAIL', rules: [], warnings, errors: [`INV_RUNTIME_FLOORS: ${loaded.error}`] };
  }
  const doc = loaded.value;
  for (const k of Object.keys(doc)) {
    if (!RF_TOP_KEYS.has(k)) errors.push(`INV_RUNTIME_FLOORS (${rel}): unknown top-level key "${k}"`);
  }
  if (doc.schema_version !== 1) {
    errors.push(`INV_RUNTIME_FLOORS (${rel}): schema_version must be 1 (got ${JSON.stringify(doc.schema_version)})`);
  }
  if (!Array.isArray(doc.rules) || doc.rules.length === 0) {
    errors.push(`INV_RUNTIME_FLOORS (${rel}): rules must be a non-empty array`);
    return { invariant: 'INV_RUNTIME_FLOORS', ok: false, verdict: 'FAIL', rules: [], warnings, errors };
  }

  const { files, readErrors } = listRelFiles(repoRoot, inventory);
  errors.push(...readErrors.map((e) => `INV_RUNTIME_FLOORS: ${e}`));
  const seenIds = new Set();
  const ruleResults = [];

  for (let i = 0; i < doc.rules.length; i++) {
    const r = doc.rules[i];
    if (!isPlainObject(r)) { errors.push(`INV_RUNTIME_FLOORS (${rel}): rules[${i}] must be an object`); continue; }
    for (const k of Object.keys(r)) {
      if (!RF_RULE_KEYS.has(k)) errors.push(`INV_RUNTIME_FLOORS (${rel}): unknown key "${k}" in rules[${i}]`);
    }
    if (typeof r.id !== 'string' || !RF_ID_RE.test(r.id)) {
      errors.push(`INV_RUNTIME_FLOORS (${rel}): invalid rule id ${JSON.stringify(r.id)}`);
      continue;
    }
    if (seenIds.has(r.id)) { errors.push(`INV_RUNTIME_FLOORS (${rel}): duplicate rule id "${r.id}"`); continue; }
    seenIds.add(r.id);
    if (Object.hasOwn(r, 'platform') && !ALL_SURFACES.includes(r.platform)) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: unknown platform "${r.platform}"`);
      continue;
    }
    if (Object.hasOwn(r, 'manifest_format') && !RF_FORMATS.has(r.manifest_format)) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: invalid manifest_format "${r.manifest_format}"`);
      continue;
    }
    if (!parseVersionTuple(String(r.min_version ?? ''))) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: invalid min_version ${JSON.stringify(r.min_version)}`);
      continue;
    }
    if (!isSafeRepoRel(r.manifest_file)) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: invalid manifest_file ${JSON.stringify(r.manifest_file)}`);
      continue;
    }
    if (!r.always_check && !r.api_symbol && !r.api_pattern) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: must declare api_symbol, api_pattern, or always_check=true`);
      continue;
    }
    if (!r.always_check && (!Array.isArray(r.scan_paths) || r.scan_paths.length === 0 || !r.scan_paths.every(isSafeRepoRel))) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: scan_paths must be a non-empty array of safe repo-relative paths`);
      continue;
    }
    const apiRx = r.api_symbol
      ? { ok: true, rx: new RegExp(`\\b${escapeRe(String(r.api_symbol))}\\b`) }
      : (r.api_pattern ? compileSafeRegex(r.api_pattern) : null);
    if (apiRx && !apiRx.ok) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: invalid api_pattern: ${apiRx.error}`);
      continue;
    }

    let triggered = Boolean(r.always_check);
    const hits = [];
    if (!triggered && apiRx) {
      const excludes = Array.isArray(r.exclude_paths) ? r.exclude_paths.map(normPosix) : [];
      const scanRoots = r.scan_paths.map(normPosix);
      for (const sp of scanRoots) {
        try { assertNoSymlinkEscape(repoRoot, path.join(repoRoot, sp)); } catch (err) {
          errors.push(`INV_RUNTIME_FLOORS [${r.id}]: scan_path "${sp}": ${err.message}`);
        }
      }
      const candidates = files.filter((f) => (
        !isTestOnlyPath(f)
        && !f.toLowerCase().endsWith('.md')
        && scanRoots.some((sr) => f === sr || f.startsWith(`${sr}/`))
        && !excludes.some((ex) => f === ex || f.startsWith(`${ex}/`))
      ));
      for (const f of candidates) {
        try {
          const fAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, f));
          const raw = ctx ? ctx.readText(fAbs) : fs.readFileSync(fAbs, 'utf8');
          const { stripped } = stripFileComments(f, raw);
          if (apiRx.rx.test(stripped)) {
            triggered = true;
            const lines = stripped.split(/\r?\n/);
            const lineIdx = lines.findIndex((ln) => apiRx.rx.test(ln));
            hits.push(`${f}:${lineIdx >= 0 ? lineIdx + 1 : 1}`);
          }
        } catch (err) {
          errors.push(`INV_RUNTIME_FLOORS [${r.id}]: failed reading "${f}": ${err.message}`);
        }
      }
    }

    if (!triggered) {
      ruleResults.push({ id: r.id, triggered: false, ok: true, min_version: String(r.min_version), actual_version: null, hits: [] });
      continue;
    }
    const ver = extractManifestVersion(repoRoot, r);
    if (!ver.ok) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: ${ver.error} (triggered by ${hits[0] ?? 'always_check'})`);
      ruleResults.push({ id: r.id, triggered: true, ok: false, min_version: String(r.min_version), actual_version: null, hits });
      continue;
    }
    const cmp = compareVersions(ver.version, String(r.min_version));
    if (cmp === null || cmp < 0) {
      const detail = cmp === null ? 'unparseable version' : `below required floor ${r.min_version}`;
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: ${r.manifest_file} (${ver.key}) has version "${ver.version}" (${detail}; triggered by ${hits[0] ?? 'always_check'}${r.reason ? `; ${r.reason}` : ''})`);
      ruleResults.push({ id: r.id, triggered: true, ok: false, min_version: String(r.min_version), actual_version: ver.version, hits });
    } else {
      ruleResults.push({ id: r.id, triggered: true, ok: true, min_version: String(r.min_version), actual_version: ver.version, hits });
    }
  }

  return {
    invariant: 'INV_RUNTIME_FLOORS',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    contract: rel,
    rules: ruleResults,
    warnings,
    errors,
  };
}

