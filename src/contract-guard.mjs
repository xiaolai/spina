/**
 * Spina v0.3.1 Contract Guard — variance honesty (`INV_VARIANCE_HONESTY`),
 * diff-aware UI contract gate (`spina gate diff`), static consumption proof
 * (`INV_CONTRACT_CONSUMPTION`), and domain-scoped hash classification.
 * Pure model functions mirror `verification/targets/spina_contract_guard/` 1:1.
 * Zero external dependencies (Node >=20 built-ins only).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ALL_PLATFORMS,
  isManagedOutputPath,
  resolvePaths,
} from './constants.mjs';
import { parseToml } from './toml.mjs';
import { validateAndExpandConfig } from './config.mjs';
import {
  assertNoSymlinkEscape,
  classifyContractDomain,
  cmpCodeUnit,
  hashContractsDir,
  inventoryRepo,
} from './hash.mjs';
import { langForPath, stripComments } from './lexer.mjs';
import { canonicalJsonDigest, cleanGitEnv } from './lifecycle.mjs';
import {
  findDuplicateJsonKey,
  isPlainObject,
  readJsonSafe,
  safeAppPrefix,
  safeTypeName,
} from './utils.mjs';

export { classifyContractDomain };

export const VARIANCE_VERDICT_CODES = Object.freeze({
  VALID: 0,
  ERR_SCHEMA_OR_DUP: 1,
  ERR_PATH_UNSCOPED: 2,
  ERR_FILE_MISSING: 3,
  ERR_DATE_INVALID: 4,
  ERR_EXPIRED: 5,
});
export const VARIANCE_VERDICT_NAMES = Object.freeze([
  'VALID',
  'ERR_SCHEMA_OR_DUP',
  'ERR_PATH_UNSCOPED',
  'ERR_FILE_MISSING',
  'ERR_DATE_INVALID',
  'ERR_EXPIRED',
]);

export const GATE_DIFF_VERDICT_CODES = Object.freeze({
  ALLOW_NO_UI_TOUCHED: 0,
  ALLOW_SEMANTIC_CONTRACT_AND_LOCK: 1,
  ALLOW_VALID_VARIANCE: 2,
  ALLOW_AUDIT_TRAILER: 3,
  FAIL_UNCONTRACTED_UI_DIFF: 4,
});
export const GATE_DIFF_VERDICT_NAMES = Object.freeze([
  'ALLOW_NO_UI_TOUCHED',
  'ALLOW_SEMANTIC_CONTRACT_AND_LOCK',
  'ALLOW_VALID_VARIANCE',
  'ALLOW_AUDIT_TRAILER',
  'FAIL_UNCONTRACTED_UI_DIFF',
]);

export const CONSUMPTION_VERDICT_CODES = Object.freeze({
  PASS: 0,
  FAIL: 1,
  UNPROVISIONED: 2,
  WARN: 3,
});
export const CONSUMPTION_VERDICT_NAMES = Object.freeze([
  'PASS',
  'FAIL',
  'UNPROVISIONED',
  'WARN',
]);

export const DOMAIN_FILE_CAT = Object.freeze({
  DOC_MD: 0,
  TOKENS: 1,
  I18N: 2,
  ADAPTIVE: 3,
  ABI: 4,
  SCHEMA: 5,
  VARIANCES: 6,
  OTHER: 7,
});

export const DOMAIN_TARGET = Object.freeze({
  AGG: 0,
  TOKENS: 1,
  I18N: 2,
  ADAPTIVE: 3,
  ABI: 4,
  SCHEMA: 5,
  VARIANCES: 6,
  DOCS: 7,
});

/** Rattle tag 1: INV_VARIANCE_HONESTY per-entry verdict (0..5). */
export function varianceEntryVerdict(schemaOk, dupId, pathScoped, fileExists, permanent, dateValid, notExpired) {
  if (schemaOk !== 1 || dupId > 0 || permanent > 1) return 1;
  if (pathScoped !== 1) return 2;
  if (fileExists !== 1) return 3;
  if (permanent === 0) {
    if (dateValid !== 1) return 4;
    if (notExpired !== 1) return 5;
  }
  return 0;
}

/** Rattle tag 2: diff-aware UI contract gate verdict (0..4). */
export function contractGateDiffVerdict(uiTouched, semanticContractChanged, lockUpdated, varianceCoversAll, validTrailer) {
  if (uiTouched === 0) return 0;
  if (semanticContractChanged === 1 && lockUpdated === 1) return 1;
  if (varianceCoversAll === 1) return 2;
  if (validTrailer === 1) return 3;
  return 4;
}

/** Rattle tag 3: INV_CONTRACT_CONSUMPTION verdict (0=PASS, 1=FAIL, 2=UNPROVISIONED, 3=WARN). */
export function consumptionVerdict(mode, policy, refCount) {
  if (mode > 1 || policy > 2) return 1;
  if (policy === 0) return mode === 1 ? 1 : 2;
  if (refCount > 0) return 0;
  if (policy === 1 && mode === 0) return 3;
  return 1;
}

/** Rattle tag 4: domain hash isolation matrix (0=UNAFFECTED, 1=AFFECTED). */
export function domainHashAffected(fileCat, targetDomain) {
  if (fileCat > 7 || targetDomain > 7) return 0;
  if (fileCat === 0) return targetDomain === 7 ? 1 : 0;
  if (targetDomain === 0) return 1;
  if (targetDomain === 7) return 0;
  if (fileCat <= 6 && fileCat === targetDomain) return 1;
  return 0;
}

/** Compute aggregate, docs, and per-domain contract hashes for `repoRoot`. */
export function computeDomainHashes(repoRoot, config = null) {
  return hashContractsDir(repoRoot, config);
}

const VARIANCE_TOP_KEYS = new Set(['schema_version', 'variances']);
const VARIANCE_ENTRY_KEYS = new Set(['id', 'platform', 'files', 'contract_key', 'reason', 'permanent', 'review_by']);
const VARIANCE_ID_RE = /^[a-z0-9][a-z0-9._-]{2,63}$/;
const CONTRACT_KEY_RE = /^[a-zA-Z0-9_.-]+$/;
const GLOB_META_RE = /[*?[\]{}]/;
const POLICY_MAP = Object.freeze({ unprovisioned: 0, warn: 1, enforce: 2 });
const GENERATED_DIR_RE = /(?:^|\/)[Gg]enerated\//;
const TEST_DIR_RE = /(?:^|\/)(?:tests?|__tests__)\//i;
const TEST_FILE_RE = /(?:\.(?:test|spec)\.[cm]?[jt]sx?|(?:Tests?|Test)\.(?:swift|kt|java|cs|ets)|_test\.go)$/;
const SCANNABLE_EXT_RE = /\.(?:swift|m|mm|h|hpp|c|cpp|cc|kt|java|xml|gradle|kts|ets|ts|tsx|js|jsx|mjs|cjs|css|html|json|json5|cs|xaml|csproj|props|rs|toml|po|resw)$/;
const CODE_LANG_EXT_RE = /\.(?:swift|m|mm|h|hpp|c|cpp|cc|kt|java|ets|ts|tsx|js|jsx|mjs|cjs|cs|rs|go)$/;
const XML_EXT_RE = /\.(?:xml|xaml|html|csproj|props|resw)$/;
const TRAILER_RE = /^Spina-Scope:\s*non-ui-refactor\s*\(([^)\r\n]+)\)\s*$/gm;

function isStrictIsoDate(str) {
  if (typeof str !== 'string') return false;
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(str);
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

function isRegularGitBlob(repoRoot, ref, rel, env) {
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'ls-tree', '-z', ref, '--', rel], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    });
    const rec = out.split('\0').find(Boolean);
    if (!rec) return { exists: false, regular: false };
    const tabIdx = rec.indexOf('\t');
    if (tabIdx === -1) return { exists: false, regular: false };
    const [mode, type] = rec.slice(0, tabIdx).split(/\s+/);
    const entryPath = rec.slice(tabIdx + 1);
    if (entryPath !== rel) return { exists: false, regular: false };
    return { exists: true, regular: type === 'blob' && (mode === '100644' || mode === '100755') };
  } catch {
    return { exists: false, regular: false };
  }
}

function readGitBlobText(repoRoot, ref, rel, env) {
  return execFileSync('git', ['-C', repoRoot, 'show', `${ref}:./${rel}`], {
    env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function isScopedVariancePath(filePath, platform, p) {
  if (typeof filePath !== 'string' || filePath.length === 0 || filePath !== filePath.trim()) return false;
  if (GLOB_META_RE.test(filePath) || filePath.includes('\\') || filePath.includes('\0')) return false;
  if (filePath.startsWith('/') || filePath.startsWith('-') || filePath.endsWith('/')) return false;
  if (path.isAbsolute(filePath) || path.win32.isAbsolute(filePath) || /^[a-zA-Z]:/.test(filePath)) return false;
  const segs = filePath.split('/');
  if (segs.some((s) => s === '' || s === '.' || s === '..' || s.toLowerCase() === '.git')) return false;
  const platKey = (platform === 'macos' || platform === 'ios') ? 'apple' : platform;
  const allowedPrefixes = [`${p[platKey]}/`];
  if (platKey === 'apple' && p.apple === 'apple') {
    allowedPrefixes.push('macos/', 'ios/');
  }
  return allowedPrefixes.some((pf) => filePath.startsWith(pf));
}

function loadVariancesDoc(repoRoot, gitRef, env) {
  const rel = 'contracts/variances.json';
  if (gitRef) {
    const info = isRegularGitBlob(repoRoot, gitRef, rel, env);
    if (!info.exists) return { ok: true, missing: true, value: null };
    if (!info.regular) return { ok: false, error: `${rel} at ${gitRef} must be a regular file blob (symlinks rejected)` };
    let raw;
    try {
      raw = readGitBlobText(repoRoot, gitRef, rel, env);
    } catch (err) {
      return { ok: false, error: `${rel}: failed reading at ${gitRef} (${err.message})` };
    }
    try {
      const dup = findDuplicateJsonKey(raw);
      if (dup !== null) return { ok: false, error: `${rel}: duplicate JSON key "${dup}"` };
      const parsed = JSON.parse(raw);
      if (!isPlainObject(parsed)) return { ok: false, error: `${rel}: must be a JSON object` };
      return { ok: true, missing: false, value: parsed };
    } catch (err) {
      return { ok: false, error: `${rel}: invalid JSON (${err.message})` };
    }
  }
  const abs = path.join(repoRoot, rel);
  try {
    assertNoSymlinkEscape(repoRoot, abs);
  } catch (err) {
    return { ok: false, error: `${rel}: ${err.message}` };
  }
  return readJsonSafe(abs, rel, { requireObject: true, rejectDuplicateKeys: true, allowMissing: true });
}

/** Invariant INV_VARIANCE_HONESTY: validate `contracts/variances.json` strictly. */
export function checkVariances(repoRoot, config, { today = null, gitRef = null } = {}) {
  const env = cleanGitEnv();
  const loaded = loadVariancesDoc(repoRoot, gitRef, env);
  if (!loaded.ok) {
    return { invariant: 'INV_VARIANCE_HONESTY', ok: false, verdict: 'FAIL', variances: [], covered_files: [], errors: [`INV_VARIANCE_HONESTY: ${loaded.error}`] };
  }
  if (loaded.missing) {
    return {
      invariant: 'INV_VARIANCE_HONESTY',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no contracts/variances.json present',
      variances: [],
      covered_files: [],
      errors: [],
    };
  }

  const doc = loaded.value;
  const errors = [];
  const topKeys = Object.keys(doc);
  const badTopKeys = topKeys.filter((k) => !VARIANCE_TOP_KEYS.has(k));
  if (badTopKeys.length > 0) {
    errors.push(`INV_VARIANCE_HONESTY: unknown top-level key(s) in contracts/variances.json: ${badTopKeys.join(', ')}`);
  }
  if (doc.schema_version !== 1) {
    errors.push(`INV_VARIANCE_HONESTY: schema_version must be 1 (got ${JSON.stringify(doc.schema_version)})`);
  }
  if (!Array.isArray(doc.variances)) {
    errors.push('INV_VARIANCE_HONESTY: variances must be an array');
    return { invariant: 'INV_VARIANCE_HONESTY', ok: false, verdict: 'FAIL', variances: [], covered_files: [], errors };
  }

  const todayIso = today ?? new Date().toISOString().slice(0, 10);
  const p = resolvePaths(config);
  const seenIds = new Set();
  const validVariances = [];
  const coveredSet = new Set();

  for (let i = 0; i < doc.variances.length; i++) {
    const entry = doc.variances[i];
    const label = isPlainObject(entry) && typeof entry.id === 'string' ? `"${entry.id}"` : `[${i}]`;
    let schemaOk = 1;
    let dupId = 0;
    let pathScoped = 1;
    let fileExists = 1;
    let permanent = 2;
    let dateValid = 0;
    let notExpired = 0;
    const detail = [];

    if (!isPlainObject(entry)) {
      schemaOk = 0;
      detail.push('entry must be a JSON object');
    } else {
      const extraKeys = Object.keys(entry).filter((k) => !VARIANCE_ENTRY_KEYS.has(k));
      if (extraKeys.length > 0) {
        schemaOk = 0;
        detail.push(`unknown key(s): ${extraKeys.join(', ')}`);
      }
      if (typeof entry.id !== 'string' || !VARIANCE_ID_RE.test(entry.id)) {
        schemaOk = 0;
        detail.push('id must match /^[a-z0-9][a-z0-9._-]{2,63}$/');
      } else if (seenIds.has(entry.id)) {
        dupId = 1;
        detail.push('duplicate variance id');
      } else {
        seenIds.add(entry.id);
      }
      const platformValid = typeof entry.platform === 'string'
        && ALL_PLATFORMS.includes(entry.platform)
        && Array.isArray(config?.platforms)
        && config.platforms.includes(entry.platform);
      if (!platformValid) {
        schemaOk = 0;
        detail.push(`platform ${JSON.stringify(entry.platform)} is invalid or not enabled`);
      }
      if (typeof entry.contract_key !== 'string' || !CONTRACT_KEY_RE.test(entry.contract_key)) {
        schemaOk = 0;
        detail.push('contract_key must be non-wildcard matching /^[a-zA-Z0-9_.-]+$/');
      }
      if (typeof entry.reason !== 'string' || entry.reason.trim().length < 12) {
        schemaOk = 0;
        detail.push('reason must be at least 12 trimmed characters');
      }
      if (typeof entry.permanent !== 'boolean') {
        schemaOk = 0;
        permanent = 2;
        detail.push('permanent must be an explicit boolean');
      } else {
        permanent = entry.permanent ? 1 : 0;
        if (permanent === 1 && Object.hasOwn(entry, 'review_by')) {
          schemaOk = 0;
          detail.push('review_by must be omitted when permanent is true');
        } else if (permanent === 0) {
          dateValid = isStrictIsoDate(entry.review_by) ? 1 : 0;
          notExpired = dateValid === 1 && entry.review_by >= todayIso ? 1 : 0;
          if (dateValid !== 1) detail.push(`invalid review_by date ${JSON.stringify(entry.review_by)} (expected strict YYYY-MM-DD)`);
          else if (notExpired !== 1) detail.push(`expired review_by date ${entry.review_by} (today ${todayIso})`);
        }
      }
      if (!Array.isArray(entry.files) || entry.files.length === 0 || entry.files.some((f) => typeof f !== 'string')) {
        schemaOk = 0;
        detail.push('files must be a non-empty array of strings');
      } else if (platformValid) {
        for (const f of entry.files) {
          if (!isScopedVariancePath(f, entry.platform, p)) {
            pathScoped = 0;
            detail.push(`unscoped/invalid file path "${f}" for platform "${entry.platform}"`);
            continue;
          }
          if (gitRef) {
            const info = isRegularGitBlob(repoRoot, gitRef, f, env);
            if (!info.exists || !info.regular) {
              fileExists = 0;
              detail.push(`file "${f}" missing or not a regular file at ${gitRef}`);
            }
          } else {
            const abs = path.join(repoRoot, f);
            try {
              assertNoSymlinkEscape(repoRoot, abs);
              const st = fs.lstatSync(abs);
              if (!st.isFile()) {
                fileExists = 0;
                detail.push(`file "${f}" is not a regular file`);
              }
            } catch (err) {
              if (err && err.code === 'ENOENT') {
                fileExists = 0;
                detail.push(`missing file "${f}"`);
              } else {
                pathScoped = 0;
                detail.push(`rejected file "${f}": ${err.message}`);
              }
            }
          }
        }
      }
    }

    const code = varianceEntryVerdict(schemaOk, dupId, pathScoped, fileExists, permanent, dateValid, notExpired);
    if (code === 0) {
      validVariances.push(entry);
      for (const f of entry.files) coveredSet.add(f);
    } else {
      errors.push(`INV_VARIANCE_HONESTY [${VARIANCE_VERDICT_NAMES[code]}] variance ${label}: ${detail.join('; ')}`);
    }
  }

  return {
    invariant: 'INV_VARIANCE_HONESTY',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    variances: validVariances,
    covered_files: [...coveredSet].sort(cmpCodeUnit),
    errors,
  };
}

function stripCssComments(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  let quote = '';
  while (i < n) {
    const ch = src[i];
    if (quote) {
      out += ch;
      if (ch === '\\' && i + 1 < n) { out += src[++i]; }
      else if (ch === quote) quote = '';
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      i++;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        if (src[i] === '\n') out += '\n';
        i++;
      }
      i += 2;
      out += ' ';
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function stripForConsumption(rel, raw) {
  if (CODE_LANG_EXT_RE.test(rel)) return stripComments(raw, { lang: langForPath(rel) });
  if (rel.endsWith('.css')) return stripCssComments(raw);
  if (XML_EXT_RE.test(rel)) return raw.replace(/<!--[\s\S]*?-->/g, ' ');
  return raw;
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function consumptionPatternFor(rel, config) {
  const base = path.posix.basename(rel);
  const typeName = escapeRe(safeTypeName(config.app_name));
  const appPrefix = escapeRe(safeAppPrefix(config.app_name));
  const gtkPrefix = escapeRe(safeAppPrefix(config.app_name).replace(/-/g, '_'));
  if (base === 'SpinaTokens.generated.swift' || base === 'SpinaTokens.generated.kt') return new RegExp(`\\b${typeName}Tokens\\b`);
  if (base === 'SpinaTokens.generated.ets') return new RegExp(`\\b${typeName}(?:Color|Space|Radius|Shadow|Font|Motion)Tokens\\b`);
  if (base === 'SpinaTokens.generated.xaml') return new RegExp(`(?:SpinaTokens\\.generated\\.xaml|\\b${typeName}(?:Color|Space|Radius|Shadow|FontSize|MotionMs))`);
  if (base === 'spina-tokens.generated.css') return new RegExp(`(?:spina-tokens\\.generated\\.css|--${appPrefix}-(?:space|radius|shadow|font-size|motion|color)-|@${gtkPrefix}_)`);
  if (base === 'spina-adaptive.generated.css') return new RegExp(`(?:spina-adaptive\\.generated\\.css|--${appPrefix}-(?:active-gutter|active-touch-min|active-panes|compact-height|hinge-avoidance)|spina-size-)`);
  if (base === 'Localizable.xcstrings') return /\b(?:String\s*\(\s*localized:|NSLocalizedString\s*\(|LocalizedStringKey\s*\(|LocalizedStringResource\s*\()/;
  if (base === 'strings.xml') return /\b(?:R\.string\.|R\.plurals\.|stringResource\s*\(|pluralStringResource\s*\(|getString\s*\()/;
  if (base === 'color.json') return /\$r\s*\(\s*['"]app\.color\./;
  if (base === 'string.json') return /\$r\s*\(\s*['"]app\.string\./;
  if (base === 'Resources.resw') return /\b(?:ResourceLoader|x:Uid\s*=)/;
  if (base.endsWith('.po')) return /\b(?:gettext|dgettext|ngettext|dngettext|bindtextdomain)\s*\(/;
  if (base === 'i18n.generated.json') return /i18n\.generated\.json/;
  if (base === 'SpinaDefaults.generated.swift' || base === 'SpinaDefaults.generated.kt' || base === 'SpinaDefaults.generated.ets' || base === 'SpinaDefaults.g.cs') return /\bSpinaDefaults\b/;
  if (base === 'spina_defaults.rs') return /\b(?:spina_defaults|DEFAULT_[A-Z0-9_]+)\b/;
  if (base === 'spina-defaults.generated.ts') return /\b(?:SPINA_DEFAULTS|spina-defaults\.generated)\b/;
  if (base === 'SpinaKernelBridge.generated.swift' || base === 'SpinaKernelBridge.generated.kt' || base === 'SpinaKernelBridge.generated.ets' || base === 'SpinaKernelBridge.g.cs') return /\bSpinaKernelBridge\b/;
  if (base === 'SpinaKernelBridge.props') return /SpinaKernelBridge\.props/;
  if (base === 'spina-kernel-bridge.generated.ts') return /\b(?:SPINA_KERNEL_ABI_VERSION|SPINA_KERNEL_SYMBOLS|SpinaKernelClient|spina-kernel-bridge\.generated)\b/;
  if (base === 'SpinaAdaptive.generated.swift' || base === 'SpinaAdaptive.generated.kt' || base === 'SpinaAdaptive.generated.ets' || base === 'SpinaAdaptive.generated.cs') return /\bSpinaAdaptive\b|\bclassifyAdaptive\b/;
  if (base === 'spina_adaptive.rs') return /\b(?:spina_adaptive|classify)\b/;
  if (base === 'spina-adaptive.generated.ts') return /\b(?:classifyAdaptive|SpinaAdaptive|spina-adaptive\.generated)\b/;
  return new RegExp(escapeRe(base));
}

function artifactPlatforms(rel, p) {
  if (rel.startsWith('generated/') || rel.startsWith(`${p.core}/`) || rel.startsWith(`${p.daemon}/`) || rel.startsWith(`${p.core_rt}/`)) {
    return [];
  }
  if (rel.startsWith(`${p.apple}/`)) return { rootKey: 'apple', platforms: ['macos', 'ios'] };
  for (const pl of ['android', 'harmony', 'windows', 'linux', 'web']) {
    if (rel.startsWith(`${p[pl]}/`)) return { rootKey: pl, platforms: [pl] };
  }
  return [];
}

/** Invariant INV_CONTRACT_CONSUMPTION: static runtime reference proof for configured renderers. */
export function checkConsumption(repoRoot, config, { mode = 'dev', inventory = null, lockObj = null } = {}) {
  const configured = ALL_PLATFORMS.filter((pl) => typeof config?.renderers?.[pl]?.consumption_check === 'string');
  if (configured.length === 0) {
    return {
      invariant: 'INV_CONTRACT_CONSUMPTION',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no [renderers.<platform>] consumption_check configured',
      checks: [],
      unprovisioned_checks: [],
      warnings: [],
      errors: [],
    };
  }
  const modeNum = mode === 'release' ? 1 : 0;
  let lock = lockObj;
  if (!lock) {
    const loaded = readJsonSafe(path.join(repoRoot, 'spina.lock'), 'spina.lock', { allowMissing: true });
    if (!loaded.ok) {
      return {
        invariant: 'INV_CONTRACT_CONSUMPTION',
        ok: false,
        verdict: 'FAIL',
        checks: [],
        unprovisioned_checks: [],
        warnings: [],
        errors: [`INV_CONTRACT_CONSUMPTION: ${loaded.error}`],
      };
    }
    lock = loaded.value;
  }
  if (!lock || !isPlainObject(lock.generated)) {
    return {
      invariant: 'INV_CONTRACT_CONSUMPTION',
      ok: false,
      verdict: 'FAIL',
      checks: [],
      unprovisioned_checks: [],
      warnings: [],
      errors: ['INV_CONTRACT_CONSUMPTION: missing or invalid spina.lock generated map'],
    };
  }

  const p = resolvePaths(config);
  const inv = inventory ?? inventoryRepo(repoRoot);
  const genSet = new Set(Object.keys(lock.generated));
  const corpusByRoot = new Map();
  const readErrors = [];

  function getCorpus(rootKey) {
    if (corpusByRoot.has(rootKey)) return corpusByRoot.get(rootKey);
    const prefix = `${p[rootKey]}/`;
    const chunks = [];
    for (const abs of inv.files) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      if (!rel.startsWith(prefix)) continue;
      if (genSet.has(rel) || isManagedOutputPath(rel, config)) continue;
      const subRel = rel.slice(prefix.length);
      if (GENERATED_DIR_RE.test(subRel) || TEST_DIR_RE.test(subRel) || TEST_FILE_RE.test(rel)) continue;
      if (!SCANNABLE_EXT_RE.test(rel)) continue;
      try {
        chunks.push(stripForConsumption(rel, fs.readFileSync(abs, 'utf8')));
      } catch (err) {
        readErrors.push(`INV_CONTRACT_CONSUMPTION: failed reading ${rel}: ${err.message}`);
      }
    }
    const text = chunks.join('\n');
    corpusByRoot.set(rootKey, text);
    return text;
  }

  const configuredSet = new Set(configured);
  const checks = [];
  const warnings = [];
  const errors = [...readErrors];
  const unprovisionedChecks = [];
  const coveredPlatforms = new Set();
  let sawFail = readErrors.length > 0;
  let sawUnprov = false;
  let sawWarn = false;

  for (const rel of Object.keys(lock.generated).sort(cmpCodeUnit)) {
    const target = artifactPlatforms(rel, p);
    if (Array.isArray(target)) continue;
    const active = target.platforms.filter((pl) => configuredSet.has(pl));
    if (active.length === 0) continue;
    const corpus = getCorpus(target.rootKey);
    const rx = consumptionPatternFor(rel, config);
    const globalRx = new RegExp(rx.source, rx.flags.includes('g') ? rx.flags : `${rx.flags}g`);
    let refCount = 0;
    for (const _ of corpus.matchAll(globalRx)) refCount++;

    for (const pl of active) {
      coveredPlatforms.add(pl);
      const policyName = config.renderers[pl].consumption_check;
      const policyNum = POLICY_MAP[policyName];
      const vCode = consumptionVerdict(modeNum, policyNum, refCount);
      const vName = CONSUMPTION_VERDICT_NAMES[vCode];
      checks.push({ platform: pl, artifact: rel, policy: policyName, ref_count: refCount, verdict: vName });
      if (vCode === 1) {
        sawFail = true;
        errors.push(`INV_CONTRACT_CONSUMPTION [${pl}/${policyName}]: "${rel}" has ${refCount} runtime reference(s) (mode=${mode})`);
      } else if (vCode === 2) {
        sawUnprov = true;
        warnings.push(`INV_CONTRACT_CONSUMPTION [${pl}/unprovisioned]: "${rel}" not yet verified for runtime consumption`);
        unprovisionedChecks.push({ axis: 'consumption', row: pl, col: rel, missing_toolchain: 'renderer-consumption-unprovisioned' });
      } else if (vCode === 3) {
        sawWarn = true;
        warnings.push(`INV_CONTRACT_CONSUMPTION [${pl}/warn]: "${rel}" has 0 runtime references (dev warning; release fails closed)`);
      }
    }
  }

  for (const pl of configured) {
    if (coveredPlatforms.has(pl)) continue;
    const policyName = config.renderers[pl].consumption_check;
    const policyNum = POLICY_MAP[policyName];
    const vCode = consumptionVerdict(modeNum, policyNum, 0);
    const vName = CONSUMPTION_VERDICT_NAMES[vCode];
    checks.push({ platform: pl, artifact: null, policy: policyName, ref_count: 0, verdict: vName });
    if (vCode === 1) {
      sawFail = true;
      errors.push(`INV_CONTRACT_CONSUMPTION [${pl}/${policyName}]: no generated artifacts present for configured renderer (mode=${mode})`);
    } else if (vCode === 2) {
      sawUnprov = true;
      warnings.push(`INV_CONTRACT_CONSUMPTION [${pl}/unprovisioned]: renderer consumption check unprovisioned`);
      unprovisionedChecks.push({ axis: 'consumption', row: pl, col: '(no-artifacts)', missing_toolchain: 'renderer-consumption-unprovisioned' });
    } else if (vCode === 3) {
      sawWarn = true;
      warnings.push(`INV_CONTRACT_CONSUMPTION [${pl}/warn]: no generated artifacts present for renderer (dev warning)`);
    }
  }

  const verdict = sawFail ? 'FAIL' : sawUnprov ? 'UNPROVISIONED' : sawWarn ? 'WARN' : 'PASS';
  return {
    invariant: 'INV_CONTRACT_CONSUMPTION',
    ok: !sawFail,
    verdict,
    checks,
    unprovisioned_checks: unprovisionedChecks,
    warnings,
    errors,
  };
}

function globToRegExp(glob) {
  let out = '^';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if ('.+^$()|[]{}\\'.includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  return new RegExp(`${out}$`);
}

function hashContractsAtGitRef(repoRoot, ref, env) {
  let raw;
  try {
    raw = execFileSync('git', ['-C', repoRoot, 'ls-tree', '-r', '-z', ref, '--', 'contracts'], {
      env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return { ok: false, error: `failed listing contracts/ at ${ref}` };
  }
  const rows = [];
  for (const rec of raw.split('\0')) {
    if (!rec) continue;
    const tabIdx = rec.indexOf('\t');
    if (tabIdx === -1) continue;
    const [mode, type, oid] = rec.slice(0, tabIdx).split(/\s+/);
    const rel = rec.slice(tabIdx + 1);
    if (mode === '120000') return { ok: false, error: `symlink rejected in contracts/ at ${ref}: ${rel}` };
    if (type !== 'blob' || rel.toLowerCase().endsWith('.md')) continue;
    let buf;
    try {
      buf = execFileSync('git', ['-C', repoRoot, 'cat-file', 'blob', oid], {
        env, maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch {
      return { ok: false, error: `failed reading contract blob ${rel} at ${ref}` };
    }
    rows.push([rel, crypto.createHash('sha256').update(buf).digest('hex')]);
  }
  rows.sort((a, b) => cmpCodeUnit(a[0], b[0]));
  const bundle = crypto.createHash('sha256');
  for (const [rel, digest] of rows) bundle.update(`${rel}\0${digest}\n`, 'utf8');
  return { ok: true, contractSha256: bundle.digest('hex') };
}

function resolveCommit(repoRoot, ref, label, env) {
  if (typeof ref !== 'string' || ref.trim() === '' || ref.startsWith('-')) {
    return { ok: false, error: `Invalid ${label} ref: ${JSON.stringify(ref)}` };
  }
  try {
    const sha = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--verify', `${ref}^{commit}`], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    return { ok: Boolean(sha), sha, error: sha ? null : `Could not resolve ${label} ref: ${ref}` };
  } catch (err) {
    return { ok: false, error: `Invalid ${label} ref "${ref}": ${(err.stderr || err.message).toString().trim()}` };
  }
}

/** `spina gate diff --base <ref> [--head <ref>] [--mode dev|release]`. */
export function runGateDiff(repoRoot, { base, head = 'HEAD', mode = 'dev', today = null } = {}) {
  const warnings = [];
  const errors = [];
  if (mode !== 'dev' && mode !== 'release') {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, mode, warnings, errors: [`Invalid --mode "${mode}" (expected "dev" or "release")`] };
  }
  const env = cleanGitEnv();
  const baseRes = resolveCommit(repoRoot, base, '--base', env);
  if (!baseRes.ok) return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, mode, warnings, errors: [baseRes.error] };
  const headRes = resolveCommit(repoRoot, head, '--head', env);
  if (!headRes.ok) return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, mode, warnings, errors: [headRes.error] };

  const baseSha = baseRes.sha;
  const headSha = headRes.sha;

  if (mode === 'release') {
    let curHead = null;
    try {
      curHead = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD'], {
        env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
    } catch {}
    if (head === 'HEAD' || (curHead && headSha === curHead)) {
      let dirty = true;
      try {
        dirty = execFileSync('git', ['-C', repoRoot, 'status', '--porcelain'], {
          env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
        }).trim().length > 0;
      } catch {}
      if (dirty) {
        return {
          ok: false,
          verdict: 'FAIL_UNCONTRACTED_UI_DIFF',
          verdict_code: 4,
          base: baseSha,
          head: headSha,
          mode,
          touched_ui_files: [],
          semantic_contract_changed: false,
          semantic_contract_files: [],
          lock_updated: false,
          variance_covers_all: false,
          audit_trailers: [],
          warnings,
          errors: ['spina gate diff --mode release: working tree is dirty (fail closed)'],
        };
      }
    }
  }

  const tomlInfo = isRegularGitBlob(repoRoot, headSha, 'spina.toml', env);
  if (!tomlInfo.exists || !tomlInfo.regular) {
    return {
      ok: false,
      verdict: 'FAIL_UNCONTRACTED_UI_DIFF',
      verdict_code: 4,
      base: baseSha,
      head: headSha,
      mode,
      touched_ui_files: [],
      semantic_contract_changed: false,
      semantic_contract_files: [],
      lock_updated: false,
      variance_covers_all: false,
      audit_trailers: [],
      warnings,
      errors: [`Missing or invalid spina.toml at ${headSha.slice(0, 12)}`],
    };
  }
  let config;
  try {
    const parsedToml = parseToml(readGitBlobText(repoRoot, headSha, 'spina.toml', env));
    const cfgRes = validateAndExpandConfig(parsedToml);
    if (!cfgRes.ok) {
      return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, base: baseSha, head: headSha, mode, touched_ui_files: [], semantic_contract_changed: false, semantic_contract_files: [], lock_updated: false, variance_covers_all: false, audit_trailers: [], warnings, errors: cfgRes.errors };
    }
    config = cfgRes.config;
  } catch (err) {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, base: baseSha, head: headSha, mode, touched_ui_files: [], semantic_contract_changed: false, semantic_contract_files: [], lock_updated: false, variance_covers_all: false, audit_trailers: [], warnings, errors: [`Failed parsing spina.toml at ${headSha.slice(0, 12)}: ${err.message}`] };
  }

  const uiGlobs = Object.values(config.ui_surfaces ?? {}).flat().map(globToRegExp);
  if (uiGlobs.length === 0) {
    const note = 'no [ui_surfaces] declared in spina.toml — diff-aware UI gate skipped';
    return {
      ok: true,
      verdict: 'ALLOW_NO_UI_TOUCHED',
      verdict_code: 0,
      base: baseSha,
      head: headSha,
      mode,
      touched_ui_files: [],
      semantic_contract_changed: false,
      semantic_contract_files: [],
      lock_updated: false,
      variance_covers_all: false,
      audit_trailers: [],
      note,
      warnings: [note],
      errors: [],
    };
  }

  let changedRaw;
  try {
    changedRaw = execFileSync('git', ['-C', repoRoot, 'diff', '--no-renames', '--name-only', '-z', baseSha, headSha], {
      env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, base: baseSha, head: headSha, mode, touched_ui_files: [], semantic_contract_changed: false, semantic_contract_files: [], lock_updated: false, variance_covers_all: false, audit_trailers: [], warnings, errors: [`git diff failed: ${err.message}`] };
  }

  const changedFiles = [...new Set(changedRaw.split('\0').filter(Boolean))].sort(cmpCodeUnit);
  const touchedUiFiles = changedFiles.filter((rel) => !isManagedOutputPath(rel, config) && uiGlobs.some((rx) => rx.test(rel)));
  if (touchedUiFiles.length === 0) {
    const code = contractGateDiffVerdict(0, 0, 0, 0, 0);
    return {
      ok: true,
      verdict: GATE_DIFF_VERDICT_NAMES[code],
      verdict_code: code,
      base: baseSha,
      head: headSha,
      mode,
      touched_ui_files: [],
      semantic_contract_changed: false,
      semantic_contract_files: [],
      lock_updated: false,
      variance_covers_all: false,
      audit_trailers: [],
      warnings,
      errors: [],
    };
  }

  // Exemption 1: semantic JSON contract change + matching spina.lock update.
  const semanticFiles = [];
  for (const rel of changedFiles) {
    if (!rel.startsWith('contracts/') || rel.toLowerCase().endsWith('.md') || !rel.toLowerCase().endsWith('.json')) continue;
    // Waivers in contracts/variances.json are governed by Exemption 2 (INV_VARIANCE_HONESTY), not Exemption 1.
    if (rel === 'contracts/variances.json' || rel.startsWith('contracts/variances/')) continue;
    const baseInfo = isRegularGitBlob(repoRoot, baseSha, rel, env);
    const headInfo = isRegularGitBlob(repoRoot, headSha, rel, env);
    if (baseInfo.exists && !headInfo.exists) {
      semanticFiles.push(rel);
      continue;
    }
    if (!headInfo.regular) continue;
    let headVal;
    try {
      const headRaw = readGitBlobText(repoRoot, headSha, rel, env);
      if (findDuplicateJsonKey(headRaw) !== null) {
        errors.push(`Invalid duplicate key in ${rel} at ${headSha.slice(0, 12)}`);
        continue;
      }
      headVal = JSON.parse(headRaw);
    } catch (err) {
      errors.push(`Invalid JSON in ${rel} at ${headSha.slice(0, 12)}: ${err.message}`);
      continue;
    }
    if (!baseInfo.exists || !baseInfo.regular) {
      semanticFiles.push(rel);
      continue;
    }
    let baseVal;
    try {
      baseVal = JSON.parse(readGitBlobText(repoRoot, baseSha, rel, env));
    } catch {
      semanticFiles.push(rel);
      continue;
    }
    if (canonicalJsonDigest(baseVal) !== canonicalJsonDigest(headVal)) {
      semanticFiles.push(rel);
    }
  }
  const semanticContractChanged = semanticFiles.length > 0 ? 1 : 0;

  let lockUpdated = 0;
  if (changedFiles.includes('spina.lock')) {
    const lockInfo = isRegularGitBlob(repoRoot, headSha, 'spina.lock', env);
    const recomputed = hashContractsAtGitRef(repoRoot, headSha, env);
    if (lockInfo.regular && recomputed.ok) {
      try {
        const lockAtHead = JSON.parse(readGitBlobText(repoRoot, headSha, 'spina.lock', env));
        if (isPlainObject(lockAtHead) && lockAtHead.contract_sha256 === recomputed.contractSha256) {
          lockUpdated = 1;
        }
      } catch {}
    } else if (!recomputed.ok) {
      errors.push(recomputed.error);
    }
  }

  // Exemption 2: valid contracts/variances.json at <head> covering ALL touched UI files.
  const varRes = checkVariances(repoRoot, config, { today, gitRef: headSha });
  const coveredSet = new Set(varRes.covered_files);
  const varianceCoversAll = (varRes.ok && varRes.verdict !== 'NOT_APPLICABLE' && touchedUiFiles.every((f) => coveredSet.has(f))) ? 1 : 0;

  // Exemption 3: explicit audit-logged Spina-Scope commit trailer.
  const auditTrailers = [];
  try {
    const logBody = execFileSync('git', ['-C', repoRoot, 'log', '--format=%B', `${baseSha}..${headSha}`], {
      env, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
    for (const m of logBody.matchAll(TRAILER_RE)) {
      const reason = m[1].trim();
      const alnumCount = (reason.match(/[\p{L}\p{N}]/gu) ?? []).length;
      if (reason.length >= 12 && alnumCount >= 3) {
        auditTrailers.push(reason);
      }
    }
  } catch (err) {
    errors.push(`git log failed reading commit trailers: ${err.message}`);
  }
  const validTrailer = auditTrailers.length > 0 ? 1 : 0;
  if (auditTrailers.length > 0) {
    warnings.push(`AUDIT: UI change(s) allowed via Spina-Scope trailer: ${auditTrailers.join(' | ')}`);
  }

  const code = contractGateDiffVerdict(touchedUiFiles.length, semanticContractChanged, lockUpdated, varianceCoversAll, validTrailer);
  if (!varRes.ok) {
    if (code === 4) errors.push(...varRes.errors);
    else warnings.push(...varRes.errors);
  }
  if (code === 4) {
    errors.push(`FAIL_UNCONTRACTED_UI_DIFF: ${touchedUiFiles.length} UI surface file(s) changed without (1) semantic JSON contract diff + updated spina.lock, (2) full valid contracts/variances.json coverage, or (3) valid Spina-Scope: non-ui-refactor (<reason >= 12 chars>) trailer: ${touchedUiFiles.join(', ')}`);
  }

  return {
    ok: code !== 4 && errors.length === 0,
    verdict: GATE_DIFF_VERDICT_NAMES[code],
    verdict_code: code,
    base: baseSha,
    head: headSha,
    mode,
    touched_ui_files: touchedUiFiles,
    semantic_contract_changed: semanticContractChanged === 1,
    semantic_contract_files: semanticFiles,
    lock_updated: lockUpdated === 1,
    variance_covers_all: varianceCoversAll === 1,
    audit_trailers: auditTrailers,
    warnings,
    errors,
  };
}
