/**
 * Spina Contract Guard — variance honesty (`INV_VARIANCE_HONESTY`),
 * pure Rattle-modeled verdict functions mirroring `verification/targets/spina_contract_guard/` 1:1,
 * and domain-scoped hash classification.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ALL_SURFACES,
  contractsDirRel,
  resolvePaths,
} from '../kernel/constants.mjs';
import {
  assertNoSymlinkEscape,
  classifyContractDomain,
  cmpCodeUnit,
  hashContractsDir,
} from '../kernel/hash.mjs';
import { cleanGitEnv } from '../kernel/lifecycle.mjs';
import { findDuplicateJsonKey, isPlainObject, readJsonSafe } from '../kernel/utils.mjs';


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
  if (fileCat === 7) return 0;
  if (targetDomain === 0) return 1;
  if (targetDomain === 7) return 0;
  if (fileCat === targetDomain) return 1;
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
export const TRAILER_VALUE_RE = /^non-ui-refactor\s*\(([^)\r\n]+)\)$/;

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

export function isRegularGitBlob(repoRoot, ref, rel, env) {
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

export function readGitBlobText(repoRoot, ref, rel, env) {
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
  const dirSegsLower = segs.slice(0, -1).map((s) => s.toLowerCase());
  if (platform === 'macos') {
    if (dirSegsLower.includes('ios')) return false;
    const allowedPrefixes = [`${p.apple}/`, ...(p.apple === 'apple' ? ['macos/'] : [])];
    return allowedPrefixes.some((pf) => filePath.startsWith(pf));
  }
  if (platform === 'ios') {
    if (dirSegsLower.includes('macos')) return false;
    const allowedPrefixes = [`${p.apple}/`, ...(p.apple === 'apple' ? ['ios/'] : [])];
    return allowedPrefixes.some((pf) => filePath.startsWith(pf));
  }
  return filePath.startsWith(`${p[platform] ?? platform}/`);
}

function loadVariancesDoc(repoRoot, gitRef, env, config = null) {
  const rel = `${contractsDirRel(config)}/variances.json`;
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
  const loaded = loadVariancesDoc(repoRoot, gitRef, env, config);
  if (!loaded.ok) {
    return { invariant: 'INV_VARIANCE_HONESTY', ok: false, verdict: 'FAIL', variances: [], covered_files: [], covered_files_by_platform: {}, errors: [`INV_VARIANCE_HONESTY: ${loaded.error}`] };
  }
  if (loaded.missing) {
    return {
      invariant: 'INV_VARIANCE_HONESTY',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no contracts/variances.json present',
      variances: [],
      covered_files: [],
      covered_files_by_platform: {},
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
    return { invariant: 'INV_VARIANCE_HONESTY', ok: false, verdict: 'FAIL', variances: [], covered_files: [], covered_files_by_platform: {}, errors };
  }

  const todayIso = today ?? new Date().toISOString().slice(0, 10);
  const p = resolvePaths(config);
  const seenIds = new Set();
  const validVariances = [];
  const coveredSet = new Set();
  const coveredByPlatform = new Map();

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
        && ALL_SURFACES.includes(entry.platform)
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
      if (!coveredByPlatform.has(entry.platform)) coveredByPlatform.set(entry.platform, new Set());
      const platSet = coveredByPlatform.get(entry.platform);
      for (const f of entry.files) {
        coveredSet.add(f);
        platSet.add(f);
      }
    } else {
      errors.push(`INV_VARIANCE_HONESTY [${VARIANCE_VERDICT_NAMES[code]}] variance ${label}: ${detail.join('; ')}`);
    }
  }

  const coveredFilesByPlatform = Object.fromEntries(
    [...coveredByPlatform.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0])).map(([pl, s]) => [pl, [...s].sort(cmpCodeUnit)]),
  );

  return {
    invariant: 'INV_VARIANCE_HONESTY',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    variances: validVariances,
    covered_files: [...coveredSet].sort(cmpCodeUnit),
    covered_files_by_platform: coveredFilesByPlatform,
    errors,
  };
}
