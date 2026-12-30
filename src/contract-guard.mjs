/**
 * Spina v0.4.0 Contract Guard — variance honesty (`INV_VARIANCE_HONESTY`),
 * diff-aware UI contract gate (`spina gate diff`), static consumption proof
 * (`INV_CONTRACT_CONSUMPTION`), and domain-scoped hash classification.
 * Pure model functions mirror `verification/targets/spina_contract_guard/` 1:1.
 * Zero runtime dependencies in shipped apps; bundles pure-JS TypeScript 5.9.3
 * parser (Apache-2.0) for static AST consumption checks.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ALL_PLATFORMS,
  ALL_SURFACES,
  DEFAULT_ADAPTIVE_CONTRACT_PATH,
  contractsDirRel,
  isManagedOutputPath,
  isUnderContractsDir,
  lockFileRel,
  resolvePaths,
} from './constants.mjs';
import { parseToml } from './toml.mjs';
import { I18N_HELPER_RE, validateAndExpandConfig } from './config.mjs';
import {
  assertNoSymlinkEscape,
  classifyContractDomain,
  cmpCodeUnit,
  hashContractsDir,
  inventoryRepo,
  isContractPathIncluded,
} from './hash.mjs';
import { langForPath, maskStrings, stripComments } from './lexer.mjs';
import { extractJsAstFacts, isDeclarationFile, isJsAstPath } from './js-ast.mjs';
import { canonicalJsonDigest, cleanGitEnv } from './lifecycle.mjs';
import { goIdentForLocale } from './gen-i18n.mjs';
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
const POLICY_MAP = Object.freeze({ unprovisioned: 0, warn: 1, enforce: 2 });
const GENERATED_DIR_RE = /(?:^|\/)[Gg]enerated\//;
const TEST_DIR_RE = /(?:^|\/)(?:tests?|__tests__|androidTest|cypress|e2e|integrationTest|uiTest|ohosTest)\//i;
const TEST_FILE_RE = /(?:\.(?:test|spec|cy|e2e)\.[cm]?[jt]sx?|(?:Tests?|Test)\.(?:swift|kt|java|cs|ets)|_test\.(?:go|rs))$/;
const SCANNABLE_EXT_RE = /\.(?:swift|m|mm|h|hpp|c|cpp|cc|kt|java|xml|gradle|kts|ets|ts|mts|cts|tsx|js|jsx|mjs|cjs|css|html|json|json5|cs|xaml|csproj|props|rs|go|toml|po|resw)$/;
const CODE_LANG_EXT_RE = /\.(?:swift|m|mm|h|hpp|c|cpp|cc|kt|kts|java|gradle|ets|ts|mts|cts|tsx|js|jsx|mjs|cjs|cs|rs|go)$/;
const APPLE_CODE_EXT_RE = /\.(?:swift|m|mm|h|hpp)$/;
const XML_EXT_RE = /\.(?:xml|xaml|html|csproj|props|resw)$/;
const TRAILER_VALUE_RE = /^non-ui-refactor\s*\(([^)\r\n]+)\)$/;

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

function stripTomlComments(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    if (src.startsWith('"""', i)) {
      const end = src.indexOf('"""', i + 3);
      const stop = end === -1 ? n : end + 3;
      out += src.slice(i, stop);
      i = stop;
      continue;
    }
    if (src.startsWith("'''", i)) {
      const end = src.indexOf("'''", i + 3);
      const stop = end === -1 ? n : end + 3;
      out += src.slice(i, stop);
      i = stop;
      continue;
    }
    const ch = src[i];
    if (ch === '"') {
      out += src[i++];
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) { out += src[i] + src[i + 1]; i += 2; continue; }
        const c = src[i++];
        out += c;
        if (c === '"') break;
      }
      continue;
    }
    if (ch === "'") {
      out += src[i++];
      while (i < n) {
        const c = src[i++];
        out += c;
        if (c === "'" || c === '\n') break;
      }
      continue;
    }
    if (ch === '#') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    out += src[i++];
  }
  return out;
}

function stripPoComments(src) {
  return src.split(/\r?\n/).map((line) => (/^\s*#/.test(line) ? '' : line)).join('\n');
}

function langForConsumption(rel) {
  if (rel.endsWith('.kts')) return 'kotlin';
  if (rel.endsWith('.gradle') || rel.endsWith('.json5')) return 'c';
  return langForPath(rel);
}

function maskCssStrings(src, { keepImportUrls = true } = {}) {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === '"' || ch === "'") {
      const q = ch;
      const start = i;
      const before = src.slice(Math.max(0, start - 32), start);
      const keep = keepImportUrls && (/@import\s+$/i.test(before) || /(?:@import\s+)?url\s*\(\s*$/i.test(before));
      let j = i + 1;
      while (j < n) {
        if (src[j] === '\\' && j + 1 < n) { j += 2; continue; }
        if (src[j++] === q) break;
      }
      out += keep ? src.slice(start, j) : `${q}${q}`;
      i = j;
      continue;
    }
    out += src[i++];
  }
  return out;
}

function stripForConsumption(rel, raw) {
  if (CODE_LANG_EXT_RE.test(rel)) {
    const lang = langForConsumption(rel);
    const stripped = stripComments(raw, { lang });
    return { stripped, codeOnly: maskStrings(stripped, { lang }), lang };
  }
  if (rel.endsWith('.json5')) {
    return { stripped: stripComments(raw, { lang: 'c' }), codeOnly: '', lang: 'c' };
  }
  if (rel.endsWith('.toml')) {
    return { stripped: stripTomlComments(raw), codeOnly: '', lang: 'toml' };
  }
  if (rel.endsWith('.po')) {
    return { stripped: stripPoComments(raw), codeOnly: '', lang: 'po' };
  }
  if (rel.endsWith('.css')) {
    const rawCss = stripCssComments(raw);
    return { stripped: maskCssStrings(rawCss, { keepImportUrls: true }), codeOnly: maskCssStrings(rawCss, { keepImportUrls: false }), lang: 'css' };
  }
  if (XML_EXT_RE.test(rel)) {
    return { stripped: raw.replace(/<!--[\s\S]*?-->/g, ' '), codeOnly: '', lang: 'xml' };
  }
  return { stripped: raw, codeOnly: '', lang: 'data' };
}

function evalAppleCondExpr(expr, targetPlatform) {
  const tokens = [];
  let i = 0;
  while (i < expr.length) {
    if (/\s/.test(expr[i])) { i++; continue; }
    if (expr.startsWith('&&', i)) { tokens.push('&&'); i += 2; continue; }
    if (expr.startsWith('||', i)) { tokens.push('||'); i += 2; continue; }
    if ('()!'.includes(expr[i])) { tokens.push(expr[i++]); continue; }
    const m = /^[A-Za-z_][A-Za-z0-9_]*(?:\s*\(\s*[A-Za-z0-9_]+\s*\))?/.exec(expr.slice(i));
    if (m) { tokens.push(m[0].replace(/\s+/g, '')); i += m[0].length; continue; }
    return null;
  }
  let pos = 0;
  const evalAtom = (tok) => {
    const osM = /^os\(([A-Za-z0-9_]+)\)$/.exec(tok);
    if (osM) {
      const name = osM[1];
      if (name === 'macOS' || name === 'OSX') return targetPlatform === 'macos';
      if (name === 'iOS') return targetPlatform === 'ios';
      if (['tvOS', 'watchOS', 'visionOS', 'Linux', 'Windows', 'Android'].includes(name)) return false;
      return null;
    }
    if (tok === 'TARGET_OS_OSX') return targetPlatform === 'macos';
    if (tok === 'TARGET_OS_IOS' || tok === 'TARGET_OS_IPHONE') return targetPlatform === 'ios';
    if (['TARGET_OS_TV', 'TARGET_OS_WATCH', 'TARGET_OS_VISION'].includes(tok)) return false;
    return null;
  };
  const parsePrimary = () => {
    const t = tokens[pos++];
    if (t === '(') {
      const v = parseOr();
      if (tokens[pos] === ')') pos++;
      return v;
    }
    if (t === '!') {
      const v = parsePrimary();
      return v === null ? null : !v;
    }
    if (!t) return null;
    return evalAtom(t);
  };
  const parseAnd = () => {
    let left = parsePrimary();
    while (tokens[pos] === '&&') {
      pos++;
      const right = parsePrimary();
      if (left === false || right === false) left = false;
      else if (left === true && right === true) left = true;
      else left = null;
    }
    return left;
  };
  const parseOr = () => {
    let left = parseAnd();
    while (tokens[pos] === '||') {
      pos++;
      const right = parseAnd();
      if (left === true || right === true) left = true;
      else if (left === false && right === false) left = false;
      else left = null;
    }
    return left;
  };
  const res = parseOr();
  return pos === tokens.length ? res : null;
}

function filterApplePlatformDirectives(src, targetPlatform) {
  const lines = src.split('\n');
  const stack = [];
  const isParentActive = () => stack.every((f) => f.branchActive);
  const out = [];
  for (const line of lines) {
    const trimmed = line.trim();
    const ifM = /^#(if|ifdef|ifndef)\s+(.+)$/.exec(trimmed);
    if (ifM) {
      const kw = ifM[1];
      const rawExpr = ifM[2].trim();
      const parentOn = isParentActive();
      const cond = kw === 'ifdef'
        ? evalAppleCondExpr(rawExpr, targetPlatform)
        : kw === 'ifndef'
          ? (() => { const v = evalAppleCondExpr(rawExpr, targetPlatform); return v === null ? null : !v; })()
          : evalAppleCondExpr(rawExpr, targetPlatform);
      const branchActive = parentOn && cond !== false;
      stack.push({ parentOn, anyTaken: cond === true, indeterminate: cond === null, branchActive });
      continue;
    }
    const elifM = /^#(?:elseif|elif)\s+(.+)$/.exec(trimmed);
    if (elifM && stack.length > 0) {
      const top = stack[stack.length - 1];
      const cond = evalAppleCondExpr(elifM[1].trim(), targetPlatform);
      if (top.anyTaken) {
        top.branchActive = false;
      } else {
        top.branchActive = top.parentOn && cond !== false;
        if (cond === true) top.anyTaken = true;
        else if (cond === null) top.indeterminate = true;
      }
      continue;
    }
    if (/^#else\b/.test(trimmed) && stack.length > 0) {
      const top = stack[stack.length - 1];
      top.branchActive = top.parentOn && !top.anyTaken;
      continue;
    }
    if (/^#endif\b/.test(trimmed) && stack.length > 0) {
      stack.pop();
      continue;
    }
    if (isParentActive()) out.push(line);
  }
  return out.join('\n');
}

function unescapeLiteral(raw) {
  return raw.replace(/\\(['"\\nrt])/g, (_, c) => ({ n: '\n', r: '\r', t: '\t' })[c] ?? c);
}

/**
 * Scan comment-stripped source at code level (skipping inert string & template literals)
 * and collect `{ before, stmtBefore, value, after }` for quoted string literals in code expressions.
 */
function scanCodeStringLiterals(src, lang) {
  const hits = [];
  let i = 0;
  let stmtStart = 0;
  let braceDepth = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === ';' || ((ch === '{' || ch === '}') && lang !== 'swift')) {
      if (ch === '{') {
        const prevStmt = src.slice(stmtStart, i).trimStart();
        braceDepth++;
        if (!/^(?:import|export)\b/.test(prevStmt)) stmtStart = i + 1;
      } else if (ch === '}') {
        if (braceDepth > 0) braceDepth--;
        if (!/^\s*from\b/.test(src.slice(i + 1, i + 24))) stmtStart = i + 1;
      } else {
        stmtStart = i + 1;
      }
      i++;
      continue;
    }
    if (ch === '\n' && braceDepth === 0) {
      // Advance statement boundary unless line ends mid-import/export or next line begins with `from`.
      const tail = src.slice(stmtStart, i).trim();
      const nextLineStartsFrom = /^\s*from\b/.test(src.slice(i + 1, i + 24));
      if (tail && !nextLineStartsFrom && !/\b(?:import|export|from)\s*$/.test(tail) && !/[{,]$/.test(tail)) {
        stmtStart = i + 1;
      }
      i++;
      continue;
    }
    if (ch === '`') {
      i++;
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) { i += 2; continue; }
        if (src[i] === '`') { i++; break; }
        i++;
      }
      continue;
    }
    if (lang === 'swift' && ch === '#') {
      let j = i;
      while (j < n && src[j] === '#') j++;
      if (src[j] === '"') {
        const isMulti = src.startsWith('"""', j) && (src[j + 3] === '\n' || src[j + 3] === '\r');
        const close = '"'.repeat(isMulti ? 3 : 1) + '#'.repeat(j - i);
        const end = src.indexOf(close, j + (isMulti ? 3 : 1));
        i = end === -1 ? n : end + close.length;
        continue;
      }
    }
    if (ch === '"' || ch === "'") {
      if (lang === 'rust' && ch === "'" && i + 2 < n && src[i + 2] !== "'" && src[i + 1] !== '\\') {
        i++;
        continue;
      }
      const q = ch;
      const start = i;
      i++;
      let raw = '';
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) { raw += src[i] + src[i + 1]; i += 2; continue; }
        if (src[i] === q) { i++; break; }
        if (src[i] === '\n') break;
        raw += src[i++];
      }
      const before = src.slice(Math.max(0, start - 256), start);
      const stmtBefore = src.slice(stmtStart, start);
      const after = src.slice(i, Math.min(n, i + 32));
      hits.push({ before, stmtBefore, value: unescapeLiteral(raw), after, quote: q });
      continue;
    }
    i++;
  }
  return hits;
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function countRegex(text, rx) {
  const globalRx = new RegExp(rx.source, rx.flags.includes('g') ? rx.flags : `${rx.flags}g`);
  let count = 0;
  for (const _ of text.matchAll(globalRx)) count++;
  return count;
}

function extractArtifactKeys(repoRoot, rel, readErrors) {
  const base = path.posix.basename(rel);
  const abs = path.join(repoRoot, rel);
  try {
    if (base === 'strings.xml') {
      const xml = fs.readFileSync(abs, 'utf8');
      return {
        strings: [...new Set([...xml.matchAll(/<string\b[^>]*\bname="([^"]+)"/g)].map((m) => m[1]))],
        plurals: [...new Set([...xml.matchAll(/<plurals\b[^>]*\bname="([^"]+)"/g)].map((m) => m[1]))],
      };
    }
    if (base === 'Localizable.xcstrings') {
      const doc = JSON.parse(fs.readFileSync(abs, 'utf8'));
      return { keys: isPlainObject(doc?.strings) ? Object.keys(doc.strings) : [] };
    }
    if (base === 'color.json') {
      const doc = JSON.parse(fs.readFileSync(abs, 'utf8'));
      return { keys: Array.isArray(doc?.color) ? doc.color.map((c) => c?.name).filter((x) => typeof x === 'string') : [] };
    }
    if (base === 'string.json') {
      const doc = JSON.parse(fs.readFileSync(abs, 'utf8'));
      return { keys: Array.isArray(doc?.string) ? doc.string.map((s) => s?.name).filter((x) => typeof x === 'string') : [] };
    }
    if (base === 'Resources.resw') {
      const xml = fs.readFileSync(abs, 'utf8');
      return { keys: [...new Set([...xml.matchAll(/<data\b[^>]*\bname="([^"]+)"/g)].map((m) => m[1]))] };
    }
  } catch (err) {
    readErrors.push(`INV_CONTRACT_CONSUMPTION: failed reading generated artifact ${rel}: ${err.message}`);
    return { keys: [], strings: [], plurals: [] };
  }
  return null;
}

const SPINA_DEFAULTS_RT = new Set(['SPINA_DEFAULTS']);
const SPINA_HARMONY_DEFAULTS_RT = new Set(['SpinaDefaults']);
const SPINA_HARMONY_ADAPTIVE_RT = new Set(['SpinaAdaptive', 'classifyAdaptive']);
const SPINA_HARMONY_BRIDGE_RT = new Set(['SPINA_KERNEL_ABI_VERSION', 'SPINA_KERNEL_SYMBOLS', 'SpinaKernelBridge']);
const SPINA_WEB_BRIDGE_RT = new Set(['SPINA_KERNEL_ABI_VERSION', 'SPINA_KERNEL_SYMBOLS']);
const SPINA_ADAPTIVE_RT = new Set(['SPINA_ADAPTIVE_BREAKPOINTS_PX', 'SPINA_COMPACT_HEIGHT_MAX_PX', 'tierSpecFor', 'classifyAdaptive', 'SpinaAdaptive']);

function countAstModuleImports(ast, targetRe, { runtimeExports = null } = {}) {
  if (!ast) return 0;
  let count = 0;
  for (const imp of ast.runtimeImports) {
    if (!targetRe.test(imp.specifier)) continue;
    if (imp.importedNames === null) { count++; continue; }
    if (imp.importedNames.length === 0) {
      if (!ast.isTs || runtimeExports === null) count++;
      continue;
    }
    if (!runtimeExports || imp.importedNames.some((nm) => runtimeExports.has(nm))) count++;
  }
  return count;
}

function countAstIdentifiers(ast, names) {
  if (!ast) return 0;
  let total = 0;
  for (const nm of names) total += ast.runtimeIdentifiers.get(nm) ?? 0;
  return total;
}

function tokenizeGoEmbedArgs(argText) {
  const tokens = [];
  let i = 0;
  const n = argText.length;
  while (i < n) {
    while (i < n && (argText[i] === ' ' || argText[i] === '\t')) i++;
    if (i >= n) break;
    if (argText[i] === '"') {
      let j = i + 1;
      let val = '';
      while (j < n && argText[j] !== '"') {
        if (argText[j] === '\\' && j + 1 < n) { val += argText[j + 1]; j += 2; continue; }
        val += argText[j++];
      }
      if (val) tokens.push(val);
      i = j < n ? j + 1 : n;
    } else if (argText[i] === '`') {
      const end = argText.indexOf('`', i + 1);
      const val = end === -1 ? argText.slice(i + 1) : argText.slice(i + 1, end);
      if (val) tokens.push(val);
      i = end === -1 ? n : end + 1;
    } else {
      let j = i;
      while (j < n && argText[j] !== ' ' && argText[j] !== '\t') j++;
      tokens.push(argText.slice(i, j));
      i = j;
    }
  }
  return tokens;
}

function extractGoEmbeds(raw) {
  const patterns = [];
  let i = 0;
  const n = raw.length;
  let atLineStart = true;
  while (i < n) {
    const c = raw[i];
    const next = raw[i + 1];
    if (c === '\n') { atLineStart = true; i++; continue; }
    if (c === ' ' || c === '\t' || c === '\r') { i++; continue; }
    if (c === '/' && next === '*') {
      i += 2;
      while (i < n && !(raw[i] === '*' && raw[i + 1] === '/')) i++;
      i = Math.min(n, i + 2);
      atLineStart = false;
      continue;
    }
    if (c === '/' && next === '/') {
      const lineEnd = raw.indexOf('\n', i);
      const end = lineEnd === -1 ? n : lineEnd;
      if (atLineStart && /^\/\/go:embed[ \t]+/.test(raw.slice(i, end))) {
        const rest = raw.slice(i + '//go:embed'.length, end).replace(/\r$/, '');
        patterns.push(...tokenizeGoEmbedArgs(rest));
      }
      i = end;
      continue;
    }
    atLineStart = false;
    if (c === '"') {
      i++;
      while (i < n && raw[i] !== '"') { if (raw[i] === '\\' && i + 1 < n) i += 2; else i++; }
      i++;
      continue;
    }
    if (c === '`') {
      const end = raw.indexOf('`', i + 1);
      i = end === -1 ? n : end + 1;
      continue;
    }
    if (c === '\'') {
      i++;
      while (i < n && raw[i] !== '\'') { if (raw[i] === '\\' && i + 1 < n) i += 2; else i++; }
      i++;
      continue;
    }
    i++;
  }
  return patterns;
}

function extractGoImportEntries(stripped) {
  const entries = [];
  // Restrict to Go's import header (before the first top-level non-import decl)
  // so string literals inside const/var/func bodies can never mimic imports.
  const declRe = /(?:^|[;\n])[ \t]*(?:import|const|var|type|func)\b/g;
  let headerEnd = stripped.length;
  for (const m of stripped.matchAll(declRe)) {
    const kw = m[0].trimStart().replace(/^;[ \t]*/, '');
    if (!kw.startsWith('import')) { headerEnd = m.index; break; }
  }
  const header = stripped.slice(0, headerEnd);
  for (const bm of header.matchAll(/\bimport\s*\(([\s\S]*?)\)/g)) {
    for (const em of bm[1].matchAll(/(?:^|[;\n])\s*(?:([A-Za-z_][A-Za-z0-9_]*|\.)\s+)?["`]([^"`\n]+)["`]/g)) {
      const impPath = em[2];
      const alias = em[1] ?? path.posix.basename(impPath);
      if (alias !== '_') entries.push({ alias, path: impPath });
    }
  }
  for (const sm of header.matchAll(/\bimport\s+(?:([A-Za-z_][A-Za-z0-9_]*|\.)\s+)?["`]([^"`\n]+)["`]/g)) {
    const impPath = sm[2];
    const alias = sm[1] ?? path.posix.basename(impPath);
    if (alias !== '_') entries.push({ alias, path: impPath });
  }
  return entries;
}

function filterOwnGoGeneratedImports(goImports, config, ownKey) {
  const dirs = Object.entries(resolvePaths(config)).map(([key, val]) => {
    const clean = String(val).replace(/\/+$/, '');
    return { key, dir: `${clean}/generated`, base: path.posix.basename(clean) };
  });
  const otherBases = new Set(dirs.filter((d) => d.key !== ownKey).map((d) => d.base));
  return goImports.filter(({ path: impPath }) => {
    let bestKey = null;
    let bestLen = -1;
    let tied = false;
    for (const d of dirs) {
      if (impPath === d.dir || impPath.endsWith(`/${d.dir}`)) {
        if (d.dir.length > bestLen) {
          bestKey = d.key;
          bestLen = d.dir.length;
          tied = false;
        } else if (d.dir.length === bestLen && d.key !== bestKey) {
          tied = true;
        }
      }
    }
    if (bestKey !== null) return !tied && bestKey === ownKey;
    if (!/(?:^|\/)generated$/.test(impPath)) return false;
    const parts = impPath.split('/');
    const parent = parts.length >= 2 ? parts[parts.length - 2] : '';
    return !otherBases.has(parent);
  });
}

function countGoPkgRefs(goImports, codeOnly, pkgPathRe, memberRe) {
  if (!codeOnly || !goImports?.length) return 0;
  let total = 0;
  for (const { alias, path: impPath } of goImports) {
    if (!pkgPathRe.test(impPath)) continue;
    if (alias === '.') {
      for (const m of codeOnly.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
        if (codeOnly.slice(0, m.index).trimEnd().endsWith('.')) continue;
        if (memberRe.test(m[1])) total++;
      }
    } else {
      const rx = new RegExp(`\\b${escapeRe(alias)}\\.([A-Za-z_][A-Za-z0-9_]*)\\b`, 'g');
      for (const m of codeOnly.matchAll(rx)) {
        if (memberRe.test(m[1])) total++;
      }
    }
  }
  return total;
}

function goEmbedMatchesArtifact(fileRel, pat, relArtifact) {
  if (!pat || pat.startsWith('/')) return false;
  if (pat.split('/').includes('..')) return false;
  const fileDir = path.posix.dirname(fileRel);
  const artDir = path.posix.dirname(relArtifact);
  const resolved = path.posix.normalize(path.posix.join(fileDir, pat)).replace(/\/+$/, '');
  if (resolved === relArtifact) return true;
  const resDir = path.posix.dirname(resolved);
  const resBase = path.posix.basename(resolved);
  if (resDir === artDir && resBase === `*${path.posix.extname(relArtifact)}`) return true;
  if (relArtifact.endsWith('.po') && resolved === artDir) return true;
  return false;
}

function countGoCssRefs(fileRel, goEmbeds, lits, relArtifact, cssBase) {
  const tailRe = new RegExp(`(?:^|\\/)${escapeRe(cssBase)}$`);
  const embedHits = (goEmbeds ?? []).filter((pat) => goEmbedMatchesArtifact(fileRel, pat, relArtifact)).length;
  const litHits = lits.filter((h) => (
    tailRe.test(h.value)
    && /(?:ReadFile|Open|OpenFile|LoadFromPath|LoadFromFile|LoadFromResource|LoadFromData|Join|Load\w*|Read\w*)\s*\([^)\n]*$/i.test(h.before)
  )).length;
  return embedHits + litHits;
}

function buildI18nHelperRegex(helpers) {
  if (!Array.isArray(helpers) || helpers.length === 0) return null;
  const alts = [];
  for (const h of helpers) {
    if (typeof h !== 'string' || !I18N_HELPER_RE.test(h)) continue;
    alts.push(h.split('.').map(escapeRe).join('\\s*\\.\\s*'));
  }
  if (alts.length === 0) return null;
  return new RegExp(`(?:^|[^A-Za-z0-9_$])(?:${alts.join('|')})\\s*\\(\\s*$`);
}

function extractCsharpNamespaces(codeOnly) {
  const ns = [];
  for (const m of codeOnly.matchAll(/(?:^|[\s;{}])namespace\s+([A-Za-z_][A-Za-z0-9_.]*)\s*[;{]/g)) {
    ns.push(m[1]);
  }
  return ns;
}

function collectOwnLocalizedNamespaces(records) {
  const own = new Set();
  for (const rec of records) {
    if (!rec.rel.endsWith('.cs')) continue;
    const typeRe = /\b(?:class|struct|interface|record)\s+LocalizedStrings\b/g;
    for (const tm of rec.codeOnly.matchAll(typeRe)) {
      const before = rec.codeOnly.slice(0, tm.index);
      const nsMatches = [...before.matchAll(/(?:^|[\s;{}])namespace\s+([A-Za-z_][A-Za-z0-9_.]*)\s*[;{]/g)];
      const declaredNs = nsMatches.length > 0 ? nsMatches[nsMatches.length - 1][1] : '';
      if (declaredNs !== 'Spina.Generated') own.add(declaredNs);
    }
  }
  return own;
}

function isLocalizedStringsShadowed(codeOnly, ownLocalizedNamespaces, hasUsingSpinaGen) {
  if (/\b(?:class|struct|interface|record)\s+LocalizedStrings\b/.test(codeOnly)) return true;
  if (!ownLocalizedNamespaces || ownLocalizedNamespaces.size === 0) return false;
  if (ownLocalizedNamespaces.has('') && !hasUsingSpinaGen) return true;
  const fileNsList = extractCsharpNamespaces(codeOnly);
  const fileUsings = new Set([...codeOnly.matchAll(/\b(?:global\s+)?using\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;/g)].map((m) => m[1]));
  for (const ns of ownLocalizedNamespaces) {
    if (!ns) continue;
    if (fileUsings.has(ns)) return true;
    if (fileNsList.some((fn) => fn === ns || fn.startsWith(`${ns}.`))) return true;
  }
  return false;
}

function countArtifactRefsInFile(fileRec, relArtifact, artKeys, config, platform = null, { ownLocalizedNamespaces = null } = {}) {
  const { rel, stripped, codeOnly, lang, lits, ast = null, goEmbeds = [], goImports = [] } = fileRec;
  const base = path.posix.basename(relArtifact);
  const typeName = escapeRe(safeTypeName(config.app_name));
  const appPrefix = escapeRe(safeAppPrefix(config.app_name));
  const gtkPrefix = escapeRe(safeAppPrefix(config.app_name).replace(/-/g, '_'));
  const isCss = rel.endsWith('.css');
  const isHtml = rel.endsWith('.html');
  const isXml = XML_EXT_RE.test(rel);

  if (base === 'SpinaTokens.generated.swift' || base === 'SpinaTokens.generated.kt') {
    return codeOnly ? countRegex(codeOnly, new RegExp(`\\b${typeName}Tokens\\b`)) : 0;
  }
  if (base === 'SpinaTokens.generated.ets') {
    if (!ast) return 0;
    const rawType = safeTypeName(config.app_name);
    const tokenExports = [
      ...['Color', 'Space', 'Radius', 'Shadow', 'Font', 'Motion', 'Layout', 'DensityCompact', 'DensityBalanced', 'DensityComfortable'].map((s) => `${rawType}${s}Tokens`),
      `${rawType}DensityTier`,
    ];
    return countAstIdentifiers(ast, tokenExports)
      + countAstModuleImports(ast, /(?:^|\/)SpinaTokens\.generated(?:\.[cm]?[jt]s|\.ets)?$/, { runtimeExports: new Set(tokenExports) });
  }
  if (base === 'SpinaTokens.generated.xaml') {
    if (isXml) {
      return countRegex(stripped, /Source\s*=\s*["'][^"']*SpinaTokens\.generated\.xaml["']/)
        + countRegex(stripped, new RegExp(`\\{(?:StaticResource|ThemeResource)\\s+${typeName}(?:Color|Space|Radius|Shadow|FontSize|MotionMs)[A-Za-z0-9_]*\\}`));
    }
    return codeOnly ? countRegex(codeOnly, new RegExp(`\\b${typeName}(?:Color|Space|Radius|Shadow|FontSize|MotionMs)[A-Za-z0-9_]*\\b`)) : 0;
  }
  if (base === 'spina-tokens.generated.css') {
    if (isHtml) return countRegex(stripped, /<link\b[^>]*\bhref\s*=\s*["'][^"']*spina-tokens\.generated\.css["']/i);
    if (isCss) {
      return countRegex(stripped, /@import\s+(?:url\s*\(\s*)?["']?[^"')]*spina-tokens\.generated\.css["']?/i)
        + countRegex(stripped, /url\s*\(\s*["']?[^"')]*spina-tokens\.generated\.css["']?/i)
        + countRegex(codeOnly, new RegExp(`var\\s*\\(\\s*--${appPrefix}-(?:space|radius|shadow|font-size|motion|color)-`))
        + countRegex(codeOnly, new RegExp(`@${gtkPrefix}_[a-z0-9_]+`));
    }
    if (ast) return countAstModuleImports(ast, /(?:^|\/)spina-tokens\.generated\.css$/);
    if (rel.endsWith('.rs')) return lits.filter((h) => /include_str!\s*\(\s*$/.test(h.before) && /(?:^|\/)spina-tokens\.generated\.css$/.test(h.value)).length;
    if (rel.endsWith('.go')) return countGoCssRefs(rel, goEmbeds, lits, relArtifact, 'spina-tokens.generated.css');
    return 0;
  }
  if (base === 'spina-adaptive.generated.css') {
    if (isHtml) return countRegex(stripped, /<link\b[^>]*\bhref\s*=\s*["'][^"']*spina-adaptive\.generated\.css["']/i);
    if (isCss) {
      return countRegex(stripped, /@import\s+(?:url\s*\(\s*)?["']?[^"')]*spina-adaptive\.generated\.css["']?/i)
        + countRegex(stripped, /url\s*\(\s*["']?[^"')]*spina-adaptive\.generated\.css["']?/i)
        + countRegex(codeOnly, new RegExp(`var\\s*\\(\\s*--${appPrefix}-(?:active-gutter|active-touch-min|active-panes|compact-height|hinge-avoidance)`))
        + countRegex(codeOnly, /\.spina-size-(?:cover|compact|medium-fold|expanded|wide)\b/);
    }
    if (ast) return countAstModuleImports(ast, /(?:^|\/)spina-adaptive\.generated\.css$/);
    if (rel.endsWith('.rs')) return lits.filter((h) => /include_str!\s*\(\s*$/.test(h.before) && /(?:^|\/)spina-adaptive\.generated\.css$/.test(h.value)).length;
    if (rel.endsWith('.go')) return countGoCssRefs(rel, goEmbeds, lits, relArtifact, 'spina-adaptive.generated.css');
    return 0;
  }
  if (base === 'Localizable.xcstrings') {
    if (!APPLE_CODE_EXT_RE.test(rel) || !artKeys?.keys?.length) return 0;
    const keySet = new Set(artKeys.keys);
    const appleHelpers = platform
      ? (config?.renderers?.[platform]?.i18n_helpers ?? [])
      : [
          ...(config?.renderers?.macos?.i18n_helpers ?? []),
          ...(config?.renderers?.ios?.i18n_helpers ?? []),
        ];
    const helperRx = buildI18nHelperRegex(appleHelpers);
    return lits.filter((h) => (
      (
        /(?:^|[^A-Za-z0-9_$])(?:String\s*\(\s*localized:\s*|NSLocalizedString\s*\(\s*@?|LocalizedStringKey\s*\(\s*|LocalizedStringResource\s*\(\s*|localizedString\s*\(\s*forKey:\s*)$/.test(h.before)
        || (helperRx !== null && helperRx.test(h.before))
      )
      && /^\s*[,)]/.test(h.after)
      && keySet.has(h.value)
    )).length;
  }
  if (base === 'strings.xml') {
    const sKeys = artKeys?.strings ?? [];
    const pKeys = artKeys?.plurals ?? [];
    if (sKeys.length === 0 && pKeys.length === 0) return 0;
    let total = 0;
    if (isXml) {
      if (sKeys.length > 0) total += countRegex(stripped, new RegExp(`@string/(?:${sKeys.map(escapeRe).join('|')})(?![A-Za-z0-9_])`));
      if (pKeys.length > 0) total += countRegex(stripped, new RegExp(`@plurals/(?:${pKeys.map(escapeRe).join('|')})(?![A-Za-z0-9_])`));
      return total;
    }
    if (codeOnly && (rel.endsWith('.kt') || rel.endsWith('.java') || rel.endsWith('.kts') || rel.endsWith('.gradle'))) {
      if (sKeys.length > 0) total += countRegex(codeOnly, new RegExp(`\\bR\\.string\\.(?:${sKeys.map(escapeRe).join('|')})\\b`));
      if (pKeys.length > 0) total += countRegex(codeOnly, new RegExp(`\\bR\\.plurals\\.(?:${pKeys.map(escapeRe).join('|')})\\b`));
    }
    return total;
  }
  if (base === 'color.json' || base === 'string.json') {
    if (!artKeys?.keys?.length || !ast) return 0;
    const prefix = base === 'color.json' ? 'app.color.' : 'app.string.';
    const keySet = new Set(artKeys.keys);
    return ast.dollarRCalls.filter((v) => v.startsWith(prefix) && keySet.has(v.slice(prefix.length))).length;
  }
  if (base === 'Resources.resw') {
    if (!artKeys?.keys?.length) return 0;
    const keySet = new Set(artKeys.keys);
    if (rel.endsWith('.xaml')) {
      let c = 0;
      for (const m of stripped.matchAll(/\bx:Uid\s*=\s*["']([^"']+)["']/g)) {
        if (keySet.has(m[1])) c++;
      }
      return c;
    }
    if (rel.endsWith('.cs')) {
      const configuredHelpers = config?.renderers?.[platform ?? 'windows']?.i18n_helpers ?? [];
      const hasUsingSpinaGen = /\b(?:using\s+Spina\.Generated\s*;|namespace\s+Spina\.Generated\b)/.test(codeOnly);
      const declaresOwn = isLocalizedStringsShadowed(codeOnly, ownLocalizedNamespaces, hasUsingSpinaGen);
      const winHelpers = config?.i18n?.win_helper === true
        ? (hasUsingSpinaGen && !declaresOwn
            ? [...configuredHelpers, 'Spina.Generated.LocalizedStrings.Get', 'Spina.Generated.LocalizedStrings.Format', 'LocalizedStrings.Get', 'LocalizedStrings.Format']
            : [...configuredHelpers, 'Spina.Generated.LocalizedStrings.Get', 'Spina.Generated.LocalizedStrings.Format'])
        : configuredHelpers;
      const helperRx = buildI18nHelperRegex(winHelpers);
      return lits.filter((h) => (
        (
          /(?:^|[^A-Za-z0-9_$])GetString\s*\(\s*$/.test(h.before)
          || (helperRx !== null && helperRx.test(h.before))
        )
        && /^\s*[,)]/.test(h.after)
        && keySet.has(h.value)
      )).length;
    }
    return 0;
  }
  if (base.endsWith('.po')) {
    if (codeOnly && /\.(?:c|cpp|cc|h|hpp|rs)$/.test(rel)) {
      return countRegex(codeOnly, /\b(?:gettext|dgettext|ngettext|dngettext|bindtextdomain)\s*\(/);
    }
    if (rel.endsWith('.go')) {
      const locIdent = goIdentForLocale(base.slice(0, -3));
      const embedHit = goEmbeds.filter((pat) => goEmbedMatchesArtifact(rel, pat, relArtifact)).length;
      const litHit = lits.filter((h) => (
        /(?:^|\/)[^/]+\.po$/.test(h.value)
        && (path.posix.basename(h.value) === base || h.value.endsWith('*.po'))
        && /(?:ReadFile|Open|OpenFile|LoadFromPath|LoadFromFile|Join|Load\w*|Parse\w*)\s*\([^)\n]*$/i.test(h.before)
      )).length;
      const pkgHit = locIdent ? countGoPkgRefs(goImports, codeOnly, /(?:^|\/)generated\/po$/, new RegExp(`^${escapeRe(locIdent)}$`)) : 0;
      const fnHit = codeOnly ? countRegex(codeOnly, /\b(?:gettext|dgettext|ngettext|dngettext|bindtextdomain)\s*\(|\bgotext\.\w+\s*\(/) : 0;
      return embedHit + litHit + pkgHit + fnHit;
    }
    return 0;
  }
  if (base === 'LocalizedStrings.g.cs') {
    if (!codeOnly || !rel.endsWith('.cs')) return 0;
    const hasUsingSpinaGen = /\b(?:using\s+Spina\.Generated\s*;|namespace\s+Spina\.Generated\b)/.test(codeOnly);
    const declaresOwn = isLocalizedStringsShadowed(codeOnly, ownLocalizedNamespaces, hasUsingSpinaGen);
    const qualHits = countRegex(codeOnly, /\bSpina\.Generated\.LocalizedStrings\s*\.\s*(?:Get|Format|SetResolver)\b/);
    const unqualHits = (hasUsingSpinaGen && !declaresOwn)
      ? countRegex(codeOnly, /(?<!\.)\bLocalizedStrings\s*\.\s*(?:Get|Format|SetResolver)\b/)
      : 0;
    return qualHits + unqualHits;
  }
  if (base === 'embed.go') {
    if (!rel.endsWith('.go') || !codeOnly) return 0;
    return countGoPkgRefs(goImports, codeOnly, /(?:^|\/)generated\/po$/, /^[A-Z][a-zA-Z0-9]*$/);
  }
  if (base === 'i18n.generated.json') {
    return ast ? countAstModuleImports(ast, /(?:^|\/)i18n\.generated\.json$/) : 0;
  }
  if (base === 'SpinaDefaults.generated.ets') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_HARMONY_DEFAULTS_RT)
      + countAstModuleImports(ast, /(?:^|\/)SpinaDefaults\.generated(?:\.[cm]?[jt]s|\.ets)?$/, { runtimeExports: SPINA_HARMONY_DEFAULTS_RT });
  }
  if (base === 'SpinaDefaults.generated.swift' || base === 'SpinaDefaults.generated.kt' || base === 'SpinaDefaults.g.cs') {
    return codeOnly ? countRegex(codeOnly, /\bSpinaDefaults\b/) : 0;
  }
  if (base === 'spina_defaults.rs') return codeOnly && rel.endsWith('.rs') ? countRegex(codeOnly, /\bspina_defaults\b/) : 0;
  if (base === 'spina_defaults.go') {
    return rel.endsWith('.go')
      ? countGoPkgRefs(goImports, codeOnly, /(?:^|\/)generated$/, /^Default[A-Z][A-Za-z0-9_]*$/)
      : 0;
  }
  if (base === 'spina-defaults.generated.ts') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_DEFAULTS_RT)
      + countAstModuleImports(ast, /(?:^|\/)spina-defaults\.generated(?:\.[cm]?[jt]s)?$/, { runtimeExports: SPINA_DEFAULTS_RT });
  }
  if (base === 'SpinaKernelBridge.generated.ets') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_HARMONY_BRIDGE_RT)
      + countAstModuleImports(ast, /(?:^|\/)SpinaKernelBridge\.generated(?:\.[cm]?[jt]s|\.ets)?$/, { runtimeExports: SPINA_HARMONY_BRIDGE_RT });
  }
  if (base === 'SpinaKernelBridge.generated.swift' || base === 'SpinaKernelBridge.generated.kt' || base === 'SpinaKernelBridge.g.cs') {
    return codeOnly ? countRegex(codeOnly, /\bSpinaKernelBridge\b/) : 0;
  }
  if (base === 'SpinaKernelBridge.props') {
    return isXml ? countRegex(stripped, /<Import\b[^>]*\bProject\s*=\s*["'][^"']*SpinaKernelBridge\.props["']/i) : 0;
  }
  if (base === 'spina-kernel-bridge.generated.ts') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_WEB_BRIDGE_RT)
      + countAstModuleImports(ast, /(?:^|\/)spina-kernel-bridge\.generated(?:\.[cm]?[jt]s)?$/, { runtimeExports: SPINA_WEB_BRIDGE_RT });
  }
  if (base === 'spina_kernel_bridge.go') {
    return rel.endsWith('.go')
      ? countGoPkgRefs(goImports, codeOnly, /(?:^|\/)generated$/, /^(?:SpinaKernelABIVersion|SpinaKernelSymbols|VerifyABIVersion|SpinaBuf)$/)
      : 0;
  }
  if (base === 'SpinaAdaptive.generated.ets') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_HARMONY_ADAPTIVE_RT)
      + countAstModuleImports(ast, /(?:^|\/)SpinaAdaptive\.generated(?:\.[cm]?[jt]s|\.ets)?$/, { runtimeExports: SPINA_HARMONY_ADAPTIVE_RT });
  }
  if (base === 'SpinaAdaptive.generated.swift' || base === 'SpinaAdaptive.generated.kt' || base === 'SpinaAdaptive.generated.cs') {
    return codeOnly ? countRegex(codeOnly, /\bSpinaAdaptive\b|\bclassifyAdaptive\b/) : 0;
  }
  if (base === 'spina_tokens.rs') return codeOnly && rel.endsWith('.rs') ? countRegex(codeOnly, /\bspina_tokens\b/) : 0;
  if (base === 'spina_tokens.go') {
    if (!rel.endsWith('.go')) return 0;
    const p = resolvePaths(config);
    const isTui = platform === 'tui' || relArtifact.startsWith(`${p.tui}/`);
    const ownImports = filterOwnGoGeneratedImports(goImports, config, isTui ? 'tui' : 'linux');
    const memberRe = isTui
      ? /^(?:LightColors|DarkColors|HighContrastColors|Theme[A-Z][A-Za-z0-9_]*Colors|SpacePx|FontWeight|Density|DensityTier|DensityCompact|DensityBalanced|DensityComfortable|DensityScale|DensitySpacePx|ZIndex|BreakpointsPx)$/
      : /^(?:SpacePx|RadiusPx|FontSizePx|MotionMs|ZIndex|BreakpointsPx|BorderPx|ShadowPx|TypographyFontSizePx|Density|DensityTier|DensityCompact|DensityBalanced|DensityComfortable|DensityScale|DensitySpacePx|DensityRadiusPx|DensityFontSizePx)$/;
    return countGoPkgRefs(ownImports, codeOnly, /(?:^|\/)generated$/, memberRe);
  }
  if (base === 'spina_adaptive.rs') return codeOnly && rel.endsWith('.rs') ? countRegex(codeOnly, /\bspina_adaptive\b/) : 0;
  if (base === 'spina_adaptive.go') {
    if (!rel.endsWith('.go')) return 0;
    const ownImports = filterOwnGoGeneratedImports(goImports, config, 'linux');
    return countGoPkgRefs(
      ownImports,
      codeOnly,
      /(?:^|\/)generated$/,
      /^(?:ClassifyAdaptive|SpinaTierSpec|SpinaAdaptiveBreakpointsPx|SpinaCompactHeightMaxPx|SpinaSizeClass(?:Cover|Compact|MediumFold|Expanded|Wide)?|SpinaPosture(?:Flat|Tabletop|Book)?|SpinaDensity(?:Compact|Regular|Comfortable)?|SpinaNavPattern(?:BottomBarSinglePane|NavigationRailTwoPane|SplitViewTwoPane|PermanentSidebarThreePane|TabletopTopStageBottomControls)?|SpinaAdaptiveTierSpec|SpinaAdaptiveLayout)$/,
    );
  }
  if (base === 'spina-adaptive.generated.ts') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_ADAPTIVE_RT)
      + countAstModuleImports(ast, /(?:^|\/)spina-adaptive\.generated(?:\.[cm]?[jt]s)?$/, { runtimeExports: SPINA_ADAPTIVE_RT });
  }
  return ast || lang === 'toml' || lang === 'data' || lang === 'po' ? 0 : countRegex(codeOnly || stripped, new RegExp(escapeRe(base)));
}

function artifactPlatforms(rel, p) {
  if (rel.startsWith('generated/') || rel.startsWith(`${p.core}/`) || rel.startsWith(`${p.daemon}/`) || rel.startsWith(`${p.core_rt}/`)) {
    return [];
  }
  if (rel.startsWith(`${p.apple}/`)) return { rootKey: 'apple', platforms: ['macos', 'ios'] };
  for (const pl of ['android', 'harmony', 'windows', 'linux', 'web', 'tui']) {
    if (rel.startsWith(`${p[pl]}/`)) return { rootKey: pl, platforms: [pl] };
  }
  return [];
}

/** Invariant INV_CONTRACT_CONSUMPTION: static runtime reference proof for configured renderers. */
export function checkConsumption(repoRoot, config, { mode = 'dev', inventory = null, lockObj = null, ctx = null } = {}) {
  const configured = ALL_SURFACES.filter((pl) => typeof config?.renderers?.[pl]?.consumption_check === 'string');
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
  const modeNum = mode === 'dev' ? 0 : 1;
  let lock = lockObj;
  if (!lock) {
    const lockRel = lockFileRel(config);
    const loaded = readJsonSafe(path.join(repoRoot, lockRel), lockRel, { allowMissing: true });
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
  const inv = inventory ?? (ctx ? ctx.getInventory() : inventoryRepo(repoRoot));
  const genSet = new Set(Object.keys(lock.generated));
  const filesByPlatform = new Map();
  const readErrors = (inv.readErrors ?? []).map((e) => `INV_CONTRACT_CONSUMPTION: ${e}`);
  const rawCache = new Map();

  function readSourceRaw(abs, rel) {
    if (rawCache.has(rel)) return rawCache.get(rel);
    try {
      const raw = ctx ? ctx.readText(abs) : fs.readFileSync(abs, 'utf8');
      rawCache.set(rel, raw);
      return raw;
    } catch (err) {
      readErrors.push(`INV_CONTRACT_CONSUMPTION: failed reading ${rel}: ${err.message}`);
      rawCache.set(rel, null);
      return null;
    }
  }

  function getPlatformFiles(rootKey, platform) {
    const cacheKey = `${rootKey}:${platform}`;
    if (filesByPlatform.has(cacheKey)) return filesByPlatform.get(cacheKey);
    const prefix = `${p[rootKey]}/`;
    const otherAppleSeg = platform === 'macos' ? 'ios' : platform === 'ios' ? 'macos' : null;
    const records = [];
    for (const abs of inv.files) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      if (!rel.startsWith(prefix)) continue;
      if (genSet.has(rel) || isManagedOutputPath(rel, config)) continue;
      const subRel = rel.slice(prefix.length);
      if (GENERATED_DIR_RE.test(subRel) || TEST_DIR_RE.test(subRel) || TEST_FILE_RE.test(rel)) continue;
      if (isDeclarationFile(rel)) continue;
      if (!SCANNABLE_EXT_RE.test(rel)) continue;
      if (otherAppleSeg && subRel.split('/').slice(0, -1).some((s) => s.toLowerCase() === otherAppleSeg)) continue;
      const raw = readSourceRaw(abs, rel);
      if (raw === null) continue;
      if (isJsAstPath(rel)) {
        records.push({ rel, stripped: '', codeOnly: '', lang: 'js-ast', lits: [], ast: extractJsAstFacts(rel, raw) });
        continue;
      }
      let { stripped, codeOnly, lang } = stripForConsumption(rel, raw);
      if ((platform === 'macos' || platform === 'ios') && APPLE_CODE_EXT_RE.test(rel)) {
        stripped = filterApplePlatformDirectives(stripped, platform);
        codeOnly = maskStrings(stripped, { lang });
      }
      const lits = (lang !== 'toml' && lang !== 'data' && lang !== 'po' && lang !== 'xml' && lang !== 'css')
        ? scanCodeStringLiterals(stripped, lang)
        : [];
      const goEmbeds = rel.endsWith('.go') ? extractGoEmbeds(raw) : [];
      const goImports = rel.endsWith('.go') ? extractGoImportEntries(stripped) : [];
      records.push({ rel, stripped, codeOnly, lang, lits, ast: null, goEmbeds, goImports });
    }
    filesByPlatform.set(cacheKey, records);
    return records;
  }

  const configuredSet = new Set(configured);
  const checks = [];
  const warnings = [];
  const errors = [];
  const unprovisionedChecks = [];
  const coveredPlatforms = new Set();
  let sawFail = false;
  let sawUnprov = false;
  let sawWarn = false;

  for (const rel of Object.keys(lock.generated).sort(cmpCodeUnit)) {
    const target = artifactPlatforms(rel, p);
    if (Array.isArray(target)) continue;
    const active = target.platforms.filter((pl) => configuredSet.has(pl));
    if (active.length === 0) continue;
    const artKeys = extractArtifactKeys(repoRoot, rel, readErrors);

    for (const pl of active) {
      coveredPlatforms.add(pl);
      const records = getPlatformFiles(target.rootKey, pl);
      const ownLocalizedNamespaces = pl === 'windows' ? collectOwnLocalizedNamespaces(records) : null;
      let refCount = 0;
      for (const rec of records) {
        refCount += countArtifactRefsInFile(rec, rel, artKeys, config, pl, { ownLocalizedNamespaces });
      }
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

  if (readErrors.length > 0) {
    sawFail = true;
    errors.push(...readErrors);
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

function compileGlobPart(glob, startIdx = 0, stopAtBrace = false) {
  let out = '';
  let i = startIdx;
  while (i < glob.length) {
    const ch = glob[i];
    if (stopAtBrace && (ch === ',' || ch === '}')) return { out, next: i, delim: ch };
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 3;
          continue;
        }
        out += '.*';
        i += 2;
        continue;
      }
      out += '[^/]*';
      i += 1;
      continue;
    }
    if (ch === '?') {
      out += '[^/]';
      i += 1;
      continue;
    }
    if (ch === '[') {
      let j = i + 1;
      let neg = false;
      if (glob[j] === '!' || glob[j] === '^') { neg = true; j++; }
      const clsStart = j;
      while (j < glob.length && !(j > clsStart && glob[j] === ']')) j++;
      if (j < glob.length && glob[j] === ']' && j > clsStart) {
        const rawInner = glob.slice(clsStart, j);
        // Escape regex-special chars in class body; escape leading/trailing `-` so it never forms a range with `/`.
        let cls = '';
        for (let k = 0; k < rawInner.length; k++) {
          const c = rawInner[k];
          if (c === '\\' || c === ']' || c === '^') cls += `\\${c}`;
          else if (c === '-' && (k === 0 || k === rawInner.length - 1)) cls += '\\-';
          else cls += c;
        }
        if (neg) {
          out += `[^/${cls}]`;
        } else {
          // Match both glob character class (e.g. `[co]*.mjs`) and literal route segments (e.g. `web/app/[id]/page.tsx`).
          const litEsc = glob.slice(i, j + 1).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          out += `(?:[${cls}]|${litEsc})`;
        }
        i = j + 1;
        continue;
      }
      out += '\\[';
      i += 1;
      continue;
    }
    if (ch === '{') {
      const alts = [];
      let j = i + 1;
      let closed = false;
      while (j <= glob.length) {
        const sub = compileGlobPart(glob, j, true);
        alts.push(sub.out);
        if (sub.delim === '}') { j = sub.next + 1; closed = true; break; }
        if (sub.delim === ',') { j = sub.next + 1; continue; }
        break;
      }
      if (closed && alts.length > 0) {
        out += `(?:${alts.join('|')})`;
        i = j;
        continue;
      }
      out += '\\{';
      i += 1;
      continue;
    }
    if ('.+^$()|[]\\{}'.includes(ch)) out += `\\${ch}`;
    else out += ch;
    i += 1;
  }
  return { out, next: i, delim: '' };
}

function globToRegExp(glob) {
  return new RegExp(`^${compileGlobPart(glob).out}$`);
}

function hashContractsAtGitRef(repoRoot, ref, env, config = null) {
  const cDir = contractsDirRel(config);
  let raw;
  try {
    raw = execFileSync('git', ['-C', repoRoot, 'ls-tree', '-r', '-z', ref, '--', cDir], {
      env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return { ok: false, error: `failed listing ${cDir}/ at ${ref}` };
  }
  const adaptiveRel = config?.adaptive?.enabled === false
    ? `${cDir}/adaptive.json`
    : (config?.adaptive?.contract ?? `${cDir}/adaptive.json`);
  const rows = [];
  for (const rec of raw.split('\0')) {
    if (!rec) continue;
    const tabIdx = rec.indexOf('\t');
    if (tabIdx === -1) continue;
    const [mode, type, oid] = rec.slice(0, tabIdx).split(/\s+/);
    const rel = rec.slice(tabIdx + 1);
    if (mode === '120000') return { ok: false, error: `symlink rejected in ${cDir}/ at ${ref}: ${rel}` };
    if (type !== 'blob') continue;
    const cat = classifyContractDomain(rel, adaptiveRel, cDir);
    if (cat === 0) continue;
    if (cat === 7 && rel !== `${cDir}/coverage.json` && !isContractPathIncluded(rel, config)) continue;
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

function stripGitPrefix(repoRel, gitPrefix) {
  if (!gitPrefix) return repoRel;
  if (repoRel.startsWith(gitPrefix)) return repoRel.slice(gitPrefix.length);
  return null;
}

function loadConfigAtRef(repoRoot, ref, env, { required = false, configPath = null, fallbackToAuto = false } = {}) {
  let cands = ['spina.toml', '.spina/spina.toml'];
  if (configPath) {
    const rootResolved = path.resolve(repoRoot);
    const abs = path.isAbsolute(configPath) ? path.resolve(configPath) : path.resolve(rootResolved, configPath);
    const normRel = path.relative(rootResolved, abs).split(path.sep).join('/');
    if (!normRel || normRel === '..' || normRel.startsWith('../') || path.isAbsolute(normRel)) {
      return { ok: false, missing: false, config: null, errors: [`Config path escapes repository root: ${configPath}`] };
    }
    cands = fallbackToAuto ? [...new Set([normRel, 'spina.toml', '.spina/spina.toml'])] : [normRel];
  }
  for (const rel of cands) {
    const info = isRegularGitBlob(repoRoot, ref, rel, env);
    if (!info.exists) continue;
    if (!info.regular) {
      return { ok: false, missing: false, config: null, errors: [`Missing or invalid ${rel} at ${ref.slice(0, 12)}`] };
    }
    try {
      const parsedToml = parseToml(readGitBlobText(repoRoot, ref, rel, env));
      const cfgRes = validateAndExpandConfig(parsedToml);
      if (!cfgRes.ok) return { ok: false, missing: false, config: null, errors: cfgRes.errors };
      Object.defineProperty(cfgRes.config, '_configPath', { value: rel, configurable: true });
      return { ok: true, missing: false, config: cfgRes.config, errors: [] };
    } catch (err) {
      return { ok: false, missing: false, config: null, errors: [`Failed parsing ${rel} at ${ref.slice(0, 12)}: ${err.message}`] };
    }
  }
  return required
    ? { ok: false, missing: true, config: null, errors: [`Missing or invalid spina config (${cands.join(' or ')}) at ${ref.slice(0, 12)}`] }
    : { ok: true, missing: true, config: null, errors: [] };
}

/** `spina gate diff --base <ref> [--head <ref>] [--mode dev|pr|release]`. */
export function runGateDiff(repoRoot, { base, head = 'HEAD', mode = 'dev', today = null, configPath = null } = {}) {
  const warnings = [];
  const errors = [];
  if (mode !== 'dev' && mode !== 'pr' && mode !== 'release') {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, mode, warnings, errors: [`Invalid --mode "${mode}" (expected "dev", "pr", or "release")`] };
  }
  const env = cleanGitEnv();
  const baseRes = resolveCommit(repoRoot, base, '--base', env);
  if (!baseRes.ok) return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, mode, warnings, errors: [baseRes.error] };
  const headRes = resolveCommit(repoRoot, head, '--head', env);
  if (!headRes.ok) return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, mode, warnings, errors: [headRes.error] };

  const baseSha = baseRes.sha;
  const headSha = headRes.sha;

  let gitPrefix = '';
  try {
    gitPrefix = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--show-prefix'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).replace(/\r?\n$/, '');
  } catch (err) {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, base: baseSha, head: headSha, mode, touched_ui_files: [], semantic_contract_changed: false, semantic_contract_files: [], lock_updated: false, variance_covers_all: false, audit_trailers: [], warnings, errors: [`git rev-parse --show-prefix failed: ${err.message}`] };
  }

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
        dirty = execFileSync('git', ['-C', repoRoot, 'status', '--porcelain', '--', '.'], {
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

  const headCfgRes = loadConfigAtRef(repoRoot, headSha, env, { required: true, configPath });
  if (!headCfgRes.ok) {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, base: baseSha, head: headSha, mode, touched_ui_files: [], semantic_contract_changed: false, semantic_contract_files: [], lock_updated: false, variance_covers_all: false, audit_trailers: [], warnings, errors: headCfgRes.errors };
  }
  const baseCfgRes = loadConfigAtRef(repoRoot, baseSha, env, { required: false, configPath, fallbackToAuto: true });
  if (!baseCfgRes.ok) {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, base: baseSha, head: headSha, mode, touched_ui_files: [], semantic_contract_changed: false, semantic_contract_files: [], lock_updated: false, variance_covers_all: false, audit_trailers: [], warnings, errors: baseCfgRes.errors };
  }
  const config = headCfgRes.config;
  const baseConfig = baseCfgRes.config;

  // Union base + head [ui_surfaces] per platform so removing/narrowing globs in the same diff cannot bypass enforcement.
  const uiMatchers = [];
  for (const cfg of [baseConfig, config]) {
    if (!cfg?.ui_surfaces) continue;
    for (const [plat, globs] of Object.entries(cfg.ui_surfaces)) {
      for (const g of globs ?? []) {
        uiMatchers.push({ platform: plat, rx: globToRegExp(g) });
      }
    }
  }
  if (uiMatchers.length === 0) {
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
    changedRaw = execFileSync('git', ['-C', repoRoot, '-c', 'diff.relative=false', 'diff', '--no-relative', '--no-renames', '--name-only', '-z', baseSha, headSha, '--', '.'], {
      env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, base: baseSha, head: headSha, mode, touched_ui_files: [], semantic_contract_changed: false, semantic_contract_files: [], lock_updated: false, variance_covers_all: false, audit_trailers: [], warnings, errors: [`git diff failed: ${err.message}`] };
  }

  const changedFiles = [...new Set(
    changedRaw.split('\0').filter(Boolean).map((f) => stripGitPrefix(f, gitPrefix)).filter((f) => f !== null && f.length > 0),
  )].sort(cmpCodeUnit);
  const touchedUiPlatforms = new Map();
  const touchedUiFiles = [];
  for (const rel of changedFiles) {
    if (isManagedOutputPath(rel, config) || (baseConfig && isManagedOutputPath(rel, baseConfig))) continue;
    const plats = new Set();
    for (const m of uiMatchers) {
      if (m.rx.test(rel)) plats.add(m.platform);
    }
    if (plats.size > 0) {
      touchedUiFiles.push(rel);
      touchedUiPlatforms.set(rel, plats);
    }
  }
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

  // Exemption 1: semantic JSON contract change (Spina-owned domains or [contracts].include) + matching lock update.
  const cDir = contractsDirRel(config);
  const baseCDir = baseConfig ? contractsDirRel(baseConfig) : cDir;
  const lockRel = lockFileRel(config);
  const adaptiveRel = config?.adaptive?.enabled === false
    ? `${cDir}/adaptive.json`
    : (config?.adaptive?.contract ?? `${cDir}/adaptive.json`);
  const baseAdaptiveRel = baseConfig?.adaptive?.enabled === false
    ? `${baseCDir}/adaptive.json`
    : (baseConfig?.adaptive?.contract ?? `${baseCDir}/adaptive.json`);
  const semanticFiles = [];
  for (const rel of changedFiles) {
    if ((!isUnderContractsDir(rel, config) && (!baseConfig || !isUnderContractsDir(rel, baseConfig))) || rel.toLowerCase().endsWith('.md') || !rel.toLowerCase().endsWith('.json')) continue;
    // Waivers in contracts/variances.json are governed by Exemption 2 (INV_VARIANCE_HONESTY), not Exemption 1.
    if (rel === `${cDir}/variances.json` || rel.startsWith(`${cDir}/variances/`) || rel === `${baseCDir}/variances.json` || rel.startsWith(`${baseCDir}/variances/`)) continue;
    const headCat = classifyContractDomain(rel, adaptiveRel, cDir);
    const baseCat = baseConfig ? classifyContractDomain(rel, baseAdaptiveRel, baseCDir) : headCat;
    const ownedHead = (headCat >= 1 && headCat <= 6) || isContractPathIncluded(rel, config);
    const ownedBase = (baseCat >= 1 && baseCat <= 6) || (baseConfig ? isContractPathIncluded(rel, baseConfig) : false);
    if (!ownedHead && !ownedBase) continue;
    const baseInfo = isRegularGitBlob(repoRoot, baseSha, rel, env);
    const headInfo = isRegularGitBlob(repoRoot, headSha, rel, env);
    // When contracts dir moves OR is staged via copy (e.g. contracts/ -> core/contracts/), pair unchanged files across roots so relocations/copies never count as semantic changes.
    let baseRelForCmp = rel;
    if (baseCDir !== cDir && !baseInfo.exists && headInfo.regular && rel.startsWith(`${cDir}/`)) {
      const counterpart = `${baseCDir}/${rel.slice(cDir.length + 1)}`;
      if (isRegularGitBlob(repoRoot, baseSha, counterpart, env).regular) baseRelForCmp = counterpart;
    } else if (baseCDir !== cDir && baseInfo.exists && !headInfo.exists && rel.startsWith(`${baseCDir}/`)) {
      const counterpart = `${cDir}/${rel.slice(baseCDir.length + 1)}`;
      if (isRegularGitBlob(repoRoot, headSha, counterpart, env).regular) continue;
    }
    const cmpBaseInfo = baseRelForCmp === rel ? baseInfo : isRegularGitBlob(repoRoot, baseSha, baseRelForCmp, env);
    if (cmpBaseInfo.exists && !headInfo.exists) {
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
    if (!cmpBaseInfo.exists || !cmpBaseInfo.regular) {
      semanticFiles.push(rel);
      continue;
    }
    let baseVal;
    try {
      baseVal = JSON.parse(readGitBlobText(repoRoot, baseSha, baseRelForCmp, env));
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
  if (changedFiles.includes(lockRel)) {
    const lockInfo = isRegularGitBlob(repoRoot, headSha, lockRel, env);
    const recomputed = hashContractsAtGitRef(repoRoot, headSha, env, config);
    if (lockInfo.regular && recomputed.ok) {
      try {
        const lockAtHead = JSON.parse(readGitBlobText(repoRoot, headSha, lockRel, env));
        if (isPlainObject(lockAtHead) && lockAtHead.contract_sha256 === recomputed.contractSha256) {
          lockUpdated = 1;
        }
      } catch {}
    } else if (!recomputed.ok) {
      errors.push(recomputed.error);
    }
  }

  // Exemption 2: valid contracts/variances.json at <head> covering ALL touched UI files for EVERY matched platform.
  const varRes = checkVariances(repoRoot, config, { today, gitRef: headSha });
  const coveredByPlat = varRes.covered_files_by_platform ?? {};
  const varianceCoversAll = (
    varRes.ok
    && varRes.verdict !== 'NOT_APPLICABLE'
    && touchedUiFiles.every((f) => {
      const plats = touchedUiPlatforms.get(f);
      return plats && plats.size > 0 && [...plats].every((pl) => Array.isArray(coveredByPlat[pl]) && coveredByPlat[pl].includes(f));
    })
  ) ? 1 : 0;

  // Exemption 3: real Git Spina-Scope trailer on EVERY UI-touching commit in base..head.
  const auditTrailers = [];
  const touchedUiSet = new Set(touchedUiFiles);
  let uiTouchingCommits = 0;
  let allUiCommitsHaveTrailer = true;
  try {
    const revOut = execFileSync('git', ['-C', repoRoot, 'rev-list', `${baseSha}..${headSha}`], {
      env, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    const commitShas = revOut ? revOut.split(/\r?\n/).filter(Boolean) : [];
    for (const sha of commitShas) {
      const parentLine = execFileSync('git', ['-C', repoRoot, 'rev-list', '--parents', '-n', '1', sha], {
        env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
      }).trim();
      const isMerge = parentLine.split(/\s+/).filter(Boolean).length > 2;
      const diffTreeArgs = isMerge
        ? ['-C', repoRoot, '-c', 'diff.relative=false', 'diff-tree', '--cc', '--no-commit-id', '--no-renames', '--name-only', '-r', '-z', sha, '--', '.']
        : ['-C', repoRoot, '-c', 'diff.relative=false', 'diff-tree', '--root', '--no-commit-id', '--no-renames', '--name-only', '-r', '-z', sha, '--', '.'];
      const commitFilesRaw = execFileSync('git', diffTreeArgs, {
        env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
      });
      const touchesUi = commitFilesRaw
        .split('\0')
        .filter(Boolean)
        .map((f) => stripGitPrefix(f, gitPrefix))
        .some((f) => f !== null && touchedUiSet.has(f));
      if (!touchesUi) continue;
      uiTouchingCommits++;
      const trailerOut = execFileSync('git', ['-C', repoRoot, 'show', '-s', '--format=%(trailers:key=Spina-Scope,valueonly,unfold)', sha], {
        env, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
      });
      const commitReasons = [];
      for (const rawLine of trailerOut.split(/\r?\n/)) {
        const val = rawLine.trim();
        if (!val) continue;
        const m = TRAILER_VALUE_RE.exec(val);
        if (!m) continue;
        const reason = m[1].trim();
        const alnumCount = (reason.match(/[\p{L}\p{N}]/gu) ?? []).length;
        if (reason.length >= 12 && alnumCount >= 3) {
          commitReasons.push(reason);
        }
      }
      if (commitReasons.length === 0) {
        allUiCommitsHaveTrailer = false;
      } else {
        auditTrailers.push(...commitReasons);
      }
    }
  } catch (err) {
    allUiCommitsHaveTrailer = false;
    errors.push(`git log failed reading commit trailers: ${err.message}`);
  }
  const validTrailer = (uiTouchingCommits > 0 && allUiCommitsHaveTrailer) ? 1 : 0;
  if (validTrailer === 1) {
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
