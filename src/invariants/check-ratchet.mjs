/**
 * INV_ONE_OWNER_RATCHET:
 *   1. Single-owner rule on `contracts/schema_v1.json` (rejects duplicate JSON keys).
 *   2. Native shell store ceilings: <= 500 LOC/file AND <= 1,200 LOC aggregate across
 *      extensions, helpers, `.rs` stores, and cross-dir `macos/`+`ios/`+`apple/` splits.
 *   3. Go daemon file ceiling: <= 1,000 LOC/file + acyclic DAG & exact layer boundaries.
 *   4. Containment-checked, symlink-free, flag-injection-safe monotonic ratchet (`delta <= 0`).
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ALLOWED_RATCHET_KEYS,
  ALLOWED_RATCHET_V2_KEYS,
  BUDGET_CODES,
  LIMITS,
  RATCHET_V2_DEFAULTS,
  RATCHET_V2_METRICS,
  configFileRel,
  contractsDirRel,
  isUnderContractsDir,
  resolvePaths,
} from '../kernel/constants.mjs';
import { validateSchemaDoc } from '../emitters/gen-defaults.mjs';
import { gitCatFileBatch } from '../kernel/git.mjs';
import { assertNoSymlinkEscape, inventoryRepo } from '../kernel/hash.mjs';
import { extractLangSymbols, isUiShellImport, symbolLangForPath } from './lang-symbols.mjs';
import { extractGoImports } from '../kernel/lexer.mjs';
import { parseToml } from '../kernel/toml.mjs';
import { findDuplicateJsonKey, isPlainObject, readJsonSafe } from '../kernel/utils.mjs';

export const checkOwnerValid = (ownerCount, hasDefault) => ownerCount === 1 && hasDefault === 1;

export function checkStoreBudget(fileLoc, aggregateLoc, hasRatchet, ratchetFileCap, ratchetAggCap) {
  if (hasRatchet === 1) {
    return ratchetFileCap < fileLoc || ratchetAggCap < aggregateLoc ? BUDGET_CODES.FAIL_RATCHET_REGRESSION : BUDGET_CODES.OK;
  }
  if (LIMITS.NATIVE_STORE_FILE_LOC < fileLoc) return BUDGET_CODES.FAIL_FILE_CEILING;
  if (LIMITS.NATIVE_STORE_AGG_LOC < aggregateLoc) return BUDGET_CODES.FAIL_AGG_CEILING;
  return BUDGET_CODES.OK;
}

export function checkGoDaemonFile(fileLoc, hasRatchet, ratchetCap) {
  if (hasRatchet === 1) return ratchetCap < fileLoc ? BUDGET_CODES.FAIL_RATCHET_REGRESSION : BUDGET_CODES.OK;
  return LIMITS.GO_DAEMON_FILE_LOC < fileLoc ? BUDGET_CODES.FAIL_FILE_CEILING : BUDGET_CODES.OK;
}

export const checkRatchetMonotonic = (prevValue, nextValue) => nextValue <= prevValue;

/** Pure model matching Rattle `ratchet_v2_metric_check` (tag 11). */
export function checkRatchetV2Metric(measured, defaultCeiling, hasRatchet, ratchetCap) {
  if (hasRatchet === 1) return ratchetCap < measured ? BUDGET_CODES.FAIL_RATCHET_REGRESSION : BUDGET_CODES.OK;
  return defaultCeiling < measured ? BUDGET_CODES.FAIL_FILE_CEILING : BUDGET_CODES.OK;
}

/** Pure model matching Rattle `ratchet_v2_cluster_sum_check` (tag 12, overflow-free anti-evasion). */
export function checkRatchetV2ClusterSum(baseVal, extVal, cap, hasRatchet) {
  if (cap < baseVal || cap - baseVal < extVal) {
    return hasRatchet === 1 ? BUDGET_CODES.FAIL_RATCHET_REGRESSION : BUDGET_CODES.FAIL_FILE_CEILING;
  }
  return BUDGET_CODES.OK;
}

function countLoc(absPath, ctx = null) {
  if (ctx?.useCache) {
    try {
      const cached = ctx.getCachedStatMeta(absPath);
      if (cached && Number.isInteger(cached.loc)) return cached.loc;
    } catch {}
  }
  const text = ctx ? ctx.readText(absPath) : fs.readFileSync(absPath, 'utf8');
  const loc = text.length === 0 ? 0 : (text.endsWith('\n') ? text.split('\n').length - 1 : text.split('\n').length);
  if (ctx?.useCache) {
    try { ctx.setCachedStatMeta(absPath, ctx.lstatCached(absPath), { loc }); } catch {}
  }
  return loc;
}

function storeBaseName(filePath) {
  const base = path.basename(filePath);
  const m = base.match(/^([\p{L}\p{N}_]*(?:Store|_store))(?:Helper|Manager|Ext|Impl|Service|Actions|Logic|ViewModel|[+._-][^/\\]*)?\.(swift|kt|ets|cs|ts|tsx|js|mjs|cjs|mts|cts|java|go|rs)$/u);
  if (!m) return null;
  if (/\.(test|spec)\.(ts|tsx|js|mjs|cjs|mts|cts|kt|swift|ets)$/.test(base) || /(?:Tests?\.swift|Tests?\.kt|Tests?\.java|Tests?\.cs|Tests?\.ets|_tests?\.rs|_test\.go)$/.test(base)) return null;
  return m[1];
}

function storePlatformBucket(rel, p = null) {
  if (p) {
    for (const k of ['apple', 'android', 'harmony', 'windows', 'linux', 'web', 'tui']) {
      if (rel.startsWith(`${p[k]}/`)) return k;
    }
  }
  const parts = path.posix.dirname(rel).toLowerCase().split('/');
  const nonApple = new Set(['android', 'harmony', 'windows', 'linux', 'web', 'tui']);
  const appleRoots = new Set(['macos', 'ios', 'apple']);
  if (appleRoots.has(parts[0]) || (parts[0] === 'clients' && appleRoots.has(parts[1]))) return 'apple';
  if (nonApple.has(parts[0]) || (parts[0] === 'clients' && nonApple.has(parts[1]))) return parts[0] === 'clients' ? parts[1] : parts[0];
  if (rel.endsWith('.swift')) return 'apple';
  return parts[0] === '.' ? 'root' : parts[0];
}

function normalizeRatchetKey(section, key) {
  if (section === 'store_aggregates') return key;
  return path.posix.normalize(key.replace(/\\/g, '/'));
}

const ALLOWED_RATCHET_SET = new Set(ALLOWED_RATCHET_KEYS);
const ALLOWED_RATCHET_V2_SET = new Set(ALLOWED_RATCHET_V2_KEYS);
const RATCHET_V2_METRIC_SET = new Set(RATCHET_V2_METRICS);
const STORE_TYPE_RE = /^[\p{L}\p{N}_]*(?:Store|_store)$/u;
const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|e2e|androidTest|uiTests?|snapshotTests?|fixtures?|__mocks__)\//i;
const TEST_BASE_RE = /(?:\.(?:test|spec|stories)\.[cm]?[jt]sx?|(?:Tests?|Test)\.(?:swift|kt|java|cs|ets)|_tests?\.rs|_test\.go)$/i;

export function validateRatchetObject(obj, label, { strictKeys = true } = {}) {
  if (!isPlainObject(obj)) return `${label} must be a plain JSON object`;
  const sv = Object.hasOwn(obj, 'schema_version') ? obj.schema_version : 1;
  if (sv !== 1 && sv !== 2) {
    return `unsupported schema_version ${JSON.stringify(obj.schema_version)} in ${label} (expected 1 or 2)`;
  }
  if (strictKeys) {
    const allowedSet = sv === 2 ? ALLOWED_RATCHET_V2_SET : ALLOWED_RATCHET_SET;
    const allowedList = sv === 2 ? ALLOWED_RATCHET_V2_KEYS : ALLOWED_RATCHET_KEYS;
    for (const k of Object.keys(obj)) {
      if (!allowedSet.has(k)) {
        return `unknown key "${k}" in ${label} (allowed: ${allowedList.join(', ')})`;
      }
    }
  }
  for (const section of ['store_files', 'store_aggregates', 'go_files']) {
    const map = obj[section];
    if (map === undefined) continue;
    if (!isPlainObject(map)) return `${label}.${section} must be a JSON object`;
    const seen = new Set();
    for (const [k, v] of Object.entries(map)) {
      if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) {
        return `${label}.${section}.${k} must be a non-negative finite number`;
      }
      const norm = normalizeRatchetKey(section, k);
      if (section !== 'store_aggregates' && (norm.startsWith('../') || norm.startsWith('/'))) {
        return `${label}.${section}.${k} must be a repo-relative path`;
      }
      if (seen.has(norm)) {
        return `${label}.${section} contains duplicate normalized key "${norm}" (from "${k}")`;
      }
      seen.add(norm);
    }
  }
  if (obj.store_clusters !== undefined) {
    if (sv !== 2) return `${label}.store_clusters requires schema_version 2`;
    if (!isPlainObject(obj.store_clusters)) return `${label}.store_clusters must be a JSON object`;
    for (const [clusterKey, metrics] of Object.entries(obj.store_clusters)) {
      if (!isPlainObject(metrics)) return `${label}.store_clusters.${clusterKey} must be a JSON object`;
      for (const [mk, mv] of Object.entries(metrics)) {
        if (!RATCHET_V2_METRIC_SET.has(mk)) {
          return `unknown metric "${mk}" in ${label}.store_clusters.${clusterKey} (allowed: ${RATCHET_V2_METRICS.join(', ')})`;
        }
        if (typeof mv !== 'number' || !Number.isInteger(mv) || mv < 0) {
          return `${label}.store_clusters.${clusterKey}.${mk} must be a non-negative integer`;
        }
      }
    }
  }
  return null;
}

function isTrackedInGit(repoRoot, relPosix) {
  try {
    execFileSync('git', ['-C', repoRoot, 'ls-files', '--error-unmatch', '--', relPosix], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function hasGitDir(repoRoot) {
  let cur = path.resolve(repoRoot);
  while (true) {
    if (fs.existsSync(path.join(cur, '.git'))) return true;
    const parent = path.dirname(cur);
    if (parent === cur) return false;
    cur = parent;
  }
}

function refExists(repoRoot, ref) {
  try {
    execFileSync('git', ['-C', repoRoot, 'rev-parse', '--verify', '--quiet', `${ref}^{commit}`], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function baseDeclaresRatchetFile(repoRoot, ref, configRel = 'spina.toml') {
  const cands = [...new Set([configRel, 'spina.toml', '.spina/spina.toml'])];
  for (const rel of cands) {
    try {
      execFileSync('git', ['-C', repoRoot, 'cat-file', '-e', `${ref}:./${rel}`], { stdio: 'ignore' });
    } catch (err) {
      if (err && typeof err.status === 'number' && err.status !== 0) {
        try {
          const ls = execFileSync('git', ['-C', repoRoot, 'ls-tree', '--name-only', ref, '--', rel], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
          if (ls.length > 0) return true;
          continue;
        } catch { return true; }
      }
      return true;
    }
    let text;
    try {
      text = execFileSync('git', ['-C', repoRoot, 'show', `${ref}:./${rel}`], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
    } catch {
      return true;
    }
    try {
      const parsed = parseToml(text);
      const rf = parsed?.guards?.ratchet_file ?? parsed?.ratchet_file;
      return typeof rf === 'string' && rf.trim().length > 0;
    } catch {
      return true;
    }
  }
  return false;
}

function readGitRatchetHistory(repoRoot, relPosix) {
  let out;
  try {
    out = execFileSync('git', ['-C', repoRoot, 'log', '--format=%H', '--', relPosix], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    return { history: [], error: `INV_ONE_OWNER_RATCHET: git log failed for ${relPosix}: ${err.message}` };
  }
  const shas = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  if (shas.length === 0) return { history: [], error: null };
  let batchMap;
  try {
    batchMap = gitCatFileBatch(repoRoot, shas.map((sha) => `${sha}:./${relPosix}`), { maxBuffer: 64 * 1024 * 1024 });
  } catch (err) {
    return { history: [], error: `INV_ONE_OWNER_RATCHET: git cat-file --batch failed for ${relPosix}: ${err.message}` };
  }
  const history = [];
  for (const sha of shas) {
    const entry = batchMap.get(`${sha}:./${relPosix}`);
    if (!entry || !entry.exists || entry.type !== 'blob') {
      return { history: [], error: `INV_ONE_OWNER_RATCHET: git blob missing for ${sha.slice(0, 12)}:${relPosix}` };
    }
    history.push({ ref: sha.slice(0, 12), text: entry.text });
  }
  return { history, error: null };
}

function readGitRatchetBaseline(repoRoot, ratchetFile) {
  const relPosix = ratchetFile.split(path.sep).join('/');
  const explicitRef = process.env.SPINA_RATCHET_BASE_REF?.trim() || '';
  if (explicitRef.startsWith('-')) {
    return { inGit: false, explicitRef, text: null, ref: null, refValid: false, history: [], error: `INV_ONE_OWNER_RATCHET: SPINA_RATCHET_BASE_REF must not start with "-": ${explicitRef}` };
  }
  const hasDotGit = hasGitDir(repoRoot);
  let inGit = false;
  try {
    execFileSync('git', ['-C', repoRoot, 'rev-parse', '--is-inside-work-tree'], { stdio: 'ignore' });
    inGit = true;
  } catch (err) {
    if (explicitRef) return { inGit: false, explicitRef, text: null, ref: null, refValid: false, history: [], error: `INV_ONE_OWNER_RATCHET: SPINA_RATCHET_BASE_REF="${explicitRef}" requires a git repository` };
    if (hasDotGit || err?.code === 'ENOENT') {
      return { inGit: hasDotGit, explicitRef, text: null, ref: null, refValid: false, history: [], error: `INV_ONE_OWNER_RATCHET: git unavailable or failed while verifying ratchet baseline` };
    }
    return { inGit: false, explicitRef, text: null, ref: null, refValid: false, history: [], error: null };
  }
  let targetRef = explicitRef;
  if (!targetRef) {
    for (const base of ['origin/main', 'origin/master', 'main', 'master']) {
      try {
        const mb = execFileSync('git', ['-C', repoRoot, 'merge-base', 'HEAD', base], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
        const head = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
        if (mb && mb !== head) { targetRef = mb; break; }
      } catch {}
    }
    if (!targetRef) {
      try {
        const dirty = execFileSync('git', ['-C', repoRoot, 'status', '--porcelain', '--', relPosix], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
        targetRef = dirty.length > 0 ? 'HEAD' : 'HEAD~1';
      } catch (err) {
        return { inGit, explicitRef, text: null, ref: null, refValid: false, history: [], error: `INV_ONE_OWNER_RATCHET: git status failed while selecting ratchet baseline: ${err.message}` };
      }
    }
  }
  const refValid = refExists(repoRoot, targetRef);
  const histRes = explicitRef ? { history: [], error: null } : readGitRatchetHistory(repoRoot, relPosix);
  if (histRes.error) {
    return { inGit, explicitRef, text: null, ref: targetRef, refValid, history: [], error: histRes.error };
  }
  const history = histRes.history;
  try {
    const text = execFileSync('git', ['-C', repoRoot, 'show', `${targetRef}:./${relPosix}`], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return { inGit, explicitRef, text, ref: targetRef, refValid, history, error: null };
  } catch {
    return { inGit, explicitRef, text: null, ref: targetRef, refValid, history, error: null };
  }
}

function parseGitBaseline(gitBase, ratchetFile, { strictKeys = false } = {}) {
  try {
    const dup = findDuplicateJsonKey(gitBase.text);
    if (dup !== null) return { error: `INV_ONE_OWNER_RATCHET: duplicate JSON key "${dup}" in ${gitBase.ref}:${ratchetFile}` };
    const parsed = JSON.parse(gitBase.text);
    const pErr = validateRatchetObject(parsed, `${gitBase.ref}:${ratchetFile}`, { strictKeys });
    if (pErr) return { error: `INV_ONE_OWNER_RATCHET: ${pErr}` };
    return { value: parsed };
  } catch (err) {
    return { error: `INV_ONE_OWNER_RATCHET: invalid baseline JSON in ${gitBase.ref}:${ratchetFile}: ${err.message}` };
  }
}

function loadRatchet(repoRoot, ratchetFile, mode = 'dev', configRel = 'spina.toml') {
  if (!ratchetFile) return { data: null, prev: null, history: [], onboarding: false, errors: [], warnings: [] };
  let abs;
  try {
    abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, ratchetFile));
  } catch (err) {
    return { data: null, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${err.message}`], warnings: [] };
  }
  const loaded = readJsonSafe(abs, ratchetFile, { rejectDuplicateKeys: true });
  if (!loaded.ok) return { data: null, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${loaded.error}`], warnings: [] };
  const data = loaded.value;
  const shapeErr = validateRatchetObject(data, ratchetFile);
  if (shapeErr) return { data: null, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${shapeErr}`], warnings: [] };

  const prevRel = `${ratchetFile}.prev`;
  const prevPath = path.join(repoRoot, prevRel);
  const gitBase = readGitRatchetBaseline(repoRoot, ratchetFile);
  if (gitBase.error) return { data, prev: null, history: [], onboarding: false, errors: [gitBase.error], warnings: [] };

  if (gitBase.inGit && fs.existsSync(prevPath) && isTrackedInGit(repoRoot, prevRel.split(path.sep).join('/'))) {
    return { data, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: committed baseline file "${prevRel}" is forbidden; use git base ref`], warnings: [] };
  }

  let prev = null;
  let onboarding = false;
  const history = [];
  const warnings = [];
  for (const h of gitBase.history) {
    const pb = parseGitBaseline({ ref: h.ref, text: h.text }, ratchetFile);
    if (pb.error) return { data, prev: null, history: [], onboarding: false, errors: [pb.error], warnings: [] };
    history.push({ ref: h.ref, value: pb.value });
  }
  if (gitBase.explicitRef) {
    if (gitBase.text === null) return { data, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ratchet baseline ${gitBase.explicitRef}:${ratchetFile} not found`], warnings: [] };
    const pb = parseGitBaseline(gitBase, ratchetFile);
    if (pb.error) return { data, prev: null, history: [], onboarding: false, errors: [pb.error], warnings: [] };
    prev = pb.value;
  } else if (fs.existsSync(prevPath) && !gitBase.inGit) {
    let safePrev;
    try { safePrev = assertNoSymlinkEscape(repoRoot, prevPath); } catch (err) { return { data, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${err.message}`], warnings: [] }; }
    const pLoaded = readJsonSafe(safePrev, prevRel, { rejectDuplicateKeys: true });
    if (!pLoaded.ok) return { data, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${pLoaded.error}`], warnings: [] };
    const pErr = validateRatchetObject(pLoaded.value, prevRel);
    if (pErr) return { data, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${pErr}`], warnings: [] };
    prev = pLoaded.value;
  } else if (gitBase.text !== null) {
    const pb = parseGitBaseline(gitBase, ratchetFile);
    if (pb.error) return { data, prev: null, history: [], onboarding: false, errors: [pb.error], warnings: [] };
    prev = pb.value;
  } else if (gitBase.inGit && mode === 'dev' && gitBase.refValid && !baseDeclaresRatchetFile(repoRoot, gitBase.ref, configRel)) {
    // Tonus #3090 ruling #2: allow first-time onboarding ratchet in dev mode only (verified <= measured LOC below).
    onboarding = true;
    warnings.push(`INV_ONE_OWNER_RATCHET: first-time onboarding ratchet accepted in dev mode (base ${gitBase.ref} has no guards.ratchet_file; --mode release requires committed baseline)`);
  } else {
    const why = gitBase.inGit && gitBase.refValid && baseDeclaresRatchetFile(repoRoot, gitBase.ref, configRel)
      ? ` (base ${gitBase.ref}:${configRel} already declared guards.ratchet_file; renaming ratchet file is forbidden)`
      : ' (set SPINA_RATCHET_BASE_REF)';
    const msg = `INV_ONE_OWNER_RATCHET: no git baseline found at ${gitBase.ref ?? 'base'}:${ratchetFile}${why}`;
    if (mode === 'release' || mode === 'pr' || gitBase.inGit) return { data, prev: null, history: [], onboarding: false, errors: [msg], warnings: [] };
    warnings.push(msg);
  }
  return { data, prev, history, onboarding, errors: [], warnings };
}

function verifyRatchetMonotonic(prev, curr, errors, label = '', { ratchetMode = 'v1' } = {}) {
  if (!prev || !curr) return;
  const tag = label ? ` (vs ${label})` : '';
  const prevSv = prev.schema_version ?? 1;
  const currSv = curr.schema_version ?? 1;
  const sections = ratchetMode === 'v2' && currSv === 2 && prevSv === 1
    ? ['go_files']
    : (ratchetMode === 'v2' ? ['go_files'] : ['store_files', 'store_aggregates', 'go_files']);
  for (const section of sections) {
    const prevMap = prev[section] ?? {};
    const currMap = curr[section] ?? {};
    for (const [k, val] of Object.entries(currMap)) {
      if (!Object.hasOwn(prevMap, k)) {
        errors.push(`INV_ONE_OWNER_RATCHET: new legacy exemption "${section}.${k}" (${val}) cannot be added to spina.ratchet.json${tag}`);
      } else if (!checkRatchetMonotonic(prevMap[k], val)) {
        errors.push(`INV_ONE_OWNER_RATCHET: ratchet regression "${section}.${k}": ${prevMap[k]} -> ${val} (delta must be <= 0)${tag}`);
      }
    }
  }
  const prevClusters = prevSv === 2 ? (prev.store_clusters ?? {}) : prev.store_clusters;
  if (prevClusters && curr.store_clusters) {
    for (const [ck, currMetrics] of Object.entries(curr.store_clusters)) {
      if (!Object.hasOwn(prevClusters, ck)) {
        errors.push(`INV_ONE_OWNER_RATCHET: new cluster exemption "store_clusters.${ck}" cannot be added to spina.ratchet.json${tag}`);
        continue;
      }
      const prevMetrics = prevClusters[ck];
      for (const [mk, mv] of Object.entries(currMetrics)) {
        if (!Object.hasOwn(prevMetrics, mk)) {
          errors.push(`INV_ONE_OWNER_RATCHET: new cluster metric exemption "store_clusters.${ck}.${mk}" (${mv}) cannot be added to spina.ratchet.json${tag}`);
        } else if (!checkRatchetMonotonic(prevMetrics[mk], mv)) {
          errors.push(`INV_ONE_OWNER_RATCHET: ratchet regression "store_clusters.${ck}.${mk}": ${prevMetrics[mk]} -> ${mv} (delta must be <= 0)${tag}`);
        }
      }
    }
  }
}

function verifyOnboardingCapsV2(curr, clusters, goFileLocs, errors) {
  for (const [ck, metrics] of Object.entries(curr.store_clusters ?? {})) {
    const grp = clusters.get(ck);
    if (!grp) {
      errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "store_clusters.${ck}" does not match an existing store cluster`);
      continue;
    }
    for (const [mk, cap] of Object.entries(metrics)) {
      if (cap > grp.metrics[mk]) {
        errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "store_clusters.${ck}.${mk}" (${cap}) exceeds current measured value (${grp.metrics[mk]})`);
      }
    }
  }
  for (const [k, cap] of Object.entries(curr.go_files ?? {})) {
    const norm = normalizeRatchetKey('go_files', k);
    if (!goFileLocs.has(norm)) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "go_files.${k}" does not match an existing Go file`);
    else if (cap > goFileLocs.get(norm)) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "go_files.${k}" (${cap}) exceeds current measured LOC (${goFileLocs.get(norm)})`);
  }
}

function verifyOnboardingCaps(curr, storeFileLocs, storeGroups, legacyGroups, goFileLocs, errors) {
  for (const [k, cap] of Object.entries(curr.store_files ?? {})) {
    const norm = normalizeRatchetKey('store_files', k);
    if (!storeFileLocs.has(norm)) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "store_files.${k}" does not match an existing store file`);
    else if (cap > storeFileLocs.get(norm)) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "store_files.${k}" (${cap}) exceeds current measured LOC (${storeFileLocs.get(norm)})`);
  }
  for (const [k, cap] of Object.entries(curr.store_aggregates ?? {})) {
    const grp = storeGroups.get(k) ?? legacyGroups.get(k);
    if (!grp) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "store_aggregates.${k}" does not match an existing store group`);
    else if (cap > grp.total) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "store_aggregates.${k}" (${cap}) exceeds current measured LOC (${grp.total})`);
  }
  for (const [k, cap] of Object.entries(curr.go_files ?? {})) {
    const norm = normalizeRatchetKey('go_files', k);
    if (!goFileLocs.has(norm)) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "go_files.${k}" does not match an existing Go file`);
    else if (cap > goFileLocs.get(norm)) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "go_files.${k}" (${cap}) exceeds current measured LOC (${goFileLocs.get(norm)})`);
  }
}

const isPkgOrSub = (relDir, name) => relDir === name || relDir.startsWith(`${name}/`);

const GO_STDLIB_PACKAGES = new Set(
  'archive/tar archive/zip bufio bytes cmp compress/bzip2 compress/flate compress/gzip compress/lzw compress/zlib container/heap container/list container/ring context crypto crypto/aes crypto/cipher crypto/des crypto/dsa crypto/ecdh crypto/ecdsa crypto/ed25519 crypto/elliptic crypto/fips140 crypto/hkdf crypto/hmac crypto/hpke crypto/md5 crypto/mldsa crypto/mlkem crypto/mlkem/mlkemtest crypto/pbkdf2 crypto/rand crypto/rc4 crypto/rsa crypto/sha1 crypto/sha256 crypto/sha3 crypto/sha512 crypto/subtle crypto/tls crypto/x509 crypto/x509/pkix database/sql database/sql/driver debug/buildinfo debug/dwarf debug/elf debug/gosym debug/macho debug/pe debug/plan9obj embed encoding encoding/ascii85 encoding/asn1 encoding/base32 encoding/base64 encoding/binary encoding/csv encoding/gob encoding/hex encoding/json encoding/json/jsontext encoding/json/v2 encoding/pem encoding/xml errors expvar flag fmt go/ast go/build go/build/constraint go/constant go/doc go/doc/comment go/format go/importer go/parser go/printer go/scanner go/token go/types go/version hash hash/adler32 hash/crc32 hash/crc64 hash/fnv hash/maphash html html/template image image/color image/color/palette image/draw image/gif image/jpeg image/png index/suffixarray io io/fs io/ioutil iter log log/slog log/syslog maps math math/big math/bits math/cmplx math/rand math/rand/v2 mime mime/multipart mime/quotedprintable net net/http net/http/cgi net/http/cookiejar net/http/fcgi net/http/httptest net/http/httptrace net/http/httputil net/http/pprof net/mail net/netip net/rpc net/rpc/jsonrpc net/smtp net/textproto net/url os os/exec os/signal os/user path path/filepath plugin reflect regexp regexp/syntax runtime runtime/cgo runtime/coverage runtime/debug runtime/metrics runtime/pprof runtime/race runtime/trace slices sort strconv strings structs sync sync/atomic syscall testing testing/cryptotest testing/fstest testing/iotest testing/quick testing/slogtest testing/synctest text/scanner text/tabwriter text/template text/template/parse time time/tzdata unicode unicode/utf16 unicode/utf8 unique unsafe weak'.split(' '),
);
const isGoStdlib = (imp) => GO_STDLIB_PACKAGES.has(imp);
function parseGoModules(repoRoot, inv, errors) {
  const mods = [];
  const candidates = inv.files.filter((abs) => path.basename(abs) === 'go.mod').sort();
  for (const candidate of candidates) {
    const raw = fs.readFileSync(candidate, 'utf8');
    const m = raw.match(/^\s*module\s+("(?:\\.|[^"\\])*"|\S+)/m);
    if (!m) { errors.push(`Go ArchDAG: unparseable go.mod missing valid module directive (${path.relative(repoRoot, candidate)})`); continue; }
    let modName = m[1];
    if (modName === '(') { errors.push(`Go ArchDAG: grouped module directive unsupported in ${path.relative(repoRoot, candidate)}`); continue; }
    if (modName.startsWith('"')) {
      try { modName = JSON.parse(modName); } catch { errors.push(`Go ArchDAG: invalid quoted module path in ${path.relative(repoRoot, candidate)}`); continue; }
    }
    const clean = modName.replace(/\/$/, '');
    const replaced = new Set([...raw.matchAll(/^\s*replace\s+("(?:\\.|[^"\\])*"|\S+)\s+(?:\S+\s+)?=>/gm)].map((rm) => rm[1].replace(/^"|"$/g, '')));
    for (const blk of raw.matchAll(/^\s*replace\s*\(([\s\S]*?)^\s*\)/gm)) {
      for (const rm of blk[1].matchAll(/^\s*("(?:\\.|[^"\\])*"|\S+)\s+(?:\S+\s+)?=>/gm)) replaced.add(rm[1].replace(/^"|"$/g, ''));
    }
    mods.push({ modRoot: clean, mod: clean + '/', baseDir: path.dirname(candidate), replaced });
  }
  return mods;
}

function findImportCycle(graph) {
  const state = new Map();
  const stack = [];
  function dfs(node) {
    state.set(node, 1);
    stack.push(node);
    for (const dep of [...(graph[node] ?? [])].sort()) {
      const s = state.get(dep) ?? 0;
      if (s === 1) return [...stack.slice(stack.indexOf(dep)), dep];
      if (s === 0 && Object.hasOwn(graph, dep)) {
        const cycle = dfs(dep);
        if (cycle) return cycle;
      }
    }
    stack.pop();
    state.set(node, 2);
    return null;
  }
  for (const n of Object.keys(graph).sort()) {
    if ((state.get(n) ?? 0) === 0) {
      const c = dfs(n);
      if (c) return c;
    }
  }
  return null;
}

function checkGoArchDag(repoRoot, inv, errors, daemonRoot = 'daemon') {
  const modules = parseGoModules(repoRoot, inv, errors);
  const byDepth = [...modules].sort((a, b) => b.baseDir.length - a.baseDir.length);
  const byModLen = [...modules].sort((a, b) => b.modRoot.length - a.modRoot.length);
  const dPrefix = `${daemonRoot}/`;
  const normLayer = (d) => (d === daemonRoot ? '' : d.startsWith(dPrefix) ? d.slice(dPrefix.length) : d);
  const graph = {};
  let checked = 0;
  for (const abs of inv.files) {
    if (!abs.endsWith('.go') || abs.endsWith('_test.go')) continue;
    const modInfo = byDepth.find((m) => abs.startsWith(m.baseDir + path.sep));
    if (!modInfo) continue;
    const rel = path.relative(modInfo.baseDir, abs).split(path.sep).join('/');
    const relDir = normLayer(path.dirname(rel) === '.' ? '' : path.dirname(rel));
    const repoRelDir = normLayer(path.posix.dirname(path.relative(repoRoot, abs).split(path.sep).join('/')) === '.' ? '' : path.posix.dirname(path.relative(repoRoot, abs).split(path.sep).join('/')));
    const layerDirs = [...new Set([relDir, repoRelDir])];
    const pkg = path.dirname(rel) === '.' ? modInfo.modRoot : `${modInfo.mod}${path.dirname(rel)}`;
    const allImports = extractGoImports(fs.readFileSync(abs, 'utf8'));
    const knownModImports = allImports.filter((imp) => byModLen.some((m) => imp === m.modRoot || imp.startsWith(m.mod)));
    graph[pkg] = [...new Set([...(graph[pkg] ?? []), ...knownModImports])];
    checked++;

    if (layerDirs.some((d) => isPkgOrSub(d, 'pkg/brand'))) {
      for (const imp of allImports) {
        const isLocal = knownModImports.includes(imp);
        const isReplaced = [...modInfo.replaced].some((r) => imp === r || imp.startsWith(`${r}/`));
        if (!isGoStdlib(imp) || isLocal || isReplaced) {
          errors.push(`Go ArchDAG Layer 0 violation: ${rel} must be stdlib-only (imported ${imp})`);
        }
      }
    }
    for (const imp of knownModImports) {
      const impMod = byModLen.find((m) => imp === m.modRoot || imp.startsWith(m.mod));
      const impModRel = impMod ? normLayer(imp.slice(impMod.mod.length)) : '';
      const impRepoBase = impMod ? path.relative(repoRoot, impMod.baseDir).split(path.sep).join('/') : '';
      const impRepoRel = normLayer(impRepoBase && impRepoBase !== '.' ? `${impRepoBase}/${impModRel}`.replace(/\/$/, '') : impModRel);
      const impDirs = [...new Set([impModRel, impRepoRel])];
      for (const srcDir of layerDirs) {
        for (const dstDir of impDirs) {
          if ((isPkgOrSub(srcDir, 'internal/service') || isPkgOrSub(srcDir, 'internal/gateway'))
            && (isPkgOrSub(dstDir, 'internal/server') || isPkgOrSub(dstDir, 'internal/extensions'))) {
            errors.push(`Go ArchDAG layer violation: ${rel} must not import ${imp}`);
          }
          if (isPkgOrSub(srcDir, 'internal/service') && isPkgOrSub(dstDir, 'internal/gateway')) {
            errors.push(`Go ArchDAG Layer 2 violation: ${rel} must not import transport ${imp}`);
          }
          if (isPkgOrSub(srcDir, 'internal/service') && dstDir.startsWith('internal/service/') && imp !== pkg) {
            errors.push(`Go ArchDAG sibling isolation violation: ${rel} must not import sibling ${imp}`);
          }
        }
      }
    }
  }
  const cycle = findImportCycle(graph);
  if (cycle) errors.push(`Go ArchDAG cycle detected: ${cycle.join(' -> ')}`);
  return checked;
}

/** Scan store files, store aggregate groups, and non-test Go daemon files in a repo. */
export function scanStoreAndGoLocs(repoRoot, config, { inventory = null, ctx = null } = {}) {
  const inv = inventory ?? (ctx ? ctx.getInventory() : inventoryRepo(repoRoot));
  const p = resolvePaths(config);
  const storeGroups = new Map();
  const legacyGroups = new Map();
  const storeFileLocs = new Map();
  const goFileLocs = new Map();
  let filesScanned = 0;
  for (const abs of inv.files) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    const baseStore = storeBaseName(rel);
    if (baseStore) {
      filesScanned++;
      const loc = countLoc(abs, ctx);
      storeFileLocs.set(rel, loc);
      const groupKey = `${storePlatformBucket(rel, p)}:${baseStore}`;
      const grp = storeGroups.get(groupKey) ?? { total: 0, files: [] };
      grp.total += loc; grp.files.push(rel); storeGroups.set(groupKey, grp);
      const topDir = path.posix.dirname(rel).split('/')[0];
      const legKey = `${topDir === '.' ? 'root' : topDir}:${baseStore}`;
      const lgrp = legacyGroups.get(legKey) ?? { total: 0, files: [] };
      lgrp.total += loc; lgrp.files.push(rel); legacyGroups.set(legKey, lgrp);
    }
    if (rel.endsWith('.go') && !rel.endsWith('_test.go')) {
      filesScanned++;
      goFileLocs.set(rel, countLoc(abs, ctx));
    }
  }
  return { storeFileLocs, storeGroups, legacyGroups, goFileLocs, filesScanned, readErrors: inv.readErrors };
}

const NON_COUPLING_STDLIB_RE = /^(?:Foundation|Swift|Combine|Observation|Darwin|CoreFoundation|Dispatch|kotlin(?:\.|$)|java(?:\.|$)|System(?:\.(?:Collections|Linq|Text|Threading|IO|Generic|Runtime))?$|std::|core::|alloc::|node:)/;

function isTrivialStdlibImport(imp, lang) {
  if (!imp) return true;
  if (lang === 'go' && isGoStdlib(imp)) return true;
  return NON_COUPLING_STDLIB_RE.test(imp);
}

/**
 * Scan store clusters with formatting-invariant semantic metrics (ratchet v2).
 * Aggregates by type/extension/partial/receiver/impl ownership across the platform
 * bucket so splitting methods into non-`*Store*` files (e.g. `AuthWorkspaceProbe.swift`)
 * cannot evade budgets.
 */
export function scanStoreClustersV2(repoRoot, config, { inventory = null, ctx = null } = {}) {
  const inv = inventory ?? (ctx ? ctx.getInventory() : inventoryRepo(repoRoot));
  const p = resolvePaths(config);
  const readErrors = [...inv.readErrors];
  const fileFacts = [];
  const knownStores = new Set(); // `${bucket}:${StoreName}`

  for (const abs of inv.files) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (isUnderContractsDir(rel, config)) continue;
    if (TEST_PATH_RE.test(rel) || TEST_BASE_RE.test(path.posix.basename(rel))) continue;
    const lang = symbolLangForPath(rel);
    if (!lang) continue;
    let raw;
    try {
      raw = ctx ? ctx.readText(abs) : fs.readFileSync(abs, 'utf8');
    } catch (err) {
      readErrors.push(`INV_ONE_OWNER_RATCHET (v2): failed to read ${rel}: ${err.message}`);
      continue;
    }
    const facts = extractLangSymbols(rel, raw);
    const bucket = storePlatformBucket(rel, p);
    const baseStore = storeBaseName(rel);
    const baseStoreTypes = new Set();
    if (baseStore) {
      knownStores.add(`${bucket}:${baseStore}`);
      baseStoreTypes.add(baseStore);
    }
    for (const t of facts.types) {
      if (!t.isExtension && t.name && STORE_TYPE_RE.test(t.name)) {
        knownStores.add(`${bucket}:${t.name}`);
        baseStoreTypes.add(t.name);
      }
    }
    fileFacts.push({ rel, lang, bucket, baseStore, baseStoreTypes, facts });
  }

  const clusters = new Map();
  const ensureCluster = (key) => {
    let c = clusters.get(key);
    if (!c) {
      c = {
        key,
        files: new Set(),
        base_files: new Set(),
        extension_files: new Set(),
        imports: new Set(),
        metrics: {
          public_methods: 0,
          mutated_state_fields: 0,
          max_func_statements: 0,
          max_cyclomatic: 1,
          cross_module_couplings: 0,
          shell_owned_in_core: 0,
        },
        base_metrics: { public_methods: 0, mutated_state_fields: 0 },
        extension_metrics: { public_methods: 0, mutated_state_fields: 0 },
      };
      clusters.set(key, c);
    }
    return c;
  };

  for (const ff of fileFacts) {
    const { rel, lang, bucket, baseStore, baseStoreTypes, facts } = ff;
    const targetClusters = new Map(); // clusterKey -> 'base' | 'extension'
    for (const st of baseStoreTypes) {
      targetClusters.set(`${bucket}:${st}`, 'base');
    }
    for (const t of facts.types) {
      if (t.isExtension && t.name && (knownStores.has(`${bucket}:${t.name}`) || STORE_TYPE_RE.test(t.name))) {
        const ck = `${bucket}:${t.name}`;
        if (!targetClusters.has(ck)) targetClusters.set(ck, 'extension');
      }
      for (const sup of t.extendsOrImplements ?? []) {
        if (knownStores.has(`${bucket}:${sup}`) || STORE_TYPE_RE.test(sup)) {
          const ck = `${bucket}:${sup}`;
          if (!targetClusters.has(ck)) targetClusters.set(ck, 'extension');
        }
      }
    }
    if (targetClusters.size === 0) continue;

    const nonStdImports = facts.imports.filter((imp) => !isTrivialStdlibImport(imp, lang));
    const shellImportCount = facts.imports.filter((imp) => isUiShellImport(imp)).length;

    for (const [ck, role] of targetClusters.entries()) {
      const storeName = ck.slice(ck.indexOf(':') + 1);
      const c = ensureCluster(ck);
      c.files.add(rel);
      if (role === 'base') c.base_files.add(rel);
      else c.extension_files.add(rel);

      for (const imp of nonStdImports) c.imports.add(imp);
      c.metrics.shell_owned_in_core += shellImportCount;

      const clusterTypeNames = new Set([storeName]);
      for (const t of facts.types) {
        if (t.name && (t.extendsOrImplements ?? []).includes(storeName)) clusterTypeNames.add(t.name);
      }
      const belongsToStore = (owner) => (
        (typeof owner === 'string' && (clusterTypeNames.has(owner) || [...clusterTypeNames].some((tn) => owner.startsWith(`${tn}.`))))
        || (role === 'base' && baseStore === storeName && !owner)
      );

      let pubMethods = 0;
      let mutFields = 0;
      for (const sym of facts.symbols) {
        if (sym.kind !== 'method' && sym.kind !== 'function') continue;
        if (!belongsToStore(sym.receiver)) continue;
        if (sym.exported) pubMethods++;
        if (sym.statementCount > c.metrics.max_func_statements) c.metrics.max_func_statements = sym.statementCount;
        if (sym.cyclomatic > c.metrics.max_cyclomatic) c.metrics.max_cyclomatic = sym.cyclomatic;
      }
      for (const fld of facts.fields) {
        if (!fld.mutable) continue;
        if (!belongsToStore(fld.owner)) continue;
        mutFields++;
      }

      c.metrics.public_methods += pubMethods;
      c.metrics.mutated_state_fields += mutFields;
      if (role === 'base') {
        c.base_metrics.public_methods += pubMethods;
        c.base_metrics.mutated_state_fields += mutFields;
      } else {
        c.extension_metrics.public_methods += pubMethods;
        c.extension_metrics.mutated_state_fields += mutFields;
      }
    }
  }

  for (const c of clusters.values()) {
    c.metrics.cross_module_couplings = c.imports.size;
    c.files = [...c.files].sort();
    c.base_files = [...c.base_files].sort();
    c.extension_files = [...c.extension_files].sort();
    delete c.imports;
  }
  return { clusters, filesScanned: fileFacts.length, readErrors };
}

export function checkOneOwnerRatchet(repoRoot, config, { mode = 'dev', inventory = null, ctx = null } = {}) {
  const errors = [];
  const inv = inventory ?? (ctx ? ctx.getInventory() : inventoryRepo(repoRoot));
  errors.push(...inv.readErrors);

  const schRel = `${contractsDirRel(config)}/schema_v1.json`;
  const sch = readJsonSafe(path.join(repoRoot, schRel), schRel, { rejectDuplicateKeys: true });
  if (!sch.ok) errors.push(sch.error);
  else {
    try { validateSchemaDoc(sch.value); } catch (err) { errors.push(err.message); }
  }

  const ratchetMode = config.guards?.ratchet_mode ?? 'v1';
  const ratchet = loadRatchet(repoRoot, config.guards.ratchet_file, mode, configFileRel(config));
  errors.push(...ratchet.errors);

  if (ratchet.data) {
    const sv = ratchet.data.schema_version ?? 1;
    if (ratchetMode === 'v1' && sv === 2) {
      errors.push('INV_ONE_OWNER_RATCHET: spina.ratchet.json uses schema_version 2 (store_clusters); set guards.ratchet_mode = "v2" in spina.toml');
    } else if (ratchetMode === 'v2' && sv !== 2) {
      errors.push('INV_ONE_OWNER_RATCHET: guards.ratchet_mode = "v2" requires a schema_version 2 ratchet file (move the existing v1 ratchet file aside and run "spina ratchet init", or migrate it to schema_version 2 with store_clusters <= measured values)');
    }
    if (!ratchet.onboarding) verifyRatchetMonotonic(ratchet.prev, ratchet.data, errors, '', { ratchetMode });
    const seenErrs = new Set(errors);
    for (const h of ratchet.history ?? []) {
      const hErrs = [];
      verifyRatchetMonotonic(h.value, ratchet.data, hErrs, h.ref, { ratchetMode });
      for (const e of hErrs) if (!seenErrs.has(e)) { seenErrs.add(e); errors.push(e); }
    }
  }
  const normCapMap = (section, raw) => {
    const out = Object.create(null);
    for (const [k, v] of Object.entries(raw ?? {})) out[normalizeRatchetKey(section, k)] = v;
    return out;
  };
  const goCaps = normCapMap('go_files', ratchet.data?.go_files);
  const p = resolvePaths(config);

  if (ratchetMode === 'v2') {
    const v2 = scanStoreClustersV2(repoRoot, config, { inventory: inv, ctx });
    for (const re of v2.readErrors) {
      if (!errors.includes(re)) errors.push(re);
    }
    const clusterCaps = ratchet.data?.store_clusters ?? {};
    const goScan = scanStoreAndGoLocs(repoRoot, config, { inventory: inv, ctx });
    const prevSv = ratchet.prev ? (ratchet.prev.schema_version ?? 1) : null;
    const isV1ToV2Migration = ratchet.data && prevSv === 1;
    if (ratchet.data && (ratchet.onboarding || isV1ToV2Migration)) {
      verifyOnboardingCapsV2(ratchet.data, v2.clusters, goScan.goFileLocs, errors);
    }
    for (const [ck, grp] of [...v2.clusters.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      const capsForCluster = Object.hasOwn(clusterCaps, ck) ? clusterCaps[ck] : null;
      for (const mk of RATCHET_V2_METRICS) {
        const hasCap = capsForCluster && Object.hasOwn(capsForCluster, mk) ? 1 : 0;
        const capVal = hasCap === 1 ? capsForCluster[mk] : RATCHET_V2_DEFAULTS[mk];
        const code = (mk === 'public_methods' || mk === 'mutated_state_fields')
          ? checkRatchetV2ClusterSum(grp.base_metrics[mk], grp.extension_metrics[mk], capVal, hasCap)
          : checkRatchetV2Metric(grp.metrics[mk], RATCHET_V2_DEFAULTS[mk], hasCap, capVal);
        if (code === BUDGET_CODES.FAIL_FILE_CEILING) {
          const extNote = grp.extension_files.length > 0 ? ` across [${grp.files.join(', ')}]` : '';
          errors.push(`INV_ONE_OWNER_RATCHET (v2): cluster "${ck}" ${mk}=${grp.metrics[mk]} exceeds ceiling ${RATCHET_V2_DEFAULTS[mk]}${extNote}`);
        } else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) {
          const extNote = grp.extension_files.length > 0 ? ` across [${grp.files.join(', ')}]` : '';
          errors.push(`INV_ONE_OWNER_RATCHET (v2): cluster "${ck}" ${mk}=${grp.metrics[mk]} exceeds ratchet cap ${capVal}${extNote}`);
        }
      }
    }
    for (const [rel, loc] of goScan.goFileLocs.entries()) {
      const hasGoCap = Object.hasOwn(goCaps, rel) ? 1 : 0;
      const code = checkGoDaemonFile(loc, hasGoCap, goCaps[rel] ?? 0);
      if (code === BUDGET_CODES.FAIL_FILE_CEILING) errors.push(`INV_ONE_OWNER_RATCHET: Go daemon file ${rel} is ${loc} LOC (max ${LIMITS.GO_DAEMON_FILE_LOC})`);
      else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) errors.push(`INV_ONE_OWNER_RATCHET: Go daemon file ${rel} is ${loc} LOC (exceeds ratchet cap ${goCaps[rel]})`);
    }
    const goChecked = checkGoArchDag(repoRoot, inv, errors, p.daemon);
    return {
      invariant: 'INV_ONE_OWNER_RATCHET',
      ratchet_mode: 'v2',
      ok: errors.length === 0,
      errors,
      warnings: ratchet.warnings ?? [],
      stats: { files_scanned: v2.filesScanned, store_clusters: v2.clusters.size, go_dag_files: goChecked },
    };
  }

  const storeFileCaps = normCapMap('store_files', ratchet.data?.store_files);
  const storeAggCaps = ratchet.data?.store_aggregates ?? {};

  const scan = scanStoreAndGoLocs(repoRoot, config, { inventory: inv, ctx });
  const { storeGroups, legacyGroups, storeFileLocs, goFileLocs, filesScanned } = scan;
  for (const [rel, loc] of storeFileLocs.entries()) {
    const hasFileCap = Object.hasOwn(storeFileCaps, rel) ? 1 : 0;
    const code = checkStoreBudget(loc, 0, hasFileCap, storeFileCaps[rel] ?? 0, Number.MAX_SAFE_INTEGER);
    if (code === BUDGET_CODES.FAIL_FILE_CEILING) errors.push(`INV_ONE_OWNER_RATCHET: ${rel} is ${loc} LOC (exceeds native store ceiling ${LIMITS.NATIVE_STORE_FILE_LOC})`);
    else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) errors.push(`INV_ONE_OWNER_RATCHET: ${rel} is ${loc} LOC (exceeds ratchet cap ${storeFileCaps[rel]})`);
  }
  for (const [rel, loc] of goFileLocs.entries()) {
    const hasGoCap = Object.hasOwn(goCaps, rel) ? 1 : 0;
    const code = checkGoDaemonFile(loc, hasGoCap, goCaps[rel] ?? 0);
    if (code === BUDGET_CODES.FAIL_FILE_CEILING) errors.push(`INV_ONE_OWNER_RATCHET: Go daemon file ${rel} is ${loc} LOC (max ${LIMITS.GO_DAEMON_FILE_LOC})`);
    else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) errors.push(`INV_ONE_OWNER_RATCHET: Go daemon file ${rel} is ${loc} LOC (exceeds ratchet cap ${goCaps[rel]})`);
  }
  if (ratchet.data && ratchet.onboarding) {
    verifyOnboardingCaps(ratchet.data, storeFileLocs, storeGroups, legacyGroups, goFileLocs, errors);
  }
  for (const [grpKey, grp] of storeGroups.entries()) {
    const hasAggCap = Object.hasOwn(storeAggCaps, grpKey) ? 1 : 0;
    const code = checkStoreBudget(0, grp.total, hasAggCap, Number.MAX_SAFE_INTEGER, storeAggCaps[grpKey] ?? 0);
    if (code === BUDGET_CODES.FAIL_AGG_CEILING) errors.push(`INV_ONE_OWNER_RATCHET: store group "${grpKey}" is ${grp.total} aggregate LOC across [${grp.files.join(', ')}] (max ${LIMITS.NATIVE_STORE_AGG_LOC})`);
    else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) errors.push(`INV_ONE_OWNER_RATCHET: store group "${grpKey}" is ${grp.total} aggregate LOC (exceeds ratchet cap ${storeAggCaps[grpKey]})`);
  }
  for (const [legKey, lgrp] of legacyGroups.entries()) {
    if (!Object.hasOwn(storeAggCaps, legKey)) continue;
    const cap = storeAggCaps[legKey];
    if (checkStoreBudget(0, lgrp.total, 1, Number.MAX_SAFE_INTEGER, cap) === BUDGET_CODES.FAIL_RATCHET_REGRESSION) {
      errors.push(`INV_ONE_OWNER_RATCHET: legacy store group "${legKey}" is ${lgrp.total} aggregate LOC across [${lgrp.files.join(', ')}] (exceeds ratchet cap ${cap})`);
    }
  }
  const goChecked = checkGoArchDag(repoRoot, inv, errors, p.daemon);

  return {
    invariant: 'INV_ONE_OWNER_RATCHET',
    ok: errors.length === 0,
    errors,
    warnings: ratchet.warnings ?? [],
    stats: { files_scanned: filesScanned, store_groups: storeGroups.size, go_dag_files: goChecked },
  };
}
