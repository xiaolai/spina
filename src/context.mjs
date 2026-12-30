/**
 * Shared repository execution context (`RepoContext`) & incremental `.spina/cache/`
 * persistence (W6A / Pillar 6).
 *
 * Eliminates redundant disk walks, file reads, SHA-256 hashes, and unchanged-file
 * secret/purity scans within a single command and across warm runs while staying
 * strictly read-only on unmodified repos whose `.spina/cache/` is not gitignored.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { SPINA_VERSION } from './constants.mjs';
import { assertNoSymlinkEscape, inventoryRepo } from './hash.mjs';
import { cleanGitEnv } from './lifecycle.mjs';
import { isPlainObject, writeFileAtomicExcl } from './utils.mjs';

export const CONTEXT_CACHE_SCHEMA_VERSION = 1;
export const CONTEXT_CACHE_FILENAME = 'context-v1.json';
const RACY_CLEAN_WINDOW_MS = 2000;
const MAX_CACHED_CATALOGS = 2;

function normCacheDirRel(config) {
  const raw = typeof config?.journal?.cache_dir === 'string' && config.journal.cache_dir
    ? config.journal.cache_dir
    : '.spina/cache';
  const norm = path.posix.normalize(raw.replace(/\\/g, '/')).replace(/\/+$/, '');
  if (!norm || norm === '.' || norm === '..' || norm.startsWith('../') || path.isAbsolute(norm)) {
    return '.spina/cache';
  }
  return norm;
}

function createEmptyCacheState() {
  return {
    schema_version: CONTEXT_CACHE_SCHEMA_VERSION,
    spina_version: SPINA_VERSION,
    stat_cache: {},
    secret_scan: {},
    brand_scan: {},
    harmony_scan: {},
    rt_purity: {},
    ast_cache: {},
  };
}

function loadPersistentCache(repoRoot, cacheFileAbs) {
  try {
    assertNoSymlinkEscape(repoRoot, cacheFileAbs);
    const st = fs.lstatSync(cacheFileAbs);
    if (!st.isFile()) return { state: createEmptyCacheState(), existed: false };
    const parsed = JSON.parse(fs.readFileSync(cacheFileAbs, 'utf8'));
    if (
      !isPlainObject(parsed)
      || parsed.schema_version !== CONTEXT_CACHE_SCHEMA_VERSION
      || parsed.spina_version !== SPINA_VERSION
    ) {
      return { state: createEmptyCacheState(), existed: true };
    }
    return {
      existed: true,
      state: {
        schema_version: CONTEXT_CACHE_SCHEMA_VERSION,
        spina_version: SPINA_VERSION,
        stat_cache: isPlainObject(parsed.stat_cache) ? parsed.stat_cache : {},
        secret_scan: isPlainObject(parsed.secret_scan) ? parsed.secret_scan : {},
        brand_scan: isPlainObject(parsed.brand_scan) ? parsed.brand_scan : {},
        harmony_scan: isPlainObject(parsed.harmony_scan) ? parsed.harmony_scan : {},
        rt_purity: isPlainObject(parsed.rt_purity) ? parsed.rt_purity : {},
        ast_cache: isPlainObject(parsed.ast_cache) ? parsed.ast_cache : {},
      },
    };
  } catch {
    return { state: createEmptyCacheState(), existed: false };
  }
}

function isGitRepo(repoRoot) {
  try {
    if (fs.existsSync(path.join(repoRoot, '.git'))) return true;
  } catch {}
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--is-inside-work-tree'], {
      env: cleanGitEnv(),
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    return out === 'true';
  } catch {
    return false;
  }
}

function isCacheGitIgnored(repoRoot, cacheFileRel) {
  try {
    execFileSync('git', ['-C', repoRoot, 'check-ignore', '-q', '--', cacheFileRel], {
      env: cleanGitEnv(),
      stdio: ['ignore', 'ignore', 'ignore'],
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Create a shared per-command `RepoContext` with in-memory caches and optional
 * persistent `.spina/cache/context-v1.json` backing.
 */
export function createRepoContext(repoRoot, {
  config = null,
  configPath = null,
  inventory = null,
  bundle = null,
  readOnly = false,
  useCache = true,
  writeCache = null,
} = {}) {
  const rootAbs = path.resolve(repoRoot);
  let _config = config;
  let _inventory = inventory;
  let _bundle = bundle;
  let _cacheLoaded = false;
  let _cacheExisted = false;
  let _cacheState = createEmptyCacheState();
  let _cacheDirty = false;
  let _seenRels = null;
  let _inGit = null;
  let _cacheDirRel = normCacheDirRel(config);
  let _cacheFileRel = `${_cacheDirRel}/${CONTEXT_CACHE_FILENAME}`;
  let _cacheDirAbs = path.join(rootAbs, _cacheDirRel);
  let _cacheFileAbs = path.join(rootAbs, _cacheFileRel);

  const fileBuffers = new Map();
  const fileTexts = new Map();
  const fileStats = new Map();
  const fileHashes = new Map();
  const strippedCode = new Map();
  const stats = {
    buffer_reads: 0,
    buffer_hits: 0,
    text_reads: 0,
    text_hits: 0,
    stat_cache_hits: 0,
    secret_cache_hits: 0,
    rt_purity_hits: 0,
  };

  function syncCachePaths() {
    const nextDirRel = normCacheDirRel(_config);
    if (nextDirRel !== _cacheDirRel) {
      _cacheDirRel = nextDirRel;
      _cacheFileRel = `${_cacheDirRel}/${CONTEXT_CACHE_FILENAME}`;
      _cacheDirAbs = path.join(rootAbs, _cacheDirRel);
      _cacheFileAbs = path.join(rootAbs, _cacheFileRel);
      _cacheLoaded = false;
    }
  }

  function ensureCacheLoaded() {
    syncCachePaths();
    if (_cacheLoaded) return _cacheState;
    _cacheLoaded = true;
    if (!useCache) {
      _cacheState = createEmptyCacheState();
      _cacheExisted = false;
      return _cacheState;
    }
    const loaded = loadPersistentCache(rootAbs, _cacheFileAbs);
    _cacheState = loaded.state;
    _cacheExisted = loaded.existed;
    return _cacheState;
  }

  function checkInGit() {
    if (_inGit === null) _inGit = isGitRepo(rootAbs);
    return _inGit;
  }

  function shouldPersistCache() {
    if (readOnly || !useCache || !_cacheDirty) return false;
    if (writeCache === false) return false;
    try {
      assertNoSymlinkEscape(rootAbs, _cacheFileAbs);
    } catch {
      return false;
    }
    if (writeCache === true) return true;
    // Inside git repos, require .spina/cache/ to be gitignored so a tracked cache file
    // is never overwritten by an ordinary read-only `spina check`.
    if (checkInGit()) return isCacheGitIgnored(rootAbs, _cacheFileRel);
    if (_cacheExisted) return true;
    try {
      return fs.lstatSync(_cacheDirAbs).isDirectory();
    } catch {
      return false;
    }
  }

  function relOf(absPath) {
    return path.relative(rootAbs, absPath).split(path.sep).join('/');
  }

  function recordSeenRel(rel) {
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return;
    if (_seenRels === null) _seenRels = new Set();
    _seenRels.add(rel);
  }

  function readBuffer(absPath) {
    const abs = path.resolve(absPath);
    if (fileBuffers.has(abs)) {
      stats.buffer_hits++;
      return fileBuffers.get(abs);
    }
    const buf = fs.readFileSync(abs);
    stats.buffer_reads++;
    fileBuffers.set(abs, buf);
    return buf;
  }

  function readText(absPath, encoding = 'utf8') {
    const abs = path.resolve(absPath);
    if (encoding === 'utf8' && fileTexts.has(abs)) {
      stats.text_hits++;
      return fileTexts.get(abs);
    }
    const buf = readBuffer(abs);
    const text = buf.toString(encoding);
    stats.text_reads++;
    if (encoding === 'utf8') fileTexts.set(abs, text);
    return text;
  }

  function lstatCached(absPath) {
    const abs = path.resolve(absPath);
    if (fileStats.has(abs)) return fileStats.get(abs);
    const st = fs.lstatSync(abs);
    fileStats.set(abs, st);
    return st;
  }

  function isFreshStatEntry(entry, st) {
    if (!entry || !isPlainObject(entry)) return false;
    if (
      entry.size !== st.size
      || entry.mtime_ms !== st.mtimeMs
      || entry.ctime_ms !== st.ctimeMs
      || entry.ino !== st.ino
    ) {
      return false;
    }
    // Racy-clean guard: skip stat-only reuse when file changed within 2s of cache capture.
    const checkedAt = Number(entry.checked_at);
    const fileTs = Math.max(st.mtimeMs, st.ctimeMs);
    if (!Number.isFinite(checkedAt) || (checkedAt - fileTs) < RACY_CLEAN_WINDOW_MS) {
      return false;
    }
    return true;
  }

  function getCachedStatMeta(absPath) {
    const abs = path.resolve(absPath);
    const rel = relOf(abs);
    recordSeenRel(rel);
    if (!useCache) return null;
    const st = lstatCached(abs);
    const state = ensureCacheLoaded();
    const entry = state.stat_cache[rel];
    if (isFreshStatEntry(entry, st)) {
      stats.stat_cache_hits++;
      return entry;
    }
    return null;
  }

  function setCachedStatMeta(absPath, st, meta) {
    if (!useCache) return;
    const abs = path.resolve(absPath);
    const rel = relOf(abs);
    recordSeenRel(rel);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return;
    const state = ensureCacheLoaded();
    const next = {
      size: st.size,
      mtime_ms: st.mtimeMs,
      ctime_ms: st.ctimeMs,
      ino: st.ino,
      checked_at: Date.now(),
      ...meta,
    };
    const prev = state.stat_cache[rel];
    const sameStats = prev
      && prev.size === st.size
      && prev.mtime_ms === st.mtimeMs
      && prev.ctime_ms === st.ctimeMs
      && prev.ino === st.ino;
    const merged = sameStats ? { ...prev, ...meta, size: st.size, mtime_ms: st.mtimeMs, ctime_ms: st.ctimeMs, ino: st.ino } : {
      size: st.size,
      mtime_ms: st.mtimeMs,
      ctime_ms: st.ctimeMs,
      ino: st.ino,
      checked_at: Date.now(),
      ...meta,
    };
    if (sameStats && (prev.checked_at - Math.max(prev.mtime_ms, prev.ctime_ms)) < RACY_CLEAN_WINDOW_MS) {
      merged.checked_at = Date.now();
    } else if (
      sameStats
      && prev.sha256 === merged.sha256
      && prev.binary === merged.binary
      && prev.enc === merged.enc
      && prev.loc === merged.loc
      && (prev.checked_at - Math.max(prev.mtime_ms, prev.ctime_ms)) >= RACY_CLEAN_WINDOW_MS
    ) {
      return;
    }
    state.stat_cache[rel] = merged;
    _cacheDirty = true;
  }

  function sha256BufferCached(absPath, buf) {
    const abs = path.resolve(absPath);
    if (fileHashes.has(abs)) return fileHashes.get(abs);
    const h = crypto.createHash('sha256').update(buf).digest('hex');
    fileHashes.set(abs, h);
    return h;
  }

  function getSecretScanResult(catalogSha, modeKey) {
    if (!useCache || !catalogSha || !modeKey) return undefined;
    const state = ensureCacheLoaded();
    const bucket = state.secret_scan[catalogSha];
    if (!isPlainObject(bucket) || !Object.hasOwn(bucket, modeKey)) return undefined;
    stats.secret_cache_hits++;
    return bucket[modeKey];
  }

  function setSecretScanResult(catalogSha, modeKey, matchedRule) {
    if (!useCache || !catalogSha || !modeKey) return;
    const state = ensureCacheLoaded();
    let bucket = state.secret_scan[catalogSha];
    if (!isPlainObject(bucket)) {
      const keys = Object.keys(state.secret_scan);
      while (keys.length >= MAX_CACHED_CATALOGS) {
        delete state.secret_scan[keys.shift()];
      }
      bucket = {};
      state.secret_scan[catalogSha] = bucket;
    }
    if (bucket[modeKey] === matchedRule) return;
    bucket[modeKey] = matchedRule;
    _cacheDirty = true;
  }

  function getBrandScanResult(brandSha, modeKey) {
    if (!useCache || !brandSha || !modeKey) return undefined;
    const state = ensureCacheLoaded();
    const bucket = state.brand_scan[brandSha];
    if (!isPlainObject(bucket) || !Object.hasOwn(bucket, modeKey)) return undefined;
    stats.brand_cache_hits = (stats.brand_cache_hits ?? 0) + 1;
    return bucket[modeKey];
  }

  function setBrandScanResult(brandSha, modeKey, leakedTerms) {
    if (!useCache || !brandSha || !modeKey) return;
    const state = ensureCacheLoaded();
    let bucket = state.brand_scan[brandSha];
    if (!isPlainObject(bucket)) {
      const keys = Object.keys(state.brand_scan);
      while (keys.length >= MAX_CACHED_CATALOGS) {
        delete state.brand_scan[keys.shift()];
      }
      bucket = {};
      state.brand_scan[brandSha] = bucket;
    }
    const prev = bucket[modeKey];
    if (JSON.stringify(prev) === JSON.stringify(leakedTerms)) return;
    bucket[modeKey] = leakedTerms;
    _cacheDirty = true;
  }

  function getHarmonyScanResult(modeKey) {
    if (!useCache || !modeKey) return undefined;
    const state = ensureCacheLoaded();
    if (!Object.hasOwn(state.harmony_scan, modeKey)) return undefined;
    stats.harmony_cache_hits = (stats.harmony_cache_hits ?? 0) + 1;
    return state.harmony_scan[modeKey];
  }

  function setHarmonyScanResult(modeKey, errs) {
    if (!useCache || !modeKey) return;
    const state = ensureCacheLoaded();
    const prev = state.harmony_scan[modeKey];
    if (JSON.stringify(prev) === JSON.stringify(errs)) return;
    state.harmony_scan[modeKey] = errs;
    _cacheDirty = true;
  }

  function getJsImports(cacheKey) {
    if (!useCache || !cacheKey) return undefined;
    const state = ensureCacheLoaded();
    if (!Object.hasOwn(state.ast_cache, cacheKey)) return undefined;
    stats.ast_cache_hits = (stats.ast_cache_hits ?? 0) + 1;
    return state.ast_cache[cacheKey];
  }

  function setJsImports(cacheKey, specifiers) {
    if (!useCache || !cacheKey || !Array.isArray(specifiers)) return;
    const state = ensureCacheLoaded();
    const prev = state.ast_cache[cacheKey];
    if (Array.isArray(prev) && prev.length === specifiers.length && prev.every((v, i) => v === specifiers[i])) {
      return;
    }
    state.ast_cache[cacheKey] = specifiers;
    _cacheDirty = true;
  }

  function getRtPurityResult(cacheKey) {
    if (!useCache || !cacheKey) return undefined;
    const state = ensureCacheLoaded();
    if (!Object.hasOwn(state.rt_purity, cacheKey)) return undefined;
    stats.rt_purity_hits++;
    return state.rt_purity[cacheKey];
  }

  function setRtPurityResult(cacheKey, scanObj) {
    if (!useCache || !cacheKey) return;
    const state = ensureCacheLoaded();
    const prev = state.rt_purity[cacheKey];
    if (
      prev
      && prev.impureMatch === scanObj.impureMatch
      && prev.rawHitsCount === scanObj.rawHitsCount
      && prev.rawFirstHit === scanObj.rawFirstHit
    ) {
      return;
    }
    state.rt_purity[cacheKey] = scanObj;
    _cacheDirty = true;
  }

  function getInventory(opts = undefined) {
    if (!opts && _inventory) return _inventory;
    const inv = opts ? inventoryRepo(rootAbs, opts) : inventoryRepo(rootAbs);
    if (!opts) _inventory = inv;
    return inv;
  }

  function flush() {
    syncCachePaths();
    if (!shouldPersistCache()) return false;
    // Prune stat_cache entries for files no longer in repository inventory.
    if (_inventory && Array.isArray(_inventory.files)) {
      const liveRels = new Set(_inventory.files.map((abs) => relOf(abs)));
      for (const rel of Object.keys(_cacheState.stat_cache)) {
        if (!liveRels.has(rel)) delete _cacheState.stat_cache[rel];
      }
    } else if (_seenRels && _seenRels.size > 0) {
      for (const rel of Object.keys(_cacheState.stat_cache)) {
        if (!_seenRels.has(rel)) delete _cacheState.stat_cache[rel];
      }
    }
    try {
      assertNoSymlinkEscape(rootAbs, _cacheFileAbs);
      writeFileAtomicExcl(_cacheFileAbs, JSON.stringify(_cacheState) + '\n');
      _cacheExisted = true;
      _cacheDirty = false;
      return true;
    } catch {
      return false;
    }
  }

  return {
    repoRoot: rootAbs,
    configPath,
    readOnly: Boolean(readOnly),
    useCache: Boolean(useCache),
    fileBuffers,
    fileTexts,
    fileStats,
    fileHashes,
    strippedCode,
    stats,
    get config() { return _config; },
    set config(v) { _config = v; syncCachePaths(); },
    get inventory() { return _inventory; },
    set inventory(v) { _inventory = v; },
    get bundle() { return _bundle; },
    set bundle(v) { _bundle = v; },
    get cacheFilePath() { syncCachePaths(); return _cacheFileAbs; },
    get cacheFileRel() { syncCachePaths(); return _cacheFileRel; },
    getInventory,
    readBuffer,
    readText,
    lstatCached,
    getCachedStatMeta,
    setCachedStatMeta,
    sha256BufferCached,
    getSecretScanResult,
    setSecretScanResult,
    getBrandScanResult,
    setBrandScanResult,
    getHarmonyScanResult,
    setHarmonyScanResult,
    getJsImports,
    setJsImports,
    getRtPurityResult,
    setRtPurityResult,
    flush,
  };
}
