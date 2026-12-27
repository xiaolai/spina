/**
 * Monotonic ratchet lifecycle CLI helpers:
 *   - `ratchetInit`    (measures over-ceiling stores/Go files only, schema_version: 1)
 *   - `ratchetStatus`  (cap vs measured LOC vs headroom vs reclaimable total)
 *   - `ratchetTighten` (strictly monotonic via Rattle-proved `tightenRatchetCap`)
 */

import fs from 'node:fs';
import path from 'node:path';
import { LIMITS } from './constants.mjs';
import { loadSpinaConfig } from './config.mjs';
import { scanStoreAndGoLocs, validateRatchetObject } from './check-ratchet.mjs';
import { assertNoSymlinkEscape, formatSpinaToml } from './hash.mjs';
import { tightenRatchetCap } from './lifecycle.mjs';
import { cmpCodeUnit, readJsonSafe, writeFileAtomicExcl } from './utils.mjs';

function sortObj(obj) {
  return Object.fromEntries(Object.keys(obj).sort(cmpCodeUnit).map((k) => [k, obj[k]]));
}

function normalizeLookupKey(section, key) {
  if (section === 'store_aggregates') return key;
  return path.posix.normalize(key.replace(/\\/g, '/'));
}

function measureLookup(scan) {
  return {
    store_files: (k) => scan.storeFileLocs.get(normalizeLookupKey('store_files', k)),
    store_aggregates: (k) => scan.storeGroups.get(k)?.total ?? scan.legacyGroups.get(k)?.total,
    go_files: (k) => scan.goFileLocs.get(normalizeLookupKey('go_files', k)),
  };
}

function ceilingFor(section) {
  if (section === 'store_files') return LIMITS.NATIVE_STORE_FILE_LOC;
  if (section === 'store_aggregates') return LIMITS.NATIVE_STORE_AGG_LOC;
  return LIMITS.GO_DAEMON_FILE_LOC;
}

export function buildRatchetDoc(scan) {
  const storeFiles = {};
  const storeAggregates = {};
  const goFiles = {};
  for (const [k, loc] of scan.storeFileLocs.entries()) {
    if (loc > LIMITS.NATIVE_STORE_FILE_LOC) storeFiles[k] = loc;
  }
  for (const [k, grp] of scan.storeGroups.entries()) {
    if (grp.total > LIMITS.NATIVE_STORE_AGG_LOC) storeAggregates[k] = grp.total;
  }
  for (const [k, loc] of scan.goFileLocs.entries()) {
    if (loc > LIMITS.GO_DAEMON_FILE_LOC) goFiles[k] = loc;
  }
  return {
    schema_version: 1,
    store_files: sortObj(storeFiles),
    store_aggregates: sortObj(storeAggregates),
    go_files: sortObj(goFiles),
  };
}

export function ratchetInit(repoRoot, { dryRun = false } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot);
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  const relFile = config.guards.ratchet_file || 'spina.ratchet.json';
  let absFile;
  try {
    absFile = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, relFile));
  } catch (err) {
    return { ok: false, errors: [err.message] };
  }
  if (fs.existsSync(absFile)) {
    return {
      ok: false,
      errors: [`${relFile} already exists; use "spina ratchet tighten" to shrink caps monotonically.`],
    };
  }
  const scan = scanStoreAndGoLocs(repoRoot, config);
  if (scan.readErrors.length > 0) return { ok: false, errors: scan.readErrors };
  const doc = buildRatchetDoc(scan);
  const entryCount = Object.keys(doc.store_files).length + Object.keys(doc.store_aggregates).length + Object.keys(doc.go_files).length;
  const onboardingCmd = `git add ${relFile} spina.toml && git commit -m "chore(spina): establish baseline ratchet (${relFile})"`;

  if (dryRun) {
    return {
      ok: true,
      dry_run: true,
      ratchet_file: relFile,
      entry_count: entryCount,
      ratchet: doc,
      next_step: onboardingCmd,
      errors: [],
    };
  }

  const tomlPath = path.join(repoRoot, 'spina.toml');
  let prevToml = null;
  try {
    assertNoSymlinkEscape(repoRoot, tomlPath);
    prevToml = fs.readFileSync(tomlPath, 'utf8');
    writeFileAtomicExcl(absFile, JSON.stringify(doc, null, 2) + '\n');
    if (!config.guards.ratchet_file) {
      const updated = { ...config, guards: { ...config.guards, ratchet_file: relFile } };
      Object.defineProperty(updated, '_explicitTcc', { value: config._explicitTcc });
      Object.defineProperty(updated, '_hasAdaptiveSec', { value: config._hasAdaptiveSec });
      Object.defineProperty(updated, '_hasPathsSec', { value: config._hasPathsSec });
      Object.defineProperty(updated, '_hasTargetsSec', { value: config._hasTargetsSec });
      writeFileAtomicExcl(tomlPath, formatSpinaToml(updated));
    }
  } catch (err) {
    try { fs.rmSync(absFile, { force: true }); } catch {}
    if (prevToml !== null && !config.guards.ratchet_file) {
      try { writeFileAtomicExcl(tomlPath, prevToml); } catch {}
    }
    return { ok: false, errors: [err.message] };
  }

  return {
    ok: true,
    dry_run: false,
    ratchet_file: relFile,
    entry_count: entryCount,
    ratchet: doc,
    next_step: onboardingCmd,
    errors: [],
  };
}

function resolveRatchetPath(repoRoot, config) {
  const rel = config.guards.ratchet_file || 'spina.ratchet.json';
  const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, rel));
  return { rel, abs };
}

export function ratchetStatus(repoRoot) {
  const cfgRes = loadSpinaConfig(repoRoot);
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  let rp;
  try { rp = resolveRatchetPath(repoRoot, config); } catch (err) { return { ok: false, errors: [err.message] }; }
  const loaded = readJsonSafe(rp.abs, rp.rel, { rejectDuplicateKeys: true, allowMissing: true });
  if (!loaded.ok) return { ok: false, errors: [loaded.error] };
  if (loaded.missing) {
    if (config.guards.ratchet_file) {
      return {
        ok: false,
        ratchet_file: rp.rel,
        entries: [],
        summary: { total: 0, ok: 0, tightenable: 0, over_cap: 0, gone: 0, reclaimable_loc: 0 },
        errors: [`INV_ONE_OWNER_RATCHET: configured guards.ratchet_file "${rp.rel}" is missing`],
      };
    }
    return {
      ok: true,
      ratchet_file: null,
      entries: [],
      summary: { total: 0, ok: 0, tightenable: 0, over_cap: 0, gone: 0, reclaimable_loc: 0 },
      errors: [],
    };
  }
  const shapeErr = validateRatchetObject(loaded.value, rp.rel);
  if (shapeErr) return { ok: false, errors: [`INV_ONE_OWNER_RATCHET: ${shapeErr}`] };
  const scan = scanStoreAndGoLocs(repoRoot, config);
  if (scan.readErrors.length > 0) return { ok: false, errors: scan.readErrors };
  const lookup = measureLookup(scan);
  const entries = [];
  let reclaimable = 0;
  let okCount = 0;
  let tightCount = 0;
  let overCount = 0;
  let goneCount = 0;

  for (const section of ['store_files', 'store_aggregates', 'go_files']) {
    const map = loaded.value[section] ?? {};
    for (const key of Object.keys(map).sort(cmpCodeUnit)) {
      const cap = map[key];
      const measured = lookup[section](key);
      if (measured === undefined) {
        goneCount++;
        reclaimable += cap;
        entries.push({ section, key, cap, measured_loc: null, headroom: null, status: 'GONE' });
        continue;
      }
      const headroom = cap - measured;
      let status = 'OK';
      if (measured > cap) { status = 'OVER_CAP'; overCount++; }
      else if (measured < cap) { status = 'TIGHTENABLE'; tightCount++; reclaimable += headroom; }
      else okCount++;
      entries.push({ section, key, cap, measured_loc: measured, headroom, status });
    }
  }
  return {
    ok: overCount === 0,
    ratchet_file: rp.rel,
    schema_version: loaded.value.schema_version ?? null,
    entries,
    summary: {
      total: entries.length,
      ok: okCount,
      tightenable: tightCount,
      over_cap: overCount,
      gone: goneCount,
      reclaimable_loc: reclaimable,
    },
    errors: overCount > 0 ? [`${overCount} ratchet entry/entries exceed their cap`] : [],
  };
}

export function ratchetTighten(repoRoot, { dryRun = false } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot);
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  let rp;
  try { rp = resolveRatchetPath(repoRoot, config); } catch (err) { return { ok: false, errors: [err.message] }; }
  const loaded = readJsonSafe(rp.abs, rp.rel, { rejectDuplicateKeys: true });
  if (!loaded.ok) return { ok: false, errors: [loaded.error] };
  const shapeErr = validateRatchetObject(loaded.value, rp.rel);
  if (shapeErr) return { ok: false, errors: [`INV_ONE_OWNER_RATCHET: ${shapeErr}`] };
  const scan = scanStoreAndGoLocs(repoRoot, config);
  if (scan.readErrors.length > 0) return { ok: false, errors: scan.readErrors };
  const lookup = measureLookup(scan);

  const next = { schema_version: 1, store_files: {}, store_aggregates: {}, go_files: {} };
  const lowered = [];
  const removed = [];
  const unchanged = [];

  for (const section of ['store_files', 'store_aggregates', 'go_files']) {
    const map = loaded.value[section] ?? {};
    const ceil = ceilingFor(section);
    for (const key of Object.keys(map).sort(cmpCodeUnit)) {
      const prevCap = map[key];
      const measured = lookup[section](key);
      if (measured === undefined) {
        removed.push({ section, key, prev_cap: prevCap, reason: 'gone' });
        continue;
      }
      if (prevCap > ceil && measured <= ceil) {
        removed.push({ section, key, prev_cap: prevCap, measured_loc: measured, reason: 'under_ceiling' });
        continue;
      }
      const newCap = tightenRatchetCap(prevCap, measured);
      next[section][key] = newCap;
      if (newCap < prevCap) lowered.push({ section, key, prev_cap: prevCap, new_cap: newCap, delta: newCap - prevCap });
      else unchanged.push({ section, key, cap: newCap });
    }
    next[section] = sortObj(next[section]);
  }

  if (!dryRun && (lowered.length > 0 || removed.length > 0 || loaded.value.schema_version !== 1)) {
    try { writeFileAtomicExcl(rp.abs, JSON.stringify(next, null, 2) + '\n'); }
    catch (err) { return { ok: false, errors: [err.message] }; }
  }
  return {
    ok: true,
    dry_run: dryRun,
    ratchet_file: rp.rel,
    lowered,
    removed,
    unchanged_count: unchanged.length,
    ratchet: next,
    errors: [],
  };
}
