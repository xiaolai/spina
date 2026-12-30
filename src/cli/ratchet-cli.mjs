/**
 * Monotonic ratchet lifecycle CLI helpers:
 *   - `ratchetInit`    (measures over-ceiling stores/Go files only, schema_version: 1)
 *   - `ratchetStatus`  (cap vs measured LOC vs headroom vs reclaimable total)
 *   - `ratchetTighten` (strictly monotonic via Rattle-proved `tightenRatchetCap`)
 */

import fs from 'node:fs';
import path from 'node:path';
import { LIMITS, RATCHET_V2_DEFAULTS, RATCHET_V2_METRICS, configFileRel } from '../kernel/constants.mjs';
import { copyConfigFlags, loadSpinaConfig } from '../kernel/config.mjs';
import { scanStoreAndGoLocs, scanStoreClustersV2, validateRatchetObject } from '../invariants/check-ratchet.mjs';
import { assertNoSymlinkEscape, formatSpinaToml } from '../kernel/hash.mjs';
import { tightenRatchetCap } from '../kernel/lifecycle.mjs';
import { cmpCodeUnit, readJsonSafe, writeFileAtomicExcl } from '../kernel/utils.mjs';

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

export function buildRatchetV2Doc(v2Scan, goScan = null) {
  const storeClusters = {};
  for (const [ck, grp] of [...v2Scan.clusters.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
    const over = {};
    for (const mk of RATCHET_V2_METRICS) {
      if (grp.metrics[mk] > RATCHET_V2_DEFAULTS[mk]) over[mk] = grp.metrics[mk];
    }
    if (Object.keys(over).length > 0) storeClusters[ck] = sortObj(over);
  }
  const goFiles = {};
  if (goScan) {
    for (const [k, loc] of goScan.goFileLocs.entries()) {
      if (loc > LIMITS.GO_DAEMON_FILE_LOC) goFiles[k] = loc;
    }
  }
  return {
    schema_version: 2,
    store_clusters: sortObj(storeClusters),
    go_files: sortObj(goFiles),
  };
}

export function ratchetInit(repoRoot, { dryRun = false, configPath = null } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  const cfgRel = configFileRel(config);
  const relFile = config.guards.ratchet_file || 'spina.ratchet.json';
  const ratchetMode = config.guards?.ratchet_mode ?? 'v1';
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
  let doc;
  if (ratchetMode === 'v2') {
    const v2Scan = scanStoreClustersV2(repoRoot, config);
    if (v2Scan.readErrors.length > 0) return { ok: false, errors: v2Scan.readErrors };
    doc = buildRatchetV2Doc(v2Scan, scan);
  } else {
    doc = buildRatchetDoc(scan);
  }
  const entryCount = ratchetMode === 'v2'
    ? Object.values(doc.store_clusters).reduce((acc, m) => acc + Object.keys(m).length, 0) + Object.keys(doc.go_files).length
    : Object.keys(doc.store_files).length + Object.keys(doc.store_aggregates).length + Object.keys(doc.go_files).length;
  const onboardingCmd = `git add ${relFile} ${cfgRel} && git commit -m "chore(spina): establish baseline ratchet (${relFile})"`;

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

  const tomlPath = path.join(repoRoot, cfgRel);
  let prevToml = null;
  try {
    assertNoSymlinkEscape(repoRoot, tomlPath);
    prevToml = fs.readFileSync(tomlPath, 'utf8');
    writeFileAtomicExcl(absFile, JSON.stringify(doc, null, 2) + '\n');
    if (!config.guards.ratchet_file) {
      const updated = copyConfigFlags(config, { ...config, guards: { ...config.guards, ratchet_file: relFile } });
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

export function ratchetStatus(repoRoot, { configPath = null } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot, { configPath });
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
  const isV2 = loaded.value.schema_version === 2 || (config.guards?.ratchet_mode === 'v2');
  const v2Scan = isV2 ? scanStoreClustersV2(repoRoot, config) : null;
  if (v2Scan && v2Scan.readErrors.length > 0) return { ok: false, errors: v2Scan.readErrors };
  const lookup = measureLookup(scan);
  const entries = [];
  let reclaimable = 0;
  let okCount = 0;
  let tightCount = 0;
  let overCount = 0;
  let goneCount = 0;

  if (loaded.value.store_clusters && v2Scan) {
    for (const ck of Object.keys(loaded.value.store_clusters).sort(cmpCodeUnit)) {
      const mCaps = loaded.value.store_clusters[ck];
      const grp = v2Scan.clusters.get(ck);
      for (const mk of Object.keys(mCaps).sort(cmpCodeUnit)) {
        const cap = mCaps[mk];
        const measured = grp ? grp.metrics[mk] : undefined;
        if (measured === undefined) {
          goneCount++;
          reclaimable += cap;
          entries.push({ section: 'store_clusters', key: `${ck}.${mk}`, cap, measured: null, headroom: null, status: 'GONE' });
          continue;
        }
        const headroom = cap - measured;
        let status = 'OK';
        if (measured > cap) { status = 'OVER_CAP'; overCount++; }
        else if (measured < cap) { status = 'TIGHTENABLE'; tightCount++; reclaimable += headroom; }
        else okCount++;
        entries.push({ section: 'store_clusters', key: `${ck}.${mk}`, cap, measured, headroom, status });
      }
    }
  }
  for (const section of (loaded.value.schema_version === 2 ? ['go_files'] : ['store_files', 'store_aggregates', 'go_files'])) {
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

export function ratchetTighten(repoRoot, { dryRun = false, configPath = null } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot, { configPath });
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

  if (loaded.value.schema_version === 2) {
    const v2Scan = scanStoreClustersV2(repoRoot, config);
    if (v2Scan.readErrors.length > 0) return { ok: false, errors: v2Scan.readErrors };
    const next = { schema_version: 2, store_clusters: {}, go_files: {} };
    const lowered = [];
    const removed = [];
    const unchanged = [];
    for (const ck of Object.keys(loaded.value.store_clusters ?? {}).sort(cmpCodeUnit)) {
      const mCaps = loaded.value.store_clusters[ck];
      const grp = v2Scan.clusters.get(ck);
      const nextMetrics = {};
      for (const mk of Object.keys(mCaps).sort(cmpCodeUnit)) {
        const prevCap = mCaps[mk];
        const measured = grp ? grp.metrics[mk] : undefined;
        const ceil = RATCHET_V2_DEFAULTS[mk];
        if (measured === undefined) {
          removed.push({ section: 'store_clusters', key: `${ck}.${mk}`, prev_cap: prevCap, reason: 'gone' });
          continue;
        }
        if (prevCap > ceil && measured <= ceil) {
          removed.push({ section: 'store_clusters', key: `${ck}.${mk}`, prev_cap: prevCap, measured, reason: 'under_ceiling' });
          continue;
        }
        const newCap = tightenRatchetCap(prevCap, measured);
        nextMetrics[mk] = newCap;
        if (newCap < prevCap) lowered.push({ section: 'store_clusters', key: `${ck}.${mk}`, prev_cap: prevCap, new_cap: newCap, delta: newCap - prevCap });
        else unchanged.push({ section: 'store_clusters', key: `${ck}.${mk}`, cap: newCap });
      }
      if (Object.keys(nextMetrics).length > 0) next.store_clusters[ck] = sortObj(nextMetrics);
    }
    next.store_clusters = sortObj(next.store_clusters);
    for (const key of Object.keys(loaded.value.go_files ?? {}).sort(cmpCodeUnit)) {
      const prevCap = loaded.value.go_files[key];
      const measured = lookup.go_files(key);
      if (measured === undefined) {
        removed.push({ section: 'go_files', key, prev_cap: prevCap, reason: 'gone' });
        continue;
      }
      if (prevCap > LIMITS.GO_DAEMON_FILE_LOC && measured <= LIMITS.GO_DAEMON_FILE_LOC) {
        removed.push({ section: 'go_files', key, prev_cap: prevCap, measured_loc: measured, reason: 'under_ceiling' });
        continue;
      }
      const newCap = tightenRatchetCap(prevCap, measured);
      next.go_files[key] = newCap;
      if (newCap < prevCap) lowered.push({ section: 'go_files', key, prev_cap: prevCap, new_cap: newCap, delta: newCap - prevCap });
      else unchanged.push({ section: 'go_files', key, cap: newCap });
    }
    next.go_files = sortObj(next.go_files);
    if (!dryRun && (lowered.length > 0 || removed.length > 0)) {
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
