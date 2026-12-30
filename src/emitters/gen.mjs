/**
 * Deterministic codegen orchestrator (`spina gen`), ownership preflight,
 * strict managed obsolete cleanup, transactional rollback, and `INV_SPINA_CLEAN_GEN`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_PATHS, FORBIDDEN_LOCAL_GENERATORS, LOCK_SCHEMA_VERSION, SPINA_VERSION, artifactDomainKey, contractsDirRel, isManagedOutputPath, lockFileRel, managedOutputDirs, resolvePaths } from '../kernel/constants.mjs';
import { hasPhase0OptIn, loadSpinaConfig } from '../kernel/config.mjs';
import { generateCabi } from './gen-cabi.mjs';
import { generateDefaults } from './gen-defaults.mjs';
import { generateI18n } from './gen-i18n.mjs';
import { generateTokens } from './gen-tokens.mjs';
import { generateAdaptive } from './gen-adaptive.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit, hashContractsDir, inventoryRepo, isAllowedBenignRepoSymlink, sha256File, sha256String } from '../kernel/hash.mjs';
import { EXACT_BANNER_LINE_RE, EXACT_JSON_GENERATED_RE, isLockPatchCompatible, isPatchBannerEquivalent } from '../kernel/lifecycle.mjs';
import { checkVariances } from '../invariants/contract-guard.mjs';
import { computeUiSpecCompilersLock, getDeclaredCompilerEntries, verifyUiSpecCompilersAgainstLock } from '../invariants/token-sot.mjs';
import { isPlainObject, readJsonSafe, writeFileAtomicExcl } from '../kernel/utils.mjs';

function normalizeRel(rel) {
  const norm = path.posix.normalize(String(rel).split(path.sep).join('/'));
  if (!norm || norm === '.' || norm.startsWith('..') || path.isAbsolute(norm)) return null;
  return norm;
}

function hasExactBanner(normRel, content) {
  if (normRel.endsWith('.json')) {
    try {
      const obj = JSON.parse(content);
      return isPlainObject(obj) && typeof obj._generated === 'string' && EXACT_JSON_GENERATED_RE.test(obj._generated);
    } catch { return false; }
  }
  const lines = content.split(/\r?\n/, 2);
  return lines.some((l) => EXACT_BANNER_LINE_RE.test(l.trim()));
}

function isOwnedTarget(abs, normRel, prevGenMap, config = null) {
  let st;
  try {
    st = fs.lstatSync(abs);
  } catch (err) {
    if (err && err.code === 'ENOENT') return { owned: true, exists: false };
    return { owned: false, exists: true, reason: `cannot stat ${normRel}: ${err.message}` };
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    return { owned: false, exists: true, reason: `${normRel} is not a regular file` };
  }
  const actualSha = sha256File(abs);
  const locked = Object.hasOwn(prevGenMap, normRel);
  if (locked && typeof prevGenMap[normRel] === 'string' && prevGenMap[normRel] === actualSha) {
    return { owned: true, exists: true };
  }
  if (locked) {
    return { owned: false, exists: true, reason: `managed artifact "${normRel}" has local edits (hash differs from spina.lock)` };
  }
  if (isManagedOutputPath(normRel, config) && hasExactBanner(normRel, fs.readFileSync(abs, 'utf8'))) {
    return { owned: true, exists: true };
  }
  return { owned: false, exists: true, reason: `refusing to overwrite unowned existing file "${normRel}"` };
}

/** Load `contracts/tokens.json` plus optional `dtcg-extended` themes/palettes/contrast pairs. */
export function loadTokensBundle(repoRoot, config) {
  const cDirRel = contractsDirRel(config);
  const tokRel = `${cDirRel}/tokens.json`;
  const tok = readJsonSafe(path.join(repoRoot, tokRel), tokRel, { rejectDuplicateKeys: true });
  if (!tok.ok) throw new Error(tok.error);
  const themes = {};
  let contrastPairs = null;
  let variances = null;
  let variancesOk = true;
  let variancesErrors = [];
  if (config.contracts.tokens === 'dtcg-extended') {
    const seenThemeNorms = new Map();
    for (const subDir of ['themes', 'palettes']) {
      const dirRel = `${cDirRel}/tokens/${subDir}`;
      const dirAbs = path.join(repoRoot, cDirRel, 'tokens', subDir);
      let hasDir = false;
      try {
        assertNoSymlinkEscape(repoRoot, dirAbs);
        hasDir = fs.lstatSync(dirAbs).isDirectory();
      } catch (err) {
        if (!err || err.code !== 'ENOENT') throw err;
      }
      if (!hasDir) continue;
      const entries = fs.readdirSync(dirAbs).filter((f) => f.endsWith('.json')).sort(cmpCodeUnit);
      for (const file of entries) {
        const themeRel = `${dirRel}/${file}`;
        const stem = file.slice(0, -5);
        const normStem = stem.replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
        if (seenThemeNorms.has(normStem)) {
          throw new Error(`Duplicate theme/palette name "${themeRel}" collides with "${seenThemeNorms.get(normStem)}"`);
        }
        seenThemeNorms.set(normStem, themeRel);
        const abs = assertNoSymlinkEscape(repoRoot, path.join(dirAbs, file));
        const loaded = readJsonSafe(abs, themeRel, { rejectDuplicateKeys: true });
        if (!loaded.ok) throw new Error(loaded.error);
        themes[stem] = loaded.value;
      }
    }
    const contrastRel = `${cDirRel}/tokens/contrast-pairs.json`;
    const contrastAbs = path.join(repoRoot, contrastRel);
    let hasContrast = false;
    try {
      assertNoSymlinkEscape(repoRoot, contrastAbs);
      const st = fs.lstatSync(contrastAbs);
      if (!st.isFile()) throw new Error(`${contrastRel} must be a regular file`);
      hasContrast = true;
    } catch (err) {
      if (!err || err.code !== 'ENOENT') throw err;
    }
    if (hasContrast) {
      const cLoaded = readJsonSafe(contrastAbs, contrastRel, { rejectDuplicateKeys: true });
      if (!cLoaded.ok) throw new Error(cLoaded.error);
      contrastPairs = cLoaded.value;
      const varRes = checkVariances(repoRoot, config);
      variances = varRes.variances ?? [];
      variancesOk = varRes.ok;
      variancesErrors = varRes.errors ?? [];
    }
  }
  return { tokensDoc: tok.value, themes, contrastPairs, variances, variancesOk, variancesErrors };
}

export function buildAllArtifacts(repoRoot, config) {
  const { files: contractFiles, contractSha256, docs: docFiles, docsSha256, domains } = hashContractsDir(repoRoot, config);
  const cDirRel = contractsDirRel(config);
  const lockRel = lockFileRel(config);
  const outputs = [];

  if (config.contracts.tokens === 'dtcg' || config.contracts.tokens === 'dtcg-extended') {
    const { tokensDoc, themes, contrastPairs, variances, variancesOk, variancesErrors } = loadTokensBundle(repoRoot, config);
    outputs.push(...generateTokens(config, tokensDoc, domains.tokens_sha256, {
      themes,
      contrastPairs,
      variances,
      variancesOk,
      variancesErrors,
    }));
  }
  if (config.contracts.i18n === 'json') {
    outputs.push(...generateI18n(config, repoRoot, domains.i18n_sha256));
  }
  const schRel = `${cDirRel}/schema_v1.json`;
  const sch = readJsonSafe(path.join(repoRoot, schRel), schRel, { rejectDuplicateKeys: true });
  if (!sch.ok) throw new Error(sch.error);
  outputs.push(...generateDefaults(config, sch.value, domains.schema_sha256));
  outputs.push(...generateCabi(config, domains.abi_sha256));
  if (config.adaptive?.enabled) {
    const adpRel = config.adaptive.contract ?? `${cDirRel}/adaptive.json`;
    const adpAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, adpRel));
    const adp = readJsonSafe(adpAbs, adpRel, { rejectDuplicateKeys: true });
    if (!adp.ok) throw new Error(adp.error);
    outputs.push(...generateAdaptive(config, adp.value, domains.adaptive_sha256));
  }

  outputs.sort((a, b) => cmpCodeUnit(a.relPath, b.relPath));

  // Emit deterministic, version-free generated/manifest.json listing all managed outputs + owning domain.
  const manifestRel = 'generated/manifest.json';
  const manifestEntries = [...outputs.map((o) => ({ path: o.relPath, domain: artifactDomainKey(o.relPath) ?? 'other' })), { path: manifestRel, domain: 'manifest' }]
    .sort((a, b) => cmpCodeUnit(a.path, b.path));
  outputs.push({
    relPath: manifestRel,
    content: JSON.stringify({ schema_version: 1, outputs: manifestEntries }, null, 2) + '\n',
  });
  outputs.sort((a, b) => cmpCodeUnit(a.relPath, b.relPath));

  const seenPaths = new Set();
  const generatedHashes = Object.create(null);
  for (const item of outputs) {
    if (seenPaths.has(item.relPath)) throw new Error(`Duplicate generated output path collision: ${item.relPath}`);
    seenPaths.add(item.relPath);
    generatedHashes[item.relPath] = sha256String(item.content);
  }

  const lockLoaded = readJsonSafe(path.join(repoRoot, lockRel), lockRel, { allowMissing: true });
  if (!lockLoaded.ok) throw new Error(lockLoaded.error);
  const existingLock = lockLoaded.value;
  const previousGeneratedMap = Object.create(null);
  if (existingLock && isPlainObject(existingLock.generated)) {
    for (const [k, v] of Object.entries(existingLock.generated)) {
      const nk = normalizeRel(k);
      if (nk) previousGeneratedMap[nk] = v;
    }
  }
  const prebuiltArtifacts = existingLock && isPlainObject(existingLock.prebuilt_artifacts) ? existingLock.prebuilt_artifacts : {};
  let previousPaths = null;
  if (existingLock && isPlainObject(existingLock.paths)) {
    const merged = { ...DEFAULT_PATHS };
    for (const k of Object.keys(DEFAULT_PATHS)) {
      if (typeof existingLock.paths[k] === 'string') {
        const nr = normalizeRel(existingLock.paths[k]).replace(/\/+$/, '');
        if (nr) merged[k] = nr;
      }
    }
    previousPaths = merged;
  }
  const curPaths = resolvePaths(config);
  const lockPaths = { ...curPaths };
  if (!config.platforms.includes('tui') && lockPaths.tui === DEFAULT_PATHS.tui) {
    delete lockPaths.tui;
  }
  const hasNonDefaultPaths = Object.keys(lockPaths).some((k) => lockPaths[k] !== DEFAULT_PATHS[k]);

  const hasUiSpecCompilers = Object.keys(config.ui_spec?.compilers ?? {}).length > 0;
  let uiSpecCompilersLock = null;
  if (hasUiSpecCompilers) {
    const compRes = computeUiSpecCompilersLock(repoRoot, config);
    if (!compRes.ok) throw new Error(compRes.errors.join('; '));
    uiSpecCompilersLock = compRes.compilers;
  }

  const lockObj = {
    lock_schema_version: LOCK_SCHEMA_VERSION,
    spina_version: SPINA_VERSION,
    contract_sha256: contractSha256,
    ...(docsSha256 !== null ? { docs_sha256: docsSha256 } : {}),
    domains,
    contracts: contractFiles,
    ...(docsSha256 !== null ? { docs: docFiles } : {}),
    ...(hasNonDefaultPaths ? { paths: lockPaths } : {}),
    ...(uiSpecCompilersLock ? { ui_spec_compilers: uiSpecCompilersLock } : {}),
    generated: generatedHashes,
    prebuilt_artifacts: prebuiltArtifacts,
  };
  return { outputs, lockObj, lockContent: JSON.stringify(lockObj, null, 2) + '\n', contractSha256, docsSha256, domains, existingLock, previousGeneratedMap, previousPaths };
}

function isOwnedLockFile(abs, lockRel) {
  let st;
  try {
    st = fs.lstatSync(abs);
  } catch (err) {
    if (err && err.code === 'ENOENT') return { owned: true };
    return { owned: false, reason: `cannot stat ${lockRel}: ${err.message}` };
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    return { owned: false, reason: `${lockRel} is not a regular file` };
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
  } catch (err) {
    return { owned: false, reason: `refusing to overwrite unowned existing file "${lockRel}" (invalid JSON: ${err.message})` };
  }
  const hasSpinaLockHeader = Number.isInteger(parsed.lock_schema_version) || typeof parsed.spina_version === 'string';
  if (!isPlainObject(parsed) || !hasSpinaLockHeader || !isPlainObject(parsed.generated) || typeof parsed.contract_sha256 !== 'string') {
    return { owned: false, reason: `refusing to overwrite unowned existing file "${lockRel}" (not a Spina lockfile)` };
  }
  return { owned: true };
}

export function runGen(repoRoot, { check = false, configPath = null } = {}) {
  const cfgResult = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgResult.ok) return { ok: false, errors: cfgResult.errors, written: [], drifted: [] };
  const lockRel = lockFileRel(cfgResult.config);

  if (!check) {
    try {
      const lockAbsPre = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, lockRel));
      const lockOwn = isOwnedLockFile(lockAbsPre, lockRel);
      if (!lockOwn.owned) return { ok: false, errors: [lockOwn.reason], written: [], drifted: [] };
    } catch (err) {
      return { ok: false, errors: [err.message], written: [], drifted: [] };
    }
  }

  let bundle;
  try {
    bundle = buildAllArtifacts(repoRoot, cfgResult.config);
  } catch (err) {
    return { ok: false, errors: [err.message], written: [], drifted: [] };
  }
  if (check) {
    const clean = checkCleanGen(repoRoot, cfgResult.config, bundle);
    return { ok: clean.ok, errors: clean.errors, written: [], drifted: clean.drifted, lock: bundle.lockObj };
  }

  const currentSet = new Set(bundle.outputs.map((o) => o.relPath));
  const conflicts = [];
  const toDelete = [];

  // P0 #1: Ownership preflight for every write target BEFORE touching disk.
  for (const item of bundle.outputs) {
    try {
      const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, item.relPath));
      const own = isOwnedTarget(abs, item.relPath, bundle.previousGeneratedMap, cfgResult.config);
      if (!own.owned) conflicts.push(own.reason);
    } catch (err) {
      conflicts.push(err.message);
    }
  }

  // P0 #2: Strict managed obsolete cleanup — preserve lock entry on user-edited conflicts!
  const prevCfg = bundle.previousPaths ? { paths: bundle.previousPaths } : null;
  const isPrevManaged = (rel) => isManagedOutputPath(rel, cfgResult.config) || isManagedOutputPath(rel, prevCfg);
  for (const oldRel of Object.keys(bundle.previousGeneratedMap).sort(cmpCodeUnit)) {
    if (currentSet.has(oldRel)) continue;
    if (!isPrevManaged(oldRel)) continue;
    try {
      const oldAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, oldRel));
      let st;
      try {
        st = fs.lstatSync(oldAbs);
      } catch (err) {
        if (err && err.code === 'ENOENT') continue;
        throw err;
      }
      if (!st.isFile()) {
        conflicts.push(`Obsolete managed path "${oldRel}" is not a regular file`);
        continue;
      }
      const expectedSha = bundle.previousGeneratedMap[oldRel];
      if (typeof expectedSha !== 'string' || sha256File(oldAbs) !== expectedSha) {
        conflicts.push(`Conflict: obsolete managed artifact "${oldRel}" was locally edited; reconcile before deleting`);
        continue;
      }
      toDelete.push({ rel: oldRel, abs: oldAbs });
    } catch (err) {
      conflicts.push(err.message);
    }
  }
  if (conflicts.length > 0) {
    return { ok: false, errors: conflicts, written: [], drifted: [] };
  }

  // Transactional apply with rollback snapshots.
  const outByPath = new Map(bundle.outputs.map((o) => [o.relPath, o.content]));
  const allDiskMatchLock = Boolean(bundle.existingLock && isPlainObject(bundle.existingLock.generated))
    && bundle.outputs.every((o) => {
      try {
        const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, o.relPath));
        return fs.lstatSync(abs).isFile() && sha256File(abs) === bundle.existingLock.generated[o.relPath];
      } catch {
        return false;
      }
    });
  const patchBannerOk = allDiskMatchLock && toDelete.length === 0 && isLockPatchCompatible(bundle.existingLock, bundle.lockObj, (rel, lockedSha, dv, bv) => {
    const genText = outByPath.get(rel);
    if (genText === undefined) return false;
    try {
      const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, rel));
      const diskText = fs.readFileSync(abs, 'utf8');
      if (sha256String(diskText) !== lockedSha) return false;
      return isPatchBannerEquivalent(rel, diskText, genText, dv, bv);
    } catch {
      return false;
    }
  });
  if (patchBannerOk) {
    return { ok: true, errors: [], written: [], drifted: [], lock: bundle.existingLock, count: bundle.outputs.length };
  }

  const backups = [];
  const written = [];
  try {
    for (const item of bundle.outputs) {
      const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, item.relPath));
      const existed = fs.existsSync(abs);
      const prevContent = existed ? fs.readFileSync(abs) : null;
      if (prevContent && prevContent.equals(Buffer.from(item.content, 'utf8'))) continue;
      backups.push({ rel: item.relPath, abs, prevContent });
      writeFileAtomicExcl(abs, item.content);
      written.push(item.relPath);
    }
    for (const del of toDelete) {
      const safeDel = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, del.rel));
      const stageDel = path.join(path.dirname(safeDel), `.spina-del-${process.pid}-${Math.random().toString(16).slice(2, 10)}`);
      fs.renameSync(safeDel, stageDel);
      let snap;
      try {
        const st = fs.lstatSync(stageDel);
        if (!st.isFile()) throw new Error(`Obsolete managed artifact "${del.rel}" is no longer a regular file`);
        if (sha256File(stageDel) !== bundle.previousGeneratedMap[del.rel]) {
          throw new Error(`Conflict: obsolete managed artifact "${del.rel}" changed during generation`);
        }
        snap = fs.readFileSync(stageDel);
      } catch (err) {
        try { fs.renameSync(stageDel, safeDel); } catch {}
        throw err;
      }
      backups.push({ rel: del.rel, abs: safeDel, prevContent: snap });
      fs.rmSync(stageDel, { force: true });
      written.push(`removed:${del.rel}`);
    }
    const lockAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, lockRel));
    const prevLock = fs.existsSync(lockAbs) ? fs.readFileSync(lockAbs) : null;
    if (!prevLock || !prevLock.equals(Buffer.from(bundle.lockContent, 'utf8'))) {
      backups.push({ rel: lockRel, abs: lockAbs, prevContent: prevLock });
      writeFileAtomicExcl(lockAbs, bundle.lockContent);
      written.push(lockRel);
    }
  } catch (err) {
    const rbErrs = [];
    for (let i = backups.length - 1; i >= 0; i--) {
      const b = backups[i];
      try {
        const safeRb = assertNoSymlinkEscape(repoRoot, b.rel ? path.join(repoRoot, b.rel) : b.abs);
        if (b.prevContent === null) fs.rmSync(safeRb, { force: true });
        else writeFileAtomicExcl(safeRb, b.prevContent);
      } catch (re) { rbErrs.push(`rollback failed for ${b.abs}: ${re.message}`); }
    }
    return { ok: false, errors: [err.message, ...rbErrs], written: [], drifted: [] };
  }
  return { ok: true, errors: [], written, drifted: [], lock: bundle.lockObj, count: bundle.outputs.length };
}

export function checkCleanGen(repoRoot, config, prebuiltBundle = null, inventory = null) {
  const errors = [];
  const drifted = [];
  const cDirRel = contractsDirRel(config);
  const lockRel = lockFileRel(config);
  const inv = inventory ?? inventoryRepo(repoRoot, { topLevelIgnore: new Set() });

  for (const sym of inv.symlinks) {
    if (isAllowedBenignRepoSymlink(repoRoot, sym, config)) continue;
    errors.push(`INV_SPINA_CLEAN_GEN: symlink forbidden inside repository: ${path.relative(repoRoot, sym).split(path.sep).join('/')}`);
  }
  const declaredCompilerEntries = getDeclaredCompilerEntries(config);
  for (const abs of [...inv.files, ...inv.symlinks]) {
    if (!FORBIDDEN_LOCAL_GENERATORS.includes(path.basename(abs))) continue;
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (declaredCompilerEntries.has(rel)) continue;
    errors.push(`INV_SPINA_CLEAN_GEN: forbidden local generator fork "${rel}"`);
  }
  const orphanAdaptive = path.join(repoRoot, cDirRel, 'adaptive.json');
  if (!config.adaptive?.enabled && fs.existsSync(orphanAdaptive)) {
    errors.push(`INV_SPINA_CLEAN_GEN: ${cDirRel}/adaptive.json exists but [adaptive] is not enabled in spina.toml — enable [adaptive] or remove unused contract`);
  }

  let bundle = prebuiltBundle;
  if (!bundle) {
    try {
      bundle = buildAllArtifacts(repoRoot, config);
    } catch (err) {
      return { ok: false, errors: [...errors, err.message], drifted };
    }
  }

  const currentSet = new Set(bundle.outputs.map((o) => o.relPath));
  const prevCfg = bundle.previousPaths ? { paths: bundle.previousPaths } : null;
  const isPrevManaged = (rel) => isManagedOutputPath(rel, config) || isManagedOutputPath(rel, prevCfg);
  for (const oldRel of Object.keys(bundle.previousGeneratedMap).sort(cmpCodeUnit)) {
    if (isPrevManaged(oldRel) && !currentSet.has(oldRel) && fs.existsSync(path.join(repoRoot, oldRel))) {
      drifted.push(oldRel);
      errors.push(`Obsolete generated artifact remains on disk: ${oldRel}`);
    }
  }
  // Reject unexpected extra files across ALL dedicated Spina managed output directories.
  const managedDirs = managedOutputDirs(config);
  for (const abs of inv.files) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (managedDirs.some((d) => rel.startsWith(d)) && !currentSet.has(rel)) {
      drifted.push(rel);
      errors.push(`INV_SPINA_CLEAN_GEN: unexpected extra file in managed output dir: ${rel}`);
    }
  }

  let compCheck = null;
  try {
    const lockPath = path.join(repoRoot, lockRel);
    let diskLock = null;
    let diskLockText = null;
    const outByPath = new Map(bundle.outputs.map((o) => [o.relPath, o.content]));
    if (fs.existsSync(lockPath)) {
      assertNoSymlinkEscape(repoRoot, lockPath);
      diskLockText = fs.readFileSync(lockPath, 'utf8');
      try { diskLock = JSON.parse(diskLockText); } catch {}
    }
    const verifiedPatchFiles = new Set();
    const allowLegacy05x = !hasPhase0OptIn(config);
    const lockPatchOk = diskLock !== null && isLockPatchCompatible(diskLock, bundle.lockObj, (rel, lockedSha, dv, bv) => {
      const genText = outByPath.get(rel);
      if (genText === undefined) return false;
      try {
        const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, rel));
        if (!fs.lstatSync(abs).isFile()) return false;
        const diskText = fs.readFileSync(abs, 'utf8');
        if (sha256String(diskText) !== lockedSha) return false;
        if (!isPatchBannerEquivalent(rel, diskText, genText, dv, bv, { allowLegacy05x })) return false;
        verifiedPatchFiles.add(rel);
        return true;
      } catch {
        return false;
      }
    }, { allowLegacy05x });
    if (Object.keys(config.ui_spec?.compilers ?? {}).length > 0) {
      compCheck = verifyUiSpecCompilersAgainstLock(repoRoot, config, diskLock);
      if (!compCheck.ok) errors.push(...compCheck.errors);
    }

    for (const item of bundle.outputs) {
      let repoTarget;
      try {
        repoTarget = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, item.relPath));
      } catch (err) {
        drifted.push(item.relPath);
        errors.push(err.message);
        continue;
      }
      if (!fs.existsSync(repoTarget)) {
        drifted.push(item.relPath);
        errors.push(`Missing generated artifact: ${item.relPath}`);
        continue;
      }
      if (!fs.readFileSync(repoTarget).equals(Buffer.from(item.content, 'utf8'))) {
        if (!(lockPatchOk && verifiedPatchFiles.has(item.relPath))) {
          drifted.push(item.relPath);
          errors.push(`Byte-diff drift in generated artifact: ${item.relPath}`);
        }
      }
    }
    if (!fs.existsSync(lockPath)) {
      drifted.push(lockRel);
      errors.push(`Missing ${lockRel}`);
    } else if (diskLockText !== bundle.lockContent && !lockPatchOk) {
      drifted.push(lockRel);
      errors.push(`${lockRel} is out of sync with ${cDirRel}/ or lock_schema_version`);
    }
  } catch (err) {
    errors.push(err.message);
  }

  return { ok: errors.length === 0, errors, drifted, contractSha256: bundle.contractSha256, compCheck, bundle };
}
