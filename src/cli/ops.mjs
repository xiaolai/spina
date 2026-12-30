/**
 * Day-2 lifecycle operations: `diff` (3-way classifier), `upgrade`, `doctor`,
 * `status`, `adaptive status`, and `platform list`.
 * `diff`, `doctor`, `status`, `adaptive status`, and `platform list` are strictly read-only.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { LOCK_SCHEMA_VERSION, SPINA_VERSION, artifactDomainKey, configFileRel, contractsDirRel, isManagedOutputPath, lockFileRel, resolvePaths } from '../kernel/constants.mjs';
import { copyConfigFlags, hasPhase0OptIn, loadSpinaConfig } from '../kernel/config.mjs';
import { loadAdaptiveContract } from '../invariants/adaptive.mjs';
import { checkAdaptive } from '../invariants/check-adaptive.mjs';
import { buildAllArtifacts, runGen } from '../emitters/gen.mjs';
import { detectLocalRustTargets, verifyPlatformAbiRecord } from '../invariants/cell-matrix.mjs';
import { loadAndVerifyAbiIndex, resolveAbiIndexRel } from '../invariants/abi.mjs';
import { ratchetStatus } from './ratchet-cli.mjs';
import { getEvidenceStatus } from '../proofs/evidence.mjs';
import { assertNoSymlinkEscape, checkAbiManifestFreshness, formatSpinaToml, inventoryRepo, sha256String } from '../kernel/hash.mjs';
import { DRIFT_STATUS_NAMES, EXACT_BANNER_LINE_RE, EXACT_JSON_GENERATED_RE, classifyUpgradeDrift, cleanGitEnv, isCompatLegacy05xBanner, isLockPatchCompatible, isPatchBannerEquivalent, isSamePatchLineage, stripGeneratedBanner } from '../kernel/lifecycle.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe, writeFileAtomicExcl } from '../kernel/utils.mjs';

function hasBinary(cmd) {
  try { execFileSync('which', [cmd], { stdio: 'ignore' }); return true; } catch { return false; }
}

function hasSdkPath(sdkName) {
  if (process.platform !== 'darwin') return false;
  try {
    const out = execFileSync('xcrun', ['--sdk', sdkName, '--show-sdk-path'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    return Boolean(out && fs.existsSync(out));
  } catch { return false; }
}

function hasBannerExact(relPath, content) {
  if (relPath.endsWith('.json')) {
    try {
      const obj = JSON.parse(content);
      return isPlainObject(obj) && typeof obj._generated === 'string' && EXACT_JSON_GENERATED_RE.test(obj._generated);
    } catch { return false; }
  }
  return content.split(/\r?\n/, 2).some((l) => EXACT_BANNER_LINE_RE.test(l.trim()));
}

function resolveSecretCatalog() {
  const root = process.env.LEGION13_ROOT;
  const cand = root ? path.join(root, 'scripts', 'secret_patterns.json') : null;
  if (cand && fs.existsSync(cand)) return { status: 'FOUND', path: cand };
  const fallback = path.join(process.env.HOME || '', 'Legion-13', 'scripts', 'secret_patterns.json');
  if (fallback && fs.existsSync(fallback)) return { status: 'FOUND', path: fallback };
  return { status: 'UNPROVISIONED', path: null };
}

function latestLockCommit(repoRoot, lockRel = 'spina.lock') {
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'log', '-n', '1', '--format=%H%x1f%aI%x1f%s', '--', lockRel], {
      env: cleanGitEnv(), encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (!out) return null;
    const [sha, date, subject] = out.split('\x1f');
    return { sha, date, subject };
  } catch { return null; }
}

function inspectAbiFreshness(repoRoot, config) {
  if (config.archetype !== 'inproc' || config.core.bridge !== 'cabi-bytes') {
    return { applicable: false, status: 'NOT_APPLICABLE', verified_platforms: [], errors: [] };
  }
  const localAbs = path.join(repoRoot, 'generated', 'abi-verified.json');
  const loaded = readJsonSafe(localAbs, 'generated/abi-verified.json', { allowMissing: true });
  if (loaded.missing) {
    const idxRel = resolveAbiIndexRel(config);
    if (fs.existsSync(path.join(repoRoot, idxRel))) {
      const idxRes = loadAndVerifyAbiIndex(repoRoot, config, idxRel);
      if (!idxRes.ok) return { applicable: true, status: 'STALE', manifest_source: idxRel, verified_platforms: [], errors: idxRes.errors };
      return {
        applicable: true,
        status: idxRes.verified.length > 0 ? 'PASS' : (idxRes.nativePort.length > 0 ? 'PASS' : 'UNPROVISIONED'),
        manifest_source: idxRel,
        verified_platforms: idxRes.verified,
        native_port_platforms: idxRes.nativePort,
        errors: [],
      };
    }
    return { applicable: true, status: 'UNPROVISIONED', verified_platforms: [], errors: [] };
  }
  if (!loaded.ok) return { applicable: true, status: 'FAIL', verified_platforms: [], errors: [loaded.error] };
  const doc = loaded.value;
  let fresh;
  try {
    fresh = checkAbiManifestFreshness(doc, repoRoot, config);
  } catch (err) {
    return { applicable: true, status: 'FAIL', verified_platforms: [], errors: [err.message] };
  }
  if (!fresh.ok || !isPlainObject(doc.platforms)) {
    return { applicable: true, status: 'STALE', verified_platforms: [], errors: fresh.errors.length > 0 ? fresh.errors : ['generated/abi-verified.json platforms must be a JSON object'] };
  }
  const verified = [];
  const failed = [];
  const seen = new Set();
  for (const [plat, rec] of Object.entries(doc.platforms)) {
    if (verifyPlatformAbiRecord(repoRoot, plat, rec, seen)) verified.push(plat);
    else failed.push(plat);
  }
  return {
    applicable: true,
    status: failed.length > 0 ? 'FAIL' : (verified.length > 0 ? 'PASS' : 'UNPROVISIONED'),
    verified_platforms: verified.sort(cmpCodeUnit),
    failed_platforms: failed.sort(cmpCodeUnit),
    errors: failed.length > 0 ? [`ABI verification failed for: ${failed.join(', ')}`] : [],
  };
}

function legacyContractShaWithoutMd(lock) {
  if (!lock || !isPlainObject(lock.contracts) || typeof lock.contract_sha256 !== 'string') return null;
  const rows = Object.entries(lock.contracts)
    .filter(([, d]) => typeof d === 'string' && /^[0-9a-f]{64}$/.test(d))
    .sort((a, b) => cmpCodeUnit(a[0], b[0]));
  if (rows.length !== Object.keys(lock.contracts).length) return null;
  if (!rows.some(([rel]) => rel.toLowerCase().endsWith('.md'))) return null;
  const full = crypto.createHash('sha256');
  for (const [rel, d] of rows) full.update(`${rel}\0${d}\n`, 'utf8');
  if (full.digest('hex') !== lock.contract_sha256) return null;
  const stripped = crypto.createHash('sha256');
  for (const [rel, d] of rows) {
    if (!rel.toLowerCase().endsWith('.md')) stripped.update(`${rel}\0${d}\n`, 'utf8');
  }
  return stripped.digest('hex');
}

/** Strictly read-only 3-way classifier (`spina.lock` vs disk vs fresh regen). */
export function runDiff(repoRoot, { configPath = null, _ctx = null } = {}) {
  const cfgRes = _ctx?.config ? { ok: true, config: _ctx.config } : loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors, entries: [], summary: {} };
  const config = cfgRes.config;

  const lockRel = lockFileRel(config);
  const lockPath = path.join(repoRoot, lockRel);
  const lockLoaded = readJsonSafe(lockPath, lockRel, { allowMissing: true });
  if (!lockLoaded.ok) return { ok: false, errors: [lockLoaded.error], entries: [], summary: {} };
  const lock = lockLoaded.value;

  let bundle = _ctx?.bundle ?? null;
  if (!bundle) {
    try { bundle = buildAllArtifacts(repoRoot, config); }
    catch (err) { return { ok: false, errors: [err.message], entries: [], summary: {} }; }
    if (_ctx) _ctx.bundle = bundle;
  }

  const hasLockDomains = Boolean(lock && isPlainObject(lock.domains));
  const legacyNoMdSha = (!hasLockDomains && lock) ? legacyContractShaWithoutMd(lock) : null;
  const aggContractChanged = lock && (legacyNoMdSha ?? lock.contract_sha256) !== bundle.contractSha256 ? 1 : 0;

  let lockStatus = 'NEW_FILE';
  const patchCleanFiles = new Set();
  if (!lockLoaded.missing) {
    try {
      assertNoSymlinkEscape(repoRoot, lockPath);
      const diskLockText = fs.readFileSync(lockPath, 'utf8');
      const outByPath = new Map(bundle.outputs.map((o) => [o.relPath, o.content]));
      const patchOk = isLockPatchCompatible(lock, bundle.lockObj, (rel, lockedSha, dv, bv) => {
        const genText = outByPath.get(rel);
        if (genText === undefined) return false;
        try {
          const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, rel));
          if (!fs.lstatSync(abs).isFile()) return false;
          const diskText = fs.readFileSync(abs, 'utf8');
          if (sha256String(diskText) !== lockedSha) return false;
          if (!isPatchBannerEquivalent(rel, diskText, genText, dv, bv)) return false;
          patchCleanFiles.add(rel);
          return true;
        } catch {
          return false;
        }
      });
      if (!patchOk) patchCleanFiles.clear();
      lockStatus = (diskLockText === bundle.lockContent || patchOk) ? 'CLEAN' : 'UPDATE';
    } catch {
      patchCleanFiles.clear();
      lockStatus = 'UPDATE';
    }
  }
  const currentSet = new Set(bundle.outputs.map((o) => o.relPath));
  const entries = [];
  const summary = {
    CLEAN: 0,
    NEW_FILE: 0,
    OBSOLETE_FILE: 0,
    BANNER_ONLY: 0,
    CONTRACT_DRIFT: 0,
    SEMANTIC_GEN_DRIFT: 0,
    LOCAL_EDIT_CONFLICT: 0,
  };

  for (const item of bundle.outputs) {
    const abs = path.join(repoRoot, item.relPath);
    let diskText = null;
    try {
      assertNoSymlinkEscape(repoRoot, abs);
      if (fs.lstatSync(abs).isFile()) diskText = fs.readFileSync(abs, 'utf8');
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        entries.push({ path: item.relPath, status: 'LOCAL_EDIT_CONFLICT', detail: err.message });
        summary.LOCAL_EDIT_CONFLICT++;
        continue;
      }
    }
    if (diskText === null) {
      entries.push({ path: item.relPath, status: 'NEW_FILE' });
      summary.NEW_FILE++;
      continue;
    }
    const lockedSha = Object.hasOwn(bundle.previousGeneratedMap, item.relPath) ? bundle.previousGeneratedMap[item.relPath] : null;
    const diskSha = sha256String(diskText);
    const localEdit = (lockedSha && diskSha !== lockedSha) || (!lockedSha && !hasBannerExact(item.relPath, diskText)) ? 1 : 0;
    const dStrip = stripGeneratedBanner(item.relPath, diskText);
    const gStrip = stripGeneratedBanner(item.relPath, item.content);
    const bannerChanged = dStrip.bannerLine !== gStrip.bannerLine ? 1 : 0;
    const semanticChanged = dStrip.body !== gStrip.body ? 1 : 0;
    const domKey = artifactDomainKey(item.relPath);
    const domainField = domKey ? `${domKey}_sha256` : null;
    const contractChanged = (hasLockDomains && domainField && typeof lock.domains[domainField] === 'string')
      ? (lock.domains[domainField] !== bundle.domains[domainField] ? 1 : 0)
      : aggContractChanged;
    const code = classifyUpgradeDrift(bannerChanged, contractChanged, semanticChanged, localEdit);
    const status = (code === 1 && patchCleanFiles.has(item.relPath)) ? 'CLEAN' : DRIFT_STATUS_NAMES[code];
    summary[status]++;
    entries.push({ path: item.relPath, status });
  }

  const prevCfg = bundle.previousPaths ? { paths: bundle.previousPaths } : null;
  for (const oldRel of Object.keys(bundle.previousGeneratedMap).sort(cmpCodeUnit)) {
    if (currentSet.has(oldRel)) continue;
    if (!isManagedOutputPath(oldRel, config) && !isManagedOutputPath(oldRel, prevCfg)) continue;
    const abs = path.join(repoRoot, oldRel);
    try {
      if (!fs.existsSync(abs) || !fs.lstatSync(abs).isFile()) continue;
      const diskSha = sha256String(fs.readFileSync(abs, 'utf8'));
      const status = diskSha !== bundle.previousGeneratedMap[oldRel] ? 'LOCAL_EDIT_CONFLICT' : 'OBSOLETE_FILE';
      summary[status]++;
      entries.push({ path: oldRel, status });
    } catch {}
  }

  return {
    ok: true,
    app_name: config.app_name,
    lock_schema_version: lock?.lock_schema_version ?? null,
    lock_spina_version: lock?.spina_version ?? null,
    pin_spina_version: config.spina_version ?? null,
    contract_sha256: bundle.contractSha256,
    lock_contract_sha256: lock?.contract_sha256 ?? null,
    lock_status: lockStatus,
    lock_update_needed: lockStatus !== 'CLEAN',
    ...(bundle.docsSha256 !== null ? { docs_sha256: bundle.docsSha256 } : {}),
    domains: bundle.domains,
    summary,
    entries,
    errors: [],
  };
}

export function runUpgrade(repoRoot, { check = false, dryRun = false, pin = false, configPath = null, _cliVersion = SPINA_VERSION } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  const lockRel = lockFileRel(config);
  const cfgRel = configFileRel(config);
  const lockLoaded = readJsonSafe(path.join(repoRoot, lockRel), lockRel, { allowMissing: true });
  if (!lockLoaded.ok) return { ok: false, errors: [lockLoaded.error] };
  const lockSchemaVersion = lockLoaded.value?.lock_schema_version ?? null;
  const lockVersion = lockLoaded.value?.spina_version ?? null;
  const pinVersion = config.spina_version ?? null;

  if (check) {
    const mismatches = [];
    const warnings = [];
    const allowLegacy05x = !hasPhase0OptIn(config);
    let status = 'UP_TO_DATE';
    if (lockSchemaVersion !== LOCK_SCHEMA_VERSION) {
      status = 'BREAKING_UPGRADE_REQUIRED';
      mismatches.push(`${lockRel} lock_schema_version (${lockSchemaVersion ?? 'missing'}) !== CLI (${LOCK_SCHEMA_VERSION})`);
    } else if (lockVersion !== _cliVersion) {
      if (isSamePatchLineage(lockVersion, _cliVersion)) {
        status = 'PATCH_COMPATIBLE';
        warnings.push(`${lockRel} spina_version (${lockVersion}) differs in patch from CLI (${_cliVersion})`);
      } else if (allowLegacy05x && isCompatLegacy05xBanner(lockVersion, _cliVersion)) {
        status = 'COMPAT_UPGRADE_AVAILABLE';
        warnings.push(`${lockRel} spina_version (${lockVersion}) is 0.5.x-compatible with CLI (${_cliVersion}); run "spina upgrade" to adopt version-decoupled banners`);
      } else {
        status = 'BREAKING_UPGRADE_REQUIRED';
        mismatches.push(`${lockRel} spina_version (${lockVersion ?? 'missing'}) is not patch-compatible with CLI (${_cliVersion})`);
      }
    }
    if (pinVersion && pinVersion !== _cliVersion) {
      if (isSamePatchLineage(pinVersion, _cliVersion)) {
        if (status === 'UP_TO_DATE') status = 'PATCH_COMPATIBLE';
        warnings.push(`${cfgRel} spina_version pin (${pinVersion}) differs in patch from CLI (${_cliVersion})`);
      } else if (allowLegacy05x && isCompatLegacy05xBanner(pinVersion, _cliVersion) && status !== 'BREAKING_UPGRADE_REQUIRED') {
        status = 'COMPAT_UPGRADE_AVAILABLE';
        warnings.push(`${cfgRel} spina_version pin (${pinVersion}) is 0.5.x-compatible with CLI (${_cliVersion}); run "spina upgrade --pin" to bump`);
      } else {
        status = 'BREAKING_UPGRADE_REQUIRED';
        mismatches.push(`${cfgRel} spina_version pin (${pinVersion}) is not patch-compatible with CLI (${_cliVersion})`);
      }
    }
    return {
      ok: mismatches.length === 0,
      mode: 'check',
      status,
      cli_version: _cliVersion,
      lock_schema_version: lockSchemaVersion,
      lock_spina_version: lockVersion,
      pin_spina_version: pinVersion,
      warnings,
      mismatches,
      errors: mismatches,
    };
  }

  const diff = runDiff(repoRoot, { configPath });
  if (!diff.ok) return { ok: false, mode: dryRun ? 'dry-run' : 'apply', errors: diff.errors };
  if (dryRun) return { ok: true, mode: 'dry-run', summary: diff.summary, entries: diff.entries, errors: [] };

  const conflicts = diff.entries.filter((e) => e.status === 'LOCAL_EDIT_CONFLICT');
  if (conflicts.length > 0) {
    return {
      ok: false,
      mode: 'apply',
      summary: diff.summary,
      conflicts: conflicts.map((c) => c.path),
      errors: conflicts.map((c) => `LOCAL_EDIT_CONFLICT: refusing to overwrite hand-edited file "${c.path}"`),
    };
  }

  const shouldPin = pin || Boolean(pinVersion);
  const tomlPath = path.join(repoRoot, cfgRel);
  const prevToml = shouldPin ? fs.readFileSync(tomlPath, 'utf8') : null;
  try {
    if (shouldPin) {
      const updated = copyConfigFlags(config, { ...config, spina_version: SPINA_VERSION });
      writeFileAtomicExcl(tomlPath, formatSpinaToml(updated));
    }
    const gen = runGen(repoRoot, { configPath });
    if (!gen.ok) {
      if (prevToml !== null) writeFileAtomicExcl(tomlPath, prevToml);
      return { ok: false, mode: 'apply', summary: diff.summary, errors: gen.errors };
    }
    return {
      ok: true,
      mode: 'apply',
      pinned: shouldPin ? SPINA_VERSION : null,
      lock_spina_version_before: lockVersion,
      lock_spina_version_after: gen.lock.spina_version,
      written_count: gen.written.length,
      summary: diff.summary,
      errors: [],
    };
  } catch (err) {
    if (prevToml !== null) { try { writeFileAtomicExcl(tomlPath, prevToml); } catch {} }
    return { ok: false, mode: 'apply', errors: [err.message] };
  }
}

const hasXcstringsTool = () => { if (process.platform !== 'darwin') return false; try { execFileSync('xcrun', ['--find', 'xcstringstool'], { stdio: 'ignore' }); return true; } catch { return false; } };
const hasWinui3Xaml = () => process.platform === 'win32' && hasBinary('XamlCompiler.exe');
const hasGtk4Local = () => { try { execFileSync('pkg-config', ['--exists', 'gtk4'], { stdio: 'ignore' }); return true; } catch { return false; } };

export function runDoctor(repoRoot, { configPath = null, _ctx = null } = {}) {
  const rustTargets = detectLocalRustTargets();
  const sec = resolveSecretCatalog();
  const toolStatus = {
    node: hasBinary('node') ? 'FOUND' : 'UNPROVISIONED',
    clang: hasBinary('clang') ? 'FOUND' : 'UNPROVISIONED',
    'clang++': hasBinary('clang++') ? 'FOUND' : 'UNPROVISIONED',
    rustc: hasBinary('rustc') ? 'FOUND' : 'UNPROVISIONED',
    cargo: hasBinary('cargo') ? 'FOUND' : 'UNPROVISIONED',
    wasm32: rustTargets.includes('wasm32-unknown-unknown') ? 'FOUND' : 'UNPROVISIONED',
    swiftc: hasBinary('swiftc') ? 'FOUND' : 'UNPROVISIONED',
    macos_sdk: hasSdkPath('macosx') ? 'FOUND' : 'UNPROVISIONED',
    ios_sdk: hasSdkPath('iphoneos') ? 'FOUND' : 'UNPROVISIONED',
    xcstringstool: hasXcstringsTool() ? 'FOUND' : 'UNPROVISIONED',
    go: hasBinary('go') ? 'FOUND' : 'UNPROVISIONED',
    dotnet: hasBinary('dotnet') ? 'FOUND' : 'UNPROVISIONED',
    tsc: hasBinary('tsc') ? 'FOUND' : 'UNPROVISIONED',
    msgfmt: hasBinary('msgfmt') ? 'FOUND' : 'UNPROVISIONED',
    xmllint: hasBinary('xmllint') ? 'FOUND' : 'UNPROVISIONED',
    gtk4: hasBinary('cargo') && hasGtk4Local() ? 'FOUND' : 'UNPROVISIONED',
    kotlinc: hasBinary('kotlinc') ? 'FOUND' : 'UNPROVISIONED',
    aapt2: hasBinary('aapt2') ? 'FOUND' : 'UNPROVISIONED',
    hvigorw: hasBinary('hvigorw') ? 'FOUND' : 'UNPROVISIONED',
    winui3_xaml: hasWinui3Xaml() ? 'FOUND' : 'UNPROVISIONED',
    'secret_patterns.json': sec.status,
  };

  const cfgRes = _ctx?.config ? { ok: true, config: _ctx.config } : loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) {
    return { ok: false, cli_version: SPINA_VERSION, toolchains: toolStatus, errors: cfgRes.errors };
  }
  const config = cfgRes.config;
  const cDirRel = contractsDirRel(config);
  const lockRel = lockFileRel(config);
  const lockLoaded = readJsonSafe(path.join(repoRoot, lockRel), lockRel, { allowMissing: true });
  const p = resolvePaths(config);
  const pathsExist = Object.fromEntries(
    Object.entries(p).map(([k, rel]) => [k, { path: rel, exists: fs.existsSync(path.join(repoRoot, rel)) }]),
  );
  const inv = inventoryRepo(path.join(repoRoot, cDirRel), { topLevelIgnore: new Set(), alwaysIgnore: new Set() });
  const orphanAdaptive = !config.adaptive?.enabled && fs.existsSync(path.join(repoRoot, cDirRel, 'adaptive.json'));
  const ratchet = _ctx?.ratchet ?? ratchetStatus(repoRoot, { configPath });
  if (_ctx && !_ctx.ratchet) _ctx.ratchet = ratchet;
  const abi = _ctx?.abi ?? inspectAbiFreshness(repoRoot, config);
  if (_ctx && !_ctx.abi) _ctx.abi = abi;
  const errors = [];
  if (inv.symlinks.length > 0) errors.push(`${inv.symlinks.length} symlink(s) found inside ${cDirRel}/`);
  if (orphanAdaptive) errors.push(`${cDirRel}/adaptive.json exists while [adaptive] is disabled`);
  if (!ratchet.ok) errors.push(...ratchet.errors);
  if (abi.status === 'FAIL') errors.push(...abi.errors);

  return {
    ok: errors.length === 0,
    versions: {
      cli: SPINA_VERSION,
      spina_toml_pin: config.spina_version ?? null,
      spina_lock: lockLoaded.ok && lockLoaded.value ? (lockLoaded.value.spina_version ?? null) : null,
    },
    toolchains: toolStatus,
    rust_targets: rustTargets,
    paths: pathsExist,
    contracts: { symlinks: inv.symlinks.length, orphan_adaptive: orphanAdaptive },
    ratchet: { ok: ratchet.ok, ratchet_file: ratchet.ratchet_file, summary: ratchet.summary ?? null },
    abi,
    errors,
  };
}

export function runStatus(repoRoot, { configPath = null, _ctx = null } = {}) {
  const cfgRes = _ctx?.config ? { ok: true, config: _ctx.config } : loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  const lockRel = lockFileRel(config);
  const diff = _ctx?.diff ?? runDiff(repoRoot, { configPath, _ctx });
  if (_ctx && !_ctx.diff) _ctx.diff = diff;
  const ratchet = _ctx?.ratchet ?? ratchetStatus(repoRoot, { configPath });
  if (_ctx && !_ctx.ratchet) _ctx.ratchet = ratchet;
  const abi = _ctx?.abi ?? inspectAbiFreshness(repoRoot, config);
  if (_ctx && !_ctx.abi) _ctx.abi = abi;
  const evidence = getEvidenceStatus(repoRoot, { configPath });
  const lockCommit = latestLockCommit(repoRoot, lockRel);
  const lockLoaded = readJsonSafe(path.join(repoRoot, lockRel), lockRel, { allowMissing: true });
  return {
    ok: diff.ok && ratchet.ok && abi.status !== 'FAIL' && evidence.ok,
    app_name: config.app_name,
    archetype: config.archetype,
    platforms: config.platforms,
    versions: {
      cli: SPINA_VERSION,
      pin: config.spina_version ?? null,
      lock: lockLoaded.ok && lockLoaded.value ? (lockLoaded.value.spina_version ?? null) : null,
    },
    contract_sha256: diff.contract_sha256 ?? null,
    contract_sha256_short: diff.contract_sha256 ? diff.contract_sha256.slice(0, 12) : null,
    adaptive_enabled: Boolean(config.adaptive?.enabled),
    drift_summary: diff.ok ? diff.summary : null,
    ratchet: ratchet.summary ?? null,
    abi: { status: abi.status, verified_platforms: abi.verified_platforms },
    coverage: {
      mode: evidence.mode,
      strict_coverage: evidence.strict_coverage,
      counts: evidence.counts,
      unsupported_platforms: evidence.unsupported_platforms,
    },
    last_lock_commit: lockCommit,
    errors: [...(diff.ok ? [] : diff.errors), ...(ratchet.ok ? [] : ratchet.errors), ...abi.errors, ...(evidence.errors ?? [])],
  };
}

export function runAdaptiveStatus(repoRoot, { configPath = null, _ctx = null } = {}) {
  const cfgRes = _ctx?.config ? { ok: true, config: _ctx.config } : loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  if (!config.adaptive?.enabled) {
    return {
      ok: true,
      enabled: false,
      verdict: 'NOT_APPLICABLE',
      contract: config.adaptive?.contract ?? null,
      breakpoints: null,
      compact_height_max: config.adaptive?.compact_height_max ?? null,
      min_touch_target_floors: null,
      viewports: config.viewports ?? {},
      hardcode_findings: 0,
      errors: [],
    };
  }
  let doc;
  try { doc = loadAdaptiveContract(repoRoot, config); }
  catch (err) { return { ok: false, enabled: true, errors: [err.message] }; }
  const guard = _ctx?.adaptiveGuard ?? checkAdaptive(repoRoot, config, { inventory: _ctx?.inventory ?? null });
  return {
    ok: guard.ok,
    enabled: true,
    contract: config.adaptive.contract,
    breakpoints: [...doc.tiers.map((t) => t.min_width), null],
    compact_height_max: doc.compact_height_max,
    min_touch_target_floors: Object.fromEntries(doc.tiers.map((t) => [t.id, t.min_touch_target])),
    viewports: config.viewports ?? {},
    hardcode_findings: guard.findings.length,
    findings: guard.findings,
    errors: guard.errors,
  };
}

export function runPlatformList(repoRoot, { configPath = null } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  const isAH = config.platforms.some((p) => p === 'android' || p === 'harmony');
  return {
    ok: true,
    platforms: config.platforms,
    paths: resolvePaths(config),
    viewports: config.viewports ?? {},
    adaptive_enabled: Boolean(config.adaptive?.enabled),
    min_touch_target_floor: isAH ? 48 : 44,
    errors: [],
  };
}
