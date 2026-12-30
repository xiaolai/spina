/**
 * `spina abi build | verify` — Real `cabi-bytes` v1 artifact builder & verifier.
 * Pre-validates core symlink boundaries & source snapshot before compiling, allows only
 * initial `Cargo.lock` creation during Cargo builds, enforces destination ownership,
 * commits staged binaries via reversible renames, and surfaces any rollback failure.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { CABI_BYTES_ABI_VERSION, CABI_BYTES_SYMBOLS, resolvePaths } from './constants.mjs';
import { loadSpinaConfig } from './config.mjs';
import { probeLocalRustTargets, verifyPlatformAbiRecord } from './cell-matrix.mjs';
import { assertNoSymlinkEscape, checkAbiManifestFreshness, hashAbiSurface, hashContractsDir, inventoryRepo, sha256File } from './hash.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe, writeFileAtomicExcl } from './utils.mjs';

function hostRustTarget() {
  if (process.platform === 'darwin') return process.arch === 'arm64' ? 'aarch64-apple-darwin' : 'x86_64-apple-darwin';
  if (process.platform === 'linux') return process.arch === 'arm64' ? 'aarch64-unknown-linux-gnu' : 'x86_64-unknown-linux-gnu';
  return null;
}

function targetSpecForPlatform(platform) {
  if (platform === 'macos' && process.platform === 'darwin') return { triple: hostRustTarget(), ext: 'dylib', sdk: 'macosx' };
  if (platform === 'ios' && process.platform === 'darwin') return { triple: 'aarch64-apple-ios', ext: 'dylib', sdk: 'iphoneos' };
  if (platform === 'web') return { triple: 'wasm32-unknown-unknown', ext: 'wasm', sdk: null };
  if (platform === 'linux' && process.platform === 'linux') return { triple: hostRustTarget(), ext: 'so', sdk: null };
  return null;
}

function sdkEnv(sdkName) {
  const env = { ...process.env };
  if (!sdkName) return { ok: true, env };
  try {
    const sdkRoot = execFileSync('xcrun', ['--sdk', sdkName, '--show-sdk-path'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
    if (!sdkRoot || !fs.existsSync(sdkRoot)) return { ok: false, error: `SDK not found for ${sdkName}` };
    env.SDKROOT = sdkRoot;
    if (sdkName === 'iphoneos') env.IPHONEOS_DEPLOYMENT_TARGET = '18.0';
    return { ok: true, env };
  } catch (err) {
    return { ok: false, error: `xcrun --sdk ${sdkName} failed: ${err.message}` };
  }
}

const realOrResolved = (p) => { try { return fs.realpathSync(p); } catch { return path.resolve(p); } };

function snapshotCoreSources(repoRoot, config) {
  const p = resolvePaths(config);
  const exactGen = new Set([`${p.core}/include/spina_kernel.h`, `${p.core}/generated/spina_defaults.rs`]);
  const fileMap = Object.create(null);
  const bundle = crypto.createHash('sha256');
  for (const sub of [p.core, p.core_rt]) {
    const dir = path.join(repoRoot, sub);
    const inv = inventoryRepo(dir, { topLevelIgnore: new Set(['target']), alwaysIgnore: new Set(['.git', 'node_modules']) });
    if (inv.readErrors.length > 0) throw new Error(inv.readErrors[0]);
    if (inv.symlinks.length > 0) throw new Error(`Symlink rejected in ${sub}/: ${inv.symlinks[0]}`);
    for (const abs of inv.files) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      if (exactGen.has(rel)) continue;
      const digest = sha256File(abs);
      fileMap[rel] = digest;
      bundle.update(`${rel}\0${digest}\n`, 'utf8');
    }
  }
  return { fileMap, coreSha: bundle.digest('hex') };
}

function validateCoreSnapshotDrift(preMap, postMap, cargoLockRel, allowNewCargoLock) {
  for (const [rel, preSha] of Object.entries(preMap)) {
    if (!Object.hasOwn(postMap, rel) || postMap[rel] !== preSha) {
      return `core source changed during abi build: ${rel}`;
    }
  }
  for (const rel of Object.keys(postMap)) {
    if (Object.hasOwn(preMap, rel)) continue;
    if (allowNewCargoLock && rel === cargoLockRel) continue;
    return `unexpected core file created during abi build: ${rel}`;
  }
  return null;
}

function selectCargoCdylibFromJson(stdout, cargoToml, ext) {
  const expectedManifest = realOrResolved(cargoToml);
  const suffix = `.${ext}`;
  const matches = [];
  for (const line of String(stdout).split(/\r?\n/)) {
    if (!line.trim()) continue;
    let msg;
    try { msg = JSON.parse(line); } catch { continue; }
    if (msg.reason !== 'compiler-artifact' || !msg.manifest_path || realOrResolved(msg.manifest_path) !== expectedManifest) continue;
    if (!Array.isArray(msg.target?.kind) || !msg.target.kind.includes('cdylib')) continue;
    for (const f of msg.filenames ?? []) {
      if (typeof f === 'string' && f.endsWith(suffix) && !f.endsWith('.dSYM')) matches.push(f);
    }
  }
  const unique = [...new Set(matches)];
  if (unique.length === 1) return unique[0];
  if (unique.length === 0) throw new Error(`cargo produced no cdylib (*.${ext}) artifact for ${cargoToml}`);
  throw new Error(`cargo reported ambiguous cdylib artifacts: ${unique.join(', ')}`);
}

const cleanupPaths = (list) => { for (const f of list) { try { fs.rmSync(f, { force: true }); } catch {} } };

function checkDestinationOwnership(plat, outRel, outAbs, prevManifest) {
  let st = null;
  try { st = fs.lstatSync(outAbs); } catch (err) { if (!err || err.code !== 'ENOENT') throw err; }
  if (st === null) return { exists: false };
  if (st.isSymbolicLink() || !st.isFile()) return { error: `refusing to overwrite non-file artifact "${outRel}"` };
  const owned = prevManifest && isPlainObject(prevManifest.platforms) && isPlainObject(prevManifest.platforms[plat])
    ? prevManifest.platforms[plat]
    : null;
  if (!owned || owned.artifact_path !== outRel || owned.artifact_sha256 !== sha256File(outAbs)) {
    return { error: `refusing to overwrite unowned or locally edited artifact "${outRel}"` };
  }
  return { exists: true };
}

export function buildAbi(repoRoot, { platforms = null, configPath = null } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  if (config.archetype !== 'inproc' || config.core.bridge !== 'cabi-bytes') {
    return { ok: false, errors: ['spina abi build supports only archetype = "inproc" with bridge = "cabi-bytes"'] };
  }
  const requested = platforms && platforms.length > 0 ? [...new Set(platforms)] : [...config.platforms];
  for (const pl of requested) {
    if (!config.platforms.includes(pl)) return { ok: false, errors: [`Platform "${pl}" is not enabled in spina.toml (enabled: ${config.platforms.join(', ')})`] };
  }

  const p = resolvePaths(config);
  const coreDir = path.join(repoRoot, p.core);
  const cargoToml = path.join(coreDir, 'Cargo.toml');
  const cargoLockRel = `${p.core}/Cargo.lock`;
  const libRs = path.join(coreDir, 'src', 'lib.rs');
  if (!fs.existsSync(libRs)) return { ok: false, errors: [`Missing Rust entry point: ${p.core}/src/lib.rs`] };

  // Pre-build boundary & snapshot checks BEFORE invoking rustc/cargo.
  let domainsBefore;
  let preSnap;
  try {
    domainsBefore = hashContractsDir(repoRoot, config).domains;
    assertNoSymlinkEscape(repoRoot, libRs);
    if (fs.existsSync(cargoToml)) assertNoSymlinkEscape(repoRoot, cargoToml);
    preSnap = snapshotCoreSources(repoRoot, config);
  } catch (err) {
    return { ok: false, built: [], unprovisioned: [], errors: [err.message] };
  }
  const useCargo = fs.existsSync(cargoToml);
  const hadCargoLock = Object.hasOwn(preSnap.fileMap, cargoLockRel);

  const manifestPath = path.join(repoRoot, 'generated', 'abi-verified.json');
  const prevLoaded = readJsonSafe(manifestPath, 'generated/abi-verified.json', { allowMissing: true });
  const prevManifest = prevLoaded.ok && !prevLoaded.missing && isPlainObject(prevLoaded.value) ? prevLoaded.value : null;

  const rustProbe = probeLocalRustTargets();
  const installedTargets = new Set(rustProbe.targets);
  const hasBin = (c) => { try { execFileSync('which', [c], { stdio: 'ignore' }); return true; } catch { return false; } };
  const hasRustc = hasBin('rustc');
  const hasCargo = hasBin('cargo');

  const staged = [];
  const built = {};
  const unprovisioned = [];
  const errors = [];
  const seenDigests = new Set();

  for (const plat of requested) {
    if (plat === 'linux' && process.platform !== 'linux') {
      unprovisioned.push({ platform: plat, reason: `cross-compile linux cdylib not provisioned on ${process.platform}` });
      continue;
    }
    const spec = targetSpecForPlatform(plat);
    if (!spec || !spec.triple) { unprovisioned.push({ platform: plat, reason: `no local cdylib toolchain for ${plat} on ${process.platform}` }); continue; }
    if (!hasRustc || (useCargo && !hasCargo)) { unprovisioned.push({ platform: plat, reason: useCargo ? 'cargo/rustc not installed' : 'rustc not installed' }); continue; }
    if (!rustProbe.ok) { errors.push(`abi target discovery failed for ${plat} (${spec.triple}): ${rustProbe.error}`); continue; }
    if (!installedTargets.has(spec.triple)) { unprovisioned.push({ platform: plat, reason: `rust target ${spec.triple} not installed` }); continue; }
    const envRes = sdkEnv(spec.sdk);
    if (!envRes.ok) { unprovisioned.push({ platform: plat, reason: envRes.error }); continue; }

    const outRel = `generated/artifacts/${plat}.${spec.ext}`;
    const stageRel = `generated/artifacts/.stage-${plat}-${process.pid}-${Date.now()}.${spec.ext}`;
    let outAbs, stageAbs;
    try {
      outAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, outRel));
      stageAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, stageRel));
      const own = checkDestinationOwnership(plat, outRel, outAbs, prevManifest);
      if (own.error) { errors.push(own.error); continue; }
      fs.mkdirSync(path.dirname(stageAbs), { recursive: true });
      if (useCargo) {
        const stdout = execFileSync('cargo', ['build', '--release', '--target', spec.triple, '--message-format=json'], {
          cwd: coreDir, env: envRes.env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'], timeout: 300000,
        });
        fs.copyFileSync(selectCargoCdylibFromJson(stdout, cargoToml, spec.ext), stageAbs);
      } else {
        const args = ['--crate-type=cdylib', '--edition=2021', '--target', spec.triple, '-D', 'warnings'];
        if (spec.ext === 'dylib') args.push('-C', `link-arg=-Wl,-install_name,@rpath/${plat}.dylib`);
        args.push('-o', stageAbs, libRs);
        execFileSync('rustc', args, { env: envRes.env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 120000 });
      }
      const rec = { target: spec.triple, artifact_path: outRel, artifact_sha256: sha256File(stageAbs), symbols: [...CABI_BYTES_SYMBOLS] };
      if (!verifyPlatformAbiRecord(repoRoot, plat, rec, seenDigests, { artifactPathOverride: stageRel })) {
        throw new Error(`abi self-verification failed for ${plat} (${outRel})`);
      }
      staged.push({ plat, outRel, outAbs, stageAbs, existed: own.exists });
      built[plat] = rec;
    } catch (err) {
      cleanupPaths([stageAbs].filter(Boolean));
      errors.push(`abi build failed for ${plat} (${spec.triple}): ${(err.stderr || err.stdout || err.message).toString().trim().slice(0, 500)}`);
    }
  }
  if (errors.length > 0) {
    cleanupPaths(staged.map((s) => s.stageAbs));
    return { ok: false, built: [], unprovisioned, errors };
  }

  let domainsAfter, postSnap, abiSurfaceSha;
  try {
    domainsAfter = hashContractsDir(repoRoot, config).domains;
    if (domainsAfter.abi_sha256 !== domainsBefore.abi_sha256 || domainsAfter.schema_sha256 !== domainsBefore.schema_sha256) {
      throw new Error('contracts/ abi or schema domain changed during abi build');
    }
    postSnap = snapshotCoreSources(repoRoot, config);
    const driftErr = validateCoreSnapshotDrift(preSnap.fileMap, postSnap.fileMap, cargoLockRel, useCargo && !hadCargoLock);
    if (driftErr) throw new Error(driftErr);
    abiSurfaceSha = hashAbiSurface(repoRoot, config);
  } catch (err) {
    cleanupPaths(staged.map((s) => s.stageAbs));
    return { ok: false, built: [], unprovisioned, errors: [err.message] };
  }

  let mergedPlatforms = { ...built };
  if (prevManifest && prevManifest.abi_version === CABI_BYTES_ABI_VERSION && isPlainObject(prevManifest.platforms)) {
    let prevFresh = false;
    try { prevFresh = checkAbiManifestFreshness(prevManifest, repoRoot, config).ok; } catch {}
    if (prevFresh) mergedPlatforms = { ...prevManifest.platforms, ...built };
  }
  const sortedPlatforms = Object.fromEntries(Object.keys(mergedPlatforms).sort(cmpCodeUnit).map((k) => [k, mergedPlatforms[k]]));
  const manifest = {
    manifest_version: 2,
    abi_version: CABI_BYTES_ABI_VERSION,
    abi_sha256: domainsAfter.abi_sha256,
    schema_sha256: domainsAfter.schema_sha256,
    abi_surface_sha256: abiSurfaceSha,
    platforms: sortedPlatforms,
  };

  // Reversible rename-based commit (survives ENOSPC without clobbering originals).
  const movedBackups = [];
  const committedNew = [];
  try {
    assertNoSymlinkEscape(repoRoot, manifestPath);
    for (const s of staged) {
      if (s.existed) {
        const bakAbs = `${s.outAbs}.bak-${process.pid}-${Date.now()}`;
        fs.renameSync(s.outAbs, bakAbs);
        movedBackups.push({ outAbs: s.outAbs, bakAbs });
      }
      fs.renameSync(s.stageAbs, s.outAbs);
      committedNew.push({ outAbs: s.outAbs, existed: s.existed });
    }
    writeFileAtomicExcl(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
    cleanupPaths(movedBackups.map((b) => b.bakAbs));
  } catch (err) {
    cleanupPaths(staged.map((s) => s.stageAbs));
    const rollbackErrors = [];
    const retainedBackups = [];
    for (const c of committedNew.reverse()) {
      if (!c.existed) { try { fs.rmSync(c.outAbs, { force: true }); } catch (re) { rollbackErrors.push(`failed removing ${c.outAbs}: ${re.message}`); } }
    }
    for (const b of movedBackups.reverse()) {
      try { fs.renameSync(b.bakAbs, b.outAbs); }
      catch (re) { rollbackErrors.push(`failed restoring ${b.outAbs} from ${b.bakAbs}: ${re.message}`); retainedBackups.push(b.bakAbs); }
    }
    return { ok: false, built: [], unprovisioned, ...(retainedBackups.length ? { retained_backups: retainedBackups } : {}), errors: [err.message, ...rollbackErrors] };
  }
  return {
    ok: true,
    manifest_path: 'generated/abi-verified.json',
    manifest_version: 2,
    abi_version: CABI_BYTES_ABI_VERSION,
    abi_sha256: domainsAfter.abi_sha256,
    schema_sha256: domainsAfter.schema_sha256,
    abi_surface_sha256: abiSurfaceSha,
    built: Object.keys(built).sort(cmpCodeUnit),
    unprovisioned,
    errors: [],
  };
}

/** Strictly read-only verification of `generated/abi-verified.json`. */
export function verifyAbi(repoRoot, { requirePlatforms = null, configPath = null } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  if (config.archetype !== 'inproc' || config.core.bridge !== 'cabi-bytes') {
    return { ok: false, errors: ['spina abi verify supports only archetype = "inproc" with bridge = "cabi-bytes"'] };
  }
  const loaded = readJsonSafe(path.join(repoRoot, 'generated', 'abi-verified.json'), 'generated/abi-verified.json');
  if (!loaded.ok) return { ok: false, verified: [], unprovisioned: [], errors: [loaded.error] };
  const doc = loaded.value;
  let fresh;
  try { fresh = checkAbiManifestFreshness(doc, repoRoot, config); }
  catch (err) { return { ok: false, verified: [], unprovisioned: [], errors: [err.message] }; }

  const errors = [...fresh.errors];
  if (!isPlainObject(doc.platforms)) return { ok: false, verified: [], unprovisioned: [], errors: [...errors, 'platforms must be a JSON object'] };

  const verified = [];
  const seen = new Set();
  for (const [plat, rec] of Object.entries(doc.platforms).sort(([a], [b]) => cmpCodeUnit(a, b))) {
    if (!verifyPlatformAbiRecord(repoRoot, plat, rec, seen)) errors.push(`ABI record failed verification for "${plat}"`);
    else verified.push(plat);
  }
  const unprovisioned = config.platforms
    .filter((pl) => !Object.hasOwn(doc.platforms, pl) && !(pl === 'linux' && (config.targets?.linux ?? 'rust') === 'none'))
    .map((pl) => ({ platform: pl, reason: 'no verified artifact recorded in generated/abi-verified.json' }));
  const requiredList = Array.isArray(requirePlatforms)
    ? [...new Set(requirePlatforms.map((s) => String(s).trim()).filter(Boolean))].sort(cmpCodeUnit)
    : [];
  if (requiredList.length > 0) {
    const verifiedSet = new Set(verified);
    for (const pl of requiredList) {
      if (!verifiedSet.has(pl)) {
        errors.push(`Required platform "${pl}" is not ABI-verified (missing or unprovisioned in generated/abi-verified.json)`);
      }
    }
  }
  return {
    ok: errors.length === 0,
    manifest_version: fresh.version,
    abi_version: doc.abi_version,
    ...(fresh.version === 2
      ? { abi_sha256: fresh.abi_sha256, schema_sha256: fresh.schema_sha256, abi_surface_sha256: fresh.abi_surface_sha256 }
      : { contract_sha256: fresh.contract_sha256, core_sha256: fresh.core_sha256 }),
    verified,
    unprovisioned,
    ...(requiredList.length > 0 ? { required: requiredList } : {}),
    errors,
  };
}
