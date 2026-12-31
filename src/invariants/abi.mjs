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
import {
  ALLOWED_ABI_PLATFORM_MODES,
  BANNED_PROOF_KEYS,
  CABI_BYTES_ABI_VERSION,
  CABI_BYTES_SYMBOLS,
  DEFAULT_ABI_INDEX_REL,
  contractsDirRel,
  resolvePaths,
} from '../kernel/constants.mjs';
import { loadSpinaConfig } from '../kernel/config.mjs';
import { isForbiddenWasmHostFeature } from '../kernel/config-keys.mjs';
import { probeLocalRustTargets, verifyPlatformAbiRecord } from './cell-matrix.mjs';
import { assertNoSymlinkEscape, checkAbiManifestFreshness, classifyContractDomain, hashContractsDir, inventoryRepo, sha256File } from '../kernel/hash.mjs';
import { hashAbiSurface } from '../kernel/hash-abi.mjs';
import { checkDispatchOps } from './dispatch-ops.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe, writeFileAtomicExcl } from '../kernel/utils.mjs';

const HEX64_RE = /^[0-9a-f]{64}$/;
const BANNED_INDEX_KEYS = new Set(BANNED_PROOF_KEYS);
const NON_CABI_DEFAULT_SURFACES = new Set(['tui', 'browser-mv3', 'cli']);
const ABI_INDEX_TOP_KEYS = new Set([
  'schema_version',
  'manifest_version',
  'abi_version',
  'abi_sha256',
  'schema_sha256',
  'abi_surface_sha256',
  'platforms',
]);
const ABI_INDEX_ENTRY_KEYS = new Set(['mode', 'target', 'artifact_path', 'artifact_sha256', 'symbols']);

export function resolveAbiIndexRel(config, explicitIndexPath = null) {
  if (explicitIndexPath) return String(explicitIndexPath).replace(/\\/g, '/');
  if (typeof config?.abi?.index_file === 'string' && config.abi.index_file) return config.abi.index_file;
  const cDir = contractsDirRel(config);
  return cDir === 'contracts' ? DEFAULT_ABI_INDEX_REL : `${cDir}/abi-index.json`;
}

function effectivePlatformAbiMode(config, plat) {
  const configured = config?.abi?.platform_modes?.[plat];
  if (configured) return configured;
  if (plat === 'linux' && (config?.targets?.linux ?? 'rust') === 'none') return 'none';
  if (NON_CABI_DEFAULT_SURFACES.has(plat)) return 'native_port';
  return config?.core?.bridge ?? 'cabi-bytes';
}

function hasBannedKeyDeep(value, trail = '') {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const hit = hasBannedKeyDeep(value[i], `${trail}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  if (!isPlainObject(value)) return null;
  for (const [k, v] of Object.entries(value)) {
    if (BANNED_INDEX_KEYS.has(k)) return trail ? `${trail}.${k}` : k;
    const hit = hasBannedKeyDeep(v, trail ? `${trail}.${k}` : k);
    if (hit) return hit;
  }
  return null;
}

/**
 * Strictly load and validate a committed hermetic `contracts/abi-index.json` manifest.
 * Checks schema, banned timestamp keys, freshness hashes, unique digests, mode agreement
 * with current `spina.toml`, and (when `artifact_path` points to a local file) full binary
 * format & symbol export verification.
 */
export function loadAndVerifyAbiIndex(repoRoot, config, indexRel) {
  const abs = path.resolve(repoRoot, indexRel);
  const rootResolved = path.resolve(repoRoot);
  const relNorm = path.relative(rootResolved, abs).split(path.sep).join('/');
  if (!relNorm || relNorm === '..' || relNorm.startsWith('../') || path.isAbsolute(relNorm)) {
    return { ok: false, missing: false, verified: [], nativePort: [], verifiedMap: Object.create(null), fresh: null, doc: null, errors: [`ABI index escapes repository root: ${indexRel}`] };
  }
  try { assertNoSymlinkEscape(rootResolved, abs); } catch (err) {
    return { ok: false, missing: false, verified: [], nativePort: [], verifiedMap: Object.create(null), fresh: null, doc: null, errors: [`${relNorm}: ${err.message}`] };
  }
  const loaded = readJsonSafe(abs, relNorm, { requireObject: true, rejectDuplicateKeys: true, allowMissing: true });
  if (!loaded.ok) {
    return { ok: false, missing: false, verified: [], nativePort: [], verifiedMap: Object.create(null), fresh: null, doc: null, errors: [loaded.error] };
  }
  if (loaded.missing) {
    return { ok: false, missing: true, verified: [], nativePort: [], verifiedMap: Object.create(null), fresh: null, doc: null, errors: [`Missing ${relNorm}`] };
  }
  const doc = loaded.value;
  const errors = [];
  for (const k of Object.keys(doc)) {
    if (!ABI_INDEX_TOP_KEYS.has(k)) errors.push(`${relNorm}: unknown top-level key "${k}"`);
  }
  const banned = hasBannedKeyDeep(doc);
  if (banned) errors.push(`${relNorm}: banned ephemeral key "${banned}" (keep abi-index.json deterministic)`);
  if (doc.schema_version !== 1) errors.push(`${relNorm}: schema_version must be 1 (got ${JSON.stringify(doc.schema_version)})`);
  if (doc.manifest_version !== 2) errors.push(`${relNorm}: manifest_version must be 2`);
  if (typeof doc.abi_sha256 !== 'string' || !HEX64_RE.test(doc.abi_sha256)) errors.push(`${relNorm}: abi_sha256 must be 64-char hex`);
  if (typeof doc.schema_sha256 !== 'string' || !HEX64_RE.test(doc.schema_sha256)) errors.push(`${relNorm}: schema_sha256 must be 64-char hex`);
  if (typeof doc.abi_surface_sha256 !== 'string' || !HEX64_RE.test(doc.abi_surface_sha256)) errors.push(`${relNorm}: abi_surface_sha256 must be 64-char hex`);

  let fresh = null;
  try { fresh = checkAbiManifestFreshness(doc, repoRoot, config); } catch (err) {
    return { ok: false, missing: false, verified: [], nativePort: [], verifiedMap: Object.create(null), fresh: null, doc, errors: [...errors, err.message] };
  }
  errors.push(...fresh.errors);
  if (!isPlainObject(doc.platforms)) {
    return { ok: false, missing: false, verified: [], nativePort: [], verifiedMap: Object.create(null), fresh, doc, errors: [...errors, `${relNorm}: platforms must be a JSON object`] };
  }

  const verified = [];
  const nativePort = [];
  const verifiedMap = Object.create(null);
  const artifactModes = {};
  const seenDigests = new Set();

  for (const [plat, rec] of Object.entries(doc.platforms).sort(([a], [b]) => cmpCodeUnit(a, b))) {
    if (!isPlainObject(rec)) { errors.push(`${relNorm}: platforms.${plat} must be an object`); continue; }
    for (const k of Object.keys(rec)) {
      if (!ABI_INDEX_ENTRY_KEYS.has(k)) errors.push(`${relNorm}: unknown key "${k}" in platforms.${plat}`);
    }
    const mode = rec.mode ?? 'cabi-bytes';
    if (!ALLOWED_ABI_PLATFORM_MODES.includes(mode)) {
      errors.push(`${relNorm}: invalid mode "${mode}" for platforms.${plat}`);
      continue;
    }
    const expectedMode = effectivePlatformAbiMode(config, plat);
    if (config.platforms.includes(plat) && (mode === 'native_port' || mode === 'none') && expectedMode !== mode) {
      errors.push(`${relNorm}: mode "${mode}" for platforms.${plat} contradicts spina.toml expected mode "${expectedMode}" (rebuild abi-index.json)`);
      continue;
    }
    if (mode === 'native_port' || mode === 'none') {
      nativePort.push(plat);
      artifactModes[plat] = mode;
      continue;
    }
    if (typeof rec.target !== 'string' || !rec.target.trim()) {
      errors.push(`${relNorm}: platforms.${plat}.target must be a non-empty string`);
      continue;
    }
    if (typeof rec.artifact_sha256 !== 'string' || !HEX64_RE.test(rec.artifact_sha256)) {
      errors.push(`${relNorm}: platforms.${plat}.artifact_sha256 must be 64-char hex`);
      continue;
    }
    if (seenDigests.has(rec.artifact_sha256)) {
      errors.push(`${relNorm}: duplicate artifact_sha256 reused on platforms.${plat}`);
      continue;
    }
    if (!Array.isArray(rec.symbols) || rec.symbols.length !== CABI_BYTES_SYMBOLS.length || !CABI_BYTES_SYMBOLS.every((s) => rec.symbols.includes(s))) {
      errors.push(`${relNorm}: platforms.${plat}.symbols must match the exact 7 cabi-bytes symbols`);
      continue;
    }
    if (rec.artifact_path !== undefined) {
      if (typeof rec.artifact_path !== 'string' || !rec.artifact_path.trim()) {
        errors.push(`${relNorm}: platforms.${plat}.artifact_path must be a non-empty repo-relative path`);
        continue;
      }
      let safeArt;
      try { safeArt = assertNoSymlinkEscape(rootResolved, path.join(rootResolved, rec.artifact_path)); } catch (err) {
        errors.push(`${relNorm}: platforms.${plat}.artifact_path rejected: ${err.message}`);
        continue;
      }
      if (fs.existsSync(safeArt)) {
        if (!verifyPlatformAbiRecord(repoRoot, plat, rec, seenDigests)) {
          errors.push(`${relNorm}: binary verification failed for platforms.${plat} (${rec.artifact_path})`);
          continue;
        }
        verified.push(plat);
        verifiedMap[plat] = [...CABI_BYTES_SYMBOLS];
        artifactModes[plat] = 'binary';
        continue;
      }
    }
    seenDigests.add(rec.artifact_sha256);
    verified.push(plat);
    verifiedMap[plat] = [...CABI_BYTES_SYMBOLS];
    artifactModes[plat] = 'digest_only';
  }

  return {
    ok: errors.length === 0,
    missing: false,
    manifest_source: relNorm,
    verified,
    nativePort,
    verifiedMap,
    artifactModes,
    fresh,
    doc,
    errors,
  };
}

function hostRustTarget() {
  if (process.platform === 'darwin') return process.arch === 'arm64' ? 'aarch64-apple-darwin' : 'x86_64-apple-darwin';
  if (process.platform === 'linux') return process.arch === 'arm64' ? 'aarch64-unknown-linux-gnu' : 'x86_64-unknown-linux-gnu';
  if (process.platform === 'win32') return process.arch === 'arm64' ? 'aarch64-pc-windows-msvc' : 'x86_64-pc-windows-msvc';
  return null;
}

function targetSpecForPlatform(platform, installedTargets = new Set(), hasBin = () => false) {
  if (platform === 'macos' && process.platform === 'darwin') return { triple: hostRustTarget(), ext: 'dylib', sdk: 'macosx', builder: 'cargo' };
  if (platform === 'ios' && process.platform === 'darwin') return { triple: 'aarch64-apple-ios', ext: 'dylib', sdk: 'iphoneos', builder: 'cargo' };
  if (platform === 'web') return { triple: 'wasm32-unknown-unknown', ext: 'wasm', sdk: null, builder: 'cargo' };
  if (platform === 'linux' && process.platform === 'linux') return { triple: hostRustTarget(), ext: 'so', sdk: null, builder: 'cargo' };
  if (platform === 'windows') {
    if (process.platform === 'win32') return { triple: hostRustTarget(), ext: 'dll', sdk: null, builder: 'cargo' };
    if ((process.platform === 'darwin' || process.platform === 'linux') && hasBin('cargo-xwin')) {
      const preferred = process.arch === 'arm64'
        ? ['aarch64-pc-windows-msvc', 'x86_64-pc-windows-msvc']
        : ['x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc'];
      const triple = preferred.find((t) => installedTargets.has(t));
      if (triple) return { triple, ext: 'dll', sdk: null, builder: 'cargo-xwin' };
    }
  }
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

/** Build deterministic Cargo CLI args for a platform ABI build, hard-rejecting `host` on wasm32. */
export function buildCargoArgs(spec, platFeatures = []) {
  const feats = Array.isArray(platFeatures)
    ? [...new Set(platFeatures.filter((f) => typeof f === 'string' && f.trim() !== ''))]
    : [];
  if (spec?.triple === 'wasm32-unknown-unknown' && feats.some(isForbiddenWasmHostFeature)) {
    throw new Error('abi build forbids "host" feature on target wasm32-unknown-unknown');
  }
  const args = spec?.builder === 'cargo-xwin'
    ? ['xwin', 'build', '--release', '--target', spec.triple, '--message-format=json']
    : ['build', '--release', '--target', spec.triple, '--message-format=json'];
  if (feats.length > 0) {
    args.push('--features', feats.join(','));
  }
  return args;
}

export function buildAbi(repoRoot, { platforms = null, emitIndex = false, indexPath = null, configPath = null } = {}) {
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
    const spec = targetSpecForPlatform(plat, installedTargets, hasBin);
    if (!spec || !spec.triple) { unprovisioned.push({ platform: plat, reason: `no local cdylib toolchain for ${plat} on ${process.platform}` }); continue; }
    const platFeatures = Array.isArray(config?.abi?.platform_features?.[plat]) ? config.abi.platform_features[plat] : [];
    if (spec.triple === 'wasm32-unknown-unknown' && platFeatures.some(isForbiddenWasmHostFeature)) {
      errors.push(`abi build forbids "host" feature on target wasm32-unknown-unknown (${plat})`);
      continue;
    }
    if (platFeatures.length > 0 && !useCargo) {
      errors.push(`abi.platform_features.${plat} requires Cargo.toml`);
      continue;
    }
    if (spec.builder === 'cargo-xwin' && !useCargo) { unprovisioned.push({ platform: plat, reason: `cargo-xwin requires Cargo.toml for ${plat}` }); continue; }
    if (!hasRustc || ((useCargo || spec.builder === 'cargo-xwin') && !hasCargo)) { unprovisioned.push({ platform: plat, reason: useCargo ? 'cargo/rustc not installed' : 'rustc not installed' }); continue; }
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
        const cargoArgs = buildCargoArgs(spec, platFeatures);
        const buildEnv = { ...envRes.env };
        if (plat === 'windows' && spec.triple.endsWith('-msvc')) {
          const rfKey = `CARGO_TARGET_${spec.triple.toUpperCase().replace(/-/g, '_')}_RUSTFLAGS`;
          const cur = buildEnv[rfKey] ?? '';
          if (!cur.includes('+crt-static')) buildEnv[rfKey] = `${cur} -C target-feature=+crt-static`.trim();
        }
        const stdout = execFileSync('cargo', cargoArgs, {
          cwd: coreDir, env: buildEnv, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'], timeout: 300000,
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
  let emittedIndexPath = null;
  if (emitIndex) {
    const idxRel = resolveAbiIndexRel(config, indexPath);
    const idxAbs = path.resolve(repoRoot, idxRel);
    try {
      const rootResolved = path.resolve(repoRoot);
      const normIdx = path.relative(rootResolved, idxAbs).split(path.sep).join('/');
      if (!normIdx || normIdx === '..' || normIdx.startsWith('../') || path.isAbsolute(normIdx)) {
        throw new Error(`abi index path escapes repository root: ${idxRel}`);
      }
      if (normIdx === 'generated' || normIdx.startsWith('generated/')) {
        throw new Error(`abi index path cannot reside under generated/: ${normIdx}`);
      }
      const cDir = contractsDirRel(config);
      const normIdxLow = normIdx.toLowerCase();
      const cDirLow = cDir.toLowerCase();
      const adpLow = (config.adaptive?.contract ?? `${cDir}/adaptive.json`).toLowerCase();
      const domCat = classifyContractDomain(normIdxLow, adpLow, cDirLow);
      if ((domCat >= 1 && domCat <= 6) || normIdxLow === `${cDirLow}/coverage.json` || normIdxLow === `${cDirLow}/capabilities.json`) {
        throw new Error(`abi index path "${normIdx}" cannot overwrite or enter a hashed contract domain`);
      }
      assertNoSymlinkEscape(rootResolved, idxAbs);
      const prevIdx = readJsonSafe(idxAbs, normIdx, { requireObject: true, allowMissing: true });
      const idxPlatforms = {};
      if (prevIdx.ok && !prevIdx.missing && prevIdx.value.manifest_version === 2
        && checkAbiManifestFreshness(prevIdx.value, repoRoot, config).ok && isPlainObject(prevIdx.value.platforms)) {
        Object.assign(idxPlatforms, prevIdx.value.platforms);
      }
      for (const [pl, rec] of Object.entries(sortedPlatforms)) {
        idxPlatforms[pl] = {
          mode: effectivePlatformAbiMode(config, pl),
          target: rec.target,
          artifact_sha256: rec.artifact_sha256,
          symbols: [...CABI_BYTES_SYMBOLS],
        };
      }
      for (const pl of config.platforms) {
        if (!Object.hasOwn(idxPlatforms, pl) && effectivePlatformAbiMode(config, pl) === 'native_port') {
          idxPlatforms[pl] = { mode: 'native_port' };
        }
      }
      const sortedIdxPlats = Object.fromEntries(Object.keys(idxPlatforms).sort(cmpCodeUnit).map((k) => [k, idxPlatforms[k]]));
      const idxDoc = {
        schema_version: 1,
        manifest_version: 2,
        abi_version: CABI_BYTES_ABI_VERSION,
        abi_sha256: domainsAfter.abi_sha256,
        schema_sha256: domainsAfter.schema_sha256,
        abi_surface_sha256: abiSurfaceSha,
        platforms: sortedIdxPlats,
      };
      writeFileAtomicExcl(idxAbs, JSON.stringify(idxDoc, null, 2) + '\n');
      emittedIndexPath = normIdx;
    } catch (err) {
      return { ok: false, built: [], unprovisioned, errors: [`failed writing abi-index: ${err.message}`] };
    }
  }
  return {
    ok: true,
    manifest_path: 'generated/abi-verified.json',
    ...(emittedIndexPath ? { index_path: emittedIndexPath } : {}),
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

/**
 * Strictly read-only verification of `generated/abi-verified.json` or committed hermetic
 * `contracts/abi-index.json`. Returns granular exit codes:
 *   0 — verified (all required platforms present on a fresh, valid manifest)
 *   2 — stale, missing, unreadable, invalid, or failed artifact verification
 *   3 — manifest valid & fresh, but required/strict platform(s) unprovisioned
 */
export function verifyAbi(repoRoot, { requirePlatforms = null, strictPlatforms = false, indexPath = null, configPath = null } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) return { ok: false, status: 'CONFIG_ERROR', exit_code: 2, errors: cfgRes.errors };
  const config = cfgRes.config;
  if (config.archetype !== 'inproc' || config.core.bridge !== 'cabi-bytes') {
    return { ok: false, status: 'UNSUPPORTED', exit_code: 2, errors: ['spina abi verify supports only archetype = "inproc" with bridge = "cabi-bytes"'] };
  }

  const localManifestAbs = path.join(repoRoot, 'generated', 'abi-verified.json');
  const idxRel = resolveAbiIndexRel(config, indexPath);
  const idxAbs = path.resolve(repoRoot, idxRel);
  const localExists = (() => { try { fs.lstatSync(localManifestAbs); return true; } catch { return false; } })();
  const idxExists = (() => { try { fs.lstatSync(idxAbs); return true; } catch { return false; } })();
  const useIndex = Boolean(indexPath) || (!localExists && idxExists);

  let manifestSource = 'generated/abi-verified.json';
  let fresh;
  let doc;
  let verified = [];
  let manifestErrors = [];
  let indexNativePort = [];
  let artifactModes = null;

  if (useIndex) {
    const idxRes = loadAndVerifyAbiIndex(repoRoot, config, idxRel);
    manifestSource = idxRes.manifest_source ?? idxRel;
    if (idxRes.missing) {
      return { ok: false, status: 'MISSING', exit_code: 2, manifest_source: manifestSource, verified: [], unprovisioned: [], errors: idxRes.errors };
    }
    fresh = idxRes.fresh;
    doc = idxRes.doc;
    verified = idxRes.verified;
    indexNativePort = idxRes.nativePort;
    artifactModes = idxRes.artifactModes;
    manifestErrors = [...idxRes.errors];
  } else {
    const loaded = readJsonSafe(localManifestAbs, 'generated/abi-verified.json');
    if (!loaded.ok) {
      return { ok: false, status: 'MISSING', exit_code: 2, manifest_source: manifestSource, verified: [], unprovisioned: [], errors: [loaded.error] };
    }
    doc = loaded.value;
    try { fresh = checkAbiManifestFreshness(doc, repoRoot, config); }
    catch (err) {
      return { ok: false, status: 'STALE', exit_code: 2, manifest_source: manifestSource, verified: [], unprovisioned: [], errors: [err.message] };
    }
    manifestErrors = [...fresh.errors];
    if (!isPlainObject(doc.platforms)) {
      return { ok: false, status: 'INVALID', exit_code: 2, manifest_source: manifestSource, verified: [], unprovisioned: [], errors: [...manifestErrors, 'platforms must be a JSON object'] };
    }
    const seen = new Set();
    for (const [plat, rec] of Object.entries(doc.platforms).sort(([a], [b]) => cmpCodeUnit(a, b))) {
      if (!verifyPlatformAbiRecord(repoRoot, plat, rec, seen)) manifestErrors.push(`ABI record failed verification for "${plat}"`);
      else verified.push(plat);
    }
  }

  const nativePortSet = new Set();
  for (const pl of config.platforms) {
    if (effectivePlatformAbiMode(config, pl) === 'native_port') nativePortSet.add(pl);
  }
  const nativePortPlatforms = [...nativePortSet].sort(cmpCodeUnit);
  const verifiedSet = new Set(verified);
  const expectedCabiPlatforms = config.platforms.filter((pl) => {
    const m = effectivePlatformAbiMode(config, pl);
    if (m === 'none' || m === 'native_port') return false;
    return true;
  });
  const unprovisioned = expectedCabiPlatforms
    .filter((pl) => !verifiedSet.has(pl))
    .map((pl) => ({ platform: pl, reason: `no verified artifact recorded in ${manifestSource}` }));

  const explicitRequire = Array.isArray(requirePlatforms)
    ? [...new Set(requirePlatforms.map((s) => String(s).trim()).filter(Boolean))]
    : [];
  const explicitRequireSet = new Set(explicitRequire);
  const requiredSet = new Set(explicitRequire);
  if (strictPlatforms) {
    for (const pl of expectedCabiPlatforms) requiredSet.add(pl);
  }
  const requiredList = [...requiredSet].sort(cmpCodeUnit);
  const missingRequired = [];
  const reqErrors = [];
  if (requiredList.length > 0) {
    for (const pl of requiredList) {
      const cfgExempt = !explicitRequireSet.has(pl) && nativePortSet.has(pl);
      if (!verifiedSet.has(pl) && !cfgExempt) {
        missingRequired.push(pl);
        reqErrors.push(`Required platform "${pl}" is not ABI-verified (missing or unprovisioned in ${manifestSource})`);
      }
    }
  }

  let dispatchOpsSummary = null;
  const doRel = `${contractsDirRel(config)}/dispatch_ops.json`;
  if (fs.existsSync(path.join(repoRoot, doRel))) {
    const doRes = checkDispatchOps(repoRoot, config, { mode: 'dev' });
    dispatchOpsSummary = {
      ok: doRes.ok,
      total_ops: doRes.total_ops,
      platforms: Object.fromEntries(
        Object.entries(doRes.platforms).map(([k, v]) => [k, { wrapped_ratio: v.wrapped_ratio, called_ratio: v.called_ratio, wrapped_unused: v.wrapped_unused.length, unwrapped: v.unwrapped.length }]),
      ),
    };
  }

  const allErrors = [...manifestErrors, ...reqErrors];
  const exitCode = manifestErrors.length > 0 ? 2 : (missingRequired.length > 0 ? 3 : 0);
  const status = exitCode === 0 ? 'VERIFIED' : (exitCode === 2 ? 'STALE_OR_INVALID' : 'UNPROVISIONED');

  return {
    ok: exitCode === 0,
    status,
    exit_code: exitCode,
    manifest_source: manifestSource,
    manifest_version: fresh?.version ?? doc?.manifest_version ?? null,
    abi_version: doc?.abi_version ?? null,
    strict_platforms: Boolean(strictPlatforms),
    ...(fresh?.version === 2
      ? { abi_sha256: fresh.abi_sha256, schema_sha256: fresh.schema_sha256, abi_surface_sha256: fresh.abi_surface_sha256 }
      : (fresh?.version === 1 ? { contract_sha256: fresh.contract_sha256, core_sha256: fresh.core_sha256 } : {})),
    verified,
    native_port_platforms: nativePortPlatforms,
    unprovisioned,
    ...(artifactModes ? { artifact_modes: artifactModes } : {}),
    ...(requiredList.length > 0 ? { required: requiredList, missing_required: missingRequired } : {}),
    ...(dispatchOpsSummary ? { dispatch_ops: dispatchOpsSummary } : {}),
    errors: allErrors,
  };
}
