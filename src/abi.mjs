/**
 * `spina abi build | verify` — Real `cabi-bytes` v1 artifact builder & verifier.
 * Stages binaries into temp files, verifies the complete 7-symbol export set before
 * committing atomically into `generated/artifacts/` (OUTSIDE `core/` so `core_sha256`
 * never self-invalidates), and recomputes `core_sha256` after Cargo builds.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { CABI_BYTES_ABI_VERSION, CABI_BYTES_SYMBOLS, resolvePaths } from './constants.mjs';
import { loadSpinaConfig } from './config.mjs';
import { detectLocalRustTargets, verifyPlatformAbiRecord } from './cell-matrix.mjs';
import { assertNoSymlinkEscape, hashContractsDir, hashCoreSources, sha256File } from './hash.mjs';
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

function realOrResolved(p) {
  try { return fs.realpathSync(p); } catch { return path.resolve(p); }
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

function cleanupStaged(staged) {
  for (const s of staged) {
    try { fs.rmSync(s.stageAbs, { force: true }); } catch {}
  }
}

export function buildAbi(repoRoot, { platforms = null } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot);
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  if (config.archetype !== 'inproc' || config.core.bridge !== 'cabi-bytes') {
    return { ok: false, errors: ['spina abi build supports only archetype = "inproc" with bridge = "cabi-bytes"'] };
  }

  const requested = platforms && platforms.length > 0 ? [...new Set(platforms)] : [...config.platforms];
  for (const pl of requested) {
    if (!config.platforms.includes(pl)) {
      return { ok: false, errors: [`Platform "${pl}" is not enabled in spina.toml (enabled: ${config.platforms.join(', ')})`] };
    }
  }

  const p = resolvePaths(config);
  const coreDir = path.join(repoRoot, p.core);
  const cargoToml = path.join(coreDir, 'Cargo.toml');
  const libRs = path.join(coreDir, 'src', 'lib.rs');
  if (!fs.existsSync(libRs)) return { ok: false, errors: [`Missing Rust entry point: ${p.core}/src/lib.rs`] };

  let contractShaBefore;
  try { contractShaBefore = hashContractsDir(repoRoot).contractSha256; }
  catch (err) { return { ok: false, errors: [err.message] }; }

  const installedTargets = new Set(detectLocalRustTargets());
  const hasRustc = (() => { try { execFileSync('which', ['rustc'], { stdio: 'ignore' }); return true; } catch { return false; } })();
  const hasCargo = (() => { try { execFileSync('which', ['cargo'], { stdio: 'ignore' }); return true; } catch { return false; } })();
  const useCargo = fs.existsSync(cargoToml);

  const staged = [];
  const built = {};
  const unprovisioned = [];
  const errors = [];
  const seenDigests = new Set();

  for (const plat of requested) {
    if (plat === 'linux' && config.archetype === 'inproc' && process.platform !== 'linux') {
      unprovisioned.push({ platform: plat, reason: `cross-compile linux cdylib not provisioned on ${process.platform}` });
      continue;
    }
    const spec = targetSpecForPlatform(plat);
    if (!spec || !spec.triple) {
      unprovisioned.push({ platform: plat, reason: `no local cdylib toolchain for ${plat} on ${process.platform}` });
      continue;
    }
    if (!hasRustc || (useCargo && !hasCargo)) {
      unprovisioned.push({ platform: plat, reason: useCargo ? 'cargo/rustc not installed' : 'rustc not installed' });
      continue;
    }
    if (installedTargets.size > 0 && !installedTargets.has(spec.triple)) {
      unprovisioned.push({ platform: plat, reason: `rustup target ${spec.triple} not installed` });
      continue;
    }
    const envRes = sdkEnv(spec.sdk);
    if (!envRes.ok) { unprovisioned.push({ platform: plat, reason: envRes.error }); continue; }

    const outRel = `generated/artifacts/${plat}.${spec.ext}`;
    const stageRel = `generated/artifacts/.stage-${plat}-${process.pid}-${Date.now()}.${spec.ext}`;
    let outAbs;
    let stageAbs;
    try {
      outAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, outRel));
      stageAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, stageRel));
    } catch (err) { errors.push(err.message); continue; }
    fs.mkdirSync(path.dirname(stageAbs), { recursive: true });

    try {
      if (useCargo) {
        const stdout = execFileSync('cargo', ['build', '--release', '--target', spec.triple, '--message-format=json'], {
          cwd: coreDir, env: envRes.env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'], timeout: 300000,
        });
        const srcArt = selectCargoCdylibFromJson(stdout, cargoToml, spec.ext);
        fs.copyFileSync(srcArt, stageAbs);
      } else {
        const rustcArgs = ['--crate-type=cdylib', '--edition=2021', '--target', spec.triple, '-D', 'warnings'];
        if (spec.ext === 'dylib') rustcArgs.push('-C', `link-arg=-Wl,-install_name,@rpath/${plat}.dylib`);
        rustcArgs.push('-o', stageAbs, libRs);
        execFileSync('rustc', rustcArgs, {
          env: envRes.env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 120000,
        });
      }
    } catch (err) {
      try { fs.rmSync(stageAbs, { force: true }); } catch {}
      errors.push(`abi build failed for ${plat} (${spec.triple}): ${(err.stderr || err.stdout || err.message).toString().trim().slice(0, 500)}`);
      continue;
    }

    const rec = { target: spec.triple, artifact_path: outRel, artifact_sha256: sha256File(stageAbs), symbols: [...CABI_BYTES_SYMBOLS] };
    if (!verifyPlatformAbiRecord(repoRoot, plat, rec, seenDigests, { artifactPathOverride: stageRel })) {
      try { fs.rmSync(stageAbs, { force: true }); } catch {}
      errors.push(`abi self-verification failed for ${plat} (${outRel}): format/magic/nm/WASM signature check rejected artifact`);
      continue;
    }
    staged.push({ plat, outAbs, stageAbs });
    built[plat] = rec;
  }

  if (errors.length > 0) {
    cleanupStaged(staged);
    return { ok: false, built: [], unprovisioned, errors };
  }

  // Recompute hashes after Cargo build (first build may create Cargo.lock inside core/).
  let contractSha;
  let coreSha;
  try {
    contractSha = hashContractsDir(repoRoot).contractSha256;
    if (contractSha !== contractShaBefore) throw new Error('contracts/ changed during abi build');
    coreSha = hashCoreSources(repoRoot, config);
  } catch (err) {
    cleanupStaged(staged);
    return { ok: false, built: [], unprovisioned, errors: [err.message] };
  }

  const manifestPath = path.join(repoRoot, 'generated', 'abi-verified.json');
  const prev = readJsonSafe(manifestPath, 'generated/abi-verified.json', { allowMissing: true });
  let mergedPlatforms = { ...built };
  if (prev.ok && !prev.missing && isPlainObject(prev.value)
    && prev.value.abi_version === CABI_BYTES_ABI_VERSION
    && prev.value.contract_sha256 === contractSha
    && prev.value.core_sha256 === coreSha
    && isPlainObject(prev.value.platforms)) {
    mergedPlatforms = { ...prev.value.platforms, ...built };
  }
  const sortedPlatforms = Object.fromEntries(Object.keys(mergedPlatforms).sort(cmpCodeUnit).map((k) => [k, mergedPlatforms[k]]));
  const manifest = { abi_version: CABI_BYTES_ABI_VERSION, contract_sha256: contractSha, core_sha256: coreSha, platforms: sortedPlatforms };

  // Snapshot existing destination binaries & manifest before atomic commit; roll back on error.
  const backups = [];
  let prevManifest = null;
  try {
    assertNoSymlinkEscape(repoRoot, manifestPath);
    prevManifest = fs.existsSync(manifestPath) ? fs.readFileSync(manifestPath) : null;
    for (const s of staged) {
      const existed = fs.existsSync(s.outAbs);
      backups.push({ outAbs: s.outAbs, prevBuf: existed ? fs.readFileSync(s.outAbs) : null });
      fs.renameSync(s.stageAbs, s.outAbs);
    }
    writeFileAtomicExcl(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
  } catch (err) {
    cleanupStaged(staged);
    for (const b of backups.reverse()) {
      try {
        if (b.prevBuf === null) fs.rmSync(b.outAbs, { force: true });
        else writeFileAtomicExcl(b.outAbs, b.prevBuf);
      } catch {}
    }
    if (prevManifest !== null) { try { writeFileAtomicExcl(manifestPath, prevManifest); } catch {} }
    return { ok: false, built: [], unprovisioned, errors: [err.message] };
  }

  return {
    ok: true,
    manifest_path: 'generated/abi-verified.json',
    abi_version: CABI_BYTES_ABI_VERSION,
    contract_sha256: contractSha,
    core_sha256: coreSha,
    built: Object.keys(built).sort(cmpCodeUnit),
    unprovisioned,
    errors: [],
  };
}

/** Strictly read-only verification of `generated/abi-verified.json`. */
export function verifyAbi(repoRoot) {
  const cfgRes = loadSpinaConfig(repoRoot);
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  if (config.archetype !== 'inproc' || config.core.bridge !== 'cabi-bytes') {
    return { ok: false, errors: ['spina abi verify supports only archetype = "inproc" with bridge = "cabi-bytes"'] };
  }

  const loaded = readJsonSafe(path.join(repoRoot, 'generated', 'abi-verified.json'), 'generated/abi-verified.json');
  if (!loaded.ok) return { ok: false, verified: [], unprovisioned: [], errors: [loaded.error] };
  const doc = loaded.value;

  let contractSha;
  let coreSha;
  try {
    contractSha = hashContractsDir(repoRoot).contractSha256;
    coreSha = hashCoreSources(repoRoot, config);
  } catch (err) {
    return { ok: false, verified: [], unprovisioned: [], errors: [err.message] };
  }

  const errors = [];
  if (doc.abi_version !== CABI_BYTES_ABI_VERSION) errors.push(`abi_version mismatch: ${doc.abi_version} !== ${CABI_BYTES_ABI_VERSION}`);
  if (doc.contract_sha256 !== contractSha) errors.push('contract_sha256 mismatch (manifest stale)');
  if (doc.core_sha256 !== coreSha) errors.push('core_sha256 mismatch (core sources modified since build)');
  if (!isPlainObject(doc.platforms)) {
    return { ok: false, verified: [], unprovisioned: [], errors: [...errors, 'platforms must be a JSON object'] };
  }

  const verified = [];
  const seen = new Set();
  for (const [plat, rec] of Object.entries(doc.platforms).sort(([a], [b]) => cmpCodeUnit(a, b))) {
    const syms = verifyPlatformAbiRecord(repoRoot, plat, rec, seen);
    if (!syms) errors.push(`ABI record failed verification for "${plat}"`);
    else verified.push(plat);
  }
  const unprovisioned = config.platforms
    .filter((pl) => !Object.hasOwn(doc.platforms, pl))
    .map((pl) => ({ platform: pl, reason: 'no verified artifact recorded in generated/abi-verified.json' }));

  return { ok: errors.length === 0, abi_version: doc.abi_version, contract_sha256: contractSha, core_sha256: coreSha, verified, unprovisioned, errors };
}
