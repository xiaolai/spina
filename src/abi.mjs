/**
 * `spina abi build | verify` — Real `cabi-bytes` v1 artifact builder & verifier.
 * Writes compiled cdylib/wasm binaries into `generated/artifacts/` (OUTSIDE `core/`
 * so `core_sha256` never self-invalidates) and manifests to `generated/abi-verified.json`.
 * Absent targets/toolchains remain honestly `UNPROVISIONED`.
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

function findCargoCdylib(coreDir, triple, ext) {
  const relDir = path.join(coreDir, 'target', triple, 'release');
  if (!fs.existsSync(relDir)) return null;
  const suffix = `.${ext}`;
  const hits = fs.readdirSync(relDir).filter((n) => n.endsWith(suffix) && !n.includes('.d.')).sort(cmpCodeUnit);
  if (hits.length === 0) return null;
  return path.join(relDir, hits[0]);
}

export function buildAbi(repoRoot, { platforms = null } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot);
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const config = cfgRes.config;
  if (config.archetype !== 'inproc' || config.core.bridge !== 'cabi-bytes') {
    return { ok: false, errors: ['spina abi build supports only archetype = "inproc" with bridge = "cabi-bytes"'] };
  }

  const requested = platforms && platforms.length > 0 ? [...new Set(platforms)] : [...config.platforms];
  for (const p of requested) {
    if (!config.platforms.includes(p)) {
      return { ok: false, errors: [`Platform "${p}" is not enabled in spina.toml (enabled: ${config.platforms.join(', ')})`] };
    }
  }

  const p = resolvePaths(config);
  const coreDir = path.join(repoRoot, p.core);
  const cargoToml = path.join(coreDir, 'Cargo.toml');
  const libRs = path.join(coreDir, 'src', 'lib.rs');
  if (!fs.existsSync(libRs)) {
    return { ok: false, errors: [`Missing Rust entry point: ${p.core}/src/lib.rs`] };
  }

  let contractSha;
  let coreSha;
  try {
    contractSha = hashContractsDir(repoRoot).contractSha256;
    coreSha = hashCoreSources(repoRoot, config);
  } catch (err) {
    return { ok: false, errors: [err.message] };
  }

  const installedTargets = new Set(detectLocalRustTargets());
  const hasRustc = (() => { try { execFileSync('which', ['rustc'], { stdio: 'ignore' }); return true; } catch { return false; } })();
  const hasCargo = (() => { try { execFileSync('which', ['cargo'], { stdio: 'ignore' }); return true; } catch { return false; } })();
  const useCargo = fs.existsSync(cargoToml);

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
    if (!envRes.ok) {
      unprovisioned.push({ platform: plat, reason: envRes.error });
      continue;
    }

    const outRel = `generated/artifacts/${plat}.${spec.ext}`;
    let outAbs;
    try { outAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, outRel)); }
    catch (err) { errors.push(err.message); continue; }
    fs.mkdirSync(path.dirname(outAbs), { recursive: true });

    try {
      if (useCargo) {
        execFileSync('cargo', ['build', '--release', '--target', spec.triple], {
          cwd: coreDir, env: envRes.env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 300000,
        });
        const srcArt = findCargoCdylib(coreDir, spec.triple, spec.ext);
        if (!srcArt) throw new Error(`cargo produced no *.${spec.ext} in ${p.core}/target/${spec.triple}/release`);
        fs.copyFileSync(srcArt, outAbs);
      } else {
        execFileSync('rustc', ['--crate-type=cdylib', '--edition=2021', '--target', spec.triple, '-D', 'warnings', '-o', outAbs, libRs], {
          env: envRes.env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 120000,
        });
      }
    } catch (err) {
      errors.push(`abi build failed for ${plat} (${spec.triple}): ${(err.stderr || err.stdout || err.message).toString().trim().slice(0, 500)}`);
      continue;
    }

    const rec = {
      target: spec.triple,
      artifact_path: outRel,
      artifact_sha256: sha256File(outAbs),
      symbols: [...CABI_BYTES_SYMBOLS],
    };
    const verifiedSyms = verifyPlatformAbiRecord(repoRoot, plat, rec, seenDigests);
    if (!verifiedSyms) {
      errors.push(`abi self-verification failed for ${plat} (${outRel}): format/magic/nm/WASM signature check rejected artifact`);
      continue;
    }
    built[plat] = rec;
  }

  if (errors.length > 0) {
    return { ok: false, built: Object.keys(built), unprovisioned, errors };
  }

  // Merge with existing valid records for same contract/core SHA so partial `--platforms` preserves others.
  let mergedPlatforms = { ...built };
  const manifestPath = path.join(repoRoot, 'generated', 'abi-verified.json');
  const prev = readJsonSafe(manifestPath, 'generated/abi-verified.json', { allowMissing: true });
  if (prev.ok && !prev.missing && isPlainObject(prev.value)
    && prev.value.abi_version === CABI_BYTES_ABI_VERSION
    && prev.value.contract_sha256 === contractSha
    && prev.value.core_sha256 === coreSha
    && isPlainObject(prev.value.platforms)) {
    mergedPlatforms = { ...prev.value.platforms, ...built };
  }
  const sortedPlatforms = Object.fromEntries(Object.keys(mergedPlatforms).sort(cmpCodeUnit).map((k) => [k, mergedPlatforms[k]]));

  const manifest = {
    abi_version: CABI_BYTES_ABI_VERSION,
    contract_sha256: contractSha,
    core_sha256: coreSha,
    platforms: sortedPlatforms,
  };
  try {
    assertNoSymlinkEscape(repoRoot, manifestPath);
    writeFileAtomicExcl(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
  } catch (err) {
    return { ok: false, built: Object.keys(built), unprovisioned, errors: [err.message] };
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

  const manifestPath = path.join(repoRoot, 'generated', 'abi-verified.json');
  const loaded = readJsonSafe(manifestPath, 'generated/abi-verified.json');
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
  if (doc.contract_sha256 !== contractSha) errors.push(`contract_sha256 mismatch (manifest stale)`);
  if (doc.core_sha256 !== coreSha) errors.push(`core_sha256 mismatch (core sources modified since build)`);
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
    .filter((p) => !Object.hasOwn(doc.platforms, p))
    .map((p) => ({ platform: p, reason: 'no verified artifact recorded in generated/abi-verified.json' }));

  return {
    ok: errors.length === 0,
    abi_version: doc.abi_version,
    contract_sha256: contractSha,
    core_sha256: coreSha,
    verified,
    unprovisioned,
    errors,
  };
}
