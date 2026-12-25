/**
 * INV_NO_SILENT_SKIP cell matrix evaluator.
 * Rejects `SPINA_TOOLCHAINS_OVERRIDE` in `--mode release`, separates ABI declaration
 * status from real compiled-symbol verification (`UNPROVISIONED` until compiled manifest
 * matches `contract_sha256` & `abi_version`), and uses the shared comment-aware lexer.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { CABI_BYTES_ABI_VERSION, CABI_BYTES_SYMBOLS, CELL_STATUS, CELL_STATUS_NAMES, GATE_VERDICT } from './constants.mjs';
import { assertNoSymlinkEscape, hashContractsDir, hashCoreSources, sha256File } from './hash.mjs';
import { stripComments } from './lexer.mjs';
import { isPlainObject, readJsonSafe } from './utils.mjs';

export function resolveCellStatus(applicable, hasReason, toolchainAvailable, checkPassed) {
  if (applicable === 0) return hasReason === 1 ? CELL_STATUS.NOT_APPLICABLE : CELL_STATUS.FAIL;
  if (applicable !== 1) return CELL_STATUS.FAIL;
  if (toolchainAvailable === 0) return CELL_STATUS.UNPROVISIONED;
  if (toolchainAvailable !== 1) return CELL_STATUS.FAIL;
  return checkPassed === 1 ? CELL_STATUS.PASS : CELL_STATUS.FAIL;
}

export function evaluateMatrixGate(mode, failCount, unprovisionedCount, missingReasonCount) {
  if (failCount > 0 || missingReasonCount > 0) return GATE_VERDICT.GATE_FAIL;
  if (unprovisionedCount > 0) {
    return mode === 1 ? GATE_VERDICT.GATE_FAIL : GATE_VERDICT.GATE_DEV_UNPROVISIONED_WARN;
  }
  return GATE_VERDICT.GATE_PASS;
}

function hasBinary(cmd) {
  try {
    execFileSync('which', [cmd], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function isExecFile(p) {
  try { fs.accessSync(p, fs.constants.X_OK); return fs.statSync(p).isFile(); } catch { return false; }
}

export function detectToolchains() {
  if (process.env.SPINA_TOOLCHAINS_OVERRIDE) {
    const allowed = new Set(process.env.SPINA_TOOLCHAINS_OVERRIDE.split(',').map((s) => s.trim()).filter(Boolean));
    return {
      map: Object.fromEntries(['macos', 'ios', 'android', 'harmony', 'windows', 'linux', 'web'].map((p) => [p, allowed.has(p)])),
      overrideActive: true,
    };
  }
  const isMac = process.platform === 'darwin';
  const androidHome = process.env.ANDROID_HOME;
  const devecoHome = process.env.DEVECO_SDK_HOME;
  return {
    map: {
      macos: isMac && hasBinary('swiftc'),
      ios: isMac && hasBinary('xcrun'),
      android: hasBinary('gradle') || Boolean(androidHome && (isExecFile(path.join(androidHome, 'platform-tools', 'adb')) || isExecFile(path.join(androidHome, 'cmdline-tools', 'latest', 'bin', 'sdkmanager')))),
      harmony: hasBinary('hvigorw') || hasBinary('ohpm') || Boolean(devecoHome && (isExecFile(path.join(devecoHome, 'default', 'openharmony', 'toolchains', 'hdc')) || isExecFile(path.join(devecoHome, 'hmscore', 'default', 'toolchains', 'hdc')))),
      windows: hasBinary('dotnet'),
      linux: hasBinary('cargo'),
      web: hasBinary('node'),
    },
    overrideActive: false,
  };
}

function makeCell(axis, row, col, applicable, reason, toolchainAvailable, passed, detail = '', extra = {}) {
  const hasReason = reason && reason.trim().length > 0 ? 1 : 0;
  const code = resolveCellStatus(applicable ? 1 : 0, hasReason, toolchainAvailable ? 1 : 0, passed ? 1 : 0);
  const status = CELL_STATUS_NAMES[code];
  const cell = { axis, row, col, status, code, ...extra };
  if (status === 'NOT_APPLICABLE') cell.reason = reason;
  if (status === 'UNPROVISIONED') cell.missing_toolchain = reason || col;
  if (detail) cell.detail = detail;
  return cell;
}

function verifyPlatformAbiRecord(repoRoot, rec, seenDigests) {
  if (!isPlainObject(rec) || typeof rec.artifact_path !== 'string' || typeof rec.artifact_sha256 !== 'string' || !Array.isArray(rec.symbols)) return null;
  if (!/^[0-9a-f]{64}$/.test(rec.artifact_sha256) || seenDigests.has(rec.artifact_sha256)) return null;
  let safe;
  try { safe = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, rec.artifact_path)); } catch { return null; }
  let st;
  try { st = fs.lstatSync(safe); } catch { return null; }
  if (!st.isFile() || sha256File(safe) !== rec.artifact_sha256) return null;
  seenDigests.add(rec.artifact_sha256);
  return rec.symbols;
}

function loadCompiledAbiManifest(repoRoot, contractSha256, coreSha256) {
  const res = readJsonSafe(path.join(repoRoot, 'generated', 'abi-verified.json'), 'generated/abi-verified.json', { allowMissing: true });
  if (!res.ok || res.missing || !isPlainObject(res.value)) return null;
  if (res.value.abi_version !== CABI_BYTES_ABI_VERSION || res.value.contract_sha256 !== contractSha256 || res.value.core_sha256 !== coreSha256 || !isPlainObject(res.value.platforms)) return null;
  const verified = Object.create(null);
  const seenDigests = new Set();
  for (const [p, rec] of Object.entries(res.value.platforms)) {
    const syms = verifyPlatformAbiRecord(repoRoot, rec, seenDigests);
    if (syms) verified[p] = syms;
  }
  return verified;
}

export function evaluateCellMatrix(repoRoot, config, { mode = 'dev', invariantResults = {}, toolchains = null } = {}) {
  const envOverride = Boolean(process.env.SPINA_TOOLCHAINS_OVERRIDE);
  const injected = toolchains !== null;
  const detected = injected ? { map: toolchains, overrideActive: true } : detectToolchains();
  const tc = detected.map;
  const cells = [];
  const errors = [];
  const warnings = [];

  for (const res of Object.values(invariantResults)) {
    for (const w of res?.warnings ?? []) warnings.push(w);
  }
  if (envOverride || injected) {
    if (mode === 'release') {
      errors.push('INV_NO_SILENT_SKIP (release mode): SPINA_TOOLCHAINS_OVERRIDE and injected toolchains are forbidden in release checks');
    } else {
      warnings.push('SPINA_TOOLCHAINS_OVERRIDE is active (toolchain detection overridden)');
    }
  }

  const verifierNames = [
    'INV_SPINA_CLEAN_GEN',
    'INV_ONE_OWNER_RATCHET',
    'INV_RT_AND_WIRING_ISOLATION',
    'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
  ];

  // 1. (platform × verifier) static/contract matrix
  for (const platform of config.platforms) {
    for (const v of verifierNames) {
      const res = Object.hasOwn(invariantResults, v) ? invariantResults[v] : null;
      const passed = res ? Boolean(res.ok) : false;
      const available = Object.hasOwn(tc, platform) ? Boolean(tc[platform]) : false;
      cells.push(makeCell(
        'platform_x_verifier', platform, v, true, available ? '' : `${platform}-toolchain`,
        available, passed, passed ? '' : (res?.errors?.[0] ?? `missing verifier result for ${v}`),
      ));
    }
  }

  // 2. (c_abi_symbol × platform) — separates declaration vs compiled-symbol verification!
  let abiHashFailed = false;
  if (config.archetype === 'inproc' && config.core.bridge === 'cabi-bytes') {
    const headerPath = path.join(repoRoot, 'core', 'include', 'spina_kernel.h');
    const headerText = fs.existsSync(headerPath) ? stripComments(fs.readFileSync(headerPath, 'utf8')) : '';
    let contractSha = '';
    let coreSha = '';
    try { contractSha = hashContractsDir(repoRoot).contractSha256; coreSha = hashCoreSources(repoRoot); } catch (err) {
      abiHashFailed = true;
      errors.push(`INV_NO_SILENT_SKIP: failed hashing contract/core inputs for ABI verification: ${err.message}`);
    }
    const compiledPlatforms = (contractSha && coreSha) ? loadCompiledAbiManifest(repoRoot, contractSha, coreSha) : null;
    const bridgeFiles = {
      macos: 'apple/Generated/SpinaKernelBridge.generated.swift',
      ios: 'apple/Generated/SpinaKernelBridge.generated.swift',
      android: 'android/generated/SpinaKernelBridge.generated.kt',
      harmony: 'harmony/generated/SpinaKernelBridge.generated.ets',
      windows: 'windows/Generated/SpinaKernelBridge.g.cs',
      web: 'web/generated/spina-kernel-bridge.generated.ts',
    };
    for (const sym of CABI_BYTES_SYMBOLS) {
      const hdrProtoRe = new RegExp(`\\b(?:void|int32_t|uint32_t)\\s+${sym}\\s*\\([^;]*\\)\\s*;`);
      const stubRe = new RegExp(`["']${sym}["']|\\b${sym}\\s*\\(`);
      for (const platform of config.platforms) {
        if (platform === 'linux') {
          cells.push(makeCell('cabi_x_platform', sym, platform, false, 'direct Cargo link in gtk4-rs', true, true));
          continue;
        }
        const rel = bridgeFiles[platform];
        const abs = rel ? path.join(repoRoot, rel) : null;
        const stubText = abs && fs.existsSync(abs) ? stripComments(fs.readFileSync(abs, 'utf8')) : '';
        const declared = hdrProtoRe.test(headerText) && stubRe.test(stubText);
        const compiledList = compiledPlatforms && Array.isArray(compiledPlatforms[platform]) ? compiledPlatforms[platform] : null;
        const compiledVerified = Boolean(compiledList && compiledList.includes(sym));
        const observableFail = !declared || (Boolean(compiledList) && !compiledVerified);
        const available = observableFail ? true : Boolean(tc[platform]) && Boolean(compiledList);
        const missingReason = !tc[platform] ? `${platform}-toolchain` : 'compiled-abi-manifest (generated/abi-verified.json)';
        cells.push(makeCell(
          'cabi_x_platform', sym, platform, true, available ? '' : missingReason,
          available, declared && compiledVerified,
          !declared ? `symbol "${sym}" missing in header or ${rel}` : (compiledList && !compiledVerified ? `symbol "${sym}" missing from compiled manifest` : ''),
          { declaration_status: declared ? 'DECLARED' : 'MISSING', compiled_verified: compiledVerified },
        ));
      }
    }
  }

  // 3. Guard-level UNPROVISIONED dependencies (e.g., absent external secret_patterns.json).
  for (const res of Object.values(invariantResults)) {
    for (const u of res?.unprovisioned_checks ?? []) {
      cells.push(makeCell(u.axis, u.row, u.col, true, u.missing_toolchain, false, false));
    }
  }

  let failCount = 0;
  let unprovisionedCount = 0;
  for (const c of cells) {
    if (c.status === 'FAIL') failCount++;
    else if (c.status === 'UNPROVISIONED') unprovisionedCount++;
  }
  const modeCode = mode === 'release' ? 1 : 0;
  const overrideFail = detected.overrideActive && mode === 'release';
  const verdictCode = (overrideFail || abiHashFailed) ? GATE_VERDICT.GATE_FAIL : evaluateMatrixGate(modeCode, failCount, unprovisionedCount, 0);
  if (failCount > 0) {
    errors.push(`${failCount} cell(s) resolved to FAIL`);
  }
  if (unprovisionedCount > 0 && mode === 'release') {
    errors.push(`INV_NO_SILENT_SKIP (release mode): ${unprovisionedCount} UNPROVISIONED cell(s) fail closed`);
  }
  if (unprovisionedCount > 0 && mode === 'dev') {
    warnings.push(`INV_NO_SILENT_SKIP (dev mode): ${unprovisionedCount} UNPROVISIONED cell(s) surfaced (not PASS)`);
  }

  return {
    ok: verdictCode === GATE_VERDICT.GATE_PASS || (mode === 'dev' && verdictCode === GATE_VERDICT.GATE_DEV_UNPROVISIONED_WARN),
    verdict: verdictCode === GATE_VERDICT.GATE_PASS ? 'PASS' : verdictCode === GATE_VERDICT.GATE_DEV_UNPROVISIONED_WARN ? 'UNPROVISIONED' : 'FAIL',
    verdictCode,
    mode,
    toolchains_override_active: detected.overrideActive,
    counts: {
      total: cells.length,
      pass: cells.filter((c) => c.status === 'PASS').length,
      fail: cells.filter((c) => c.status === 'FAIL').length,
      not_applicable: cells.filter((c) => c.status === 'NOT_APPLICABLE').length,
      unprovisioned: unprovisionedCount,
    },
    cells,
    errors,
    warnings,
  };
}
