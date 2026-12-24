/**
 * INV_NO_SILENT_SKIP cell matrix evaluator.
 * Mirrors formally proved `cell_resolve` and `matrix_gate_verdict` in
 * `verification/targets/spina_invariants/rattle/spina_invariants/src/main.rt`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { CABI_BYTES_SYMBOLS, CELL_STATUS, CELL_STATUS_NAMES, GATE_VERDICT } from './constants.mjs';

/**
 * Pure model function replayed 1:1 against frozen Rattle/AnTT vectors.
 */
export function resolveCellStatus(applicable, hasReason, toolchainAvailable, checkPassed) {
  if (applicable === 0) {
    return hasReason === 1 ? CELL_STATUS.NOT_APPLICABLE : CELL_STATUS.FAIL;
  }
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

export function detectToolchains() {
  if (process.env.SPINA_TOOLCHAINS_OVERRIDE) {
    const allowed = new Set(
      process.env.SPINA_TOOLCHAINS_OVERRIDE.split(',').map((s) => s.trim()).filter(Boolean),
    );
    return {
      map: Object.fromEntries(
        ['macos', 'ios', 'android', 'harmony', 'windows', 'linux', 'web'].map((p) => [p, allowed.has(p)]),
      ),
      overrideActive: true,
    };
  }
  const isMac = process.platform === 'darwin';
  return {
    map: {
      macos: isMac && hasBinary('swiftc'),
      ios: isMac && hasBinary('xcrun'),
      android: hasBinary('gradle') || (Boolean(process.env.ANDROID_HOME) && fs.existsSync(process.env.ANDROID_HOME)),
      harmony: hasBinary('hvigorw') || hasBinary('ohpm') || (Boolean(process.env.DEVECO_SDK_HOME) && fs.existsSync(process.env.DEVECO_SDK_HOME)),
      windows: hasBinary('dotnet'),
      linux: hasBinary('cargo'),
      web: hasBinary('node'),
    },
    overrideActive: false,
  };
}

function makeCell(axis, row, col, applicable, reason, toolchainAvailable, passed, detail = '') {
  const hasReason = reason && reason.trim().length > 0 ? 1 : 0;
  const code = resolveCellStatus(
    applicable ? 1 : 0,
    hasReason,
    toolchainAvailable ? 1 : 0,
    passed ? 1 : 0,
  );
  const status = CELL_STATUS_NAMES[code];
  const cell = { axis, row, col, status, code };
  if (status === 'NOT_APPLICABLE') cell.reason = reason;
  if (status === 'UNPROVISIONED') cell.missing_toolchain = reason || col;
  if (detail) cell.detail = detail;
  return cell;
}

/**
 * Evaluate total `(platform × verifier)` and `(c_abi_symbol × platform)` cell matrix.
 */
export function evaluateCellMatrix(repoRoot, config, { mode = 'dev', invariantResults = {}, toolchains = null } = {}) {
  const detected = toolchains ? { map: toolchains, overrideActive: false } : detectToolchains();
  const tc = detected.map;
  const cells = [];
  const verifierNames = [
    'INV_SPINA_CLEAN_GEN',
    'INV_ONE_OWNER_RATCHET',
    'INV_RT_AND_WIRING_ISOLATION',
    'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
  ];

  // 1. (platform × verifier)
  for (const platform of config.platforms) {
    for (const v of verifierNames) {
      const res = Object.hasOwn(invariantResults, v) ? invariantResults[v] : null;
      const passed = res ? Boolean(res.ok) : false;
      const available = Object.hasOwn(tc, platform) ? Boolean(tc[platform]) : false;
      cells.push(
        makeCell(
          'platform_x_verifier',
          platform,
          v,
          true,
          available ? '' : `${platform}-toolchain`,
          available,
          passed,
          passed ? '' : (res?.errors?.[0] ?? `missing verifier result for ${v}`),
        ),
      );
    }
  }

  // 2. (c_abi_symbol × platform) for inproc + cabi-bytes
  if (config.archetype === 'inproc' && config.core.bridge === 'cabi-bytes') {
    const headerPath = path.join(repoRoot, 'core', 'include', 'spina_kernel.h');
    const headerText = fs.existsSync(headerPath) ? fs.readFileSync(headerPath, 'utf8') : '';
    const bridgeFiles = {
      macos: 'apple/Generated/SpinaKernelBridge.generated.swift',
      ios: 'apple/Generated/SpinaKernelBridge.generated.swift',
      android: 'android/generated/SpinaKernelBridge.generated.kt',
      harmony: 'harmony/generated/SpinaKernelBridge.generated.ets',
      windows: 'windows/Generated/SpinaKernelBridge.g.cs',
      web: 'web/generated/spina-kernel-bridge.generated.ts',
    };
    for (const sym of CABI_BYTES_SYMBOLS) {
      for (const platform of config.platforms) {
        if (platform === 'linux') {
          cells.push(makeCell('cabi_x_platform', sym, platform, false, 'direct Cargo link in gtk4-rs', true, true));
          continue;
        }
        const rel = bridgeFiles[platform];
        const abs = rel ? path.join(repoRoot, rel) : null;
        const stubText = abs && fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8') : '';
        const stripC = (t) => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
        const symRe = new RegExp(`\\b${sym}\\b`);
        const bound = symRe.test(stripC(headerText)) && symRe.test(stripC(stubText));
        const available = Boolean(tc[platform]);
        cells.push(
          makeCell(
            'cabi_x_platform',
            sym,
            platform,
            true,
            available ? '' : `${platform}-toolchain`,
            available,
            bound,
            bound ? '' : `symbol "${sym}" missing in header or ${rel}`,
          ),
        );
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
  let missingReasonCount = 0;
  for (const c of cells) {
    if (c.status === 'FAIL') {
      failCount++;
      if (c.axis === 'platform_x_verifier' && !c.detail) missingReasonCount++;
    } else if (c.status === 'UNPROVISIONED') {
      unprovisionedCount++;
    } else if (c.status === 'NOT_APPLICABLE' && !c.reason) {
      missingReasonCount++;
    }
  }

  const modeCode = mode === 'release' ? 1 : 0;
  const verdictCode = evaluateMatrixGate(modeCode, failCount, unprovisionedCount, missingReasonCount);
  const errors = [];
  if (failCount > 0) errors.push(`${failCount} cell(s) resolved to FAIL`);
  if (unprovisionedCount > 0 && mode === 'release') {
    errors.push(`INV_NO_SILENT_SKIP (release mode): ${unprovisionedCount} UNPROVISIONED cell(s) fail closed`);
  }
  const warnings = [];
  for (const res of Object.values(invariantResults)) {
    for (const w of res?.warnings ?? []) warnings.push(w);
  }
  if (detected.overrideActive) {
    warnings.push('SPINA_TOOLCHAINS_OVERRIDE is active (toolchain detection overridden by environment)');
  }
  if (unprovisionedCount > 0 && mode === 'dev') {
    warnings.push(`INV_NO_SILENT_SKIP (dev mode): ${unprovisionedCount} UNPROVISIONED cell(s) surfaced (not PASS)`);
  }

  return {
    ok: verdictCode === GATE_VERDICT.GATE_PASS || (mode === 'dev' && verdictCode === GATE_VERDICT.GATE_DEV_UNPROVISIONED_WARN),
    verdict: verdictCode === GATE_VERDICT.GATE_PASS
      ? 'PASS'
      : verdictCode === GATE_VERDICT.GATE_DEV_UNPROVISIONED_WARN
        ? 'UNPROVISIONED'
        : 'FAIL',
    verdictCode,
    mode,
    toolchains_override_active: detected.overrideActive,
    counts: {
      total: cells.length,
      pass: cells.filter((c) => c.status === 'PASS').length,
      fail: failCount,
      not_applicable: cells.filter((c) => c.status === 'NOT_APPLICABLE').length,
      unprovisioned: unprovisionedCount,
    },
    cells,
    errors,
    warnings,
  };
}
