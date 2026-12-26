/**
 * Orchestrates all fail-closed CI invariants for `spina check --mode dev|release --json`.
 * Zero `--skip-*` flags allowed.
 */

import { loadSpinaConfig } from './config.mjs';
import { inventoryRepo } from './hash.mjs';
import { checkCleanGen } from './gen.mjs';
import { evaluateCellMatrix } from './cell-matrix.mjs';
import { checkOneOwnerRatchet } from './check-ratchet.mjs';
import { checkRtAndWiringIsolation } from './check-rt-wiring.mjs';
import { checkPlatformBoundary } from './check-boundary.mjs';
import { checkAdaptive } from './check-adaptive.mjs';
import { checkConsumption, checkVariances } from './contract-guard.mjs';

export function runCheck(repoRoot, { mode = 'dev', toolchains = null } = {}) {
  if (mode !== 'dev' && mode !== 'release') {
    return {
      ok: false,
      mode,
      errors: [`Invalid --mode "${mode}" (expected "dev" or "release")`],
      invariants: {},
      cell_matrix: null,
    };
  }

  const cfgResult = loadSpinaConfig(repoRoot);
  if (!cfgResult.ok) {
    return {
      ok: false,
      mode,
      errors: cfgResult.errors,
      invariants: {
        SCHEMA_VALID: { ok: false, errors: cfgResult.errors },
      },
      cell_matrix: null,
    };
  }

  const config = cfgResult.config;
  // Single repository inventory shared across all guards.
  const inventory = inventoryRepo(repoRoot);
  const cleanGen = checkCleanGen(repoRoot, config, null, inventory);
  const oneOwner = checkOneOwnerRatchet(repoRoot, config, { mode, inventory });
  const rtWiring = checkRtAndWiringIsolation(repoRoot, config, { inventory });
  const boundary = checkPlatformBoundary(repoRoot, config, { mode, inventory });
  const adaptive = checkAdaptive(repoRoot, config, { inventory });
  const variances = checkVariances(repoRoot, config);
  const consumption = checkConsumption(repoRoot, config, { mode, inventory });

  const invariantResults = {
    INV_SPINA_CLEAN_GEN: { invariant: 'INV_SPINA_CLEAN_GEN', ok: cleanGen.ok, errors: cleanGen.errors, drifted: cleanGen.drifted },
    INV_ONE_OWNER_RATCHET: oneOwner,
    INV_RT_AND_WIRING_ISOLATION: rtWiring,
    INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: boundary,
    INV_ADAPTIVE_NO_DEVICE_HARDCODE: adaptive,
    INV_VARIANCE_HONESTY: variances,
    INV_CONTRACT_CONSUMPTION: consumption,
  };

  const matrix = evaluateCellMatrix(repoRoot, config, { mode, invariantResults, toolchains });
  invariantResults.INV_NO_SILENT_SKIP = {
    invariant: 'INV_NO_SILENT_SKIP',
    ok: matrix.ok,
    verdict: matrix.verdict,
    errors: matrix.errors,
    warnings: matrix.warnings,
    counts: matrix.counts,
  };

  const allErrors = Object.values(invariantResults).flatMap((r) => r.errors ?? []);
  const ok = Object.values(invariantResults).every((r) => r.ok);

  return {
    ok,
    mode,
    app_name: config.app_name,
    archetype: config.archetype,
    platforms: config.platforms,
    invariants: invariantResults,
    cell_matrix: matrix,
    errors: allErrors,
  };
}
