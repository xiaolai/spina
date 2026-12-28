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
import { checkSingleTokenSot } from './token-sot.mjs';
import { runImpact } from './impact.mjs';
import { runEvidence } from './evidence.mjs';
import { buildOwnershipGraph, checkOwnership } from './ownership.mjs';
import { checkJournalAppendOnly, checkNoFakeWaiver, checkUiChangeAccounted } from './journal.mjs';
import { runClassify } from './classify.mjs';

const ALL_INVARIANT_IDS = [
  'INV_SPINA_CLEAN_GEN',
  'INV_SINGLE_TOKEN_SOT',
  'INV_ONE_OWNER_RATCHET',
  'INV_RT_AND_WIRING_ISOLATION',
  'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
  'INV_ADAPTIVE_NO_DEVICE_HARDCODE',
  'INV_VARIANCE_HONESTY',
  'INV_CONTRACT_CONSUMPTION',
  'INV_UI_OWNERSHIP_COMPLETE',
  'INV_JOURNAL_APPEND_ONLY',
  'INV_UI_CHANGE_ACCOUNTED',
  'INV_NO_FAKE_WAIVER',
];

export function runCheck(repoRoot, {
  mode = 'dev',
  toolchains = null,
  changedOnly = false,
  base = null,
  head = 'HEAD',
  evidenceReceiptsPath = null,
  receiptsPath = null,
  faberEvidencePath = null,
  skipEvidence = false,
} = {}) {
  if (mode !== 'dev' && mode !== 'release') {
    return {
      ok: false,
      mode,
      errors: [`Invalid --mode "${mode}" (expected "dev" or "release")`],
      invariants: {},
      cell_matrix: null,
      coverage: null,
    };
  }
  if (changedOnly && mode === 'release') {
    return {
      ok: false,
      mode,
      errors: ['--changed-only is forbidden in --mode release (release checks stay full-repo fail-closed)'],
      invariants: {},
      cell_matrix: null,
    };
  }
  if (changedOnly && !base) {
    return {
      ok: false,
      mode,
      errors: ['--changed-only requires --base <ref>'],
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
      coverage: null,
    };
  }

  const config = cfgResult.config;
  let impact = null;
  let requiredSet = null;
  if (changedOnly) {
    impact = runImpact(repoRoot, { base, head: 'HEAD', includeWorkingTree: true });
    if (!impact.ok) {
      return {
        ok: false,
        mode,
        app_name: config.app_name,
        archetype: config.archetype,
        platforms: config.platforms,
        impact,
        errors: impact.errors,
        invariants: {},
        cell_matrix: null,
      };
    }
    requiredSet = new Set(impact.required_invariants);
  }

  const need = (inv) => !requiredSet || requiredSet.has(inv);
  const skipResult = (inv) => ({
    invariant: inv,
    ok: true,
    verdict: 'NOT_APPLICABLE',
    skipped_reason: 'outside changed-only impact scope',
    errors: [],
  });

  // Single repository inventory shared across all active guards.
  const anyActive = ALL_INVARIANT_IDS.some(need);
  const inventory = anyActive ? inventoryRepo(repoRoot) : null;
  const cleanGen = need('INV_SPINA_CLEAN_GEN') ? checkCleanGen(repoRoot, config, null, inventory) : null;
  const singleTokenSot = need('INV_SINGLE_TOKEN_SOT') ? checkSingleTokenSot(repoRoot, config, { inventory }) : skipResult('INV_SINGLE_TOKEN_SOT');
  const oneOwner = need('INV_ONE_OWNER_RATCHET') ? checkOneOwnerRatchet(repoRoot, config, { mode, inventory }) : skipResult('INV_ONE_OWNER_RATCHET');
  const rtWiring = need('INV_RT_AND_WIRING_ISOLATION') ? checkRtAndWiringIsolation(repoRoot, config, { inventory }) : skipResult('INV_RT_AND_WIRING_ISOLATION');
  const boundary = need('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP') ? checkPlatformBoundary(repoRoot, config, { mode, inventory }) : skipResult('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
  const adaptive = need('INV_ADAPTIVE_NO_DEVICE_HARDCODE') ? checkAdaptive(repoRoot, config, { inventory }) : skipResult('INV_ADAPTIVE_NO_DEVICE_HARDCODE');
  const variances = need('INV_VARIANCE_HONESTY') ? checkVariances(repoRoot, config) : skipResult('INV_VARIANCE_HONESTY');
  const consumption = need('INV_CONTRACT_CONSUMPTION') ? checkConsumption(repoRoot, config, { mode, inventory }) : skipResult('INV_CONTRACT_CONSUMPTION');

  // Phase 1 UI/UX bookkeeping invariants (strictly opt-in via [ownership] / [journal]).
  const needOwn = need('INV_UI_OWNERSHIP_COMPLETE') || (Boolean(config.journal?.enabled && base) && need('INV_UI_CHANGE_ACCOUNTED'));
  const ownershipGraph = (needOwn && (config.ownership?.enabled || config.journal?.enabled))
    ? buildOwnershipGraph(repoRoot, config, { mode, inventory })
    : null;
  const ownershipRes = config.ownership?.enabled && ownershipGraph
    ? {
        invariant: 'INV_UI_OWNERSHIP_COMPLETE',
        ok: ownershipGraph.ok,
        verdict: ownershipGraph.ok ? 'PASS' : 'FAIL',
        surface_roots: ownershipGraph.surface_roots,
        shared_ui_roots: ownershipGraph.shared_ui_roots,
        fanout_cap: ownershipGraph.fanout_cap,
        counts: ownershipGraph.counts,
        unmapped_files: ownershipGraph.unmapped_files,
        orphan_ui_files: ownershipGraph.orphan_ui_files,
        unmapped_tokens: ownershipGraph.unmapped_tokens,
        unmapped_i18n_keys: ownershipGraph.unmapped_i18n_keys,
        unmapped_routes: ownershipGraph.unmapped_routes,
        warnings: ownershipGraph.warnings,
        errors: ownershipGraph.errors,
      }
    : checkOwnership(repoRoot, config, { mode, inventory });
  const journalAppendRes = checkJournalAppendOnly(repoRoot, config, { base, head, includeWorkingTree: mode === 'dev' });
  const classifyRes = (config.journal?.enabled && base)
    ? runClassify(repoRoot, config, { base, head, includeWorkingTree: mode === 'dev', ownershipGraph, inventory })
    : null;
  const uiAccountedRes = checkUiChangeAccounted(repoRoot, config, {
    base,
    head,
    includeWorkingTree: mode === 'dev',
    mode,
    classification: classifyRes,
    addedJournalPaths: journalAppendRes.added,
    journalEvents: journalAppendRes.events,
    receiptsPath: receiptsPath ?? evidenceReceiptsPath,
    faberEvidencePath,
    ownershipGraph,
  });
  const noFakeWaiverRes = checkNoFakeWaiver(repoRoot, config, {
    base,
    head,
    journalEvents: journalAppendRes.events,
    addedJournalPaths: journalAppendRes.added,
    diffFacts: classifyRes?.diff_facts ?? null,
    ownershipGraph,
    mode,
  });

  const invariantResults = {
    INV_SPINA_CLEAN_GEN: cleanGen
      ? { invariant: 'INV_SPINA_CLEAN_GEN', ok: cleanGen.ok, errors: cleanGen.errors, drifted: cleanGen.drifted }
      : { ...skipResult('INV_SPINA_CLEAN_GEN'), drifted: [] },
    INV_SINGLE_TOKEN_SOT: singleTokenSot,
    INV_UI_OWNERSHIP_COMPLETE: ownershipRes,
    INV_JOURNAL_APPEND_ONLY: journalAppendRes,
    INV_UI_CHANGE_ACCOUNTED: uiAccountedRes,
    INV_NO_FAKE_WAIVER: noFakeWaiverRes,
    INV_ONE_OWNER_RATCHET: oneOwner,
    INV_RT_AND_WIRING_ISOLATION: rtWiring,
    INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: boundary,
    INV_ADAPTIVE_NO_DEVICE_HARDCODE: adaptive,
    INV_VARIANCE_HONESTY: variances,
    INV_CONTRACT_CONSUMPTION: consumption,
  };

  let evidenceRes = null;
  if (!skipEvidence) {
    if (!changedOnly || Boolean(evidenceReceiptsPath) || requiredSet.has('INV_EVIDENCE_COVERAGE')) {
      evidenceRes = runEvidence(repoRoot, config, {
        mode,
        execute: false,
        receiptsPath: evidenceReceiptsPath,
      });
      invariantResults.INV_EVIDENCE_COVERAGE = {
        invariant: 'INV_EVIDENCE_COVERAGE',
        ok: evidenceRes.ok,
        verdict: evidenceRes.verdict,
        ...(evidenceRes.skipped_reason ? { skipped_reason: evidenceRes.skipped_reason } : {}),
        mode: evidenceRes.mode,
        strict_coverage: evidenceRes.strict_coverage,
        unprovisioned_checks: evidenceRes.unprovisioned_checks,
        warnings: evidenceRes.warnings,
        errors: evidenceRes.errors,
      };
    } else {
      invariantResults.INV_EVIDENCE_COVERAGE = skipResult('INV_EVIDENCE_COVERAGE');
    }
  }

  const matrix = changedOnly && requiredSet.size === 0 && !evidenceRes
    ? {
        ok: true,
        verdict: 'PASS',
        verdictCode: 0,
        mode,
        toolchains_override_active: false,
        counts: { total: 0, pass: 0, fail: 0, not_applicable: 0, unprovisioned: 0 },
        cells: [],
        errors: [],
        warnings: [],
      }
    : evaluateCellMatrix(repoRoot, config, {
        mode,
        invariantResults,
        toolchains,
        platformsOverride: changedOnly ? impact.affected_platforms : null,
        includeCabi: changedOnly ? impact.abi_classification !== 'ABI_UNCHANGED' : true,
      });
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
    ...(changedOnly ? { changed_only: true, impact } : {}),
    app_name: config.app_name,
    archetype: config.archetype,
    platforms: config.platforms,
    invariants: invariantResults,
    cell_matrix: matrix,
    ...(evidenceRes ? { coverage: evidenceRes.coverage } : {}),
    ...(evidenceRes && evidenceRes.mode !== 'legacy' ? { evidence_targets: evidenceRes.entries } : {}),
    errors: allErrors,
  };
}
