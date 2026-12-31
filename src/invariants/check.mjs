/**
 * Orchestrates all fail-closed CI invariants for `spina check --mode dev|release --json`.
 * Zero `--skip-*` flags allowed.
 */

import { loadSpinaConfig } from '../kernel/config.mjs';
import { createRepoContext } from '../kernel/context.mjs';
import { inventoryRepo } from '../kernel/hash.mjs';
import { checkCleanGen } from '../emitters/gen.mjs';
import { evaluateCellMatrix } from './cell-matrix.mjs';
import { checkOneOwnerRatchet } from './check-ratchet.mjs';
import { checkRtAndWiringIsolation } from './check-rt-wiring.mjs';
import { checkPlatformBoundary } from './check-boundary.mjs';
import { checkAdaptive } from './check-adaptive.mjs';
import { checkVariances } from './contract-guard.mjs';
import { checkConsumption } from './consumption.mjs';
import { checkSingleTokenSot } from './token-sot.mjs';
import { checkI18nParity } from '../invariants/i18n-parity.mjs';
import { runImpact } from '../proofs/impact.mjs';
import { runEvidence } from '../proofs/evidence.mjs';
import { buildOwnershipGraph, checkOwnership } from './ownership.mjs';
import { checkJournalAppendOnly, checkNoFakeWaiver } from '../proofs/journal.mjs';
import { checkUiChangeAccounted } from '../proofs/journal-ops.mjs';
import { checkProofDiffBounded } from '../proofs/proof-shards.mjs';
import { checkHermeticGate } from '../proofs/proof-hermetic.mjs';
import { checkArchBoundaries } from './arch-boundaries.mjs';
import { checkDispatchOps } from './dispatch-ops.mjs';
import { checkRuntimeFloors } from './runtime-floors.mjs';
import { checkFaberHig } from './faber-hig.mjs';
import { checkUxParity } from './ux-parity.mjs';
import { runClassify } from './classify.mjs';

export const ALL_INVARIANT_IDS = Object.freeze([
  'INV_SPINA_CLEAN_GEN',
  'INV_SINGLE_TOKEN_SOT',
  'INV_ONE_OWNER_RATCHET',
  'INV_RT_AND_WIRING_ISOLATION',
  'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
  'INV_ADAPTIVE_NO_DEVICE_HARDCODE',
  'INV_VARIANCE_HONESTY',
  'INV_CONTRACT_CONSUMPTION',
  'INV_I18N_PARITY',
  'INV_DISPATCH_OPS_PARITY',
  'INV_RUNTIME_FLOORS',
  'INV_ARCH_BOUNDARIES',
  'INV_HIG_CONFORMANCE',
  'INV_UX_PARITY',
  'INV_UI_OWNERSHIP_COMPLETE',
  'INV_JOURNAL_APPEND_ONLY',
  'INV_UI_CHANGE_ACCOUNTED',
  'INV_NO_FAKE_WAIVER',
  'INV_PROOF_DIFF_BOUNDED',
  'INV_HERMETIC_GATE',
]);

export const VALID_ONLY_INVARIANT_IDS = Object.freeze([
  ...ALL_INVARIANT_IDS,
  'INV_EVIDENCE_COVERAGE',
  'INV_NO_SILENT_SKIP',
]);
const VALID_ONLY_INVARIANT_SET = new Set(VALID_ONLY_INVARIANT_IDS);

export function runCheck(repoRoot, {
  mode = 'dev',
  toolchains = null,
  changedOnly = false,
  base = null,
  head = 'HEAD',
  only = null,
  evidenceReceiptsPath = null,
  receiptsPath = null,
  faberEvidencePath = null,
  faberReport = null,
  faberRunner = null,
  skipEvidence = false,
  configPath = null,
  useCache = true,
  writeCache = null,
  _ctx = null,
} = {}) {
  if (mode !== 'dev' && mode !== 'pr' && mode !== 'release') {
    return {
      ok: false,
      mode,
      errors: [`Invalid --mode "${mode}" (expected "dev", "pr", or "release")`],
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

  const cfgResult = _ctx?.config ? { ok: true, config: _ctx.config } : loadSpinaConfig(repoRoot, { configPath });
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
  const ownsCtx = !_ctx;
  const ctx = _ctx ?? createRepoContext(repoRoot, { config, configPath, useCache, writeCache });
  if (!ctx.config) ctx.config = config;
  const isFullCtx = typeof ctx.readText === 'function' && typeof ctx.getInventory === 'function';
  const fileCtx = isFullCtx ? ctx : null;
  let impact = null;
  let requiredSet = null;
  if (changedOnly) {
    impact = runImpact(repoRoot, { base, head, includeWorkingTree: head === 'HEAD', configPath, _ctx: ctx });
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
  const onlySet = only instanceof Set && only.size > 0
    ? only
    : (Array.isArray(only) && only.length > 0 ? new Set(only) : null);
  if (onlySet) {
    const unknownOnly = [...onlySet].filter((inv) => !VALID_ONLY_INVARIANT_SET.has(inv));
    if (unknownOnly.length > 0) {
      return {
        ok: false,
        mode,
        app_name: config.app_name,
        archetype: config.archetype,
        platforms: config.platforms,
        errors: [`Unknown invariant name(s) in --only: ${unknownOnly.join(', ')} (valid: ${VALID_ONLY_INVARIANT_IDS.join(', ')})`],
        invariants: {},
        cell_matrix: null,
      };
    }
    requiredSet = requiredSet
      ? new Set([...requiredSet].filter((inv) => onlySet.has(inv)))
      : new Set(onlySet);
  }

  const need = (inv) => !requiredSet || requiredSet.has(inv);
  const skipResult = (inv, reason = 'outside changed-only impact scope') => ({
    invariant: inv,
    ok: true,
    verdict: 'NOT_APPLICABLE',
    skipped_reason: onlySet && !onlySet.has(inv) ? 'not requested by --only' : reason,
    errors: [],
  });

  // Single repository inventory shared across all active guards.
  const anyActive = ALL_INVARIANT_IDS.some(need);
  const inventory = anyActive ? (ctx.inventory ?? (fileCtx ? fileCtx.getInventory() : inventoryRepo(repoRoot))) : null;
  if (inventory && !ctx.inventory) ctx.inventory = inventory;
  const cleanGen = need('INV_SPINA_CLEAN_GEN') ? checkCleanGen(repoRoot, config, ctx.bundle ?? null, inventory) : null;
  if (cleanGen?.bundle && !ctx.bundle) ctx.bundle = cleanGen.bundle;
  const singleTokenSot = need('INV_SINGLE_TOKEN_SOT')
    ? checkSingleTokenSot(repoRoot, config, { inventory, precomputedCompCheck: cleanGen?.compCheck ?? null })
    : skipResult('INV_SINGLE_TOKEN_SOT');
  const oneOwner = need('INV_ONE_OWNER_RATCHET') ? checkOneOwnerRatchet(repoRoot, config, { mode, inventory, ctx: fileCtx }) : skipResult('INV_ONE_OWNER_RATCHET');
  const rtWiring = need('INV_RT_AND_WIRING_ISOLATION') ? checkRtAndWiringIsolation(repoRoot, config, { inventory, ctx: fileCtx }) : skipResult('INV_RT_AND_WIRING_ISOLATION');
  const boundary = need('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP') ? checkPlatformBoundary(repoRoot, config, { mode, inventory, ctx: fileCtx }) : skipResult('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
  const adaptive = need('INV_ADAPTIVE_NO_DEVICE_HARDCODE') ? checkAdaptive(repoRoot, config, { inventory, ctx: fileCtx }) : skipResult('INV_ADAPTIVE_NO_DEVICE_HARDCODE');
  const variances = need('INV_VARIANCE_HONESTY') ? checkVariances(repoRoot, config) : skipResult('INV_VARIANCE_HONESTY');
  const consumption = need('INV_CONTRACT_CONSUMPTION') ? checkConsumption(repoRoot, config, { mode, inventory, ctx: fileCtx }) : skipResult('INV_CONTRACT_CONSUMPTION');
  const i18nParity = need('INV_I18N_PARITY') ? checkI18nParity(repoRoot, config, { mode, inventory }) : skipResult('INV_I18N_PARITY');
  const dispatchOps = need('INV_DISPATCH_OPS_PARITY') ? checkDispatchOps(repoRoot, config, { mode, inventory, ctx: fileCtx }) : skipResult('INV_DISPATCH_OPS_PARITY');
  const runtimeFloors = need('INV_RUNTIME_FLOORS') ? checkRuntimeFloors(repoRoot, config, { mode, inventory, ctx: fileCtx }) : skipResult('INV_RUNTIME_FLOORS');
  const archBoundaries = need('INV_ARCH_BOUNDARIES') ? checkArchBoundaries(repoRoot, config, { mode, inventory, ctx: fileCtx }) : skipResult('INV_ARCH_BOUNDARIES');
  const higConformance = need('INV_HIG_CONFORMANCE') ? checkFaberHig(repoRoot, config, { report: faberReport, runner: faberRunner }) : skipResult('INV_HIG_CONFORMANCE');
  const uxParity = need('INV_UX_PARITY') ? checkUxParity(repoRoot, config) : skipResult('INV_UX_PARITY');

  // Phase 1 UI/UX bookkeeping invariants (strictly opt-in via [ownership] / [journal]).
  const needOwnInv = need('INV_UI_OWNERSHIP_COMPLETE');
  const needJournalInv = need('INV_JOURNAL_APPEND_ONLY');
  const needAccountedInv = need('INV_UI_CHANGE_ACCOUNTED');
  const needWaiverInv = need('INV_NO_FAKE_WAIVER');
  const needOwn = needOwnInv || (Boolean(config.journal?.enabled && base) && (needAccountedInv || needWaiverInv));
  const ownershipGraph = (needOwn && (config.ownership?.enabled || config.journal?.enabled))
    ? buildOwnershipGraph(repoRoot, config, { mode, inventory, ctx: fileCtx })
    : null;
  const ownershipRes = !needOwnInv
    ? skipResult('INV_UI_OWNERSHIP_COMPLETE')
    : (config.ownership?.enabled && ownershipGraph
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
        : checkOwnership(repoRoot, config, { mode, inventory, ctx: fileCtx }));
  const includeWT = mode === 'dev' && head === 'HEAD';
  const journalAppendLoaded = (needJournalInv || (config.journal?.enabled && (needAccountedInv || needWaiverInv)))
    ? checkJournalAppendOnly(repoRoot, config, { base, head, mode, includeWorkingTree: includeWT })
    : null;
  const journalAppendRes = needJournalInv ? journalAppendLoaded : skipResult('INV_JOURNAL_APPEND_ONLY');
  const classifyRes = (config.journal?.enabled && base && (needAccountedInv || needWaiverInv))
    ? runClassify(repoRoot, config, { base, head, includeWorkingTree: includeWT, ownershipGraph, inventory, ctx: fileCtx })
    : null;
  const uiAccountedRes = needAccountedInv
    ? checkUiChangeAccounted(repoRoot, config, {
        base,
        head,
        includeWorkingTree: includeWT,
        mode,
        classification: classifyRes,
        addedJournalPaths: journalAppendLoaded?.added ?? null,
        journalEvents: journalAppendLoaded?.events ?? null,
        receiptsPath: receiptsPath ?? evidenceReceiptsPath,
        faberEvidencePath,
        ownershipGraph,
      })
    : skipResult('INV_UI_CHANGE_ACCOUNTED');
  const noFakeWaiverRes = needWaiverInv
    ? checkNoFakeWaiver(repoRoot, config, {
        base,
        head,
        journalEvents: journalAppendLoaded?.events ?? null,
        addedJournalPaths: journalAppendLoaded?.added ?? null,
        diffFacts: classifyRes?.diff_facts ?? null,
        ownershipGraph,
        mode,
      })
    : skipResult('INV_NO_FAKE_WAIVER');
  const proofDiffBoundedRes = need('INV_PROOF_DIFF_BOUNDED')
    ? checkProofDiffBounded(repoRoot, config, { base, head, includeWorkingTree: includeWT })
    : skipResult('INV_PROOF_DIFF_BOUNDED');
  const hermeticEnforce = Boolean(config.proofs?.enabled)
    || Boolean(config.evidence?.strict)
    || mode === 'release'
    || mode === 'pr'
    || Boolean(onlySet?.has('INV_HERMETIC_GATE'));
  const hermeticGateRes = need('INV_HERMETIC_GATE')
    ? checkHermeticGate(repoRoot, config, { enforce: hermeticEnforce, ctx: fileCtx })
    : skipResult('INV_HERMETIC_GATE');

  const invariantResults = {
    INV_SPINA_CLEAN_GEN: cleanGen
      ? { invariant: 'INV_SPINA_CLEAN_GEN', ok: cleanGen.ok, errors: cleanGen.errors, drifted: cleanGen.drifted }
      : { ...skipResult('INV_SPINA_CLEAN_GEN'), drifted: [] },
    INV_SINGLE_TOKEN_SOT: singleTokenSot,
    INV_UI_OWNERSHIP_COMPLETE: ownershipRes,
    INV_JOURNAL_APPEND_ONLY: journalAppendRes,
    INV_UI_CHANGE_ACCOUNTED: uiAccountedRes,
    INV_NO_FAKE_WAIVER: noFakeWaiverRes,
    INV_PROOF_DIFF_BOUNDED: proofDiffBoundedRes,
    INV_HERMETIC_GATE: hermeticGateRes,
    INV_ONE_OWNER_RATCHET: oneOwner,
    INV_RT_AND_WIRING_ISOLATION: rtWiring,
    INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: boundary,
    INV_ADAPTIVE_NO_DEVICE_HARDCODE: adaptive,
    INV_VARIANCE_HONESTY: variances,
    INV_CONTRACT_CONSUMPTION: consumption,
    INV_I18N_PARITY: i18nParity,
    INV_DISPATCH_OPS_PARITY: dispatchOps,
    INV_RUNTIME_FLOORS: runtimeFloors,
    INV_ARCH_BOUNDARIES: archBoundaries,
    INV_HIG_CONFORMANCE: higConformance,
    INV_UX_PARITY: uxParity,
  };

  let evidenceRes = null;
  if (!skipEvidence) {
    const runEvidenceNow = Boolean(evidenceReceiptsPath)
      || (need('INV_EVIDENCE_COVERAGE') && (!changedOnly || requiredSet.has('INV_EVIDENCE_COVERAGE')));
    if (runEvidenceNow) {
      evidenceRes = runEvidence(repoRoot, config, {
        mode,
        execute: false,
        receiptsPath: evidenceReceiptsPath,
      });
      const evUnprovList = evidenceRes.unprovisioned_checks ?? [];
      const prAllow = mode === 'pr'
        ? new Set(Array.isArray(config?.pr?.allow_unprovisioned) ? config.pr.allow_unprovisioned : [])
        : new Set();
      const prUnexpectedEv = mode === 'pr'
        ? evUnprovList.filter((u) => !prAllow.has(String(u.col ?? '').split(':')[0]))
        : [];
      const evFailedForScopedPr = mode === 'pr' && Boolean(onlySet && !onlySet.has('INV_NO_SILENT_SKIP')) && prUnexpectedEv.length > 0;
      const evErrors = evFailedForScopedPr
        ? [...evidenceRes.errors, `INV_EVIDENCE_COVERAGE (pr mode): ${prUnexpectedEv.length} unexpected UNPROVISIONED evidence target(s) fail closed`]
        : evidenceRes.errors;
      invariantResults.INV_EVIDENCE_COVERAGE = {
        invariant: 'INV_EVIDENCE_COVERAGE',
        ok: evFailedForScopedPr ? false : evidenceRes.ok,
        verdict: evFailedForScopedPr ? 'FAIL' : evidenceRes.verdict,
        ...(evidenceRes.skipped_reason ? { skipped_reason: evidenceRes.skipped_reason } : {}),
        mode: evidenceRes.mode,
        strict_coverage: evFailedForScopedPr ? false : evidenceRes.strict_coverage,
        unprovisioned_checks: evUnprovList,
        warnings: evidenceRes.warnings,
        errors: evErrors,
      };
    } else {
      invariantResults.INV_EVIDENCE_COVERAGE = skipResult('INV_EVIDENCE_COVERAGE');
    }
  }

  const skipMatrix = (changedOnly && requiredSet.size === 0 && !evidenceRes)
    || Boolean(onlySet && !onlySet.has('INV_NO_SILENT_SKIP'));
  const matrix = skipMatrix
    ? {
        ok: true,
        verdict: onlySet && !onlySet.has('INV_NO_SILENT_SKIP') ? 'NOT_APPLICABLE' : 'PASS',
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
  invariantResults.INV_NO_SILENT_SKIP = (onlySet && !onlySet.has('INV_NO_SILENT_SKIP'))
    ? skipResult('INV_NO_SILENT_SKIP')
    : {
        invariant: 'INV_NO_SILENT_SKIP',
        ok: matrix.ok,
        verdict: matrix.verdict,
        errors: matrix.errors,
        warnings: matrix.warnings,
        counts: matrix.counts,
      };

  const allErrors = Object.values(invariantResults).flatMap((r) => r.errors ?? []);
  const ok = Object.values(invariantResults).every((r) => r.ok);
  if (ownsCtx && fileCtx) fileCtx.flush();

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
