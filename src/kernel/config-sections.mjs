/**
 * Extended `spina.toml` section validators (`[modality]`, `[ownership]`, `[journal]`,
 * `[proofs]`, `[abi]`, `[runtime_floors]`, `[faber]`, `[pr]`, `[ui_spec]`, `[sla]`, `[governance]`,
 * `[paths]`, `[targets]`, `[i18n]`).
 */

import path from 'node:path';
import {
  ALL_SURFACES,
  ALLOWED_ABI_PLATFORM_MODES,
  ALLOWED_BRIDGES,
  ALLOWED_I18N,
  ALLOWED_MODALITIES,
  ALLOWED_RATCHET_MODES,
  ALLOWED_SCHEMAS,
  ALLOWED_TIMELINE_DIFFS,
  ALLOWED_TOKENS,
  ALLOWED_TRANSPORTS,
  DEFAULT_LEAK_PATTERNS_REF,
  DEFAULT_MAX_PERMANENT_VARIANCES,
  DEFAULT_PLATFORM_MODALITY,
  ERROR_CODES,
  PROOF_FILE_MAX_BYTES,
  PROOF_SHARD_MAX_BYTES,
  SLA_TIER_DEFAULTS,
} from './constants.mjs';
import { classifyContractDomain } from './hash.mjs';
import { CARGO_FEATURE_RE, DOC_ONLY_CMD_RE, TARGET_ID_RE, isForbiddenWasmHostFeature } from './config-keys.mjs';
import { enumIdx, expandDefaultBridge, expandDefaultMacosTcc, validateConfigModel } from './config.mjs';

export function validateExtendedConfigSections({ macosTccLinkedNonMacos, abiRaw, archetype, archetypeStr, cLow, contracts, contractsDir, core, errors, faberRaw, governanceRaw, guards, hasAbiSec, hasContractsPath, hasFaberSec, hasGovernanceSec, hasJournalSec, hasLockFilePath, hasModalitySec, hasOwnershipSec, hasPrSec, hasProofsSec, hasRuntimeFloorsSec, hasSlaSec, hasUiSpecSec, isSafeRepoRelPath, journalRaw, lockFile, modalityRaw, ownershipRaw, platforms, prRaw, proofsRaw, raw, resolvedPaths, runtimeFloorsRaw, slaRaw, uiSpecRaw, unknownKeys, validateSafePathList }) {
  // [modality] — built-in default per platform, overridable ONLY to "headless".
  const resolvedModality = {};
  for (const plat of ALL_SURFACES) {
    if (!platforms.includes(plat)) continue;
    resolvedModality[plat] = DEFAULT_PLATFORM_MODALITY[plat];
  }
  if (hasModalitySec) {
    for (const [plat, modVal] of Object.entries(modalityRaw)) {
      if (!ALL_SURFACES.includes(plat)) continue;
      if (!platforms.includes(plat)) {
        errors.push(`modality.${plat} targets platform "${plat}" which is not enabled in platforms`);
        continue;
      }
      if (typeof modVal !== 'string' || !ALLOWED_MODALITIES.includes(modVal)) {
        errors.push(`Invalid modality.${plat}: ${JSON.stringify(modVal)} (allowed: ${ALLOWED_MODALITIES.join(', ')})`);
        continue;
      }
      const defMod = DEFAULT_PLATFORM_MODALITY[plat];
      if (modVal !== defMod && modVal !== 'headless') {
        errors.push(`modality.${plat} may only use default "${defMod}" or "headless" (got ${JSON.stringify(modVal)})`);
        continue;
      }
      resolvedModality[plat] = modVal;
    }
  }

  // [ownership] — opt-in 5-kind ownership manifest config (RFC §4.1).
  const defaultCapsDir = `${contractsDir}/capabilities`;
  const defaultRoutesFile = `${contractsDir}/routes.json`;
  const defaultInfraFile = `${contractsDir}/ownership-infra.json`;
  const resolvedOwnership = {
    enabled: false,
    surface_roots: [],
    shared_ui_roots: [],
    capabilities_dir: defaultCapsDir,
    routes_file: defaultRoutesFile,
    infra_file: defaultInfraFile,
    fanout_cap: 5,
  };
  if (hasOwnershipSec) {
    resolvedOwnership.enabled = Object.hasOwn(ownershipRaw, 'enabled')
      ? (typeof ownershipRaw.enabled === 'boolean' ? ownershipRaw.enabled : (errors.push('ownership.enabled must be a boolean'), false))
      : true;
    if (Object.hasOwn(ownershipRaw, 'surface_roots')) {
      resolvedOwnership.surface_roots = validateSafePathList(ownershipRaw.surface_roots, 'ownership.surface_roots');
    }
    if (Object.hasOwn(ownershipRaw, 'shared_ui_roots')) {
      resolvedOwnership.shared_ui_roots = validateSafePathList(ownershipRaw.shared_ui_roots, 'ownership.shared_ui_roots');
    }
    if (Object.hasOwn(ownershipRaw, 'capabilities_dir')) {
      if (!isSafeRepoRelPath(ownershipRaw.capabilities_dir) || !ownershipRaw.capabilities_dir.startsWith(`${contractsDir}/`)) {
        errors.push(`ownership.capabilities_dir must be a safe path under ${contractsDir}/: ${JSON.stringify(ownershipRaw.capabilities_dir)}`);
      } else {
        resolvedOwnership.capabilities_dir = ownershipRaw.capabilities_dir;
      }
    }
    for (const k of ['routes_file', 'infra_file']) {
      if (!Object.hasOwn(ownershipRaw, k)) continue;
      const v = ownershipRaw[k];
      if (!isSafeRepoRelPath(v) || !v.startsWith(`${contractsDir}/`) || !v.endsWith('.json')) {
        errors.push(`ownership.${k} must be a safe .json path under ${contractsDir}/: ${JSON.stringify(v)}`);
      } else {
        resolvedOwnership[k] = v;
      }
    }
    if (Object.hasOwn(ownershipRaw, 'fanout_cap')) {
      if (!Number.isInteger(ownershipRaw.fanout_cap) || ownershipRaw.fanout_cap < 1 || ownershipRaw.fanout_cap > 100) {
        errors.push(`ownership.fanout_cap must be an integer in [1, 100] (got ${JSON.stringify(ownershipRaw.fanout_cap)})`);
      } else {
        resolvedOwnership.fanout_cap = ownershipRaw.fanout_cap;
      }
    }
  }

  // [journal] — opt-in append-only event journal config (RFC §5.2).
  const resolvedJournal = {
    enabled: false,
    dir: '.spina/journal',
    cache_dir: '.spina/cache',
    strict: false,
  };
  if (hasJournalSec) {
    resolvedJournal.enabled = Object.hasOwn(journalRaw, 'enabled')
      ? (typeof journalRaw.enabled === 'boolean' ? journalRaw.enabled : (errors.push('journal.enabled must be a boolean'), false))
      : true;
    for (const k of ['dir', 'cache_dir']) {
      if (!Object.hasOwn(journalRaw, k)) continue;
      const v = journalRaw[k];
      if (!isSafeRepoRelPath(v)) {
        errors.push(`journal.${k} must be a safe repo-relative directory path: ${JSON.stringify(v)}`);
      } else if (v.toLowerCase() === cLow || v.toLowerCase().startsWith(`${cLow}/`) || v.toLowerCase() === 'generated' || v.toLowerCase().startsWith('generated/')) {
        errors.push(`journal.${k} (${JSON.stringify(v)}) cannot overlap ${contractsDir}/ or generated/`);
      } else {
        resolvedJournal[k] = v;
      }
    }
    if (resolvedJournal.dir.toLowerCase() === resolvedJournal.cache_dir.toLowerCase()
      || resolvedJournal.dir.toLowerCase().startsWith(`${resolvedJournal.cache_dir.toLowerCase()}/`)
      || resolvedJournal.cache_dir.toLowerCase().startsWith(`${resolvedJournal.dir.toLowerCase()}/`)) {
      errors.push(`journal.dir (${JSON.stringify(resolvedJournal.dir)}) cannot overlap journal.cache_dir (${JSON.stringify(resolvedJournal.cache_dir)})`);
    }
    if (Object.hasOwn(journalRaw, 'strict')) {
      if (typeof journalRaw.strict !== 'boolean') errors.push('journal.strict must be a boolean');
      else resolvedJournal.strict = journalRaw.strict;
    }
  }

  // [proofs] — opt-in content-addressed per-capability proof shards & receipts (W3 / Pillar 1).
  const resolvedProofs = {
    enabled: false,
    dir: `${contractsDir}/proofs`,
    max_shard_bytes: PROOF_SHARD_MAX_BYTES,
    max_file_bytes: PROOF_FILE_MAX_BYTES,
    receipts_file: `${resolvedJournal.cache_dir}/receipts.jsonl`,
  };
  if (hasProofsSec) {
    resolvedProofs.enabled = Object.hasOwn(proofsRaw, 'enabled')
      ? (typeof proofsRaw.enabled === 'boolean' ? proofsRaw.enabled : (errors.push('proofs.enabled must be a boolean'), false))
      : true;
    if (Object.hasOwn(proofsRaw, 'dir')) {
      const v = proofsRaw.dir;
      const vLow = typeof v === 'string' ? v.toLowerCase() : '';
      const jLow = resolvedJournal.dir.toLowerCase();
      const jcLow = resolvedJournal.cache_dir.toLowerCase();
      if (!isSafeRepoRelPath(v)) {
        errors.push(`proofs.dir must be a safe repo-relative directory path: ${JSON.stringify(v)}`);
      } else if (vLow === 'generated' || vLow.startsWith('generated/')
        || vLow === jLow || vLow.startsWith(`${jLow}/`)
        || vLow === jcLow || vLow.startsWith(`${jcLow}/`)) {
        errors.push(`proofs.dir (${JSON.stringify(v)}) cannot overlap generated/, journal.dir, or journal.cache_dir`);
      } else {
        resolvedProofs.dir = v;
      }
    }
    if (Object.hasOwn(proofsRaw, 'max_shard_bytes')) {
      const v = proofsRaw.max_shard_bytes;
      if (!Number.isInteger(v) || v < 256 || v > PROOF_SHARD_MAX_BYTES) {
        errors.push(`proofs.max_shard_bytes must be an integer in [256, ${PROOF_SHARD_MAX_BYTES}] (strict <4 KB; got ${JSON.stringify(v)})`);
      } else {
        resolvedProofs.max_shard_bytes = v;
      }
    }
    if (Object.hasOwn(proofsRaw, 'max_file_bytes')) {
      const v = proofsRaw.max_file_bytes;
      if (!Number.isInteger(v) || v < 256 || v > PROOF_FILE_MAX_BYTES) {
        errors.push(`proofs.max_file_bytes must be an integer in [256, ${PROOF_FILE_MAX_BYTES}] (max 32 KB; got ${JSON.stringify(v)})`);
      } else {
        resolvedProofs.max_file_bytes = v;
      }
    }
    if (resolvedProofs.max_shard_bytes > resolvedProofs.max_file_bytes) {
      errors.push(`proofs.max_shard_bytes (${resolvedProofs.max_shard_bytes}) cannot exceed proofs.max_file_bytes (${resolvedProofs.max_file_bytes})`);
    }
    if (Object.hasOwn(proofsRaw, 'receipts_file')) {
      const v = proofsRaw.receipts_file;
      const vLow = typeof v === 'string' ? v.toLowerCase() : '';
      const pLow = resolvedProofs.dir.toLowerCase();
      const jLow = resolvedJournal.dir.toLowerCase();
      if (!isSafeRepoRelPath(v) || !v.endsWith('.jsonl')) {
        errors.push(`proofs.receipts_file must be a safe repo-relative .jsonl path: ${JSON.stringify(v)}`);
      } else if (vLow === cLow || vLow.startsWith(`${cLow}/`)
        || vLow === pLow || vLow.startsWith(`${pLow}/`)
        || vLow === 'generated' || vLow.startsWith('generated/')
        || vLow === jLow || vLow.startsWith(`${jLow}/`)) {
        errors.push(`proofs.receipts_file (${JSON.stringify(v)}) must reside outside ${contractsDir}/, proofs.dir, generated/, and journal.dir`);
      } else {
        resolvedProofs.receipts_file = v;
      }
    }
  }

  // [abi] — optional committed hermetic abi-index.json & per-platform ABI modes (native_port, cabi-bytes, uniffi, none).
  const resolvedAbi = {
    index_file: null,
    platform_modes: {},
    platform_features: {},
  };
  if (hasAbiSec) {
    if (Object.hasOwn(abiRaw, 'index_file')) {
      const idx = abiRaw.index_file;
      if (!isSafeRepoRelPath(idx) || !idx.endsWith('.json')) {
        errors.push(`abi.index_file must be a safe repo-relative .json path: ${JSON.stringify(idx)}`);
      } else if (idx.toLowerCase() === 'generated' || idx.toLowerCase().startsWith('generated/')) {
        errors.push(`abi.index_file (${JSON.stringify(idx)}) cannot reside under generated/ (use committed contracts/abi-index.json)`);
      } else {
        const idxLow = idx.toLowerCase();
        const defAdpLow = `${contractsDir}/adaptive.json`.toLowerCase();
        const domCat = classifyContractDomain(idxLow, defAdpLow, cLow);
        if (idxLow === lockFile.toLowerCase()) {
          errors.push(`abi.index_file (${JSON.stringify(idx)}) cannot overwrite paths.lock_file (${JSON.stringify(lockFile)})`);
        } else if ((domCat >= 1 && domCat <= 6) || idxLow === `${cLow}/coverage.json` || idxLow === `${cLow}/capabilities.json`) {
          errors.push(`abi.index_file (${JSON.stringify(idx)}) cannot overwrite or reside inside a hashed contract domain (use ${contractsDir}/abi-index.json)`);
        } else {
          resolvedAbi.index_file = idx;
        }
      }
    }
    if (Object.hasOwn(abiRaw, 'platform_modes') && abiRaw.platform_modes && typeof abiRaw.platform_modes === 'object' && !Array.isArray(abiRaw.platform_modes)) {
      for (const [plat, modeVal] of Object.entries(abiRaw.platform_modes)) {
        if (!ALL_SURFACES.includes(plat)) continue;
        if (!platforms.includes(plat)) {
          errors.push(`abi.platform_modes.${plat} targets platform "${plat}" which is not enabled in platforms`);
          continue;
        }
        if (typeof modeVal !== 'string' || !ALLOWED_ABI_PLATFORM_MODES.includes(modeVal)) {
          errors.push(`Invalid abi.platform_modes.${plat}: ${JSON.stringify(modeVal)} (allowed: ${ALLOWED_ABI_PLATFORM_MODES.join(', ')})`);
          continue;
        }
        resolvedAbi.platform_modes[plat] = modeVal;
      }
    }
    if (Object.hasOwn(abiRaw, 'platform_features') && abiRaw.platform_features && typeof abiRaw.platform_features === 'object' && !Array.isArray(abiRaw.platform_features)) {
      for (const [plat, featVal] of Object.entries(abiRaw.platform_features)) {
        if (!ALL_SURFACES.includes(plat)) continue;
        if (!platforms.includes(plat)) {
          errors.push(`abi.platform_features.${plat} targets platform "${plat}" which is not enabled in platforms`);
          continue;
        }
        if (!Array.isArray(featVal) || !featVal.every((f) => typeof f === 'string' && CARGO_FEATURE_RE.test(f))) {
          errors.push(`Invalid abi.platform_features.${plat}: must be an array of valid Cargo feature names`);
          continue;
        }
        const feats = [...new Set(featVal)];
        if (plat === 'web' && feats.some(isForbiddenWasmHostFeature)) {
          errors.push('abi.platform_features.web forbids feature "host" (not allowed on wasm32-unknown-unknown)');
          continue;
        }
        resolvedAbi.platform_features[plat] = feats;
      }
    }
  }

  // [runtime_floors] — opt-in OS/browser/SDK minimum-version compatibility contract (W5 / Pillar 4).
  const resolvedRuntimeFloors = {
    enabled: null,
    contract: `${contractsDir}/runtime-floors.json`,
  };
  if (hasRuntimeFloorsSec) {
    if (Object.hasOwn(runtimeFloorsRaw, 'enabled')) {
      if (typeof runtimeFloorsRaw.enabled !== 'boolean') errors.push('runtime_floors.enabled must be a boolean');
      else resolvedRuntimeFloors.enabled = runtimeFloorsRaw.enabled;
    } else {
      resolvedRuntimeFloors.enabled = true;
    }
    if (Object.hasOwn(runtimeFloorsRaw, 'contract')) {
      const rf = runtimeFloorsRaw.contract;
      if (!isSafeRepoRelPath(rf) || !rf.startsWith(`${contractsDir}/`) || !rf.endsWith('.json')) {
        errors.push(`runtime_floors.contract must be a safe .json path under ${contractsDir}/: ${JSON.stringify(rf)}`);
      } else {
        resolvedRuntimeFloors.contract = rf;
      }
    }
  }

  // [faber] — opt-in Faber HIG conformance audit bridge (Book 3 / INV_HIG_CONFORMANCE).
  const resolvedFaber = {
    enabled: false,
    audit_cmd: 'faber audit --static --json',
    require_full: false,
  };
  if (hasFaberSec) {
    if (Object.hasOwn(faberRaw, 'enabled')) {
      if (typeof faberRaw.enabled !== 'boolean') errors.push('faber.enabled must be a boolean');
      else resolvedFaber.enabled = faberRaw.enabled;
    }
    if (Object.hasOwn(faberRaw, 'audit_cmd')) {
      const cmd = faberRaw.audit_cmd;
      if (typeof cmd !== 'string' || cmd.trim() === '' || cmd.includes('\0')) {
        errors.push('faber.audit_cmd must be a non-empty string with no NUL bytes');
      } else if (!/\s/.test(cmd.trim()) && DOC_ONLY_CMD_RE.test(cmd.trim())) {
        errors.push(`faber.audit_cmd cannot be a bare documentation file (${JSON.stringify(cmd)})`);
      } else {
        resolvedFaber.audit_cmd = cmd.trim();
      }
    }
    if (Object.hasOwn(faberRaw, 'max_suppressions')) {
      const ms = faberRaw.max_suppressions;
      if (typeof ms !== 'number' || !Number.isInteger(ms) || ms < 0) {
        errors.push(`faber.max_suppressions must be a non-negative integer (got ${JSON.stringify(ms)})`);
      } else {
        resolvedFaber.max_suppressions = ms;
      }
    }
    if (Object.hasOwn(faberRaw, 'require_full')) {
      if (typeof faberRaw.require_full !== 'boolean') errors.push('faber.require_full must be a boolean');
      else resolvedFaber.require_full = faberRaw.require_full;
    }
  }

  // [pr] — opt-in PR-mode expected-unprovisioned allowlist (never honored in --mode release).
  const resolvedPr = {
    allow_unprovisioned: [],
  };
  if (hasPrSec && Object.hasOwn(prRaw, 'allow_unprovisioned')) {
    const au = prRaw.allow_unprovisioned;
    if (!Array.isArray(au)) {
      errors.push('pr.allow_unprovisioned must be an array of enabled platform names');
    } else {
      const seen = new Set();
      for (const pl of au) {
        if (typeof pl !== 'string' || !ALL_SURFACES.includes(pl)) {
          errors.push(`Invalid platform ${JSON.stringify(pl)} in pr.allow_unprovisioned (allowed: ${ALL_SURFACES.join(', ')})`);
        } else if (!platforms.includes(pl)) {
          errors.push(`pr.allow_unprovisioned entry "${pl}" is not enabled in platforms`);
        } else if (!seen.has(pl)) {
          seen.add(pl);
          resolvedPr.allow_unprovisioned.push(pl);
        }
      }
    }
  }

  // [ui_spec] & [ui_spec.compilers.<id>] — app-specific spec plugins (RFC §4.3).
  const resolvedUiSpec = {
    dir: `${contractsDir}/ui-spec`,
    compilers: {},
  };
  if (hasUiSpecSec) {
    if (Object.hasOwn(uiSpecRaw, 'dir')) {
      const d = uiSpecRaw.dir;
      if (!isSafeRepoRelPath(d) || !d.startsWith(`${contractsDir}/`)) {
        errors.push(`ui_spec.dir must be a safe path under ${contractsDir}/: ${JSON.stringify(d)}`);
      } else {
        resolvedUiSpec.dir = d;
      }
    }
    if (Object.hasOwn(uiSpecRaw, 'compilers') && uiSpecRaw.compilers && typeof uiSpecRaw.compilers === 'object' && !Array.isArray(uiSpecRaw.compilers)) {
      for (const [cid, entry] of Object.entries(uiSpecRaw.compilers)) {
        if (!TARGET_ID_RE.test(cid) || !entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
        const prefix = `ui_spec.compilers.${cid}`;
        let okComp = true;
        if (!isSafeRepoRelPath(entry.entry)) {
          errors.push(`${prefix}.entry must be a safe repo-relative script path: ${JSON.stringify(entry.entry)}`);
          okComp = false;
        }
        let command = null;
        if (Object.hasOwn(entry, 'command')) {
          if (typeof entry.command !== 'string' || entry.command.trim() === '' || entry.command.includes('\0')) {
            errors.push(`${prefix}.command must be a non-empty string with no NUL bytes`);
            okComp = false;
          } else if (!/\s/.test(entry.command.trim()) && DOC_ONLY_CMD_RE.test(entry.command.trim())) {
            errors.push(`${prefix}.command cannot be a bare documentation file (${JSON.stringify(entry.command)})`);
            okComp = false;
          } else {
            command = entry.command.trim();
          }
        }
        const inputs = Object.hasOwn(entry, 'inputs') ? validateSafePathList(entry.inputs, `${prefix}.inputs`) : [];
        const outputs = Object.hasOwn(entry, 'outputs') ? validateSafePathList(entry.outputs, `${prefix}.outputs`) : [];
        if (okComp) {
          resolvedUiSpec.compilers[cid] = {
            entry: entry.entry,
            ...(command ? { command } : {}),
            inputs,
            outputs,
          };
        }
      }
    }
  }

  // [sla] — catch-up SLA tiers & WIP limits (RFC §6.2).
  const resolvedSla = {
    p0_days: SLA_TIER_DEFAULTS['P0-MVP'].hard_days,
    p0_warn_days: SLA_TIER_DEFAULTS['P0-MVP'].warn_days,
    p0_max_open: SLA_TIER_DEFAULTS['P0-MVP'].max_open_per_platform,
    p1_days: SLA_TIER_DEFAULTS['P1-Consumer'].hard_days,
    p1_warn_days: SLA_TIER_DEFAULTS['P1-Consumer'].warn_days,
    p1_max_open: SLA_TIER_DEFAULTS['P1-Consumer'].max_open_per_platform,
    p2_days: SLA_TIER_DEFAULTS['P2-Polish'].hard_days,
    p2_warn_days: SLA_TIER_DEFAULTS['P2-Polish'].warn_days,
    p2_max_open: SLA_TIER_DEFAULTS['P2-Polish'].max_open_per_platform,
  };
  if (hasSlaSec) {
    for (const tier of ['p0', 'p1', 'p2']) {
      for (const [suffix, min, max] of [['days', 1, 365], ['warn_days', 0, 365], ['max_open', 1, 500]]) {
        const k = `${tier}_${suffix}`;
        if (!Object.hasOwn(slaRaw, k)) continue;
        const v = slaRaw[k];
        if (!Number.isInteger(v) || v < min || v > max) {
          errors.push(`sla.${k} must be an integer in [${min}, ${max}] (got ${JSON.stringify(v)})`);
        } else {
          resolvedSla[k] = v;
        }
      }
      if (resolvedSla[`${tier}_warn_days`] > resolvedSla[`${tier}_days`]) {
        errors.push(`sla.${tier}_warn_days (${resolvedSla[`${tier}_warn_days`]}) cannot exceed sla.${tier}_days (${resolvedSla[`${tier}_days`]})`);
      }
    }
  }

  // [governance] — permanent variance budget & commit-trailer policy (RFC §4.4).
  const resolvedGovernance = {
    max_permanent_variances: DEFAULT_MAX_PERMANENT_VARIANCES,
    allow_commit_trailers: false,
  };
  if (hasGovernanceSec) {
    if (Object.hasOwn(governanceRaw, 'max_permanent_variances')) {
      const v = governanceRaw.max_permanent_variances;
      if (!Number.isInteger(v) || v < 0 || v > 1000) {
        errors.push(`governance.max_permanent_variances must be an integer in [0, 1000] (got ${JSON.stringify(v)})`);
      } else {
        resolvedGovernance.max_permanent_variances = v;
      }
    }
    if (Object.hasOwn(governanceRaw, 'allow_commit_trailers')) {
      if (typeof governanceRaw.allow_commit_trailers !== 'boolean') {
        errors.push('governance.allow_commit_trailers must be a boolean');
      } else {
        resolvedGovernance.allow_commit_trailers = governanceRaw.allow_commit_trailers;
      }
    }
  }
  if (core.macos_unified_tcc !== undefined && typeof core.macos_unified_tcc !== 'boolean') {
    errors.push('core.macos_unified_tcc must be a boolean');
  }
  if (core.timeline_diff !== undefined && !ALLOWED_TIMELINE_DIFFS.includes(core.timeline_diff)) {
    errors.push(`Invalid core.timeline_diff: ${JSON.stringify(core.timeline_diff)}`);
  }
  if (Object.hasOwn(guards, 'ratchet_file')) {
    const rf = guards.ratchet_file;
    const norm = typeof rf === 'string' ? path.posix.normalize(rf.replace(/\\/g, '/')) : '';
    if (typeof rf !== 'string' || rf.trim() === '') {
      errors.push('guards.ratchet_file must be a non-empty string');
    } else if (rf.includes('\\') || path.isAbsolute(rf) || path.win32.isAbsolute(rf) || /^[a-zA-Z]:/.test(rf) || rf.startsWith('-') || norm === '..' || norm.startsWith('../')) {
      errors.push(`guards.ratchet_file must be a safe repo-relative path: ${JSON.stringify(rf)}`);
    }
  }
  let ratchetMode = 'v1';
  if (Object.hasOwn(guards, 'ratchet_mode')) {
    const rm = guards.ratchet_mode;
    if (typeof rm !== 'string' || !ALLOWED_RATCHET_MODES.includes(rm)) {
      errors.push(`Invalid guards.ratchet_mode: ${JSON.stringify(rm)} (allowed: ${ALLOWED_RATCHET_MODES.join(', ')})`);
    } else {
      ratchetMode = rm;
    }
  }
  if (Object.hasOwn(guards, 'leak_patterns_ref')) {
    if (typeof guards.leak_patterns_ref !== 'string' || guards.leak_patterns_ref.trim() === '') {
      errors.push('guards.leak_patterns_ref must be a non-empty string');
    } else if (guards.leak_patterns_ref !== DEFAULT_LEAK_PATTERNS_REF) {
      errors.push(`guards.leak_patterns_ref must equal ${JSON.stringify(DEFAULT_LEAK_PATTERNS_REF)} (got ${JSON.stringify(guards.leak_patterns_ref)})`);
    }
  }

  const tokensModeIdx = contracts.tokens === undefined
    ? 0
    : ALLOWED_TOKENS.includes(contracts.tokens)
      ? (contracts.tokens === 'none' ? 1 : 0)
      : 2;
  const shapeCode = validateConfigModel({
    kind: 'shape',
    unknownKeyCount: unknownKeys.length,
    platformCount: platforms.length,
    i18nMode: enumIdx(contracts.i18n, ALLOWED_I18N),
    tokensMode: tokensModeIdx,
    schemaMode: enumIdx(contracts.schema, ALLOWED_SCHEMAS),
    bridgeMode: enumIdx(core.bridge, ALLOWED_BRIDGES),
    transportMode: enumIdx(core.transport, ALLOWED_TRANSPORTS),
  });
  if (shapeCode === ERROR_CODES.ERR_EMPTY_PLATFORMS) {
    errors.push('platforms must contain at least one target');
  } else if (shapeCode === ERROR_CODES.ERR_BAD_ENUM) {
    errors.push('One or more enum values (i18n, tokens, schema, bridge, transport) are invalid (note: fluent i18n is deferred in v1)');
  }

  const hasMacos = platforms.includes('macos') ? 1 : 0;
  const hasBridge = Object.hasOwn(core, 'bridge') ? 1 : 0;
  const hasAudioRt = Object.hasOwn(core, 'audio_rt') ? 1 : 0;
  const audioRtFlag = core.audio_rt === true ? 1 : 0;
  const hasTransport = Object.hasOwn(core, 'transport') ? 1 : 0;
  const hasMacosTcc = Object.hasOwn(core, 'macos_unified_tcc') ? 1 : 0;
  const macosTccFlag = core.macos_unified_tcc === true ? 1 : 0;

  const archCode = validateConfigModel({
    kind: 'archetype',
    archetype,
    hasBridge,
    hasAudioRt,
    audioRt: audioRtFlag,
    hasTransport,
    hasMacosTcc,
    macosTcc: macosTccFlag,
    hasMacosPlatform: hasMacos,
    macosTccLinkedNonMacos: macosTccLinkedNonMacos ? 1 : 0,
  });

  if (archCode === ERROR_CODES.ERR_BAD_ARCHETYPE) {
    errors.push(`Invalid archetype: ${JSON.stringify(archetypeStr)} (expected "inproc" or "daemon")`);
  } else if (archCode === ERROR_CODES.ERR_DAEMON_FORBIDS_AUDIO_RT) {
    errors.push('core.audio_rt is rejected on archetype = "daemon"');
  } else if (archCode === ERROR_CODES.ERR_DAEMON_FORBIDS_BRIDGE) {
    errors.push('core.bridge is rejected on archetype = "daemon"');
  } else if (archCode === ERROR_CODES.ERR_INPROC_FORBIDS_TRANSPORT) {
    errors.push('core.transport is rejected on archetype = "inproc"');
  } else if (archCode === ERROR_CODES.ERR_INPROC_FORBIDS_MACOS_TCC) {
    errors.push('core.macos_unified_tcc is rejected on archetype = "inproc"');
  } else if (archCode === ERROR_CODES.ERR_MACOS_TCC_REQUIRES_MACOS) {
    errors.push('core.macos_unified_tcc = true requires "macos" in platforms');
  } else if (archCode === ERROR_CODES.ERR_MACOS_TCC_NON_MACOS_LINK) {
    errors.push('macOS unified TCC adapter (packaging/macos-tcc/) must not link into non-macOS targets');
  }

  const expandedBridgeIdx = expandDefaultBridge(
    archetype,
    hasBridge,
    enumIdx(core.bridge, ALLOWED_BRIDGES) === 1 ? 1 : 0,
  );
  const expandedMacosTcc = expandDefaultMacosTcc(archetype, hasMacos, hasMacosTcc, macosTccFlag) === 1;

  if (hasContractsPath) resolvedPaths.contracts = contractsDir;
  if (hasLockFilePath) resolvedPaths.lock_file = lockFile;

  return { resolvedModality, resolvedOwnership, resolvedJournal, resolvedProofs, resolvedAbi, resolvedRuntimeFloors, resolvedFaber, resolvedPr, resolvedUiSpec, resolvedSla, resolvedGovernance, ratchetMode, shapeCode, hasMacosTcc, archCode, expandedBridgeIdx, expandedMacosTcc };
}
