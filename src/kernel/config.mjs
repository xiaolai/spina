/**
 * `spina.toml` Orthogonal Schema & Cross-Archetype Validator (Decision #398).
 * Mirrors the formally verified functions in `verification/targets/spina_invariants/`.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_PLATFORMS,
  ALL_SURFACES,
  ALLOWED_ABI_PLATFORM_MODES,
  ALLOWED_ARCHETYPES,
  ALLOWED_BRIDGES,
  ALLOWED_CONSUMPTION_POLICIES,
  ALLOWED_I18N,
  ALLOWED_LINUX_TARGETS,
  ALLOWED_MODALITIES,
  ALLOWED_PLACEHOLDER_STYLES,
  ALLOWED_RATCHET_MODES,
  ALLOWED_SCHEMAS,
  ALLOWED_TIMELINE_DIFFS,
  ALLOWED_TOKENS,
  ALLOWED_TRANSPORTS,
  DEFAULT_ADAPTIVE_CONTRACT_PATH,
  DEFAULT_COMPACT_HEIGHT_MAX,
  DEFAULT_CONFIG_REL,
  DEFAULT_CONTRACTS_DIR,
  DEFAULT_LEAK_PATTERNS_REF,
  DEFAULT_LOCK_FILE,
  DEFAULT_MAX_PERMANENT_VARIANCES,
  DEFAULT_PATHS,
  DEFAULT_PLATFORM_MODALITY,
  DEFAULT_PLATFORMS,
  DOT_SPINA_CONFIG_REL,
  ERROR_CODES,
  EXTRA_PATH_KEYS,
  PATH_KEYS,
  PROOF_FILE_MAX_BYTES,
  PROOF_SHARD_MAX_BYTES,
  SLA_TIER_DEFAULTS,
  SPINA_SCHEMA_VERSION,
  managedOutputDirs,
} from './constants.mjs';
import { parseToml } from './toml.mjs';
import { assertNoSymlinkEscape, classifyContractDomain } from './hash.mjs';

import {
  ALLOWED_EVIDENCE_SCOPES,
  ALLOWED_RESULT_MODES,
  ALLOWED_TARGET_OS,
  DOC_ONLY_CMD_RE,
  I18N_HELPER_RE,
  LOCK_FILE_EXT_RE,
  PATH_KEYS_SET,
  SAFE_PATH_RE,
  SEMVER_RE,
  TARGET_ID_RE,
  TOOL_PROBE_RE,
  VIEWPORT_SLUG_RE,
  collectUnknownKeys,
} from './config-keys.mjs';
import { validateExtendedConfigSections } from './config-sections.mjs';
export { I18N_HELPER_RE };

export function validateConfigModel(params) {
  if (params.kind === 'archetype') {
    const {
      archetype,
      hasBridge,
      hasAudioRt,
      audioRt,
      hasTransport,
      hasMacosTcc,
      macosTcc,
      hasMacosPlatform,
      macosTccLinkedNonMacos,
    } = params;
    if (archetype > 1) return ERROR_CODES.ERR_BAD_ARCHETYPE;
    if (macosTccLinkedNonMacos === 1) return ERROR_CODES.ERR_MACOS_TCC_NON_MACOS_LINK;
    if (archetype === 1) {
      if (hasAudioRt > 0 || audioRt > 0) return ERROR_CODES.ERR_DAEMON_FORBIDS_AUDIO_RT;
      if (hasBridge > 0) return ERROR_CODES.ERR_DAEMON_FORBIDS_BRIDGE;
      if (macosTcc === 1 && hasMacosPlatform === 0) return ERROR_CODES.ERR_MACOS_TCC_REQUIRES_MACOS;
      return ERROR_CODES.OK;
    }
    if (hasTransport > 0) return ERROR_CODES.ERR_INPROC_FORBIDS_TRANSPORT;
    if (hasMacosTcc > 0 || macosTcc > 0) return ERROR_CODES.ERR_INPROC_FORBIDS_MACOS_TCC;
    return ERROR_CODES.OK;
  }

  const {
    unknownKeyCount,
    platformCount,
    i18nMode,
    tokensMode,
    schemaMode,
    bridgeMode,
    transportMode,
  } = params;
  if (unknownKeyCount > 0) return ERROR_CODES.ERR_UNKNOWN_KEY;
  if (platformCount === 0) return ERROR_CODES.ERR_EMPTY_PLATFORMS;
  if (i18nMode > 1 || tokensMode > 1 || schemaMode > 1 || bridgeMode > 1 || transportMode > 1) {
    return ERROR_CODES.ERR_BAD_ENUM;
  }
  return ERROR_CODES.OK;
}

export function expandDefaultBridge(archetype, hasBridge, bridgeMode) {
  if (archetype === 1) return 2; // none (daemon)
  if (hasBridge === 0) return 0; // cabi-bytes
  return bridgeMode;
}

export function expandDefaultMacosTcc(archetype, hasMacosPlatform, hasMacosTcc, macosTcc) {
  if (archetype === 1 && hasMacosPlatform === 1) {
    return hasMacosTcc === 0 ? 1 : macosTcc;
  }
  return 0;
}

export function enumIdx(val, allowed) {
  if (val === undefined) return 0;
  const idx = allowed.indexOf(val);
  return idx === -1 ? 2 : idx;
}

/** Validate raw parsed `spina.toml` object and return expanded config + errors. */
export function validateAndExpandConfig(raw, { macosTccLinkedNonMacos = false } = {}) {
  const errors = [];
  const unknownKeys = collectUnknownKeys(raw);
  if (unknownKeys.length > 0) {
    errors.push(`Unknown key(s) in spina.toml: ${unknownKeys.join(', ')}`);
  }

  if (raw.schema_version !== undefined && raw.schema_version !== SPINA_SCHEMA_VERSION) {
    errors.push(`Unsupported schema_version: ${JSON.stringify(raw.schema_version)} (expected ${SPINA_SCHEMA_VERSION})`);
  }

  let spinaVersionPin = null;
  if (Object.hasOwn(raw, 'spina_version')) {
    if (typeof raw.spina_version !== 'string' || !SEMVER_RE.test(raw.spina_version)) {
      errors.push(`Invalid spina_version pin: ${JSON.stringify(raw.spina_version)} (expected semver like "0.3.1")`);
    } else {
      spinaVersionPin = raw.spina_version;
    }
  }

  const appName = raw.app_name;
  if (typeof appName !== 'string' || !/^[a-z][a-z0-9_-]*$/.test(appName)) {
    errors.push(`Invalid or missing app_name: ${JSON.stringify(appName)} (expected lowercase slug)`);
  }

  const archetypeStr = raw.archetype ?? 'inproc';
  const archetypeIdx = ALLOWED_ARCHETYPES.indexOf(archetypeStr);
  const archetype = archetypeIdx === -1 ? 2 : archetypeIdx;

  const platformsInput = raw.platforms ?? [...DEFAULT_PLATFORMS];
  if (!Array.isArray(platformsInput)) {
    errors.push('platforms must be an array of platform names');
  }
  const platforms = Array.isArray(platformsInput) ? [...new Set(platformsInput)] : [];
  for (const p of platforms) {
    if (!ALL_SURFACES.includes(p)) {
      errors.push(`Unknown platform ${JSON.stringify(p)} (allowed: ${ALL_SURFACES.join(', ')})`);
    }
  }

  const core = raw.core && typeof raw.core === 'object' && !Array.isArray(raw.core) ? raw.core : {};
  const contracts = raw.contracts && typeof raw.contracts === 'object' && !Array.isArray(raw.contracts) ? raw.contracts : {};
  const guards = raw.guards && typeof raw.guards === 'object' && !Array.isArray(raw.guards) ? raw.guards : {};
  const hasAdaptiveSec = Object.hasOwn(raw, 'adaptive') && raw.adaptive && typeof raw.adaptive === 'object' && !Array.isArray(raw.adaptive);
  const adaptiveRaw = hasAdaptiveSec ? raw.adaptive : {};
  const hasViewportsSec = Object.hasOwn(raw, 'viewports') && raw.viewports && typeof raw.viewports === 'object' && !Array.isArray(raw.viewports);
  const viewportsRaw = hasViewportsSec ? raw.viewports : {};
  const hasUiSurfacesSec = Object.hasOwn(raw, 'ui_surfaces') && raw.ui_surfaces && typeof raw.ui_surfaces === 'object' && !Array.isArray(raw.ui_surfaces);
  const uiSurfacesRaw = hasUiSurfacesSec ? raw.ui_surfaces : {};
  const hasRenderersSec = Object.hasOwn(raw, 'renderers') && raw.renderers && typeof raw.renderers === 'object' && !Array.isArray(raw.renderers);
  const renderersRaw = hasRenderersSec ? raw.renderers : {};
  const hasEvidenceSec = Object.hasOwn(raw, 'evidence') && raw.evidence && typeof raw.evidence === 'object' && !Array.isArray(raw.evidence);
  const evidenceRaw = hasEvidenceSec ? raw.evidence : {};
  const hasEvidenceTargetsSec = Object.hasOwn(raw, 'evidence_targets') && raw.evidence_targets && typeof raw.evidence_targets === 'object' && !Array.isArray(raw.evidence_targets);
  const evidenceTargetsRaw = hasEvidenceTargetsSec ? raw.evidence_targets : {};
  const hasModalitySec = Object.hasOwn(raw, 'modality') && raw.modality && typeof raw.modality === 'object' && !Array.isArray(raw.modality);
  const modalityRaw = hasModalitySec ? raw.modality : {};
  const hasOwnershipSec = Object.hasOwn(raw, 'ownership') && raw.ownership && typeof raw.ownership === 'object' && !Array.isArray(raw.ownership);
  const ownershipRaw = hasOwnershipSec ? raw.ownership : {};
  const hasJournalSec = Object.hasOwn(raw, 'journal') && raw.journal && typeof raw.journal === 'object' && !Array.isArray(raw.journal);
  const journalRaw = hasJournalSec ? raw.journal : {};
  const hasProofsSec = Object.hasOwn(raw, 'proofs') && raw.proofs && typeof raw.proofs === 'object' && !Array.isArray(raw.proofs);
  const proofsRaw = hasProofsSec ? raw.proofs : {};
  const hasAbiSec = Object.hasOwn(raw, 'abi') && raw.abi && typeof raw.abi === 'object' && !Array.isArray(raw.abi);
  const abiRaw = hasAbiSec ? raw.abi : {};
  const hasRuntimeFloorsSec = Object.hasOwn(raw, 'runtime_floors') && raw.runtime_floors && typeof raw.runtime_floors === 'object' && !Array.isArray(raw.runtime_floors);
  const runtimeFloorsRaw = hasRuntimeFloorsSec ? raw.runtime_floors : {};
  const hasFaberSec = Object.hasOwn(raw, 'faber') && raw.faber && typeof raw.faber === 'object' && !Array.isArray(raw.faber);
  const faberRaw = hasFaberSec ? raw.faber : {};
  const hasPrSec = Object.hasOwn(raw, 'pr') && raw.pr && typeof raw.pr === 'object' && !Array.isArray(raw.pr);
  const prRaw = hasPrSec ? raw.pr : {};
  const hasUiSpecSec = Object.hasOwn(raw, 'ui_spec') && raw.ui_spec && typeof raw.ui_spec === 'object' && !Array.isArray(raw.ui_spec);
  const uiSpecRaw = hasUiSpecSec ? raw.ui_spec : {};
  const hasSlaSec = Object.hasOwn(raw, 'sla') && raw.sla && typeof raw.sla === 'object' && !Array.isArray(raw.sla);
  const slaRaw = hasSlaSec ? raw.sla : {};
  const hasGovernanceSec = Object.hasOwn(raw, 'governance') && raw.governance && typeof raw.governance === 'object' && !Array.isArray(raw.governance);
  const governanceRaw = hasGovernanceSec ? raw.governance : {};
  const hasPathsSec = Object.hasOwn(raw, 'paths') && raw.paths && typeof raw.paths === 'object' && !Array.isArray(raw.paths);
  const pathsRaw = hasPathsSec ? raw.paths : {};
  const hasTargetsSec = Object.hasOwn(raw, 'targets') && raw.targets && typeof raw.targets === 'object' && !Array.isArray(raw.targets);
  const targetsRaw = hasTargetsSec ? raw.targets : {};
  const hasI18nSec = Object.hasOwn(raw, 'i18n') && raw.i18n && typeof raw.i18n === 'object' && !Array.isArray(raw.i18n);
  const i18nRaw = hasI18nSec ? raw.i18n : {};
  const hasUntranslatedAllowlist = hasI18nSec && Object.hasOwn(i18nRaw, 'untranslated_allowlist');
  const resolvedI18n = {
    go_embed: false,
    placeholder_style: 'printf',
    win_helper: false,
    untranslated_allowlist: [],
    bundle_check: false,
  };
  if (hasI18nSec) {
    if (Object.hasOwn(i18nRaw, 'go_embed')) {
      if (typeof i18nRaw.go_embed !== 'boolean') {
        errors.push('i18n.go_embed must be a boolean');
      } else {
        resolvedI18n.go_embed = i18nRaw.go_embed;
      }
    }
    if (Object.hasOwn(i18nRaw, 'placeholder_style')) {
      const ps = i18nRaw.placeholder_style;
      if (typeof ps !== 'string' || !ALLOWED_PLACEHOLDER_STYLES.includes(ps)) {
        errors.push(`Invalid i18n.placeholder_style: ${JSON.stringify(ps)} (allowed: ${ALLOWED_PLACEHOLDER_STYLES.join(', ')})`);
      } else {
        resolvedI18n.placeholder_style = ps;
      }
    }
    if (Object.hasOwn(i18nRaw, 'win_helper')) {
      if (typeof i18nRaw.win_helper !== 'boolean') {
        errors.push('i18n.win_helper must be a boolean');
      } else {
        resolvedI18n.win_helper = i18nRaw.win_helper;
      }
    }
    if (Object.hasOwn(i18nRaw, 'untranslated_allowlist')) {
      const al = i18nRaw.untranslated_allowlist;
      if (!Array.isArray(al) || !al.every((x) => typeof x === 'string' && x.trim() !== '' && x === x.trim())) {
        errors.push('i18n.untranslated_allowlist must be an array of non-empty key strings');
      } else {
        resolvedI18n.untranslated_allowlist = [...new Set(al)];
      }
    }
    if (Object.hasOwn(i18nRaw, 'bundle_check')) {
      if (typeof i18nRaw.bundle_check !== 'boolean') {
        errors.push('i18n.bundle_check must be a boolean');
      } else {
        resolvedI18n.bundle_check = i18nRaw.bundle_check;
      }
    }
  }
  const resolvedTargets = { linux: 'rust' };
  if (hasTargetsSec) {
    if (Object.hasOwn(targetsRaw, 'linux')) {
      const lt = targetsRaw.linux;
      if (typeof lt !== 'string' || !ALLOWED_LINUX_TARGETS.includes(lt)) {
        errors.push(`Invalid targets.linux: ${JSON.stringify(lt)} (allowed: ${ALLOWED_LINUX_TARGETS.join(', ')})`);
      } else if (!platforms.includes('linux')) {
        errors.push('targets.linux targets platform "linux" which is not enabled in platforms');
      } else {
        resolvedTargets.linux = lt;
      }
    }
  }
  const resolvedPaths = { ...DEFAULT_PATHS };
  const explicitPathKeys = new Set();
  let contractsDir = DEFAULT_CONTRACTS_DIR;
  let lockFile = DEFAULT_LOCK_FILE;
  let hasContractsPath = false;
  let hasLockFilePath = false;
  const isSafeRelPathStr = (v) => (
    typeof v === 'string' && v.trim() !== '' && v === v.trim()
    && !v.includes('\\') && !v.includes('\0') && !v.startsWith('-')
    && !path.isAbsolute(v) && !path.win32.isAbsolute(v) && !/^[a-zA-Z]:/.test(v)
    && !v.split('/').some((seg) => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === '.git')
    && SAFE_PATH_RE.test(v)
  );
  if (hasPathsSec) {
    if (Object.hasOwn(pathsRaw, 'contracts')) {
      const v = pathsRaw.contracts;
      if (!isSafeRelPathStr(v)) {
        errors.push(`paths.contracts must be a safe repo-relative directory path (no traversal/slashes): ${JSON.stringify(v)}`);
      } else if (v.toLowerCase() === 'generated' || v.toLowerCase().startsWith('generated/')) {
        errors.push(`paths.contracts (${JSON.stringify(v)}) cannot overlap reserved generated/ directory`);
      } else {
        contractsDir = v;
        hasContractsPath = true;
        explicitPathKeys.add('contracts');
      }
    }
    if (Object.hasOwn(pathsRaw, 'lock_file')) {
      const v = pathsRaw.lock_file;
      if (!isSafeRelPathStr(v) || !LOCK_FILE_EXT_RE.test(v)) {
        errors.push(`paths.lock_file must be a safe repo-relative .lock/.json file path: ${JSON.stringify(v)}`);
      } else if (v.toLowerCase() === 'generated' || v.toLowerCase().startsWith('generated/')) {
        errors.push(`paths.lock_file (${JSON.stringify(v)}) cannot overlap reserved generated/ directory`);
      } else {
        lockFile = v;
        hasLockFilePath = true;
        explicitPathKeys.add('lock_file');
      }
    }
    const cLowInner = contractsDir.toLowerCase();
    const lLow = lockFile.toLowerCase();
    if (hasLockFilePath && (lLow === cLowInner || lLow.startsWith(`${cLowInner}/`) || cLowInner.startsWith(`${lLow}/`))) {
      errors.push(`paths.lock_file (${JSON.stringify(lockFile)}) cannot overlap contracts directory (${JSON.stringify(contractsDir)})`);
    }
    for (const [k, v] of Object.entries(pathsRaw)) {
      if (!PATH_KEYS_SET.has(k) || k === 'contracts' || k === 'lock_file') continue;
      if (!isSafeRelPathStr(v)) {
        errors.push(`paths.${k} must be a safe repo-relative directory path (no traversal/slashes): ${JSON.stringify(v)}`);
      } else if (v.toLowerCase() === cLowInner || v.toLowerCase().startsWith(`${cLowInner}/`) || cLowInner.startsWith(`${v.toLowerCase()}/`)) {
        errors.push(`paths.${k} (${JSON.stringify(v)}) cannot overlap contracts directory (${JSON.stringify(contractsDir)})`);
      } else if (v.toLowerCase() === 'generated' || v.toLowerCase().startsWith('generated/')) {
        errors.push(`paths.${k} (${JSON.stringify(v)}) cannot overlap reserved generated/ directory`);
      } else if (hasLockFilePath && (v.toLowerCase() === lLow || lLow.startsWith(`${v.toLowerCase()}/`))) {
        errors.push(`paths.${k} (${JSON.stringify(v)}) cannot overlap paths.lock_file (${JSON.stringify(lockFile)})`);
      } else {
        resolvedPaths[k] = v;
        explicitPathKeys.add(k);
      }
    }
    // Check default core/platform roots against custom contractsDir & lockFile too so formatSpinaToml round-trips cleanly.
    for (const [k, defDir] of Object.entries(resolvedPaths)) {
      if (explicitPathKeys.has(k)) continue;
      const dLow = defDir.toLowerCase();
      if (hasContractsPath && (dLow === cLowInner || dLow.startsWith(`${cLowInner}/`) || cLowInner.startsWith(`${dLow}/`))) {
        errors.push(`paths.contracts (${JSON.stringify(contractsDir)}) overlaps default paths.${k} (${JSON.stringify(defDir)}); set paths.${k} to a non-overlapping directory`);
      }
      if (hasLockFilePath && (dLow === lLow || lLow.startsWith(`${dLow}/`))) {
        errors.push(`paths.lock_file (${JSON.stringify(lockFile)}) overlaps default paths.${k} (${JSON.stringify(defDir)}); set paths.${k} or move lock_file`);
      }
    }
    // Reject lock_file inside any managed output directory (e.g. web/generated/i18n.generated.json or apple/Generated/spina.lock).
    if (hasLockFilePath) {
      const mDirs = managedOutputDirs({ paths: resolvedPaths });
      for (const md of mDirs) {
        if (lLow.startsWith(md.toLowerCase())) {
          errors.push(`paths.lock_file (${JSON.stringify(lockFile)}) cannot reside inside managed output directory (${md})`);
          break;
        }
      }
    }
    const entries = Object.entries(resolvedPaths);
    for (let i = 0; i < entries.length; i++) {
      for (let j = i + 1; j < entries.length; j++) {
        const [k1, p1] = entries[i];
        const [k2, p2] = entries[j];
        const l1 = p1.toLowerCase();
        const l2 = p2.toLowerCase();
        if (l1 === l2 || l2.startsWith(`${l1}/`) || l1.startsWith(`${l2}/`)) {
          errors.push(`paths.${k1} (${JSON.stringify(p1)}) overlaps paths.${k2} (${JSON.stringify(p2)})`);
        }
      }
    }
  }
  const cLow = contractsDir.toLowerCase();
  const escapedContractsDir = contractsDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const contractIncludeRe = new RegExp(`^${escapedContractsDir}/[a-zA-Z0-9._/-]+$`);
  const adaptiveContractRe = new RegExp(`^${escapedContractsDir}/[a-zA-Z0-9._/-]+\\.json$`);
  const defaultAdaptivePath = `${contractsDir}/adaptive.json`;

  const contractsInclude = [];
  if (Object.hasOwn(contracts, 'include')) {
    if (!Array.isArray(contracts.include)) {
      errors.push(`contracts.include must be an array of repo-relative paths under ${contractsDir}/`);
    } else {
      const seenInc = new Set();
      for (const inc of contracts.include) {
        const rawParts = typeof inc === 'string' ? inc.split('/').filter((s, idx, arr) => !(s === '' && idx === arr.length - 1)) : [];
        const hasBadSeg = rawParts.some((s) => s === '' || s === '.' || s === '..' || s.toLowerCase() === '.git');
        if (
          typeof inc !== 'string' || inc.trim() === '' || inc !== inc.trim()
          || inc.includes('\\') || inc.includes('\0') || hasBadSeg
          || path.isAbsolute(inc) || path.win32.isAbsolute(inc) || /^[a-zA-Z]:/.test(inc)
          || inc.startsWith('-') || !contractIncludeRe.test(inc)
        ) {
          errors.push(`Invalid contracts.include path: ${JSON.stringify(inc)} (expected safe path under ${contractsDir}/)`);
        } else if (!seenInc.has(inc)) {
          seenInc.add(inc);
          contractsInclude.push(inc);
        }
      }
    }
  }
  let forbidParallelTokenFiles = false;
  if (Object.hasOwn(contracts, 'forbid_parallel_token_files')) {
    if (typeof contracts.forbid_parallel_token_files !== 'boolean') {
      errors.push('contracts.forbid_parallel_token_files must be a boolean');
    } else {
      forbidParallelTokenFiles = contracts.forbid_parallel_token_files;
    }
  }

  let adaptiveEnabled = false;
  let adaptiveContract = defaultAdaptivePath;
  let compactHeightMax = DEFAULT_COMPACT_HEIGHT_MAX;
  let compactHeightExplicit = false;
  if (hasAdaptiveSec) {
    if (Object.hasOwn(adaptiveRaw, 'enabled')) {
      if (typeof adaptiveRaw.enabled !== 'boolean') errors.push('adaptive.enabled must be a boolean');
      else adaptiveEnabled = adaptiveRaw.enabled;
    } else {
      adaptiveEnabled = true;
    }
    if (Object.hasOwn(adaptiveRaw, 'contract')) {
      const ac = adaptiveRaw.contract;
      const rawParts = typeof ac === 'string' ? ac.split('/') : [];
      const hasRawTraversal = rawParts.includes('..') || rawParts.includes('.');
      const norm = typeof ac === 'string' ? path.posix.normalize(ac.replace(/\\/g, '/')) : '';
      if (typeof ac !== 'string' || ac.trim() === '' || ac.includes('\\') || hasRawTraversal || path.isAbsolute(ac) || path.win32.isAbsolute(ac) || /^[a-zA-Z]:/.test(ac) || ac.startsWith('-') || !adaptiveContractRe.test(norm)) {
        errors.push(`adaptive.contract must match ${adaptiveContractRe} with no traversal: ${JSON.stringify(ac)}`);
      } else {
        adaptiveContract = norm;
      }
    }
    if (Object.hasOwn(adaptiveRaw, 'compact_height_max')) {
      compactHeightExplicit = true;
      if (!Number.isInteger(adaptiveRaw.compact_height_max) || adaptiveRaw.compact_height_max < 240 || adaptiveRaw.compact_height_max > 720) {
        errors.push(`adaptive.compact_height_max must be an integer in [240, 720] (got ${JSON.stringify(adaptiveRaw.compact_height_max)})`);
      } else {
        compactHeightMax = adaptiveRaw.compact_height_max;
      }
    }
  }

  const viewports = {};
  if (hasViewportsSec) {
    for (const [plat, list] of Object.entries(viewportsRaw)) {
      if (!ALL_SURFACES.includes(plat)) continue;
      if (!platforms.includes(plat)) {
        errors.push(`viewports.${plat} targets platform "${plat}" which is not enabled in platforms`);
        continue;
      }
      if (!Array.isArray(list) || list.length === 0) {
        errors.push(`viewports.${plat} must be a non-empty array of viewport slugs`);
        continue;
      }
      const seen = new Set();
      let valid = true;
      for (const s of list) {
        if (typeof s !== 'string' || !VIEWPORT_SLUG_RE.test(s)) {
          errors.push(`Invalid viewport slug ${JSON.stringify(s)} in viewports.${plat}`);
          valid = false;
        } else if (seen.has(s)) {
          errors.push(`Duplicate viewport slug ${JSON.stringify(s)} in viewports.${plat}`);
          valid = false;
        }
        seen.add(s);
      }
      if (valid) viewports[plat] = [...list];
    }
  }

  const uiSurfaces = {};
  if (hasUiSurfacesSec) {
    for (const plat of ALL_SURFACES) {
      if (!Object.hasOwn(uiSurfacesRaw, plat)) continue;
      const list = uiSurfacesRaw[plat];
      if (!platforms.includes(plat)) {
        errors.push(`ui_surfaces.${plat} targets platform "${plat}" which is not enabled in platforms`);
        continue;
      }
      if (!Array.isArray(list) || list.length === 0) {
        errors.push(`ui_surfaces.${plat} must be a non-empty array of repo-relative globs`);
        continue;
      }
      let valid = true;
      for (const g of list) {
        const isBalancedGlob = (s) => {
          let braceDepth = 0;
          let inBracket = false;
          let clsChars = '';
          let sawNeg = false;
          for (let i = 0; i < s.length; i++) {
            const c = s[i];
            if (inBracket) {
              if (c === ']' && clsChars.length > 0) {
                for (let k = 0; k < clsChars.length; k++) {
                  if (k + 2 < clsChars.length && clsChars[k + 1] === '-') {
                    if (clsChars.charCodeAt(k) > clsChars.charCodeAt(k + 2)) return false;
                    k += 2;
                  }
                }
                inBracket = false;
                clsChars = '';
              } else if (clsChars.length === 0 && !sawNeg && (c === '!' || c === '^')) {
                sawNeg = true;
              } else {
                clsChars += c;
              }
              continue;
            }
            if (c === '[') { inBracket = true; clsChars = ''; sawNeg = false; }
            else if (c === ']') return false;
            else if (c === '{') braceDepth++;
            else if (c === '}') { if (braceDepth === 0) return false; braceDepth--; }
          }
          return !inBracket && braceDepth === 0;
        };
        if (
          typeof g !== 'string' || g.trim() === '' || g !== g.trim()
          || g.includes('\0') || g.includes('\\') || g.startsWith('/') || g.startsWith('-')
          || g.endsWith('/') || path.isAbsolute(g) || path.win32.isAbsolute(g)
          || /^[a-zA-Z]:/.test(g)
          || g.split('/').some((seg) => seg === '' || seg === '.' || seg === '..')
          || !isBalancedGlob(g)
        ) {
          errors.push(`Invalid glob ${JSON.stringify(g)} in ui_surfaces.${plat} (must be a safe repo-relative glob)`);
          valid = false;
        }
      }
      if (valid) uiSurfaces[plat] = [...list];
    }
  }

  const renderers = {};
  if (hasRenderersSec) {
    for (const plat of ALL_SURFACES) {
      if (!Object.hasOwn(renderersRaw, plat)) continue;
      const entry = renderersRaw[plat];
      if (!platforms.includes(plat)) {
        errors.push(`renderers.${plat} targets platform "${plat}" which is not enabled in platforms`);
        continue;
      }
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const norm = {};
      if (Object.hasOwn(entry, 'consumption_check')) {
        if (typeof entry.consumption_check !== 'string' || !ALLOWED_CONSUMPTION_POLICIES.includes(entry.consumption_check)) {
          errors.push(`Invalid renderers.${plat}.consumption_check: ${JSON.stringify(entry.consumption_check)} (allowed: ${ALLOWED_CONSUMPTION_POLICIES.join(', ')})`);
        } else {
          norm.consumption_check = entry.consumption_check;
        }
      }
      if (Object.hasOwn(entry, 'test_cmd')) {
        if (typeof entry.test_cmd !== 'string' || entry.test_cmd.trim() === '' || entry.test_cmd.includes('\0')) {
          errors.push(`renderers.${plat}.test_cmd must be a non-empty string with no NUL bytes`);
        } else {
          norm.test_cmd = entry.test_cmd.trim();
        }
      }
      if (Object.hasOwn(entry, 'i18n_helpers')) {
        if (!Array.isArray(entry.i18n_helpers) || entry.i18n_helpers.length === 0) {
          errors.push(`renderers.${plat}.i18n_helpers must be a non-empty array of dotted identifier strings`);
        } else {
          const helpers = [];
          let validHelpers = true;
          for (const h of entry.i18n_helpers) {
            if (typeof h !== 'string' || !I18N_HELPER_RE.test(h)) {
              errors.push(`Invalid renderers.${plat}.i18n_helpers entry ${JSON.stringify(h)}: must be a non-empty dotted identifier`);
              validHelpers = false;
            } else if (!helpers.includes(h)) {
              helpers.push(h);
            }
          }
          if (validHelpers && helpers.length > 0) norm.i18n_helpers = helpers;
        }
      }
      if (Object.hasOwn(entry, 'min_token_keys')) {
        if (typeof entry.min_token_keys !== 'number' || !Number.isInteger(entry.min_token_keys) || entry.min_token_keys < 0) {
          errors.push(`renderers.${plat}.min_token_keys must be a non-negative integer`);
        } else if (entry.min_token_keys > 0) {
          norm.min_token_keys = entry.min_token_keys;
        }
      }
      if (Object.keys(norm).length > 0) renderers[plat] = norm;
    }
  }

  const evidence = {};
  if (hasEvidenceSec && Object.hasOwn(evidenceRaw, 'strict')) {
    if (typeof evidenceRaw.strict !== 'boolean') {
      errors.push('evidence.strict must be a boolean');
    } else {
      evidence.strict = evidenceRaw.strict;
    }
  }

  const evidenceTargets = {};
  if (hasEvidenceTargetsSec) {
    for (const [tid, entry] of Object.entries(evidenceTargetsRaw)) {
      if (!TARGET_ID_RE.test(tid) || !entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const prefix = `evidence_targets.${tid}`;
      let okEntry = true;
      const cmd = entry.command;
      if (typeof cmd !== 'string' || cmd.trim() === '' || cmd.includes('\0')) {
        errors.push(`${prefix}.command must be a non-empty string with no NUL bytes`);
        okEntry = false;
      } else if (!/\s/.test(cmd.trim()) && DOC_ONLY_CMD_RE.test(cmd.trim())) {
        errors.push(`${prefix}.command cannot be a bare documentation file (${JSON.stringify(cmd)})`);
        okEntry = false;
      }
      if (!ALL_SURFACES.includes(entry.platform)) {
        errors.push(`${prefix}.platform must be one of: ${ALL_SURFACES.join(', ')}`);
        okEntry = false;
      } else if (!platforms.includes(entry.platform)) {
        errors.push(`${prefix}.platform targets "${entry.platform}" which is not enabled in platforms`);
        okEntry = false;
      }
      if (!ALLOWED_EVIDENCE_SCOPES.has(entry.scope)) {
        errors.push(`${prefix}.scope must be "fixture" or "native" (got ${JSON.stringify(entry.scope)})`);
        okEntry = false;
      }
      const variant = Object.hasOwn(entry, 'variant') ? entry.variant : 'default';
      if (typeof variant !== 'string' || !VIEWPORT_SLUG_RE.test(variant)) {
        errors.push(`${prefix}.variant must match ${VIEWPORT_SLUG_RE} (got ${JSON.stringify(variant)})`);
        okEntry = false;
      }
      let osList = null;
      if (Object.hasOwn(entry, 'os')) {
        if (!Array.isArray(entry.os) || entry.os.length === 0 || !entry.os.every((o) => ALLOWED_TARGET_OS.has(o))) {
          errors.push(`${prefix}.os must be a non-empty array of: darwin, linux, win32`);
          okEntry = false;
        } else {
          osList = [...new Set(entry.os)];
        }
      }
      const artifacts = [];
      if (Object.hasOwn(entry, 'artifacts')) {
        if (!Array.isArray(entry.artifacts)) {
          errors.push(`${prefix}.artifacts must be an array of repo-relative file paths`);
          okEntry = false;
        } else {
          for (const a of entry.artifacts) {
            if (typeof a !== 'string' || a.trim() === '' || a !== a.trim() || a.includes('\\') || a.startsWith('-') || path.isAbsolute(a) || path.win32.isAbsolute(a) || /^[a-zA-Z]:/.test(a) || a.split('/').some((seg) => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === '.git') || !SAFE_PATH_RE.test(a)) {
              errors.push(`${prefix}.artifacts entry must be a safe repo-relative path: ${JSON.stringify(a)}`);
              okEntry = false;
            } else if (a.toLowerCase() === cLow || a.toLowerCase().startsWith(`${cLow}/`)) {
              errors.push(`${prefix}.artifacts entry cannot reside inside ${contractsDir}/: ${JSON.stringify(a)}`);
              okEntry = false;
            } else {
              artifacts.push(a);
            }
          }
        }
      }
      const toolProbes = [];
      if (Object.hasOwn(entry, 'tool_probes')) {
        if (!Array.isArray(entry.tool_probes) || !entry.tool_probes.every((t) => typeof t === 'string' && TOOL_PROBE_RE.test(t))) {
          errors.push(`${prefix}.tool_probes must be an array of safe executable names`);
          okEntry = false;
        } else {
          toolProbes.push(...new Set(entry.tool_probes));
        }
      }
      const requireAbi = Object.hasOwn(entry, 'require_abi') ? entry.require_abi : false;
      if (typeof requireAbi !== 'boolean') {
        errors.push(`${prefix}.require_abi must be a boolean`);
        okEntry = false;
      } else if (requireAbi && (archetypeStr !== 'inproc' || (core.bridge ?? 'cabi-bytes') !== 'cabi-bytes')) {
        errors.push(`${prefix}.require_abi = true requires archetype = "inproc" with bridge = "cabi-bytes"`);
        okEntry = false;
      }
      const resultMode = Object.hasOwn(entry, 'result_mode') ? entry.result_mode : 'exit';
      if (!ALLOWED_RESULT_MODES.has(resultMode)) {
        errors.push(`${prefix}.result_mode must be "exit" or "json" (got ${JSON.stringify(resultMode)})`);
        okEntry = false;
      }
      const timeoutSec = Object.hasOwn(entry, 'timeout_sec') ? entry.timeout_sec : 300;
      if (!Number.isInteger(timeoutSec) || timeoutSec < 1 || timeoutSec > 3600) {
        errors.push(`${prefix}.timeout_sec must be an integer in [1, 3600]`);
        okEntry = false;
      }
      if (okEntry) {
        evidenceTargets[tid] = {
          command: cmd.trim(),
          platform: entry.platform,
          variant,
          scope: entry.scope,
          ...(osList ? { os: osList } : {}),
          artifacts: [...new Set(artifacts)],
          tool_probes: toolProbes,
          require_abi: requireAbi,
          result_mode: resultMode,
          timeout_sec: timeoutSec,
        };
      }
    }
  }

  if (core.audio_rt !== undefined && typeof core.audio_rt !== 'boolean') {
    errors.push('core.audio_rt must be a boolean');
  }

  const isSafeRepoRelPath = (v) => (
    typeof v === 'string' && v.trim() !== '' && v === v.trim()
    && !v.includes('\\') && !v.includes('\0') && !v.startsWith('-')
    && !path.isAbsolute(v) && !path.win32.isAbsolute(v) && !/^[a-zA-Z]:/.test(v)
    && !v.split('/').some((seg) => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === '.git')
    && SAFE_PATH_RE.test(v)
  );
  const validateSafePathList = (arr, label) => {
    if (!Array.isArray(arr)) {
      errors.push(`${label} must be an array of safe repo-relative paths`);
      return [];
    }
    const out = [];
    for (const item of arr) {
      if (!isSafeRepoRelPath(item)) {
        errors.push(`${label} entry must be a safe repo-relative path: ${JSON.stringify(item)}`);
      } else {
        out.push(item);
      }
    }
    return [...new Set(out)];
  };

  const { resolvedModality, resolvedOwnership, resolvedJournal, resolvedProofs, resolvedAbi, resolvedRuntimeFloors, resolvedFaber, resolvedPr, resolvedUiSpec, resolvedSla, resolvedGovernance, ratchetMode, shapeCode, hasMacosTcc, archCode, expandedBridgeIdx, expandedMacosTcc } = validateExtendedConfigSections({ macosTccLinkedNonMacos, abiRaw, archetype, archetypeStr, cLow, contracts, contractsDir, core, errors, faberRaw, governanceRaw, guards, hasAbiSec, hasContractsPath, hasFaberSec, hasGovernanceSec, hasJournalSec, hasLockFilePath, hasModalitySec, hasOwnershipSec, hasPrSec, hasProofsSec, hasRuntimeFloorsSec, hasSlaSec, hasUiSpecSec, isSafeRepoRelPath, journalRaw, lockFile, modalityRaw, ownershipRaw, platforms, prRaw, proofsRaw, raw, resolvedPaths, runtimeFloorsRaw, slaRaw, uiSpecRaw, unknownKeys, validateSafePathList });

  const expanded = {
    schema_version: SPINA_SCHEMA_VERSION,
    ...(spinaVersionPin ? { spina_version: spinaVersionPin } : {}),
    app_name: typeof appName === 'string' ? appName : '',
    archetype: archetypeStr,
    platforms: ALL_SURFACES.filter((p) => platforms.includes(p)),
    core: {
      bridge: expandedBridgeIdx === 2 ? null : ALLOWED_BRIDGES[expandedBridgeIdx],
      audio_rt: archetype === 0 ? core.audio_rt === true : false,
      transport: archetype === 1 ? (core.transport ?? 'loopback-http') : null,
      macos_unified_tcc: archetype === 1 ? expandedMacosTcc : false,
      timeline_diff: core.timeline_diff ?? 'none',
    },
    contracts: {
      tokens: contracts.tokens ?? 'dtcg',
      i18n: contracts.i18n ?? 'json',
      schema: contracts.schema ?? 'json-lossless',
      include: contractsInclude,
      forbid_parallel_token_files: forbidParallelTokenFiles,
    },
    guards: {
      ratchet_file: typeof guards.ratchet_file === 'string' && guards.ratchet_file.trim() !== '' ? guards.ratchet_file : null,
      ratchet_mode: ratchetMode,
      leak_patterns_ref: typeof guards.leak_patterns_ref === 'string' && guards.leak_patterns_ref.trim() !== ''
        ? guards.leak_patterns_ref
        : DEFAULT_LEAK_PATTERNS_REF,
    },
    adaptive: {
      enabled: adaptiveEnabled,
      contract: adaptiveContract,
      compact_height_max: compactHeightMax,
    },
    viewports,
    ui_surfaces: uiSurfaces,
    renderers,
    evidence,
    evidence_targets: evidenceTargets,
    modality: resolvedModality,
    ownership: resolvedOwnership,
    journal: resolvedJournal,
    proofs: resolvedProofs,
    abi: resolvedAbi,
    runtime_floors: resolvedRuntimeFloors,
    faber: resolvedFaber,
    pr: resolvedPr,
    ui_spec: resolvedUiSpec,
    sla: resolvedSla,
    governance: resolvedGovernance,
    paths: resolvedPaths,
    targets: resolvedTargets,
    i18n: resolvedI18n,
  };

  const rawCode = archCode || shapeCode;
  const errorCode = errors.length > 0 && rawCode === ERROR_CODES.OK ? ERROR_CODES.ERR_VALIDATION : rawCode;
  Object.defineProperty(expanded, '_explicitTcc', { value: hasMacosTcc === 1 });
  Object.defineProperty(expanded, '_hasAdaptiveSec', { value: hasAdaptiveSec });
  Object.defineProperty(expanded, '_hasEvidenceSec', { value: hasEvidenceSec });
  Object.defineProperty(expanded, '_hasModalitySec', { value: hasModalitySec });
  Object.defineProperty(expanded, '_hasOwnershipSec', { value: hasOwnershipSec });
  Object.defineProperty(expanded, '_hasJournalSec', { value: hasJournalSec });
  Object.defineProperty(expanded, '_hasProofsSec', { value: hasProofsSec });
  Object.defineProperty(expanded, '_hasAbiSec', { value: hasAbiSec });
  Object.defineProperty(expanded, '_hasRuntimeFloorsSec', { value: hasRuntimeFloorsSec });
  Object.defineProperty(expanded, '_hasFaberSec', { value: hasFaberSec });
  Object.defineProperty(expanded, '_hasPrSec', { value: hasPrSec });
  Object.defineProperty(expanded, '_hasUiSpecSec', { value: hasUiSpecSec });
  Object.defineProperty(expanded, '_hasSlaSec', { value: hasSlaSec });
  Object.defineProperty(expanded, '_hasGovernanceSec', { value: hasGovernanceSec });
  Object.defineProperty(expanded, '_hasPathsSec', { value: hasPathsSec });
  Object.defineProperty(expanded, '_hasTargetsSec', { value: hasTargetsSec });
  Object.defineProperty(expanded, '_hasI18nSec', { value: hasI18nSec });
  Object.defineProperty(expanded, '_hasUntranslatedAllowlist', { value: hasUntranslatedAllowlist });
  Object.defineProperty(expanded, '_configPath', { value: DEFAULT_CONFIG_REL, configurable: true });
  Object.defineProperty(expanded, '_contractsDir', { value: contractsDir, configurable: true });
  Object.defineProperty(expanded, '_lockFile', { value: lockFile, configurable: true });
  Object.defineProperty(expanded, '_hasContractsPath', { value: hasContractsPath, configurable: true });
  Object.defineProperty(expanded, '_hasLockFilePath', { value: hasLockFilePath, configurable: true });
  Object.defineProperty(expanded, '_explicitPathKeys', { value: [...explicitPathKeys], configurable: true });
  Object.defineProperty(expanded.adaptive, 'compact_height_max_explicit', { value: compactHeightExplicit });
  return { ok: errors.length === 0, errors, errorCode, config: expanded };
}

const CONFIG_FLAG_KEYS = Object.freeze([
  '_explicitTcc',
  '_hasAdaptiveSec',
  '_hasEvidenceSec',
  '_hasModalitySec',
  '_hasOwnershipSec',
  '_hasJournalSec',
  '_hasProofsSec',
  '_hasAbiSec',
  '_hasRuntimeFloorsSec',
  '_hasFaberSec',
  '_hasPrSec',
  '_hasUiSpecSec',
  '_hasSlaSec',
  '_hasGovernanceSec',
  '_hasPathsSec',
  '_hasTargetsSec',
  '_hasI18nSec',
  '_hasUntranslatedAllowlist',
  '_hasContractsPath',
  '_hasLockFilePath',
]);

/** Copy non-enumerable section-presence flags onto a cloned/updated config object. */
export function copyConfigFlags(src, dest, overrides = {}) {
  for (const key of CONFIG_FLAG_KEYS) {
    const val = Object.hasOwn(overrides, key) ? overrides[key] : Boolean(src?.[key]);
    Object.defineProperty(dest, key, { value: Boolean(val), configurable: true });
  }
  for (const [key, def] of [['_configPath', DEFAULT_CONFIG_REL], ['_contractsDir', DEFAULT_CONTRACTS_DIR], ['_lockFile', DEFAULT_LOCK_FILE]]) {
    const val = Object.hasOwn(overrides, key) ? overrides[key] : (src?.[key] ?? def);
    Object.defineProperty(dest, key, { value: val, configurable: true });
  }
  const epk = Object.hasOwn(overrides, '_explicitPathKeys') ? overrides._explicitPathKeys : (Array.isArray(src?._explicitPathKeys) ? [...src._explicitPathKeys] : []);
  Object.defineProperty(dest, '_explicitPathKeys', { value: epk, configurable: true });
  return dest;
}

/** True when a config opts into any Spina 0.6.x UI/UX bookkeeping or TUI feature. */
export function hasPhase0OptIn(config) {
  if (!config) return false;
  return config.contracts?.tokens === 'dtcg-extended'
    || Boolean(config.platforms?.includes('tui'))
    || Boolean(config._hasModalitySec)
    || Boolean(config._hasOwnershipSec)
    || Boolean(config._hasJournalSec)
    || Boolean(config._hasProofsSec)
    || Boolean(config._hasUiSpecSec)
    || Boolean(config._hasSlaSec)
    || Boolean(config._hasGovernanceSec);
}

/**
 * Resolve Spina config path with deterministic precedence:
 *   1. Explicit `--config <path>` (resolved relative to repoRoot; never falls back)
 *   2. Root `spina.toml` (0.5.x/0.6.x priority)
 *   3. `.spina/spina.toml` auto-discovery (non-root private workspace layout)
 */
export function resolveConfigPath(repoRoot, explicitConfigPath = null) {
  const rootResolved = path.resolve(repoRoot);
  if (explicitConfigPath !== null && explicitConfigPath !== undefined) {
    if (typeof explicitConfigPath !== 'string' || explicitConfigPath.trim() === '' || explicitConfigPath.includes('\0') || explicitConfigPath.startsWith('-')) {
      return { ok: false, found: false, abs: null, rel: null, error: `Invalid --config path: ${JSON.stringify(explicitConfigPath)}` };
    }
    const abs = path.isAbsolute(explicitConfigPath)
      ? path.resolve(explicitConfigPath)
      : path.resolve(rootResolved, explicitConfigPath);
    try {
      assertNoSymlinkEscape(rootResolved, abs);
    } catch (err) {
      return { ok: false, found: false, abs, rel: null, error: err.message };
    }
    const rel = path.relative(rootResolved, abs).split(path.sep).join('/');
    if (!rel || rel === '..' || rel.startsWith('../') || path.isAbsolute(rel)) {
      return { ok: false, found: false, abs, rel: null, error: `Config path escapes repository root: ${explicitConfigPath}` };
    }
    let found = false;
    try {
      fs.lstatSync(abs);
      found = true;
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        return { ok: false, found: false, abs, rel, error: `Failed to stat ${rel}: ${err.message}` };
      }
    }
    return { ok: true, found, abs, rel, explicit: true };
  }
  for (const rel of [DEFAULT_CONFIG_REL, DOT_SPINA_CONFIG_REL]) {
    const abs = path.join(rootResolved, rel);
    try {
      fs.lstatSync(abs);
      assertNoSymlinkEscape(rootResolved, abs);
      return { ok: true, found: true, abs, rel, explicit: false };
    } catch (err) {
      if (err && err.code === 'ENOENT') continue;
      return { ok: false, found: false, abs, rel, error: err.message };
    }
  }
  return { ok: true, found: false, abs: path.join(rootResolved, DEFAULT_CONFIG_REL), rel: DEFAULT_CONFIG_REL, explicit: false };
}

export function loadSpinaConfig(repoRoot, options = {}) {
  const resolved = resolveConfigPath(repoRoot, options.configPath ?? null);
  if (!resolved.ok) {
    return { ok: false, errors: [`Failed to resolve spina config: ${resolved.error}`], errorCode: ERROR_CODES.ERR_UNKNOWN_KEY, config: null };
  }
  if (!resolved.found) {
    const msg = resolved.explicit
      ? `Missing spina config at ${resolved.abs}`
      : `Missing spina.toml (checked ${DEFAULT_CONFIG_REL} and ${DOT_SPINA_CONFIG_REL}) under ${path.resolve(repoRoot)}`;
    return { ok: false, errors: [msg], errorCode: ERROR_CODES.ERR_UNKNOWN_KEY, config: null };
  }
  const tomlPath = resolved.abs;
  const tomlRel = resolved.rel;
  let rawText;
  let fd = null;
  try {
    assertNoSymlinkEscape(repoRoot, tomlPath);
    fd = fs.openSync(tomlPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
    if (!fs.fstatSync(fd).isFile()) throw new Error(`${tomlRel} must be a regular file`);
    rawText = fs.readFileSync(fd, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { ok: false, errors: [`Missing spina config at ${tomlPath}`], errorCode: ERROR_CODES.ERR_UNKNOWN_KEY, config: null };
    }
    return { ok: false, errors: [`Failed to read ${tomlRel}: ${err.message}`], errorCode: ERROR_CODES.ERR_UNKNOWN_KEY, config: null };
  } finally {
    if (fd !== null) try { fs.closeSync(fd); } catch {}
  }
  let parsed;
  try {
    parsed = parseToml(rawText);
  } catch (err) {
    return { ok: false, errors: [`Failed to parse ${tomlRel}: ${err.message}`], errorCode: ERROR_CODES.ERR_UNKNOWN_KEY, config: null };
  }
  const res = validateAndExpandConfig(parsed, options);
  if (res.ok) {
    Object.defineProperty(res.config, '_configPath', { value: tomlRel, configurable: true });
    if (res.config._hasPathsSec) {
      for (const [k, rel] of Object.entries(res.config.paths)) {
        try {
          assertNoSymlinkEscape(repoRoot, path.join(repoRoot, rel));
        } catch (err) {
          return { ok: false, errors: [`paths.${k}: ${err.message}`], errorCode: ERROR_CODES.ERR_VALIDATION, config: null };
        }
      }
    }
  }
  return res;
}
