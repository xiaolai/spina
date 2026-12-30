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

const TOP_LEVEL_KEYS = new Set([
  'schema_version',
  'spina_version',
  'app_name',
  'archetype',
  'platforms',
  'modality',
  'core',
  'contracts',
  'i18n',
  'guards',
  'adaptive',
  'viewports',
  'ui_surfaces',
  'renderers',
  'evidence',
  'evidence_targets',
  'ownership',
  'journal',
  'proofs',
  'abi',
  'runtime_floors',
  'pr',
  'ui_spec',
  'sla',
  'governance',
  'paths',
  'targets',
]);

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/;

const CORE_KEYS = new Set([
  'bridge',
  'audio_rt',
  'transport',
  'macos_unified_tcc',
  'timeline_diff',
]);

const CONTRACT_KEYS = new Set(['tokens', 'i18n', 'schema', 'include']);
const GUARD_KEYS = new Set(['ratchet_file', 'ratchet_mode', 'leak_patterns_ref']);
const ADAPTIVE_KEYS = new Set(['enabled', 'contract', 'compact_height_max']);
const RENDERER_KEYS = new Set(['consumption_check', 'test_cmd', 'i18n_helpers']);
const TARGET_KEYS = new Set(['linux']);
const I18N_KEYS = new Set(['go_embed', 'placeholder_style', 'win_helper', 'untranslated_allowlist', 'bundle_check']);
const EVIDENCE_KEYS = new Set(['strict']);
const EVIDENCE_TARGET_KEYS = new Set([
  'command',
  'platform',
  'variant',
  'scope',
  'os',
  'artifacts',
  'tool_probes',
  'require_abi',
  'result_mode',
  'timeout_sec',
]);
const OWNERSHIP_KEYS = new Set([
  'enabled',
  'surface_roots',
  'shared_ui_roots',
  'capabilities_dir',
  'routes_file',
  'infra_file',
  'fanout_cap',
]);
const JOURNAL_KEYS = new Set([
  'enabled',
  'dir',
  'cache_dir',
  'strict',
]);
const PROOFS_KEYS = new Set([
  'enabled',
  'dir',
  'max_shard_bytes',
  'max_file_bytes',
  'receipts_file',
]);
const ABI_KEYS = new Set([
  'index_file',
  'platform_modes',
]);
const RUNTIME_FLOORS_KEYS = new Set([
  'enabled',
  'contract',
]);
const PR_KEYS = new Set([
  'allow_unprovisioned',
]);
const UI_SPEC_KEYS = new Set([
  'dir',
  'compilers',
]);
const UI_SPEC_COMPILER_KEYS = new Set([
  'entry',
  'command',
  'inputs',
  'outputs',
]);
const SLA_KEYS = new Set([
  'p0_days',
  'p0_warn_days',
  'p0_max_open',
  'p1_days',
  'p1_warn_days',
  'p1_max_open',
  'p2_days',
  'p2_warn_days',
  'p2_max_open',
]);
const GOVERNANCE_KEYS = new Set([
  'max_permanent_variances',
  'allow_commit_trailers',
]);
const ALLOWED_EVIDENCE_SCOPES = new Set(['fixture', 'native']);
const ALLOWED_TARGET_OS = new Set(['darwin', 'linux', 'win32']);
const ALLOWED_RESULT_MODES = new Set(['exit', 'json']);
const TARGET_ID_RE = /^[a-z0-9][a-z0-9_-]{1,63}$/;
export const I18N_HELPER_RE = /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$/;
const TOOL_PROBE_RE = /^[a-zA-Z0-9._+-]{1,32}$/;
const DOC_ONLY_CMD_RE = /\.(?:md|markdown|rst|txt)$/i;
const PATH_KEYS_SET = new Set([...PATH_KEYS, ...EXTRA_PATH_KEYS]);
const SAFE_PATH_RE = /^[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)*$/;
const VIEWPORT_SLUG_RE = /^[a-z][a-z0-9_-]*$/;
const LOCK_FILE_EXT_RE = /\.(?:lock|json)$/i;

/**
 * Pure model functions replayed 1:1 against frozen Rattle/AnTT vectors.
 */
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

function collectUnknownKeys(raw) {
  const unknown = [];
  for (const k of Object.keys(raw)) {
    if (!TOP_LEVEL_KEYS.has(k)) unknown.push(k);
  }
  for (const [sec, allowed] of [
    ['core', CORE_KEYS],
    ['contracts', CONTRACT_KEYS],
    ['i18n', I18N_KEYS],
    ['guards', GUARD_KEYS],
    ['adaptive', ADAPTIVE_KEYS],
    ['evidence', EVIDENCE_KEYS],
    ['ownership', OWNERSHIP_KEYS],
    ['journal', JOURNAL_KEYS],
    ['proofs', PROOFS_KEYS],
    ['abi', ABI_KEYS],
    ['runtime_floors', RUNTIME_FLOORS_KEYS],
    ['pr', PR_KEYS],
    ['ui_spec', UI_SPEC_KEYS],
    ['sla', SLA_KEYS],
    ['governance', GOVERNANCE_KEYS],
    ['paths', PATH_KEYS_SET],
    ['targets', TARGET_KEYS],
  ]) {
    if (Object.hasOwn(raw, sec)) {
      const obj = raw[sec];
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        unknown.push(`${sec} (must be table)`);
      } else {
        for (const k of Object.keys(obj)) {
          if (!allowed.has(k)) unknown.push(`${sec}.${k}`);
        }
      }
    }
  }
  if (Object.hasOwn(raw, 'ui_spec') && raw.ui_spec && typeof raw.ui_spec === 'object' && !Array.isArray(raw.ui_spec) && Object.hasOwn(raw.ui_spec, 'compilers')) {
    const comps = raw.ui_spec.compilers;
    if (!comps || typeof comps !== 'object' || Array.isArray(comps)) {
      unknown.push('ui_spec.compilers (must be table)');
    } else {
      for (const cid of Object.keys(comps)) {
        if (!TARGET_ID_RE.test(cid)) {
          unknown.push(`ui_spec.compilers.${cid} (invalid compiler id)`);
          continue;
        }
        const entry = comps[cid];
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
          unknown.push(`ui_spec.compilers.${cid} (must be table)`);
          continue;
        }
        for (const k of Object.keys(entry)) {
          if (!UI_SPEC_COMPILER_KEYS.has(k)) unknown.push(`ui_spec.compilers.${cid}.${k}`);
        }
      }
    }
  }
  if (Object.hasOwn(raw, 'abi') && raw.abi && typeof raw.abi === 'object' && !Array.isArray(raw.abi) && Object.hasOwn(raw.abi, 'platform_modes')) {
    const pm = raw.abi.platform_modes;
    if (!pm || typeof pm !== 'object' || Array.isArray(pm)) {
      unknown.push('abi.platform_modes (must be table)');
    } else {
      for (const k of Object.keys(pm)) {
        if (!ALL_SURFACES.includes(k)) unknown.push(`abi.platform_modes.${k}`);
      }
    }
  }
  if (Object.hasOwn(raw, 'modality')) {
    const md = raw.modality;
    if (!md || typeof md !== 'object' || Array.isArray(md)) {
      unknown.push('modality (must be table)');
    } else {
      for (const k of Object.keys(md)) {
        if (!ALL_SURFACES.includes(k)) unknown.push(`modality.${k}`);
      }
    }
  }
  if (Object.hasOwn(raw, 'viewports')) {
    const vp = raw.viewports;
    if (!vp || typeof vp !== 'object' || Array.isArray(vp)) {
      unknown.push('viewports (must be table)');
    } else {
      for (const k of Object.keys(vp)) {
        if (!ALL_SURFACES.includes(k)) unknown.push(`viewports.${k}`);
      }
    }
  }
  if (Object.hasOwn(raw, 'ui_surfaces')) {
    const us = raw.ui_surfaces;
    if (!us || typeof us !== 'object' || Array.isArray(us)) {
      unknown.push('ui_surfaces (must be table)');
    } else {
      for (const k of Object.keys(us)) {
        if (!ALL_SURFACES.includes(k)) unknown.push(`ui_surfaces.${k}`);
      }
    }
  }
  if (Object.hasOwn(raw, 'renderers')) {
    const rn = raw.renderers;
    if (!rn || typeof rn !== 'object' || Array.isArray(rn)) {
      unknown.push('renderers (must be table)');
    } else {
      for (const plat of Object.keys(rn)) {
        if (!ALL_SURFACES.includes(plat)) {
          unknown.push(`renderers.${plat}`);
          continue;
        }
        const entry = rn[plat];
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
          unknown.push(`renderers.${plat} (must be table)`);
          continue;
        }
        for (const k of Object.keys(entry)) {
          if (!RENDERER_KEYS.has(k)) unknown.push(`renderers.${plat}.${k}`);
        }
      }
    }
  }
  if (Object.hasOwn(raw, 'evidence_targets')) {
    const et = raw.evidence_targets;
    if (!et || typeof et !== 'object' || Array.isArray(et)) {
      unknown.push('evidence_targets (must be table)');
    } else {
      for (const tid of Object.keys(et)) {
        if (!TARGET_ID_RE.test(tid)) {
          unknown.push(`evidence_targets.${tid} (invalid target id)`);
          continue;
        }
        const entry = et[tid];
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
          unknown.push(`evidence_targets.${tid} (must be table)`);
          continue;
        }
        for (const k of Object.keys(entry)) {
          if (!EVIDENCE_TARGET_KEYS.has(k)) unknown.push(`evidence_targets.${tid}.${k}`);
        }
      }
    }
  }
  return unknown;
}

function enumIdx(val, allowed) {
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
