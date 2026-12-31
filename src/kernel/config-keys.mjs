/**
 * Closed schema key sets and unknown-key collector for `spina.toml`.
 */

import { ALL_SURFACES, EXTRA_PATH_KEYS, PATH_KEYS } from './constants.mjs';

export const TOP_LEVEL_KEYS = new Set([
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
  'faber',
  'pr',
  'ui_spec',
  'sla',
  'governance',
  'paths',
  'targets',
]);

export const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/;

export const CORE_KEYS = new Set([
  'bridge',
  'audio_rt',
  'transport',
  'macos_unified_tcc',
  'timeline_diff',
]);

export const CONTRACT_KEYS = new Set(['tokens', 'i18n', 'schema', 'include', 'forbid_parallel_token_files']);
export const GUARD_KEYS = new Set(['ratchet_file', 'ratchet_mode', 'leak_patterns_ref']);
export const ADAPTIVE_KEYS = new Set(['enabled', 'contract', 'compact_height_max']);
export const RENDERER_KEYS = new Set(['consumption_check', 'test_cmd', 'i18n_helpers', 'min_token_keys']);
export const TARGET_KEYS = new Set(['linux']);
export const I18N_KEYS = new Set(['go_embed', 'placeholder_style', 'win_helper', 'untranslated_allowlist', 'bundle_check']);
export const EVIDENCE_KEYS = new Set(['strict']);
export const EVIDENCE_TARGET_KEYS = new Set([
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
export const OWNERSHIP_KEYS = new Set([
  'enabled',
  'surface_roots',
  'shared_ui_roots',
  'capabilities_dir',
  'routes_file',
  'infra_file',
  'fanout_cap',
]);
export const JOURNAL_KEYS = new Set([
  'enabled',
  'dir',
  'cache_dir',
  'strict',
]);
export const PROOFS_KEYS = new Set([
  'enabled',
  'dir',
  'max_shard_bytes',
  'max_file_bytes',
  'receipts_file',
]);
export const ABI_KEYS = new Set([
  'index_file',
  'platform_modes',
  'platform_features',
]);
export const RUNTIME_FLOORS_KEYS = new Set([
  'enabled',
  'contract',
]);
export const FABER_KEYS = new Set([
  'enabled',
  'audit_cmd',
  'max_suppressions',
  'require_full',
]);
export const PR_KEYS = new Set([
  'allow_unprovisioned',
]);
export const UI_SPEC_KEYS = new Set([
  'dir',
  'compilers',
]);
export const UI_SPEC_COMPILER_KEYS = new Set([
  'entry',
  'command',
  'inputs',
  'outputs',
]);
export const SLA_KEYS = new Set([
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
export const GOVERNANCE_KEYS = new Set([
  'max_permanent_variances',
  'allow_commit_trailers',
]);
export const ALLOWED_EVIDENCE_SCOPES = new Set(['fixture', 'native']);
export const ALLOWED_TARGET_OS = new Set(['darwin', 'linux', 'win32']);
export const ALLOWED_RESULT_MODES = new Set(['exit', 'json']);
export const TARGET_ID_RE = /^[a-z0-9][a-z0-9_-]{1,63}$/;
export const I18N_HELPER_RE = /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$/;
export const CARGO_FEATURE_RE = /^(?:dep:)?[A-Za-z0-9_][A-Za-z0-9_.+-]*(?:\??\/[A-Za-z0-9_][A-Za-z0-9_.+-]*)?$/;
export const isForbiddenWasmHostFeature = (f) => (
  f === 'host' || f === 'dep:host' || f.startsWith('host/') || f.startsWith('host?/') || f.endsWith('/host')
);
export const TOOL_PROBE_RE = /^[a-zA-Z0-9._+-]{1,32}$/;
export const DOC_ONLY_CMD_RE = /\.(?:md|markdown|rst|txt)$/i;
export const PATH_KEYS_SET = new Set([...PATH_KEYS, ...EXTRA_PATH_KEYS]);
export const SAFE_PATH_RE = /^[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)*$/;
export const VIEWPORT_SLUG_RE = /^[a-z][a-z0-9_-]*$/;
export const LOCK_FILE_EXT_RE = /\.(?:lock|json)$/i;

/**
 * Pure model functions replayed 1:1 against frozen Rattle/AnTT vectors.
 */

export function collectUnknownKeys(raw) {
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
    ['faber', FABER_KEYS],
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
  if (Object.hasOwn(raw, 'abi') && raw.abi && typeof raw.abi === 'object' && !Array.isArray(raw.abi) && Object.hasOwn(raw.abi, 'platform_features')) {
    const pf = raw.abi.platform_features;
    if (!pf || typeof pf !== 'object' || Array.isArray(pf)) {
      unknown.push('abi.platform_features (must be table)');
    } else {
      for (const k of Object.keys(pf)) {
        if (!ALL_SURFACES.includes(k)) unknown.push(`abi.platform_features.${k}`);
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

