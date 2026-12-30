/**
 * Opt-in UI/UX Bookkeeping Schema & Structural Variance Validator (RFC §3.2, §3.3, §4.4, §5.3).
 * Pure, deterministic validation — zero runtime deps, zero regex semantic AST parsing.
 */

import {
  ALL_PLATFORMS,
  DEFAULT_MAX_PERMANENT_VARIANCES,
  DEFAULT_PLATFORM_MODALITY,
  JOURNAL_EVENT_KINDS,
  MAX_TEMP_VARIANCE_REVIEW_DAYS,
  OS_BOUNDARY_ENUM,
  TUI_EXEMPT_TOKEN_GROUPS,
  UI_TAXONOMY_CATEGORIES,
} from '../kernel/constants.mjs';
import { isPlainObject, isStrictIsoDate } from '../kernel/utils.mjs';

const EVENT_ID_RE = /^\d{8}T\d{6}Z-[A-Z0-9]{8,32}$/;
const SHA256_PREFIX_RE = /^sha256:[0-9a-f]{64}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const CAP_ID_RE = /^[A-Z][A-Z0-9_-]{1,63}$/;
const ISO_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
const LOCKED_CONTRACT_RE = /^contracts\/(?:tokens|i18n|adaptive|ui-spec)(?:\/|\.|$)/i;
const BANNED_TRAILER_RE = /^\s*(?:parity-scope|spina-scope|os_hig_only)\s*:/im;

const OS_BOUNDARY_SET = new Set(OS_BOUNDARY_ENUM);
const TAXONOMY_SET = new Set(UI_TAXONOMY_CATEGORIES);
const TUI_EXEMPT_SET = new Set(TUI_EXEMPT_TOKEN_GROUPS);
const EVENT_KIND_SET = new Set(JOURNAL_EVENT_KINDS);

const ADD_REMOVE_COUNT_KEYS = Object.freeze([
  'added_files',
  'deleted_files',
  'added_routes',
  'deleted_routes',
  'added_i18n_keys',
  'deleted_i18n_keys',
  'added_exports',
  'deleted_exports',
  'deleted_capabilities',
]);

function effectiveModality(platform, config) {
  return config?.modality?.[platform] ?? DEFAULT_PLATFORM_MODALITY[platform] ?? null;
}

function daysBetweenIsoDates(fromIso, toIso) {
  const toUtc = (s) => {
    const [y, m, d] = s.split('-').map((n) => Number.parseInt(n, 10));
    return Date.UTC(y, m - 1, d);
  };
  return Math.round((toUtc(toIso) - toUtc(fromIso)) / 86400000);
}

function isValidIsoTimestamp(ts) {
  if (typeof ts !== 'string' || !ISO_TS_RE.test(ts)) return false;
  if (!isStrictIsoDate(ts.slice(0, 10))) return false;
  const parsed = Date.parse(ts);
  return Number.isFinite(parsed);
}

/** Auto-exemption check for pixel-only visual token groups on `modality === "tui"`. */
export function isPixelOnlyTuiExempt(platform, modality, tokenGroup) {
  if (modality !== 'tui') return { exempt: false, reason: null };
  const norm = String(tokenGroup ?? '').trim().toLowerCase();
  if (TUI_EXEMPT_SET.has(norm)) {
    return {
      exempt: true,
      os_boundary: 'modality_tui_no_pixel',
      reason: `modality_tui_no_pixel:${norm}`,
    };
  }
  return { exempt: false, reason: null };
}

/** Detect banned free-form commit-trailer waivers (`Parity-Scope:`, `Spina-Scope:`, `os_hig_only:`). */
export function rejectBannedCommitTrailers(messages) {
  const list = Array.isArray(messages) ? messages : [messages];
  const violations = [];
  for (let i = 0; i < list.length; i++) {
    const msg = String(list[i] ?? '');
    for (const line of msg.split(/\r?\n/)) {
      const m = line.match(BANNED_TRAILER_RE);
      if (m) {
        violations.push({
          code: 'ERR_BANNED_WAIVER_TRAILER',
          index: i,
          line: line.trim(),
          message: `Banned free-form waiver trailer "${m[0].trim()}" — record a structured platform_variance journal event instead`,
        });
      }
    }
  }
  return { ok: violations.length === 0, violations };
}

/**
 * Validate a `platform_variance` journal event against all RFC §3.3 & §4.4 structural
 * impossibility checks (kills fake `os_hig_only:` waivers without text parsing).
 */
export function validatePlatformVariance(event, config = null, options = {}) {
  const errors = [];
  const push = (code, msg) => errors.push({ code, message: msg });

  if (!isPlainObject(event)) {
    push('ERR_VALIDATION', 'platform_variance event must be a JSON object');
    return { ok: false, errors };
  }

  if (typeof event.os_boundary !== 'string' || !OS_BOUNDARY_SET.has(event.os_boundary)) {
    push(
      'ERR_INVALID_OS_BOUNDARY',
      `os_boundary must be one of [${OS_BOUNDARY_ENUM.join(', ')}] (got ${JSON.stringify(event.os_boundary)})`,
    );
  }

  const taxonomy = Array.isArray(event.taxonomy) ? event.taxonomy : [];
  if (!taxonomy.includes('platform_variance')) {
    push('ERR_VALIDATION', 'platform_variance event taxonomy must include "platform_variance"');
  }

  const diff = isPlainObject(options.diff)
    ? options.diff
    : isPlainObject(event.diff_facts)
      ? event.diff_facts
      : null;

  // Reject cross-platform add/remove diffs structurally.
  if (diff) {
    for (const k of ADD_REMOVE_COUNT_KEYS) {
      if (typeof diff[k] === 'number' && diff[k] > 0) {
        push(
          'ERR_VARIANCE_ADD_REMOVE',
          `platform_variance rejected: diff has ${k}=${diff[k]} (adds/removals require cross-platform update or ui_change obligation)`,
        );
      }
    }
  }

  // Reject edits to shared contract files (`tokens`, `i18n`, `adaptive`, `ui-spec`).
  const changedPaths = new Set();
  if (Array.isArray(diff?.changed_files)) {
    for (const f of diff.changed_files) {
      if (typeof f === 'string') changedPaths.add(f.replace(/\\/g, '/'));
    }
  }
  if (isPlainObject(event.input_blobs)) {
    for (const f of Object.keys(event.input_blobs)) {
      changedPaths.add(f.replace(/\\/g, '/'));
    }
  }
  for (const rel of changedPaths) {
    if (LOCKED_CONTRACT_RE.test(rel)) {
      push(
        'ERR_VARIANCE_CONTRACT_EDIT',
        `platform_variance rejected: shared contract file "${rel}" cannot be waived as platform-only`,
      );
    }
  }

  // Reject os_chrome_material on cross_platform flow/copy changes.
  const capScope = options.capabilityScope ?? event.capability_scope ?? null;
  if (event.os_boundary === 'os_chrome_material' && capScope === 'cross_platform') {
    if (taxonomy.includes('flow_interaction') || taxonomy.includes('copy_a11y_input')) {
      push(
        'ERR_VARIANCE_CHROME_CROSS_PLATFORM',
        'os_chrome_material variance rejected on cross_platform capability touching flow_interaction or copy_a11y_input',
      );
    }
  }

  // Reject modality_tui_no_pixel targeting non-tui platforms or non-pixel changes.
  if (event.os_boundary === 'modality_tui_no_pixel') {
    const targets = Array.isArray(event.target_platforms)
      ? event.target_platforms
      : Array.isArray(event.origin_platforms)
        ? event.origin_platforms
        : [];
    if (targets.length === 0) {
      push('ERR_VARIANCE_TUI_NON_PIXEL', 'modality_tui_no_pixel requires target_platforms or origin_platforms');
    }
    for (const plat of targets) {
      if (effectiveModality(plat, config) !== 'tui') {
        push(
          'ERR_VARIANCE_TUI_NON_PIXEL',
          `modality_tui_no_pixel rejected for non-tui platform "${plat}" (modality="${effectiveModality(plat, config)}")`,
        );
      }
    }
    const nonVarianceTax = taxonomy.filter((t) => t !== 'platform_variance');
    if (nonVarianceTax.length === 0 || nonVarianceTax.some((t) => t !== 'visual_tokens')) {
      push(
        'ERR_VARIANCE_TUI_NON_PIXEL',
        `modality_tui_no_pixel rejected for non-pixel taxonomy [${nonVarianceTax.join(', ')}] (only visual_tokens allowed)`,
      );
    }
    if (Array.isArray(event.changed_token_groups)) {
      for (const grp of event.changed_token_groups) {
        if (!TUI_EXEMPT_SET.has(String(grp).toLowerCase())) {
          push(
            'ERR_VARIANCE_TUI_NON_PIXEL',
            `modality_tui_no_pixel rejected for non-pixel token group "${grp}"`,
          );
        }
      }
    }
  }

  // Enforce expiry (`<= 90d`) for temporary variances and approver + budget for permanent ones.
  const todayIso = options.today ?? new Date().toISOString().slice(0, 10);
  if (!isStrictIsoDate(todayIso)) {
    push('ERR_VALIDATION', `Invalid reference today date: ${JSON.stringify(todayIso)}`);
  }
  if (typeof event.permanent !== 'boolean') {
    push('ERR_VARIANCE_MISSING_PERMANENT', 'platform_variance requires an explicit boolean "permanent"');
  } else if (event.permanent === false) {
    if (!isStrictIsoDate(event.review_by)) {
      push('ERR_VARIANCE_EXPIRY', `Temporary platform_variance requires strict ISO YYYY-MM-DD review_by (got ${JSON.stringify(event.review_by)})`);
    } else if (isStrictIsoDate(todayIso)) {
      const delta = daysBetweenIsoDates(todayIso, event.review_by);
      if (delta < 0) {
        push('ERR_VARIANCE_EXPIRY', `Temporary platform_variance review_by (${event.review_by}) is in the past (today ${todayIso})`);
      } else if (delta > MAX_TEMP_VARIANCE_REVIEW_DAYS) {
        push('ERR_VARIANCE_EXPIRY', `Temporary platform_variance review_by (${event.review_by}) exceeds ${MAX_TEMP_VARIANCE_REVIEW_DAYS}-day maximum (${delta}d)`);
      }
    }
  } else {
    if (Object.hasOwn(event, 'review_by') && event.review_by !== undefined && event.review_by !== null) {
      push('ERR_VARIANCE_EXPIRY', 'Permanent platform_variance must omit review_by');
    }
    if (typeof event.approver !== 'string' || event.approver.trim().length < 2) {
      push('ERR_VARIANCE_APPROVER', 'Permanent platform_variance requires a non-empty approver (non-origin owner or CTO role)');
    } else if (options.originOwners) {
      const owners = options.originOwners instanceof Set
        ? options.originOwners
        : new Set(Array.isArray(options.originOwners) ? options.originOwners : []);
      if (owners.has(event.approver.trim())) {
        push('ERR_VARIANCE_APPROVER', `Permanent platform_variance approver "${event.approver}" cannot self-approve as origin platform owner`);
      }
    }
    const maxBudget = config?.governance?.max_permanent_variances ?? DEFAULT_MAX_PERMANENT_VARIANCES;
    const existingCount = Number.isInteger(options.existingPermanentCount) ? options.existingPermanentCount : 0;
    if (existingCount + 1 > maxBudget) {
      push(
        'ERR_VARIANCE_BUDGET',
        `Permanent platform_variance budget exceeded (${existingCount + 1} > governance.max_permanent_variances=${maxBudget})`,
      );
    }
  }

  return { ok: errors.length === 0, errors };
}

/** Validate any append-only UI/UX journal event schema (RFC §5.3). */
export function validateJournalEventSchema(event, config = null, options = {}) {
  const errors = [];
  const push = (code, msg) => errors.push({ code, message: msg });

  if (!isPlainObject(event)) {
    push('ERR_VALIDATION', 'Journal event must be a JSON object');
    return { ok: false, errors };
  }
  if (event.schema_version !== 1) {
    push('ERR_VALIDATION', `Journal event schema_version must be 1 (got ${JSON.stringify(event.schema_version)})`);
  }
  if (typeof event.event_id !== 'string' || !EVENT_ID_RE.test(event.event_id)) {
    push('ERR_VALIDATION', `Invalid event_id: ${JSON.stringify(event.event_id)}`);
  }
  if (typeof event.idempotency_key !== 'string' || !SHA256_PREFIX_RE.test(event.idempotency_key)) {
    push('ERR_VALIDATION', `Invalid idempotency_key (expected sha256:<64hex>): ${JSON.stringify(event.idempotency_key)}`);
  }
  if (typeof event.kind !== 'string' || !EVENT_KIND_SET.has(event.kind)) {
    push('ERR_VALIDATION', `Invalid journal event kind: ${JSON.stringify(event.kind)} (allowed: ${JOURNAL_EVENT_KINDS.join(', ')})`);
  }
  if (!isValidIsoTimestamp(event.created_at)) {
    push('ERR_VALIDATION', `Invalid ISO-8601 UTC created_at: ${JSON.stringify(event.created_at)}`);
  }
  if (!Array.isArray(event.origin_platforms) || event.origin_platforms.length === 0) {
    push('ERR_VALIDATION', 'origin_platforms must be a non-empty array');
  } else {
    for (const p of event.origin_platforms) {
      if (!ALL_PLATFORMS.includes(p)) {
        push('ERR_VALIDATION', `Unknown platform in origin_platforms: ${JSON.stringify(p)}`);
      }
    }
  }
  if (!Array.isArray(event.capability_ids) || event.capability_ids.length === 0) {
    push('ERR_VALIDATION', 'capability_ids must be a non-empty array');
  } else {
    for (const id of event.capability_ids) {
      if (typeof id !== 'string' || !CAP_ID_RE.test(id)) {
        push('ERR_VALIDATION', `Invalid capability id: ${JSON.stringify(id)}`);
      }
    }
  }
  if (typeof event.summary !== 'string' || event.summary.trim().length < 8) {
    push('ERR_VALIDATION', 'summary must be at least 8 trimmed characters');
  }

  if (event.kind === 'ui_change' || event.kind === 'platform_variance') {
    if (!Array.isArray(event.taxonomy) || event.taxonomy.length === 0) {
      push('ERR_VALIDATION', `${event.kind} requires a non-empty taxonomy array`);
    } else {
      for (const t of event.taxonomy) {
        if (!TAXONOMY_SET.has(t)) {
          push('ERR_VALIDATION', `Invalid taxonomy category ${JSON.stringify(t)} (allowed: ${UI_TAXONOMY_CATEGORIES.join(', ')})`);
        }
      }
    }
  }

  if (event.kind === 'platform_variance') {
    const vr = validatePlatformVariance(event, config, options);
    errors.push(...vr.errors);
  }

  if (event.kind === 'platform_closure') {
    if (!Array.isArray(event.closes_events) || event.closes_events.length === 0) {
      push('ERR_VALIDATION', 'platform_closure requires a non-empty closes_events array');
    } else {
      for (const eid of event.closes_events) {
        if (typeof eid !== 'string' || !EVENT_ID_RE.test(eid)) {
          push('ERR_VALIDATION', `Invalid closes_events entry: ${JSON.stringify(eid)}`);
        }
      }
    }
    if (!isPlainObject(event.view_blobs) || Object.keys(event.view_blobs).length === 0) {
      push('ERR_VALIDATION', 'platform_closure requires a non-empty view_blobs object');
    }
  }

  if (event.kind === 'refactor_verified') {
    const refs = isPlainObject(event.evidence_refs) ? event.evidence_refs : null;
    const keys = ['compiled_artifact_sha256', 'token_output_sha256', 'ax_tree_sha256', 'faber_render_sha256'];
    const valid = refs ? keys.filter((k) => typeof refs[k] === 'string' && SHA256_HEX_RE.test(refs[k])) : [];
    if (valid.length === 0) {
      push(
        'ERR_REFACTOR_MISSING_PROOF',
        'refactor_verified requires at least one valid sha256 digest in evidence_refs (compiled_artifact_sha256, token_output_sha256, ax_tree_sha256, or faber_render_sha256)',
      );
    }
  }

  return { ok: errors.length === 0, errors };
}
