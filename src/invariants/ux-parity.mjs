/**
 * Invariant `INV_UX_PARITY` (optional UX Interaction Contract fields in `contracts/capabilities/*.json`):
 * validates optional `actions`, `states`, and `shortcuts` declarations and verifies
 * that every non-waived shortcut binding and every cited `variance_id` waiver holds.
 * Returns `NOT_APPLICABLE` when no capability declares any of these fields.
 */

import fs from 'node:fs';
import path from 'node:path';
import { ALL_SURFACES, contractsDirRel } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape, inventoryRepo } from '../kernel/hash.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe } from '../kernel/utils.mjs';
import { normPosix } from './guard-helpers.mjs';

const VALID_SURFACE_SET = new Set(ALL_SURFACES);

function isNonEmptyId(val) {
  return typeof val === 'string' && val.trim().length > 0 && val === val.trim();
}

function loadVarianceIds(repoRoot, config) {
  const rel = `${contractsDirRel(config)}/variances.json`;
  const abs = path.join(repoRoot, rel);
  try {
    assertNoSymlinkEscape(repoRoot, abs);
  } catch (err) {
    return { ok: false, rel, ids: new Set(), error: `${rel}: ${err.message}` };
  }
  const loaded = readJsonSafe(abs, rel, { requireObject: true, rejectDuplicateKeys: true, allowMissing: true });
  if (!loaded.ok) {
    return { ok: false, rel, ids: new Set(), error: loaded.error };
  }
  if (loaded.missing) {
    return { ok: true, missing: true, rel, ids: new Set(), error: null };
  }
  if (!Array.isArray(loaded.value.variances)) {
    return { ok: false, rel, ids: new Set(), error: `${rel}: "variances" must be an array` };
  }
  const ids = new Set();
  for (const entry of loaded.value.variances) {
    if (isPlainObject(entry) && isNonEmptyId(entry.id)) {
      ids.add(entry.id);
    }
  }
  return { ok: true, missing: false, rel, ids, error: null };
}

function validateWaivedMap(waived, label, getVariances, errors) {
  if (!isPlainObject(waived)) {
    errors.push(`INV_UX_PARITY ${label}: "waived" must be an object mapping platform -> variance_id`);
    return new Map();
  }
  const validWaivers = new Map();
  const entries = Object.entries(waived);
  if (entries.length === 0) return validWaivers;
  const vInfo = getVariances();
  if (!vInfo.ok) {
    errors.push(`INV_UX_PARITY ${label}: cannot verify variance waivers (${vInfo.error})`);
  }
  for (const [plat, vid] of entries) {
    if (!VALID_SURFACE_SET.has(plat)) {
      errors.push(`INV_UX_PARITY ${label}: unknown platform "${plat}" in waived`);
      continue;
    }
    if (!isNonEmptyId(vid)) {
      errors.push(`INV_UX_PARITY ${label}: waived.${plat} must be a non-empty variance_id string`);
      continue;
    }
    if (!vInfo.ok) continue;
    if (vInfo.missing || !vInfo.ids.has(vid)) {
      errors.push(`INV_UX_PARITY ${label}: waived.${plat} cites unknown variance_id "${vid}" (not found in ${vInfo.rel})`);
      continue;
    }
    validWaivers.set(plat, vid);
  }
  return validWaivers;
}

/**
 * Invariant `INV_UX_PARITY`: validate optional `actions`, `states`, and `shortcuts`
 * inside `contracts/capabilities/*.json` (backwards-compatible `NOT_APPLICABLE` when absent).
 */
export function checkUxParity(repoRoot, config) {
  const capDirRel = normPosix(config?.ownership?.capabilities_dir ?? `${contractsDirRel(config)}/capabilities`);
  const capDirAbs = path.join(repoRoot, capDirRel);
  if (!fs.existsSync(capDirAbs)) {
    return {
      invariant: 'INV_UX_PARITY',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no actions, states, or shortcuts declared in capability manifests',
      capabilities_checked: 0,
      counts: { actions: 0, states: 0, shortcuts: 0 },
      warnings: [],
      errors: [],
    };
  }

  const errors = [];
  try {
    assertNoSymlinkEscape(repoRoot, capDirAbs);
  } catch (err) {
    return {
      invariant: 'INV_UX_PARITY',
      ok: false,
      verdict: 'FAIL',
      capabilities_checked: 0,
      counts: { actions: 0, states: 0, shortcuts: 0 },
      warnings: [],
      errors: [`INV_UX_PARITY: ${err.message}`],
    };
  }

  const inv = inventoryRepo(capDirAbs, { topLevelIgnore: new Set(), alwaysIgnore: new Set() });
  if (inv.symlinks.length > 0) {
    return {
      invariant: 'INV_UX_PARITY',
      ok: false,
      verdict: 'FAIL',
      capabilities_checked: 0,
      counts: { actions: 0, states: 0, shortcuts: 0 },
      warnings: [],
      errors: [`INV_UX_PARITY: symlink rejected inside ${capDirRel}`],
    };
  }
  errors.push(...inv.readErrors.map((e) => `INV_UX_PARITY: ${e}`));

  let varianceCache = null;
  const getVariances = () => {
    if (!varianceCache) varianceCache = loadVarianceIds(repoRoot, config);
    return varianceCache;
  };

  let capabilitiesChecked = 0;
  let actionCount = 0;
  let stateCount = 0;
  let shortcutCount = 0;

  for (const abs of inv.files.sort(cmpCodeUnit)) {
    if (!abs.endsWith('.json')) continue;
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    try {
      assertNoSymlinkEscape(repoRoot, abs);
    } catch (err) {
      errors.push(`INV_UX_PARITY (${rel}): ${err.message}`);
      continue;
    }
    const loaded = readJsonSafe(abs, rel, { requireObject: true, rejectDuplicateKeys: true });
    if (!loaded.ok) {
      errors.push(`INV_UX_PARITY: ${loaded.error}`);
      continue;
    }
    const doc = loaded.value;
    const hasActions = Object.hasOwn(doc, 'actions');
    const hasStates = Object.hasOwn(doc, 'states');
    const hasShortcuts = Object.hasOwn(doc, 'shortcuts');
    if (!hasActions && !hasStates && !hasShortcuts) continue;
    capabilitiesChecked++;

    const applicablePlatforms = [];
    if (Object.hasOwn(doc, 'applicable_platforms')) {
      if (!Array.isArray(doc.applicable_platforms)) {
        errors.push(`INV_UX_PARITY (${rel}): applicable_platforms must be an array of platform names`);
      } else {
        const seenPlat = new Set();
        for (const pl of doc.applicable_platforms) {
          if (typeof pl !== 'string' || !VALID_SURFACE_SET.has(pl)) {
            errors.push(`INV_UX_PARITY (${rel}): unknown platform ${JSON.stringify(pl)} in applicable_platforms`);
          } else if (!seenPlat.has(pl)) {
            seenPlat.add(pl);
            applicablePlatforms.push(pl);
          }
        }
      }
    } else if (Array.isArray(config?.platforms)) {
      for (const pl of config.platforms) {
        if (VALID_SURFACE_SET.has(pl) && !applicablePlatforms.includes(pl)) applicablePlatforms.push(pl);
      }
    }

    if (hasActions) {
      if (!Array.isArray(doc.actions)) {
        errors.push(`INV_UX_PARITY (${rel}): "actions" must be an array`);
      } else {
        const seenActions = new Set();
        for (let i = 0; i < doc.actions.length; i++) {
          const item = doc.actions[i];
          if (typeof item === 'string') {
            if (!isNonEmptyId(item)) {
              errors.push(`INV_UX_PARITY (${rel}): actions[${i}] must be a non-empty action ID string`);
              continue;
            }
            if (seenActions.has(item)) {
              errors.push(`INV_UX_PARITY (${rel}): duplicate action id "${item}"`);
              continue;
            }
            seenActions.add(item);
            actionCount++;
          } else if (isPlainObject(item)) {
            if (!isNonEmptyId(item.id)) {
              errors.push(`INV_UX_PARITY (${rel}): actions[${i}].id must be a non-empty string`);
              continue;
            }
            if (seenActions.has(item.id)) {
              errors.push(`INV_UX_PARITY (${rel}): duplicate action id "${item.id}"`);
              continue;
            }
            seenActions.add(item.id);
            actionCount++;
            const label = `(${rel}) action "${item.id}"`;
            if (Object.hasOwn(item, 'platforms')) {
              if (!Array.isArray(item.platforms) || item.platforms.length === 0) {
                errors.push(`INV_UX_PARITY ${label}: "platforms" must be a non-empty array of valid platform names`);
              } else {
                const seenActPlats = new Set();
                for (const pl of item.platforms) {
                  if (typeof pl !== 'string' || !VALID_SURFACE_SET.has(pl)) {
                    errors.push(`INV_UX_PARITY ${label}: unknown platform ${JSON.stringify(pl)} in platforms`);
                  } else if (seenActPlats.has(pl)) {
                    errors.push(`INV_UX_PARITY ${label}: duplicate platform "${pl}" in platforms`);
                  } else {
                    seenActPlats.add(pl);
                  }
                }
              }
            }
            if (Object.hasOwn(item, 'waived')) {
              validateWaivedMap(item.waived, label, getVariances, errors);
            }
          } else {
            errors.push(`INV_UX_PARITY (${rel}): actions[${i}] must be a string ID or object`);
          }
        }
      }
    }

    if (hasStates) {
      if (!Array.isArray(doc.states)) {
        errors.push(`INV_UX_PARITY (${rel}): "states" must be an array of non-empty state ID strings`);
      } else {
        const seenStates = new Set();
        for (let i = 0; i < doc.states.length; i++) {
          const st = doc.states[i];
          if (!isNonEmptyId(st)) {
            errors.push(`INV_UX_PARITY (${rel}): states[${i}] must be a non-empty state ID string`);
            continue;
          }
          if (seenStates.has(st)) {
            errors.push(`INV_UX_PARITY (${rel}): duplicate state id "${st}"`);
            continue;
          }
          seenStates.add(st);
          stateCount++;
        }
      }
    }

    if (hasShortcuts) {
      if (!Array.isArray(doc.shortcuts)) {
        errors.push(`INV_UX_PARITY (${rel}): "shortcuts" must be an array`);
      } else {
        const seenShortcuts = new Set();
        for (let i = 0; i < doc.shortcuts.length; i++) {
          const sc = doc.shortcuts[i];
          if (!isPlainObject(sc)) {
            errors.push(`INV_UX_PARITY (${rel}): shortcuts[${i}] must be an object`);
            continue;
          }
          if (!isNonEmptyId(sc.id)) {
            errors.push(`INV_UX_PARITY (${rel}): shortcuts[${i}].id must be a non-empty string`);
            continue;
          }
          if (seenShortcuts.has(sc.id)) {
            errors.push(`INV_UX_PARITY (${rel}): duplicate shortcut id "${sc.id}"`);
            continue;
          }
          seenShortcuts.add(sc.id);
          shortcutCount++;
          const label = `(${rel}) shortcut "${sc.id}"`;

          let bindings = null;
          if (Object.hasOwn(sc, 'bindings')) {
            if (!isPlainObject(sc.bindings)) {
              errors.push(`INV_UX_PARITY ${label}: "bindings" must be an object mapping platform -> shortcut string`);
            } else {
              bindings = sc.bindings;
              for (const [plat, val] of Object.entries(sc.bindings)) {
                if (!VALID_SURFACE_SET.has(plat)) {
                  errors.push(`INV_UX_PARITY ${label}: unknown platform "${plat}" in bindings`);
                } else if (!isNonEmptyId(val)) {
                  errors.push(`INV_UX_PARITY ${label}: bindings.${plat} must be a non-empty string`);
                }
              }
            }
          }

          const rawWaived = Object.hasOwn(sc, 'waived') ? sc.waived : null;
          const validWaivers = rawWaived !== null
            ? validateWaivedMap(rawWaived, label, getVariances, errors)
            : new Map();

          for (const plat of applicablePlatforms) {
            if (isPlainObject(rawWaived) && Object.hasOwn(rawWaived, plat)) {
              // Invalid/missing waiver IDs are already reported by validateWaivedMap.
              if (validWaivers.has(plat)) continue;
              continue;
            }
            const hasValidBinding = bindings !== null && isNonEmptyId(bindings[plat]);
            if (!hasValidBinding) {
              errors.push(`INV_UX_PARITY ${label}: missing binding for applicable platform "${plat}" (add binding or valid variance waiver)`);
            }
          }
        }
      }
    }
  }

  if (capabilitiesChecked === 0 && errors.length === 0) {
    return {
      invariant: 'INV_UX_PARITY',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no actions, states, or shortcuts declared in capability manifests',
      capabilities_checked: 0,
      counts: { actions: 0, states: 0, shortcuts: 0 },
      warnings: [],
      errors: [],
    };
  }

  return {
    invariant: 'INV_UX_PARITY',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    capabilities_checked: capabilitiesChecked,
    counts: { actions: actionCount, states: stateCount, shortcuts: shortcutCount },
    warnings: [],
    errors,
  };
}
