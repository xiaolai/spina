/**
 * Pure adaptive multi-form-factor / foldable contract validator & Rattle-mirrored
 * numeric model (`verification/targets/spina_adaptive/`). Zero side effects.
 */

import path from 'node:path';
import {
  ADAPTIVE_DENSITIES,
  ADAPTIVE_NAV_PATTERNS,
  ADAPTIVE_POSTURES,
  ADAPTIVE_SIZE_CLASSES,
  DEFAULT_COMPACT_HEIGHT_MAX,
  contractsDirRel,
} from '../kernel/constants.mjs';
import { assertNoSymlinkEscape } from '../kernel/hash.mjs';
import { isPlainObject, readJsonSafe } from '../kernel/utils.mjs';

const TOP_KEYS = new Set(['schema_version', 'postures', 'compact_height_max', 'tiers']);
const TIER_KEYS = new Set(['id', 'min_width', 'max_width', 'pane_count', 'density', 'gutter', 'min_touch_target', 'nav_pattern']);

/** Rattle tag 1: 0=OK, 1=COVER_NONZERO, 2=NON_MONOTONIC, 3=OUT_OF_RANGE */
export function adaptiveValidateBreakpoints(b0, b1, b2, b3, b4) {
  if (b0 !== 0) return 1;
  if (b1 <= b0 || b2 <= b1 || b3 <= b2 || b4 <= b3) return 2;
  if (b4 > 4096) return 3;
  return 0;
}

/** Rattle tag 2: 0=cover, 1=compact, 2=medium_fold, 3=expanded, 4=wide */
export function adaptiveClassifyTier(width, b1, b2, b3, b4) {
  const w = (!Number.isFinite(width) && width !== Infinity) || width < 0 ? 0 : width;
  if (w < b1) return 0;
  if (w < b2) return 1;
  if (w < b3) return 2;
  if (w < b4) return 3;
  return 4;
}

/** Rattle tag 3: 0=OK, 1=BAD_TIER, 2=BAD_PANES, 3=BAD_DENSITY, 4=BAD_GUTTER, 5=TOUCH_TOO_SMALL, 6=BAD_NAV */
export function adaptiveValidateTierSpec(tier, paneCount, density, gutter, minTouchTarget, navPattern, isAndroidOrHarmony) {
  if (tier > 4) return 1;
  if (paneCount < 1 || paneCount > 3 || (tier === 0 && paneCount > 1)) return 2;
  if (density > 2) return 3;
  if (gutter < 4 || gutter > 64) return 4;
  if (minTouchTarget < 44 || (isAndroidOrHarmony === 1 && minTouchTarget < 48)) return 5;
  if (navPattern > 4) return 6;
  return 0;
}

/** Rattle tag 4: bounded 1..3 posture-aware effective pane count (cover=1; tabletop|book=2; flat=base clamped 1..3) */
export function adaptiveEffectivePanes(tier, posture, basePanes) {
  if (tier === 0) return 1;
  if (posture === 1 || posture === 2) return 2;
  if (basePanes < 1) return 1;
  if (basePanes > 3) return 3;
  return basePanes;
}

/** Rattle tag 5: hinge avoidance predicate */
export function adaptiveHingeAvoidance(posture) {
  return posture === 1 || posture === 2;
}

/** Canonical default `contracts/adaptive.json` doc (48 on Android/HarmonyOS, 44 otherwise). */
export function defaultAdaptiveDoc(platforms = [], compactHeightMax = DEFAULT_COMPACT_HEIGHT_MAX) {
  const minTouch = platforms.some((p) => p === 'android' || p === 'harmony') ? 48 : 44;
  return {
    schema_version: 1,
    postures: [...ADAPTIVE_POSTURES],
    compact_height_max: compactHeightMax,
    tiers: [
      { id: 'cover', min_width: 0, pane_count: 1, density: 'compact', gutter: 12, min_touch_target: minTouch, nav_pattern: 'bottom_bar_single_pane' },
      { id: 'compact', min_width: 375, pane_count: 1, density: 'regular', gutter: 16, min_touch_target: minTouch, nav_pattern: 'bottom_bar_single_pane' },
      { id: 'medium_fold', min_width: 600, pane_count: 2, density: 'regular', gutter: 20, min_touch_target: minTouch, nav_pattern: 'navigation_rail_two_pane' },
      { id: 'expanded', min_width: 840, pane_count: 2, density: 'comfortable', gutter: 24, min_touch_target: minTouch, nav_pattern: 'split_view_two_pane' },
      { id: 'wide', min_width: 1200, pane_count: 3, density: 'comfortable', gutter: 24, min_touch_target: minTouch, nav_pattern: 'permanent_sidebar_three_pane' },
    ],
  };
}

/** Strictly validate parsed `contracts/adaptive.json` against config & Rattle T2 rules. */
export function validateAdaptiveContract(doc, config = {}) {
  if (!isPlainObject(doc)) throw new Error('contracts/adaptive.json must be a JSON object');
  for (const k of Object.keys(doc)) {
    if (!TOP_KEYS.has(k)) throw new Error(`Unknown key "${k}" in adaptive contract`);
  }
  if (doc.schema_version !== 1) {
    throw new Error(`Unsupported adaptive schema_version: ${JSON.stringify(doc.schema_version)} (expected 1)`);
  }
  if (!Array.isArray(doc.postures) || doc.postures.length !== ADAPTIVE_POSTURES.length) {
    throw new Error(`adaptive.postures must be exact set [${ADAPTIVE_POSTURES.join(', ')}]`);
  }
  const seenPostures = new Set();
  for (const p of doc.postures) {
    if (typeof p !== 'string' || !ADAPTIVE_POSTURES.includes(p) || seenPostures.has(p)) {
      throw new Error(`Invalid or duplicate posture ${JSON.stringify(p)} in adaptive.postures`);
    }
    seenPostures.add(p);
  }

  const cfgHeight = config.adaptive?.compact_height_max ?? DEFAULT_COMPACT_HEIGHT_MAX;
  let compactHeightMax = cfgHeight;
  if (Object.hasOwn(doc, 'compact_height_max')) {
    if (!Number.isInteger(doc.compact_height_max) || doc.compact_height_max < 240 || doc.compact_height_max > 720) {
      throw new Error(`adaptive.compact_height_max must be an integer in [240, 720]`);
    }
    if (config.adaptive?.compact_height_max_explicit && doc.compact_height_max !== cfgHeight) {
      throw new Error(`adaptive.compact_height_max (${doc.compact_height_max}) contradicts spina.toml compact_height_max (${cfgHeight})`);
    }
    compactHeightMax = doc.compact_height_max;
  }

  if (!Array.isArray(doc.tiers) || doc.tiers.length !== ADAPTIVE_SIZE_CLASSES.length) {
    throw new Error(`adaptive.tiers must contain exactly 5 tiers in order [${ADAPTIVE_SIZE_CLASSES.join(', ')}]`);
  }

  const platforms = Array.isArray(config.platforms) ? config.platforms : [];
  const isAndroidOrHarmony = platforms.some((p) => p === 'android' || p === 'harmony') ? 1 : 0;
  const tiers = [];

  for (let i = 0; i < doc.tiers.length; i++) {
    const t = doc.tiers[i];
    if (!isPlainObject(t)) throw new Error(`adaptive.tiers[${i}] must be an object`);
    for (const k of Object.keys(t)) {
      if (!TIER_KEYS.has(k)) throw new Error(`Unknown key "${k}" in adaptive.tiers[${i}]`);
    }
    const expectedId = ADAPTIVE_SIZE_CLASSES[i];
    if (t.id !== expectedId) {
      throw new Error(`adaptive.tiers[${i}].id must be "${expectedId}" (got ${JSON.stringify(t.id)})`);
    }
    if (!Number.isSafeInteger(t.min_width) || t.min_width < 0 || t.min_width > 4096) {
      throw new Error(`adaptive.tiers[${i}].min_width must be a safe integer in [0, 4096]`);
    }
    if (Object.hasOwn(t, 'max_width') && t.max_width !== null) {
      if (!Number.isSafeInteger(t.max_width) || t.max_width < 0 || t.max_width > 16384) {
        throw new Error(`adaptive.tiers[${i}].max_width must be a safe integer in [0, 16384] or null`);
      }
      if (i === 4) {
        throw new Error('adaptive.tiers[4] ("wide") is half-open to infinity; omit max_width or set null');
      }
    }
    if (!Number.isSafeInteger(t.pane_count) || !Number.isSafeInteger(t.gutter) || !Number.isSafeInteger(t.min_touch_target) || t.min_touch_target > 1024) {
      throw new Error(`adaptive.tiers[${i}] pane_count, gutter, and min_touch_target must be safe integers (min_touch_target <= 1024)`);
    }
    const densityIdx = typeof t.density === 'string' ? ADAPTIVE_DENSITIES.indexOf(t.density) : -1;
    const navIdx = typeof t.nav_pattern === 'string' ? ADAPTIVE_NAV_PATTERNS.indexOf(t.nav_pattern) : -1;
    const specCode = adaptiveValidateTierSpec(i, t.pane_count, densityIdx < 0 ? 99 : densityIdx, t.gutter, t.min_touch_target, navIdx < 0 ? 99 : navIdx, isAndroidOrHarmony);
    if (specCode === 2) throw new Error(`adaptive.tiers[${i}] ("${expectedId}") invalid pane_count ${t.pane_count} (1..3, and cover must be 1)`);
    if (specCode === 3) throw new Error(`adaptive.tiers[${i}] invalid density ${JSON.stringify(t.density)}`);
    if (specCode === 4) throw new Error(`adaptive.tiers[${i}] gutter ${t.gutter} outside [4, 64]`);
    if (specCode === 5) throw new Error(`adaptive.tiers[${i}] min_touch_target ${t.min_touch_target} violates floor (${isAndroidOrHarmony ? '>=48 for Android/HarmonyOS' : '>=44'})`);
    if (specCode === 6) throw new Error(`adaptive.tiers[${i}] invalid nav_pattern ${JSON.stringify(t.nav_pattern)}`);

    tiers.push({
      id: t.id,
      min_width: t.min_width,
      max_width: Object.hasOwn(t, 'max_width') && t.max_width !== null ? t.max_width : null,
      pane_count: t.pane_count,
      density: t.density,
      gutter: t.gutter,
      min_touch_target: t.min_touch_target,
      nav_pattern: t.nav_pattern,
    });
  }

  const bpCode = adaptiveValidateBreakpoints(tiers[0].min_width, tiers[1].min_width, tiers[2].min_width, tiers[3].min_width, tiers[4].min_width);
  if (bpCode === 1) throw new Error(`adaptive breakpoint cover.min_width must be 0 (got ${tiers[0].min_width})`);
  if (bpCode === 2) throw new Error('adaptive breakpoints must be strictly monotonic (b0 < b1 < b2 < b3 < b4)');
  if (bpCode === 3) throw new Error(`adaptive breakpoint wide.min_width must be <= 4096 (got ${tiers[4].min_width})`);

  for (let i = 0; i < 4; i++) {
    if (tiers[i].max_width !== null && tiers[i].max_width !== tiers[i + 1].min_width) {
      throw new Error(`adaptive gap/overlap: ${tiers[i].id}.max_width (${tiers[i].max_width}) must equal ${tiers[i + 1].id}.min_width (${tiers[i + 1].min_width})`);
    }
  }

  return { schema_version: 1, postures: [...ADAPTIVE_POSTURES], compact_height_max: compactHeightMax, tiers };
}

export function loadAdaptiveContract(repoRoot, config) {
  const rel = config.adaptive?.contract ?? `${contractsDirRel(config)}/adaptive.json`;
  const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, rel));
  const loaded = readJsonSafe(abs, rel, { rejectDuplicateKeys: true });
  if (!loaded.ok) throw new Error(loaded.error);
  return validateAdaptiveContract(loaded.value, config);
}
