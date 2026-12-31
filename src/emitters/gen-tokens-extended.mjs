/**
 * Extended DTCG token parsing, collision checks, density tiers & validation helpers.
 */

import { camelToKebab, camelToSnake, cmpCodeUnit, isPlainObject, safeIdent, toPascal } from '../kernel/utils.mjs';
import {
  CUBIC_BEZIER_RE,
  DENSITY_TIER_KEYS,
  DENSITY_TIER_ORDER,
  DENSITY_TIER_SET,
  EXTENDED_DIM_UNITS,
  EXTENDED_TOKEN_KEY_RE,
  MAX_INT32_MS,
  SAFE_TOKEN_KEY_RE,
  THEME_META_KEYS,
  assertNotTier2,
  parseDurationMs,
  parseHexColor,
  parsePxNumber,
  resolveTokenRef,
} from './gen-tokens.mjs';


export function checkExtendedKeyCollisions(entries, groupName) {
  const forms = new Map();
  for (const [k] of entries) {
    const stripped = k.replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
    for (const [label, norm] of [
      ['lower', k.toLowerCase()],
      ['stripped', stripped],
      ['kebab', camelToKebab(k)],
      ['snake', camelToSnake(k)],
      ['pascal', toPascal(k)],
      ['safe', safeIdent(k.replace(/-/g, '_'))],
    ]) {
      const slot = `${label}:${norm}`;
      if (forms.has(slot) && forms.get(slot) !== k) {
        throw new Error(`Token key collision in "${groupName}": "${forms.get(slot)}" and "${k}" collide (${slot})`);
      }
      forms.set(slot, k);
    }
  }
}

export const EXTENDED_GROUP_EXPECTED_TYPES = Object.freeze({
  space: new Set(['dimension']),
  radius: new Set(['dimension']),
  shadow: new Set(['dimension']),
  fontSize: new Set(['dimension']),
  border: new Set(['dimension']),
  breakpoints: new Set(['dimension']),
  'typography.fontSize': new Set(['dimension']),
  'typography.fontWeight': new Set(['fontWeight', 'number']),
  'typography.lineHeight': new Set(['dimension', 'number']),
  'typography.letterSpacing': new Set(['dimension']),
  'typography.measure': new Set(['dimension']),
  density: new Set(['number']),
  opacity: new Set(['number']),
  thickness: new Set(['thickness']),
  cornerRadius: new Set(['cornerRadius']),
  zIndex: new Set(['number']),
  motion: new Set(['duration']),
  'color.light': new Set(['color']),
  'color.dark': new Set(['color']),
  'color.highContrast': new Set(['color']),
});

export function expectedTypesForExtendedGroup(groupName) {
  if (Object.hasOwn(EXTENDED_GROUP_EXPECTED_TYPES, groupName)) return EXTENDED_GROUP_EXPECTED_TYPES[groupName];
  if (/^themes\.[^.]+\.color$/.test(groupName)) return new Set(['color']);
  return null;
}

export function extractExtendedGroup(root, groupObj, groupName, inheritedType = null) {
  if (!isPlainObject(groupObj)) {
    throw new Error(`Missing or invalid token group "${groupName}"`);
  }
  const allowedTypes = expectedTypesForExtendedGroup(groupName);
  let groupType = inheritedType;
  if (Object.hasOwn(groupObj, '$type')) {
    if (typeof groupObj.$type !== 'string' || groupObj.$type.length === 0) {
      throw new Error(`Invalid group $type ${JSON.stringify(groupObj.$type)} for "${groupName}"`);
    }
    groupType = groupObj.$type;
  }
  if (groupType !== null && allowedTypes && !allowedTypes.has(groupType)) {
    throw new Error(`Invalid group $type ${JSON.stringify(groupType)} for "${groupName}"`);
  }
  const entries = [];
  for (const key of Object.keys(groupObj).sort(cmpCodeUnit)) {
    if (key.startsWith('$')) continue;
    if (!EXTENDED_TOKEN_KEY_RE.test(key)) {
      throw new Error(`Invalid extended token key "${groupName}.${key}": expected /^[a-zA-Z_][a-zA-Z0-9_-]*$/`);
    }
    assertNotTier2(groupName, key);
    const val = groupObj[key];
    if (!isPlainObject(val) || !Object.hasOwn(val, '$value')) {
      throw new Error(`Invalid token "${groupName}.${key}": expected DTCG object with $value`);
    }
    let leafType = groupType;
    if (Object.hasOwn(val, '$type')) {
      if (typeof val.$type !== 'string' || val.$type.length === 0) {
        throw new Error(`Invalid $type ${JSON.stringify(val.$type)} for token "${groupName}.${key}"`);
      }
      leafType = val.$type;
    }
    if (leafType !== null && allowedTypes && !allowedTypes.has(leafType)) {
      throw new Error(`Invalid $type ${JSON.stringify(leafType)} for token "${groupName}.${key}"`);
    }
    const resolved = resolveTokenRef(root, val.$value, new Set(), leafType);
    if (resolved.type !== null && allowedTypes && !allowedTypes.has(resolved.type)) {
      throw new Error(`Referenced token $type ${JSON.stringify(resolved.type)} incompatible with group "${groupName}" at "${key}"`);
    }
    entries.push([key, resolved.value, val.$description ?? '']);
  }
  checkExtendedKeyCollisions(entries, groupName);
  return entries;
}

export function parseExtendedDimension(val, name, { allowNegative = false, allowedUnits = EXTENDED_DIM_UNITS, defaultUnit = '' } = {}) {
  let num = NaN;
  let unit = '';
  let explicitUnit = false;
  if (typeof val === 'number') {
    num = val;
    unit = '';
  } else if (isPlainObject(val) && typeof val.value === 'number' && typeof val.unit === 'string') {
    num = val.value;
    unit = val.unit;
    explicitUnit = unit !== '';
  } else if (typeof val === 'string') {
    const m = val.trim().match(/^(-?\d+(?:\.\d+)?)(px|rem|em|ch|ic|dvh|vw)?$/);
    if (m) {
      num = Number(m[1]);
      unit = m[2] ?? '';
      explicitUnit = Boolean(m[2]);
    }
  }
  if (!Number.isFinite(num) || (!allowNegative && num < 0) || !allowedUnits.has(unit)) {
    throw new Error(`Invalid extended dimension for ${name}: ${JSON.stringify(val)}`);
  }
  const cleanNum = num === 0 ? 0 : num;
  const cssUnit = explicitUnit ? unit : defaultUnit;
  const nativePx = cssUnit === 'px' || cssUnit === ''
    ? cleanNum
    : (cssUnit === 'rem' || cssUnit === 'em')
      ? Math.round(cleanNum * 16 * 10000) / 10000
      : null;
  return { num: cleanNum, unit: cssUnit, css: `${cleanNum}${cssUnit}`, nativePx };
}

export function parseExtendedColor(val, name) {
  let hex6 = null;
  let alpha = 1;
  if (typeof val === 'string') {
    const s = val.trim();
    if (/^#[0-9A-Fa-f]{6}$/.test(s)) {
      hex6 = s.toUpperCase();
    } else if (/^#[0-9A-Fa-f]{8}$/.test(s)) {
      hex6 = s.slice(0, 7).toUpperCase();
      alpha = Math.round((Number.parseInt(s.slice(7, 9), 16) / 255) * 10000) / 10000;
    }
  } else if (isPlainObject(val) && typeof val.hex === 'string' && /^#[0-9A-Fa-f]{6}$/.test(val.hex)) {
    hex6 = val.hex.toUpperCase();
    if (val.alpha !== undefined) {
      if (typeof val.alpha !== 'number' || !Number.isFinite(val.alpha) || val.alpha < 0 || val.alpha > 1) {
        throw new Error(`Invalid alpha for ${name}: ${JSON.stringify(val.alpha)} (expected 0..1)`);
      }
      alpha = Math.round(val.alpha * 10000) / 10000;
    }
  }
  if (!hex6) {
    throw new Error(`Invalid extended color for ${name}: ${JSON.stringify(val)}`);
  }
  const aByte = Math.round(alpha * 255).toString(16).padStart(2, '0').toUpperCase();
  const rgb = hex6.slice(1);
  const r = Number.parseInt(rgb.slice(0, 2), 16);
  const g = Number.parseInt(rgb.slice(2, 4), 16);
  const b = Number.parseInt(rgb.slice(4, 6), 16);
  return {
    hex6,
    alpha,
    argbHex: `${aByte}${rgb}`,
    harmonyHex: alpha === 1 ? hex6 : `#${aByte}${rgb}`,
    css: alpha === 1 ? hex6 : `rgba(${r}, ${g}, ${b}, ${alpha})`,
  };
}

function stripOuterQuotes(s) {
  const t = s.trim();
  if (t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")))) {
    return t.slice(1, -1).replace(/\\(["'\\])/g, '$1');
  }
  return t;
}

function unwrapCssVarFallback(item, name) {
  const t = item.trim();
  if (!/^var\s*\(/i.test(t) || !t.endsWith(')')) return stripOuterQuotes(t);
  const openIdx = t.indexOf('(');
  const inner = t.slice(openIdx + 1, -1);
  let quote = null;
  let depth = 0;
  let commaIdx = -1;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote) {
      if (ch === '\\' && i + 1 < inner.length) i++;
      else if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
    } else if (ch === ',' && depth === 0) {
      commaIdx = i;
      break;
    }
  }
  if (commaIdx === -1) {
    throw new Error(`CSS var() in fontFamily "${name}" requires a fallback family for native targets: ${JSON.stringify(t)}`);
  }
  const fallback = inner.slice(commaIdx + 1).trim();
  if (!fallback) {
    throw new Error(`CSS var() in fontFamily "${name}" has an empty fallback: ${JSON.stringify(t)}`);
  }
  return unwrapCssVarFallback(fallback, name);
}

export function parseFontFamilyStack(val, name) {
  let parts = [];
  if (Array.isArray(val)) {
    if (val.length === 0 || val.some((f) => typeof f !== 'string' || f.trim() === '')) {
      throw new Error(`Invalid fontFamily stack for ${name}: ${JSON.stringify(val)}`);
    }
    parts = val.map((f) => f.trim());
  } else if (typeof val === 'string' && val.trim() !== '') {
    let cur = '';
    let quote = null;
    let parenDepth = 0;
    for (let i = 0; i < val.length; i++) {
      const ch = val[i];
      if (quote) {
        cur += ch;
        if (ch === '\\' && i + 1 < val.length) {
          cur += val[++i];
        } else if (ch === quote) {
          quote = null;
        }
      } else if (ch === '"' || ch === "'") {
        quote = ch;
        cur += ch;
      } else if (ch === '(') {
        parenDepth++;
        cur += ch;
      } else if (ch === ')') {
        if (parenDepth === 0) throw new Error(`Unmatched ")" in fontFamily stack for ${name}: ${JSON.stringify(val)}`);
        parenDepth--;
        cur += ch;
      } else if (ch === ',' && parenDepth === 0) {
        if (cur.trim()) parts.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (quote) throw new Error(`Unterminated quote in fontFamily stack for ${name}: ${JSON.stringify(val)}`);
    if (parenDepth !== 0) throw new Error(`Unclosed "(" in fontFamily stack for ${name}: ${JSON.stringify(val)}`);
    if (cur.trim()) parts.push(cur.trim());
    parts = parts.map(stripOuterQuotes);
  }
  if (parts.length === 0) throw new Error(`Invalid empty fontFamily stack for ${name}`);
  const nativeStack = parts.map((p) => unwrapCssVarFallback(p, name));
  const css = parts.map((p) => (/^(?:[a-zA-Z0-9-]+|var\(.+\))$/.test(p) ? p : `"${p.replace(/["\\]/g, '\\$&')}"`)).join(', ');
  return { stack: parts, nativeStack, css };
}

export function parseFontWeight(val, name) {
  const num = typeof val === 'string' && /^\d+$/.test(val.trim()) ? Number.parseInt(val.trim(), 10) : val;
  if (!Number.isInteger(num) || num < 100 || num > 900) {
    throw new Error(`Invalid fontWeight for ${name}: ${JSON.stringify(val)} (expected integer 100..900)`);
  }
  return num;
}

export function parseEasing(val, name) {
  if (typeof val !== 'string') throw new Error(`Invalid easing for ${name}: ${JSON.stringify(val)}`);
  const s = val.trim();
  const m = CUBIC_BEZIER_RE.exec(s);
  if (!m) throw new Error(`Invalid easing curve for ${name}: ${JSON.stringify(val)} (expected cubic-bezier(x1, y1, x2, y2))`);
  const [x1, y1, x2, y2] = m.slice(1).map(Number);
  if (![x1, y1, x2, y2].every(Number.isFinite) || x1 < 0 || x1 > 1 || x2 < 0 || x2 > 1) {
    throw new Error(`Invalid cubic-bezier control points for ${name}: ${JSON.stringify(val)} (x1 and x2 must be in [0, 1])`);
  }
  return { x1, y1, x2, y2, css: `cubic-bezier(${x1}, ${y1}, ${x2}, ${y2})` };
}

export function parseShadowLayers(val, name) {
  if (!Array.isArray(val) || val.length === 0) {
    throw new Error(`Invalid shadow layer array for ${name}: expected non-empty array`);
  }
  const layers = val.map((layer, idx) => {
    if (!isPlainObject(layer)) throw new Error(`Invalid shadow layer ${name}[${idx}]: expected object`);
    const x = parseExtendedDimension(layer.x ?? 0, `${name}[${idx}].x`, { allowNegative: true, allowedUnits: new Set(['px', 'rem', 'em', '']), defaultUnit: 'px' });
    const y = parseExtendedDimension(layer.y ?? 0, `${name}[${idx}].y`, { allowNegative: true, allowedUnits: new Set(['px', 'rem', 'em', '']), defaultUnit: 'px' });
    const blur = parseExtendedDimension(layer.blur ?? 0, `${name}[${idx}].blur`, { allowNegative: false, allowedUnits: new Set(['px', 'rem', 'em', '']), defaultUnit: 'px' });
    const spread = parseExtendedDimension(layer.spread ?? 0, `${name}[${idx}].spread`, { allowNegative: true, allowedUnits: new Set(['px', 'rem', 'em', '']), defaultUnit: 'px' });
    const color = parseExtendedColor(layer.color, `${name}[${idx}].color`);
    return { x, y, blur, spread, color, css: `${x.css} ${y.css} ${blur.css} ${spread.css} ${color.css}` };
  });
  return { layers, css: layers.map((l) => l.css).join(', ') };
}

export function parseOpacity(val, name) {
  if (typeof val !== 'number' || !Number.isFinite(val) || val < 0 || val > 1) {
    throw new Error(`Invalid opacity for ${name}: ${JSON.stringify(val)} (expected finite number in 0..1)`);
  }
  return val === 0 ? 0 : val;
}

const THICKNESS_KEYS = Object.freeze(['top', 'right', 'bottom', 'left']);
const CORNER_RADIUS_KEYS = Object.freeze(['topLeft', 'topRight', 'bottomRight', 'bottomLeft']);

function parsePxOrZero(val, name) {
  const normalized = typeof val === 'string' && val.trim() === '0' ? 0 : (typeof val === 'string' ? val.trim() : val);
  return parsePxNumber(normalized, name);
}

export function parseThickness(val, name) {
  let top;
  let right;
  let bottom;
  let left;
  if (typeof val === 'number') {
    const n = parsePxNumber(val, name);
    top = n; right = n; bottom = n; left = n;
  } else if (typeof val === 'string') {
    const trimmed = val.trim();
    if (!trimmed) throw new Error(`Invalid empty thickness for ${name}`);
    const parts = trimmed.split(/\s+/);
    if (parts.length === 1) {
      const n = parsePxOrZero(parts[0], name);
      top = n; right = n; bottom = n; left = n;
    } else if (parts.length === 2) {
      const vert = parsePxOrZero(parts[0], `${name}[vertical]`);
      const horiz = parsePxOrZero(parts[1], `${name}[horizontal]`);
      top = vert; right = horiz; bottom = vert; left = horiz;
    } else if (parts.length === 4) {
      top = parsePxOrZero(parts[0], `${name}.top`);
      right = parsePxOrZero(parts[1], `${name}.right`);
      bottom = parsePxOrZero(parts[2], `${name}.bottom`);
      left = parsePxOrZero(parts[3], `${name}.left`);
    } else {
      throw new Error(`Invalid thickness shorthand for ${name}: ${JSON.stringify(val)} (expected "Npx", "Vpx Hpx", or "Tpx Rpx Bpx Lpx")`);
    }
  } else if (isPlainObject(val)) {
    if (Object.hasOwn(val, 'value') && Object.hasOwn(val, 'unit')) {
      const n = parsePxNumber(val, name);
      top = n; right = n; bottom = n; left = n;
    } else {
      for (const k of Object.keys(val)) {
        if (!THICKNESS_KEYS.includes(k)) {
          throw new Error(`Unknown key "${k}" in thickness "${name}" (expected top, right, bottom, left)`);
        }
      }
      for (const k of THICKNESS_KEYS) {
        if (!Object.hasOwn(val, k)) {
          throw new Error(`Missing key "${k}" in thickness "${name}" (expected top, right, bottom, left)`);
        }
      }
      top = parsePxOrZero(val.top, `${name}.top`);
      right = parsePxOrZero(val.right, `${name}.right`);
      bottom = parsePxOrZero(val.bottom, `${name}.bottom`);
      left = parsePxOrZero(val.left, `${name}.left`);
    }
  } else {
    throw new Error(`Invalid thickness for ${name}: ${JSON.stringify(val)}`);
  }
  const css = top === right && right === bottom && bottom === left
    ? `${top}px`
    : (top === bottom && left === right ? `${top}px ${right}px` : `${top}px ${right}px ${bottom}px ${left}px`);
  return { top, right, bottom, left, css };
}

export function parseCornerRadius(val, name) {
  let topLeft;
  let topRight;
  let bottomRight;
  let bottomLeft;
  if (typeof val === 'number' || typeof val === 'string') {
    const n = parsePxOrZero(val, name);
    topLeft = n; topRight = n; bottomRight = n; bottomLeft = n;
  } else if (isPlainObject(val)) {
    if (Object.hasOwn(val, 'value') && Object.hasOwn(val, 'unit')) {
      const n = parsePxNumber(val, name);
      topLeft = n; topRight = n; bottomRight = n; bottomLeft = n;
    } else {
      for (const k of Object.keys(val)) {
        if (!CORNER_RADIUS_KEYS.includes(k)) {
          throw new Error(`Unknown key "${k}" in cornerRadius "${name}" (expected topLeft, topRight, bottomRight, bottomLeft)`);
        }
      }
      for (const k of CORNER_RADIUS_KEYS) {
        if (!Object.hasOwn(val, k)) {
          throw new Error(`Missing key "${k}" in cornerRadius "${name}" (expected topLeft, topRight, bottomRight, bottomLeft)`);
        }
      }
      topLeft = parsePxOrZero(val.topLeft, `${name}.topLeft`);
      topRight = parsePxOrZero(val.topRight, `${name}.topRight`);
      bottomRight = parsePxOrZero(val.bottomRight, `${name}.bottomRight`);
      bottomLeft = parsePxOrZero(val.bottomLeft, `${name}.bottomLeft`);
    }
  } else {
    throw new Error(`Invalid cornerRadius for ${name}: ${JSON.stringify(val)}`);
  }
  const css = topLeft === topRight && topRight === bottomRight && bottomRight === bottomLeft
    ? `${topLeft}px`
    : `${topLeft}px ${topRight}px ${bottomRight}px ${bottomLeft}px`;
  return { topLeft, topRight, bottomRight, bottomLeft, css };
}

export function assertKeyParity(baseEntries, otherEntries, label) {
  const baseSet = new Set(baseEntries.map(([k]) => k));
  const otherSet = new Set(otherEntries.map(([k]) => k));
  for (const k of baseSet) {
    if (!otherSet.has(k)) throw new Error(`${label} parity mismatch: missing "${k}"`);
  }
  for (const k of otherSet) {
    if (!baseSet.has(k)) throw new Error(`${label} parity mismatch: extra "${k}"`);
  }
}

export function validateExtendedTokensDoc(tokens, themesMap = {}) {
  if (!isPlainObject(tokens)) throw new Error('contracts/tokens.json must be a JSON object');
  for (const topKey of Object.keys(tokens)) {
    if (!topKey.startsWith('$')) assertNotTier2('', topKey);
  }
  const space = extractExtendedGroup(tokens, tokens.space, 'space').map(([k, v]) => [k, parseExtendedDimension(v, `space.${k}`, { defaultUnit: 'px' })]);
  const radius = extractExtendedGroup(tokens, tokens.radius, 'radius').map(([k, v]) => [k, parseExtendedDimension(v, `radius.${k}`, { defaultUnit: 'px' })]);
  const shadow = tokens.shadow ? extractExtendedGroup(tokens, tokens.shadow, 'shadow').map(([k, v]) => [k, parseExtendedDimension(v, `shadow.${k}`, { defaultUnit: 'px' })]) : [];
  const fontSize = tokens.fontSize ? extractExtendedGroup(tokens, tokens.fontSize, 'fontSize').map(([k, v]) => [k, parseExtendedDimension(v, `fontSize.${k}`, { allowedUnits: new Set(['px', 'rem', 'em', '']), defaultUnit: 'px' })]) : [];
  if (!isPlainObject(tokens.color)) throw new Error('Missing color group in contracts/tokens.json');
  const lightColors = extractExtendedGroup(tokens, tokens.color.light, 'color.light').map(([k, v]) => [k, parseExtendedColor(v, `color.light.${k}`)]);
  const darkColors = extractExtendedGroup(tokens, tokens.color.dark, 'color.dark').map(([k, v]) => [k, parseExtendedColor(v, `color.dark.${k}`)]);
  assertKeyParity(lightColors, darkColors, 'color.dark');
  const highContrastColors = tokens.color.highContrast
    ? extractExtendedGroup(tokens, tokens.color.highContrast, 'color.highContrast').map(([k, v]) => [k, parseExtendedColor(v, `color.highContrast.${k}`)])
    : [];
  if (highContrastColors.length > 0) assertKeyParity(lightColors, highContrastColors, 'color.highContrast');

  const themes = [];
  const seenThemeNorms = new Map();
  for (const themeName of Object.keys(themesMap).sort(cmpCodeUnit)) {
    if (!/^[a-zA-Z][a-zA-Z0-9_-]*$/.test(themeName)) {
      throw new Error(`Invalid theme name "${themeName}": expected /^[a-zA-Z][a-zA-Z0-9_-]*$/`);
    }
    const normTheme = themeName.replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
    if (seenThemeNorms.has(normTheme)) {
      throw new Error(`Duplicate normalized theme/palette name "${themeName}" collides with "${seenThemeNorms.get(normTheme)}"`);
    }
    seenThemeNorms.set(normTheme, themeName);
    assertNotTier2('themes', themeName);
    const tDoc = themesMap[themeName];
    if (!isPlainObject(tDoc) || !isPlainObject(tDoc.color)) {
      throw new Error(`Theme "${themeName}" must contain a "color" object`);
    }
    for (const topKey of Object.keys(tDoc)) {
      if (topKey.startsWith('$') || THEME_META_KEYS.has(topKey) || topKey === 'color') continue;
      throw new Error(`Theme "${themeName}" may only override color tokens (disallowed top-level group "${topKey}")`);
    }
    const entries = extractExtendedGroup(tDoc, tDoc.color, `themes.${themeName}.color`).map(([k, v]) => [k, parseExtendedColor(v, `themes.${themeName}.color.${k}`)]);
    assertKeyParity(lightColors, entries, `themes.${themeName}.color`);
    themes.push([themeName, entries]);
  }

  let motion = [];
  let easing = [];
  if (tokens.motion) {
    if (!isPlainObject(tokens.motion)) throw new Error('Invalid motion group');
    const durObj = {};
    let easingObj = null;
    for (const [k, v] of Object.entries(tokens.motion)) {
      if (k === 'easing') easingObj = v;
      else durObj[k] = v;
    }
    motion = extractExtendedGroup(tokens, durObj, 'motion').map(([k, v]) => [k, parseDurationMs(v, `motion.${k}`)]);
    if (easingObj !== null) {
      easing = extractExtendedGroup(tokens, easingObj, 'motion.easing').map(([k, v]) => [k, parseEasing(v, `motion.easing.${k}`)]);
    }
  }

  const typography = { fontFamily: [], fontSize: [], fontWeight: [], lineHeight: [], letterSpacing: [], measure: [] };
  if (tokens.typography) {
    if (!isPlainObject(tokens.typography)) throw new Error('Invalid typography group');
    const ty = tokens.typography;
    if (ty.fontFamily) typography.fontFamily = extractExtendedGroup(tokens, ty.fontFamily, 'typography.fontFamily').map(([k, v]) => [k, parseFontFamilyStack(v, `typography.fontFamily.${k}`)]);
    if (ty.fontSize) typography.fontSize = extractExtendedGroup(tokens, ty.fontSize, 'typography.fontSize').map(([k, v]) => [k, parseExtendedDimension(v, `typography.fontSize.${k}`, { allowedUnits: new Set(['px', 'rem', 'em', '']), defaultUnit: 'px' })]);
    if (ty.fontWeight) typography.fontWeight = extractExtendedGroup(tokens, ty.fontWeight, 'typography.fontWeight').map(([k, v]) => [k, parseFontWeight(v, `typography.fontWeight.${k}`)]);
    if (ty.lineHeight) typography.lineHeight = extractExtendedGroup(tokens, ty.lineHeight, 'typography.lineHeight').map(([k, v]) => [k, parseExtendedDimension(v, `typography.lineHeight.${k}`, { allowedUnits: new Set(['px', 'rem', 'em', '']) })]);
    if (ty.letterSpacing) typography.letterSpacing = extractExtendedGroup(tokens, ty.letterSpacing, 'typography.letterSpacing').map(([k, v]) => [k, parseExtendedDimension(v, `typography.letterSpacing.${k}`, { allowNegative: true, allowedUnits: new Set(['px', 'rem', 'em', '']), defaultUnit: 'px' })]);
    if (ty.measure) typography.measure = extractExtendedGroup(tokens, ty.measure, 'typography.measure').map(([k, v]) => [k, parseExtendedDimension(v, `typography.measure.${k}`, { allowedUnits: new Set(['ch', 'ic', 'em', 'rem', 'px']) })]);
  }

  const border = tokens.border ? extractExtendedGroup(tokens, tokens.border, 'border').map(([k, v]) => [k, parseExtendedDimension(v, `border.${k}`, { allowedUnits: new Set(['px', 'rem', 'em', '']), defaultUnit: 'px' })]) : [];
  let shadowsLight = [];
  let shadowsDark = [];
  if (tokens.shadows) {
    if (!isPlainObject(tokens.shadows)) throw new Error('Invalid shadows group');
    shadowsLight = extractExtendedGroup(tokens, tokens.shadows.light, 'shadows.light').map(([k, v]) => [k, parseShadowLayers(v, `shadows.light.${k}`)]);
    shadowsDark = extractExtendedGroup(tokens, tokens.shadows.dark, 'shadows.dark').map(([k, v]) => [k, parseShadowLayers(v, `shadows.dark.${k}`)]);
    assertKeyParity(shadowsLight, shadowsDark, 'shadows.dark');
  }
  const density = tokens.density ? extractExtendedGroup(tokens, tokens.density, 'density').map(([k, v]) => {
    const num = typeof v === 'number' ? v : Number(v);
    if (!Number.isFinite(num) || num <= 0) throw new Error(`Invalid density multiplier for density.${k}: ${JSON.stringify(v)}`);
    return [k, num];
  }) : [];
  const opacity = tokens.opacity
    ? extractExtendedGroup(tokens, tokens.opacity, 'opacity').map(([k, v]) => [k, parseOpacity(v, `opacity.${k}`)])
    : [];
  const thickness = tokens.thickness
    ? extractExtendedGroup(tokens, tokens.thickness, 'thickness').map(([k, v]) => [k, parseThickness(v, `thickness.${k}`)])
    : [];
  const cornerRadius = tokens.cornerRadius
    ? extractExtendedGroup(tokens, tokens.cornerRadius, 'cornerRadius').map(([k, v]) => [k, parseCornerRadius(v, `cornerRadius.${k}`)])
    : [];
  const zIndex = tokens.zIndex ? extractExtendedGroup(tokens, tokens.zIndex, 'zIndex').map(([k, v]) => {
    if (!Number.isInteger(v)) throw new Error(`Invalid integer zIndex for zIndex.${k}: ${JSON.stringify(v)}`);
    return [k, v];
  }) : [];
  const breakpoints = tokens.breakpoints ? extractExtendedGroup(tokens, tokens.breakpoints, 'breakpoints').map(([k, v]) => [k, parseExtendedDimension(v, `breakpoints.${k}`, { allowedUnits: new Set(['px', 'rem', 'em', '']), defaultUnit: 'px' })]) : [];
  const densityTiers = extractDensityTiers(tokens, tokens.densityTiers);

  return {
    space,
    radius,
    shadow,
    fontSize,
    motion,
    easing,
    typography,
    border,
    shadowsLight,
    shadowsDark,
    density,
    densityTiers,
    opacity,
    thickness,
    cornerRadius,
    zIndex,
    breakpoints,
    lightColors,
    darkColors,
    highContrastColors,
    themes,
  };
}

export function extractDensityTiers(root, rawTiers) {
  if (rawTiers === undefined) return [];
  if (!isPlainObject(rawTiers)) throw new Error('Invalid densityTiers group: expected object');
  const present = [];
  for (const key of Object.keys(rawTiers)) {
    if (key.startsWith('$')) continue;
    if (!DENSITY_TIER_SET.has(key)) {
      throw new Error(`Invalid densityTiers key "${key}" (allowed: ${DENSITY_TIER_ORDER.join(', ')})`);
    }
    present.push(key);
  }
  if (present.length === 0) throw new Error('densityTiers must declare at least one tier (compact, balanced, comfortable)');
  const ordered = DENSITY_TIER_ORDER.filter((t) => present.includes(t));
  const tiers = [];
  for (const tierName of ordered) {
    const obj = rawTiers[tierName];
    if (!isPlainObject(obj)) throw new Error(`densityTiers.${tierName} must be an object`);
    for (const k of Object.keys(obj)) {
      if (k.startsWith('$')) continue;
      if (!DENSITY_TIER_KEYS.has(k)) {
        throw new Error(`Invalid key "${k}" in densityTiers.${tierName} (allowed: scale, space, radius, fontSize)`);
      }
    }
    let scale = null;
    if (Object.hasOwn(obj, 'scale')) {
      const sNode = obj.scale;
      let rawScale = sNode;
      if (isPlainObject(sNode) && Object.hasOwn(sNode, '$value')) {
        if (Object.hasOwn(sNode, '$type') && sNode.$type !== 'number') {
          throw new Error(`Invalid $type ${JSON.stringify(sNode.$type)} for densityTiers.${tierName}.scale`);
        }
        const resolved = resolveTokenRef(root, sNode.$value, new Set(), 'number');
        if (resolved.type !== null && resolved.type !== 'number') {
          throw new Error(`Incompatible $type ${JSON.stringify(resolved.type)} for densityTiers.${tierName}.scale`);
        }
        rawScale = resolved.value;
      }
      if (typeof rawScale !== 'number' || !Number.isFinite(rawScale) || rawScale <= 0) {
        throw new Error(`Invalid positive finite scale for densityTiers.${tierName}.scale: ${JSON.stringify(rawScale)}`);
      }
      scale = rawScale;
    }
    const space = Object.hasOwn(obj, 'space')
      ? extractExtendedGroup(root, obj.space, 'space').map(([k, v]) => [k, parseExtendedDimension(v, `densityTiers.${tierName}.space.${k}`, { defaultUnit: 'px' })])
      : [];
    const radius = Object.hasOwn(obj, 'radius')
      ? extractExtendedGroup(root, obj.radius, 'radius').map(([k, v]) => [k, parseExtendedDimension(v, `densityTiers.${tierName}.radius.${k}`, { defaultUnit: 'px' })])
      : [];
    const fontSize = Object.hasOwn(obj, 'fontSize')
      ? extractExtendedGroup(root, obj.fontSize, 'fontSize').map(([k, v]) => [k, parseExtendedDimension(v, `densityTiers.${tierName}.fontSize.${k}`, { allowedUnits: new Set(['px', 'rem', 'em', '']), defaultUnit: 'px' })])
      : [];
    if (scale === null && space.length === 0 && radius.length === 0 && fontSize.length === 0) {
      throw new Error(`densityTiers.${tierName} must define at least one of scale, space, radius, fontSize`);
    }
    tiers.push({
      id: tierName,
      hasScale: scale !== null,
      scale,
      hasSpace: Object.hasOwn(obj, 'space'),
      space,
      hasRadius: Object.hasOwn(obj, 'radius'),
      radius,
      hasFontSize: Object.hasOwn(obj, 'fontSize'),
      fontSize,
    });
  }
  const base = tiers[0];
  for (let i = 1; i < tiers.length; i++) {
    const t = tiers[i];
    if (t.hasScale !== base.hasScale) {
      throw new Error(`densityTiers parity mismatch: scale presence differs between "${base.id}" and "${t.id}"`);
    }
    if (t.hasSpace !== base.hasSpace) {
      throw new Error(`densityTiers parity mismatch: space presence differs between "${base.id}" and "${t.id}"`);
    }
    if (base.hasSpace) assertKeyParity(base.space, t.space, `densityTiers.${t.id}.space`);
    if (t.hasRadius !== base.hasRadius) {
      throw new Error(`densityTiers parity mismatch: radius presence differs between "${base.id}" and "${t.id}"`);
    }
    if (base.hasRadius) assertKeyParity(base.radius, t.radius, `densityTiers.${t.id}.radius`);
    if (t.hasFontSize !== base.hasFontSize) {
      throw new Error(`densityTiers parity mismatch: fontSize presence differs between "${base.id}" and "${t.id}"`);
    }
    if (base.hasFontSize) assertKeyParity(base.fontSize, t.fontSize, `densityTiers.${t.id}.fontSize`);
  }
  return tiers;
}

