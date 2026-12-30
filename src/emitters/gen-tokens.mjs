/**
 * Zero-dependency W3C DTCG 2025.10 Tier-1 design token compiler (Decision #398).
 * Accepts DTCG string dimensions/durations and `{ value, unit }` objects, validates
 * `$type`, rejects Tier-2 OS chrome (including inside references), negative dimensions,
 * non-opaque alpha, unsafe/colliding keys, and uses shared CSS/Harmony helpers.
 */

import { FORBIDDEN_TIER2_TOKEN_PREFIXES, resolvePaths } from '../kernel/constants.mjs';
import { generatedBanner } from '../kernel/hash.mjs';
import {
  HARMONY_HEX_RE,
  HARMONY_OHOS_RE,
  camelToKebab,
  camelToPascal,
  camelToSnake,
  cmpCodeUnit,
  escapeTargetString,
  isPlainObject,
  renderCssVars,
  safeAppPrefix,
  safeIdent,
  safeKotlinPkg,
  safeTypeName,
  toPascal,
  toSnakeUpper,
} from '../kernel/utils.mjs';

const SAFE_TOKEN_KEY_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
const EXTENDED_TOKEN_KEY_RE = /^[a-zA-Z_][a-zA-Z0-9_-]*$/;
const EXTENDED_DIM_UNITS = new Set(['px', 'rem', 'em', 'ch', 'ic', 'dvh', 'vw', '']);
const CUBIC_BEZIER_RE = /^cubic-bezier\(\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\)$/;
const MAX_INT32_MS = 2147483647;
const DENSITY_TIER_ORDER = Object.freeze(['compact', 'balanced', 'comfortable']);
const DENSITY_TIER_SET = new Set(DENSITY_TIER_ORDER);
const DENSITY_TIER_KEYS = new Set(['scale', 'space', 'radius', 'fontSize']);
const THEME_META_KEYS = new Set(['schema', 'sources', 'version', 'name', 'summary', 'description', 'license', 'private']);
const CONTRAST_TOP_KEYS = new Set(['$meta', '$schema', 'schema_version', 'summary', 'description', 'pairs']);
const CONTRAST_PAIR_KEYS = new Set(['id', 'fg', 'bg', 'kind', 'size', 'level', 'min_ratio', 'scopes']);
const CONTRAST_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/;
const fmtRustFloat = (n) => {
  const s = String(n);
  return s.includes('.') || s.includes('e') || s.includes('E') ? s : `${s}.0`;
};
const GROUP_EXPECTED_TYPES = Object.freeze({
  space: new Set(['dimension']),
  radius: new Set(['dimension']),
  shadow: new Set(['dimension']),
  fontSize: new Set(['dimension']),
  motion: new Set(['duration']),
  'color.light': new Set(['color']),
  'color.dark': new Set(['color']),
});

function assertNotTier2(groupName, key) {
  const normalized = `${groupName}${key}`.replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
  const keyNorm = key.replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
  for (const prefix of FORBIDDEN_TIER2_TOKEN_PREFIXES) {
    if (keyNorm.startsWith(prefix) || normalized.includes(prefix)) {
      throw new Error(
        `Tier-2 OS chrome token forbidden in contracts/tokens.json: "${groupName}.${key}" (matched "${prefix}"). Keep OS chrome native.`
      );
    }
  }
}

export function resolveTokenRef(root, rawValue, seen = new Set(), inheritedType = null) {
  if (typeof rawValue !== 'string') return { value: rawValue, type: inheritedType };
  const m = rawValue.match(/^\{([^}]+)\}$/);
  if (!m) return { value: rawValue, type: inheritedType };
  if (seen.has(m[1])) throw new Error(`Circular token reference: ${rawValue}`);
  seen.add(m[1]);
  let cur = root;
  let targetType = null;
  for (const p of m[1].split('.')) {
    assertNotTier2('ref', p);
    if (!isPlainObject(cur) || !Object.hasOwn(cur, p)) throw new Error(`Unresolved token reference: ${rawValue}`);
    cur = cur[p];
    if (isPlainObject(cur) && Object.hasOwn(cur, '$type')) {
      if (typeof cur.$type !== 'string') throw new Error(`Invalid non-string $type in ${rawValue}`);
      targetType = cur.$type;
    }
  }
  if (inheritedType !== null && targetType !== null && targetType !== inheritedType) {
    throw new Error(`Incompatible token alias $type ${JSON.stringify(targetType)} (expected ${JSON.stringify(inheritedType)}) in ${rawValue}`);
  }
  if (isPlainObject(cur) && Object.hasOwn(cur, '$value')) {
    return resolveTokenRef(root, cur.$value, seen, targetType ?? inheritedType);
  }
  throw new Error(`Token reference ${rawValue} did not resolve to a token with $value`);
}

function checkGroupCollisions(entries, groupName) {
  const forms = new Map();
  for (const [k] of entries) {
    for (const [label, norm] of [
      ['lower', k.toLowerCase()],
      ['kebab', camelToKebab(k)],
      ['snake', camelToSnake(k)],
      ['pascal', camelToPascal(k)],
      ['safe', safeIdent(k)],
    ]) {
      const slot = `${label}:${norm}`;
      if (forms.has(slot) && forms.get(slot) !== k) {
        throw new Error(`Token key collision in "${groupName}": "${forms.get(slot)}" and "${k}" collide (${slot})`);
      }
      forms.set(slot, k);
    }
  }
}

export function extractGroup(root, groupObj, groupName, inheritedType = null) {
  if (!isPlainObject(groupObj)) {
    throw new Error(`Missing or invalid token group "${groupName}"`);
  }
  const allowedTypes = GROUP_EXPECTED_TYPES[groupName] ?? null;
  let groupType = inheritedType;
  if (Object.hasOwn(groupObj, '$type')) {
    if (typeof groupObj.$type !== 'string' || groupObj.$type.length === 0) {
      throw new Error(`Invalid group $type ${JSON.stringify(groupObj.$type)} for "${groupName}"`);
    }
    groupType = groupObj.$type;
  }
  if (groupType && allowedTypes && !allowedTypes.has(groupType)) {
    throw new Error(`Invalid group $type ${JSON.stringify(groupType)} for "${groupName}"`);
  }
  const entries = [];
  for (const key of Object.keys(groupObj).sort()) {
    if (key.startsWith('$')) continue;
    if (!SAFE_TOKEN_KEY_RE.test(key)) {
      throw new Error(`Invalid token key "${groupName}.${key}": expected /^[a-zA-Z_][a-zA-Z0-9_]*$/`);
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
  checkGroupCollisions(entries, groupName);
  return entries;
}

export function parsePxNumber(val, name) {
  let num = NaN;
  if (typeof val === 'number') {
    num = val;
  } else if (isPlainObject(val) && typeof val.value === 'number' && val.unit === 'px') {
    num = val.value;
  } else if (typeof val === 'string') {
    const m = val.match(/^(-?\d+(?:\.\d+)?)px$/);
    if (m) num = Number(m[1]);
  }
  if (!Number.isFinite(num) || num < 0) {
    throw new Error(`Invalid non-negative px dimension for ${name}: ${JSON.stringify(val)}`);
  }
  return num === 0 ? 0 : num;
}

export function parseDurationMs(val, name) {
  let raw = NaN;
  if (typeof val === 'number') raw = val;
  else if (isPlainObject(val) && typeof val.value === 'number') {
    if (val.unit === 'ms') raw = val.value;
    else if (val.unit === 's') raw = val.value * 1000;
  } else if (typeof val === 'string') {
    const ms = val.match(/^(\d+(?:\.\d+)?)ms$/);
    if (ms) raw = Number(ms[1]);
    const sec = val.match(/^(\d+(?:\.\d+)?)s$/);
    if (sec) raw = Number(sec[1]) * 1000;
  }
  const num = Number.isFinite(raw) && raw >= 0 ? Math.round(raw) : NaN;
  if (!Number.isFinite(num) || num < 0 || num > MAX_INT32_MS) {
    throw new Error(`Invalid duration for ${name}: ${JSON.stringify(val)} (expected 0..${MAX_INT32_MS}ms)`);
  }
  return num;
}

export function parseHexColor(val, name) {
  if (typeof val === 'string' && /^#[0-9A-Fa-f]{6}$/.test(val)) return val.toUpperCase();
  if (isPlainObject(val) && typeof val.hex === 'string' && /^#[0-9A-Fa-f]{6}$/.test(val.hex)) {
    if (val.alpha !== undefined && val.alpha !== 1) {
      throw new Error(`Non-opaque alpha unsupported for ${name}: ${JSON.stringify(val.alpha)}`);
    }
    return val.hex.toUpperCase();
  }
  throw new Error(`Invalid 6-digit hex color for ${name}: ${JSON.stringify(val)}`);
}

function validateColorParity(lightColors, darkColors) {
  const lightSet = new Set(lightColors.map(([k]) => k));
  const darkSet = new Set(darkColors.map(([k]) => k));
  for (const k of lightSet) {
    if (!darkSet.has(k)) throw new Error(`Dark color parity mismatch: missing color.dark.${k}`);
  }
  for (const k of darkSet) {
    if (!lightSet.has(k)) throw new Error(`Dark color parity mismatch: extra color.dark.${k} not in color.light`);
  }
}

function validateTokensDoc(tokens) {
  if (!isPlainObject(tokens)) throw new Error('contracts/tokens.json must be a JSON object');
  for (const topKey of Object.keys(tokens)) {
    if (!topKey.startsWith('$')) assertNotTier2('', topKey);
  }
  const space = extractGroup(tokens, tokens.space, 'space');
  const radius = extractGroup(tokens, tokens.radius, 'radius');
  const shadow = extractGroup(tokens, tokens.shadow, 'shadow');
  const fontSize = extractGroup(tokens, tokens.fontSize, 'fontSize');
  const motion = extractGroup(tokens, tokens.motion, 'motion');
  if (!isPlainObject(tokens.color)) throw new Error('Missing color group in contracts/tokens.json');
  let colorType = null;
  if (Object.hasOwn(tokens.color, '$type')) {
    if (typeof tokens.color.$type !== 'string' || tokens.color.$type.length === 0) throw new Error(`Invalid group $type ${JSON.stringify(tokens.color.$type)} for "color"`);
    colorType = tokens.color.$type;
  }
  const lightColors = extractGroup(tokens, tokens.color.light, 'color.light', colorType);
  const darkColors = extractGroup(tokens, tokens.color.dark, 'color.dark', colorType);
  validateColorParity(lightColors, darkColors);
  return { space, radius, shadow, fontSize, motion, lightColors, darkColors };
}

function highContrastSystemColorFor(key) {
  const k = String(key).replace(/[-_]+([a-zA-Z0-9])/g, (_, ch) => ch.toUpperCase()).replace(/-/g, '');
  if (/^onPrimary|^onSecondary|^onTertiary|^onError/.test(k)) return 'SystemColorHighlightTextColor';
  if (/^primary|^secondary|^tertiary|^error/.test(k)) return 'SystemColorHighlightColor';
  if (/^onBackground|^onSurface|^foreground/.test(k)) return 'SystemColorWindowTextColor';
  if (/^outline/.test(k)) return 'SystemColorGrayTextColor';
  return 'SystemColorWindowColor';
}

const cssOpts = { parsePx: parsePxNumber, parseMs: parseDurationMs, parseHex: parseHexColor };

function renderSwift(parsed, typeName, banner) {
  return [
    banner, 'import CoreGraphics', '', `public enum ${typeName}Tokens {`,
    '    public enum Space {', ...parsed.space.map(([k, v]) => `        public static let ${safeIdent(k)}: CGFloat = ${parsePxNumber(v, `space.${k}`)}`), '    }',
    '    public enum Radius {', ...parsed.radius.map(([k, v]) => `        public static let ${safeIdent(k)}: CGFloat = ${parsePxNumber(v, `radius.${k}`)}`), '    }',
    '    public enum Shadow {', ...parsed.shadow.map(([k, v]) => `        public static let ${safeIdent(k)}: CGFloat = ${parsePxNumber(v, `shadow.${k}`)}`), '    }',
    '    public enum FontSize {', ...parsed.fontSize.map(([k, v]) => `        public static let ${safeIdent(k)}: CGFloat = ${parsePxNumber(v, `fontSize.${k}`)}`), '    }',
    '    public enum MotionMs {', ...parsed.motion.map(([k, v]) => `        public static let ${safeIdent(k)}: Int = ${parseDurationMs(v, `motion.${k}`)}`), '    }',
    '    public enum LightColorHex {', ...parsed.lightColors.map(([k, v]) => `        public static let ${safeIdent(k)}: UInt32 = 0x${parseHexColor(v, `color.light.${k}`).slice(1)}`), '    }',
    '    public enum DarkColorHex {', ...parsed.darkColors.map(([k, v]) => `        public static let ${safeIdent(k)}: UInt32 = 0x${parseHexColor(v, `color.dark.${k}`).slice(1)}`), '    }',
    '}', '',
  ].join('\n');
}

function renderKotlin(parsed, typeName, pkgSlug, banner) {
  return [
    banner, `package com.spina.${pkgSlug}.generated`, '', `object ${typeName}Tokens {`,
    '    object Space {', ...parsed.space.map(([k, v]) => `        const val ${safeIdent(k)}: Float = ${parsePxNumber(v, `space.${k}`)}f`), '    }',
    '    object Radius {', ...parsed.radius.map(([k, v]) => `        const val ${safeIdent(k)}: Float = ${parsePxNumber(v, `radius.${k}`)}f`), '    }',
    '    object Shadow {', ...parsed.shadow.map(([k, v]) => `        const val ${safeIdent(k)}: Float = ${parsePxNumber(v, `shadow.${k}`)}f`), '    }',
    '    object FontSize {', ...parsed.fontSize.map(([k, v]) => `        const val ${safeIdent(k)}: Float = ${parsePxNumber(v, `fontSize.${k}`)}f`), '    }',
    '    object MotionMs {', ...parsed.motion.map(([k, v]) => `        const val ${safeIdent(k)}: Long = ${parseDurationMs(v, `motion.${k}`)}L`), '    }',
    '    object LightColors {', ...parsed.lightColors.map(([k, v]) => `        const val ${safeIdent(k)}: Long = 0xFF${parseHexColor(v, `color.light.${k}`).slice(1)}L`), '    }',
    '    object DarkColors {', ...parsed.darkColors.map(([k, v]) => `        const val ${safeIdent(k)}: Long = 0xFF${parseHexColor(v, `color.dark.${k}`).slice(1)}L`), '    }',
    '}', '',
  ].join('\n');
}

function renderHarmony(parsed, typeName, banner) {
  const cname = (k) => `spina_${camelToSnake(k)}`;
  const ets = [
    banner, `// HarmonyOS NEXT Tier-1 semantic tokens using $r('app.color.*') with dark/color.json parity.`,
    `export class ${typeName}ColorTokens {`, ...parsed.lightColors.map(([k]) => `  static readonly ${safeIdent(k)}: Resource = $r('app.color.${cname(k)}');`), '}',
    `export class ${typeName}SpaceTokens {`, ...parsed.space.map(([k, v]) => `  static readonly ${safeIdent(k)}: number = ${parsePxNumber(v, `space.${k}`)};`), '}',
    `export class ${typeName}RadiusTokens {`, ...parsed.radius.map(([k, v]) => `  static readonly ${safeIdent(k)}: number = ${parsePxNumber(v, `radius.${k}`)};`), '}',
    `export class ${typeName}ShadowTokens {`, ...parsed.shadow.map(([k, v]) => `  static readonly ${safeIdent(k)}: number = ${parsePxNumber(v, `shadow.${k}`)};`), '}',
    `export class ${typeName}FontTokens {`, ...parsed.fontSize.map(([k, v]) => `  static readonly ${safeIdent(k)}: number = ${parsePxNumber(v, `fontSize.${k}`)};`), '}',
    `export class ${typeName}MotionTokens {`, ...parsed.motion.map(([k, v]) => `  static readonly ${safeIdent(k)}: number = ${parseDurationMs(v, `motion.${k}`)};`), '}', '',
  ].join('\n');
  if (HARMONY_HEX_RE.test(ets)) throw new Error('HarmonyOS invariant violated: generated ArkTS tokens contain raw quoted hex color string');
  if (HARMONY_OHOS_RE.test(ets)) throw new Error('HarmonyOS invariant violated: generated ArkTS tokens contain legacy ohos_id_*');
  return {
    ets,
    baseColorJson: JSON.stringify({ color: parsed.lightColors.map(([k, v]) => ({ name: cname(k), value: parseHexColor(v, `color.light.${k}`) })) }, null, 2) + '\n',
    darkColorJson: JSON.stringify({ color: parsed.darkColors.map(([k, v]) => ({ name: cname(k), value: parseHexColor(v, `color.dark.${k}`) })) }, null, 2) + '\n',
  };
}

function renderWinUIXaml(parsed, typeName, banner) {
  const dict = (key, colors, grp) => [
    `        <ResourceDictionary x:Key="${key}">`,
    ...colors.map(([k, v]) => `            <Color x:Key="${typeName}Color${camelToPascal(k)}">#FF${parseHexColor(v, `${grp}.${k}`).slice(1)}</Color>`),
    ...colors.map(([k]) => `            <SolidColorBrush x:Key="${typeName}Brush${camelToPascal(k)}" Color="{StaticResource ${typeName}Color${camelToPascal(k)}}" />`),
    '        </ResourceDictionary>',
  ];
  return [
    '<?xml version="1.0" encoding="utf-8"?>', banner,
    '<ResourceDictionary', '    xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"',
    '    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">',
    '    <ResourceDictionary.ThemeDictionaries>',
    ...dict('Light', parsed.lightColors, 'color.light'),
    ...dict('Dark', parsed.darkColors, 'color.dark'),
    '        <ResourceDictionary x:Key="HighContrast">',
    ...parsed.lightColors.map(([k]) => `            <Color x:Key="${typeName}Color${camelToPascal(k)}">{ThemeResource ${highContrastSystemColorFor(k)}}</Color>`),
    ...parsed.lightColors.map(([k]) => `            <SolidColorBrush x:Key="${typeName}Brush${camelToPascal(k)}" Color="{ThemeResource ${highContrastSystemColorFor(k)}}" />`),
    '        </ResourceDictionary>',
    '    </ResourceDictionary.ThemeDictionaries>',
    ...parsed.space.map(([k, v]) => `    <x:Double x:Key="${typeName}Space${camelToPascal(k)}">${parsePxNumber(v, `space.${k}`)}</x:Double>`),
    ...parsed.radius.map(([k, v]) => `    <x:Double x:Key="${typeName}Radius${camelToPascal(k)}">${parsePxNumber(v, `radius.${k}`)}</x:Double>`),
    ...parsed.shadow.map(([k, v]) => `    <x:Double x:Key="${typeName}Shadow${camelToPascal(k)}">${parsePxNumber(v, `shadow.${k}`)}</x:Double>`),
    ...parsed.fontSize.map(([k, v]) => `    <x:Double x:Key="${typeName}FontSize${camelToPascal(k)}">${parsePxNumber(v, `fontSize.${k}`)}</x:Double>`),
    ...parsed.motion.map(([k, v]) => `    <x:Int32 x:Key="${typeName}MotionMs${camelToPascal(k)}">${parseDurationMs(v, `motion.${k}`)}</x:Int32>`),
    '</ResourceDictionary>', '',
  ].join('\n');
}

export function generateTokens(config, tokensDoc, tokensSha256, options = {}) {
  if (config.contracts.tokens === 'none') return [];
  if (config.contracts.tokens === 'dtcg-extended') {
    return generateExtendedTokens(config, tokensDoc, tokensSha256, options);
  }
  const parsed = validateTokensDoc(tokensDoc);
  const typeName = safeTypeName(config.app_name);
  const pkgSlug = safeKotlinPkg(config.app_name);
  const appPrefix = safeAppPrefix(config.app_name);
  const platforms = new Set(config.platforms);
  const p = resolvePaths(config);
  const outputs = [];

  if (platforms.has('macos') || platforms.has('ios')) {
    outputs.push({ relPath: `${p.apple}/Generated/SpinaTokens.generated.swift`, content: renderSwift(parsed, typeName, generatedBanner(tokensSha256, 'slash', 'tokens')) });
  }
  if (platforms.has('android')) {
    outputs.push({ relPath: `${p.android}/generated/SpinaTokens.generated.kt`, content: renderKotlin(parsed, typeName, pkgSlug, generatedBanner(tokensSha256, 'slash', 'tokens')) });
  }
  if (platforms.has('harmony')) {
    const h = renderHarmony(parsed, typeName, generatedBanner(tokensSha256, 'slash', 'tokens'));
    outputs.push(
      { relPath: `${p.harmony}/generated/SpinaTokens.generated.ets`, content: h.ets },
      { relPath: `${p.harmony}/entry/src/main/resources/base/element/color.json`, content: h.baseColorJson },
      { relPath: `${p.harmony}/entry/src/main/resources/dark/element/color.json`, content: h.darkColorJson },
    );
  }
  if (platforms.has('windows')) {
    outputs.push({ relPath: `${p.windows}/Generated/SpinaTokens.generated.xaml`, content: renderWinUIXaml(parsed, typeName, generatedBanner(tokensSha256, 'xml', 'tokens')) });
  }
  if (platforms.has('linux')) {
    const linuxTarget = config.targets?.linux ?? 'rust';
    const gtkPrefix = appPrefix.replace(/-/g, '_');
    const seenGtk = new Set();
    const lightLines = parsed.lightColors.map(([k, v]) => {
      const name = `${gtkPrefix}_${camelToSnake(k)}`;
      if (seenGtk.has(name)) throw new Error(`GTK color collision: ${name}`);
      seenGtk.add(name);
      return `@define-color ${name} ${parseHexColor(v, `color.light.${k}`)};`;
    });
    const darkLines = parsed.darkColors.map(([k, v]) => {
      const name = `${gtkPrefix}_dark_${camelToSnake(k)}`;
      if (seenGtk.has(name)) throw new Error(`GTK light/dark color collision: ${name}`);
      seenGtk.add(name);
      return `@define-color ${name} ${parseHexColor(v, `color.dark.${k}`)};`;
    });
    const gtk = [generatedBanner(tokensSha256, 'css', 'tokens'), ...lightLines, ...darkLines, ''].join('\n');
    outputs.push({ relPath: `${p.linux}/generated/spina-tokens.generated.css`, content: gtk });
    if (linuxTarget === 'go' || (linuxTarget === 'rust' && Boolean(config._hasTargetsSec))) {
      const linuxParsed = {
        space: parsed.space.map(([k, v]) => [k, parseExtendedDimension(v, `space.${k}`, { defaultUnit: 'px' })]),
        radius: parsed.radius.map(([k, v]) => [k, parseExtendedDimension(v, `radius.${k}`, { defaultUnit: 'px' })]),
        shadow: parsed.shadow.map(([k, v]) => [k, parseExtendedDimension(v, `shadow.${k}`, { defaultUnit: 'px' })]),
        fontSize: parsed.fontSize.map(([k, v]) => [k, parseExtendedDimension(v, `fontSize.${k}`, { defaultUnit: 'px' })]),
        motion: parsed.motion.map(([k, v]) => [k, parseDurationMs(v, `motion.${k}`)]),
        border: [],
        typography: { fontSize: [] },
        density: [],
        densityTiers: [],
        zIndex: [],
        breakpoints: [],
      };
      if (linuxTarget === 'go') {
        outputs.push({ relPath: `${p.linux}/generated/spina_tokens.go`, content: renderGoLinuxScalars(linuxParsed, generatedBanner(tokensSha256, 'slash', 'tokens')) });
      } else {
        outputs.push({ relPath: `${p.linux}/generated/spina_tokens.rs`, content: renderRustLinuxScalars(linuxParsed, generatedBanner(tokensSha256, 'slash', 'tokens')) });
      }
    }
  }
  if (platforms.has('web')) {
    const web = [generatedBanner(tokensSha256, 'css', 'tokens'), ...renderCssVars(parsed, appPrefix, { ...cssOpts, colorScheme: 'light dark' })].join('\n');
    outputs.push({ relPath: `${p.web}/generated/spina-tokens.generated.css`, content: web });
  }
  if (platforms.has('tui')) {
    outputs.push({
      relPath: `${p.tui}/generated/spina_tokens.go`,
      content: renderGoTui(
        {
          lightColors: parsed.lightColors.map(([k, v]) => [k, parseExtendedColor(v, `color.light.${k}`)]),
          darkColors: parsed.darkColors.map(([k, v]) => [k, parseExtendedColor(v, `color.dark.${k}`)]),
          highContrastColors: [],
          themes: [],
          space: parsed.space.map(([k, v]) => [k, parseExtendedDimension(v, `space.${k}`)]),
          fontWeight: [],
          density: [],
          densityTiers: [],
          zIndex: [],
          breakpoints: [],
        },
        generatedBanner(tokensSha256, 'slash', 'tokens'),
      ),
    });
  }
  return outputs;
}

// ---------------------------------------------------------------------------
// Opt-in `tokens = "dtcg-extended"` compiler (RFC §4.3)
// ---------------------------------------------------------------------------

function checkExtendedKeyCollisions(entries, groupName) {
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

const EXTENDED_GROUP_EXPECTED_TYPES = Object.freeze({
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
  zIndex: new Set(['number']),
  motion: new Set(['duration']),
  'color.light': new Set(['color']),
  'color.dark': new Set(['color']),
  'color.highContrast': new Set(['color']),
});

function expectedTypesForExtendedGroup(groupName) {
  if (Object.hasOwn(EXTENDED_GROUP_EXPECTED_TYPES, groupName)) return EXTENDED_GROUP_EXPECTED_TYPES[groupName];
  if (/^themes\.[^.]+\.color$/.test(groupName)) return new Set(['color']);
  return null;
}

function extractExtendedGroup(root, groupObj, groupName, inheritedType = null) {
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

function parseFontFamilyStack(val, name) {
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

function parseFontWeight(val, name) {
  const num = typeof val === 'string' && /^\d+$/.test(val.trim()) ? Number.parseInt(val.trim(), 10) : val;
  if (!Number.isInteger(num) || num < 100 || num > 900) {
    throw new Error(`Invalid fontWeight for ${name}: ${JSON.stringify(val)} (expected integer 100..900)`);
  }
  return num;
}

function parseEasing(val, name) {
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

function parseShadowLayers(val, name) {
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

function assertKeyParity(baseEntries, otherEntries, label) {
  const baseSet = new Set(baseEntries.map(([k]) => k));
  const otherSet = new Set(otherEntries.map(([k]) => k));
  for (const k of baseSet) {
    if (!otherSet.has(k)) throw new Error(`${label} parity mismatch: missing "${k}"`);
  }
  for (const k of otherSet) {
    if (!baseSet.has(k)) throw new Error(`${label} parity mismatch: extra "${k}"`);
  }
}

function validateExtendedTokensDoc(tokens, themesMap = {}) {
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
    zIndex,
    breakpoints,
    lightColors,
    darkColors,
    highContrastColors,
    themes,
  };
}

function extractDensityTiers(root, rawTiers) {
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

function srgbChannelToLinear(c8) {
  const s = c8 / 255;
  return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
}

function hexChannels(hex6) {
  return [
    Number.parseInt(hex6.slice(1, 3), 16),
    Number.parseInt(hex6.slice(3, 5), 16),
    Number.parseInt(hex6.slice(5, 7), 16),
  ];
}

export function relativeLuminance(color) {
  const parsed = color && typeof color === 'object' && typeof color.hex6 === 'string'
    ? color
    : parseExtendedColor(color, 'luminance');
  const [r, g, b] = hexChannels(parsed.hex6);
  return 0.2126 * srgbChannelToLinear(r) + 0.7152 * srgbChannelToLinear(g) + 0.0722 * srgbChannelToLinear(b);
}

/**
 * Deterministic WCAG 2.x contrast ratio in [1, 21].
 * Composites translucent foreground over opaque background (Porter-Duff sRGB source-over).
 * Fails closed on translucent background colors.
 */
export function computeContrastRatio(fgColor, bgColor) {
  const fg = fgColor && typeof fgColor === 'object' && typeof fgColor.hex6 === 'string' && typeof fgColor.alpha === 'number'
    ? fgColor
    : parseExtendedColor(fgColor, 'fg');
  const bg = bgColor && typeof bgColor === 'object' && typeof bgColor.hex6 === 'string' && typeof bgColor.alpha === 'number'
    ? bgColor
    : parseExtendedColor(bgColor, 'bg');
  if (bg.alpha < 1) {
    throw new Error(`WCAG contrast requires an opaque background color (got ${bg.css})`);
  }
  const [bgR, bgG, bgB] = hexChannels(bg.hex6);
  let fgR;
  let fgG;
  let fgB;
  if (fg.alpha < 1) {
    const [rawR, rawG, rawB] = hexChannels(fg.hex6);
    const a = fg.alpha;
    fgR = rawR * a + bgR * (1 - a);
    fgG = rawG * a + bgG * (1 - a);
    fgB = rawB * a + bgB * (1 - a);
  } else {
    [fgR, fgG, fgB] = hexChannels(fg.hex6);
  }
  const lFg = 0.2126 * srgbChannelToLinear(fgR) + 0.7152 * srgbChannelToLinear(fgG) + 0.0722 * srgbChannelToLinear(fgB);
  const lBg = 0.2126 * srgbChannelToLinear(bgR) + 0.7152 * srgbChannelToLinear(bgG) + 0.0722 * srgbChannelToLinear(bgB);
  const lighter = Math.max(lFg, lBg);
  const darker = Math.min(lFg, lBg);
  return (lighter + 0.05) / (darker + 0.05);
}

function minRatioForPair(pair) {
  const kindRaw = pair.kind ?? pair.size ?? 'text';
  if (kindRaw !== 'text' && kindRaw !== 'normal' && kindRaw !== 'large' && kindRaw !== 'ui') {
    throw new Error(`contrast pair "${pair.id}": invalid kind/size ${JSON.stringify(kindRaw)} (expected text|normal|large|ui)`);
  }
  const level = pair.level ?? 'AA';
  if (level !== 'AA' && level !== 'AAA') {
    throw new Error(`contrast pair "${pair.id}": invalid level ${JSON.stringify(level)} (expected AA|AAA)`);
  }
  const floor = (kindRaw === 'large' || kindRaw === 'ui')
    ? (level === 'AAA' ? 4.5 : 3.0)
    : (level === 'AAA' ? 7.0 : 4.5);
  if (Object.hasOwn(pair, 'min_ratio')) {
    if (typeof pair.min_ratio !== 'number' || !Number.isFinite(pair.min_ratio) || pair.min_ratio < 1 || pair.min_ratio > 21) {
      throw new Error(`contrast pair "${pair.id}": min_ratio must be a finite number in [1, 21]`);
    }
    if (pair.min_ratio < floor) {
      throw new Error(`contrast pair "${pair.id}": min_ratio ${pair.min_ratio} is below required WCAG ${level} (${kindRaw}) threshold ${floor}; use contracts/variances.json to waive breaches`);
    }
    return pair.min_ratio;
  }
  return floor;
}

/**
 * Validate `contracts/tokens/contrast-pairs.json` against parsed extended token color scopes.
 * Waivers match valid `contracts/variances.json` entries whose `contract_key` is
 * `contrast.<scope>.<pair.id>` or `contrast.<pair.id>`.
 */
export function validateContrastPairs(parsed, contrastDoc, { variances = [], variancesOk = true, variancesErrors = [] } = {}) {
  if (!isPlainObject(contrastDoc)) {
    throw new Error('contracts/tokens/contrast-pairs.json must be a JSON object');
  }
  for (const k of Object.keys(contrastDoc)) {
    if (!CONTRAST_TOP_KEYS.has(k)) {
      throw new Error(`Unknown top-level key "${k}" in contracts/tokens/contrast-pairs.json`);
    }
  }
  if (contrastDoc.schema_version !== undefined && contrastDoc.schema_version !== 1) {
    throw new Error(`contrast-pairs.json schema_version must be 1 (got ${JSON.stringify(contrastDoc.schema_version)})`);
  }
  if (!Array.isArray(contrastDoc.pairs)) {
    throw new Error('contrast-pairs.json must contain a "pairs" array');
  }

  const scopeMaps = new Map();
  scopeMaps.set('light', new Map(parsed.lightColors));
  scopeMaps.set('dark', new Map(parsed.darkColors));
  const builtinScopeNorms = new Set(['light', 'dark']);
  if (parsed.highContrastColors.length > 0) {
    scopeMaps.set('highContrast', new Map(parsed.highContrastColors));
    builtinScopeNorms.add('highcontrast');
  }
  for (const [themeName, entries] of parsed.themes) {
    const normTheme = themeName.replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
    if (scopeMaps.has(themeName) || builtinScopeNorms.has(normTheme)) {
      throw new Error(`Reserved theme/palette name "${themeName}" cannot shadow built-in contrast scope`);
    }
    scopeMaps.set(themeName, new Map(entries));
  }

  const waivedKeys = new Set();
  if (variancesOk) {
    for (const v of variances ?? []) {
      if (v && typeof v.contract_key === 'string') waivedKeys.add(v.contract_key);
    }
  }

  const seenIds = new Set();
  const failures = [];
  const results = [];
  for (let i = 0; i < contrastDoc.pairs.length; i++) {
    const pair = contrastDoc.pairs[i];
    if (!isPlainObject(pair)) throw new Error(`contrast-pairs.json pairs[${i}] must be an object`);
    for (const k of Object.keys(pair)) {
      if (!CONTRAST_PAIR_KEYS.has(k)) throw new Error(`Unknown key "${k}" in contrast-pairs.json pairs[${i}]`);
    }
    if (typeof pair.id !== 'string' || !CONTRAST_ID_RE.test(pair.id)) {
      throw new Error(`contrast-pairs.json pairs[${i}]: invalid id ${JSON.stringify(pair.id)}`);
    }
    if (seenIds.has(pair.id)) throw new Error(`Duplicate contrast pair id "${pair.id}"`);
    seenIds.add(pair.id);
    if (typeof pair.fg !== 'string' || !pair.fg) throw new Error(`contrast pair "${pair.id}": fg must be a non-empty token key`);
    if (typeof pair.bg !== 'string' || !pair.bg) throw new Error(`contrast pair "${pair.id}": bg must be a non-empty token key`);
    const minRatio = minRatioForPair(pair);

    let targetScopes;
    if (pair.scopes !== undefined) {
      if (!Array.isArray(pair.scopes) || pair.scopes.length === 0 || pair.scopes.some((s) => typeof s !== 'string' || !scopeMaps.has(s))) {
        throw new Error(`contrast pair "${pair.id}": scopes must be a non-empty array of valid color scopes (${[...scopeMaps.keys()].join(', ')})`);
      }
      targetScopes = pair.scopes;
    } else {
      targetScopes = [...scopeMaps.keys()];
    }

    for (const scope of targetScopes) {
      const cmap = scopeMaps.get(scope);
      if (!cmap.has(pair.fg)) throw new Error(`contrast pair "${pair.id}": unknown fg token "${pair.fg}" in scope "${scope}"`);
      if (!cmap.has(pair.bg)) throw new Error(`contrast pair "${pair.id}": unknown bg token "${pair.bg}" in scope "${scope}"`);
      const fg = cmap.get(pair.fg);
      const bg = cmap.get(pair.bg);
      const ratio = computeContrastRatio(fg, bg);
      const passed = ratio >= minRatio;
      const waived = !passed && (waivedKeys.has(`contrast.${scope}.${pair.id}`) || waivedKeys.has(`contrast.${pair.id}`));
      results.push({ id: pair.id, scope, fg: pair.fg, bg: pair.bg, ratio, minRatio, passed, waived });
      if (!passed && !waived) {
        const extra = !variancesOk && variancesErrors.length > 0 ? ` (variances.json invalid: ${variancesErrors[0]})` : '';
        failures.push(`WCAG contrast failure "${pair.id}" [${scope}] ${pair.fg} (${fg.css}) on ${pair.bg} (${bg.css}): ${ratio.toFixed(2)}:1 < ${minRatio.toFixed(2)}:1${extra}`);
      }
    }
  }
  if (failures.length > 0) {
    throw new Error(failures.join('; '));
  }
  return results;
}

const extIdent = (k) => safeIdent(k.replace(/-/g, '_'));
const extPascal = (k) => toPascal(k);

function renderExtendedCssVars(parsed, prefix, { darkWindowSelector = null, colorScheme = null }) {
  const vars = [
    ...parsed.space.map(([k, d]) => `  --${prefix}-space-${camelToKebab(k)}: ${d.css};`),
    ...parsed.radius.map(([k, d]) => `  --${prefix}-radius-${camelToKebab(k)}: ${d.css};`),
    ...parsed.shadow.map(([k, d]) => `  --${prefix}-shadow-${camelToKebab(k)}: ${d.css};`),
    ...parsed.fontSize.map(([k, d]) => `  --${prefix}-font-size-${camelToKebab(k)}: ${d.css};`),
    ...parsed.border.map(([k, d]) => `  --${prefix}-border-${camelToKebab(k)}: ${d.css};`),
    ...parsed.motion.map(([k, ms]) => `  --${prefix}-motion-${camelToKebab(k)}: ${ms}ms;`),
    ...parsed.easing.map(([k, e]) => `  --${prefix}-easing-${camelToKebab(k)}: ${e.css};`),
    ...parsed.typography.fontFamily.map(([k, f]) => `  --${prefix}-font-${camelToKebab(k)}: ${f.css};`),
    ...parsed.typography.fontSize.map(([k, d]) => `  --${prefix}-text-${camelToKebab(k)}: ${d.css};`),
    ...parsed.typography.fontWeight.map(([k, w]) => `  --${prefix}-weight-${camelToKebab(k)}: ${w};`),
    ...parsed.typography.lineHeight.map(([k, d]) => `  --${prefix}-leading-${camelToKebab(k)}: ${d.css};`),
    ...parsed.typography.letterSpacing.map(([k, d]) => `  --${prefix}-tracking-${camelToKebab(k)}: ${d.css};`),
    ...parsed.typography.measure.map(([k, d]) => `  --${prefix}-measure-${camelToKebab(k)}: ${d.css};`),
    ...parsed.shadowsLight.map(([k, s]) => `  --${prefix}-shadows-${camelToKebab(k)}: ${s.css};`),
    ...parsed.density.map(([k, n]) => `  --${prefix}-density-${camelToKebab(k)}: ${n};`),
    ...parsed.zIndex.map(([k, z]) => `  --${prefix}-z-${camelToKebab(k)}: ${z};`),
    ...parsed.breakpoints.map(([k, d]) => `  --${prefix}-bp-${camelToKebab(k)}: ${d.css};`),
    ...parsed.lightColors.map(([k, c]) => `  --${prefix}-color-${camelToKebab(k)}: ${c.css};`),
  ];
  const lines = [':root {', ...(colorScheme ? [`  color-scheme: ${colorScheme};`] : []), ...vars, '}', ''];
  if (darkWindowSelector) {
    lines.push(`${darkWindowSelector} {`, ...parsed.darkColors.map(([k, c]) => `  --${prefix}-color-${camelToKebab(k)}: ${c.css};`), ...parsed.shadowsDark.map(([k, s]) => `  --${prefix}-shadows-${camelToKebab(k)}: ${s.css};`), '}', '');
  } else {
    if (colorScheme) lines.push(':root[data-theme="light"] {', '  color-scheme: light;', '}', '');
    lines.push(':root[data-theme="dark"] {', ...(colorScheme ? ['  color-scheme: dark;'] : []), ...parsed.darkColors.map(([k, c]) => `  --${prefix}-color-${camelToKebab(k)}: ${c.css};`), ...parsed.shadowsDark.map(([k, s]) => `  --${prefix}-shadows-${camelToKebab(k)}: ${s.css};`), '}', '');
    lines.push('@media (prefers-color-scheme: dark) {', '  :root:not([data-theme="light"]) {', ...(colorScheme ? ['    color-scheme: dark;'] : []), ...parsed.darkColors.map(([k, c]) => `    --${prefix}-color-${camelToKebab(k)}: ${c.css};`), ...parsed.shadowsDark.map(([k, s]) => `    --${prefix}-shadows-${camelToKebab(k)}: ${s.css};`), '  }', '}', '');
  }
  for (const [themeName, entries] of parsed.themes) {
    lines.push(`:root[data-theme="${camelToKebab(themeName)}"] {`, ...entries.map(([k, c]) => `  --${prefix}-color-${camelToKebab(k)}: ${c.css};`), '}', '');
  }
  if (parsed.highContrastColors.length > 0) {
    lines.push(':root[data-contrast="high"],', ':root[data-theme][data-contrast="high"] {', ...parsed.highContrastColors.map(([k, c]) => `  --${prefix}-color-${camelToKebab(k)}: ${c.css};`), '}', '');
  }
  for (const tier of parsed.densityTiers) {
    lines.push(
      `:root[data-density="${tier.id}"] {`,
      ...(tier.hasScale ? [`  --${prefix}-density-scale: ${tier.scale};`] : []),
      ...tier.space.map(([k, d]) => `  --${prefix}-space-${camelToKebab(k)}: ${d.css};`),
      ...tier.radius.map(([k, d]) => `  --${prefix}-radius-${camelToKebab(k)}: ${d.css};`),
      ...tier.fontSize.map(([k, d]) => `  --${prefix}-font-size-${camelToKebab(k)}: ${d.css};`),
      '}',
      '',
    );
  }
  return lines;
}

function renderExtendedSwift(parsed, typeName, banner) {
  const numLine = (k, d) => d.nativePx !== null
    ? `        public static let ${extIdent(k)}: CGFloat = ${d.nativePx}`
    : `        public static let ${extIdent(k)}Spec: String = ${escapeTargetString(d.css, 'swift')}`;
  return [
    banner, 'import CoreGraphics', '', `public enum ${typeName}Tokens {`,
    '    public enum Space {', ...parsed.space.map(([k, d]) => numLine(k, d)), '    }',
    '    public enum Radius {', ...parsed.radius.map(([k, d]) => numLine(k, d)), '    }',
    '    public enum Border {', ...parsed.border.map(([k, d]) => numLine(k, d)), '    }',
    '    public enum Shadow {', ...parsed.shadow.map(([k, d]) => numLine(k, d)), '    }',
    '    public enum FontSize {', ...parsed.fontSize.map(([k, d]) => numLine(k, d)), '    }',
    '    public enum TypographyFontSize {', ...parsed.typography.fontSize.map(([k, d]) => numLine(k, d)), '    }',
    '    public enum FontFamily {', ...parsed.typography.fontFamily.map(([k, f]) => `        public static let ${extIdent(k)}: [String] = [${f.nativeStack.map((s) => escapeTargetString(s, 'swift')).join(', ')}]`), '    }',
    '    public enum FontWeight {', ...parsed.typography.fontWeight.map(([k, w]) => `        public static let ${extIdent(k)}: Int = ${w}`), '    }',
    '    public enum LineHeight {', ...parsed.typography.lineHeight.map(([k, d]) => numLine(k, d)), '    }',
    '    public enum LetterSpacing {', ...parsed.typography.letterSpacing.map(([k, d]) => numLine(k, d)), '    }',
    '    public enum Measure {', ...parsed.typography.measure.map(([k, d]) => numLine(k, d)), '    }',
    '    public enum ShadowsLight {', ...parsed.shadowsLight.map(([k, s]) => `        public static let ${extIdent(k)}: [(x: CGFloat, y: CGFloat, blur: CGFloat, spread: CGFloat, colorARGB: UInt32)] = [${s.layers.map((l) => `(${l.x.nativePx ?? 0}, ${l.y.nativePx ?? 0}, ${l.blur.nativePx ?? 0}, ${l.spread.nativePx ?? 0}, 0x${l.color.argbHex})`).join(', ')}]`), '    }',
    '    public enum ShadowsDark {', ...parsed.shadowsDark.map(([k, s]) => `        public static let ${extIdent(k)}: [(x: CGFloat, y: CGFloat, blur: CGFloat, spread: CGFloat, colorARGB: UInt32)] = [${s.layers.map((l) => `(${l.x.nativePx ?? 0}, ${l.y.nativePx ?? 0}, ${l.blur.nativePx ?? 0}, ${l.spread.nativePx ?? 0}, 0x${l.color.argbHex})`).join(', ')}]`), '    }',
    '    public enum MotionMs {', ...parsed.motion.map(([k, ms]) => `        public static let ${extIdent(k)}: Int = ${ms}`), '    }',
    '    public enum Easing {', ...parsed.easing.map(([k, e]) => `        public static let ${extIdent(k)}: (CGFloat, CGFloat, CGFloat, CGFloat) = (${e.x1}, ${e.y1}, ${e.x2}, ${e.y2})`), '    }',
    '    public enum Density {', ...parsed.density.map(([k, n]) => `        public static let ${extIdent(k)}: CGFloat = ${n}`), '    }',
    ...(parsed.densityTiers.length > 0 ? [
      '    public enum DensityTier: String, Sendable, CaseIterable {',
      ...parsed.densityTiers.map((t) => `        case ${t.id} = "${t.id}"`),
      '    }',
      ...parsed.densityTiers.flatMap((t) => [
        `    public enum Density${extPascal(t.id)} {`,
        ...(t.hasScale ? [`        public static let scale: CGFloat = ${t.scale}`] : []),
        ...(t.space.length > 0 ? ['        public enum Space {', ...t.space.map(([k, d]) => `    ${numLine(k, d)}`), '        }'] : []),
        ...(t.radius.length > 0 ? ['        public enum Radius {', ...t.radius.map(([k, d]) => `    ${numLine(k, d)}`), '        }'] : []),
        ...(t.fontSize.length > 0 ? ['        public enum FontSize {', ...t.fontSize.map(([k, d]) => `    ${numLine(k, d)}`), '        }'] : []),
        '    }',
      ]),
    ] : []),
    '    public enum ZIndex {', ...parsed.zIndex.map(([k, z]) => `        public static let ${extIdent(k)}: Int = ${z}`), '    }',
    '    public enum Breakpoints {', ...parsed.breakpoints.map(([k, d]) => numLine(k, d)), '    }',
    '    public enum LightColorARGB {', ...parsed.lightColors.map(([k, c]) => `        public static let ${extIdent(k)}: UInt32 = 0x${c.argbHex}`), '    }',
    '    public enum DarkColorARGB {', ...parsed.darkColors.map(([k, c]) => `        public static let ${extIdent(k)}: UInt32 = 0x${c.argbHex}`), '    }',
    ...(parsed.highContrastColors.length > 0 ? ['    public enum HighContrastColorARGB {', ...parsed.highContrastColors.map(([k, c]) => `        public static let ${extIdent(k)}: UInt32 = 0x${c.argbHex}`), '    }'] : []),
    ...parsed.themes.flatMap(([tn, entries]) => [`    public enum Theme${extPascal(tn)}ColorARGB {`, ...entries.map(([k, c]) => `        public static let ${extIdent(k)}: UInt32 = 0x${c.argbHex}`), '    }']),
    '}', '',
  ].join('\n');
}

function renderExtendedKotlin(parsed, typeName, pkgSlug, banner) {
  const numLine = (k, d) => d.nativePx !== null
    ? `        const val ${extIdent(k)}: Float = ${d.nativePx}f`
    : `        const val ${extIdent(k)}Spec: String = ${escapeTargetString(d.css, 'kotlin')}`;
  return [
    banner, `package com.spina.${pkgSlug}.generated`, '', `object ${typeName}Tokens {`,
    '    object Space {', ...parsed.space.map(([k, d]) => numLine(k, d)), '    }',
    '    object Radius {', ...parsed.radius.map(([k, d]) => numLine(k, d)), '    }',
    '    object Border {', ...parsed.border.map(([k, d]) => numLine(k, d)), '    }',
    '    object Shadow {', ...parsed.shadow.map(([k, d]) => numLine(k, d)), '    }',
    '    object FontSize {', ...parsed.fontSize.map(([k, d]) => numLine(k, d)), '    }',
    '    object TypographyFontSize {', ...parsed.typography.fontSize.map(([k, d]) => numLine(k, d)), '    }',
    '    object FontFamily {', ...parsed.typography.fontFamily.map(([k, f]) => `        val ${extIdent(k)}: List<String> = listOf(${f.nativeStack.map((s) => escapeTargetString(s, 'kotlin')).join(', ')})`), '    }',
    '    object FontWeight {', ...parsed.typography.fontWeight.map(([k, w]) => `        const val ${extIdent(k)}: Int = ${w}`), '    }',
    '    object LineHeight {', ...parsed.typography.lineHeight.map(([k, d]) => numLine(k, d)), '    }',
    '    object LetterSpacing {', ...parsed.typography.letterSpacing.map(([k, d]) => numLine(k, d)), '    }',
    '    object Measure {', ...parsed.typography.measure.map(([k, d]) => numLine(k, d)), '    }',
    '    data class ShadowLayer(val x: Float, val y: Float, val blur: Float, val spread: Float, val colorARGB: Long)',
    '    object ShadowsLight {', ...parsed.shadowsLight.map(([k, s]) => `        val ${extIdent(k)}: List<ShadowLayer> = listOf(${s.layers.map((l) => `ShadowLayer(${l.x.nativePx ?? 0}f, ${l.y.nativePx ?? 0}f, ${l.blur.nativePx ?? 0}f, ${l.spread.nativePx ?? 0}f, 0x${l.color.argbHex}L)`).join(', ')})`), '    }',
    '    object ShadowsDark {', ...parsed.shadowsDark.map(([k, s]) => `        val ${extIdent(k)}: List<ShadowLayer> = listOf(${s.layers.map((l) => `ShadowLayer(${l.x.nativePx ?? 0}f, ${l.y.nativePx ?? 0}f, ${l.blur.nativePx ?? 0}f, ${l.spread.nativePx ?? 0}f, 0x${l.color.argbHex}L)`).join(', ')})`), '    }',
    '    object MotionMs {', ...parsed.motion.map(([k, ms]) => `        const val ${extIdent(k)}: Long = ${ms}L`), '    }',
    '    object Easing {', ...parsed.easing.map(([k, e]) => `        const val ${extIdent(k)}: String = ${escapeTargetString(e.css, 'kotlin')}`), '    }',
    '    object Density {', ...parsed.density.map(([k, n]) => `        const val ${extIdent(k)}: Float = ${n}f`), '    }',
    ...(parsed.densityTiers.length > 0 ? [
      `    enum class DensityTier { ${parsed.densityTiers.map((t) => t.id.toUpperCase()).join(', ')} }`,
      ...parsed.densityTiers.flatMap((t) => [
        `    object Density${extPascal(t.id)} {`,
        ...(t.hasScale ? [`        const val scale: Float = ${t.scale}f`] : []),
        ...(t.space.length > 0 ? ['        object Space {', ...t.space.map(([k, d]) => `    ${numLine(k, d)}`), '        }'] : []),
        ...(t.radius.length > 0 ? ['        object Radius {', ...t.radius.map(([k, d]) => `    ${numLine(k, d)}`), '        }'] : []),
        ...(t.fontSize.length > 0 ? ['        object FontSize {', ...t.fontSize.map(([k, d]) => `    ${numLine(k, d)}`), '        }'] : []),
        '    }',
      ]),
    ] : []),
    '    object ZIndex {', ...parsed.zIndex.map(([k, z]) => `        const val ${extIdent(k)}: Int = ${z}`), '    }',
    '    object Breakpoints {', ...parsed.breakpoints.map(([k, d]) => numLine(k, d)), '    }',
    '    object LightColors {', ...parsed.lightColors.map(([k, c]) => `        const val ${extIdent(k)}: Long = 0x${c.argbHex}L`), '    }',
    '    object DarkColors {', ...parsed.darkColors.map(([k, c]) => `        const val ${extIdent(k)}: Long = 0x${c.argbHex}L`), '    }',
    ...(parsed.highContrastColors.length > 0 ? ['    object HighContrastColors {', ...parsed.highContrastColors.map(([k, c]) => `        const val ${extIdent(k)}: Long = 0x${c.argbHex}L`), '    }'] : []),
    ...parsed.themes.flatMap(([tn, entries]) => [`    object Theme${extPascal(tn)}Colors {`, ...entries.map(([k, c]) => `        const val ${extIdent(k)}: Long = 0x${c.argbHex}L`), '    }']),
    '}', '',
  ].join('\n');
}

function renderExtendedHarmony(parsed, typeName, banner) {
  const cname = (k) => `spina_${camelToSnake(k.replace(/-/g, '_'))}`;
  const numLine = (k, d) => d.nativePx !== null
    ? `  static readonly ${extIdent(k)}: number = ${d.nativePx};`
    : `  static readonly ${extIdent(k)}Spec: string = ${escapeTargetString(d.css, 'ts')};`;
  const ets = [
    banner, `// HarmonyOS NEXT Tier-1 dtcg-extended semantic tokens using $r('app.color.*').`,
    `export class ${typeName}ColorTokens {`, ...parsed.lightColors.map(([k]) => `  static readonly ${extIdent(k)}: Resource = $r('app.color.${cname(k)}');`), '}',
    `export class ${typeName}SpaceTokens {`, ...parsed.space.map(([k, d]) => numLine(k, d)), '}',
    `export class ${typeName}RadiusTokens {`, ...parsed.radius.map(([k, d]) => numLine(k, d)), '}',
    `export class ${typeName}BorderTokens {`, ...parsed.border.map(([k, d]) => numLine(k, d)), '}',
    `export interface ${typeName}ShadowLayer { x: number; y: number; blur: number; spread: number; colorArgb: number; }`,
    `export class ${typeName}ShadowTokens {`,
    ...parsed.shadow.map(([k, d]) => numLine(k, d)),
    ...parsed.shadowsLight.map(([k, s]) => `  static readonly light_${extIdent(k)}: ${typeName}ShadowLayer[] = [${s.layers.map((l) => `{ x: ${l.x.nativePx ?? 0}, y: ${l.y.nativePx ?? 0}, blur: ${l.blur.nativePx ?? 0}, spread: ${l.spread.nativePx ?? 0}, colorArgb: 0x${l.color.argbHex} }`).join(', ')}];`),
    ...parsed.shadowsDark.map(([k, s]) => `  static readonly dark_${extIdent(k)}: ${typeName}ShadowLayer[] = [${s.layers.map((l) => `{ x: ${l.x.nativePx ?? 0}, y: ${l.y.nativePx ?? 0}, blur: ${l.blur.nativePx ?? 0}, spread: ${l.spread.nativePx ?? 0}, colorArgb: 0x${l.color.argbHex} }`).join(', ')}];`),
    '}',
    `export class ${typeName}FontTokens {`,
    ...parsed.fontSize.map(([k, d]) => numLine(k, d)),
    ...parsed.typography.fontSize.map(([k, d]) => numLine(`type_${k}`, d)),
    ...parsed.typography.fontFamily.map(([k, f]) => `  static readonly family_${extIdent(k)}: string[] = [${f.nativeStack.map((s) => escapeTargetString(s, 'ts')).join(', ')}];`),
    ...parsed.typography.fontWeight.map(([k, w]) => `  static readonly weight_${extIdent(k)}: number = ${w};`),
    ...parsed.typography.lineHeight.map(([k, d]) => numLine(`leading_${k}`, d)),
    ...parsed.typography.letterSpacing.map(([k, d]) => numLine(`tracking_${k}`, d)),
    ...parsed.typography.measure.map(([k, d]) => numLine(`measure_${k}`, d)),
    '}',
    `export class ${typeName}MotionTokens {`,
    ...parsed.motion.map(([k, ms]) => `  static readonly ${extIdent(k)}: number = ${ms};`),
    ...parsed.easing.map(([k, e]) => `  static readonly easing_${extIdent(k)}: string = ${escapeTargetString(e.css, 'ts')};`),
    '}',
    `export class ${typeName}LayoutTokens {`,
    ...parsed.density.map(([k, n]) => `  static readonly density_${extIdent(k)}: number = ${n};`),
    ...parsed.zIndex.map(([k, z]) => `  static readonly z_${extIdent(k)}: number = ${z};`),
    ...parsed.breakpoints.map(([k, d]) => numLine(`bp_${k}`, d)),
    '}',
    ...(parsed.densityTiers.length > 0 ? [
      `export enum ${typeName}DensityTier { ${parsed.densityTiers.map((t) => `${t.id.toUpperCase()} = '${t.id}'`).join(', ')} }`,
      ...parsed.densityTiers.flatMap((t) => [
        `export class ${typeName}Density${extPascal(t.id)}Tokens {`,
        ...(t.hasScale ? [`  static readonly scale: number = ${t.scale};`] : []),
        ...t.space.map(([k, d]) => numLine(`space_${k}`, d)),
        ...t.radius.map(([k, d]) => numLine(`radius_${k}`, d)),
        ...t.fontSize.map(([k, d]) => numLine(`fontSize_${k}`, d)),
        '}',
      ]),
    ] : []),
    '',
  ].join('\n');
  if (HARMONY_HEX_RE.test(ets)) throw new Error('HarmonyOS invariant violated: generated ArkTS tokens contain raw quoted hex color string');
  if (HARMONY_OHOS_RE.test(ets)) throw new Error('HarmonyOS invariant violated: generated ArkTS tokens contain legacy ohos_id_*');
  return {
    ets,
    baseColorJson: JSON.stringify({ color: parsed.lightColors.map(([k, c]) => ({ name: cname(k), value: c.harmonyHex })) }, null, 2) + '\n',
    darkColorJson: JSON.stringify({ color: parsed.darkColors.map(([k, c]) => ({ name: cname(k), value: c.harmonyHex })) }, null, 2) + '\n',
    highContrastColorJson: parsed.highContrastColors.length > 0
      ? JSON.stringify({ color: parsed.highContrastColors.map(([k, c]) => ({ name: cname(k), value: c.harmonyHex })) }, null, 2) + '\n'
      : null,
    themeColorJsons: parsed.themes.map(([tn, entries]) => ({
      dir: `theme-${camelToKebab(tn)}`,
      content: JSON.stringify({ color: entries.map(([k, c]) => ({ name: cname(k), value: c.harmonyHex })) }, null, 2) + '\n',
    })),
  };
}

function renderExtendedWinUIXaml(parsed, typeName, banner) {
  const xmlEsc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const dict = (key, colors) => [
    `        <ResourceDictionary x:Key="${xmlEsc(key)}">`,
    ...colors.map(([k, c]) => `            <Color x:Key="${typeName}Color${extPascal(k)}">#${c.argbHex}</Color>`),
    ...colors.map(([k]) => `            <SolidColorBrush x:Key="${typeName}Brush${extPascal(k)}" Color="{StaticResource ${typeName}Color${extPascal(k)}}" />`),
    '        </ResourceDictionary>',
  ];
  const dimLine = (grp, k, d) => d.nativePx !== null
    ? `    <x:Double x:Key="${typeName}${grp}${extPascal(k)}">${d.nativePx}</x:Double>`
    : `    <x:String x:Key="${typeName}${grp}${extPascal(k)}Spec">${xmlEsc(d.css)}</x:String>`;
  return [
    '<?xml version="1.0" encoding="utf-8"?>', banner,
    '<ResourceDictionary', '    xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"',
    '    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">',
    '    <ResourceDictionary.ThemeDictionaries>',
    ...dict('Light', parsed.lightColors),
    ...dict('Dark', parsed.darkColors),
    '        <ResourceDictionary x:Key="HighContrast">',
    ...(parsed.highContrastColors.length > 0
      ? [
          ...parsed.highContrastColors.map(([k, c]) => `            <Color x:Key="${typeName}Color${extPascal(k)}">#${c.argbHex}</Color>`),
          ...parsed.highContrastColors.map(([k]) => `            <SolidColorBrush x:Key="${typeName}Brush${extPascal(k)}" Color="{StaticResource ${typeName}Color${extPascal(k)}}" />`),
        ]
      : [
          ...parsed.lightColors.map(([k]) => `            <Color x:Key="${typeName}Color${extPascal(k)}">{ThemeResource ${highContrastSystemColorFor(k)}}</Color>`),
          ...parsed.lightColors.map(([k]) => `            <SolidColorBrush x:Key="${typeName}Brush${extPascal(k)}" Color="{ThemeResource ${highContrastSystemColorFor(k)}}" />`),
        ]),
    '        </ResourceDictionary>',
    ...parsed.themes.flatMap(([tn, entries]) => dict(`Theme${extPascal(tn)}`, entries)),
    '    </ResourceDictionary.ThemeDictionaries>',
    ...parsed.space.map(([k, d]) => dimLine('Space', k, d)),
    ...parsed.radius.map(([k, d]) => dimLine('Radius', k, d)),
    ...parsed.border.map(([k, d]) => dimLine('Border', k, d)),
    ...parsed.shadow.map(([k, d]) => dimLine('Shadow', k, d)),
    ...parsed.fontSize.map(([k, d]) => dimLine('FontSize', k, d)),
    ...parsed.typography.fontSize.map(([k, d]) => dimLine('TypographyFontSize', k, d)),
    ...parsed.shadowsLight.map(([k, s]) => `    <x:String x:Key="${typeName}ShadowsLight${extPascal(k)}">${xmlEsc(s.css)}</x:String>`),
    ...parsed.shadowsDark.map(([k, s]) => `    <x:String x:Key="${typeName}ShadowsDark${extPascal(k)}">${xmlEsc(s.css)}</x:String>`),
    ...parsed.typography.fontFamily.map(([k, f]) => `    <x:String x:Key="${typeName}FontFamily${extPascal(k)}">${xmlEsc(f.nativeStack.join(', '))}</x:String>`),
    ...parsed.typography.fontWeight.map(([k, w]) => `    <x:Int32 x:Key="${typeName}FontWeight${extPascal(k)}">${w}</x:Int32>`),
    ...parsed.typography.lineHeight.map(([k, d]) => dimLine('LineHeight', k, d)),
    ...parsed.typography.letterSpacing.map(([k, d]) => dimLine('LetterSpacing', k, d)),
    ...parsed.typography.measure.map(([k, d]) => dimLine('Measure', k, d)),
    ...parsed.motion.map(([k, ms]) => `    <x:Int32 x:Key="${typeName}MotionMs${extPascal(k)}">${ms}</x:Int32>`),
    ...parsed.easing.map(([k, e]) => `    <x:String x:Key="${typeName}Easing${extPascal(k)}">${xmlEsc(e.css)}</x:String>`),
    ...parsed.density.map(([k, n]) => `    <x:Double x:Key="${typeName}Density${extPascal(k)}">${n}</x:Double>`),
    ...parsed.densityTiers.flatMap((t) => [
      ...(t.hasScale ? [`    <x:Double x:Key="${typeName}Density${extPascal(t.id)}Scale">${t.scale}</x:Double>`] : []),
      ...t.space.map(([k, d]) => dimLine(`Density${extPascal(t.id)}Space`, k, d)),
      ...t.radius.map(([k, d]) => dimLine(`Density${extPascal(t.id)}Radius`, k, d)),
      ...t.fontSize.map(([k, d]) => dimLine(`Density${extPascal(t.id)}FontSize`, k, d)),
    ]),
    ...parsed.zIndex.map(([k, z]) => `    <x:Int32 x:Key="${typeName}ZIndex${extPascal(k)}">${z}</x:Int32>`),
    ...parsed.breakpoints.map(([k, d]) => dimLine('Breakpoint', k, d)),
    '</ResourceDictionary>', '',
  ].join('\n');
}

function renderGoDensityTiers(tiers, { includePixelGroups = true } = {}) {
  if (!tiers || tiers.length === 0) return [];
  const lines = [
    '',
    'type DensityTier string',
    '',
    'const (',
    ...tiers.map((t) => `\tDensity${extPascal(t.id)} DensityTier = ${escapeTargetString(t.id, 'go')}`),
    ')',
  ];
  if (tiers.some((t) => t.hasScale)) {
    lines.push(
      '',
      'var DensityScale = map[DensityTier]float64{',
      ...tiers.map((t) => `\tDensity${extPascal(t.id)}: ${t.scale},`),
      '}',
    );
  }
  const emitDimMap = (field, goName) => {
    const hasPx = tiers.some((t) => t[field].some(([, d]) => d.nativePx !== null));
    if (!hasPx) return;
    lines.push('', `var ${goName} = map[DensityTier]map[string]float64{`);
    for (const t of tiers) {
      lines.push(`\tDensity${extPascal(t.id)}: {`);
      for (const [k, d] of t[field].filter(([, dim]) => dim.nativePx !== null)) {
        lines.push(`\t\t${escapeTargetString(k, 'go')}: ${d.nativePx},`);
      }
      lines.push('\t},');
    }
    lines.push('}');
  };
  emitDimMap('space', 'DensitySpacePx');
  if (includePixelGroups) {
    emitDimMap('radius', 'DensityRadiusPx');
    emitDimMap('fontSize', 'DensityFontSizePx');
  }
  return lines;
}

function renderGoTui(parsed, banner) {
  const lines = [
    banner,
    '// modality=tui excludes pixel-only groups (radius, shadow, shadows, blur, motion.easing).',
    'package generated',
    '',
    'var LightColors = map[string]string{',
    ...parsed.lightColors.map(([k, c]) => `\t${escapeTargetString(k, 'go')}: ${escapeTargetString(c.harmonyHex, 'go')},`),
    '}',
    '',
    'var DarkColors = map[string]string{',
    ...parsed.darkColors.map(([k, c]) => `\t${escapeTargetString(k, 'go')}: ${escapeTargetString(c.harmonyHex, 'go')},`),
    '}',
    ...(parsed.highContrastColors.length > 0 ? ['', 'var HighContrastColors = map[string]string{', ...parsed.highContrastColors.map(([k, c]) => `\t${escapeTargetString(k, 'go')}: ${escapeTargetString(c.harmonyHex, 'go')},`), '}'] : []),
    ...parsed.themes.flatMap(([tn, entries]) => ['', `var Theme${extPascal(tn)}Colors = map[string]string{`, ...entries.map(([k, c]) => `\t${escapeTargetString(k, 'go')}: ${escapeTargetString(c.harmonyHex, 'go')},`), '}']),
    '',
    'var SpacePx = map[string]float64{',
    ...parsed.space.filter(([, d]) => d.nativePx !== null).map(([k, d]) => `\t${escapeTargetString(k, 'go')}: ${d.nativePx},`),
    '}',
    ...(parsed.typography?.fontWeight?.length ? ['', 'var FontWeight = map[string]int{', ...parsed.typography.fontWeight.map(([k, w]) => `\t${escapeTargetString(k, 'go')}: ${w},`), '}'] : []),
    ...(parsed.density.length > 0 ? ['', 'var Density = map[string]float64{', ...parsed.density.map(([k, n]) => `\t${escapeTargetString(k, 'go')}: ${n},`), '}'] : []),
    ...renderGoDensityTiers(parsed.densityTiers, { includePixelGroups: false }),
    ...(parsed.zIndex.length > 0 ? ['', 'var ZIndex = map[string]int{', ...parsed.zIndex.map(([k, z]) => `\t${escapeTargetString(k, 'go')}: ${z},`), '}'] : []),
    ...(parsed.breakpoints.length > 0 ? ['', 'var BreakpointsPx = map[string]float64{', ...parsed.breakpoints.filter(([, d]) => d.nativePx !== null).map(([k, d]) => `\t${escapeTargetString(k, 'go')}: ${d.nativePx},`), '}'] : []),
    '',
  ];
  return lines.join('\n');
}

function renderGoLinuxScalars(parsed, banner) {
  const fmtDimMap = (name, entries) => {
    const px = entries.filter(([, d]) => d.nativePx !== null);
    if (px.length === 0) return `var ${name} = map[string]float64{}`;
    return [`var ${name} = map[string]float64{`, ...px.map(([k, d]) => `\t${escapeTargetString(k, 'go')}: ${d.nativePx},`), '}'].join('\n');
  };
  const fmtIntMap = (name, goType, entries) => {
    if (entries.length === 0) return `var ${name} = map[string]${goType}{}`;
    return [`var ${name} = map[string]${goType}{`, ...entries.map(([k, v]) => `\t${escapeTargetString(k, 'go')}: ${v},`), '}'].join('\n');
  };
  const lines = [
    banner,
    '// Typed GTK 4 non-color scalar tokens (colors stay in spina-tokens.generated.css @define-color).',
    'package generated',
    '',
    fmtDimMap('SpacePx', parsed.space),
    '',
    fmtDimMap('RadiusPx', parsed.radius),
    '',
    fmtDimMap('FontSizePx', parsed.fontSize),
    '',
    fmtIntMap('MotionMs', 'int64', parsed.motion),
    '',
    fmtIntMap('ZIndex', 'int', parsed.zIndex),
    '',
    fmtDimMap('BreakpointsPx', parsed.breakpoints),
    ...(parsed.border.length > 0 ? ['', fmtDimMap('BorderPx', parsed.border)] : []),
    ...(parsed.shadow.length > 0 ? ['', fmtDimMap('ShadowPx', parsed.shadow)] : []),
    ...(parsed.typography?.fontSize?.length > 0 ? ['', fmtDimMap('TypographyFontSizePx', parsed.typography.fontSize)] : []),
    ...(parsed.density.length > 0 ? ['', 'var Density = map[string]float64{', ...parsed.density.map(([k, n]) => `\t${escapeTargetString(k, 'go')}: ${n},`), '}'] : []),
    ...renderGoDensityTiers(parsed.densityTiers, { includePixelGroups: true }),
    '',
  ];
  return lines.join('\n');
}

function renderRustLinuxScalars(parsed, banner) {
  const fmtDimMod = (modName, entries, indent = '') => [
    `${indent}pub mod ${modName} {`,
    ...entries.filter(([, d]) => d.nativePx !== null).map(([k, d]) => `${indent}    pub const ${toSnakeUpper(k)}: f64 = ${fmtRustFloat(d.nativePx)};`),
    `${indent}}`,
  ];
  const fmtIntMod = (modName, rustType, entries) => [
    `pub mod ${modName} {`,
    ...entries.map(([k, v]) => `    pub const ${toSnakeUpper(k)}: ${rustType} = ${v};`),
    '}',
  ];
  const lines = [
    banner,
    '// Typed GTK 4 non-color scalar tokens (colors stay in spina-tokens.generated.css @define-color).',
    '',
    ...fmtDimMod('space_px', parsed.space),
    '',
    ...fmtDimMod('radius_px', parsed.radius),
    '',
    ...fmtDimMod('font_size_px', parsed.fontSize),
    '',
    ...fmtIntMod('motion_ms', 'i64', parsed.motion),
    '',
    ...fmtIntMod('z_index', 'i64', parsed.zIndex),
    '',
    ...fmtDimMod('breakpoints_px', parsed.breakpoints),
    ...(parsed.border.length > 0 ? ['', ...fmtDimMod('border_px', parsed.border)] : []),
    ...(parsed.shadow.length > 0 ? ['', ...fmtDimMod('shadow_px', parsed.shadow)] : []),
    ...(parsed.typography?.fontSize?.length > 0 ? ['', ...fmtDimMod('typography_font_size_px', parsed.typography.fontSize)] : []),
    ...(parsed.density.length > 0 ? [
      '',
      'pub mod density {',
      ...parsed.density.map(([k, n]) => `    pub const ${toSnakeUpper(k)}: f64 = ${fmtRustFloat(n)};`),
      '}',
    ] : []),
    ...(parsed.densityTiers.length > 0 ? [
      '',
      '#[derive(Debug, Clone, Copy, PartialEq, Eq)]',
      'pub enum DensityTier {',
      ...parsed.densityTiers.map((t) => `    ${extPascal(t.id)},`),
      '}',
      ...parsed.densityTiers.flatMap((t) => [
        '',
        `pub mod density_${t.id} {`,
        ...(t.hasScale ? [`    pub const SCALE: f64 = ${fmtRustFloat(t.scale)};`] : []),
        ...(t.space.length > 0 ? fmtDimMod('space_px', t.space, '    ') : []),
        ...(t.radius.length > 0 ? fmtDimMod('radius_px', t.radius, '    ') : []),
        ...(t.fontSize.length > 0 ? fmtDimMod('font_size_px', t.fontSize, '    ') : []),
        '}',
      ]),
    ] : []),
    '',
  ];
  return lines.join('\n');
}

function generateExtendedTokens(config, tokensDoc, tokensSha256, options = {}) {
  const parsed = validateExtendedTokensDoc(tokensDoc, options.themes ?? {});
  if (options.contrastPairs !== null && options.contrastPairs !== undefined) {
    validateContrastPairs(parsed, options.contrastPairs, {
      variances: options.variances ?? [],
      variancesOk: options.variancesOk ?? true,
      variancesErrors: options.variancesErrors ?? [],
    });
  }
  const typeName = safeTypeName(config.app_name);
  const pkgSlug = safeKotlinPkg(config.app_name);
  const appPrefix = safeAppPrefix(config.app_name);
  const platforms = new Set(config.platforms);
  const p = resolvePaths(config);
  const outputs = [];

  if (platforms.has('macos') || platforms.has('ios')) {
    outputs.push({ relPath: `${p.apple}/Generated/SpinaTokens.generated.swift`, content: renderExtendedSwift(parsed, typeName, generatedBanner(tokensSha256, 'slash', 'tokens')) });
  }
  if (platforms.has('android')) {
    outputs.push({ relPath: `${p.android}/generated/SpinaTokens.generated.kt`, content: renderExtendedKotlin(parsed, typeName, pkgSlug, generatedBanner(tokensSha256, 'slash', 'tokens')) });
  }
  if (platforms.has('harmony')) {
    const h = renderExtendedHarmony(parsed, typeName, generatedBanner(tokensSha256, 'slash', 'tokens'));
    outputs.push(
      { relPath: `${p.harmony}/generated/SpinaTokens.generated.ets`, content: h.ets },
      { relPath: `${p.harmony}/entry/src/main/resources/base/element/color.json`, content: h.baseColorJson },
      { relPath: `${p.harmony}/entry/src/main/resources/dark/element/color.json`, content: h.darkColorJson },
    );
    if (h.highContrastColorJson) {
      outputs.push({ relPath: `${p.harmony}/entry/src/main/resources/high-contrast/element/color.json`, content: h.highContrastColorJson });
    }
    for (const tc of h.themeColorJsons) {
      outputs.push({ relPath: `${p.harmony}/entry/src/main/resources/${tc.dir}/element/color.json`, content: tc.content });
    }
  }
  if (platforms.has('windows')) {
    outputs.push({ relPath: `${p.windows}/Generated/SpinaTokens.generated.xaml`, content: renderExtendedWinUIXaml(parsed, typeName, generatedBanner(tokensSha256, 'xml', 'tokens')) });
  }
  if (platforms.has('linux')) {
    const linuxTarget = config.targets?.linux ?? 'rust';
    const gtkPrefix = appPrefix.replace(/-/g, '_');
    const seenGtk = new Set();
    const lightLines = parsed.lightColors.map(([k, c]) => {
      const name = `${gtkPrefix}_${camelToSnake(k.replace(/-/g, '_'))}`;
      if (seenGtk.has(name)) throw new Error(`GTK color collision: ${name}`);
      seenGtk.add(name);
      return `@define-color ${name} ${c.css};`;
    });
    const darkLines = parsed.darkColors.map(([k, c]) => {
      const name = `${gtkPrefix}_dark_${camelToSnake(k.replace(/-/g, '_'))}`;
      if (seenGtk.has(name)) throw new Error(`GTK light/dark color collision: ${name}`);
      seenGtk.add(name);
      return `@define-color ${name} ${c.css};`;
    });
    const gtk = [generatedBanner(tokensSha256, 'css', 'tokens'), ...lightLines, ...darkLines, ''].join('\n');
    outputs.push({ relPath: `${p.linux}/generated/spina-tokens.generated.css`, content: gtk });
    if (linuxTarget === 'go') {
      outputs.push({ relPath: `${p.linux}/generated/spina_tokens.go`, content: renderGoLinuxScalars(parsed, generatedBanner(tokensSha256, 'slash', 'tokens')) });
    } else if (linuxTarget === 'rust' && Boolean(config._hasTargetsSec)) {
      outputs.push({ relPath: `${p.linux}/generated/spina_tokens.rs`, content: renderRustLinuxScalars(parsed, generatedBanner(tokensSha256, 'slash', 'tokens')) });
    }
  }
  if (platforms.has('web')) {
    const web = [generatedBanner(tokensSha256, 'css', 'tokens'), ...renderExtendedCssVars(parsed, appPrefix, { colorScheme: 'light dark' })].join('\n');
    outputs.push({ relPath: `${p.web}/generated/spina-tokens.generated.css`, content: web });
  }
  if (platforms.has('tui')) {
    outputs.push({ relPath: `${p.tui}/generated/spina_tokens.go`, content: renderGoTui(parsed, generatedBanner(tokensSha256, 'slash', 'tokens')) });
  }
  return outputs;
}

function extractXamlKeys(xaml) {
  return [...new Set([...xaml.matchAll(/<(?:Color|SolidColorBrush|x:Double|x:Int32|x:String)\s+x:Key="([^"]+)"/g)].map((m) => m[1]))]
    .sort(cmpCodeUnit);
}

function extractCssCustomProps(cssText) {
  return [...new Set([...cssText.matchAll(/(--[a-zA-Z0-9_-]+)\s*:/g)].map((m) => m[1]))].sort(cmpCodeUnit);
}

function extractGtkColorNames(gtkText) {
  return [...new Set([...gtkText.matchAll(/^@define-color\s+([a-zA-Z0-9_]+)\s+/gm)].map((m) => m[1]))].sort(cmpCodeUnit);
}

function extractSwiftTokenPaths(swiftText, typeName) {
  const stack = [];
  const out = new Set();
  for (const rawLine of swiftText.split(/\r?\n/)) {
    const line = rawLine.trim();
    const em = line.match(/^public enum ([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[^{]+)?\s*\{$/);
    if (em) { stack.push(em[1]); continue; }
    if (line === '}' && stack.length > 0) { stack.pop(); continue; }
    const lm = line.match(/^public static let ([A-Za-z_][A-Za-z0-9_]*)\s*:/);
    if (lm && stack[0] === `${typeName}Tokens`) out.add(`${stack.join('.')}.${lm[1]}`);
    const cm = line.match(/^case ([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (cm && stack[0] === `${typeName}Tokens`) out.add(`${stack.join('.')}.${cm[1]}`);
  }
  return [...out].sort(cmpCodeUnit);
}

/**
 * Compile normalized, platform-prefix-bridged token metadata for Faber
 * (`spina export --format faber-tokens --json`). Derives `allowed_token_names`
 * directly from the canonical platform renderers so allowlists stay 1:1 with
 * emitted code for both `dtcg` and `dtcg-extended`.
 */
export function compileFaberTokenExport(config, tokensDoc, tokensSha256, options = {}) {
  const typeName = safeTypeName(config.app_name);
  const appPrefix = safeAppPrefix(config.app_name);
  const gtkPrefix = appPrefix.replace(/-/g, '_');
  const mode = config.contracts.tokens;
  const sortedUnique = (arr) => [...new Set(arr)].sort(cmpCodeUnit);

  if (mode === 'dtcg') {
    const parsed = validateTokensDoc(tokensDoc);
    const space = Object.fromEntries(parsed.space.map(([k, v]) => [k, parsePxNumber(v, `space.${k}`)]));
    const radius = Object.fromEntries(parsed.radius.map(([k, v]) => [k, parsePxNumber(v, `radius.${k}`)]));
    const shadow = Object.fromEntries(parsed.shadow.map(([k, v]) => [k, parsePxNumber(v, `shadow.${k}`)]));
    const fontSize = Object.fromEntries(parsed.fontSize.map(([k, v]) => [k, parsePxNumber(v, `fontSize.${k}`)]));
    const motionMs = Object.fromEntries(parsed.motion.map(([k, v]) => [k, parseDurationMs(v, `motion.${k}`)]));
    const light = Object.fromEntries(parsed.lightColors.map(([k, v]) => [k, parseHexColor(v, `color.light.${k}`)]));
    const dark = Object.fromEntries(parsed.darkColors.map(([k, v]) => [k, parseHexColor(v, `color.dark.${k}`)]));
    const gtkText = [
      ...parsed.lightColors.map(([k, v]) => `@define-color ${gtkPrefix}_${camelToSnake(k)} ${parseHexColor(v, `color.light.${k}`)};`),
      ...parsed.darkColors.map(([k, v]) => `@define-color ${gtkPrefix}_dark_${camelToSnake(k)} ${parseHexColor(v, `color.dark.${k}`)};`),
    ].join('\n');
    const windowsKeys = extractXamlKeys(renderWinUIXaml(parsed, typeName, ''));
    const webCssVars = extractCssCustomProps(renderCssVars(parsed, appPrefix, { ...cssOpts, colorScheme: 'light dark' }).join('\n'));
    const gtkColors = extractGtkColorNames(gtkText);
    const applePaths = extractSwiftTokenPaths(renderSwift(parsed, typeName, ''), typeName);
    return {
      tokens_mode: mode,
      tokens_sha256: tokensSha256 ?? null,
      type_prefix: typeName,
      css_prefix: appPrefix,
      gtk_prefix: gtkPrefix,
      prefixes: {
        apple: `${typeName}Tokens`,
        android: `${typeName}Tokens`,
        harmony: `${typeName}ColorTokens`,
        harmony_color_resource: 'spina_',
        windows: typeName,
        windows_groups: [`${typeName}Color`, `${typeName}Brush`, `${typeName}Space`, `${typeName}Radius`, `${typeName}Shadow`, `${typeName}FontSize`, `${typeName}MotionMs`],
        web_css: `--${appPrefix}-`,
        linux_gtk: `${gtkPrefix}_`,
        tui: 'spina_tokens',
      },
      tokens: {
        space,
        radius,
        shadow,
        fontSize,
        motionMs,
        color: { light, dark },
      },
      allowed_token_names: {
        windows: windowsKeys,
        web_css: webCssVars,
        linux_gtk: gtkColors,
        apple: applePaths,
      },
    };
  }

  if (mode === 'dtcg-extended') {
    const parsed = validateExtendedTokensDoc(tokensDoc, options.themes ?? {});
    if (options.contrastPairs !== null && options.contrastPairs !== undefined) {
      validateContrastPairs(parsed, options.contrastPairs, {
        variances: options.variances ?? [],
        variancesOk: options.variancesOk ?? true,
        variancesErrors: options.variancesErrors ?? [],
      });
    }
    const dimMap = (arr) => Object.fromEntries(arr.map(([k, d]) => [k, d.nativePx !== null ? d.nativePx : d.css]));
    const colorMap = (arr) => Object.fromEntries(arr.map(([k, c]) => [k, c.css]));
    const gtkText = [
      ...parsed.lightColors.map(([k, c]) => `@define-color ${gtkPrefix}_${camelToSnake(k.replace(/-/g, '_'))} ${c.css};`),
      ...parsed.darkColors.map(([k, c]) => `@define-color ${gtkPrefix}_dark_${camelToSnake(k.replace(/-/g, '_'))} ${c.css};`),
    ].join('\n');
    const windowsKeys = extractXamlKeys(renderExtendedWinUIXaml(parsed, typeName, ''));
    const webCssVars = extractCssCustomProps(renderExtendedCssVars(parsed, appPrefix, { colorScheme: 'light dark' }).join('\n'));
    const gtkColors = extractGtkColorNames(gtkText);
    const applePaths = extractSwiftTokenPaths(renderExtendedSwift(parsed, typeName, ''), typeName);
    const winGroups = sortedUnique([
      `${typeName}Color`, `${typeName}Brush`, `${typeName}Space`, `${typeName}Radius`,
      `${typeName}Border`, `${typeName}Shadow`, `${typeName}ShadowsLight`, `${typeName}ShadowsDark`,
      `${typeName}FontSize`, `${typeName}TypographyFontSize`, `${typeName}FontFamily`,
      `${typeName}FontWeight`, `${typeName}LineHeight`, `${typeName}LetterSpacing`,
      `${typeName}Measure`, `${typeName}MotionMs`, `${typeName}Easing`, `${typeName}Density`,
      `${typeName}ZIndex`, `${typeName}Breakpoint`,
    ]);
    return {
      tokens_mode: mode,
      tokens_sha256: tokensSha256 ?? null,
      type_prefix: typeName,
      css_prefix: appPrefix,
      gtk_prefix: gtkPrefix,
      prefixes: {
        apple: `${typeName}Tokens`,
        android: `${typeName}Tokens`,
        harmony: `${typeName}ColorTokens`,
        harmony_color_resource: 'spina_',
        windows: typeName,
        windows_groups: winGroups,
        web_css: `--${appPrefix}-`,
        linux_gtk: `${gtkPrefix}_`,
        tui: 'spina_tokens',
      },
      tokens: {
        space: dimMap(parsed.space),
        radius: dimMap(parsed.radius),
        border: dimMap(parsed.border),
        shadow: dimMap(parsed.shadow),
        fontSize: dimMap(parsed.fontSize),
        motionMs: Object.fromEntries(parsed.motion),
        easing: Object.fromEntries(parsed.easing.map(([k, e]) => [k, e.css])),
        typography: {
          fontSize: dimMap(parsed.typography.fontSize),
          fontFamily: Object.fromEntries(parsed.typography.fontFamily.map(([k, f]) => [k, f.nativeStack])),
          fontWeight: Object.fromEntries(parsed.typography.fontWeight),
          lineHeight: dimMap(parsed.typography.lineHeight),
          letterSpacing: dimMap(parsed.typography.letterSpacing),
          measure: dimMap(parsed.typography.measure),
        },
        density: Object.fromEntries(parsed.density),
        density_tiers: parsed.densityTiers.map((t) => ({
          id: t.id,
          ...(t.hasScale ? { scale: t.scale } : {}),
          space: dimMap(t.space),
          radius: dimMap(t.radius),
          fontSize: dimMap(t.fontSize),
        })),
        zIndex: Object.fromEntries(parsed.zIndex),
        breakpoints: dimMap(parsed.breakpoints),
        color: {
          light: colorMap(parsed.lightColors),
          dark: colorMap(parsed.darkColors),
          ...(parsed.highContrastColors.length > 0 ? { highContrast: colorMap(parsed.highContrastColors) } : {}),
        },
        ...(parsed.themes.length > 0
          ? { themes: Object.fromEntries(parsed.themes.map(([tn, entries]) => [tn, colorMap(entries)])) }
          : {}),
      },
      allowed_token_names: {
        windows: windowsKeys,
        web_css: webCssVars,
        linux_gtk: gtkColors,
        apple: applePaths,
      },
    };
  }

  return null;
}
