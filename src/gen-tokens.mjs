/**
 * Zero-dependency W3C DTCG 2025.10 Tier-1 design token compiler (Decision #398).
 * Accepts DTCG string dimensions/durations and `{ value, unit }` objects, validates
 * `$type`, rejects Tier-2 OS chrome (including inside references), negative dimensions,
 * non-opaque alpha, unsafe/colliding keys, and uses shared CSS/Harmony helpers.
 */

import { FORBIDDEN_TIER2_TOKEN_PREFIXES, resolvePaths } from './constants.mjs';
import { generatedBanner } from './hash.mjs';
import {
  HARMONY_HEX_RE,
  HARMONY_OHOS_RE,
  camelToKebab,
  camelToPascal,
  camelToSnake,
  isPlainObject,
  renderCssVars,
  safeAppPrefix,
  safeIdent,
  safeKotlinPkg,
  safeTypeName,
} from './utils.mjs';

const SAFE_TOKEN_KEY_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
const MAX_INT32_MS = 2147483647;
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
  if (/^onPrimary|^onSecondary|^onTertiary|^onError/.test(key)) return 'SystemColorHighlightTextColor';
  if (/^primary|^secondary|^tertiary|^error/.test(key)) return 'SystemColorHighlightColor';
  if (/^onBackground|^onSurface|^foreground/.test(key)) return 'SystemColorWindowTextColor';
  if (/^outline/.test(key)) return 'SystemColorGrayTextColor';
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
  if (HARMONY_HEX_RE.test(ets)) throw new Error('HarmonyOS invariant violated: generated ArkTS tokens contain raw hex color');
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

export function generateTokens(config, tokensDoc, tokensSha256) {
  if (config.contracts.tokens === 'none') return [];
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
    const gtk = [generatedBanner(tokensSha256, 'css', 'tokens'), ...lightLines, ...darkLines, ...renderCssVars(parsed, appPrefix, { ...cssOpts, darkWindowSelector: `window.${appPrefix}-dark` })].join('\n');
    outputs.push({ relPath: `${p.linux}/generated/spina-tokens.generated.css`, content: gtk });
  }
  if (platforms.has('web')) {
    const web = [generatedBanner(tokensSha256, 'css', 'tokens'), ...renderCssVars(parsed, appPrefix, { ...cssOpts, colorScheme: 'light dark' })].join('\n');
    outputs.push({ relPath: `${p.web}/generated/spina-tokens.generated.css`, content: web });
  }
  return outputs;
}
