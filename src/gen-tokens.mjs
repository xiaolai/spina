/**
 * Zero-dependency W3C DTCG 2025.10 Tier-1 design token compiler.
 * Lifted & refined from `gravitas/scripts/gen-ui-tokens.mjs` (Decision #398).
 *
 * Emits (strictly for enabled platforms):
 *   - Swift (`apple/.../SpinaTokens.generated.swift`)
 *   - Kotlin (`android/.../SpinaTokens.generated.kt`)
 *   - HarmonyOS (`harmony/.../SpinaTokens.generated.ets` + `base/element/color.json` + `dark/element/color.json` using `$r('app.color.*')`)
 *   - WinUI 3 (`windows/.../SpinaTokens.generated.xaml` with ThemeDictionaries: Light/Dark/HighContrast)
 *   - GTK4 CSS (`linux/.../spina-tokens.generated.css`)
 *   - Web CSS (`web/.../spina-tokens.generated.css`)
 *
 * Rejects Tier-2 OS chrome tokens (Liquid Glass, Mica, Acrylic, Vibrancy, etc.)
 * and raw hex / legacy `ohos_id_*` literals in HarmonyOS ArkTS output.
 */

import { FORBIDDEN_TIER2_TOKEN_PREFIXES } from './constants.mjs';
import { generatedBanner } from './hash.mjs';

const HARMONY_HEX_RE = /['"]#[0-9A-Fa-f]{6,8}['"]/;
const HARMONY_OHOS_RE = /\bohos_id_[a-zA-Z0-9_]+\b/;

export const camelToKebab = (s) => s.replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase();
export const camelToSnake = (s) => s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
export const camelToPascal = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);

const SAFE_TOKEN_KEY_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
const MAX_INT32_MS = 2147483647;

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

export function resolveTokenRef(root, rawValue, seen = new Set()) {
  if (typeof rawValue !== 'string') return rawValue;
  const m = rawValue.match(/^\{([^}]+)\}$/);
  if (!m) return rawValue;
  if (seen.has(m[1])) {
    throw new Error(`Circular token reference: ${rawValue}`);
  }
  seen.add(m[1]);
  let cur = root;
  for (const p of m[1].split('.')) {
    assertNotTier2('ref', p);
    if (cur == null || typeof cur !== 'object' || !Object.hasOwn(cur, p)) {
      throw new Error(`Unresolved token reference: ${rawValue}`);
    }
    cur = cur[p];
  }
  if (cur && typeof cur === 'object' && '$value' in cur) {
    return resolveTokenRef(root, cur.$value, seen);
  }
  throw new Error(`Token reference ${rawValue} did not resolve to a token with $value`);
}

export function extractGroup(root, groupObj, groupName) {
  if (!groupObj || typeof groupObj !== 'object' || Array.isArray(groupObj)) {
    throw new Error(`Missing or invalid token group "${groupName}"`);
  }
  const entries = [];
  const normSeen = new Map();
  for (const key of Object.keys(groupObj).sort()) {
    if (key.startsWith('$')) continue;
    if (!SAFE_TOKEN_KEY_RE.test(key)) {
      throw new Error(`Invalid token key "${groupName}.${key}": expected /^[a-zA-Z_][a-zA-Z0-9_]*$/`);
    }
    assertNotTier2(groupName, key);
    const norm = key.toLowerCase();
    if (normSeen.has(norm)) {
      throw new Error(`Token key collision in "${groupName}": "${normSeen.get(norm)}" and "${key}" collide after normalization`);
    }
    normSeen.set(norm, key);
    const val = groupObj[key];
    if (!val || typeof val !== 'object' || !('$value' in val)) {
      throw new Error(`Invalid token "${groupName}.${key}": expected DTCG object with $value`);
    }
    entries.push([key, resolveTokenRef(root, val.$value), val.$description ?? '']);
  }
  return entries;
}

export function parsePxNumber(val, name) {
  if (typeof val === 'number') return val;
  const m = typeof val === 'string' && val.match(/^(-?\d+(?:\.\d+)?)px$/);
  if (!m) throw new Error(`Invalid px dimension for ${name}: ${JSON.stringify(val)}`);
  return Number(m[1]);
}

export function parseDurationMs(val, name) {
  let num = NaN;
  if (typeof val === 'number') {
    num = Math.round(val);
  } else if (typeof val === 'string') {
    const ms = val.match(/^(\d+(?:\.\d+)?)ms$/);
    if (ms) num = Math.round(Number(ms[1]));
    const sec = val.match(/^(\d+(?:\.\d+)?)s$/);
    if (sec) num = Math.round(Number(sec[1]) * 1000);
  }
  if (!Number.isFinite(num) || num < 0 || num > MAX_INT32_MS) {
    throw new Error(`Invalid duration for ${name}: ${JSON.stringify(val)} (expected 0..${MAX_INT32_MS}ms)`);
  }
  return num;
}

export function parseHexColor(val, name) {
  if (typeof val === 'string' && /^#[0-9A-Fa-f]{6}$/.test(val)) return val.toUpperCase();
  if (val && typeof val === 'object' && typeof val.hex === 'string' && /^#[0-9A-Fa-f]{6}$/.test(val.hex)) {
    if (val.alpha !== undefined && val.alpha !== 1) {
      throw new Error(`Non-opaque alpha unsupported for ${name}: ${JSON.stringify(val.alpha)}`);
    }
    return val.hex.toUpperCase();
  }
  throw new Error(`Invalid 6-digit hex color for ${name}: ${JSON.stringify(val)}`);
}

function validateColorParity(lightColors, darkColors) {
  const lightKeys = lightColors.map(([k]) => k).sort();
  const darkKeys = darkColors.map(([k]) => k).sort();
  const lightSet = new Set(lightKeys);
  const darkSet = new Set(darkKeys);
  for (const k of lightKeys) {
    if (!darkSet.has(k)) throw new Error(`Dark color parity mismatch: missing color.dark.${k}`);
  }
  for (const k of darkKeys) {
    if (!lightSet.has(k)) throw new Error(`Dark color parity mismatch: extra color.dark.${k} not in color.light`);
  }
}

function validateTokensDoc(tokens) {
  if (!tokens || typeof tokens !== 'object' || Array.isArray(tokens)) {
    throw new Error('contracts/tokens.json must be a JSON object');
  }
  for (const topKey of Object.keys(tokens)) {
    if (topKey.startsWith('$')) continue;
    assertNotTier2('', topKey);
  }
  const space = extractGroup(tokens, tokens.space, 'space');
  const radius = extractGroup(tokens, tokens.radius, 'radius');
  const shadow = extractGroup(tokens, tokens.shadow, 'shadow');
  const fontSize = extractGroup(tokens, tokens.fontSize, 'fontSize');
  const motion = extractGroup(tokens, tokens.motion, 'motion');
  if (!tokens.color || typeof tokens.color !== 'object') {
    throw new Error('Missing color group in contracts/tokens.json');
  }
  const lightColors = extractGroup(tokens, tokens.color.light, 'color.light');
  const darkColors = extractGroup(tokens, tokens.color.dark, 'color.dark');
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

function renderWebCss(parsed, appPrefix, banner) {
  const lines = [
    banner,
    ':root {',
    ...parsed.space.map(([k, v]) => `  --${appPrefix}-space-${camelToKebab(k)}: ${parsePxNumber(v, `space.${k}`)}px;`),
    ...parsed.radius.map(([k, v]) => `  --${appPrefix}-radius-${camelToKebab(k)}: ${parsePxNumber(v, `radius.${k}`)}px;`),
    ...parsed.shadow.map(([k, v]) => `  --${appPrefix}-shadow-${camelToKebab(k)}: ${parsePxNumber(v, `shadow.${k}`)}px;`),
    ...parsed.shadow.map(([k, v]) => `  --${appPrefix}-shadow-${camelToKebab(k)}: ${parsePxNumber(v, `shadow.${k}`)}px;`),
    ...parsed.fontSize.map(([k, v]) => `  --${appPrefix}-font-size-${camelToKebab(k)}: ${parsePxNumber(v, `fontSize.${k}`)}px;`),
    ...parsed.motion.map(([k, v]) => `  --${appPrefix}-motion-${camelToKebab(k)}: ${parseDurationMs(v, `motion.${k}`)}ms;`),
    ...parsed.lightColors.map(([k, v]) => `  --${appPrefix}-color-${camelToKebab(k)}: ${parseHexColor(v, `color.light.${k}`)};`),
    '}',
    '',
    ':root[data-theme="dark"] {',
    ...parsed.darkColors.map(([k, v]) => `  --${appPrefix}-color-${camelToKebab(k)}: ${parseHexColor(v, `color.dark.${k}`)};`),
    '}',
    '',
    '@media (prefers-color-scheme: dark) {',
    '  :root:not([data-theme="light"]) {',
    ...parsed.darkColors.map(([k, v]) => `    --${appPrefix}-color-${camelToKebab(k)}: ${parseHexColor(v, `color.dark.${k}`)};`),
    '  }',
    '}',
    '',
  ];
  return lines.join('\n');
}

function renderSwift(parsed, typeName, banner) {
  return [
    banner,
    'import CoreGraphics',
    'import SwiftUI',
    '',
    `public enum ${typeName}Tokens {`,
    '    public enum Space {',
    ...parsed.space.map(([k, v]) => `        public static let ${k}: CGFloat = ${parsePxNumber(v, `space.${k}`)}`),
    '    }',
    '    public enum Radius {',
    ...parsed.radius.map(([k, v]) => `        public static let ${k}: CGFloat = ${parsePxNumber(v, `radius.${k}`)}`),
    '    }',
    '    public enum Shadow {',
    ...parsed.shadow.map(([k, v]) => `        public static let ${k}: CGFloat = ${parsePxNumber(v, `shadow.${k}`)}`),
    '    }',
    '    public enum FontSize {',
    ...parsed.fontSize.map(([k, v]) => `        public static let ${k}: CGFloat = ${parsePxNumber(v, `fontSize.${k}`)}`),
    '    }',
    '    public enum MotionMs {',
    ...parsed.motion.map(([k, v]) => `        public static let ${k}: Int = ${parseDurationMs(v, `motion.${k}`)}`),
    '    }',
    '    public enum LightColorHex {',
    ...parsed.lightColors.map(([k, v]) => `        public static let ${k}: UInt32 = 0x${parseHexColor(v, `color.light.${k}`).slice(1)}`),
    '    }',
    '    public enum DarkColorHex {',
    ...parsed.darkColors.map(([k, v]) => `        public static let ${k}: UInt32 = 0x${parseHexColor(v, `color.dark.${k}`).slice(1)}`),
    '    }',
    '}',
    '',
  ].join('\n');
}

function renderKotlin(parsed, typeName, pkgSlug, banner) {
  return [
    banner,
    `package com.spina.${pkgSlug}.generated`,
    '',
    `object ${typeName}Tokens {`,
    '    object Space {',
    ...parsed.space.map(([k, v]) => `        const val ${k}: Float = ${parsePxNumber(v, `space.${k}`)}f`),
    '    }',
    '    object Radius {',
    ...parsed.radius.map(([k, v]) => `        const val ${k}: Float = ${parsePxNumber(v, `radius.${k}`)}f`),
    '    }',
    '    object Shadow {',
    ...parsed.shadow.map(([k, v]) => `        const val ${k}: Float = ${parsePxNumber(v, `shadow.${k}`)}f`),
    '    }',
    '    object FontSize {',
    ...parsed.fontSize.map(([k, v]) => `        const val ${k}: Float = ${parsePxNumber(v, `fontSize.${k}`)}f`),
    '    }',
    '    object MotionMs {',
    ...parsed.motion.map(([k, v]) => `        const val ${k}: Long = ${parseDurationMs(v, `motion.${k}`)}L`),
    '    }',
    '    object LightColors {',
    ...parsed.lightColors.map(([k, v]) => `        const val ${k}: Long = 0xFF${parseHexColor(v, `color.light.${k}`).slice(1)}L`),
    '    }',
    '    object DarkColors {',
    ...parsed.darkColors.map(([k, v]) => `        const val ${k}: Long = 0xFF${parseHexColor(v, `color.dark.${k}`).slice(1)}L`),
    '    }',
    '}',
    '',
  ].join('\n');
}

function renderHarmony(parsed, typeName, banner) {
  const colorName = (k) => `spina_${camelToSnake(k)}`;
  const etsLines = [
    banner,
    `// HarmonyOS NEXT Tier-1 semantic tokens using $r('app.color.*') with dark/color.json parity.`,
    `export class ${typeName}ColorTokens {`,
    ...parsed.lightColors.map(([k]) => `  static readonly ${k}: Resource = $r('app.color.${colorName(k)}');`),
    '}',
    `export class ${typeName}SpaceTokens {`,
    ...parsed.space.map(([k, v]) => `  static readonly ${k}: number = ${parsePxNumber(v, `space.${k}`)};`),
    '}',
    `export class ${typeName}RadiusTokens {`,
    ...parsed.radius.map(([k, v]) => `  static readonly ${k}: number = ${parsePxNumber(v, `radius.${k}`)};`),
    '}',
    `export class ${typeName}ShadowTokens {`,
    ...parsed.shadow.map(([k, v]) => `  static readonly ${k}: number = ${parsePxNumber(v, `shadow.${k}`)};`),
    '}',
    `export class ${typeName}FontTokens {`,
    ...parsed.fontSize.map(([k, v]) => `  static readonly ${k}: number = ${parsePxNumber(v, `fontSize.${k}`)};`),
    '}',
    `export class ${typeName}MotionTokens {`,
    ...parsed.motion.map(([k, v]) => `  static readonly ${k}: number = ${parseDurationMs(v, `motion.${k}`)};`),
    '}',
    '',
  ];
  const ets = etsLines.join('\n');
  if (HARMONY_HEX_RE.test(ets)) {
    throw new Error('HarmonyOS invariant violated: generated ArkTS tokens contain raw hex color');
  }
  if (HARMONY_OHOS_RE.test(ets)) {
    throw new Error('HarmonyOS invariant violated: generated ArkTS tokens contain legacy ohos_id_*');
  }
  const baseColorJson = JSON.stringify(
    { color: parsed.lightColors.map(([k, v]) => ({ name: colorName(k), value: parseHexColor(v, `color.light.${k}`) })) },
    null,
    2,
  ) + '\n';
  const darkColorJson = JSON.stringify(
    { color: parsed.darkColors.map(([k, v]) => ({ name: colorName(k), value: parseHexColor(v, `color.dark.${k}`) })) },
    null,
    2,
  ) + '\n';
  return { ets, baseColorJson, darkColorJson };
}

function renderWinUIXaml(parsed, typeName, banner) {
  const dict = (key, colors, grp) => [
    `        <ResourceDictionary x:Key="${key}">`,
    ...colors.map(([k, v]) => `            <Color x:Key="${typeName}Color${camelToPascal(k)}">#FF${parseHexColor(v, `${grp}.${k}`).slice(1)}</Color>`),
    ...colors.map(([k]) => `            <SolidColorBrush x:Key="${typeName}Brush${camelToPascal(k)}" Color="{StaticResource ${typeName}Color${camelToPascal(k)}}" />`),
    '        </ResourceDictionary>',
  ];
  return [
    '<?xml version="1.0" encoding="utf-8"?>',
    banner,
    '<ResourceDictionary',
    '    xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"',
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
    '</ResourceDictionary>',
    '',
  ].join('\n');
}

function renderGtkCss(parsed, appPrefix, banner) {
  return [
    banner,
    ...parsed.lightColors.map(([k, v]) => `@define-color ${appPrefix}_${camelToSnake(k)} ${parseHexColor(v, `color.light.${k}`)};`),
    ...parsed.darkColors.map(([k, v]) => `@define-color ${appPrefix}_dark_${camelToSnake(k)} ${parseHexColor(v, `color.dark.${k}`)};`),
    ':root {',
    ...parsed.space.map(([k, v]) => `  --${appPrefix}-space-${camelToKebab(k)}: ${parsePxNumber(v, `space.${k}`)}px;`),
    ...parsed.radius.map(([k, v]) => `  --${appPrefix}-radius-${camelToKebab(k)}: ${parsePxNumber(v, `radius.${k}`)}px;`),
    ...parsed.shadow.map(([k, v]) => `  --${appPrefix}-shadow-${camelToKebab(k)}: ${parsePxNumber(v, `shadow.${k}`)}px;`),
    ...parsed.fontSize.map(([k, v]) => `  --${appPrefix}-font-size-${camelToKebab(k)}: ${parsePxNumber(v, `fontSize.${k}`)}px;`),
    ...parsed.motion.map(([k, v]) => `  --${appPrefix}-motion-${camelToKebab(k)}: ${parseDurationMs(v, `motion.${k}`)}ms;`),
    ...parsed.lightColors.map(([k, v]) => `  --${appPrefix}-color-${camelToKebab(k)}: ${parseHexColor(v, `color.light.${k}`)};`),
    '}',
    `window.${appPrefix}-dark {`,
    ...parsed.darkColors.map(([k, v]) => `  --${appPrefix}-color-${camelToKebab(k)}: ${parseHexColor(v, `color.dark.${k}`)};`),
    '}',
    '',
  ].join('\n');
}

export function generateTokens(config, tokensDoc, contractSha256) {
  if (config.contracts.tokens === 'none') return [];
  const parsed = validateTokensDoc(tokensDoc);
  const typeName = camelToPascal(config.app_name.replace(/[^a-zA-Z0-9]+(.)/g, (_, c) => c.toUpperCase()));
  const pkgSlug = config.app_name.replace(/[^a-z0-9]/g, '');
  const appPrefix = config.app_name.replace(/[^a-z0-9]+/g, '-');
  const platforms = new Set(config.platforms);
  const outputs = [];

  if (platforms.has('macos') || platforms.has('ios')) {
    outputs.push({
      relPath: 'apple/Generated/SpinaTokens.generated.swift',
      content: renderSwift(parsed, typeName, generatedBanner(contractSha256, 'slash')),
    });
  }
  if (platforms.has('android')) {
    outputs.push({
      relPath: 'android/generated/SpinaTokens.generated.kt',
      content: renderKotlin(parsed, typeName, pkgSlug, generatedBanner(contractSha256, 'slash')),
    });
  }
  if (platforms.has('harmony')) {
    const h = renderHarmony(parsed, typeName, generatedBanner(contractSha256, 'slash'));
    outputs.push(
      { relPath: 'harmony/generated/SpinaTokens.generated.ets', content: h.ets },
      { relPath: 'harmony/entry/src/main/resources/base/element/color.json', content: h.baseColorJson },
      { relPath: 'harmony/entry/src/main/resources/dark/element/color.json', content: h.darkColorJson },
    );
  }
  if (platforms.has('windows')) {
    outputs.push({
      relPath: 'windows/Generated/SpinaTokens.generated.xaml',
      content: renderWinUIXaml(parsed, typeName, generatedBanner(contractSha256, 'xml')),
    });
  }
  if (platforms.has('linux')) {
    outputs.push({
      relPath: 'linux/generated/spina-tokens.generated.css',
      content: renderGtkCss(parsed, appPrefix, generatedBanner(contractSha256, 'css')),
    });
  }
  if (platforms.has('web')) {
    outputs.push({
      relPath: 'web/generated/spina-tokens.generated.css',
      content: renderWebCss(parsed, appPrefix, generatedBanner(contractSha256, 'css')),
    });
  }
  return outputs;
}
