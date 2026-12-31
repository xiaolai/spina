/**
 * Extended DTCG platform renderers (CSS/Swift/Kotlin/Harmony/WinUI/Go/Rust) & token checks.
 */

import { resolvePaths } from '../kernel/constants.mjs';
import { generatedBanner } from '../kernel/hash.mjs';
import {
  HARMONY_HEX_RE,
  HARMONY_OHOS_RE,
  camelToKebab,
  camelToSnake,
  cmpCodeUnit,
  escapeTargetString,
  isPlainObject,
  renderCssVars,
  safeAppPrefix,
  safeKotlinPkg,
  safeTypeName,
  toSnakeUpper,
} from '../kernel/utils.mjs';
import {
  cssOpts,
  extIdent,
  extPascal,
  fmtRustFloat,
  highContrastSystemColorFor,
  parseDurationMs,
  parseHexColor,
  parsePxNumber,
  renderSwift,
  renderWinUIXaml,
  validateContrastPairs,
  validateTokensDoc,
} from './gen-tokens.mjs';
import { validateExtendedTokensDoc } from './gen-tokens-extended.mjs';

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
    ...(parsed.opacity ?? []).map(([k, n]) => `  --${prefix}-opacity-${camelToKebab(k)}: ${n};`),
    ...(parsed.thickness ?? []).map(([k, t]) => `  --${prefix}-thickness-${camelToKebab(k)}: ${t.css};`),
    ...(parsed.cornerRadius ?? []).map(([k, c]) => `  --${prefix}-corner-radius-${camelToKebab(k)}: ${c.css};`),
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
    ...((parsed.opacity?.length ?? 0) > 0 ? ['    public enum Opacity {', ...parsed.opacity.map(([k, n]) => `        public static let ${extIdent(k)}: CGFloat = ${n}`), '    }'] : []),
    ...((parsed.thickness?.length ?? 0) > 0 ? ['    public enum Thickness {', ...parsed.thickness.map(([k, t]) => `        public static let ${extIdent(k)}: (top: CGFloat, leading: CGFloat, bottom: CGFloat, trailing: CGFloat) = (${t.top}, ${t.left}, ${t.bottom}, ${t.right})`), '    }'] : []),
    ...((parsed.cornerRadius?.length ?? 0) > 0 ? ['    public enum CornerRadius {', ...parsed.cornerRadius.map(([k, c]) => `        public static let ${extIdent(k)}: (topLeft: CGFloat, topRight: CGFloat, bottomRight: CGFloat, bottomLeft: CGFloat) = (${c.topLeft}, ${c.topRight}, ${c.bottomRight}, ${c.bottomLeft})`), '    }'] : []),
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
    ...((parsed.opacity?.length ?? 0) > 0 ? ['    object Opacity {', ...parsed.opacity.map(([k, n]) => `        const val ${extIdent(k)}: Float = ${n}f`), '    }'] : []),
    ...((parsed.thickness?.length ?? 0) > 0 ? [
      '    data class ThicknessValue(val top: Float, val right: Float, val bottom: Float, val left: Float)',
      '    object Thickness {',
      ...parsed.thickness.map(([k, t]) => `        val ${extIdent(k)}: ThicknessValue = ThicknessValue(${t.top}f, ${t.right}f, ${t.bottom}f, ${t.left}f)`),
      '    }',
    ] : []),
    ...((parsed.cornerRadius?.length ?? 0) > 0 ? [
      '    data class CornerRadiusValue(val topLeft: Float, val topRight: Float, val bottomRight: Float, val bottomLeft: Float)',
      '    object CornerRadius {',
      ...parsed.cornerRadius.map(([k, c]) => `        val ${extIdent(k)}: CornerRadiusValue = CornerRadiusValue(${c.topLeft}f, ${c.topRight}f, ${c.bottomRight}f, ${c.bottomLeft}f)`),
      '    }',
    ] : []),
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
    ...((parsed.opacity?.length ?? 0) > 0 ? [
      `export class ${typeName}OpacityTokens {`,
      ...parsed.opacity.map(([k, n]) => `  static readonly ${extIdent(k)}: number = ${n};`),
      '}',
    ] : []),
    ...((parsed.thickness?.length ?? 0) > 0 ? [
      `export interface ${typeName}Thickness { top: number; right: number; bottom: number; left: number; }`,
      `export class ${typeName}ThicknessTokens {`,
      ...parsed.thickness.map(([k, t]) => `  static readonly ${extIdent(k)}: ${typeName}Thickness = { top: ${t.top}, right: ${t.right}, bottom: ${t.bottom}, left: ${t.left} };`),
      '}',
    ] : []),
    ...((parsed.cornerRadius?.length ?? 0) > 0 ? [
      `export interface ${typeName}CornerRadius { topLeft: number; topRight: number; bottomRight: number; bottomLeft: number; }`,
      `export class ${typeName}CornerRadiusTokens {`,
      ...parsed.cornerRadius.map(([k, c]) => `  static readonly ${extIdent(k)}: ${typeName}CornerRadius = { topLeft: ${c.topLeft}, topRight: ${c.topRight}, bottomRight: ${c.bottomRight}, bottomLeft: ${c.bottomLeft} };`),
      '}',
    ] : []),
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
    ...(parsed.opacity ?? []).map(([k, n]) => `    <x:Double x:Key="${typeName}Opacity${extPascal(k)}">${n}</x:Double>`),
    ...(parsed.thickness ?? []).map(([k, t]) => `    <Thickness x:Key="${typeName}Thickness${extPascal(k)}">${t.left},${t.top},${t.right},${t.bottom}</Thickness>`),
    ...(parsed.cornerRadius ?? []).map(([k, c]) => `    <CornerRadius x:Key="${typeName}Corner${extPascal(k)}">${c.topLeft},${c.topRight},${c.bottomRight},${c.bottomLeft}</CornerRadius>`),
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

export function renderGoTui(parsed, banner) {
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

export function renderGoLinuxScalars(parsed, banner) {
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
    ...((parsed.opacity?.length ?? 0) > 0 ? ['', 'var Opacity = map[string]float64{', ...parsed.opacity.map(([k, n]) => `\t${escapeTargetString(k, 'go')}: ${n},`), '}'] : []),
    ...((parsed.easing?.length ?? 0) > 0 ? ['', 'var Easing = map[string]string{', ...parsed.easing.map(([k, e]) => `\t${escapeTargetString(k, 'go')}: ${escapeTargetString(e.css, 'go')},`), '}'] : []),
    ...((parsed.thickness?.length ?? 0) > 0 ? ['', '// [4]float64 order: {top, right, bottom, left}.', 'var Thickness = map[string][4]float64{', ...parsed.thickness.map(([k, t]) => `\t${escapeTargetString(k, 'go')}: {${t.top}, ${t.right}, ${t.bottom}, ${t.left}},`), '}'] : []),
    ...((parsed.cornerRadius?.length ?? 0) > 0 ? ['', '// [4]float64 order: {topLeft, topRight, bottomRight, bottomLeft}.', 'var CornerRadius = map[string][4]float64{', ...parsed.cornerRadius.map(([k, c]) => `\t${escapeTargetString(k, 'go')}: {${c.topLeft}, ${c.topRight}, ${c.bottomRight}, ${c.bottomLeft}},`), '}'] : []),
    ...renderGoDensityTiers(parsed.densityTiers, { includePixelGroups: true }),
    '',
  ];
  return lines.join('\n');
}

export function renderRustLinuxScalars(parsed, banner) {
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
    ...((parsed.opacity?.length ?? 0) > 0 ? [
      '',
      'pub mod opacity {',
      ...parsed.opacity.map(([k, n]) => `    pub const ${toSnakeUpper(k)}: f64 = ${fmtRustFloat(n)};`),
      '}',
    ] : []),
    ...((parsed.thickness?.length ?? 0) > 0 ? [
      '',
      '// [f64; 4] order: [top, right, bottom, left].',
      'pub mod thickness {',
      ...parsed.thickness.map(([k, t]) => `    pub const ${toSnakeUpper(k)}: [f64; 4] = [${fmtRustFloat(t.top)}, ${fmtRustFloat(t.right)}, ${fmtRustFloat(t.bottom)}, ${fmtRustFloat(t.left)}];`),
      '}',
    ] : []),
    ...((parsed.cornerRadius?.length ?? 0) > 0 ? [
      '',
      '// [f64; 4] order: [topLeft, topRight, bottomRight, bottomLeft].',
      'pub mod corner_radius {',
      ...parsed.cornerRadius.map(([k, c]) => `    pub const ${toSnakeUpper(k)}: [f64; 4] = [${fmtRustFloat(c.topLeft)}, ${fmtRustFloat(c.topRight)}, ${fmtRustFloat(c.bottomRight)}, ${fmtRustFloat(c.bottomLeft)}];`),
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

export function generateExtendedTokens(config, tokensDoc, tokensSha256, options = {}) {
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
  return [...new Set([...xaml.matchAll(/<(?:Color|SolidColorBrush|x:Double|x:Int32|x:String|Thickness|CornerRadius)\s+x:Key="([^"]+)"/g)].map((m) => m[1]))]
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
      `${typeName}Opacity`, `${typeName}Thickness`, `${typeName}Corner`,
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
        ...((parsed.opacity?.length ?? 0) > 0 ? { opacity: Object.fromEntries(parsed.opacity) } : {}),
        ...((parsed.thickness?.length ?? 0) > 0 ? { thickness: Object.fromEntries(parsed.thickness.map(([k, t]) => [k, { top: t.top, right: t.right, bottom: t.bottom, left: t.left }])) } : {}),
        ...((parsed.cornerRadius?.length ?? 0) > 0 ? { cornerRadius: Object.fromEntries(parsed.cornerRadius.map(([k, c]) => [k, { topLeft: c.topLeft, topRight: c.topRight, bottomRight: c.bottomRight, bottomLeft: c.bottomLeft }])) } : {}),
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
