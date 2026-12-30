/**
 * Pure-native adaptive layout codegen across all 6 UI surfaces (zero runtime UI deps):
 *   Apple (Swift), Android (Kotlin), HarmonyOS (ArkTS @Sendable), Windows (C#),
 *   Linux (GTK4 CSS with NO @media + Rust), Web (zero-DOM TS + CSS).
 */

import { validateAdaptiveContract } from '../invariants/adaptive.mjs';
import { resolvePaths } from '../kernel/constants.mjs';
import { generatedBanner } from '../kernel/hash.mjs';
import { safeAppPrefix, safeKotlinPkg } from '../kernel/utils.mjs';

const SWIFT_TIER = { cover: 'cover', compact: 'compact', medium_fold: 'mediumFold', expanded: 'expanded', wide: 'wide' };
const SWIFT_NAV = {
  bottom_bar_single_pane: 'bottomBarSinglePane',
  navigation_rail_two_pane: 'navigationRailTwoPane',
  split_view_two_pane: 'splitViewTwoPane',
  permanent_sidebar_three_pane: 'permanentSidebarThreePane',
  tabletop_top_stage_bottom_controls: 'tabletopTopStageBottomControls',
};
const UPPER_TIER = { cover: 'COVER', compact: 'COMPACT', medium_fold: 'MEDIUM_FOLD', expanded: 'EXPANDED', wide: 'WIDE' };
const UPPER_NAV = {
  bottom_bar_single_pane: 'BOTTOM_BAR_SINGLE_PANE',
  navigation_rail_two_pane: 'NAVIGATION_RAIL_TWO_PANE',
  split_view_two_pane: 'SPLIT_VIEW_TWO_PANE',
  permanent_sidebar_three_pane: 'PERMANENT_SIDEBAR_THREE_PANE',
  tabletop_top_stage_bottom_controls: 'TABLETOP_TOP_STAGE_BOTTOM_CONTROLS',
};
const PASCAL_TIER = { cover: 'Cover', compact: 'Compact', medium_fold: 'MediumFold', expanded: 'Expanded', wide: 'Wide' };
const PASCAL_DENSITY = { compact: 'Compact', regular: 'Regular', comfortable: 'Comfortable' };
const PASCAL_NAV = {
  bottom_bar_single_pane: 'BottomBarSinglePane',
  navigation_rail_two_pane: 'NavigationRailTwoPane',
  split_view_two_pane: 'SplitViewTwoPane',
  permanent_sidebar_three_pane: 'PermanentSidebarThreePane',
  tabletop_top_stage_bottom_controls: 'TabletopTopStageBottomControls',
};
const KEBAB_TIER = { cover: 'cover', compact: 'compact', medium_fold: 'medium-fold', expanded: 'expanded', wide: 'wide' };

function emitSwift(spec, sha) {
  const [, t1, t2, t3, t4] = spec.tiers;
  const cases = spec.tiers.map((t) =>
    `        case .${SWIFT_TIER[t.id]}: return SpinaAdaptiveTierSpec(sizeClass: .${SWIFT_TIER[t.id]}, minWidthPt: ${t.min_width}, paneCount: ${t.pane_count}, density: .${t.density}, gutterPt: ${t.gutter}, minTouchTargetPt: ${t.min_touch_target}, navPattern: .${SWIFT_NAV[t.nav_pattern]})`
  ).join('\n');
  return [
    generatedBanner(sha, 'slash', 'adaptive'),
    'import CoreGraphics',
    '',
    'public enum SpinaSizeClass: Int, Sendable, CaseIterable, Comparable {',
    '    case cover = 0',
    '    case compact = 1',
    '    case mediumFold = 2',
    '    case expanded = 3',
    '    case wide = 4',
    '',
    '    public static func < (lhs: SpinaSizeClass, rhs: SpinaSizeClass) -> Bool {',
    '        lhs.rawValue < rhs.rawValue',
    '    }',
    '}',
    '',
    'public enum SpinaPosture: Int, Sendable, CaseIterable {',
    '    case flat = 0',
    '    case tabletop = 1',
    '    case book = 2',
    '}',
    '',
    'public enum SpinaDensity: Int, Sendable, CaseIterable {',
    '    case compact = 0',
    '    case regular = 1',
    '    case comfortable = 2',
    '}',
    '',
    'public enum SpinaNavPattern: Int, Sendable, CaseIterable {',
    '    case bottomBarSinglePane = 0',
    '    case navigationRailTwoPane = 1',
    '    case splitViewTwoPane = 2',
    '    case permanentSidebarThreePane = 3',
    '    case tabletopTopStageBottomControls = 4',
    '}',
    '',
    'public struct SpinaAdaptiveTierSpec: Sendable, Equatable {',
    '    public let sizeClass: SpinaSizeClass',
    '    public let minWidthPt: Int',
    '    public let paneCount: Int',
    '    public let density: SpinaDensity',
    '    public let gutterPt: CGFloat',
    '    public let minTouchTargetPt: CGFloat',
    '    public let navPattern: SpinaNavPattern',
    '}',
    '',
    'public struct SpinaAdaptiveLayout: Sendable, Equatable {',
    '    public let sizeClass: SpinaSizeClass',
    '    public let posture: SpinaPosture',
    '    public let isCompactHeight: Bool',
    '    public let hingeAvoidanceRequired: Bool',
    '    public let effectivePaneCount: Int',
    '    public let density: SpinaDensity',
    '    public let gutterPt: CGFloat',
    '    public let minTouchTargetPt: CGFloat',
    '    public let navPattern: SpinaNavPattern',
    '    public let trailingTopBarClearancePt: CGFloat',
    '}',
    '',
    'public enum SpinaAdaptive {',
    `    public static let compactHeightMaxPt: CGFloat = ${spec.compact_height_max}`,
    '',
    '    public static func tierSpec(for sizeClass: SpinaSizeClass) -> SpinaAdaptiveTierSpec {',
    '        switch sizeClass {',
    cases,
    '        }',
    '    }',
    '',
    '    public static func classify(widthPt: CGFloat, heightPt: CGFloat, posture: SpinaPosture = .flat) -> SpinaAdaptiveLayout {',
    '        let w: CGFloat = (widthPt.isNaN || widthPt < 0) ? 0 : widthPt',
    '        let h: CGFloat = (heightPt.isNaN || heightPt < 0) ? 0 : heightPt',
    '        let sizeClass: SpinaSizeClass',
    `        if w < ${t1.min_width} { sizeClass = .cover }`,
    `        else if w < ${t2.min_width} { sizeClass = .compact }`,
    `        else if w < ${t3.min_width} { sizeClass = .mediumFold }`,
    `        else if w < ${t4.min_width} { sizeClass = .expanded }`,
    '        else { sizeClass = .wide }',
    '        let spec = tierSpec(for: sizeClass)',
    '        let isCompactHeight = h < compactHeightMaxPt',
    '        let hinge = posture == .tabletop || posture == .book',
    '        let panes: Int',
    '        if sizeClass == .cover { panes = 1 }',
    '        else if posture == .tabletop || posture == .book { panes = 2 }',
    '        else { panes = spec.paneCount }',
    '        let nav: SpinaNavPattern = (posture == .tabletop && sizeClass >= .compact) ? .tabletopTopStageBottomControls : spec.navPattern',
    '        let clearance: CGFloat = (isCompactHeight && sizeClass >= .mediumFold) ? 88 : 0',
    '        return SpinaAdaptiveLayout(',
    '            sizeClass: sizeClass, posture: posture, isCompactHeight: isCompactHeight,',
    '            hingeAvoidanceRequired: hinge, effectivePaneCount: panes,',
    '            density: spec.density, gutterPt: spec.gutterPt,',
    '            minTouchTargetPt: spec.minTouchTargetPt, navPattern: nav,',
    '            trailingTopBarClearancePt: clearance',
    '        )',
    '    }',
    '}',
    '',
  ].join('\n');
}

function emitKotlin(config, spec, sha) {
  const pkg = safeKotlinPkg(config.app_name);
  const [, t1, t2, t3, t4] = spec.tiers;
  const cases = spec.tiers.map((t) =>
    `        SpinaSizeClass.${UPPER_TIER[t.id]} -> SpinaAdaptiveTierSpec(SpinaSizeClass.${UPPER_TIER[t.id]}, ${t.min_width}, ${t.pane_count}, SpinaDensity.${t.density.toUpperCase()}, ${t.gutter}, ${t.min_touch_target}, SpinaNavPattern.${UPPER_NAV[t.nav_pattern]})`
  ).join('\n');
  return [
    generatedBanner(sha, 'slash', 'adaptive'),
    `package com.spina.${pkg}.generated`,
    '',
    '/** Maps WindowSizeClass & FoldingFeature states to canonical Spina adaptive tiers. */',
    'enum class SpinaSizeClass(val tierIndex: Int) { COVER(0), COMPACT(1), MEDIUM_FOLD(2), EXPANDED(3), WIDE(4) }',
    'enum class SpinaPosture(val code: Int) { FLAT(0), TABLETOP(1), BOOK(2) }',
    'enum class SpinaDensity(val code: Int) { COMPACT(0), REGULAR(1), COMFORTABLE(2) }',
    'enum class SpinaNavPattern(val code: Int) {',
    '    BOTTOM_BAR_SINGLE_PANE(0), NAVIGATION_RAIL_TWO_PANE(1), SPLIT_VIEW_TWO_PANE(2), PERMANENT_SIDEBAR_THREE_PANE(3), TABLETOP_TOP_STAGE_BOTTOM_CONTROLS(4)',
    '}',
    '',
    'data class SpinaAdaptiveTierSpec(val sizeClass: SpinaSizeClass, val minWidthDp: Int, val paneCount: Int, val density: SpinaDensity, val gutterDp: Int, val minTouchTargetDp: Int, val navPattern: SpinaNavPattern)',
    'data class SpinaAdaptiveLayout(val sizeClass: SpinaSizeClass, val posture: SpinaPosture, val isCompactHeight: Boolean, val hingeAvoidanceRequired: Boolean, val effectivePaneCount: Int, val density: SpinaDensity, val gutterDp: Int, val minTouchTargetDp: Int, val navPattern: SpinaNavPattern)',
    '',
    'object SpinaAdaptive {',
    `    const val COMPACT_HEIGHT_MAX_DP: Double = ${spec.compact_height_max}.0`,
    '    fun tierSpecFor(sizeClass: SpinaSizeClass): SpinaAdaptiveTierSpec = when (sizeClass) {',
    cases,
    '    }',
    '    fun classify(widthDp: Double, heightDp: Double, posture: SpinaPosture = SpinaPosture.FLAT): SpinaAdaptiveLayout {',
    '        val w = if (widthDp.isNaN() || widthDp < 0.0) 0.0 else widthDp',
    '        val h = if (heightDp.isNaN() || heightDp < 0.0) 0.0 else heightDp',
    '        val sizeClass = when {',
    `            w < ${t1.min_width}.0 -> SpinaSizeClass.COVER`,
    `            w < ${t2.min_width}.0 -> SpinaSizeClass.COMPACT`,
    `            w < ${t3.min_width}.0 -> SpinaSizeClass.MEDIUM_FOLD`,
    `            w < ${t4.min_width}.0 -> SpinaSizeClass.EXPANDED`,
    '            else -> SpinaSizeClass.WIDE',
    '        }',
    '        val spec = tierSpecFor(sizeClass)',
    '        val compactH = h < COMPACT_HEIGHT_MAX_DP',
    '        val hinge = posture == SpinaPosture.TABLETOP || posture == SpinaPosture.BOOK',
    '        val panes = when {',
    '            sizeClass == SpinaSizeClass.COVER -> 1',
    '            posture == SpinaPosture.TABLETOP || posture == SpinaPosture.BOOK -> 2',
    '            else -> spec.paneCount',
    '        }',
    '        val nav = if (posture == SpinaPosture.TABLETOP && sizeClass.tierIndex >= 1) SpinaNavPattern.TABLETOP_TOP_STAGE_BOTTOM_CONTROLS else spec.navPattern',
    '        return SpinaAdaptiveLayout(sizeClass, posture, compactH, hinge, panes, spec.density, spec.gutterDp, spec.minTouchTargetDp, nav)',
    '    }',
    '}',
    '',
  ].join('\n');
}

function emitHarmony(spec, sha) {
  const [, t1, t2, t3, t4] = spec.tiers;
  const cases = spec.tiers.map((t) =>
    `    case SpinaSizeClass.${UPPER_TIER[t.id]}: return new SpinaAdaptiveTierSpec(SpinaSizeClass.${UPPER_TIER[t.id]}, ${t.min_width}, ${t.pane_count}, SpinaDensity.${t.density.toUpperCase()}, ${t.gutter}, ${t.min_touch_target}, SpinaNavPattern.${UPPER_NAV[t.nav_pattern]});`
  ).join('\n');
  return [
    generatedBanner(sha, 'slash', 'adaptive'),
    'export enum SpinaSizeClass { COVER = 0, COMPACT = 1, MEDIUM_FOLD = 2, EXPANDED = 3, WIDE = 4 }',
    'export enum SpinaPosture { FLAT = 0, TABLETOP = 1, BOOK = 2 }',
    'export enum SpinaDensity { COMPACT = 0, REGULAR = 1, COMFORTABLE = 2 }',
    'export enum SpinaNavPattern {',
    '  BOTTOM_BAR_SINGLE_PANE = 0, NAVIGATION_RAIL_TWO_PANE = 1, SPLIT_VIEW_TWO_PANE = 2, PERMANENT_SIDEBAR_THREE_PANE = 3, TABLETOP_TOP_STAGE_BOTTOM_CONTROLS = 4',
    '}',
    '',
    '@Sendable',
    'export class SpinaAdaptiveTierSpec {',
    '  readonly sizeClass: SpinaSizeClass;',
    '  readonly minWidthVp: number;',
    '  readonly paneCount: number;',
    '  readonly density: SpinaDensity;',
    '  readonly gutterVp: number;',
    '  readonly minTouchTargetVp: number;',
    '  readonly navPattern: SpinaNavPattern;',
    '  constructor(sizeClass: SpinaSizeClass, minWidthVp: number, paneCount: number, density: SpinaDensity, gutterVp: number, minTouchTargetVp: number, navPattern: SpinaNavPattern) {',
    '    this.sizeClass = sizeClass; this.minWidthVp = minWidthVp; this.paneCount = paneCount;',
    '    this.density = density; this.gutterVp = gutterVp; this.minTouchTargetVp = minTouchTargetVp; this.navPattern = navPattern;',
    '  }',
    '}',
    '',
    '@Sendable',
    'export class SpinaAdaptiveLayout {',
    '  readonly sizeClass: SpinaSizeClass;',
    '  readonly posture: SpinaPosture;',
    '  readonly isCompactHeight: boolean;',
    '  readonly hingeAvoidanceRequired: boolean;',
    '  readonly effectivePaneCount: number;',
    '  readonly density: SpinaDensity;',
    '  readonly gutterVp: number;',
    '  readonly minTouchTargetVp: number;',
    '  readonly navPattern: SpinaNavPattern;',
    '  constructor(sizeClass: SpinaSizeClass, posture: SpinaPosture, isCompactHeight: boolean, hingeAvoidanceRequired: boolean, effectivePaneCount: number, density: SpinaDensity, gutterVp: number, minTouchTargetVp: number, navPattern: SpinaNavPattern) {',
    '    this.sizeClass = sizeClass; this.posture = posture; this.isCompactHeight = isCompactHeight;',
    '    this.hingeAvoidanceRequired = hingeAvoidanceRequired; this.effectivePaneCount = effectivePaneCount;',
    '    this.density = density; this.gutterVp = gutterVp; this.minTouchTargetVp = minTouchTargetVp; this.navPattern = navPattern;',
    '  }',
    '}',
    '',
    `export const SPINA_COMPACT_HEIGHT_MAX_VP: number = ${spec.compact_height_max};`,
    '',
    'export function tierSpecFor(sizeClass: SpinaSizeClass): SpinaAdaptiveTierSpec {',
    '  switch (sizeClass) {',
    cases,
    `    default: return new SpinaAdaptiveTierSpec(SpinaSizeClass.COVER, ${spec.tiers[0].min_width}, ${spec.tiers[0].pane_count}, SpinaDensity.${spec.tiers[0].density.toUpperCase()}, ${spec.tiers[0].gutter}, ${spec.tiers[0].min_touch_target}, SpinaNavPattern.${UPPER_NAV[spec.tiers[0].nav_pattern]});`,
    '  }',
    '}',
    '',
    'export function classifyAdaptivePosture(widthVp: number, heightVp: number, posture: SpinaPosture = SpinaPosture.FLAT): SpinaAdaptiveLayout {',
    '  const w: number = (!Number.isFinite(widthVp) && widthVp !== Number.POSITIVE_INFINITY) || widthVp < 0 ? 0 : widthVp;',
    '  const h: number = (!Number.isFinite(heightVp) && heightVp !== Number.POSITIVE_INFINITY) || heightVp < 0 ? 0 : heightVp;',
    '  let sizeClass: SpinaSizeClass = SpinaSizeClass.WIDE;',
    `  if (w < ${t1.min_width}) { sizeClass = SpinaSizeClass.COVER; }`,
    `  else if (w < ${t2.min_width}) { sizeClass = SpinaSizeClass.COMPACT; }`,
    `  else if (w < ${t3.min_width}) { sizeClass = SpinaSizeClass.MEDIUM_FOLD; }`,
    `  else if (w < ${t4.min_width}) { sizeClass = SpinaSizeClass.EXPANDED; }`,
    '  const tier: SpinaAdaptiveTierSpec = tierSpecFor(sizeClass);',
    '  const isCompactHeight: boolean = h < SPINA_COMPACT_HEIGHT_MAX_VP;',
    '  const hinge: boolean = posture === SpinaPosture.TABLETOP || posture === SpinaPosture.BOOK;',
    '  let panes: number = tier.paneCount;',
    '  if (sizeClass === SpinaSizeClass.COVER) { panes = 1; }',
    '  else if (posture === SpinaPosture.TABLETOP || posture === SpinaPosture.BOOK) { panes = 2; }',
    '  const nav: SpinaNavPattern = (posture === SpinaPosture.TABLETOP && sizeClass >= SpinaSizeClass.COMPACT) ? SpinaNavPattern.TABLETOP_TOP_STAGE_BOTTOM_CONTROLS : tier.navPattern;',
    '  return new SpinaAdaptiveLayout(sizeClass, posture, isCompactHeight, hinge, panes, tier.density, tier.gutterVp, tier.minTouchTargetVp, nav);',
    '}',
    '',
    '/** Maps HarmonyOS display.FoldStatus: 1=EXPANDED->FLAT, 2=FOLDED->FLAT, 3=HALF_FOLDED->TABLETOP. */',
    'export function classifyAdaptive(widthVp: number, heightVp: number, foldStatus: number = 0): SpinaAdaptiveLayout {',
    '  const posture: SpinaPosture = foldStatus === 3 ? SpinaPosture.TABLETOP : SpinaPosture.FLAT;',
    '  return classifyAdaptivePosture(widthVp, heightVp, posture);',
    '}',
    '',
  ].join('\n');
}

function emitCSharp(spec, sha) {
  const [, t1, t2, t3, t4] = spec.tiers;
  const arms = spec.tiers.map((t) =>
    `        SpinaSizeClass.${PASCAL_TIER[t.id]} => new SpinaAdaptiveTierSpec(SpinaSizeClass.${PASCAL_TIER[t.id]}, ${t.min_width}, ${t.pane_count}, SpinaDensity.${PASCAL_DENSITY[t.density]}, ${t.gutter}, ${t.min_touch_target}, SpinaNavPattern.${PASCAL_NAV[t.nav_pattern]}),`
  ).join('\n');
  return [
    generatedBanner(sha, 'slash', 'adaptive'),
    'using System;',
    '',
    'namespace Spina.Generated;',
    '',
    'public enum SpinaSizeClass { Cover = 0, Compact = 1, MediumFold = 2, Expanded = 3, Wide = 4 }',
    'public enum SpinaPosture { Flat = 0, Tabletop = 1, Book = 2 }',
    'public enum SpinaDensity { Compact = 0, Regular = 1, Comfortable = 2 }',
    'public enum SpinaNavPattern { BottomBarSinglePane = 0, NavigationRailTwoPane = 1, SplitViewTwoPane = 2, PermanentSidebarThreePane = 3, TabletopTopStageBottomControls = 4 }',
    '',
    'public sealed record SpinaAdaptiveTierSpec(SpinaSizeClass SizeClass, int MinWidthDip, int PaneCount, SpinaDensity Density, int GutterDip, int MinTouchTargetDip, SpinaNavPattern NavPattern);',
    'public sealed record SpinaAdaptiveLayout(SpinaSizeClass SizeClass, SpinaPosture Posture, bool IsCompactHeight, bool HingeAvoidanceRequired, int EffectivePaneCount, SpinaDensity Density, int GutterDip, int MinTouchTargetDip, SpinaNavPattern NavPattern);',
    '',
    'public static class SpinaAdaptive',
    '{',
    `    public const double CompactHeightMaxDip = ${spec.compact_height_max}.0;`,
    '',
    '    public static SpinaAdaptiveTierSpec TierSpecFor(SpinaSizeClass sizeClass) => sizeClass switch',
    '    {',
    arms,
    '        _ => throw new ArgumentOutOfRangeException(nameof(sizeClass), sizeClass, "Unknown SpinaSizeClass"),',
    '    };',
    '',
    '    public static SpinaAdaptiveLayout Classify(double widthDip, double heightDip, SpinaPosture posture = SpinaPosture.Flat)',
    '    {',
    '        double w = (double.IsNaN(widthDip) || widthDip < 0.0) ? 0.0 : widthDip;',
    '        double h = (double.IsNaN(heightDip) || heightDip < 0.0) ? 0.0 : heightDip;',
    `        SpinaSizeClass sizeClass = w < ${t1.min_width}.0 ? SpinaSizeClass.Cover : w < ${t2.min_width}.0 ? SpinaSizeClass.Compact : w < ${t3.min_width}.0 ? SpinaSizeClass.MediumFold : w < ${t4.min_width}.0 ? SpinaSizeClass.Expanded : SpinaSizeClass.Wide;`,
    '        SpinaAdaptiveTierSpec tier = TierSpecFor(sizeClass);',
    '        bool isCompactHeight = h < CompactHeightMaxDip;',
    '        bool hinge = posture == SpinaPosture.Tabletop || posture == SpinaPosture.Book;',
    '        int panes = sizeClass == SpinaSizeClass.Cover ? 1 : (posture == SpinaPosture.Tabletop || posture == SpinaPosture.Book) ? 2 : tier.PaneCount;',
    '        SpinaNavPattern nav = (posture == SpinaPosture.Tabletop && (int)sizeClass >= 1) ? SpinaNavPattern.TabletopTopStageBottomControls : tier.NavPattern;',
    '        return new SpinaAdaptiveLayout(sizeClass, posture, isCompactHeight, hinge, panes, tier.Density, tier.GutterDip, tier.MinTouchTargetDip, nav);',
    '    }',
    '}',
    '',
  ].join('\n');
}

function emitRust(spec, sha) {
  const [, t1, t2, t3, t4] = spec.tiers;
  const arms = spec.tiers.map((t) =>
    `        SpinaSizeClass::${PASCAL_TIER[t.id]} => SpinaAdaptiveTierSpec { size_class: SpinaSizeClass::${PASCAL_TIER[t.id]}, min_width_px: ${t.min_width}, pane_count: ${t.pane_count}, density: SpinaDensity::${PASCAL_DENSITY[t.density]}, gutter_px: ${t.gutter}, min_touch_target_px: ${t.min_touch_target}, nav_pattern: SpinaNavPattern::${PASCAL_NAV[t.nav_pattern]} },`
  ).join('\n');
  return [
    generatedBanner(sha, 'slash', 'adaptive'),
    '#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]',
    'pub enum SpinaSizeClass { Cover = 0, Compact = 1, MediumFold = 2, Expanded = 3, Wide = 4 }',
    '#[derive(Debug, Clone, Copy, PartialEq, Eq)]',
    'pub enum SpinaPosture { Flat = 0, Tabletop = 1, Book = 2 }',
    '#[derive(Debug, Clone, Copy, PartialEq, Eq)]',
    'pub enum SpinaDensity { Compact = 0, Regular = 1, Comfortable = 2 }',
    '#[derive(Debug, Clone, Copy, PartialEq, Eq)]',
    'pub enum SpinaNavPattern { BottomBarSinglePane = 0, NavigationRailTwoPane = 1, SplitViewTwoPane = 2, PermanentSidebarThreePane = 3, TabletopTopStageBottomControls = 4 }',
    '',
    '#[derive(Debug, Clone, Copy, PartialEq, Eq)]',
    'pub struct SpinaAdaptiveTierSpec { pub size_class: SpinaSizeClass, pub min_width_px: u32, pub pane_count: u8, pub density: SpinaDensity, pub gutter_px: u16, pub min_touch_target_px: u16, pub nav_pattern: SpinaNavPattern }',
    '#[derive(Debug, Clone, Copy, PartialEq, Eq)]',
    'pub struct SpinaAdaptiveLayout { pub size_class: SpinaSizeClass, pub posture: SpinaPosture, pub is_compact_height: bool, pub hinge_avoidance_required: bool, pub effective_pane_count: u8, pub density: SpinaDensity, pub gutter_px: u16, pub min_touch_target_px: u16, pub nav_pattern: SpinaNavPattern }',
    '',
    `pub const BREAKPOINTS_PX: [u32; 5] = [${spec.tiers.map((t) => t.min_width).join(', ')}];`,
    `pub const COMPACT_HEIGHT_MAX_PX: u32 = ${spec.compact_height_max};`,
    '',
    'pub const fn tier_spec(size_class: SpinaSizeClass) -> SpinaAdaptiveTierSpec {',
    '    match size_class {',
    arms,
    '    }',
    '}',
    '',
    'pub fn classify(width_px: f64, height_px: f64, posture: SpinaPosture) -> SpinaAdaptiveLayout {',
    '    let w = if width_px.is_nan() || width_px < 0.0 { 0.0 } else { width_px };',
    '    let h = if height_px.is_nan() || height_px < 0.0 { 0.0 } else { height_px };',
    `    let size_class = if w < ${t1.min_width}.0 { SpinaSizeClass::Cover } else if w < ${t2.min_width}.0 { SpinaSizeClass::Compact } else if w < ${t3.min_width}.0 { SpinaSizeClass::MediumFold } else if w < ${t4.min_width}.0 { SpinaSizeClass::Expanded } else { SpinaSizeClass::Wide };`,
    '    let spec = tier_spec(size_class);',
    '    let is_compact_height = h < (COMPACT_HEIGHT_MAX_PX as f64);',
    '    let hinge_avoidance_required = matches!(posture, SpinaPosture::Tabletop | SpinaPosture::Book);',
    '    let effective_pane_count = if size_class == SpinaSizeClass::Cover { 1 } else if matches!(posture, SpinaPosture::Tabletop | SpinaPosture::Book) { 2 } else { spec.pane_count };',
    '    let nav_pattern = if posture == SpinaPosture::Tabletop && size_class >= SpinaSizeClass::Compact { SpinaNavPattern::TabletopTopStageBottomControls } else { spec.nav_pattern };',
    '    SpinaAdaptiveLayout { size_class, posture, is_compact_height, hinge_avoidance_required, effective_pane_count, density: spec.density, gutter_px: spec.gutter_px, min_touch_target_px: spec.min_touch_target_px, nav_pattern }',
    '}',
    '',
  ].join('\n');
}

function emitGo(spec, sha) {
  const [t0, t1, t2, t3, t4] = spec.tiers;
  const specLit = (t) => `SpinaAdaptiveTierSpec{SizeClass: SpinaSizeClass${PASCAL_TIER[t.id]}, MinWidthPx: ${t.min_width}, PaneCount: ${t.pane_count}, Density: SpinaDensity${PASCAL_DENSITY[t.density]}, GutterPx: ${t.gutter}, MinTouchTargetPx: ${t.min_touch_target}, NavPattern: SpinaNavPattern${PASCAL_NAV[t.nav_pattern]}}`;
  const cases = spec.tiers.map((t) => `\tcase SpinaSizeClass${PASCAL_TIER[t.id]}:\n\t\treturn ${specLit(t)}`).join('\n');
  return [
    generatedBanner(sha, 'slash', 'adaptive'),
    'package generated',
    '',
    'import "math"',
    '',
    'type SpinaSizeClass int',
    '',
    'const (',
    '\tSpinaSizeClassCover SpinaSizeClass = iota',
    '\tSpinaSizeClassCompact',
    '\tSpinaSizeClassMediumFold',
    '\tSpinaSizeClassExpanded',
    '\tSpinaSizeClassWide',
    ')',
    '',
    'type SpinaPosture int',
    '',
    'const (',
    '\tSpinaPostureFlat SpinaPosture = iota',
    '\tSpinaPostureTabletop',
    '\tSpinaPostureBook',
    ')',
    '',
    'type SpinaDensity int',
    '',
    'const (',
    '\tSpinaDensityCompact SpinaDensity = iota',
    '\tSpinaDensityRegular',
    '\tSpinaDensityComfortable',
    ')',
    '',
    'type SpinaNavPattern int',
    '',
    'const (',
    '\tSpinaNavPatternBottomBarSinglePane SpinaNavPattern = iota',
    '\tSpinaNavPatternNavigationRailTwoPane',
    '\tSpinaNavPatternSplitViewTwoPane',
    '\tSpinaNavPatternPermanentSidebarThreePane',
    '\tSpinaNavPatternTabletopTopStageBottomControls',
    ')',
    '',
    'type SpinaAdaptiveTierSpec struct {',
    '\tSizeClass        SpinaSizeClass',
    '\tMinWidthPx       int',
    '\tPaneCount        int',
    '\tDensity          SpinaDensity',
    '\tGutterPx         int',
    '\tMinTouchTargetPx int',
    '\tNavPattern       SpinaNavPattern',
    '}',
    '',
    'type SpinaAdaptiveLayout struct {',
    '\tSizeClass              SpinaSizeClass',
    '\tPosture                SpinaPosture',
    '\tIsCompactHeight        bool',
    '\tHingeAvoidanceRequired bool',
    '\tEffectivePaneCount     int',
    '\tDensity                SpinaDensity',
    '\tGutterPx               int',
    '\tMinTouchTargetPx       int',
    '\tNavPattern             SpinaNavPattern',
    '}',
    '',
    `var SpinaAdaptiveBreakpointsPx = [5]int{${spec.tiers.map((t) => t.min_width).join(', ')}}`,
    '',
    `const SpinaCompactHeightMaxPx int = ${spec.compact_height_max}`,
    '',
    'func SpinaTierSpec(sizeClass SpinaSizeClass) SpinaAdaptiveTierSpec {',
    '\tswitch sizeClass {',
    cases,
    '\tdefault:',
    `\t\treturn ${specLit(t0)}`,
    '\t}',
    '}',
    '',
    'func ClassifyAdaptive(widthPx, heightPx float64, posture SpinaPosture) SpinaAdaptiveLayout {',
    '\tw := widthPx',
    '\tif math.IsNaN(w) || w < 0 {',
    '\t\tw = 0',
    '\t}',
    '\th := heightPx',
    '\tif math.IsNaN(h) || h < 0 {',
    '\t\th = 0',
    '\t}',
    '\tvar sizeClass SpinaSizeClass',
    '\tswitch {',
    `\tcase w < ${t1.min_width}.0:`,
    '\t\tsizeClass = SpinaSizeClassCover',
    `\tcase w < ${t2.min_width}.0:`,
    '\t\tsizeClass = SpinaSizeClassCompact',
    `\tcase w < ${t3.min_width}.0:`,
    '\t\tsizeClass = SpinaSizeClassMediumFold',
    `\tcase w < ${t4.min_width}.0:`,
    '\t\tsizeClass = SpinaSizeClassExpanded',
    '\tdefault:',
    '\t\tsizeClass = SpinaSizeClassWide',
    '\t}',
    '\ttier := SpinaTierSpec(sizeClass)',
    '\tisCompactHeight := h < float64(SpinaCompactHeightMaxPx)',
    '\thinge := posture == SpinaPostureTabletop || posture == SpinaPostureBook',
    '\tpanes := tier.PaneCount',
    '\tif sizeClass == SpinaSizeClassCover {',
    '\t\tpanes = 1',
    '\t} else if hinge {',
    '\t\tpanes = 2',
    '\t}',
    '\tnav := tier.NavPattern',
    '\tif posture == SpinaPostureTabletop && sizeClass >= SpinaSizeClassCompact {',
    '\t\tnav = SpinaNavPatternTabletopTopStageBottomControls',
    '\t}',
    '\treturn SpinaAdaptiveLayout{',
    '\t\tSizeClass:              sizeClass,',
    '\t\tPosture:                posture,',
    '\t\tIsCompactHeight:        isCompactHeight,',
    '\t\tHingeAvoidanceRequired: hinge,',
    '\t\tEffectivePaneCount:     panes,',
    '\t\tDensity:                tier.Density,',
    '\t\tGutterPx:               tier.GutterPx,',
    '\t\tMinTouchTargetPx:       tier.MinTouchTargetPx,',
    '\t\tNavPattern:             nav,',
    '\t}',
    '}',
    '',
  ].join('\n');
}

function emitGtkCss(prefix, spec, sha) {
  // GTK4 4.24.1 rejects @media (min-width: ...); emit :root vars + window class selectors ONLY.
  const lines = [
    generatedBanner(sha, 'css', 'adaptive'),
    ':root {',
    ...spec.tiers.map((t) => `  --${prefix}-bp-${KEBAB_TIER[t.id]}-px: ${t.min_width}px;`),
    `  --${prefix}-compact-height-max-px: ${spec.compact_height_max}px;`,
    ...spec.tiers.map((t) => `  --${prefix}-gutter-${KEBAB_TIER[t.id]}: ${t.gutter}px;`),
    ...spec.tiers.map((t) => `  --${prefix}-touch-min-${KEBAB_TIER[t.id]}: ${t.min_touch_target}px;`),
    '}',
    '',
    ...spec.tiers.map((t) => `window.spina-size-${KEBAB_TIER[t.id]} {\n  --${prefix}-active-gutter: ${t.gutter}px;\n  --${prefix}-active-touch-min: ${t.min_touch_target}px;\n  --${prefix}-active-panes: ${t.pane_count};\n}`),
    '',
    'window.spina-posture-flat { --' + prefix + '-hinge-avoidance: 0; }',
    'window.spina-posture-tabletop { --' + prefix + '-hinge-avoidance: 1; }',
    `window.spina-posture-tabletop:not(.spina-size-cover) { --${prefix}-active-panes: 2; }`,
    'window.spina-posture-book { --' + prefix + '-hinge-avoidance: 1; }',
    `window.spina-posture-book:not(.spina-size-cover) { --${prefix}-active-panes: 2; }`,
    '',
  ];
  return lines.join('\n');
}

function emitWebTs(spec, sha) {
  const [, t1, t2, t3, t4] = spec.tiers;
  const mapEntries = spec.tiers.map((t) =>
    `  ${t.id}: { sizeClass: '${t.id}', minWidthPx: ${t.min_width}, paneCount: ${t.pane_count}, density: '${t.density}', gutterPx: ${t.gutter}, minTouchTargetPx: ${t.min_touch_target}, navPattern: '${t.nav_pattern}' },`
  ).join('\n');
  return [
    generatedBanner(sha, 'slash', 'adaptive'),
    "export type SpinaSizeClass = 'cover' | 'compact' | 'medium_fold' | 'expanded' | 'wide';",
    "export type SpinaPosture = 'flat' | 'tabletop' | 'book';",
    "export type SpinaDensity = 'compact' | 'regular' | 'comfortable';",
    "export type SpinaNavPattern = 'bottom_bar_single_pane' | 'navigation_rail_two_pane' | 'split_view_two_pane' | 'permanent_sidebar_three_pane' | 'tabletop_top_stage_bottom_controls';",
    '',
    'export interface SpinaAdaptiveTierSpec {',
    '  readonly sizeClass: SpinaSizeClass; readonly minWidthPx: number; readonly paneCount: number;',
    '  readonly density: SpinaDensity; readonly gutterPx: number; readonly minTouchTargetPx: number; readonly navPattern: SpinaNavPattern;',
    '}',
    'export interface SpinaAdaptiveLayout {',
    '  readonly sizeClass: SpinaSizeClass; readonly posture: SpinaPosture; readonly isCompactHeight: boolean;',
    '  readonly hingeAvoidanceRequired: boolean; readonly effectivePaneCount: number;',
    '  readonly density: SpinaDensity; readonly gutterPx: number; readonly minTouchTargetPx: number; readonly navPattern: SpinaNavPattern;',
    '}',
    '',
    `export const SPINA_ADAPTIVE_BREAKPOINTS_PX: Readonly<Record<SpinaSizeClass, number>> = { ${spec.tiers.map((t) => `${t.id}: ${t.min_width}`).join(', ')} };`,
    `export const SPINA_COMPACT_HEIGHT_MAX_PX = ${spec.compact_height_max};`,
    'const TIER_RANK: Readonly<Record<SpinaSizeClass, number>> = { cover: 0, compact: 1, medium_fold: 2, expanded: 3, wide: 4 };',
    'const TIER_SPECS: Readonly<Record<SpinaSizeClass, SpinaAdaptiveTierSpec>> = {',
    mapEntries,
    '};',
    '',
    'export function tierSpecFor(sizeClass: SpinaSizeClass): SpinaAdaptiveTierSpec { return TIER_SPECS[sizeClass]; }',
    '',
    "export function classifyAdaptive(widthPx: number, heightPx: number, posture: SpinaPosture = 'flat'): SpinaAdaptiveLayout {",
    '  const w = (!Number.isFinite(widthPx) && widthPx !== Infinity) || widthPx < 0 ? 0 : widthPx;',
    '  const h = (!Number.isFinite(heightPx) && heightPx !== Infinity) || heightPx < 0 ? 0 : heightPx;',
    `  const sizeClass: SpinaSizeClass = w < ${t1.min_width} ? 'cover' : w < ${t2.min_width} ? 'compact' : w < ${t3.min_width} ? 'medium_fold' : w < ${t4.min_width} ? 'expanded' : 'wide';`,
    '  const tier = TIER_SPECS[sizeClass];',
    '  const isCompactHeight = h < SPINA_COMPACT_HEIGHT_MAX_PX;',
    "  const hingeAvoidanceRequired = posture === 'tabletop' || posture === 'book';",
    '  const rank = TIER_RANK[sizeClass];',
    "  const effectivePaneCount = sizeClass === 'cover' ? 1 : (posture === 'tabletop' || posture === 'book') ? 2 : tier.paneCount;",
    "  const navPattern: SpinaNavPattern = posture === 'tabletop' && rank >= 1 ? 'tabletop_top_stage_bottom_controls' : tier.navPattern;",
    '  return { sizeClass, posture, isCompactHeight, hingeAvoidanceRequired, effectivePaneCount, density: tier.density, gutterPx: tier.gutterPx, minTouchTargetPx: tier.minTouchTargetPx, navPattern };',
    '}',
    '',
  ].join('\n');
}

function emitWebCss(prefix, spec, sha) {
  const lines = [
    generatedBanner(sha, 'css', 'adaptive'),
    ':root {',
    '  color-scheme: light dark;',
    ...spec.tiers.map((t) => `  --${prefix}-bp-${KEBAB_TIER[t.id]}-px: ${t.min_width}px;`),
    `  --${prefix}-compact-height-max-px: ${spec.compact_height_max}px;`,
    `  --${prefix}-active-gutter: ${spec.tiers[0].gutter}px;`,
    `  --${prefix}-active-touch-min: ${spec.tiers[0].min_touch_target}px;`,
    `  --${prefix}-active-panes: ${spec.tiers[0].pane_count};`,
    '}',
    '',
    ...spec.tiers.slice(1).map((t) => `@media (min-width: ${t.min_width}px) {\n  :root { --${prefix}-active-gutter: ${t.gutter}px; --${prefix}-active-touch-min: ${t.min_touch_target}px; --${prefix}-active-panes: ${t.pane_count}; }\n}`),
    `@media (height < ${spec.compact_height_max}px) { :root { --${prefix}-compact-height: 1; } }`,
    ...spec.tiers.map((t) => `[data-spina-size-class="${t.id}"] { --${prefix}-active-gutter: ${t.gutter}px; --${prefix}-active-touch-min: ${t.min_touch_target}px; --${prefix}-active-panes: ${t.pane_count}; }`),
    '[data-spina-posture="flat"] { --' + prefix + '-hinge-avoidance: 0; }',
    '[data-spina-posture="tabletop"] { --' + prefix + '-hinge-avoidance: 1; }',
    ...spec.tiers.slice(1).map((t) => `[data-spina-posture="tabletop"][data-spina-size-class="${t.id}"] { --${prefix}-active-panes: 2; }`),
    `@media (min-width: ${spec.tiers[1].min_width}px) { [data-spina-posture="tabletop"]:not([data-spina-size-class]) { --${prefix}-active-panes: 2; } }`,
    '[data-spina-posture="book"] { --' + prefix + '-hinge-avoidance: 1; }',
    ...spec.tiers.slice(1).map((t) => `[data-spina-posture="book"][data-spina-size-class="${t.id}"] { --${prefix}-active-panes: 2; }`),
    `@media (min-width: ${spec.tiers[1].min_width}px) { [data-spina-posture="book"]:not([data-spina-size-class]) { --${prefix}-active-panes: 2; } }`,
    ':root[data-theme="light"] { color-scheme: light; }',
    ':root[data-theme="dark"] { color-scheme: dark; }',
    '@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) { color-scheme: dark; } }',
    '',
  ];
  return lines.join('\n');
}

export function generateAdaptive(config, adaptiveDoc, adaptiveSha256) {
  const spec = validateAdaptiveContract(adaptiveDoc, config);
  const platforms = new Set(config.platforms);
  const p = resolvePaths(config);
  const prefix = safeAppPrefix(config.app_name);
  const out = [];
  if (platforms.has('macos') || platforms.has('ios')) out.push({ relPath: `${p.apple}/Generated/SpinaAdaptive.generated.swift`, content: emitSwift(spec, adaptiveSha256) });
  if (platforms.has('android')) out.push({ relPath: `${p.android}/generated/SpinaAdaptive.generated.kt`, content: emitKotlin(config, spec, adaptiveSha256) });
  if (platforms.has('harmony')) out.push({ relPath: `${p.harmony}/generated/SpinaAdaptive.generated.ets`, content: emitHarmony(spec, adaptiveSha256) });
  if (platforms.has('windows')) out.push({ relPath: `${p.windows}/Generated/SpinaAdaptive.generated.cs`, content: emitCSharp(spec, adaptiveSha256) });
  if (platforms.has('linux')) {
    const linuxTarget = config.targets?.linux ?? 'rust';
    out.push({ relPath: `${p.linux}/generated/spina-adaptive.generated.css`, content: emitGtkCss(prefix, spec, adaptiveSha256) });
    if (linuxTarget === 'rust') {
      out.push({ relPath: `${p.linux}/generated/spina_adaptive.rs`, content: emitRust(spec, adaptiveSha256) });
    } else if (linuxTarget === 'ts') {
      out.push({ relPath: `${p.linux}/generated/spina-adaptive.generated.ts`, content: emitWebTs(spec, adaptiveSha256) });
    } else if (linuxTarget === 'go') {
      out.push({ relPath: `${p.linux}/generated/spina_adaptive.go`, content: emitGo(spec, adaptiveSha256) });
    }
  }
  if (platforms.has('web')) {
    out.push({ relPath: `${p.web}/generated/spina-adaptive.generated.ts`, content: emitWebTs(spec, adaptiveSha256) });
    out.push({ relPath: `${p.web}/generated/spina-adaptive.generated.css`, content: emitWebCss(prefix, spec, adaptiveSha256) });
  }
  return out;
}
