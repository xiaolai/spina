/**
 * Wave W1B (#3810) tests:
 *  1. Pure GTK 4 @define-color CSS (zero :root / --* custom properties) on both dtcg & dtcg-extended.
 *  2. Typed GTK 4 non-color scalar tokens: linux/generated/spina_tokens.go (targets.linux="go",
 *     both dtcg and dtcg-extended) and linux/generated/spina_tokens.rs (targets.linux="rust",
 *     dtcg-extended), with zero emission on targets.linux="ts"|"none" and zero new-file churn on
 *     legacy dtcg + linux="rust".
 *  3. Go adaptive emitter: linux/generated/spina_adaptive.go (targets.linux="go") matching
 *     package generated, zero collisions with spina_defaults/spina_kernel_bridge/spina_tokens,
 *     and differential behavior parity against JS classifyAdaptive + real go test / rustc compile.
 *  4. dtcg-extended v2: contrast-pairs.json + deterministic WCAG 2.x contrast validation
 *     (>=4.5 normal, >=3.0 large/UI, AAA, alpha fg compositing, translucent bg reject,
 *     valid contracts/variances.json waiver vs expired/invalid variance fail-closed),
 *     palettes/*.json discovery + $meta/summary tolerance + cross-dir collision guard +
 *     non-color override guard, and densityTiers (compact/balanced/comfortable) alongside intact
 *     scalar density multipliers.
 *  5. Constants (MANAGED_OUTPUT_RE, artifactDomainKey, SPINA_GENERATOR_ABI_REV='1') and
 *     Go/Rust INV_CONTRACT_CONSUMPTION checks for spina_tokens.go, spina_tokens.rs, spina_adaptive.go.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { initProject } from '../src/emitters/scaffold.mjs';
import { runGen } from '../src/emitters/gen.mjs';
import { runCheck } from '../src/invariants/check.mjs';
import { checkConsumption } from '../src/invariants/consumption.mjs';
import { computeContrastRatio, relativeLuminance, validateContrastPairs } from '../src/emitters/gen-tokens.mjs';
import { adaptiveClassifyTier, adaptiveEffectivePanes, adaptiveHingeAvoidance, defaultAdaptiveDoc, validateAdaptiveContract } from '../src/invariants/adaptive.mjs';
import { loadSpinaConfig } from '../src/kernel/config.mjs';
import { SPINA_GENERATOR_ABI_REV, SPINA_VERSION, artifactDomainKey, isManagedOutputPath } from '../src/kernel/constants.mjs';

const mkTmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'spina-w1b-'));
const wf = (root, rel, content) => {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
};

function hasTool(bin) {
  const r = spawnSync(bin, ['version'], { stdio: 'ignore' });
  if (r.status === 0) return true;
  const r2 = spawnSync(bin, ['--version'], { stdio: 'ignore' });
  return r2.status === 0;
}

const HAS_GO = hasTool('go');
const HAS_RUSTC = hasTool('rustc');

function extendedDocV2({ withDensityTiers = true, badLightOnSurface = null } = {}) {
  const doc = {
    $meta: { source: 'w1b-test', revision: 2 },
    summary: 'Extended v2 token contract fixture',
    space: {
      xs: { $type: 'dimension', $value: '4px' },
      sm: { $type: 'dimension', $value: '8px' },
      md: { $type: 'dimension', $value: '16px' },
    },
    radius: {
      sm: { $type: 'dimension', $value: '6px' },
      md: { $type: 'dimension', $value: '10px' },
    },
    fontSize: {
      body: { $type: 'dimension', $value: '14px' },
      title: { $type: 'dimension', $value: '20px' },
    },
    motion: {
      fast: { $type: 'duration', $value: '120ms' },
      easing: {
        standard: { $value: 'cubic-bezier(0.2, 0.0, 0.0, 1.0)' },
      },
    },
    border: {
      hairline: { $type: 'dimension', $value: '1px' },
    },
    density: {
      compact: { $type: 'number', $value: 0.875 },
      regular: { $type: 'number', $value: 1.0 },
      comfortable: { $type: 'number', $value: 1.15 },
    },
    zIndex: {
      base: { $type: 'number', $value: 0 },
      modal: { $type: 'number', $value: 100 },
    },
    breakpoints: {
      sm: { $type: 'dimension', $value: '600px' },
      md: { $type: 'dimension', $value: '840px' },
    },
    color: {
      $meta: { format: 'srgb' },
      light: {
        surface: { $type: 'color', $value: '#FFFFFF' },
        onSurface: { $type: 'color', $value: badLightOnSurface ?? '#1A1A1A' },
        border: { $type: 'color', $value: '#6E7681' },
        accent: { $type: 'color', $value: '#0B57D0' },
        overlay: { $type: 'color', $value: { hex: '#000000', alpha: 0.85 } },
      },
      dark: {
        surface: { $type: 'color', $value: '#121212' },
        onSurface: { $type: 'color', $value: '#F5F5F5' },
        border: { $type: 'color', $value: '#8B949E' },
        accent: { $type: 'color', $value: '#7AB3FF' },
        overlay: { $type: 'color', $value: { hex: '#FFFFFF', alpha: 0.85 } },
      },
      highContrast: {
        surface: { $type: 'color', $value: '#000000' },
        onSurface: { $type: 'color', $value: '#FFFFFF' },
        border: { $type: 'color', $value: '#CCCCCC' },
        accent: { $type: 'color', $value: '#FFFF00' },
        overlay: { $type: 'color', $value: '#FFFFFF' },
      },
    },
  };
  if (withDensityTiers) {
    doc.densityTiers = {
      compact: {
        scale: { $type: 'number', $value: 0.875 },
        space: { sm: { $type: 'dimension', $value: '6px' }, md: { $type: 'dimension', $value: '12px' } },
        radius: { sm: { $type: 'dimension', $value: '4px' } },
        fontSize: { body: { $type: 'dimension', $value: '13px' } },
      },
      balanced: {
        scale: { $type: 'number', $value: 1.0 },
        space: { sm: { $type: 'dimension', $value: '8px' }, md: { $type: 'dimension', $value: '16px' } },
        radius: { sm: { $type: 'dimension', $value: '6px' } },
        fontSize: { body: { $type: 'dimension', $value: '14px' } },
      },
      comfortable: {
        scale: { $type: 'number', $value: 1.15 },
        space: { sm: { $type: 'dimension', $value: '10px' }, md: { $type: 'dimension', $value: '20px' } },
        radius: { sm: { $type: 'dimension', $value: '8px' } },
        fontSize: { body: { $type: 'dimension', $value: '15px' } },
      },
    };
  }
  return doc;
}

function writeMinimalProject(root, { appName = 'w1bapp', platforms = ['macos', 'android', 'harmony', 'windows', 'linux', 'web', 'tui'], tokensMode = 'dtcg-extended', linuxTarget = 'go', adaptive = true } = {}) {
  const toml = [
    'schema_version = 1',
    `app_name = "${appName}"`,
    'archetype = "inproc"',
    `platforms = [${platforms.map((p) => `"${p}"`).join(', ')}]`,
    '',
    '[core]',
    'bridge = "cabi-bytes"',
    '',
    '[contracts]',
    `tokens = "${tokensMode}"`,
    'i18n = "none"',
    'schema = "json-lossless"',
  ];
  if (linuxTarget !== null) {
    toml.push('', '[targets]', `linux = "${linuxTarget}"`);
  }
  if (adaptive) {
    toml.push('', '[adaptive]', 'enabled = true', 'contract = "contracts/adaptive.json"');
    wf(root, 'contracts/adaptive.json', JSON.stringify(defaultAdaptiveDoc(platforms), null, 2) + '\n');
  }
  wf(root, 'spina.toml', toml.join('\n') + '\n');
  wf(root, 'contracts/schema_v1.json', JSON.stringify({
    schema_version: 1,
    settings: { volume: { owner: 'core', type: 'float', default: 0.75 } },
  }, null, 2) + '\n');
}

test('W1B (1): constants preserve ABI rev 1 and recognize spina_tokens.go/.rs and spina_adaptive.go', () => {
  assert.equal(SPINA_VERSION, '1.0.0');
  assert.equal(SPINA_GENERATOR_ABI_REV, '1');
  for (const [rel, dom] of [
    ['linux/generated/spina_tokens.go', 'tokens'],
    ['linux/generated/spina_tokens.rs', 'tokens'],
    ['linux/generated/spina_adaptive.go', 'adaptive'],
    ['linux/generated/spina_adaptive.rs', 'adaptive'],
    ['tui/generated/spina_tokens.go', 'tokens'],
  ]) {
    assert.equal(isManagedOutputPath(rel), true, `${rel} must be managed`);
    assert.equal(artifactDomainKey(rel), dom, `${rel} domain mismatch`);
  }
});

test('W1B (2): dtcg-extended v2 palettes/, $meta/summary, densityTiers, pure GTK4 CSS, and spina_tokens.go/.rs across linux targets', () => {
  const root = mkTmp();
  try {
    writeMinimalProject(root, { tokensMode: 'dtcg-extended', linuxTarget: 'go', adaptive: true });
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedDocV2(), null, 2) + '\n');
    wf(root, 'contracts/tokens/palettes/alabaster.json', JSON.stringify({
      $meta: { author: 'studio' },
      summary: 'Warm light palette',
      color: {
        surface: { $value: '#FAF6F0' },
        onSurface: { $value: '#1C1917' },
        border: { $value: '#78716C' },
        accent: { $value: '#1D4ED8' },
        overlay: { $value: { hex: '#1C1917', alpha: 0.85 } },
      },
    }, null, 2) + '\n');
    wf(root, 'contracts/tokens/themes/washi.json', JSON.stringify({
      $meta: { kind: 'theme' },
      summary: 'Paper theme',
      color: {
        surface: { $value: '#F4EFE6' },
        onSurface: { $value: '#1F1E1C' },
        border: { $value: '#6E685F' },
        accent: { $value: '#9F1239' },
        overlay: { $value: '#1F1E1C' },
      },
    }, null, 2) + '\n');
    wf(root, 'contracts/tokens/contrast-pairs.json', JSON.stringify({
      $meta: { standard: 'WCAG-2.1' },
      summary: 'Core contrast checks',
      schema_version: 1,
      pairs: [
        { id: 'body-on-surface', fg: 'onSurface', bg: 'surface', kind: 'text', level: 'AA' },
        { id: 'border-on-surface', fg: 'border', bg: 'surface', kind: 'ui', level: 'AA' },
        { id: 'overlay-on-surface', fg: 'overlay', bg: 'surface', kind: 'text', level: 'AA' },
      ],
    }, null, 2) + '\n');

    const gGo = runGen(root);
    assert.equal(gGo.ok, true, gGo.errors.join('\n'));
    assert.equal(runGen(root, { check: true }).ok, true);

    // Pure GTK 4 @define-color CSS (zero :root / -- custom properties).
    const gtkCss = fs.readFileSync(path.join(root, 'linux/generated/spina-tokens.generated.css'), 'utf8');
    assert.match(gtkCss, /@define-color w1bapp_surface #FFFFFF;/);
    assert.match(gtkCss, /@define-color w1bapp_dark_surface #121212;/);
    assert.doesNotMatch(gtkCss, /:root\b/);
    assert.doesNotMatch(gtkCss, /--w1bapp-/);

    // Typed Go non-color scalar tokens alongside pure CSS.
    const linuxGo = fs.readFileSync(path.join(root, 'linux/generated/spina_tokens.go'), 'utf8');
    assert.match(linuxGo, /package generated/);
    assert.match(linuxGo, /var SpacePx = map\[string\]float64\{[\s\S]*"md": 16,/);
    assert.match(linuxGo, /var RadiusPx = map\[string\]float64\{[\s\S]*"sm": 6,/);
    assert.match(linuxGo, /var FontSizePx = map\[string\]float64\{[\s\S]*"body": 14,/);
    assert.match(linuxGo, /var MotionMs = map\[string\]int64\{[\s\S]*"fast": 120,/);
    assert.match(linuxGo, /var ZIndex = map\[string\]int\{[\s\S]*"modal": 100,/);
    assert.match(linuxGo, /var BreakpointsPx = map\[string\]float64\{[\s\S]*"md": 840,/);
    assert.match(linuxGo, /var Density = map\[string\]float64\{[\s\S]*"compact": 0\.875,/);
    assert.match(linuxGo, /type DensityTier string/);
    assert.match(linuxGo, /DensityBalanced DensityTier = "balanced"/);
    assert.match(linuxGo, /var DensitySpacePx = map\[DensityTier\]map\[string\]float64\{/);
    assert.match(linuxGo, /var DensityRadiusPx = map\[DensityTier\]map\[string\]float64\{/);
    assert.match(linuxGo, /var DensityFontSizePx = map\[DensityTier\]map\[string\]float64\{/);
    assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_tokens.rs')), false);

    // Go adaptive emitter.
    const adaptiveGo = fs.readFileSync(path.join(root, 'linux/generated/spina_adaptive.go'), 'utf8');
    assert.match(adaptiveGo, /package generated/);
    assert.match(adaptiveGo, /func ClassifyAdaptive\(widthPx, heightPx float64, posture SpinaPosture\) SpinaAdaptiveLayout/);
    assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_adaptive.rs')), false);

    // Both palettes/alabaster.json and themes/washi.json loaded identically across platforms.
    const swift = fs.readFileSync(path.join(root, 'apple/Generated/SpinaTokens.generated.swift'), 'utf8');
    const kotlin = fs.readFileSync(path.join(root, 'android/generated/SpinaTokens.generated.kt'), 'utf8');
    const ets = fs.readFileSync(path.join(root, 'harmony/generated/SpinaTokens.generated.ets'), 'utf8');
    const xaml = fs.readFileSync(path.join(root, 'windows/Generated/SpinaTokens.generated.xaml'), 'utf8');
    const webCss = fs.readFileSync(path.join(root, 'web/generated/spina-tokens.generated.css'), 'utf8');
    const tuiGo = fs.readFileSync(path.join(root, 'tui/generated/spina_tokens.go'), 'utf8');
    assert.match(swift, /ThemeAlabasterColorARGB[\s\S]*0xFFFAF6F0/);
    assert.match(swift, /ThemeWashiColorARGB[\s\S]*0xFFF4EFE6/);
    assert.match(swift, /public enum DensityTier: String, Sendable, CaseIterable/);
    assert.match(swift, /public enum DensityCompact[\s\S]*scale: CGFloat = 0\.875/);
    assert.match(kotlin, /enum class DensityTier \{ COMPACT, BALANCED, COMFORTABLE \}/);
    assert.match(ets, /export enum W1bappDensityTier \{ COMPACT = 'compact', BALANCED = 'balanced', COMFORTABLE = 'comfortable' \}/);
    assert.match(xaml, /W1bappDensityComfortableSpaceMd">20</);
    assert.match(webCss, /:root\[data-theme="alabaster"\]/);
    assert.match(webCss, /:root\[data-density="compact"\] \{\s*--w1bapp-density-scale: 0\.875;/);
    assert.match(tuiGo, /var ThemeAlabasterColors = map\[string\]string/);
    assert.match(tuiGo, /var DensityScale = map\[DensityTier\]float64/);
    assert.doesNotMatch(tuiGo, /DensityRadiusPx/);
    assert.equal(fs.existsSync(path.join(root, 'harmony/entry/src/main/resources/theme-alabaster/element/color.json')), true);

    // INV_SPINA_CLEAN_GEN & INV_SINGLE_TOKEN_SOT pass cleanly (skipping evidence).
    const chk = runCheck(root, { mode: 'dev', skipEvidence: true });
    assert.equal(chk.invariants.INV_SPINA_CLEAN_GEN.ok, true, chk.invariants.INV_SPINA_CLEAN_GEN.errors.join('; '));
    assert.equal(chk.invariants.INV_SINGLE_TOKEN_SOT.ok, true, chk.invariants.INV_SINGLE_TOKEN_SOT.errors.join('; '));

    // Switch to linux = "rust" -> emits spina_tokens.rs & spina_adaptive.rs, removes .go files cleanly.
    const tomlPath = path.join(root, 'spina.toml');
    const baseToml = fs.readFileSync(tomlPath, 'utf8');
    fs.writeFileSync(tomlPath, baseToml.replace('linux = "go"', 'linux = "rust"'));
    const gRust = runGen(root);
    assert.equal(gRust.ok, true, gRust.errors.join('\n'));
    assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_tokens.go')), false);
    assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_adaptive.go')), false);
    const linuxRs = fs.readFileSync(path.join(root, 'linux/generated/spina_tokens.rs'), 'utf8');
    assert.match(linuxRs, /pub mod space_px \{[\s\S]*?pub const XS: f64 = 4\.0;/);
    assert.match(linuxRs, /pub mod radius_px \{[\s\S]*?pub const SM: f64 = 6\.0;/);
    assert.match(linuxRs, /pub mod font_size_px \{[\s\S]*?pub const BODY: f64 = 14\.0;/);
    assert.match(linuxRs, /pub mod motion_ms \{[\s\S]*?pub const FAST: i64 = 120;/);
    assert.match(linuxRs, /pub mod z_index \{[\s\S]*?pub const BASE: i64 = 0;/);
    assert.match(linuxRs, /pub mod breakpoints_px \{[\s\S]*?pub const SM: f64 = 600\.0;/);
    assert.match(linuxRs, /pub enum DensityTier \{/);
    assert.match(linuxRs, /pub mod density_compact \{\s*pub const SCALE: f64 = 0\.875;/);

    // Real rustc -D warnings compile check integrating spina_tokens.rs + spina_defaults.rs + spina_adaptive.rs together.
    if (HAS_RUSTC) {
      const libRs = path.join(root, 'linux_gen_lib.rs');
      const spinaTokensPath = JSON.stringify(path.join(root, 'linux/generated/spina_tokens.rs'));
      const spinaDefaultsPath = JSON.stringify(path.join(root, 'linux/generated/spina_defaults.rs'));
      const spinaAdaptivePath = JSON.stringify(path.join(root, 'linux/generated/spina_adaptive.rs'));
      fs.writeFileSync(libRs, [
        `#[path = ${spinaTokensPath}] pub mod spina_tokens;`,
        `#[path = ${spinaDefaultsPath}] pub mod spina_defaults;`,
        `#[path = ${spinaAdaptivePath}] pub mod spina_adaptive;`,
        'pub fn check_all() -> (f64, f64, usize) {',
        '    (spina_tokens::space_px::MD, spina_defaults::DEFAULT_VOLUME, spina_adaptive::BREAKPOINTS_PX.len())',
        '}',
        '',
      ].join('\n'));
      const outRlib = path.join(root, 'linux_gen_lib.rlib');
      const r = spawnSync('rustc', ['--crate-type', 'lib', '--edition', '2021', '-D', 'warnings', '-o', outRlib, libRs], { encoding: 'utf8' });
      assert.equal(r.status, 0, r.stderr);
    }

    // Switch to linux = "ts" and "none" -> neither spina_tokens.go nor spina_tokens.rs emitted.
    for (const target of ['ts', 'none']) {
      fs.writeFileSync(tomlPath, baseToml.replace('linux = "go"', `linux = "${target}"`));
      const g = runGen(root);
      assert.equal(g.ok, true, g.errors.join('\n'));
      assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_tokens.go')), false, target);
      assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_tokens.rs')), false, target);
      assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_adaptive.go')), false, target);
      assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina-tokens.generated.css')), true, target);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W1B (3): real Go compile + differential replay for linux/generated package (tokens, defaults, abi, adaptive)', { skip: !HAS_GO }, () => {
  const root = mkTmp();
  try {
    writeMinimalProject(root, { appName: 'goreplay', platforms: ['linux'], tokensMode: 'dtcg-extended', linuxTarget: 'go', adaptive: true });
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedDocV2(), null, 2) + '\n');
    const g = runGen(root);
    assert.equal(g.ok, true, g.errors.join('\n'));

    wf(root, 'linux/go.mod', 'module example.com/goreplay/linux\n\ngo 1.22\n');
    const spec = validateAdaptiveContract(JSON.parse(fs.readFileSync(path.join(root, 'contracts/adaptive.json'), 'utf8')), loadSpinaConfig(root).config);
    const probes = [
      [320, 640, 0, 'flat'],
      [375, 420, 0, 'flat'],
      [600, 800, 1, 'tabletop'],
      [840, 400, 2, 'book'],
      [1440, 900, 0, 'flat'],
      [-50, -10, 0, 'flat'],
    ];
    const postureConst = ['SpinaPostureFlat', 'SpinaPostureTabletop', 'SpinaPostureBook'];
    const densityIdx = { compact: 0, regular: 1, comfortable: 2 };
    const navIdx = {
      bottom_bar_single_pane: 0,
      navigation_rail_two_pane: 1,
      split_view_two_pane: 2,
      permanent_sidebar_three_pane: 3,
      tabletop_top_stage_bottom_controls: 4,
    };
    const [, t1, t2, t3, t4] = spec.tiers;
    const checks = probes.map(([w, h, pCode, pName]) => {
      const tierIdx = adaptiveClassifyTier(Math.max(0, w), t1.min_width, t2.min_width, t3.min_width, t4.min_width);
      const t = spec.tiers[tierIdx];
      const panes = adaptiveEffectivePanes(tierIdx, pCode, t.pane_count);
      const hinge = adaptiveHingeAvoidance(pCode);
      const compactH = Math.max(0, h) < spec.compact_height_max;
      const navCode = pCode === 1 && tierIdx >= 1 ? 4 : navIdx[t.nav_pattern];
      return `\t{
\t\tgot := ClassifyAdaptive(${w}, ${h}, ${postureConst[pCode]})
\t\tif int(got.SizeClass) != ${tierIdx} || got.IsCompactHeight != ${compactH} || got.HingeAvoidanceRequired != ${hinge} || got.EffectivePaneCount != ${panes} || int(got.Density) != ${densityIdx[t.density]} || got.GutterPx != ${t.gutter} || got.MinTouchTargetPx != ${t.min_touch_target} || int(got.NavPattern) != ${navCode} {
\t\t\tt.Fatalf("mismatch for (${w}, ${h}, ${pName}): got %+v", got)
\t\t}
\t}`;
    });
    wf(root, 'linux/generated/w1b_replay_test.go', [
      'package generated',
      '',
      'import (',
      '\t"math"',
      '\t"testing"',
      ')',
      '',
      'func TestW1BGeneratedReplay(t *testing.T) {',
      '\tif SpacePx["md"] != 16 || RadiusPx["sm"] != 6 || FontSizePx["body"] != 14 || MotionMs["fast"] != 120 || ZIndex["modal"] != 100 || BreakpointsPx["md"] != 840 {',
      '\t\tt.Fatalf("scalar token mismatch")',
      '\t}',
      '\tif DensityScale[DensityCompact] != 0.875 || DensitySpacePx[DensityComfortable]["md"] != 20 {',
      '\t\tt.Fatalf("density tier mismatch")',
      '\t}',
      '\tif DefaultVolume != 0.75 || !VerifyABIVersion(SpinaKernelABIVersion) {',
      '\t\tt.Fatalf("defaults/abi mismatch")',
      '\t}',
      ...checks,
      '\tnanGot := ClassifyAdaptive(math.NaN(), math.NaN(), SpinaPostureFlat)',
      '\tif nanGot.SizeClass != SpinaSizeClassCover || !nanGot.IsCompactHeight {',
      '\t\tt.Fatalf("NaN mismatch: %+v", nanGot)',
      '\t}',
      '}',
      '',
    ].join('\n'));
    const r = spawnSync('go', ['test', '-v', './generated'], { cwd: path.join(root, 'linux'), env: { ...process.env, GOWORK: 'off' }, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stdout + r.stderr);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W1B (4): WCAG 2.x luminance/contrast math, variance waivers, palette collisions, and negative controls', () => {
  assert.ok(Math.abs(relativeLuminance('#000000') - 0) < 1e-12);
  assert.ok(Math.abs(relativeLuminance('#FFFFFF') - 1) < 1e-12);
  assert.ok(Math.abs(computeContrastRatio('#000000', '#FFFFFF') - 21) < 1e-9);
  assert.ok(Math.abs(computeContrastRatio('#767676', '#FFFFFF') - 4.542) < 0.01);
  // Translucent fg composites over opaque bg; translucent bg fails closed.
  assert.ok(computeContrastRatio({ hex: '#000000', alpha: 0.5 }, '#FFFFFF') < 4.5);
  assert.throws(() => computeContrastRatio('#000000', { hex: '#FFFFFF', alpha: 0.5 }), /opaque background/);

  // Contrast failure fails closed on gen; valid variance waives; expired variance fails closed.
  const root = mkTmp();
  try {
    writeMinimalProject(root, { appName: 'wcagapp', platforms: ['web', 'linux'], tokensMode: 'dtcg-extended', linuxTarget: 'go', adaptive: false });
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedDocV2({ badLightOnSurface: '#BBBBBB' }), null, 2) + '\n');
    wf(root, 'contracts/tokens/contrast-pairs.json', JSON.stringify({
      schema_version: 1,
      pairs: [{ id: 'body-on-surface', fg: 'onSurface', bg: 'surface', kind: 'text', level: 'AA' }],
    }, null, 2) + '\n');
    wf(root, 'web/src/app.css', 'body { color: inherit; }\n');

    const failRes = runGen(root);
    assert.equal(failRes.ok, false);
    assert.match(failRes.errors.join('\n'), /WCAG contrast failure "body-on-surface" \[light\]/);

    // Valid waiver covers the light scope breach.
    wf(root, 'contracts/variances.json', JSON.stringify({
      schema_version: 1,
      variances: [{
        id: 'allow-muted-body',
        platform: 'web',
        files: ['web/src/app.css'],
        contract_key: 'contrast.light.body-on-surface',
        reason: 'Temporary legacy muted text migration window',
        permanent: false,
        review_by: '2099-01-01',
      }],
    }, null, 2) + '\n');
    const waivedRes = runGen(root);
    assert.equal(waivedRes.ok, true, waivedRes.errors.join('\n'));

    // Expired waiver must NOT waive contrast breach.
    wf(root, 'contracts/variances.json', JSON.stringify({
      schema_version: 1,
      variances: [{
        id: 'allow-muted-body',
        platform: 'web',
        files: ['web/src/app.css'],
        contract_key: 'contrast.light.body-on-surface',
        reason: 'Expired temporary muted text migration window',
        permanent: false,
        review_by: '2020-01-01',
      }],
    }, null, 2) + '\n');
    const expRes = runGen(root);
    assert.equal(expRes.ok, false);
    assert.match(expRes.errors.join('\n'), /WCAG contrast failure "body-on-surface" \[light\].*variances\.json invalid/);

    // Negative: duplicate theme/palette name across themes/ and palettes/.
    fs.rmSync(path.join(root, 'contracts/variances.json'));
    fs.rmSync(path.join(root, 'contracts/tokens/contrast-pairs.json'));
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedDocV2(), null, 2) + '\n');
    const pColor = { color: { surface: { $value: '#FFFFFF' }, onSurface: { $value: '#000000' }, border: { $value: '#6E7681' }, accent: { $value: '#0B57D0' }, overlay: { $value: '#000000' } } };
    wf(root, 'contracts/tokens/themes/my-theme.json', JSON.stringify(pColor));
    wf(root, 'contracts/tokens/palettes/my_theme.json', JSON.stringify(pColor));
    const dupTheme = runGen(root);
    assert.equal(dupTheme.ok, false);
    assert.match(dupTheme.errors.join('\n'), /Duplicate theme\/palette name/);

    // Negative: palette with disallowed non-color group fails closed.
    fs.rmSync(path.join(root, 'contracts/tokens/themes/my-theme.json'));
    wf(root, 'contracts/tokens/palettes/my_theme.json', JSON.stringify({ ...pColor, radius: { sm: { $value: '99px' } } }));
    const badPal = runGen(root);
    assert.equal(badPal.ok, false);
    assert.match(badPal.errors.join('\n'), /may only override color tokens/);
    fs.rmSync(path.join(root, 'contracts/tokens/palettes/my_theme.json'));

    // Negative: invalid densityTiers key and tier parity mismatch.
    const badTier = extendedDocV2();
    badTier.densityTiers.ultra = badTier.densityTiers.compact;
    wf(root, 'contracts/tokens.json', JSON.stringify(badTier));
    assert.match(runGen(root).errors.join('\n'), /Invalid densityTiers key "ultra"/);

    const mismatchTier = extendedDocV2();
    delete mismatchTier.densityTiers.comfortable.space.md;
    wf(root, 'contracts/tokens.json', JSON.stringify(mismatchTier));
    assert.match(runGen(root).errors.join('\n'), /densityTiers\.comfortable\.space parity mismatch/);

    // Direct validateContrastPairs AAA check (5.0 passes AA=4.5, fails AAA=7.0).
    assert.throws(() => validateContrastPairs(
      { lightColors: [['fg', { hex6: '#767676', alpha: 1, css: '#767676' }], ['bg', { hex6: '#FFFFFF', alpha: 1, css: '#FFFFFF' }]], darkColors: [['fg', { hex6: '#FFFFFF', alpha: 1, css: '#FFFFFF' }], ['bg', { hex6: '#000000', alpha: 1, css: '#000000' }]], highContrastColors: [], themes: [] },
      { schema_version: 1, pairs: [{ id: 'aaa-check', fg: 'fg', bg: 'bg', kind: 'text', level: 'AAA' }] },
    ), /4\.54:1 < 7\.00:1/);

    // Direct validateContrastPairs rejects unknown scope & duplicate pair id.
    assert.throws(() => validateContrastPairs(
      { lightColors: [['a', { hex6: '#000000', alpha: 1, css: '#000000' }], ['b', { hex6: '#FFFFFF', alpha: 1, css: '#FFFFFF' }]], darkColors: [['a', { hex6: '#FFFFFF', alpha: 1, css: '#FFFFFF' }], ['b', { hex6: '#000000', alpha: 1, css: '#000000' }]], highContrastColors: [], themes: [] },
      { schema_version: 1, pairs: [{ id: 'bad-scope', fg: 'a', bg: 'b', scopes: ['nonexistent'] }] },
    ), /scopes must be a non-empty array of valid color scopes/);
    assert.throws(() => validateContrastPairs(
      { lightColors: [['a', { hex6: '#000000', alpha: 1, css: '#000000' }], ['b', { hex6: '#FFFFFF', alpha: 1, css: '#FFFFFF' }]], darkColors: [['a', { hex6: '#FFFFFF', alpha: 1, css: '#FFFFFF' }], ['b', { hex6: '#000000', alpha: 1, css: '#000000' }]], highContrastColors: [], themes: [] },
      { schema_version: 1, pairs: [{ id: 'dup', fg: 'a', bg: 'b' }, { id: 'dup', fg: 'a', bg: 'b' }] },
    ), /Duplicate contrast pair id/);

    // Round 1 P0 #1: explicit min_ratio cannot weaken WCAG floor (tightening above floor is allowed).
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedDocV2({ badLightOnSurface: '#BBBBBB' }), null, 2) + '\n');
    wf(root, 'contracts/tokens/contrast-pairs.json', JSON.stringify({
      schema_version: 1,
      pairs: [{ id: 'body-on-surface', fg: 'onSurface', bg: 'surface', kind: 'text', level: 'AA', min_ratio: 1.9 }],
    }, null, 2) + '\n');
    assert.match(runGen(root).errors.join('\n'), /min_ratio 1\.9 is below required WCAG AA \(text\) threshold 4\.5/);
    wf(root, 'contracts/tokens/contrast-pairs.json', JSON.stringify({
      schema_version: 1,
      pairs: [{ id: 'aaa-floor', fg: 'onSurface', bg: 'surface', kind: 'text', level: 'AAA', min_ratio: 4.5 }],
    }, null, 2) + '\n');
    assert.match(runGen(root).errors.join('\n'), /min_ratio 4\.5 is below required WCAG AAA \(text\) threshold 7/);
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedDocV2(), null, 2) + '\n');
    wf(root, 'contracts/tokens/contrast-pairs.json', JSON.stringify({
      schema_version: 1,
      pairs: [{ id: 'strict-ui', fg: 'border', bg: 'surface', kind: 'ui', level: 'AA', min_ratio: 8.0 }],
    }, null, 2) + '\n');
    assert.match(runGen(root).errors.join('\n'), /WCAG contrast failure "strict-ui" \[light\].*< 8\.00:1/);

    // Decision #587 (P1 #2): themes/high-contrast.json without color.highContrast passes when no contrast-pairs.json exists
    // (preserving back-compat); with contrast-pairs.json, built-in light/dark and (when present) highContrast reject shadowing.
    fs.rmSync(path.join(root, 'contracts/tokens/contrast-pairs.json'));
    const noHcDoc = extendedDocV2();
    delete noHcDoc.color.highContrast;
    wf(root, 'contracts/tokens.json', JSON.stringify(noHcDoc, null, 2) + '\n');
    wf(root, 'contracts/tokens/themes/high-contrast.json', JSON.stringify(pColor));
    const compatHc = runGen(root);
    assert.equal(compatHc.ok, true, compatHc.errors.join('\n'));
    assert.match(fs.readFileSync(path.join(root, 'web/generated/spina-tokens.generated.css'), 'utf8'), /:root\[data-theme="high-contrast"\]/);
    wf(root, 'contracts/tokens/contrast-pairs.json', JSON.stringify({ schema_version: 1, pairs: [] }, null, 2) + '\n');
    assert.equal(runGen(root).ok, true, 'high-contrast theme without color.highContrast should not collide');
    fs.rmSync(path.join(root, 'contracts/tokens/themes/high-contrast.json'));
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedDocV2(), null, 2) + '\n');
    for (const reservedName of ['light', 'dark', 'high-contrast']) {
      wf(root, `contracts/tokens/palettes/${reservedName}.json`, JSON.stringify(pColor));
      assert.match(runGen(root).errors.join('\n'), /Reserved theme\/palette name/);
      fs.rmSync(path.join(root, `contracts/tokens/palettes/${reservedName}.json`));
    }
    assert.throws(() => validateContrastPairs(
      { lightColors: [['a', { hex6: '#000000', alpha: 1, css: '#000000' }], ['b', { hex6: '#FFFFFF', alpha: 1, css: '#FFFFFF' }]], darkColors: [['a', { hex6: '#FFFFFF', alpha: 1, css: '#FFFFFF' }], ['b', { hex6: '#000000', alpha: 1, css: '#000000' }]], highContrastColors: [], themes: [['light', [['a', { hex6: '#000000', alpha: 1, css: '#000000' }], ['b', { hex6: '#FFFFFF', alpha: 1, css: '#FFFFFF' }]]]] },
      { schema_version: 1, pairs: [] },
    ), /Reserved theme\/palette name "light"/);

    // Round 1 P1 #3: invalid variances.json (schema_version: 2) cannot authorize contrast breaches even if an entry is individually valid.
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedDocV2({ badLightOnSurface: '#BBBBBB' }), null, 2) + '\n');
    wf(root, 'contracts/tokens/contrast-pairs.json', JSON.stringify({
      schema_version: 1,
      pairs: [{ id: 'body-on-surface', fg: 'onSurface', bg: 'surface', kind: 'text', level: 'AA' }],
    }, null, 2) + '\n');
    wf(root, 'contracts/variances.json', JSON.stringify({
      schema_version: 2,
      variances: [{
        id: 'allow-muted-body',
        platform: 'web',
        files: ['web/src/app.css'],
        contract_key: 'contrast.light.body-on-surface',
        reason: 'Individually valid entry inside invalid schema_version 2 doc',
        permanent: false,
        review_by: '2099-01-01',
      }],
    }, null, 2) + '\n');
    const badVarDoc = runGen(root);
    assert.equal(badVarDoc.ok, false);
    assert.match(badVarDoc.errors.join('\n'), /WCAG contrast failure "body-on-surface" \[light\].*variances\.json invalid/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W1B (5): INV_CONTRACT_CONSUMPTION recognizes Go/Rust spina_tokens & spina_adaptive without cross-artifact false positives', () => {
  const root = mkTmp();
  try {
    writeMinimalProject(root, { appName: 'consapp', platforms: ['linux'], tokensMode: 'dtcg-extended', linuxTarget: 'go', adaptive: true });
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[renderers.linux]\nconsumption_check = "enforce"\n');
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedDocV2(), null, 2) + '\n');
    assert.equal(runGen(root).ok, true);

    // Importing generated and referencing ONLY DefaultVolume must NOT satisfy spina_tokens.go or spina_adaptive.go!
    wf(root, 'linux/main.go', [
      'package main',
      'import (',
      '\t_ "embed"',
      '\tgen "example.com/consapp/linux/generated"',
      ')',
      '//go:embed generated/spina-tokens.generated.css generated/spina-adaptive.generated.css',
      'var _ string',
      'func main() { _ = gen.DefaultVolume; _ = gen.SpinaKernelABIVersion }',
      '',
    ].join('\n'));
    const cfg = loadSpinaConfig(root).config;
    const cFail = checkConsumption(root, cfg, { mode: 'dev' });
    assert.equal(cFail.ok, false);
    const failedBases = cFail.checks.filter((c) => c.verdict === 'FAIL').map((c) => path.posix.basename(c.artifact));
    assert.deepEqual(failedBases.sort(), ['spina_adaptive.go', 'spina_tokens.go']);

    // Now reference SpacePx and ClassifyAdaptive explicitly -> both pass.
    wf(root, 'linux/main.go', [
      'package main',
      'import (',
      '\t_ "embed"',
      '\tgen "example.com/consapp/linux/generated"',
      ')',
      '//go:embed generated/spina-tokens.generated.css generated/spina-adaptive.generated.css',
      'var _ string',
      'func main() {',
      '\t_ = gen.DefaultVolume',
      '\t_ = gen.SpinaKernelABIVersion',
      '\t_ = gen.SpacePx["md"]',
      '\t_ = gen.ClassifyAdaptive(840, 900, gen.SpinaPostureFlat)',
      '}',
      '',
    ].join('\n'));
    const cPass = checkConsumption(root, cfg, { mode: 'dev' });
    assert.equal(cPass.ok, true, cPass.errors.join('; '));

    // Round 1 P1 #4: Linux importing tui/generated and reading LightColors must NOT satisfy linux/generated/spina_tokens.go.
    const crossRoot = mkTmp();
    try {
      writeMinimalProject(crossRoot, { appName: 'crossapp', platforms: ['linux', 'tui'], tokensMode: 'dtcg-extended', linuxTarget: 'go', adaptive: false });
      fs.appendFileSync(path.join(crossRoot, 'spina.toml'), '\n[renderers.linux]\nconsumption_check = "enforce"\n');
      wf(crossRoot, 'contracts/tokens.json', JSON.stringify(extendedDocV2(), null, 2) + '\n');
      assert.equal(runGen(crossRoot).ok, true);
      wf(crossRoot, 'linux/main.go', [
        'package main',
        'import (',
        '\t_ "embed"',
        '\tgen "example.com/crossapp/linux/generated"',
        '\tui "example.com/crossapp/tui/generated"',
        ')',
        '//go:embed generated/spina-tokens.generated.css',
        'var _ string',
        'func main() { _ = gen.DefaultVolume; _ = gen.SpinaKernelABIVersion; _ = ui.LightColors }',
        '',
      ].join('\n'));
      const crossFail = checkConsumption(crossRoot, loadSpinaConfig(crossRoot).config, { mode: 'dev' });
      assert.equal(crossFail.ok, false);
      assert.deepEqual(crossFail.checks.filter((c) => c.verdict === 'FAIL').map((c) => path.posix.basename(c.artifact)), ['spina_tokens.go']);
    } finally {
      fs.rmSync(crossRoot, { recursive: true, force: true });
    }

    // Decision #587 (P1 #1): longest-suffix matching for nested custom roots in BOTH directions.
    for (const { linuxPath, tuiPath, wrongImp, rightImp } of [
      { linuxPath: 'ui', tuiPath: 'terminal/ui', wrongImp: 'example.com/n/terminal/ui/generated', rightImp: 'example.com/n/ui/generated' },
      { linuxPath: 'desktop/ui', tuiPath: 'ui', wrongImp: 'example.com/n/ui/generated', rightImp: 'example.com/n/desktop/ui/generated' },
    ]) {
      const nRoot = mkTmp();
      try {
        writeMinimalProject(nRoot, { appName: 'nestapp', platforms: ['linux', 'tui'], tokensMode: 'dtcg-extended', linuxTarget: 'go', adaptive: true });
        fs.appendFileSync(path.join(nRoot, 'spina.toml'), `\n[paths]\nlinux = "${linuxPath}"\ntui = "${tuiPath}"\n\n[renderers.linux]\nconsumption_check = "enforce"\n`);
        wf(nRoot, 'contracts/tokens.json', JSON.stringify(extendedDocV2(), null, 2) + '\n');
        assert.equal(runGen(nRoot).ok, true);
        wf(nRoot, `${linuxPath}/main.go`, [
          'package main',
          'import (',
          '\t_ "embed"',
          `\tbad ${JSON.stringify(wrongImp)}`,
          ')',
          '//go:embed generated/spina-tokens.generated.css generated/spina-adaptive.generated.css',
          'var _ string',
          'func main() { _ = bad.SpacePx; _ = bad.ClassifyAdaptive }',
          '',
        ].join('\n'));
        const badRes = checkConsumption(nRoot, loadSpinaConfig(nRoot).config, { mode: 'dev' });
        assert.equal(badRes.ok, false);
        const badBases = badRes.checks.filter((c) => c.verdict === 'FAIL').map((c) => path.posix.basename(c.artifact)).sort();
        assert.ok(badBases.includes('spina_tokens.go'), `${linuxPath}/${tuiPath}: wrongImp should fail spina_tokens.go`);
        assert.ok(badBases.includes('spina_adaptive.go'), `${linuxPath}/${tuiPath}: wrongImp should fail spina_adaptive.go`);

        wf(nRoot, `${linuxPath}/main.go`, [
          'package main',
          'import (',
          '\t_ "embed"',
          `\tok ${JSON.stringify(rightImp)}`,
          ')',
          '//go:embed generated/spina-tokens.generated.css generated/spina-adaptive.generated.css',
          'var _ string',
          'func main() { _ = ok.DefaultVolume; _ = ok.SpinaKernelABIVersion; _ = ok.SpacePx["md"]; _ = ok.ClassifyAdaptive(840, 900, ok.SpinaPostureFlat) }',
          '',
        ].join('\n'));
        const okRes = checkConsumption(nRoot, loadSpinaConfig(nRoot).config, { mode: 'dev' });
        assert.equal(okRes.ok, true, `${linuxPath}/${tuiPath}: ${okRes.errors.join('; ')}`);
      } finally {
        fs.rmSync(nRoot, { recursive: true, force: true });
      }
    }

    // Post-reset P1 #2: Go dot import must NOT let selector field `.Density` satisfy spina_tokens.go.
    const dotRoot = mkTmp();
    try {
      writeMinimalProject(dotRoot, { appName: 'dotapp', platforms: ['linux'], tokensMode: 'dtcg-extended', linuxTarget: 'go', adaptive: true });
      fs.appendFileSync(path.join(dotRoot, 'spina.toml'), '\n[renderers.linux]\nconsumption_check = "enforce"\n');
      wf(dotRoot, 'contracts/tokens.json', JSON.stringify(extendedDocV2(), null, 2) + '\n');
      assert.equal(runGen(dotRoot).ok, true);
      wf(dotRoot, 'linux/main.go', [
        'package main',
        'import (',
        '\t_ "embed"',
        '\t. "example.com/dotapp/linux/generated"',
        ')',
        '//go:embed generated/spina-tokens.generated.css generated/spina-adaptive.generated.css',
        'var _ string',
        'func main() { _ = DefaultVolume; _ = SpinaKernelABIVersion; _ = ClassifyAdaptive(840, 900, SpinaPostureFlat).Density }',
        '',
      ].join('\n'));
      const dotFail = checkConsumption(dotRoot, loadSpinaConfig(dotRoot).config, { mode: 'dev' });
      assert.equal(dotFail.ok, false);
      assert.deepEqual(dotFail.checks.filter((c) => c.verdict === 'FAIL').map((c) => path.posix.basename(c.artifact)), ['spina_tokens.go']);
    } finally {
      fs.rmSync(dotRoot, { recursive: true, force: true });
    }

    // Post-reset P1 #3: HarmonyOS DensityCompactTokens & DensityTier satisfy SpinaTokens.generated.ets.
    const hRoot = mkTmp();
    try {
      writeMinimalProject(hRoot, { appName: 'harmapp', platforms: ['harmony'], tokensMode: 'dtcg-extended', linuxTarget: null, adaptive: false });
      fs.appendFileSync(path.join(hRoot, 'spina.toml'), '\n[renderers.harmony]\nconsumption_check = "enforce"\n');
      wf(hRoot, 'contracts/tokens.json', JSON.stringify(extendedDocV2(), null, 2) + '\n');
      assert.equal(runGen(hRoot).ok, true);
      wf(hRoot, 'harmony/entry/src/main/ets/Page.ets', [
        "import { HarmappDensityCompactTokens, HarmappDensityTier } from '../../../generated/SpinaTokens.generated';",
        'export const v = HarmappDensityCompactTokens.space_sm;',
        'export const t = HarmappDensityTier.COMPACT;',
        '',
      ].join('\n'));
      const hRes = checkConsumption(hRoot, loadSpinaConfig(hRoot).config, { mode: 'dev' });
      assert.equal(hRes.checks.find((c) => c.artifact.endsWith('SpinaTokens.generated.ets'))?.verdict, 'PASS', hRes.errors.join('; '));
    } finally {
      fs.rmSync(hRoot, { recursive: true, force: true });
    }

    // Rust spina_tokens.rs consumption check.
    const tomlPath = path.join(root, 'spina.toml');
    fs.writeFileSync(tomlPath, fs.readFileSync(tomlPath, 'utf8').replace('linux = "go"', 'linux = "rust"'));
    assert.equal(runGen(root).ok, true);
    fs.rmSync(path.join(root, 'linux/main.go'));
    wf(root, 'linux/src/main.rs', 'const _C: &str = include_str!("../generated/spina-tokens.generated.css");\nconst _A: &str = include_str!("../generated/spina-adaptive.generated.css");\nfn main() { let _ = spina_defaults::DEFAULT_VOLUME; let _ = spina_tokens::space_px::MD; let _ = spina_adaptive::COMPACT_HEIGHT_MAX_PX; }\n');
    const rsPass = checkConsumption(root, loadSpinaConfig(root).config, { mode: 'dev' });
    assert.equal(rsPass.ok, true, rsPass.errors.join('; '));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W1B (6): backward compatibility — implicit dtcg+rust emits NO spina_tokens.rs; explicit dtcg linux="rust" and linux="go" emit typed scalars + pure CSS', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'compat060', platforms: ['linux', 'web'] }).ok, true);
    assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_tokens.rs')), false);
    assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_tokens.go')), false);

    // Post-reset P1 #1: implicit dtcg-extended (no [targets] section) emits NO spina_tokens.rs.
    const extCompatRoot = mkTmp();
    try {
      writeMinimalProject(extCompatRoot, { appName: 'extcompat', platforms: ['linux'], tokensMode: 'dtcg-extended', linuxTarget: null, adaptive: false });
      wf(extCompatRoot, 'contracts/tokens.json', JSON.stringify(extendedDocV2(), null, 2) + '\n');
      const gExt = runGen(extCompatRoot);
      assert.equal(gExt.ok, true, gExt.errors.join('\n'));
      assert.equal(fs.existsSync(path.join(extCompatRoot, 'linux/generated/spina_tokens.rs')), false);
      assert.equal(fs.existsSync(path.join(extCompatRoot, 'linux/generated/spina_tokens.go')), false);
    } finally {
      fs.rmSync(extCompatRoot, { recursive: true, force: true });
    }

    // Explicit [targets] linux = "rust" in dtcg mode emits typed spina_tokens.rs.
    const baseToml = fs.readFileSync(path.join(root, 'spina.toml'), 'utf8');
    fs.writeFileSync(path.join(root, 'spina.toml'), `${baseToml}\n[targets]\nlinux = "rust"\n`);
    const gRust = runGen(root);
    assert.equal(gRust.ok, true, gRust.errors.join('\n'));
    assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_tokens.rs')), true);
    assert.match(fs.readFileSync(path.join(root, 'linux/generated/spina_tokens.rs'), 'utf8'), /pub mod space_px/);

    // Explicit [targets] linux = "go" in dtcg mode replaces spina_tokens.rs with spina_tokens.go.
    fs.writeFileSync(path.join(root, 'spina.toml'), `${baseToml}\n[targets]\nlinux = "go"\n`);
    const gGo = runGen(root);
    assert.equal(gGo.ok, true, gGo.errors.join('\n'));
    assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_tokens.rs')), false);
    assert.equal(fs.existsSync(path.join(root, 'linux/generated/spina_tokens.go')), true);
    const goTxt = fs.readFileSync(path.join(root, 'linux/generated/spina_tokens.go'), 'utf8');
    assert.match(goTxt, /var SpacePx = map\[string\]float64\{/);
    assert.match(goTxt, /var ZIndex = map\[string\]int\{\}/);
    assert.match(goTxt, /var BreakpointsPx = map\[string\]float64\{\}/);
    const cssTxt = fs.readFileSync(path.join(root, 'linux/generated/spina-tokens.generated.css'), 'utf8');
    assert.doesNotMatch(cssTxt, /:root\b/);
    assert.doesNotMatch(cssTxt, /--compat060-/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
