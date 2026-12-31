/**
 * Wave 2 Token Governance (R11-R13) tests:
 *  - R11: dtcg-extended `opacity`, `thickness`, `cornerRadius` parsing, rejection,
 *    Swift/WinUI XAML (Left,Top,Right,Bottom & TopLeft,TopRight,BottomRight,BottomLeft)/
 *    Kotlin/Harmony/Go/Rust/CSS emission, pure GTK4 CSS invariant, and faber-tokens parity.
 *  - R12: `min_token_keys` config validation, formatSpinaToml round-trip, distinct-key
 *    counting & expanded regexes in consumption.mjs, and `forbid_parallel_token_files`
 *    in token-sot.mjs.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { runGen } from '../src/emitters/gen.mjs';
import { exportFaberTokens } from '../src/emitters/export.mjs';
import { parseCornerRadius, parseOpacity, parseThickness, validateExtendedTokensDoc } from '../src/emitters/gen-tokens-extended.mjs';
import { checkConsumption } from '../src/invariants/consumption.mjs';
import { checkOwnership } from '../src/invariants/ownership.mjs';
import { checkSingleTokenSot } from '../src/invariants/token-sot.mjs';
import { loadSpinaConfig, validateAndExpandConfig } from '../src/kernel/config.mjs';
import { formatSpinaToml } from '../src/kernel/hash.mjs';
import { parseToml } from '../src/kernel/toml.mjs';

const mkTmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'spina-w2-tok-'));
const wf = (root, rel, content) => {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
};

function hasTool(bin, arg = '--version') {
  return spawnSync(bin, [arg], { stdio: 'ignore' }).status === 0;
}

const HAS_GO = hasTool('go', 'version');
const HAS_SWIFTC = hasTool('swiftc', '--version');

function baseExtendedTokens(extras = {}) {
  return {
    space: {
      sm: { $type: 'dimension', $value: '8px' },
      md: { $type: 'dimension', $value: '16px' },
    },
    radius: {
      sm: { $type: 'dimension', $value: '6px' },
    },
    fontSize: {
      body: { $type: 'dimension', $value: '14px' },
    },
    motion: {
      fast: { $type: 'duration', $value: '120ms' },
      easing: {
        standard: { $value: 'cubic-bezier(0.2, 0.0, 0.0, 1.0)' },
      },
    },
    border: {
      thin: { $type: 'dimension', $value: '1px' },
    },
    density: {
      regular: { $type: 'number', $value: 1.0 },
    },
    zIndex: {
      modal: { $type: 'number', $value: 100 },
    },
    breakpoints: {
      md: { $type: 'dimension', $value: '840px' },
    },
    color: {
      light: {
        surface: { $type: 'color', $value: '#FFFFFF' },
        ink: { $type: 'color', $value: '#111111' },
      },
      dark: {
        surface: { $type: 'color', $value: '#121212' },
        ink: { $type: 'color', $value: '#F5F5F5' },
      },
    },
    ...extras,
  };
}

function writeProject(root, { appName = 'govapp', platforms = ['macos', 'android', 'harmony', 'windows', 'linux', 'web'], tokensMode = 'dtcg-extended', linuxTarget = 'go', extraToml = '' } = {}) {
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
    ...(linuxTarget ? ['', '[targets]', `linux = "${linuxTarget}"`] : []),
    ...(extraToml ? ['', extraToml] : []),
  ];
  wf(root, 'spina.toml', toml.join('\n') + '\n');
  wf(root, 'contracts/schema_v1.json', JSON.stringify({ schema_version: 1, settings: {} }, null, 2) + '\n');
}

test('R11 (1): parseOpacity, parseThickness, and parseCornerRadius accept valid forms and reject invalid inputs', () => {
  assert.equal(parseOpacity(0, 'opacity.hidden'), 0);
  assert.equal(parseOpacity(-0, 'opacity.zero'), 0);
  assert.equal(parseOpacity(0.38, 'opacity.disabled'), 0.38);
  assert.equal(parseOpacity(1, 'opacity.solid'), 1);
  for (const bad of [-0.01, 1.01, NaN, Infinity, -Infinity, '0.5', true, null, {}]) {
    assert.throws(() => parseOpacity(bad, 'opacity.bad'));
  }

  assert.deepEqual(parseThickness(12, 't'), { top: 12, right: 12, bottom: 12, left: 12, css: '12px' });
  assert.deepEqual(parseThickness('12px', 't'), { top: 12, right: 12, bottom: 12, left: 12, css: '12px' });
  assert.deepEqual(parseThickness('0', 't'), { top: 0, right: 0, bottom: 0, left: 0, css: '0px' });
  assert.deepEqual(parseThickness('6px 14px', 't'), { top: 6, right: 14, bottom: 6, left: 14, css: '6px 14px' });
  assert.deepEqual(parseThickness('4px 8px 12px 16px', 't'), { top: 4, right: 8, bottom: 12, left: 16, css: '4px 8px 12px 16px' });
  assert.deepEqual(parseThickness({ value: 10, unit: 'px' }, 't'), { top: 10, right: 10, bottom: 10, left: 10, css: '10px' });
  assert.deepEqual(parseThickness({ top: 4, right: '8px', bottom: 0, left: '16px' }, 't'), { top: 4, right: 8, bottom: 0, left: 16, css: '4px 8px 0px 16px' });
  for (const bad of ['', '1px 2px 3px', '-2px', '8rem', { top: 1, right: 2 }, { top: 1, right: 2, bottom: 3, left: 4, extra: 5 }, { top: -1, right: 0, bottom: 0, left: 0 }, null, true]) {
    assert.throws(() => parseThickness(bad, 'thickness.bad'), `expected rejection for ${JSON.stringify(bad)}`);
  }

  assert.deepEqual(parseCornerRadius(8, 'c'), { topLeft: 8, topRight: 8, bottomRight: 8, bottomLeft: 8, css: '8px' });
  assert.deepEqual(parseCornerRadius('8px', 'c'), { topLeft: 8, topRight: 8, bottomRight: 8, bottomLeft: 8, css: '8px' });
  assert.deepEqual(parseCornerRadius({ value: 6, unit: 'px' }, 'c'), { topLeft: 6, topRight: 6, bottomRight: 6, bottomLeft: 6, css: '6px' });
  assert.deepEqual(parseCornerRadius({ topLeft: 12, topRight: 8, bottomRight: 4, bottomLeft: 0 }, 'c'), { topLeft: 12, topRight: 8, bottomRight: 4, bottomLeft: 0, css: '12px 8px 4px 0px' });
  for (const bad of ['8px 4px', '-1px', '8rem', { topLeft: 4, topRight: 4 }, { topLeft: 1, topRight: 2, bottomRight: 3, bottomLeft: 4, extra: 5 }, { topLeft: 1, topRight: -2, bottomRight: 0, bottomLeft: 0 }, null, false]) {
    assert.throws(() => parseCornerRadius(bad, 'cornerRadius.bad'), `expected rejection for ${JSON.stringify(bad)}`);
  }

  // Wrong $type rejected inside validateExtendedTokensDoc.
  assert.throws(() => validateExtendedTokensDoc(baseExtendedTokens({ opacity: { $type: 'color', muted: { $value: 0.5 } } })), /Invalid group \$type/);
  assert.throws(() => validateExtendedTokensDoc(baseExtendedTokens({ thickness: { $type: 'dimension', card: { $value: '8px' } } })), /Invalid group \$type/);
  assert.throws(() => validateExtendedTokensDoc(baseExtendedTokens({ cornerRadius: { $type: 'dimension', sheet: { $value: '8px' } } })), /Invalid group \$type/);
});

test('R11 (2): emits opacity, thickness, cornerRadius, and Go Easing with exact XAML order, pure GTK4 CSS, and faber-tokens parity', () => {
  const root = mkTmp();
  try {
    writeProject(root);
    wf(root, 'contracts/tokens.json', JSON.stringify(baseExtendedTokens({
      opacity: {
        $type: 'number',
        muted: { $value: 0.5 },
        disabled: { $value: 0.38 },
      },
      thickness: {
        $type: 'thickness',
        card: { $value: { top: 4, right: 8, bottom: 12, left: 16 } },
        pill: { $value: '6px 14px' },
      },
      cornerRadius: {
        $type: 'cornerRadius',
        sheet: { $value: { topLeft: 12, topRight: 8, bottomRight: 4, bottomLeft: 0 } },
        badge: { $value: '6px' },
      },
    }), null, 2) + '\n');

    const g = runGen(root);
    assert.equal(g.ok, true, g.errors.join('\n'));

    // WinUI XAML: Thickness is Left,Top,Right,Bottom; CornerRadius is TopLeft,TopRight,BottomRight,BottomLeft.
    const xaml = fs.readFileSync(path.join(root, 'windows/Generated/SpinaTokens.generated.xaml'), 'utf8');
    assert.match(xaml, /<x:Double x:Key="GovappOpacityMuted">0\.5<\/x:Double>/);
    assert.match(xaml, /<Thickness x:Key="GovappThicknessCard">16,4,8,12<\/Thickness>/);
    assert.match(xaml, /<Thickness x:Key="GovappThicknessPill">14,6,14,6<\/Thickness>/);
    assert.match(xaml, /<CornerRadius x:Key="GovappCornerSheet">12,8,4,0<\/CornerRadius>/);
    assert.match(xaml, /<CornerRadius x:Key="GovappCornerBadge">6,6,6,6<\/CornerRadius>/);

    // Swift: named tuples with top/leading/bottom/trailing and topLeft/topRight/bottomRight/bottomLeft.
    const swift = fs.readFileSync(path.join(root, 'apple/Generated/SpinaTokens.generated.swift'), 'utf8');
    assert.match(swift, /public enum Opacity \{\s*public static let disabled: CGFloat = 0\.38\s*public static let muted: CGFloat = 0\.5/);
    assert.match(swift, /public static let card: \(top: CGFloat, leading: CGFloat, bottom: CGFloat, trailing: CGFloat\) = \(4, 16, 12, 8\)/);
    assert.match(swift, /public static let sheet: \(topLeft: CGFloat, topRight: CGFloat, bottomRight: CGFloat, bottomLeft: CGFloat\) = \(12, 8, 4, 0\)/);
    if (HAS_SWIFTC) {
      const sr = spawnSync('swiftc', ['-typecheck', '-warnings-as-errors', path.join(root, 'apple/Generated/SpinaTokens.generated.swift')], { encoding: 'utf8' });
      assert.equal(sr.status, 0, sr.stderr);
    }

    // Kotlin & Harmony emission.
    const kt = fs.readFileSync(path.join(root, 'android/generated/SpinaTokens.generated.kt'), 'utf8');
    assert.match(kt, /const val muted: Float = 0\.5f/);
    assert.match(kt, /ThicknessValue\(4f, 8f, 12f, 16f\)/);
    assert.match(kt, /CornerRadiusValue\(12f, 8f, 4f, 0f\)/);

    const ets = fs.readFileSync(path.join(root, 'harmony/generated/SpinaTokens.generated.ets'), 'utf8');
    assert.match(ets, /export class GovappOpacityTokens/);
    assert.match(ets, /export class GovappThicknessTokens/);
    assert.match(ets, /export class GovappCornerRadiusTokens/);

    // Go scalar tokens include Opacity, Easing, Thickness, CornerRadius.
    const goTxt = fs.readFileSync(path.join(root, 'linux/generated/spina_tokens.go'), 'utf8');
    assert.match(goTxt, /var Opacity = map\[string\]float64\{[\s\S]*"muted": 0\.5,/);
    assert.match(goTxt, /var Easing = map\[string\]string\{[\s\S]*"standard": "cubic-bezier\(0\.2, 0, 0, 1\)",/);
    assert.match(goTxt, /var Thickness = map\[string\]\[4\]float64\{[\s\S]*"card": \{4, 8, 12, 16\},/);
    assert.match(goTxt, /var CornerRadius = map\[string\]\[4\]float64\{[\s\S]*"sheet": \{12, 8, 4, 0\},/);
    if (HAS_GO) {
      wf(root, 'linux/go.mod', 'module example.com/govapp/linux\n\ngo 1.22\n');
      const gr = spawnSync('go', ['build', './generated'], { cwd: path.join(root, 'linux'), env: { ...process.env, GOWORK: 'off' }, encoding: 'utf8' });
      assert.equal(gr.status, 0, gr.stderr);
    }

    // Web CSS emits new custom properties; GTK4 CSS stays strictly @define-color only.
    const webCss = fs.readFileSync(path.join(root, 'web/generated/spina-tokens.generated.css'), 'utf8');
    assert.match(webCss, /--govapp-opacity-muted: 0\.5;/);
    assert.match(webCss, /--govapp-thickness-card: 4px 8px 12px 16px;/);
    assert.match(webCss, /--govapp-corner-radius-sheet: 12px 8px 4px 0px;/);

    const gtkCss = fs.readFileSync(path.join(root, 'linux/generated/spina-tokens.generated.css'), 'utf8');
    assert.match(gtkCss, /@define-color govapp_surface #FFFFFF;/);
    assert.doesNotMatch(gtkCss, /:root\b/);
    assert.doesNotMatch(gtkCss, /--/);

    // faber-tokens export keeps 1:1 XAML key parity including Thickness & CornerRadius.
    const exp = exportFaberTokens(root, { format: 'faber-tokens' });
    assert.equal(exp.ok, true, exp.errors.join('\n'));
    const xamlKeys = [...new Set([...xaml.matchAll(/<(?:Color|SolidColorBrush|x:Double|x:Int32|x:String|Thickness|CornerRadius)\s+x:Key="([^"]+)"/g)].map((m) => m[1]))].sort();
    assert.deepEqual(exp.allowed_token_names.windows, xamlKeys);
    assert.ok(exp.allowed_token_names.windows.includes('GovappThicknessCard'));
    assert.ok(exp.allowed_token_names.windows.includes('GovappCornerSheet'));
    assert.ok(exp.prefixes.windows_groups.includes('GovappOpacity'));
    assert.ok(exp.prefixes.windows_groups.includes('GovappThickness'));
    assert.ok(exp.prefixes.windows_groups.includes('GovappCorner'));
    assert.deepEqual(exp.tokens.thickness.card, { top: 4, right: 8, bottom: 12, left: 16 });
    assert.deepEqual(exp.tokens.cornerRadius.sheet, { topLeft: 12, topRight: 8, bottomRight: 4, bottomLeft: 0 });
    assert.equal(exp.tokens.opacity.muted, 0.5);

    // Optional groups omitted cleanly when absent from tokens.json.
    wf(root, 'contracts/tokens.json', JSON.stringify(baseExtendedTokens(), null, 2) + '\n');
    assert.equal(runGen(root).ok, true);
    assert.doesNotMatch(fs.readFileSync(path.join(root, 'apple/Generated/SpinaTokens.generated.swift'), 'utf8'), /public enum (?:Opacity|Thickness|CornerRadius)/);
    assert.doesNotMatch(fs.readFileSync(path.join(root, 'linux/generated/spina_tokens.go'), 'utf8'), /var (?:Opacity|Thickness|CornerRadius)\b/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('R12 (1): config validates forbid_parallel_token_files and min_token_keys with safe defaults and round-trip', () => {
  const base = {
    schema_version: 1,
    app_name: 'cfgapp',
    archetype: 'inproc',
    platforms: ['windows', 'web', 'linux'],
    contracts: { tokens: 'dtcg-extended', i18n: 'none', schema: 'json-lossless' },
    renderers: { web: { consumption_check: 'enforce' } },
  };
  const def = validateAndExpandConfig(base);
  assert.equal(def.ok, true, def.errors.join('\n'));
  assert.equal(def.config.contracts.forbid_parallel_token_files, false);
  assert.equal(def.config.renderers.web.min_token_keys, undefined);
  assert.doesNotMatch(formatSpinaToml(def.config), /forbid_parallel_token_files|min_token_keys/);

  const zeroMtk = validateAndExpandConfig({ ...base, renderers: { web: { consumption_check: 'enforce', min_token_keys: 0 } } });
  assert.equal(zeroMtk.ok, true);
  assert.equal(zeroMtk.config.renderers.web.min_token_keys, undefined);

  const on = validateAndExpandConfig({
    ...base,
    contracts: { ...base.contracts, forbid_parallel_token_files: true },
    renderers: { web: { consumption_check: 'enforce', min_token_keys: 6 } },
  });
  assert.equal(on.ok, true, on.errors.join('\n'));
  const rt = validateAndExpandConfig(parseToml(formatSpinaToml(on.config)));
  assert.equal(rt.ok, true, rt.errors.join('\n'));
  assert.equal(rt.config.contracts.forbid_parallel_token_files, true);
  assert.equal(rt.config.renderers.web.min_token_keys, 6);

  assert.equal(validateAndExpandConfig({ ...base, contracts: { ...base.contracts, forbid_parallel_token_files: 'true' } }).ok, false);
  assert.equal(validateAndExpandConfig({ ...base, renderers: { web: { consumption_check: 'enforce', min_token_keys: -1 } } }).ok, false);
  assert.equal(validateAndExpandConfig({ ...base, renderers: { web: { consumption_check: 'enforce', min_token_keys: 2.5 } } }).ok, false);
  assert.equal(validateAndExpandConfig({ ...base, renderers: { web: { consumption_check: 'enforce', min_token_keys: '4' } } }).ok, false);
});

test('R12 (2): consumption.mjs counts distinct keys across expanded XAML/CSS/Go groups and enforces min_token_keys', () => {
  const root = mkTmp();
  try {
    writeProject(root, {
      appName: 'ratchet',
      platforms: ['windows', 'web', 'linux'],
      linuxTarget: 'go',
      extraToml: [
        '[renderers.windows]',
        'consumption_check = "enforce"',
        'min_token_keys = 4',
        '',
        '[renderers.web]',
        'consumption_check = "enforce"',
        'min_token_keys = 3',
        '',
        '[renderers.linux]',
        'consumption_check = "enforce"',
        'min_token_keys = 3',
      ].join('\n'),
    });
    wf(root, 'contracts/tokens.json', JSON.stringify(baseExtendedTokens({
      opacity: { $type: 'number', muted: { $value: 0.5 } },
      thickness: { $type: 'thickness', card: { $value: '8px' } },
      cornerRadius: { $type: 'cornerRadius', sheet: { $value: '12px' } },
    }), null, 2) + '\n');
    assert.equal(runGen(root).ok, true);

    // Below threshold despite repeated refs (distinct_keys must not double-count repeats).
    wf(root, 'windows/MainPage.xaml', [
      '<Page>',
      '  <Border Padding="{StaticResource RatchetThicknessCard}" Margin="{StaticResource RatchetThicknessCard}" Opacity="{StaticResource RatchetOpacityMuted}" CornerRadius="{StaticResource RatchetCornerSheet}" />',
      '</Page>',
    ].join('\n'));
    wf(root, 'web/app.css', '.a { opacity: var(--ratchet-opacity-muted); } .b { opacity: var(--ratchet-opacity-muted); padding: var(--ratchet-thickness-card); }\n');
    wf(root, 'linux/main.go', [
      'package main',
      'import (',
      '\t_ "embed"',
      '\tgen "example.com/ratchet/linux/generated"',
      ')',
      '//go:embed generated/spina-tokens.generated.css',
      'var _ string',
      'func main() {',
      '\t_ = gen.Opacity["muted"]',
      '\t_ = gen.Opacity["muted"]',
      '\t_ = gen.Thickness["card"]',
      '}',
      '',
    ].join('\n'));

    const cfg = loadSpinaConfig(root).config;
    const fail = checkConsumption(root, cfg, { mode: 'dev' });
    assert.equal(fail.ok, false);
    const errText = fail.errors.join('\n');
    assert.match(errText, /\[windows\/enforce\]:.*platform token union.*distinct_keys=3, min_token_keys=4/);
    assert.match(errText, /\[web\/enforce\]:.*platform token union.*distinct_keys=2, min_token_keys=3/);
    assert.match(errText, /\[linux\/enforce\]:.*platform token union.*distinct_keys=2, min_token_keys=3/);
    const failWinUnion = fail.checks.find((c) => c.platform === 'windows' && c.artifact === '<platform-union>');
    const failWebUnion = fail.checks.find((c) => c.platform === 'web' && c.artifact === '<platform-union>');
    const failLinuxUnion = fail.checks.find((c) => c.platform === 'linux' && c.artifact === '<platform-union>');
    assert.equal(failWinUnion?.verdict, 'FAIL');
    assert.equal(failWinUnion?.distinct_keys, 3);
    assert.equal(failWinUnion?.min_token_keys, 4);
    assert.equal(failWebUnion?.verdict, 'FAIL');
    assert.equal(failWebUnion?.distinct_keys, 2);
    assert.equal(failWebUnion?.min_token_keys, 3);
    assert.equal(failLinuxUnion?.verdict, 'FAIL');
    assert.equal(failLinuxUnion?.distinct_keys, 2);
    assert.equal(failLinuxUnion?.min_token_keys, 3);

    // Satisfy floors with additional distinct extended tokens (border/easing/cornerRadius/breakpoint).
    wf(root, 'windows/MainPage.xaml', [
      '<Page>',
      '  <Border BorderThickness="{StaticResource RatchetBorderThin}" Padding="{StaticResource RatchetThicknessCard}" Opacity="{StaticResource RatchetOpacityMuted}" CornerRadius="{StaticResource RatchetCornerSheet}" />',
      '</Page>',
    ].join('\n'));
    wf(root, 'web/app.css', '.a { opacity: var(--ratchet-opacity-muted); padding: var(--ratchet-thickness-card); border-radius: var(--ratchet-corner-radius-sheet); }\n');
    wf(root, 'linux/main.go', [
      'package main',
      'import (',
      '\t_ "embed"',
      '\tgen "example.com/ratchet/linux/generated"',
      ')',
      '//go:embed generated/spina-tokens.generated.css',
      'var _ string',
      'func main() {',
      '\t_ = gen.Opacity["muted"]',
      '\t_ = gen.Thickness["card"]',
      '\t_ = gen.CornerRadius["sheet"]',
      '\t_ = gen.Easing["standard"]',
      '}',
      '',
    ].join('\n'));

    const pass = checkConsumption(root, cfg, { mode: 'dev' });
    const winChk = pass.checks.find((c) => c.artifact?.endsWith('SpinaTokens.generated.xaml'));
    const webChk = pass.checks.find((c) => c.platform === 'web' && c.artifact?.endsWith('spina-tokens.generated.css'));
    const goChk = pass.checks.find((c) => c.artifact?.endsWith('spina_tokens.go'));
    assert.equal(winChk?.verdict, 'PASS');
    assert.equal(winChk?.distinct_keys, 4);
    assert.equal(webChk?.verdict, 'PASS');
    assert.equal(webChk?.distinct_keys, 3);
    assert.equal(goChk?.verdict, 'PASS');
    assert.equal(goChk?.distinct_keys, 4);
    assert.equal(pass.checks.find((c) => c.platform === 'windows' && c.artifact === '<platform-union>')?.verdict, 'PASS');
    assert.equal(pass.checks.find((c) => c.platform === 'web' && c.artifact === '<platform-union>')?.verdict, 'PASS');
    assert.equal(pass.checks.find((c) => c.platform === 'linux' && c.artifact === '<platform-union>')?.verdict, 'PASS');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Wave 6A (1): consumption.mjs ratchets min_token_keys on per-platform union across multi-artifact Linux outputs', () => {
  const root = mkTmp();
  try {
    writeProject(root, {
      appName: 'unionapp',
      platforms: ['linux'],
      linuxTarget: 'go',
      extraToml: [
        '[renderers.linux]',
        'consumption_check = "enforce"',
        'min_token_keys = 3',
      ].join('\n'),
    });
    wf(root, 'contracts/schema_v1.json', JSON.stringify({
      schema_version: 1,
      settings: { theme: { type: 'string', owner: 'shell', default: 'system' } },
    }, null, 2) + '\n');
    wf(root, 'contracts/tokens.json', JSON.stringify(baseExtendedTokens({
      opacity: { $type: 'number', muted: { $value: 0.5 } },
      thickness: { $type: 'thickness', card: { $value: '8px' } },
    }), null, 2) + '\n');
    assert.equal(runGen(root).ok, true);

    // CSS uses 1 distinct token key (@unionapp_surface); Go uses 2 distinct token keys (Opacity["muted"], Thickness["card"]).
    // Neither individual artifact meets min_token_keys = 3, but the Linux platform union is 3.
    wf(root, 'linux/style.css', 'window { background: @unionapp_surface; }\n');
    wf(root, 'linux/main.go', [
      'package main',
      'import gen "example.com/unionapp/linux/generated"',
      'func main() {',
      '\t_ = gen.DefaultTheme',
      '\t_ = gen.SpinaKernelABIVersion',
      '\t_ = gen.Opacity["muted"]',
      '\t_ = gen.Thickness["card"]',
      '}',
      '',
    ].join('\n'));

    const cfg3 = loadSpinaConfig(root).config;
    const pass = checkConsumption(root, cfg3, { mode: 'dev' });
    assert.equal(pass.ok, true, pass.errors.join('\n'));
    const cssChk = pass.checks.find((c) => c.artifact === 'linux/generated/spina-tokens.generated.css');
    const goChk = pass.checks.find((c) => c.artifact === 'linux/generated/spina_tokens.go');
    const unionChk = pass.checks.find((c) => c.platform === 'linux' && c.artifact === '<platform-union>');
    assert.equal(cssChk?.distinct_keys, 1);
    assert.equal(cssChk?.verdict, 'PASS');
    assert.equal(goChk?.distinct_keys, 2);
    assert.equal(goChk?.verdict, 'PASS');
    assert.equal(unionChk?.distinct_keys, 3);
    assert.equal(unionChk?.min_token_keys, 3);
    assert.equal(unionChk?.verdict, 'PASS');

    // Raising floor to 4 fails with exact union count message.
    const cfg4 = { ...cfg3, renderers: { linux: { ...cfg3.renderers.linux, min_token_keys: 4 } } };
    const fail = checkConsumption(root, cfg4, { mode: 'dev' });
    assert.equal(fail.ok, false);
    assert.equal(fail.verdict, 'FAIL');
    const failUnion = fail.checks.find((c) => c.platform === 'linux' && c.artifact === '<platform-union>');
    assert.equal(failUnion?.distinct_keys, 3);
    assert.equal(failUnion?.min_token_keys, 4);
    assert.equal(failUnion?.verdict, 'FAIL');
    assert.match(fail.errors.join('\n'), /\[linux\/enforce\]:.*platform token union.*3 distinct token key\(s\).*distinct_keys=3, min_token_keys=4/);

    // Removing CSS reference still fails per-artifact refCount >= 1 even when Go alone hits floor.
    fs.rmSync(path.join(root, 'linux/style.css'));
    wf(root, 'linux/main.go', [
      'package main',
      'import gen "example.com/unionapp/linux/generated"',
      'func main() {',
      '\t_ = gen.DefaultTheme',
      '\t_ = gen.SpinaKernelABIVersion',
      '\t_ = gen.Opacity["muted"]',
      '\t_ = gen.Thickness["card"]',
      '\t_ = gen.SpacePx["sm"]',
      '}',
      '',
    ].join('\n'));
    const refFail = checkConsumption(root, cfg3, { mode: 'dev' });
    assert.equal(refFail.ok, false);
    assert.equal(refFail.checks.find((c) => c.artifact === 'linux/generated/spina-tokens.generated.css')?.verdict, 'FAIL');
    assert.equal(refFail.checks.find((c) => c.platform === 'linux' && c.artifact === '<platform-union>')?.verdict, 'PASS');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Wave 6A (2): ownership.mjs excludes contracts/tokens/contrast-pairs.json from token counts and ownership', () => {
  const root = mkTmp();
  try {
    writeProject(root, {
      appName: 'ownapp',
      platforms: ['web'],
      linuxTarget: null,
      extraToml: [
        '[ownership]',
        'enabled = true',
      ].join('\n'),
    });
    wf(root, 'contracts/tokens.json', JSON.stringify(baseExtendedTokens(), null, 2) + '\n');
    wf(root, 'contracts/tokens/contrast-pairs.json', JSON.stringify({
      schema_version: 1,
      pairs: [
        { id: 'ink_on_surface', fg: 'color.ink', bg: 'color.surface', min_ratio: 4.5 },
      ],
    }, null, 2) + '\n');
    wf(root, 'contracts/capabilities/CORE.json', JSON.stringify({
      schema_version: 1,
      id: 'CORE',
      title: 'Core Shell',
      scope: 'platform_specific',
      applicable_platforms: ['web'],
      files: { web: ['web/index.ts'] },
      token_groups: ['space', 'radius', 'fontSize', 'motion', 'border', 'density', 'zIndex', 'breakpoints', 'color'],
      i18n_prefixes: [],
      routes: [],
    }, null, 2) + '\n');
    wf(root, 'web/index.ts', 'export const ok = true;\n');

    const cfg = loadSpinaConfig(root).config;
    const res = checkOwnership(root, cfg, { mode: 'dev' });
    assert.equal(res.ok, true, res.errors.join('\n'));
    assert.equal(res.verdict, 'PASS');
    assert.equal(res.counts.tokens, 14);
    assert.deepEqual(res.unmapped_tokens, []);
    assert.ok(!res.unmapped_tokens.includes('pairs'));
    assert.ok(!res.unmapped_tokens.includes('schema_version'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('R12 (3): token-sot.mjs forbid_parallel_token_files catches parallel XAML/Go token files, ignores Generated/generated/tests/bin/obj, and defaults off', () => {
  const root = mkTmp();
  try {
    writeProject(root, { appName: 'sotapp', platforms: ['windows', 'linux'], tokensMode: 'dtcg', linuxTarget: 'go' });
    wf(root, 'contracts/tokens.json', JSON.stringify({
      space: { sm: { $type: 'dimension', $value: '8px' } },
      radius: { sm: { $type: 'dimension', $value: '4px' } },
      shadow: { sm: { $type: 'dimension', $value: '2px' } },
      fontSize: { body: { $type: 'dimension', $value: '14px' } },
      motion: { fast: { $type: 'duration', $value: '120ms' } },
      color: { light: { surface: { $type: 'color', $value: '#FFFFFF' } }, dark: { surface: { $type: 'color', $value: '#000000' } } },
    }, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);

    // Parallel hand-written files + files that must be ignored.
    wf(root, 'Resources/FooLayoutTokens.xaml', '<ResourceDictionary xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"><Thickness x:Key="FooPad">8,4,8,4</Thickness></ResourceDictionary>\n');
    wf(root, 'internal/ui/tokens.go', 'package ui\n\nconst SpaceLG = 18\nconst (\n\tWindowMinWidth float64 = 640\n\tRadiusMD = 8\n\tFontSizeBody = 14\n)\n');
    // Should be ignored:
    wf(root, 'windows/Generated/IgnoredTokens.xaml', '<ResourceDictionary xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"><Color x:Key="C">#FFFFFFFF</Color></ResourceDictionary>\n');
    wf(root, 'windows/obj/BuildTokens.xaml', '<ResourceDictionary xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"><x:Double x:Key="D">12</x:Double></ResourceDictionary>\n');
    wf(root, 'windows/bin/OutTokens.xaml', '<ResourceDictionary xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"><CornerRadius x:Key="R">4</CornerRadius></ResourceDictionary>\n');
    wf(root, 'linux/generated/tokens.go', 'package generated\nconst SpaceSM = 8\n');
    wf(root, 'internal/ui/tests/tokens.go', 'package tests\nconst SpaceXS = 4\n');
    wf(root, 'internal/clean/tokens.go', 'package clean\nimport gen "example.com/sotapp/linux/generated"\nvar SpaceSM = gen.SpacePx["sm"]\n// const SpaceCommented = 99\n');

    // Default off: NOT_APPLICABLE / ok=true.
    const cfgOff = loadSpinaConfig(root).config;
    assert.equal(cfgOff.contracts.forbid_parallel_token_files, false);
    const resOff = checkSingleTokenSot(root, cfgOff);
    assert.equal(resOff.ok, true);

    // Enabled: catches ONLY Resources/FooLayoutTokens.xaml and internal/ui/tokens.go.
    fs.writeFileSync(
      path.join(root, 'spina.toml'),
      fs.readFileSync(path.join(root, 'spina.toml'), 'utf8').replace('tokens = "dtcg"', 'tokens = "dtcg"\nforbid_parallel_token_files = true'),
    );
    const cfgOn = loadSpinaConfig(root).config;
    const resOn = checkSingleTokenSot(root, cfgOn);
    assert.equal(resOn.ok, false);
    assert.equal(resOn.verdict, 'FAIL');
    assert.deepEqual(resOn.parallel_token_files.map((x) => x.file).sort(), ['Resources/FooLayoutTokens.xaml', 'internal/ui/tokens.go']);
    const goEntry = resOn.parallel_token_files.find((x) => x.file === 'internal/ui/tokens.go');
    assert.deepEqual(goEntry.constants, ['FontSizeBody', 'RadiusMD', 'SpaceLG', 'WindowMinWidth']);
    assert.match(resOn.errors.join('\n'), /Resources\/FooLayoutTokens\.xaml/);
    assert.match(resOn.errors.join('\n'), /internal\/ui\/tokens\.go/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
