import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ALL_PLATFORMS,
  ALLOWED_MODALITIES,
  DEFAULT_PLATFORM_MODALITY,
  OS_BOUNDARY_ENUM,
  SPINA_VERSION,
  UI_TAXONOMY_CATEGORIES,
} from '../src/kernel/constants.mjs';
import { loadSpinaConfig, validateAndExpandConfig } from '../src/kernel/config.mjs';
import { formatSpinaToml, sha256File } from '../src/kernel/hash.mjs';
import { parseToml } from '../src/kernel/toml.mjs';
import { runGen } from '../src/emitters/gen.mjs';
import { isLockPatchCompatible, isPatchBannerEquivalent } from '../src/kernel/lifecycle.mjs';
import { runCheck } from '../src/invariants/check.mjs';
import { addPlatforms, initProject, removePlatforms } from '../src/emitters/scaffold.mjs';
import { runUpgrade } from '../src/cli/ops.mjs';
import { checkSingleTokenSot } from '../src/invariants/token-sot.mjs';
import {
  isPixelOnlyTuiExempt,
  rejectBannedCommitTrailers,
  validateJournalEventSchema,
  validatePlatformVariance,
} from '../src/invariants/ui-bookkeeping.mjs';

function mkTmp(prefix = 'spina-phase0-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function wf(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function initMinimalGit(root) {
  execFileSync('git', ['init', '-q'], { cwd: root });
  execFileSync('git', ['config', 'user.email', 'test@spina.local'], { cwd: root });
  execFileSync('git', ['config', 'user.name', 'Spina Test'], { cwd: root });
}

function extendedTokensDoc() {
  return {
    $schema: 'https://www.designtokens.org/TR/2025.10/format/',
    space: {
      $type: 'dimension',
      'space-0': { $value: '0px' },
      'space-2': { $value: '0.5rem' },
      'space-4': { $value: '1rem' },
    },
    radius: {
      $type: 'dimension',
      'radius-composer-card': { $value: '14px' },
      'radius-pill': { $value: '9999px' },
    },
    border: {
      $type: 'dimension',
      hairline: { $value: '0.5px' },
      focus: { $value: '1.5px' },
    },
    shadow: {
      $type: 'dimension',
      'elevation-sm': { $value: '2px' },
    },
    shadows: {
      light: {
        card: {
          $value: [
            { x: '0px', y: '1px', blur: '2px', spread: '0px', color: { hex: '#000000', alpha: 0.08 } },
            { x: '0px', y: '4px', blur: '12px', spread: '-2px', color: '#00000014' },
          ],
        },
      },
      dark: {
        card: {
          $value: [
            { x: '0px', y: '1px', blur: '2px', spread: '0px', color: { hex: '#000000', alpha: 0.4 } },
          ],
        },
      },
    },
    fontSize: {
      $type: 'dimension',
      'text-chat': { $value: '0.9375rem' },
    },
    typography: {
      fontFamily: {
        sans: { $value: ['Geist', 'Mochie Sans', 'ui-sans-serif', 'system-ui'] },
        mono: { $value: '"Geist Mono", "Mochie Mono", ui-monospace, monospace' },
      },
      fontSize: {
        'text-sm': { $value: '0.875rem' },
      },
      fontWeight: {
        medium: { $value: 500 },
        semibold: { $value: 600 },
      },
      lineHeight: {
        chat: { $value: 1.65 },
        compact: { $value: '1.125rem' },
      },
      letterSpacing: {
        tight: { $value: '-0.02em' },
        caps: { $value: '0.04em' },
      },
      measure: {
        latin: { $value: '65ch' },
        cjk: { $value: '36ic' },
        viewport: { $value: '37em' },
      },
    },
    motion: {
      fast: { $value: '150ms' },
      easing: {
        standard: { $value: 'cubic-bezier(0.2, 0.0, 0.0, 1.0)' },
      },
    },
    density: {
      compact: { $value: 0.85 },
      balanced: { $value: 1 },
      comfortable: { $value: 1.15 },
    },
    zIndex: {
      popover: { $value: 40 },
      modal: { $value: 100 },
    },
    breakpoints: {
      compact: { $value: '600px' },
      expanded: { $value: '840px' },
      wide: { $value: '1280px' },
    },
    color: {
      light: {
        surface: { $value: '#FAF9F5' },
        overlay: { $value: { hex: '#141413', alpha: 0.5 } },
      },
      dark: {
        surface: { $value: '#181817' },
        overlay: { $value: '#FFFFFF80' },
      },
      highContrast: {
        surface: { $value: '#FFFFFF' },
        overlay: { $value: '#000000' },
      },
    },
  };
}

function baseVarianceEvent(overrides = {}) {
  return {
    schema_version: 1,
    event_id: '20261228T083012Z-01JGX7K9Q2M8N4P6',
    idempotency_key: `sha256:${'a'.repeat(64)}`,
    kind: 'platform_variance',
    created_at: '2026-12-28T08:30:12Z',
    origin_platforms: ['macos'],
    capability_ids: ['UI-CMP-01'],
    taxonomy: ['platform_variance', 'visual_tokens'],
    os_boundary: 'os_chrome_material',
    permanent: false,
    review_by: '2027-01-15',
    summary: 'macOS Liquid Glass window material divergence',
    ...overrides,
  };
}

test('8th platform tui + modality defaults, headless override, and 7-platform backward compatibility', () => {
  assert.equal(ALL_PLATFORMS.length, 8);
  assert.ok(ALL_PLATFORMS.includes('tui'));
  assert.deepEqual([...ALLOWED_MODALITIES], ['gui', 'web', 'tui', 'headless']);
  assert.equal(DEFAULT_PLATFORM_MODALITY.tui, 'tui');
  assert.equal(DEFAULT_PLATFORM_MODALITY.web, 'web');
  assert.equal(DEFAULT_PLATFORM_MODALITY.macos, 'gui');

  // Existing 7-platform config without [modality] still validates cleanly with defaults.
  const legacy = validateAndExpandConfig({
    schema_version: 1,
    app_name: 'legacy',
    archetype: 'inproc',
    platforms: ['macos', 'ios', 'android', 'harmony', 'windows', 'linux', 'web'],
    core: { bridge: 'cabi-bytes' },
    contracts: { tokens: 'dtcg', i18n: 'json', schema: 'json-lossless' },
  });
  assert.equal(legacy.ok, true, legacy.errors.join('\n'));
  assert.equal(legacy.config.modality.macos, 'gui');
  assert.equal(legacy.config.modality.web, 'web');
  assert.equal(legacy.config.modality.tui, undefined);
  assert.doesNotMatch(formatSpinaToml(legacy.config), /\[modality\]/);

  // Overriding platform modality to "headless" is allowed; cross-modality (macos -> tui) is rejected.
  const headlessOk = validateAndExpandConfig({
    schema_version: 1,
    app_name: 'svc',
    archetype: 'inproc',
    platforms: ['macos', 'linux', 'tui'],
    modality: { linux: 'headless', tui: 'tui' },
    contracts: { tokens: 'dtcg', i18n: 'none', schema: 'json-lossless' },
  });
  assert.equal(headlessOk.ok, true, headlessOk.errors.join('\n'));
  assert.equal(headlessOk.config.modality.linux, 'headless');
  assert.equal(headlessOk.config.modality.tui, 'tui');

  const badMod = validateAndExpandConfig({
    schema_version: 1,
    app_name: 'badmod',
    archetype: 'inproc',
    platforms: ['macos', 'tui'],
    modality: { macos: 'tui' },
  });
  assert.equal(badMod.ok, false);
  assert.match(badMod.errors.join('\n'), /only use default "gui" or "headless"/);

  const root = mkTmp();
  try {
    const init = initProject(root, { name: 'tuiapp', platforms: ['macos', 'web'] });
    assert.equal(init.ok, true, init.errors?.join('\n'));
    const added = addPlatforms(root, ['tui']);
    assert.equal(added.ok, true, added.errors?.join('\n'));
    assert.ok(fs.existsSync(path.join(root, 'tui/generated/spina_tokens.go')));
    const chk = runCheck(root, { mode: 'dev', toolchains: { macos: true, web: true, tui: true } });
    assert.equal(chk.invariants.INV_SPINA_CLEAN_GEN.ok, true, chk.invariants.INV_SPINA_CLEAN_GEN.errors.join('\n'));
    assert.equal(chk.invariants.INV_SINGLE_TOKEN_SOT.verdict, 'NOT_APPLICABLE');
    assert.ok(chk.cell_matrix.cells.filter((c) => c.axis === 'cabi_x_platform' && c.col === 'tui').every((c) => c.status === 'NOT_APPLICABLE'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }

  // TUI-only scaffold must pass INV_RT_AND_WIRING_ISOLATION and all dev invariants.
  const tuiOnly = mkTmp();
  try {
    const initOnly = initProject(tuiOnly, { name: 'tuionly', platforms: ['tui'] });
    assert.equal(initOnly.ok, true, initOnly.errors?.join('\n'));
    const chkOnly = runCheck(tuiOnly, { mode: 'dev', toolchains: { tui: true } });
    assert.equal(chkOnly.invariants.INV_RT_AND_WIRING_ISOLATION.ok, true, chkOnly.invariants.INV_RT_AND_WIRING_ISOLATION.errors.join('\n'));
    assert.equal(chkOnly.invariants.INV_SPINA_CLEAN_GEN.ok, true, chkOnly.invariants.INV_SPINA_CLEAN_GEN.errors.join('\n'));
    assert.equal(chkOnly.cell_matrix.counts.fail, 0, JSON.stringify(chkOnly.errors));
  } finally {
    fs.rmSync(tuiOnly, { recursive: true, force: true });
  }
});

test('opt-in spina.toml UI/UX bookkeeping sections parse, validate, and round-trip cleanly', () => {
  const toml = [
    'schema_version = 1',
    `spina_version = "${SPINA_VERSION}"`,
    'app_name = "bookkeep"',
    'archetype = "inproc"',
    'platforms = ["macos", "web", "tui"]',
    '',
    '[modality]',
    'macos = "gui"',
    'web = "web"',
    'tui = "tui"',
    '',
    '[contracts]',
    'tokens = "dtcg-extended"',
    'i18n = "json"',
    'schema = "json-lossless"',
    '',
    '[ownership]',
    'enabled = true',
    'surface_roots = ["apple/Sources", "web/src"]',
    'shared_ui_roots = ["packages/ui/src"]',
    'fanout_cap = 5',
    '',
    '[journal]',
    'enabled = true',
    'strict = true',
    '',
    '[ui_spec]',
    'dir = "contracts/ui-spec"',
    '',
    '[ui_spec.compilers.chrome]',
    'entry = "native/tokens/compile.mjs"',
    'inputs = ["contracts/ui-spec/chrome.json"]',
    'outputs = ["native/tokens/out"]',
    '',
    '[sla]',
    'p0_days = 7',
    'p0_warn_days = 3',
    'p0_max_open = 10',
    'p1_days = 14',
    'p1_warn_days = 7',
    'p1_max_open = 25',
    'p2_days = 30',
    'p2_warn_days = 14',
    'p2_max_open = 50',
    '',
    '[governance]',
    'max_permanent_variances = 5',
    '',
  ].join('\n');

  const parsed = parseToml(toml);
  const res = validateAndExpandConfig(parsed);
  assert.equal(res.ok, true, res.errors.join('\n'));
  const serialized = formatSpinaToml(res.config);
  const reparsed = validateAndExpandConfig(parseToml(serialized));
  assert.equal(reparsed.ok, true, reparsed.errors.join('\n'));
  assert.equal(reparsed.config.ui_spec.compilers.chrome.entry, 'native/tokens/compile.mjs');
  assert.equal(reparsed.config.governance.max_permanent_variances, 5);

  // [ui_spec] may appear AFTER [ui_spec.compilers.<id>] too.
  const reverseOrder = parseToml([
    'schema_version = 1',
    'app_name = "rev"',
    'platforms = ["web"]',
    '[ui_spec.compilers.chrome]',
    'entry = "scripts/compile.mjs"',
    '[ui_spec]',
    'dir = "contracts/ui-spec"',
  ].join('\n'));
  assert.equal(validateAndExpandConfig(reverseOrder).ok, true);

  // Reject colliding scalar/table, invalid compiler id, traversal, and warn > hard days.
  assert.throws(() => parseToml('[ui_spec]\ncompilers = "bad"\n[ui_spec.compilers.a]\nentry = "x.mjs"\n'), /Duplicate or colliding/);
  assert.equal(validateAndExpandConfig({ app_name: 'x', platforms: ['web'], ui_spec: { compilers: { chrome: { entry: '../evil.mjs' } } } }).ok, false);
  assert.equal(validateAndExpandConfig({ app_name: 'x', platforms: ['web'], sla: { p0_days: 5, p0_warn_days: 9 } }).ok, false);
  assert.equal(validateAndExpandConfig({ app_name: 'x', platforms: ['web'], journal: { dir: 'contracts/journal' } }).ok, false);

  // P0 #1 regression: addPlatforms, removePlatforms, and runUpgrade(--pin) must preserve all 6 opt-in sections.
  const root = mkTmp();
  try {
    wf(root, 'spina.toml', toml);
    wf(root, 'contracts/schema_v1.json', JSON.stringify({ schema_version: 1, settings: {} }, null, 2) + '\n');
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedTokensDoc(), null, 2) + '\n');
    wf(root, 'contracts/i18n/en.json', JSON.stringify({ 'app.title': 'Bookkeep' }, null, 2) + '\n');
    wf(root, 'contracts/ui-spec/chrome.json', JSON.stringify({ schema: 'chrome.v1', titlebarHeight: 38 }, null, 2) + '\n');
    wf(root, 'native/tokens/compile.mjs', '// compiler\n');
    wf(root, 'native/tokens/out/chrome.json', JSON.stringify({ schema: 'chrome-out.v1', titlebarHeight: 38 }, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);

    assert.equal(addPlatforms(root, ['linux']).ok, true);
    let afterAdd = fs.readFileSync(path.join(root, 'spina.toml'), 'utf8');
    for (const sec of ['[modality]', '[ownership]', '[journal]', '[ui_spec]', '[ui_spec.compilers.chrome]', '[sla]', '[governance]']) {
      assert.ok(afterAdd.includes(sec), `addPlatforms dropped ${sec}`);
    }

    assert.equal(removePlatforms(root, ['linux']).ok, true);
    let afterRem = fs.readFileSync(path.join(root, 'spina.toml'), 'utf8');
    for (const sec of ['[modality]', '[ownership]', '[journal]', '[ui_spec]', '[ui_spec.compilers.chrome]', '[sla]', '[governance]']) {
      assert.ok(afterRem.includes(sec), `removePlatforms dropped ${sec}`);
    }

    assert.equal(runUpgrade(root, { pin: true }).ok, true);
    let afterUpg = fs.readFileSync(path.join(root, 'spina.toml'), 'utf8');
    for (const sec of ['[modality]', '[ownership]', '[journal]', '[ui_spec]', '[ui_spec.compilers.chrome]', '[sla]', '[governance]']) {
      assert.ok(afterUpg.includes(sec), `runUpgrade dropped ${sec}`);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('UI/UX bookkeeping schema enforces 5 categories, closed 6-value os_boundary enum, and rejects fake waivers', () => {
  assert.equal(UI_TAXONOMY_CATEGORIES.length, 5);
  assert.equal(OS_BOUNDARY_ENUM.length, 6);

  const cfg = validateAndExpandConfig({
    app_name: 'mochie',
    platforms: ['macos', 'linux', 'tui'],
    governance: { max_permanent_variances: 1 },
  }).config;
  const opts = { today: '2026-12-28', originOwners: ['macos-owner'], existingPermanentCount: 0 };

  // Valid temporary variance passes.
  assert.equal(validateJournalEventSchema(baseVarianceEvent(), cfg, opts).ok, true);

  // Valid permanent variance with independent approver passes; self-approval & budget overrun fail.
  assert.equal(validateJournalEventSchema(baseVarianceEvent({ permanent: true, review_by: undefined, approver: 'octavian-cto' }), cfg, opts).ok, true);
  assert.equal(validatePlatformVariance(baseVarianceEvent({ permanent: true, review_by: undefined, approver: 'macos-owner' }), cfg, opts).ok, false);
  assert.equal(validatePlatformVariance(baseVarianceEvent({ permanent: true, review_by: undefined, approver: 'octavian-cto' }), cfg, { ...opts, existingPermanentCount: 1 }).ok, false);

  // Reject missing/invalid os_boundary.
  assert.equal(validatePlatformVariance(baseVarianceEvent({ os_boundary: 'os_hig_only' }), cfg, opts).ok, false);
  assert.equal(validatePlatformVariance(baseVarianceEvent({ os_boundary: undefined }), cfg, opts).ok, false);

  // Reject cross-platform add/remove ("Linux GTK4 removes manual New Topic UI controls").
  const addRem = validatePlatformVariance(baseVarianceEvent({ origin_platforms: ['linux'], os_boundary: 'os_windowing_tray' }), cfg, {
    ...opts,
    diff: { deleted_exports: 1 },
  });
  assert.equal(addRem.ok, false);
  assert.ok(addRem.errors.some((e) => e.code === 'ERR_VARIANCE_ADD_REMOVE'));

  // Reject edits to shared contract files (`tokens`, `i18n`, `adaptive`, `ui-spec`).
  for (const rel of ['contracts/tokens.json', 'contracts/i18n/en.json', 'contracts/adaptive.json', 'contracts/ui-spec/chrome.json']) {
    const r = validatePlatformVariance(baseVarianceEvent(), cfg, { ...opts, diff: { changed_files: [rel] } });
    assert.equal(r.ok, false, rel);
    assert.ok(r.errors.some((e) => e.code === 'ERR_VARIANCE_CONTRACT_EDIT'));
  }

  // Reject os_chrome_material on cross_platform flow/copy changes.
  const chromeBad = validatePlatformVariance(
    baseVarianceEvent({ taxonomy: ['platform_variance', 'flow_interaction'] }),
    cfg,
    { ...opts, capabilityScope: 'cross_platform' },
  );
  assert.equal(chromeBad.ok, false);
  assert.ok(chromeBad.errors.some((e) => e.code === 'ERR_VARIANCE_CHROME_CROSS_PLATFORM'));

  // Reject modality_tui_no_pixel on non-tui platform or non-pixel taxonomy / token group.
  assert.equal(validatePlatformVariance(baseVarianceEvent({ origin_platforms: ['macos'], os_boundary: 'modality_tui_no_pixel' }), cfg, opts).ok, false);
  assert.equal(validatePlatformVariance(baseVarianceEvent({ origin_platforms: ['tui'], os_boundary: 'modality_tui_no_pixel', taxonomy: ['platform_variance', 'copy_a11y_input'] }), cfg, opts).ok, false);
  assert.equal(validatePlatformVariance(baseVarianceEvent({ origin_platforms: ['tui'], os_boundary: 'modality_tui_no_pixel', changed_token_groups: ['spacing'] }), cfg, opts).ok, false);
  assert.equal(validatePlatformVariance(baseVarianceEvent({ origin_platforms: ['tui'], os_boundary: 'modality_tui_no_pixel', changed_token_groups: ['shadow', 'radius'] }), cfg, opts).ok, true);

  // Reject missing, past, invalid, or > 90d review_by.
  assert.equal(validatePlatformVariance(baseVarianceEvent({ review_by: undefined }), cfg, opts).ok, false);
  assert.equal(validatePlatformVariance(baseVarianceEvent({ review_by: '2026-12-27' }), cfg, opts).ok, false);
  assert.equal(validatePlatformVariance(baseVarianceEvent({ review_by: '2027-04-15' }), cfg, opts).ok, false);
  assert.equal(validatePlatformVariance(baseVarianceEvent({ review_by: '2027-02-30' }), cfg, opts).ok, false);

  // Auto-exemption helper for tui pixel-only groups.
  assert.equal(isPixelOnlyTuiExempt('tui', 'tui', 'shadow').exempt, true);
  assert.equal(isPixelOnlyTuiExempt('tui', 'tui', 'spacing').exempt, false);
  assert.equal(isPixelOnlyTuiExempt('macos', 'gui', 'shadow').exempt, false);

  // refactor_verified requires at least one sha256 output digest.
  const badRefactor = validateJournalEventSchema({
    schema_version: 1,
    event_id: '20261228T090000Z-01JGX7K9Q2M8N4P7',
    idempotency_key: `sha256:${'b'.repeat(64)}`,
    kind: 'refactor_verified',
    created_at: '2026-12-28T09:00:00Z',
    origin_platforms: ['web'],
    capability_ids: ['UI-CMP-01'],
    summary: 'Pure refactor with no proof hash',
    evidence_refs: {},
  }, cfg, opts);
  assert.equal(badRefactor.ok, false);
  assert.ok(badRefactor.errors.some((e) => e.code === 'ERR_REFACTOR_MISSING_PROOF'));

  // Banned free-form commit trailers detected cleanly.
  const badTrailers = rejectBannedCommitTrailers([
    'fix: update card\n\nos_hig_only: Linux GTK4 desktop removes manual New Topic UI controls',
    'chore: bump\nParity-Scope: macos',
    'chore: x\nSpina-Scope: web',
  ]);
  assert.equal(badTrailers.ok, false);
  assert.equal(badTrailers.violations.length, 3);
  assert.equal(rejectBannedCommitTrailers(['fix: normal commit message']).ok, true);
});

test('dtcg-extended compiles typography (CJK order), extended units, alpha colors, multi-theme, shadows, easing, density, zIndex, breakpoints, and tui Go output', () => {
  const root = mkTmp();
  try {
    wf(root, 'spina.toml', [
      'schema_version = 1',
      'app_name = "mochie"',
      'archetype = "inproc"',
      'platforms = ["macos", "ios", "android", "harmony", "windows", "linux", "web", "tui"]',
      '',
      '[core]',
      'bridge = "cabi-bytes"',
      '',
      '[contracts]',
      'tokens = "dtcg-extended"',
      'i18n = "none"',
      'schema = "json-lossless"',
      '',
    ].join('\n'));
    wf(root, 'contracts/schema_v1.json', JSON.stringify({ schema_version: 1, settings: { a: { owner: 'core', type: 'bool', default: true } } }, null, 2) + '\n');
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedTokensDoc(), null, 2) + '\n');
    wf(root, 'contracts/tokens/themes/washi.json', JSON.stringify({
      color: {
        surface: { $value: '#F4EFE6' },
        overlay: { $value: { hex: '#1F1E1C', alpha: 0.45 } },
      },
    }, null, 2) + '\n');

    // Real Mochie font-sans with var(--font-cjk-sans, "Mochie Sans") must stay intact (no split inside parens).
    const docWithVarFont = extendedTokensDoc();
    docWithVarFont.typography.fontFamily.mochieSans = {
      $value: '"Geist", var(--font-cjk-sans, "Mochie Sans"), ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
    };
    wf(root, 'contracts/tokens.json', JSON.stringify(docWithVarFont, null, 2) + '\n');

    const gen = runGen(root);
    assert.equal(gen.ok, true, gen.errors.join('\n'));
    const swift = fs.readFileSync(path.join(root, 'apple/Generated/SpinaTokens.generated.swift'), 'utf8');
    const kotlin = fs.readFileSync(path.join(root, 'android/generated/SpinaTokens.generated.kt'), 'utf8');
    const ets = fs.readFileSync(path.join(root, 'harmony/generated/SpinaTokens.generated.ets'), 'utf8');
    const harmonyBase = fs.readFileSync(path.join(root, 'harmony/entry/src/main/resources/base/element/color.json'), 'utf8');
    const xaml = fs.readFileSync(path.join(root, 'windows/Generated/SpinaTokens.generated.xaml'), 'utf8');
    const webCss = fs.readFileSync(path.join(root, 'web/generated/spina-tokens.generated.css'), 'utf8');
    const tuiGo = fs.readFileSync(path.join(root, 'tui/generated/spina_tokens.go'), 'utf8');

    // Synthetic single-SoT fixture check: radius-composer-card (14) matches across every GUI/web output.
    // (Actual mochie-clients 14px vs 22px reconciliation is tracked separately in the mochie-clients repo.)
    assert.match(swift, /radius_composer_card: CGFloat = 14/);
    assert.match(kotlin, /radius_composer_card: Float = 14f/);
    assert.match(ets, /radius_composer_card: number = 14;/);
    assert.match(xaml, /MochieRadiusRadiusComposerCard">14</);
    assert.match(webCss, /--mochie-radius-radius-composer-card: 14px;/);

    // P1 #7 (R2): HarmonyOS emits high-contrast + named theme in resources/*/element/color.json (0 raw hex in ArkTS);
    // Windows XAML emits ThemeWashi dictionary with #FFF4EFE6.
    const harmonyHc = fs.readFileSync(path.join(root, 'harmony/entry/src/main/resources/high-contrast/element/color.json'), 'utf8');
    const harmonyWashi = fs.readFileSync(path.join(root, 'harmony/entry/src/main/resources/theme-washi/element/color.json'), 'utf8');
    assert.match(harmonyHc, /#FFFFFF/);
    assert.match(harmonyWashi, /#F4EFE6/);
    assert.doesNotMatch(ets, /['"]#[0-9A-Fa-f]{6,8}['"]/);
    assert.match(xaml, /<ResourceDictionary x:Key="ThemeWashi">[\s\S]*#FFF4EFE6/);

    // P1 #8 (R2): Numeric length tokens default to px in CSS (space.md: 16 -> 16px) while lineHeight stays unitless (1.65).
    const numLenDoc = extendedTokensDoc();
    numLenDoc.space.md = { $value: 16 };
    wf(root, 'contracts/tokens.json', JSON.stringify(numLenDoc, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);
    const cssNumLen = fs.readFileSync(path.join(root, 'web/generated/spina-tokens.generated.css'), 'utf8');
    assert.match(cssNumLen, /--mochie-space-md: 16px;/);
    assert.match(cssNumLen, /--mochie-leading-chat: 1\.65;/);
    wf(root, 'contracts/tokens.json', JSON.stringify(docWithVarFont, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);

    // P1 #7: typography.fontSize & layered shadowsLight/shadowsDark emitted on ALL 4 native platforms.
    assert.match(swift, /TypographyFontSize[\s\S]*text_sm: CGFloat = 14/);
    assert.match(kotlin, /TypographyFontSize[\s\S]*text_sm: Float = 14f/);
    assert.match(ets, /type_text_sm: number = 14;/);
    assert.match(xaml, /MochieTypographyFontSizeTextSm">14</);
    assert.match(swift, /ShadowsLight[\s\S]*card:.*0x14000000/);
    assert.match(swift, /ShadowsDark[\s\S]*card:/);
    assert.match(kotlin, /ShadowsLight[\s\S]*ShadowLayer\(0f, 1f, 2f, 0f, 0x14000000L\)/);
    assert.match(ets, /light_card: MochieShadowLayer\[\] = \[\{ x: 0, y: 1, blur: 2, spread: 0, colorArgb: 0x14000000 \}/);
    assert.match(xaml, /MochieShadowsLightCard">0px 1px 2px 0px rgba\(0, 0, 0, 0\.08\)/);

    // P1 #8: Exact CJK fallback order AND var(--font-cjk-sans, "Mochie Sans") preserved in CSS while unwrapped cleanly for native targets.
    assert.match(swift, /\["Geist", "Mochie Sans", "ui-sans-serif", "system-ui"\]/);
    assert.match(swift, /mochieSans: \[String\] = \["Geist", "Mochie Sans", "ui-sans-serif", "system-ui", "-apple-system", "BlinkMacSystemFont", "Segoe UI", "sans-serif"\]/);
    assert.doesNotMatch(swift, /var\(--font-cjk-sans/);
    assert.match(kotlin, /mochieSans: List<String> = listOf\("Geist", "Mochie Sans", "ui-sans-serif"/);
    assert.doesNotMatch(kotlin, /var\(--font-cjk-sans/);
    assert.match(ets, /family_mochieSans: string\[\] = \["Geist", "Mochie Sans", "ui-sans-serif"/);
    assert.doesNotMatch(ets, /var\(--font-cjk-sans/);
    assert.match(xaml, /MochieFontFamilyMochieSans">Geist, Mochie Sans, ui-sans-serif/);
    assert.match(webCss, /"Mochie Sans", ui-sans-serif, system-ui/);
    assert.match(webCss, /--mochie-font-mochie-sans: Geist, var\(--font-cjk-sans, "Mochie Sans"\), ui-sans-serif/);

    // Nested var(--outer, var(--inner, "Mochie Sans")) unwraps recursively to "Mochie Sans".
    const nestedVarDoc = extendedTokensDoc();
    nestedVarDoc.typography.fontFamily.nested = { $value: '"Geist", var(--outer, var(--inner, "Mochie Sans")), sans-serif' };
    wf(root, 'contracts/tokens.json', JSON.stringify(nestedVarDoc, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);
    const swiftNested = fs.readFileSync(path.join(root, 'apple/Generated/SpinaTokens.generated.swift'), 'utf8');
    assert.match(swiftNested, /nested: \[String\] = \["Geist", "Mochie Sans", "sans-serif"\]/);

    // Negative: var(--font-cjk-sans) without fallback MUST fail closed.
    const noFallbackDoc = extendedTokensDoc();
    noFallbackDoc.typography.fontFamily.broken = { $value: '"Geist", var(--font-cjk-sans), sans-serif' };
    wf(root, 'contracts/tokens.json', JSON.stringify(noFallbackDoc, null, 2) + '\n');
    const noFbRes = runGen(root);
    assert.equal(noFbRes.ok, false);
    assert.match(noFbRes.errors.join('\n'), /requires a fallback family/i);

    // Restore valid extended doc for remaining checks.
    wf(root, 'contracts/tokens.json', JSON.stringify(docWithVarFont, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);

    // Extended units, negative tracking, alpha colors, named theme, highContrast, multi-layer shadows, easing, density, zIndex, breakpoints.
    assert.match(webCss, /--mochie-measure-latin: 65ch;/);
    assert.match(webCss, /--mochie-measure-cjk: 36ic;/);
    assert.match(webCss, /--mochie-tracking-tight: -0\.02em;/);
    assert.match(webCss, /--mochie-easing-standard: cubic-bezier\(0\.2, 0, 0, 1\);/);
    assert.match(webCss, /data-theme="washi"/);
    assert.match(webCss, /data-contrast="high"/);
    assert.match(webCss, /rgba\(20, 20, 19, 0\.5\)/);
    assert.match(webCss, /--mochie-shadows-card: 0px 1px 2px 0px rgba\(0, 0, 0, 0\.08\)/);
    assert.match(harmonyBase, /#80141413/);
    assert.match(swift, /ThemeWashiColorARGB/);

    // TUI excludes pixel-only groups (radius, shadow, shadows, easing) and preserves color alpha (#AARRGGBB).
    assert.match(tuiGo, /LightColors/);
    assert.match(tuiGo, /"overlay": "#80141413"/);
    assert.match(tuiGo, /"overlay": "#80FFFFFF"/);
    assert.match(tuiGo, /ThemeWashiColors/);
    assert.match(tuiGo, /FontWeight/);
    assert.match(tuiGo, /Density/);
    assert.doesNotMatch(tuiGo, /radius-composer-card/i);
    assert.doesNotMatch(tuiGo, /cubic-bezier/i);

    // Named web theme selector appears BEFORE high-contrast selector (which also matches [data-theme][data-contrast="high"]).
    assert.ok(webCss.indexOf('data-theme="washi"') < webCss.indexOf(':root[data-theme][data-contrast="high"]'));

    // WinUI high-contrast kebab-case foreground token resolves to SystemColorWindowTextColor (not WindowColor).
    const hcKebabDoc = extendedTokensDoc();
    delete hcKebabDoc.color.highContrast;
    hcKebabDoc.color.light['on-surface'] = { $value: '#111111' };
    hcKebabDoc.color.dark['on-surface'] = { $value: '#EEEEEE' };
    wf(root, 'contracts/tokens.json', JSON.stringify(hcKebabDoc, null, 2) + '\n');
    wf(root, 'contracts/tokens/themes/washi.json', JSON.stringify({
      color: {
        surface: { $value: '#F4EFE6' },
        overlay: { $value: { hex: '#1F1E1C', alpha: 0.45 } },
        'on-surface': { $value: '#222222' },
      },
    }, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);
    const xamlHc = fs.readFileSync(path.join(root, 'windows/Generated/SpinaTokens.generated.xaml'), 'utf8');
    assert.match(xamlHc, /MochieColorOnSurface">\{ThemeResource SystemColorWindowTextColor\}/);

    // Incompatible DTCG alias (duration referenced from untyped radius group) MUST fail loudly.
    const badAliasDoc = extendedTokensDoc();
    delete badAliasDoc.radius.$type;
    badAliasDoc.motion.fast.$type = 'duration';
    badAliasDoc.radius['radius-composer-card'] = { $value: '{motion.fast}' };
    wf(root, 'contracts/tokens.json', JSON.stringify(badAliasDoc, null, 2) + '\n');
    wf(root, 'contracts/tokens/themes/washi.json', JSON.stringify({
      color: { surface: { $value: '#F4EFE6' }, overlay: { $value: { hex: '#1F1E1C', alpha: 0.45 } } },
    }, null, 2) + '\n');
    const badAliasRes = runGen(root);
    assert.equal(badAliasRes.ok, false);
    assert.match(badAliasRes.errors.join('\n'), /incompatible with group "radius"/i);

    // Restore docWithVarFont for remaining clean checks.
    wf(root, 'contracts/tokens.json', JSON.stringify(docWithVarFont, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);

    const chk = runCheck(root, {
      mode: 'dev',
      toolchains: { macos: true, ios: true, android: true, harmony: true, windows: true, linux: true, web: true, tui: true },
    });
    assert.equal(chk.invariants.INV_SPINA_CLEAN_GEN.ok, true, chk.invariants.INV_SPINA_CLEAN_GEN.errors.join('\n'));
    assert.equal(chk.invariants.INV_SINGLE_TOKEN_SOT.ok, true, chk.invariants.INV_SINGLE_TOKEN_SOT.errors.join('\n'));
    assert.equal(chk.invariants.INV_SINGLE_TOKEN_SOT.verdict, 'PASS');

    // Negative: same-file kebab vs camel collision fails loudly.
    const dupDoc = extendedTokensDoc();
    dupDoc.radius.radiusComposerCard = { $value: '22px' };
    wf(root, 'contracts/tokens.json', JSON.stringify(dupDoc, null, 2) + '\n');
    const badGen = runGen(root);
    assert.equal(badGen.ok, false);
    assert.match(badGen.errors.join('\n'), /collision/i);

    // Negative: invalid cubic-bezier x1 > 1 fails loudly.
    const badEase = extendedTokensDoc();
    badEase.motion.easing.standard.$value = 'cubic-bezier(1.5, 0, 0, 1)';
    wf(root, 'contracts/tokens.json', JSON.stringify(badEase, null, 2) + '\n');
    assert.equal(runGen(root).ok, false);

    // Negative: Tier-2 OS chrome token inside extended shadows fails loudly.
    const tier2 = extendedTokensDoc();
    tier2.shadows.light.liquidGlassCard = tier2.shadows.light.card;
    tier2.shadows.dark.liquidGlassCard = tier2.shadows.dark.card;
    wf(root, 'contracts/tokens.json', JSON.stringify(tier2, null, 2) + '\n');
    assert.match(runGen(root).errors.join('\n'), /Tier-2 OS chrome/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('INV_SINGLE_TOKEN_SOT rejects duplicate token keys across files and undeclared generator forks, while honoring [ui_spec.compilers.*]', () => {
  const root = mkTmp();
  try {
    initMinimalGit(root);
    wf(root, 'spina.toml', [
      'schema_version = 1',
      'app_name = "sotapp"',
      'archetype = "inproc"',
      'platforms = ["web"]',
      '',
      '[contracts]',
      'tokens = "dtcg-extended"',
      'i18n = "none"',
      'schema = "json-lossless"',
      '',
      '[ui_spec]',
      'dir = "contracts/ui-spec"',
      '',
      '[ui_spec.compilers.chrome]',
      'entry = "native/tokens/compile.mjs"',
      'outputs = ["native/tokens/out"]',
      '',
    ].join('\n'));
    wf(root, 'contracts/schema_v1.json', JSON.stringify({ schema_version: 1, settings: {} }, null, 2) + '\n');
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedTokensDoc(), null, 2) + '\n');
    wf(root, 'contracts/ui-spec/chrome.json', JSON.stringify({ schema: 'chrome.v1', titlebarHeight: 38 }, null, 2) + '\n');
    wf(root, 'native/tokens/compile.mjs', '// declared compiler\n');
    wf(root, 'native/tokens/out/chrome-layout.json', JSON.stringify({ schema: 'chrome-out.v1', titlebarHeight: 38 }, null, 2) + '\n');

    assert.equal(runGen(root).ok, true);
    const clean = runCheck(root, { mode: 'dev', toolchains: { web: true } });
    assert.equal(clean.invariants.INV_SINGLE_TOKEN_SOT.ok, true, clean.invariants.INV_SINGLE_TOKEN_SOT.errors.join('\n'));
    assert.equal(clean.invariants.INV_SPINA_CLEAN_GEN.ok, true, clean.invariants.INV_SPINA_CLEAN_GEN.errors.join('\n'));

    // P0 #2 regression: tampering with a locked compiler output MUST fail BOTH INV_SPINA_CLEAN_GEN and INV_SINGLE_TOKEN_SOT.
    const lockedOut = path.join(root, 'native/tokens/out/chrome-layout.json');
    const origOut = fs.readFileSync(lockedOut, 'utf8');
    fs.writeFileSync(lockedOut, JSON.stringify({ schema: 'chrome-out.v1', titlebarHeight: 99, radii: { 'radius-composer-card': '22px' } }, null, 2) + '\n');
    const tampered = runCheck(root, { mode: 'dev', toolchains: { web: true } });
    assert.equal(tampered.invariants.INV_SPINA_CLEAN_GEN.ok, false);
    assert.equal(tampered.invariants.INV_SINGLE_TOKEN_SOT.ok, false);
    assert.match(tampered.invariants.INV_SINGLE_TOKEN_SOT.errors.join('\n'), /drifted from spina\.lock|radiuscomposercard/);
    fs.writeFileSync(lockedOut, origOut);

    // P1 #5 regression: changed-only mode MUST schedule INV_SINGLE_TOKEN_SOT on contracts/tokens.json,
    // contracts/ui-spec/tokens.json, native/tokens/scales.json, and scripts/gen-ui-spec.mjs.
    execFileSync('git', ['add', '-A'], { cwd: root });
    execFileSync('git', ['commit', '-qm', 'baseline'], { cwd: root });

    // Edit confined strictly to contracts/tokens.json alone.
    const tokFile = path.join(root, 'contracts/tokens.json');
    const origTokText = fs.readFileSync(tokFile, 'utf8');
    const editedTok = JSON.parse(origTokText);
    editedTok.space['space-6'] = { $value: '1.5rem' };
    fs.writeFileSync(tokFile, JSON.stringify(editedTok, null, 2) + '\n');
    const changedTokOnly = runCheck(root, { mode: 'dev', changedOnly: true, base: 'HEAD', toolchains: { web: true } });
    assert.notEqual(changedTokOnly.invariants.INV_SINGLE_TOKEN_SOT.verdict, 'NOT_APPLICABLE');
    assert.equal(changedTokOnly.invariants.INV_SINGLE_TOKEN_SOT.verdict, 'PASS');
    fs.writeFileSync(tokFile, origTokText);

    // Edit confined strictly to contracts/ui-spec/tokens.json alone introducing conflict.
    wf(root, 'contracts/ui-spec/tokens.json', JSON.stringify({
      schema: 'ui-tokens.v1',
      radii: { 'radius-composer-card': '22px' },
    }, null, 2) + '\n');
    const changedUiSpecOnly = runCheck(root, { mode: 'dev', changedOnly: true, base: 'HEAD', toolchains: { web: true } });
    assert.equal(changedUiSpecOnly.invariants.INV_SINGLE_TOKEN_SOT.ok, false);
    assert.match(changedUiSpecOnly.invariants.INV_SINGLE_TOKEN_SOT.errors.join('\n'), /radiuscomposercard/);
    fs.rmSync(path.join(root, 'contracts/ui-spec/tokens.json'));

    wf(root, 'native/tokens/scales.json', JSON.stringify({
      schema: 'scales.v1',
      radii: { radiusComposerCard: '22px' },
    }, null, 2) + '\n');
    const changedDup = runCheck(root, { mode: 'dev', changedOnly: true, base: 'HEAD', toolchains: { web: true } });
    assert.equal(changedDup.invariants.INV_SINGLE_TOKEN_SOT.ok, false);
    assert.match(changedDup.invariants.INV_SINGLE_TOKEN_SOT.errors.join('\n'), /radiuscomposercard/);
    fs.rmSync(path.join(root, 'native/tokens/scales.json'));

    // P0 #1 (R2) attack regression: declaring native/tokens/scales.json (14px vs 22px conflict)
    // as a compiler output MUST NOT exempt it from INV_SINGLE_TOKEN_SOT even when freshly locked.
    const attackDir = mkTmp('spina-p0-attack-');
    try {
      wf(attackDir, 'spina.toml', [
        'schema_version = 1',
        'app_name = "attack"',
        'archetype = "inproc"',
        'platforms = ["web"]',
        '[contracts]',
        'tokens = "dtcg-extended"',
        'i18n = "none"',
        'schema = "json-lossless"',
        '[ui_spec]',
        'dir = "contracts/ui-spec"',
        '[ui_spec.compilers.chrome]',
        'entry = "native/tokens/compile.mjs"',
        'outputs = ["native/tokens/scales.json"]',
      ].join('\n'));
      wf(attackDir, 'contracts/schema_v1.json', JSON.stringify({ schema_version: 1, settings: {} }, null, 2) + '\n');
      wf(attackDir, 'contracts/tokens.json', JSON.stringify(extendedTokensDoc(), null, 2) + '\n');
      wf(attackDir, 'native/tokens/compile.mjs', '// reads scales.json\n');
      wf(attackDir, 'native/tokens/scales.json', JSON.stringify({ schema: 'scales.v1', radii: { radiusComposerCard: '22px' } }, null, 2) + '\n');
      assert.equal(runGen(attackDir).ok, true);
      const atkChk = runCheck(attackDir, { mode: 'dev', toolchains: { web: true } });
      assert.equal(atkChk.invariants.INV_SINGLE_TOKEN_SOT.ok, false);
      assert.match(atkChk.invariants.INV_SINGLE_TOKEN_SOT.errors.join('\n'), /radiuscomposercard/);

      // Overlapping inputs & outputs MUST be rejected loudly during lock creation.
      fs.writeFileSync(path.join(attackDir, 'spina.toml'), [
        'schema_version = 1',
        'app_name = "attack"',
        'archetype = "inproc"',
        'platforms = ["web"]',
        '[contracts]',
        'tokens = "dtcg-extended"',
        'i18n = "none"',
        'schema = "json-lossless"',
        '[ui_spec]',
        'dir = "contracts/ui-spec"',
        '[ui_spec.compilers.chrome]',
        'entry = "native/tokens/compile.mjs"',
        'inputs = ["native/tokens"]',
        'outputs = ["native/tokens/out"]',
      ].join('\n'));
      wf(attackDir, 'native/tokens/out/x.json', '{"ok":true}\n');
      const overlapRes = runGen(attackDir);
      assert.equal(overlapRes.ok, false);
      assert.match(overlapRes.errors.join('\n'), /overlaps inputs/i);
    } finally {
      fs.rmSync(attackDir, { recursive: true, force: true });
    }

    // P0 #1 (R2/R3): sibling contracts/tokens-extra.json MUST fail INV_SINGLE_TOKEN_SOT AND --changed-only.
    wf(root, 'contracts/tokens-extra.json', JSON.stringify({ radius: { radiusComposerCard: { $value: '22px' } } }, null, 2) + '\n');
    assert.equal(checkSingleTokenSot(root, loadSpinaConfig(root).config).ok, false);
    assert.match(checkSingleTokenSot(root, loadSpinaConfig(root).config).errors.join('\n'), /contracts\/tokens-extra\.json/);
    const changedExtra = runCheck(root, { mode: 'dev', changedOnly: true, base: 'HEAD', toolchains: { web: true } });
    assert.equal(changedExtra.invariants.INV_SINGLE_TOKEN_SOT.ok, false);
    fs.rmSync(path.join(root, 'contracts/tokens-extra.json'));

    // Shard R1 regressions (token-sot): nested non-canonical ui-spec key, elevation alias, cubic-bezier, font array,
    // plus theme schema / contrast metadata exclusion.
    wf(root, 'contracts/ui-spec/chrome.json', JSON.stringify({ schema: 'chrome.v1', composer_card: { radiusComposerCard: '22px' } }, null, 2) + '\n');
    assert.equal(checkSingleTokenSot(root, loadSpinaConfig(root).config).ok, false);
    wf(root, 'contracts/ui-spec/chrome.json', JSON.stringify({ schema: 'chrome.v1', motion: { easing: { standard: 'cubic-bezier(0.1, 0.2, 0.3, 0.4)' } } }, null, 2) + '\n');
    assert.equal(checkSingleTokenSot(root, loadSpinaConfig(root).config).ok, false);
    wf(root, 'contracts/ui-spec/chrome.json', JSON.stringify({ schema: 'chrome.v1', typography: { fontFamily: { sans: ['Inter', 'sans-serif'] } } }, null, 2) + '\n');
    assert.equal(checkSingleTokenSot(root, loadSpinaConfig(root).config).ok, false);
    wf(root, 'contracts/ui-spec/chrome.json', JSON.stringify({ schema: 'chrome.v1', titlebarHeight: 38 }, null, 2) + '\n');
    wf(root, 'native/tokens/scales.json', JSON.stringify({ elevation: { 'elevation-sm': '6px' } }, null, 2) + '\n');
    assert.equal(checkSingleTokenSot(root, loadSpinaConfig(root).config).ok, false);
    fs.rmSync(path.join(root, 'native/tokens/scales.json'));
    wf(root, 'contracts/ui-spec/themes/tokens.schema.json', JSON.stringify({ $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object' }, null, 2) + '\n');
    wf(root, 'contracts/ui-spec/themes/contrast.json', JSON.stringify({ schema: 'mochie-contrast-source.v1', textPairs: [] }, null, 2) + '\n');
    assert.equal(checkSingleTokenSot(root, loadSpinaConfig(root).config).ok, true);
    fs.rmSync(path.join(root, 'contracts/ui-spec/themes'), { recursive: true, force: true });

    // Shard R1 regressions (impact): tui/generated/extra.go schedules INV_SPINA_CLEAN_GEN, and compiler input on contracts/brand.json schedules compiler lock check.
    const brandCompDir = mkTmp('spina-brand-comp-');
    try {
      initMinimalGit(brandCompDir);
      wf(brandCompDir, 'spina.toml', [
        'schema_version = 1', 'app_name = "bc"', 'archetype = "inproc"', 'platforms = ["web", "tui"]',
        '[contracts]', 'tokens = "dtcg-extended"', 'i18n = "none"', 'schema = "json-lossless"',
        '[ui_spec]', 'dir = "contracts/ui-spec"',
        '[ui_spec.compilers.brand]', 'entry = "scripts/build-brand.mjs"', 'inputs = ["contracts/brand.json"]', 'outputs = ["generated/brand.json"]',
      ].join('\n'));
      wf(brandCompDir, 'contracts/schema_v1.json', JSON.stringify({ schema_version: 1, settings: {} }, null, 2) + '\n');
      wf(brandCompDir, 'contracts/tokens.json', JSON.stringify(extendedTokensDoc(), null, 2) + '\n');
      wf(brandCompDir, 'contracts/brand.json', JSON.stringify({ forbidden_terms: [] }, null, 2) + '\n');
      wf(brandCompDir, 'scripts/build-brand.mjs', '// ok\n');
      wf(brandCompDir, 'generated/brand.json', '{"ok":true}\n');
      assert.equal(runGen(brandCompDir).ok, true);
      execFileSync('git', ['add', '-A'], { cwd: brandCompDir });
      execFileSync('git', ['commit', '-qm', 'init'], { cwd: brandCompDir });
      wf(brandCompDir, 'contracts/brand.json', JSON.stringify({ forbidden_terms: ['Old'] }, null, 2) + '\n');
      const brChk = runCheck(brandCompDir, { mode: 'dev', changedOnly: true, base: 'HEAD', toolchains: { web: true, tui: true } });
      assert.equal(brChk.invariants.INV_SINGLE_TOKEN_SOT.ok, false);
      assert.equal(brChk.invariants.INV_SPINA_CLEAN_GEN.ok, false);
      execFileSync('git', ['checkout', '--', 'contracts/brand.json'], { cwd: brandCompDir });
      wf(brandCompDir, 'tui/generated/extra.go', 'package generated\n');
      const tuiExtra = runCheck(brandCompDir, { mode: 'dev', changedOnly: true, base: 'HEAD', toolchains: { web: true, tui: true } });
      assert.equal(tuiExtra.invariants.INV_SPINA_CLEAN_GEN.ok, false);
    } finally {
      fs.rmSync(brandCompDir, { recursive: true, force: true });
    }

    // P0 #2 (R3): contracts/compile.mjs alone in --changed-only MUST schedule INV_SPINA_CLEAN_GEN & INV_SINGLE_TOKEN_SOT.
    wf(root, 'contracts/compile.mjs', '// rogue fork in contracts/\n');
    const changedContractsFork = runCheck(root, { mode: 'dev', changedOnly: true, base: 'HEAD', toolchains: { web: true } });
    assert.equal(changedContractsFork.invariants.INV_SPINA_CLEAN_GEN.ok, false);
    assert.equal(changedContractsFork.invariants.INV_SINGLE_TOKEN_SOT.ok, false);
    fs.rmSync(path.join(root, 'contracts/compile.mjs'));

    // P1 #3 (R3): numeric canonical key in contracts/ui-spec/chrome.json fails; non-token numeric keys (spec_rev, avatar_diameter) pass.
    wf(root, 'contracts/ui-spec/chrome.json', JSON.stringify({ schema: 'chrome.v1', spec_rev: 1, avatar_diameter: 24 }, null, 2) + '\n');
    assert.equal(checkSingleTokenSot(root, loadSpinaConfig(root).config).ok, true);
    wf(root, 'contracts/ui-spec/chrome.json', JSON.stringify({ schema: 'chrome.v1', radiusComposerCard: 22 }, null, 2) + '\n');
    const numChromeRes = checkSingleTokenSot(root, loadSpinaConfig(root).config);
    assert.equal(numChromeRes.ok, false);
    assert.match(numChromeRes.errors.join('\n'), /radiuscomposercard/);
    wf(root, 'contracts/ui-spec/chrome.json', JSON.stringify({ schema: 'chrome.v1', titlebarHeight: 38 }, null, 2) + '\n');

    // P1 #4 (R3): unrelated groups sharing leaf key (space.md vs fontSize.md) must NOT false-collide.
    const mdDoc = extendedTokensDoc();
    mdDoc.space.md = { $value: '16px' };
    wf(root, 'contracts/tokens.json', JSON.stringify(mdDoc, null, 2) + '\n');
    wf(root, 'native/tokens/scales.json', JSON.stringify({ fontSize: { md: '14px' } }, null, 2) + '\n');
    assert.equal(checkSingleTokenSot(root, loadSpinaConfig(root).config).ok, true);
    fs.rmSync(path.join(root, 'native/tokens/scales.json'));
    wf(root, 'contracts/tokens.json', JSON.stringify(extendedTokensDoc(), null, 2) + '\n');
    assert.equal(runGen(root).ok, true);

    // P1 #5 (R3): tui/internal/app/boot.go schedules wiring & platform boundary checks and marks tui affected.
    const tuiRoot = mkTmp('spina-tui-impact-');
    try {
      initMinimalGit(tuiRoot);
      assert.equal(initProject(tuiRoot, { name: 'tuiimp', platforms: ['tui'] }).ok, true);
      execFileSync('git', ['add', '-A'], { cwd: tuiRoot });
      execFileSync('git', ['commit', '-qm', 'init'], { cwd: tuiRoot });
      wf(tuiRoot, 'tui/internal/app/boot.go', 'package app\nconst Bad = "packaging/macos-tcc/libtuiimpd.dylib"\n');
      const tuiImp = runCheck(tuiRoot, { mode: 'dev', changedOnly: true, base: 'HEAD', toolchains: { tui: true } });
      assert.ok(tuiImp.impact.affected_platforms.includes('tui'));
      assert.equal(tuiImp.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.ok, false);
      assert.notEqual(tuiImp.invariants.INV_RT_AND_WIRING_ISOLATION.verdict, 'NOT_APPLICABLE');
    } finally {
      fs.rmSync(tuiRoot, { recursive: true, force: true });
    }

    // P1 #6 (R3): declared compiler entry & output outside hardcoded token roots schedule INV_SINGLE_TOKEN_SOT & INV_SPINA_CLEAN_GEN.
    const extCompDir = mkTmp('spina-ext-comp-');
    try {
      initMinimalGit(extCompDir);
      wf(extCompDir, 'spina.toml', [
        'schema_version = 1',
        'app_name = "extc"',
        'archetype = "inproc"',
        'platforms = ["web"]',
        '[contracts]',
        'tokens = "dtcg-extended"',
        'i18n = "none"',
        'schema = "json-lossless"',
        '[ui_spec]',
        'dir = "contracts/ui-spec"',
        '[ui_spec.compilers.chrome]',
        'entry = "scripts/build-chrome.mjs"',
        'outputs = ["generated/chrome.json"]',
      ].join('\n'));
      wf(extCompDir, 'contracts/schema_v1.json', JSON.stringify({ schema_version: 1, settings: {} }, null, 2) + '\n');
      wf(extCompDir, 'contracts/tokens.json', JSON.stringify(extendedTokensDoc(), null, 2) + '\n');
      wf(extCompDir, 'scripts/build-chrome.mjs', '// custom chrome compiler\n');
      wf(extCompDir, 'generated/chrome.json', '{"height":38}\n');
      assert.equal(runGen(extCompDir).ok, true);
      execFileSync('git', ['add', '-A'], { cwd: extCompDir });
      execFileSync('git', ['commit', '-qm', 'init'], { cwd: extCompDir });
      wf(extCompDir, 'scripts/build-chrome.mjs', '// modified compiler\n');
      const compChk = runCheck(extCompDir, { mode: 'dev', changedOnly: true, base: 'HEAD', toolchains: { web: true } });
      assert.equal(compChk.invariants.INV_SINGLE_TOKEN_SOT.ok, false);
      assert.equal(compChk.invariants.INV_SPINA_CLEAN_GEN.ok, false);
    } finally {
      fs.rmSync(extCompDir, { recursive: true, force: true });
    }

    // P1 #6 regression: plain JSON contracts/ui-spec/themes/mochie.json with non-color radius override MUST fail.
    wf(root, 'contracts/ui-spec/themes/mochie.json', JSON.stringify({
      radii: { 'radius-sm': '8px' },
    }, null, 2) + '\n');
    const badUiTheme = checkSingleTokenSot(root, loadSpinaConfig(root).config);
    assert.equal(badUiTheme.ok, false);
    assert.match(badUiTheme.errors.join('\n'), /may only override color tokens/);
    fs.rmSync(path.join(root, 'contracts/ui-spec/themes'), { recursive: true, force: true });

    // Also detect competing definition in contracts/ui-spec/tokens.json & packages/app-tokens/src/scales.json.
    wf(root, 'contracts/ui-spec/tokens.json', JSON.stringify({
      schema: 'ui-tokens.v1',
      radii: { 'radius-composer-card': '22px' },
    }, null, 2) + '\n');
    const uiDup = checkSingleTokenSot(root, loadSpinaConfig(root).config);
    assert.equal(uiDup.ok, false);
    assert.match(uiDup.errors.join('\n'), /contracts\/ui-spec\/tokens\.json/);
    fs.rmSync(path.join(root, 'contracts/ui-spec/tokens.json'));

    wf(root, 'packages/app-tokens/src/scales.json', JSON.stringify({
      radii: { 'radius-composer-card': '22px' },
    }, null, 2) + '\n');
    assert.equal(checkSingleTokenSot(root, loadSpinaConfig(root).config).ok, false);
    fs.rmSync(path.join(root, 'packages'), { recursive: true, force: true });

    // 3. Undeclared compile.mjs / gen-ui-spec.mjs fails both INV_SPINA_CLEAN_GEN and INV_SINGLE_TOKEN_SOT (even in --changed-only).
    wf(root, 'scripts/gen-ui-spec.mjs', '// rogue ui-spec fork\n');
    const changedFork = runCheck(root, { mode: 'dev', changedOnly: true, base: 'HEAD', toolchains: { web: true } });
    assert.equal(changedFork.invariants.INV_SINGLE_TOKEN_SOT.ok, false);
    assert.equal(changedFork.invariants.INV_SPINA_CLEAN_GEN.ok, false);
    wf(root, 'scripts/compile.mjs', '// rogue fork\n');
    const forkChk = runCheck(root, { mode: 'dev', toolchains: { web: true } });
    assert.equal(forkChk.invariants.INV_SPINA_CLEAN_GEN.ok, false);
    assert.equal(forkChk.invariants.INV_SINGLE_TOKEN_SOT.ok, false);
    assert.match(forkChk.invariants.INV_SINGLE_TOKEN_SOT.errors.join('\n'), /scripts\/compile\.mjs/);
    assert.match(forkChk.invariants.INV_SINGLE_TOKEN_SOT.errors.join('\n'), /scripts\/gen-ui-spec\.mjs/);

    // 4. Theme file defining non-color scale token fails INV_SINGLE_TOKEN_SOT.
    fs.rmSync(path.join(root, 'scripts'), { recursive: true, force: true });
    wf(root, 'contracts/tokens/themes/bad.json', JSON.stringify({
      color: { surface: { $value: '#EEEEEE' }, overlay: { $value: '#000000' } },
      radius: { 'radius-composer-card': { $value: '22px' } },
    }, null, 2) + '\n');
    const badTheme = checkSingleTokenSot(root, loadSpinaConfig(root).config);
    assert.equal(badTheme.ok, false);
    assert.match(badTheme.errors.join('\n'), /may only override color tokens/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('unmodified 0.5.0 non-opted-in repo stays 0.6.0-compatible while 1.0.0, opted-in, and drifted repos fail closed', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'compat', platforms: ['macos', 'web'] }).ok, true);
    const tomlPath = path.join(root, 'spina.toml');
    fs.appendFileSync(tomlPath, '\n[paths]\nweb = "apps/web"\n');
    fs.rmSync(path.join(root, 'web'), { recursive: true, force: true });
    assert.equal(runGen(root).ok, true);
    const lockPath = path.join(root, 'spina.lock');
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    const genByRel = new Map();
    // Simulate a 0.5.0 lock with custom non-tui paths (no "tui" key in lock.paths).
    const compatGen = { ...lock.generated };
    for (const rel of Object.keys(compatGen)) {
      const abs = path.join(root, rel);
      const orig = fs.readFileSync(abs, 'utf8');
      genByRel.set(rel, orig);
      const patched = orig.replace(/@generated by (?:spina \S+|spina-gen\/\d+) /, '@generated by spina 0.5.0 ');
      if (patched !== orig) {
        fs.writeFileSync(abs, patched);
        compatGen[rel] = sha256File(abs);
      }
    }
    const compatPaths = { ...lock.paths };
    delete compatPaths.tui;
    const compatLock = { ...lock, spina_version: '0.5.0', paths: compatPaths, generated: compatGen };
    fs.writeFileSync(lockPath, JSON.stringify(compatLock, null, 2) + '\n');

    const bannerCheck = (rel, lockedSha, dv, bv, allowLegacy05x = true) => {
      const diskText = fs.readFileSync(path.join(root, rel), 'utf8');
      return sha256File(path.join(root, rel)) === lockedSha
        && isPatchBannerEquivalent(rel, diskText, genByRel.get(rel), dv, bv, { allowLegacy05x });
    };
    const lock060 = { ...lock, spina_version: '0.6.0', paths: compatPaths };
    assert.equal(isLockPatchCompatible(compatLock, lock060, bannerCheck, { allowLegacy05x: true }), true);
    assert.equal(isLockPatchCompatible(compatLock, lock060, (r, s, dv, bv) => bannerCheck(r, s, dv, bv, false), { allowLegacy05x: false }), false);

    // Major 1.0.0 CLI MUST fail closed on legacy 0.5.0 banners while keeping INV_SINGLE_TOKEN_SOT NOT_APPLICABLE.
    const majorChk = runCheck(root, { mode: 'dev', toolchains: { macos: true, web: true } });
    assert.equal(majorChk.invariants.INV_SPINA_CLEAN_GEN.ok, false);
    assert.equal(majorChk.invariants.INV_SINGLE_TOKEN_SOT.verdict, 'NOT_APPLICABLE');

    // Semantic body edit MUST still fail closed even under legacy 0.5.0 -> 0.6.0 compat.
    const cssRel = 'apps/web/generated/spina-tokens.generated.css';
    const cssAbs = path.join(root, cssRel);
    const origCss = fs.readFileSync(cssAbs, 'utf8');
    fs.writeFileSync(cssAbs, origCss + '/* drift */\n');
    assert.equal(isPatchBannerEquivalent(cssRel, origCss + '/* drift */\n', genByRel.get(cssRel), '0.5.0', '0.6.0', { allowLegacy05x: true }), false);
    assert.equal(runCheck(root, { mode: 'dev', toolchains: { macos: true, web: true } }).invariants.INV_SPINA_CLEAN_GEN.ok, false);
    fs.writeFileSync(cssAbs, origCss);

    // Opting into a 0.6.x section disables legacy 0.5.0 banner bypass.
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[governance]\nmax_permanent_variances = 10\n');
    assert.equal(runCheck(root, { mode: 'dev', toolchains: { macos: true, web: true } }).invariants.INV_SPINA_CLEAN_GEN.ok, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
