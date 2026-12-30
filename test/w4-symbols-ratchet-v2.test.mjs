import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { runCheck } from '../src/invariants/check.mjs';
import {
  checkOneOwnerRatchet,
  checkRatchetV2ClusterSum,
  checkRatchetV2Metric,
  scanStoreClustersV2,
  validateRatchetObject,
} from '../src/invariants/check-ratchet.mjs';
import { runClassify } from '../src/invariants/classify.mjs';
import { loadSpinaConfig, validateAndExpandConfig } from '../src/kernel/config.mjs';
import { RATCHET_V2_DEFAULTS } from '../src/kernel/constants.mjs';
import { formatSpinaToml } from '../src/kernel/hash.mjs';
import {
  diffLangSymbols,
  extractLangImports,
  extractLangSymbols,
  symbolLangForPath,
} from '../src/invariants/lang-symbols.mjs';
import {
  buildOwnershipGraph,
  isPlatformScaffoldingPath,
  parseFileSymbolRef,
} from '../src/invariants/ownership.mjs';
import { ratchetInit, ratchetStatus, ratchetTighten } from '../src/cli/ratchet-cli.mjs';

function mkTemp(prefix = 'spina-w4-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function wf(root, rel, content = '') {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

function git(cwd, ...args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function initGit(root) {
  git(root, 'init', '-b', 'main');
  git(root, 'config', 'user.email', 'test@spina.local');
  git(root, 'config', 'user.name', 'Spina W4 Test');
}

function commitAll(root, msg) {
  git(root, 'add', '-A');
  git(root, 'commit', '-m', msg);
  return git(root, 'rev-parse', 'HEAD');
}

function writeMinimalSchema(root) {
  wf(root, 'contracts/schema_v1.json', JSON.stringify({
    schema_version: 1,
    settings: { theme: { type: 'string', default: 'light', owner: 'core' } },
  }, null, 2));
}

function baseToml({ ratchetMode = null, ratchetFile = null, ownership = false, platforms = ['macos', 'ios', 'android', 'windows', 'linux', 'web'], extra = '' } = {}) {
  return [
    'schema_version = 1',
    'app_name = "w4app"',
    'archetype = "inproc"',
    `platforms = [${platforms.map((p) => JSON.stringify(p)).join(', ')}]`,
    '',
    '[core]',
    'bridge = "cabi-bytes"',
    'audio_rt = false',
    'timeline_diff = "none"',
    '',
    '[contracts]',
    'tokens = "none"',
    'i18n = "none"',
    'schema = "json-lossless"',
    '',
    '[guards]',
    ...(ratchetFile ? [`ratchet_file = ${JSON.stringify(ratchetFile)}`] : []),
    ...(ratchetMode ? [`ratchet_mode = ${JSON.stringify(ratchetMode)}`] : []),
    'leak_patterns_ref = "$LEGION13_ROOT/scripts/secret_patterns.json"',
    ...(ownership ? [
      '',
      '[ownership]',
      'enabled = true',
      'surface_roots = ["apple", "android", "windows", "linux", "web"]',
      'shared_ui_roots = ["apple/Sources/SharedUI", "android/shared", "linux/shared", "windows/SharedUI"]',
    ] : []),
    ...(extra ? ['', extra] : []),
    '',
  ].join('\n');
}

// ---------------------------------------------------------------------------
// 1. platform_scaffolding auto-classification + negative controls
// ---------------------------------------------------------------------------

test('W4 ownership: platform_scaffolding auto-classifies packaging/build/asset files while failing closed on code & stray images', () => {
  const dir = mkTemp('spina-w4-scaff-');
  try {
    wf(dir, 'spina.toml', baseToml({ ownership: true }));
    writeMinimalSchema(dir);

    const scaffolding = [
      'apple/.gitignore',
      'apple/.gitkeep',
      'apple/Package.swift',
      'apple/Apps/Info.plist',
      'apple/Apps/App.entitlements',
      'apple/Apps/PrivacyInfo.xcprivacy',
      'apple/App.icon/Assets/glyph.png',
      'apple/Assets.xcassets/Contents.json',
      'android/build.gradle.kts',
      'android/settings.gradle.kts',
      'android/proguard-rules.pro',
      'android/app/src/main/AndroidManifest.xml',
      'android/app/src/main/res/mipmap-hdpi/ic_launcher.png',
      'windows/Package.appxmanifest',
      'windows/App.csproj',
      'windows/app.ico',
    ];
    for (const rel of scaffolding) {
      assert.equal(isPlatformScaffoldingPath(rel), true, `expected scaffolding: ${rel}`);
      wf(dir, rel, 'placeholder\n');
    }

    // Explicit capability ownership wins over platform_scaffolding auto-classification.
    wf(dir, 'apple/Owned/Info.plist', '<plist/>\n');
    wf(dir, 'contracts/capabilities/APP_INFO.json', JSON.stringify({
      schema_version: 1,
      id: 'APP_INFO',
      title: 'App metadata plist owner',
      applicable_platforms: ['macos'],
      files: { macos: ['apple/Owned/Info.plist'] },
    }, null, 2));

    // Negative controls: real UI code, root manifest.json, and non-asset PNG stay unmapped.
    const mustRemainUnmapped = [
      'web/src/Mystery.tsx',
      'web/src/screenshot.png',
      'web/manifest.json',
    ];
    for (const rel of mustRemainUnmapped) {
      assert.equal(isPlatformScaffoldingPath(rel), false, `must not auto-exempt: ${rel}`);
      wf(dir, rel, 'x\n');
    }

    const cfg = loadSpinaConfig(dir).config;
    const g = buildOwnershipGraph(dir, cfg);
    assert.equal(g.ok, false);
    assert.equal(g.counts.platform_scaffolding, scaffolding.length);
    for (const rel of scaffolding) {
      const d = g.file_dispositions.get(rel);
      assert.equal(d.disposition, 'explicit_infra', rel);
      assert.equal(d.auto_reason, 'platform_scaffolding', rel);
    }
    assert.equal(g.file_dispositions.get('apple/Owned/Info.plist').disposition, 'capability_mapped');
    assert.deepEqual(g.unmapped_files, mustRemainUnmapped.sort());
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 2. Zero-dep 6-language extractor (`src/invariants/lang-symbols.mjs`)
// ---------------------------------------------------------------------------

test('W4 lang-symbols: extracts symbols, imports, types, fields & metrics across all 6 languages', () => {
  assert.equal(symbolLangForPath('a/Foo.swift'), 'swift');
  assert.equal(symbolLangForPath('a/Foo.kt'), 'kotlin');
  assert.equal(symbolLangForPath('a/Foo.cs'), 'csharp');
  assert.equal(symbolLangForPath('a/foo.go'), 'go');
  assert.equal(symbolLangForPath('a/foo.rs'), 'rust');
  assert.equal(symbolLangForPath('a/Foo.ets'), 'ets');
  assert.equal(symbolLangForPath('a/Foo.tsx'), 'ts');
  assert.equal(symbolLangForPath('a/README.md'), null);

  // Swift (nested comments, raw string braces, stored vs computed var, extension)
  const swift = extractLangSymbols('apple/Foo.swift', `
    import Foundation
    import SharedUI /* outer /* nested */ comment */
    class AlphaStore {
      var count: Int = 0
      let constant: Int = 1
      var doubled: Int { return count * 2 }
      func bump() {
        let s = #"not { a } branch if while"#
        if count > 0 { count += 1 }
      }
      private func helper() {}
    }
    extension AlphaStore {
      func reset() { count = 0 }
    }
  `);
  assert.equal(swift.fallbackUsed, false);
  assert.deepEqual(swift.imports, ['Foundation', 'SharedUI']);
  assert.deepEqual(swift.fields.map((f) => f.name), ['count']);
  assert.ok(swift.symbols.some((s) => s.qualifiedName === 'AlphaStore.bump' && s.exported && s.cyclomatic === 2));
  assert.ok(swift.symbols.some((s) => s.qualifiedName === 'AlphaStore.helper' && !s.exported));
  assert.ok(swift.symbols.some((s) => s.qualifiedName === 'AlphaStore.reset' && s.receiver === 'AlphaStore'));
  assert.ok(swift.types.some((t) => t.name === 'AlphaStore' && t.isExtension));

  // Kotlin (package, import, extension function, var vs val)
  const kt = extractLangSymbols('android/Foo.kt', `
    package com.example.ui
    import com.example.shared.Card
    class BetaStore(var title: String, val id: String) {
      var count: Int = 0
      fun render() = if (count > 0) "hi" else "lo"
    }
    fun BetaStore.clearAll() { count = 0 }
  `);
  assert.equal(kt.namespace, 'com.example.ui');
  assert.deepEqual(kt.imports, ['com.example.shared.Card']);
  assert.deepEqual(kt.fields.map((f) => f.name).sort(), ['count', 'title']);
  assert.ok(kt.symbols.some((s) => s.qualifiedName === 'BetaStore.clearAll' && s.receiver === 'BetaStore'));

  // C# (namespace, using vs using(), partial class, property set vs readonly field)
  const cs = extractLangSymbols('windows/Foo.cs', `
    using System;
    using App.SharedUI;
    namespace App.Views {
      public partial class GammaStore {
        private readonly int _id;
        private int _count;
        public string Name { get; set; }
        public void Tick() { using (var x = Make()) { if (_count > 0) _count++; } }
        public int Double() => _count * 2;
      }
    }
  `);
  assert.equal(cs.namespace, 'App.Views');
  assert.deepEqual(cs.imports, ['App.SharedUI', 'System']);
  assert.deepEqual(cs.fields.map((f) => f.name).sort(), ['Name', '_count']);
  assert.ok(cs.symbols.some((s) => s.qualifiedName === 'GammaStore.Tick' && s.exported && s.cyclomatic === 2));
  assert.ok(cs.symbols.some((s) => s.qualifiedName === 'GammaStore.Double' && s.statementCount === 1));
  assert.ok(cs.types.some((t) => t.name === 'GammaStore' && t.isExtension));

  // Go (package, imports, struct, receiver method)
  const go = extractLangSymbols('linux/store.go', `
    package app
    import "fmt"
    type DeltaStore struct {
      Count int
      Name string
    }
    func (s *DeltaStore) Reset() {
      if s.Count > 0 { s.Count = 0 }
    }
    func internalHelper() {}
  `);
  assert.equal(go.namespace, 'app');
  assert.deepEqual(go.imports, ['fmt']);
  assert.deepEqual(go.fields.map((f) => f.name).sort(), ['Count', 'Name']);
  assert.ok(go.symbols.some((s) => s.qualifiedName === 'DeltaStore.Reset' && s.exported && s.receiver === 'DeltaStore'));
  assert.ok(go.symbols.some((s) => s.qualifiedName === 'internalHelper' && !s.exported));

  // Rust (lifetimes, use, mod, struct, impl Trait for Type)
  const rs = extractLangSymbols('linux/store.rs', `
    use crate::ui::Card;
    mod helpers;
    pub struct EpsilonStore<'a> {
      pub label: &'a str,
      count: usize,
    }
    impl<'a> Resettable for EpsilonStore<'a> {
      pub fn reset(&mut self) {
        if self.count > 0 { self.count = 0; }
      }
    }
  `);
  assert.deepEqual(rs.imports, ['crate::ui::Card', 'mod::helpers']);
  assert.deepEqual(rs.fields.map((f) => f.name).sort(), ['count', 'label']);
  assert.ok(rs.symbols.some((s) => s.qualifiedName === 'EpsilonStore.reset' && s.exported && s.receiver === 'EpsilonStore'));

  // TS & ArkTS
  const ts = extractLangSymbols('web/store.ts', `
    import { x } from './dep';
    import type { T } from './types';
    export class ZetaStore {
      readonly id = '1';
      count = 0;
      public run(): number { return this.count > 0 && x ? 1 : 0; }
      private secretFn() {}
    }
  `);
  assert.deepEqual(ts.imports, ['./dep']);
  assert.deepEqual(ts.fields.map((f) => f.name), ['count']);
  assert.ok(ts.symbols.some((s) => s.qualifiedName === 'ZetaStore.run' && s.exported && s.cyclomatic === 3));
  assert.ok(ts.symbols.some((s) => s.qualifiedName === 'ZetaStore.secretFn' && !s.exported));

  const ets = extractLangSymbols('harmony/Card.ets', `
    @Component
    struct MyCard {
      count: number = 0
      build() { if (this.count > 0) { this.count = 1; } }
    }
  `);
  assert.equal(ets.language, 'ets');
  assert.ok(ets.symbols.some((s) => s.qualifiedName === 'MyCard.build'));
  assert.deepEqual(extractLangImports('linux/a.go', 'package main\nimport (\n  "fmt"\n  "strings"\n)\n'), ['fmt', 'strings']);
});

// ---------------------------------------------------------------------------
// 3. Polyglot reverse import graph (`ownership.mjs`)
// ---------------------------------------------------------------------------

test('W4 ownership: polyglot shared primitives resolve to consuming capabilities instead of silently collapsing to DESIGN_SYSTEM', () => {
  const dir = mkTemp('spina-w4-poly-');
  try {
    wf(dir, 'spina.toml', baseToml({ ownership: true, platforms: ['macos', 'android', 'windows', 'linux'] }));
    writeMinimalSchema(dir);

    // Swift shared module imported by macOS AUTH view
    wf(dir, 'apple/Sources/SharedUI/PrimaryBtn.swift', 'public struct PrimaryBtn {}\n');
    wf(dir, 'apple/Sources/Auth/LoginView.swift', 'import SharedUI\nstruct LoginView {}\n');

    // Kotlin shared package imported by Android AUTH view (plus unimported sibling package)
    wf(dir, 'android/shared/Chip.kt', 'package com.app.shared\nclass Chip\n');
    wf(dir, 'android/shared/UnusedWidget.kt', 'package com.app.unused\nclass UnusedWidget\n');
    wf(dir, 'android/app/AuthScreen.kt', 'package com.app.auth\nimport com.app.shared.Chip\nclass AuthScreen\n');

    // Go shared module imported by Linux AUTH view
    wf(dir, 'linux/go.mod', 'module example.com/w4app\n');
    wf(dir, 'linux/shared/btn.go', 'package shared\ntype Btn struct{}\n');
    wf(dir, 'linux/auth/view.go', 'package auth\nimport "example.com/w4app/shared"\nfunc View() { _ = shared.Btn{} }\n');

    // C# shared namespace imported by Windows AUTH view
    wf(dir, 'windows/SharedUI/Panel.cs', 'namespace App.SharedUI { public class Panel {} }\n');
    wf(dir, 'windows/Auth/Login.cs', 'using App.SharedUI;\nnamespace App.Auth { public class Login {} }\n');

    wf(dir, 'contracts/capabilities/AUTH.json', JSON.stringify({
      schema_version: 1,
      id: 'AUTH',
      title: 'Authentication screens',
      applicable_platforms: ['macos', 'android', 'windows', 'linux'],
      files: {
        macos: ['apple/Sources/Auth/LoginView.swift'],
        android: ['android/app/AuthScreen.kt'],
        linux: ['linux/auth/view.go'],
        windows: ['windows/Auth/Login.cs'],
      },
    }, null, 2));

    const cfg = loadSpinaConfig(dir).config;
    const g = buildOwnershipGraph(dir, cfg);
    assert.equal(g.ok, true, g.errors.join('; '));
    for (const sharedFile of [
      'apple/Sources/SharedUI/PrimaryBtn.swift',
      'android/shared/Chip.kt',
      'linux/shared/btn.go',
      'windows/SharedUI/Panel.cs',
    ]) {
      const res = g.shared_resolutions[sharedFile];
      assert.equal(res.status, 'resolved', sharedFile);
      assert.deepEqual(res.capabilities, ['AUTH'], sharedFile);
    }
    // Unresolved polyglot shared primitive stays DESIGN_SYSTEM (no false release break)
    assert.equal(g.shared_resolutions['android/shared/UnusedWidget.kt'].reason, 'polyglot_unresolved');
    assert.deepEqual(g.file_dispositions.get('android/shared/UnusedWidget.kt').capabilities, ['DESIGN_SYSTEM']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4. Multi-language `file#Symbol` causal diff attribution + fail-closed guards
// ---------------------------------------------------------------------------

test('W4 classify: file#Symbol narrows shared-file edits strictly to touched capability and fails closed on top-level/unmatched/deleted changes', () => {
  assert.deepEqual(parseFileSymbolRef('apple/Views/Settings.swift#AuthSection'), {
    file: 'apple/Views/Settings.swift',
    symbol: 'AuthSection',
  });
  assert.equal(parseFileSymbolRef('apple/Views/Settings.swift#a#b'), null);
  assert.equal(parseFileSymbolRef('../escape.swift#Foo'), null);
  assert.equal(parseFileSymbolRef('apple/Views/Settings.swift#bad sym'), null);

  const dir = mkTemp('spina-w4-symdiff-');
  try {
    initGit(dir);
    wf(dir, 'spina.toml', baseToml({ ownership: true, platforms: ['macos', 'web'] }));
    writeMinimalSchema(dir);

    wf(dir, 'apple/Views/SettingsPaneView.swift', [
      'import Foundation',
      '',
      'struct AuthSection {',
      '  func render() -> String { return "auth" }',
      '}',
      '',
      'struct ThemeSection {',
      '  func render() -> String { return "light" }',
      '}',
      '',
      'struct MiscSection {',
      '  func render() -> String { return "misc" }',
      '}',
      '',
    ].join('\n'));
    wf(dir, 'web/src/Settings.tsx', [
      'export function renderAuth() { return "auth"; }',
      'export function renderTheme() { return "light"; }',
      '',
    ].join('\n'));

    wf(dir, 'contracts/capabilities/CAP_AUTH.json', JSON.stringify({
      schema_version: 1,
      id: 'CAP_AUTH',
      title: 'Auth settings section',
      applicable_platforms: ['macos', 'web'],
      files: {
        macos: ['apple/Views/SettingsPaneView.swift#AuthSection'],
        web: ['web/src/Settings.tsx#renderAuth'],
      },
    }, null, 2));
    wf(dir, 'contracts/capabilities/CAP_THEME.json', JSON.stringify({
      schema_version: 1,
      id: 'CAP_THEME',
      title: 'Theme settings section',
      applicable_platforms: ['macos', 'web'],
      files: {
        macos: ['apple/Views/SettingsPaneView.swift#ThemeSection'],
        web: ['web/src/Settings.tsx#renderTheme'],
      },
    }, null, 2));

    const baseSha = commitAll(dir, 'base');
    const cfg = loadSpinaConfig(dir).config;

    // (a) Edit ONLY ThemeSection in Swift & renderTheme in TSX -> CAP_AUTH NOT triggered!
    wf(dir, 'apple/Views/SettingsPaneView.swift', [
      'import Foundation',
      '',
      'struct AuthSection {',
      '  func render() -> String { return "auth" }',
      '}',
      '',
      'struct ThemeSection {',
      '  func render() -> String { return "dark" }',
      '}',
      '',
      'struct MiscSection {',
      '  func render() -> String { return "misc" }',
      '}',
      '',
    ].join('\n'));
    wf(dir, 'web/src/Settings.tsx', [
      'export function renderAuth() { return "auth"; }',
      'export function renderTheme() { return "dark"; }',
      '',
    ].join('\n'));
    const themeSha = commitAll(dir, 'theme only');
    const clsTheme = runClassify(dir, cfg, { base: baseSha, head: themeSha });
    assert.equal(clsTheme.ok, true, clsTheme.errors.join('; '));
    assert.deepEqual(clsTheme.obligations.map((o) => o.capability_id), ['CAP_THEME']);
    const swiftRes = clsTheme.files.find((f) => f.path === 'apple/Views/SettingsPaneView.swift');
    assert.equal(swiftRes.symbol_attribution, 'exact_symbol');
    assert.deepEqual(swiftRes.capabilities, ['CAP_THEME']);
    assert.deepEqual(swiftRes.symbol_anchors, ['apple/Views/SettingsPaneView.swift#ThemeSection.render']);

    // (b) Negative control: edit top-level import -> fails closed to BOTH capabilities!
    wf(dir, 'apple/Views/SettingsPaneView.swift', fs.readFileSync(path.join(dir, 'apple/Views/SettingsPaneView.swift'), 'utf8').replace('import Foundation', 'import Foundation\nimport Dispatch'));
    const impSha = commitAll(dir, 'top level import');
    const clsImp = runClassify(dir, cfg, { base: themeSha, head: impSha });
    assert.equal(clsImp.files.find((f) => f.path === 'apple/Views/SettingsPaneView.swift').symbol_attribution, 'fallback_file_level');
    assert.deepEqual(clsImp.obligations.map((o) => o.capability_id), ['CAP_AUTH', 'CAP_THEME']);

    // (c) Negative control: edit unmatched symbol MiscSection -> fails closed to BOTH!
    wf(dir, 'apple/Views/SettingsPaneView.swift', fs.readFileSync(path.join(dir, 'apple/Views/SettingsPaneView.swift'), 'utf8').replace('"misc"', '"other"'));
    const miscSha = commitAll(dir, 'unmatched symbol');
    const clsMisc = runClassify(dir, cfg, { base: impSha, head: miscSha });
    assert.equal(clsMisc.files.find((f) => f.path === 'apple/Views/SettingsPaneView.swift').symbol_attribution, 'fallback_unmatched_symbol');
    assert.deepEqual(clsMisc.obligations.map((o) => o.capability_id), ['CAP_AUTH', 'CAP_THEME']);

    // (d) Negative control: pure comment edit inside AuthSection -> NOISE_FORMATTING_OR_COMMENTS
    wf(dir, 'apple/Views/SettingsPaneView.swift', fs.readFileSync(path.join(dir, 'apple/Views/SettingsPaneView.swift'), 'utf8').replace('return "auth"', '// benign comment\n  return "auth"'));
    const cmtSha = commitAll(dir, 'comment only');
    const clsCmt = runClassify(dir, cfg, { base: miscSha, head: cmtSha });
    assert.equal(clsCmt.has_ui_change, false);
    assert.equal(clsCmt.files.find((f) => f.path === 'apple/Views/SettingsPaneView.swift').classification, 'NOISE_FORMATTING_OR_COMMENTS');

    // (e) Deleted symbol-anchored file retains base owners via parseFileSymbolRef
    fs.rmSync(path.join(dir, 'web/src/Settings.tsx'));
    const delSha = commitAll(dir, 'delete settings');
    const clsDel = runClassify(dir, cfg, { base: cmtSha, head: delSha });
    assert.deepEqual(clsDel.obligations.map((o) => o.capability_id), ['CAP_AUTH', 'CAP_THEME']);

    // (f) Direct diffLangSymbols check on a Go struct/method edit
    const goDiff = diffLangSymbols(
      'linux/pane.go',
      'package p\nfunc Auth() int { return 1 }\nfunc Theme() int { return 1 }\n',
      'package p\nfunc Auth() int { return 1 }\nfunc Theme() int { return 2 }\n',
    );
    assert.equal(goDiff.topLevelChanged, false);
    assert.deepEqual(goDiff.touched, ['Theme']);
    assert.deepEqual(goDiff.anchors, ['linux/pane.go#Theme']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 5. Opt-in AST `ratchet v2` (formatting invariance + anti-evasion + lifecycle)
// ---------------------------------------------------------------------------

test('W4 ratchet v2: config round-trip, pure model guards & schema validation preserve v1 defaults', () => {
  // Default config stays v1 and omits ratchet_mode in serialized TOML
  const v1 = validateAndExpandConfig({
    app_name: 'compatapp',
    archetype: 'inproc',
    platforms: ['macos'],
  });
  assert.equal(v1.ok, true);
  assert.equal(v1.config.guards.ratchet_mode, 'v1');
  assert.equal(formatSpinaToml(v1.config).includes('ratchet_mode'), false);

  // Opt-in v2 round-trips cleanly
  const v2 = validateAndExpandConfig({
    app_name: 'v2app',
    archetype: 'inproc',
    platforms: ['macos'],
    guards: { ratchet_mode: 'v2', ratchet_file: 'spina.ratchet.json' },
  });
  assert.equal(v2.ok, true);
  assert.equal(v2.config.guards.ratchet_mode, 'v2');
  assert.ok(formatSpinaToml(v2.config).includes('ratchet_mode = "v2"'));

  // Invalid mode rejected
  assert.equal(validateAndExpandConfig({
    app_name: 'badapp',
    archetype: 'inproc',
    platforms: ['macos'],
    guards: { ratchet_mode: 'v3' },
  }).ok, false);

  // Ratchet JSON schema checks
  assert.match(validateRatchetObject({ schema_version: 1, store_clusters: {} }, 'r'), /unknown key "store_clusters"|requires schema_version 2/);
  assert.match(validateRatchetObject({ schema_version: 2, store_clusters: { 'apple:AStore': { bad_metric: 1 } } }, 'r'), /unknown metric/);
  assert.equal(validateRatchetObject({ schema_version: 2, store_clusters: { 'apple:AStore': { public_methods: 30 } } }, 'r'), null);

  // Pure Rattle-modeled v2 functions
  assert.equal(checkRatchetV2Metric(25, 25, 0, 0), 0);
  assert.equal(checkRatchetV2Metric(26, 25, 0, 0), 1);
  assert.equal(checkRatchetV2Metric(30, 25, 1, 30), 0);
  assert.equal(checkRatchetV2Metric(31, 25, 1, 30), 3);
  assert.equal(checkRatchetV2ClusterSum(20, 5, 25, 0), 0);
  assert.equal(checkRatchetV2ClusterSum(20, 6, 25, 0), 1);
  assert.equal(checkRatchetV2ClusterSum(20, 10, 29, 1), 3);
  assert.equal(checkRatchetV2ClusterSum(Number.MAX_SAFE_INTEGER, 10, 25, 1), 3);
});

test('W4 ratchet v2: formatting-invariant metrics eliminate semicolon-golfing pressure (tonus 762d28e)', () => {
  const dirA = mkTemp('spina-w4-fmt-a-');
  const dirB = mkTemp('spina-w4-fmt-b-');
  try {
    const readable = [
      'import Foundation',
      'class TonusStore {',
      '  var playing: Bool = false',
      '  var note: Int = 0',
      '  func resetChord() {',
      '    // documented multi-line body',
      '    playing = false',
      '    note = 0',
      '    if playing {',
      '      stop()',
      '    }',
      '    notify()',
      '  }',
      '  private func stop() {}',
      '  private func notify() {}',
      '}',
      '',
    ].join('\n');
    const golfed = [
      'import Foundation',
      'class TonusStore { var playing: Bool = false; var note: Int = 0; func resetChord() { playing = false; note = 0; if playing { stop() }; notify() }; private func stop() {}; private func notify() {} }',
      '',
    ].join('\n');
    for (const [d, code] of [[dirA, readable], [dirB, golfed]]) {
      wf(d, 'spina.toml', baseToml({ ratchetMode: 'v2', platforms: ['macos'] }));
      writeMinimalSchema(d);
      wf(d, 'apple/Sources/TonusStore.swift', code);
    }
    const cfgA = loadSpinaConfig(dirA).config;
    const cfgB = loadSpinaConfig(dirB).config;
    const mA = scanStoreClustersV2(dirA, cfgA).clusters.get('apple:TonusStore').metrics;
    const mB = scanStoreClustersV2(dirB, cfgB).clusters.get('apple:TonusStore').metrics;
    assert.deepEqual(mA, mB);
    assert.equal(mA.max_func_statements, 5);
    assert.equal(mA.max_cyclomatic, 2);
    assert.equal(checkOneOwnerRatchet(dirA, cfgA).ok, true);
    assert.equal(checkOneOwnerRatchet(dirB, cfgB).ok, true);
  } finally {
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});

test('W4 ratchet v2: extension/partial/receiver/impl clustering blocks filename-evasion splits across all 6 languages', () => {
  const dir = mkTemp('spina-w4-evade-');
  try {
    wf(dir, 'spina.toml', baseToml({ ratchetMode: 'v2', platforms: ['macos', 'android', 'windows', 'linux', 'web'] }));
    writeMinimalSchema(dir);

    const makeMethods = (n, prefix, lang) => Array.from({ length: n }, (_, i) => {
      if (lang === 'swift') return `func ${prefix}${i}() { let x = ${i} }`;
      if (lang === 'kotlin') return `fun ${prefix}${i}() { val x = ${i} }`;
      if (lang === 'csharp') return `public void ${prefix}${i}() { var x = ${i}; }`;
      if (lang === 'go') return `func (s *ProbeStore) ${prefix}${i}() { _ = ${i} }`;
      if (lang === 'rust') return `pub fn ${prefix}${i}(&self) { let _ = ${i}; }`;
      return `${prefix}${i}() { return ${i}; }`;
    }).join('\n');

    // Swift: 15 in MochieAppStore.swift + 12 in AuthWorkspaceProbe.swift (no `Store` in name!) = 27 > 25
    wf(dir, 'apple/Sources/MochieAppStore.swift', `class MochieAppStore {\n${makeMethods(15, 'base', 'swift')}\n}\n`);
    wf(dir, 'apple/Sources/AuthWorkspaceProbe.swift', `extension MochieAppStore {\n${makeMethods(12, 'ext', 'swift')}\n}\n`);

    // Kotlin: 15 + 12 extension funcs in AuthProbe.kt
    wf(dir, 'android/DroidStore.kt', `class DroidStore {\n${makeMethods(15, 'base', 'kotlin')}\n}\n`);
    wf(dir, 'android/AuthProbe.kt', Array.from({ length: 12 }, (_, i) => `fun DroidStore.ext${i}() { val x = ${i} }`).join('\n'));

    // C#: partial class split
    wf(dir, 'windows/WinStore.cs', `public partial class WinStore {\n${makeMethods(15, 'Base', 'csharp')}\n}\n`);
    wf(dir, 'windows/AuthProbe.cs', `public partial class WinStore {\n${makeMethods(12, 'Ext', 'csharp')}\n}\n`);

    // Go: receiver methods in separate file without `store` in filename
    wf(dir, 'linux/probe_store.go', `package p\ntype ProbeStore struct{}\n${makeMethods(15, 'Base', 'go')}\n`);
    wf(dir, 'linux/auth_probe.go', `package p\n${makeMethods(12, 'Ext', 'go')}\n`);

    // Rust: impl block in separate file without `store` in filename
    wf(dir, 'linux/rust_store.rs', `pub struct RustStore {}\nimpl RustStore {\n${makeMethods(15, 'base', 'rust')}\n}\n`);
    wf(dir, 'linux/rust_probe.rs', `impl RustStore {\n${makeMethods(12, 'ext', 'rust')}\n}\n`);

    // TS: subclass extending WebStore in separate file without `Store` in filename
    wf(dir, 'web/WebStore.ts', `export class WebStore {\n${makeMethods(15, 'base', 'ts')}\n}\n`);
    wf(dir, 'web/auth-probe.ts', `import { WebStore } from './WebStore';\nexport class AuthProbe extends WebStore {\n${makeMethods(12, 'ext', 'ts')}\n}\n`);

    // ArkTS (.ets): subclass extending HarmonyStore in separate file without `Store` in filename
    wf(dir, 'harmony/HarmonyStore.ets', `export class HarmonyStore {\n${makeMethods(15, 'base', 'ts')}\n}\n`);
    wf(dir, 'harmony/auth-probe.ets', `import { HarmonyStore } from './HarmonyStore';\nexport class HarmonyProbe extends HarmonyStore {\n${makeMethods(12, 'ext', 'ts')}\n}\n`);

    const cfg = loadSpinaConfig(dir).config;
    const scan = scanStoreClustersV2(dir, cfg);
    for (const key of ['apple:MochieAppStore', 'android:DroidStore', 'windows:WinStore', 'linux:ProbeStore', 'linux:RustStore', 'web:WebStore', 'harmony:HarmonyStore']) {
      const grp = scan.clusters.get(key);
      assert.ok(grp, `missing cluster ${key}`);
      assert.equal(grp.metrics.public_methods, 27, `${key} public_methods`);
      assert.equal(grp.base_metrics.public_methods, 15, `${key} base`);
      assert.equal(grp.extension_metrics.public_methods, 12, `${key} ext`);
      assert.equal(grp.extension_files.length, 1, `${key} extension_files`);
    }

    const res = checkOneOwnerRatchet(dir, cfg);
    assert.equal(res.ok, false);
    for (const key of ['apple:MochieAppStore', 'android:DroidStore', 'windows:WinStore', 'linux:ProbeStore', 'linux:RustStore', 'web:WebStore', 'harmony:HarmonyStore']) {
      assert.ok(res.errors.some((e) => e.includes(key) && e.includes('public_methods=27')), `expected error for ${key}`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('W4 ratchet v2: lifecycle (init/status/tighten), shell_owned_in_core, monotonicity & mode-mismatch fail-closed', () => {
  const dir = mkTemp('spina-w4-life-');
  try {
    initGit(dir);
    wf(dir, 'spina.toml', baseToml({ ratchetMode: 'v2', platforms: ['macos'] }));
    writeMinimalSchema(dir);

    const makeSwiftMethods = (n) => Array.from({ length: n }, (_, i) => `func m${i}() { let x = ${i} }`).join('\n');
    wf(dir, 'apple/Sources/BigStore.swift', `import SwiftUI\nclass BigStore {\n${makeSwiftMethods(28)}\n}\n`);
    commitAll(dir, 'initial');

    // ratchet init emits schema_version 2 with only over-ceiling metrics
    const initRes = ratchetInit(dir);
    assert.equal(initRes.ok, true, (initRes.errors ?? []).join('; '));
    assert.equal(initRes.ratchet.schema_version, 2);
    assert.equal(initRes.ratchet.store_clusters['apple:BigStore'].public_methods, 28);
    assert.equal(initRes.ratchet.store_clusters['apple:BigStore'].shell_owned_in_core, 1);
    assert.equal(initRes.ratchet.store_clusters['apple:BigStore'].max_cyclomatic, undefined);
    commitAll(dir, 'baseline v2 ratchet');
    wf(dir, 'README.md', '# steady\n');
    commitAll(dir, 'steady follow-up so HEAD~1 carries baseline');

    // Check passes against committed baseline
    const cfg = loadSpinaConfig(dir).config;
    const relOk = checkOneOwnerRatchet(dir, cfg, { mode: 'release' });
    assert.equal(relOk.ok, true, relOk.errors.join('; '));

    // Negative control: loosening cap fails monotonic check
    const rPath = path.join(dir, 'spina.ratchet.json');
    const origRatchet = fs.readFileSync(rPath, 'utf8');
    const loose = JSON.parse(origRatchet);
    loose.store_clusters['apple:BigStore'].public_methods = 29;
    fs.writeFileSync(rPath, JSON.stringify(loose, null, 2));
    const looseRes = checkOneOwnerRatchet(dir, cfg, { mode: 'release' });
    assert.equal(looseRes.ok, false);
    assert.ok(looseRes.errors.some((e) => e.includes('ratchet regression')));

    // Restore, shrink store below default ceiling for public_methods, drop SwiftUI import
    fs.writeFileSync(rPath, origRatchet);
    wf(dir, 'apple/Sources/BigStore.swift', `import Foundation\nclass BigStore {\n${makeSwiftMethods(20)}\n}\n`);
    const st = ratchetStatus(dir);
    assert.equal(st.ok, true);
    assert.equal(st.summary.tightenable, 2);

    const tight = ratchetTighten(dir);
    assert.equal(tight.ok, true);
    assert.equal(tight.removed.length, 2);
    assert.deepEqual(tight.ratchet.store_clusters, {});

    // Verify mode mismatch fails closed: v1 config vs schema_version 2 ratchet file
    wf(dir, 'spina.toml', baseToml({ ratchetMode: 'v1', ratchetFile: 'spina.ratchet.json', platforms: ['macos'] }));
    const cfgV1 = loadSpinaConfig(dir).config;
    const mismatch = checkOneOwnerRatchet(dir, cfgV1);
    assert.equal(mismatch.ok, false);
    assert.ok(mismatch.errors.some((e) => e.includes('schema_version 2')));

    // Verify full `runCheck` succeeds under v2 when clean
    wf(dir, 'spina.toml', baseToml({ ratchetMode: 'v2', ratchetFile: 'spina.ratchet.json', platforms: ['macos'] }));
    const chk = runCheck(dir, { mode: 'dev', skipEvidence: true });
    assert.equal(chk.invariants.INV_ONE_OWNER_RATCHET.ok, true, chk.invariants.INV_ONE_OWNER_RATCHET.errors.join('; '));
    assert.equal(RATCHET_V2_DEFAULTS.shell_owned_in_core, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 6. Round 1 Sharded Cross-Family Audit Regression Tests (all P0/P1 fixes)
// ---------------------------------------------------------------------------

test('W4 audit R1 regressions: v1->v2 migration inflation, unrelated types, unreadable files, Go LOC ceiling, per-cap platforms/anchors', () => {
  const dir = mkTemp('spina-w4-r1-ratchet-');
  try {
    initGit(dir);
    wf(dir, 'spina.toml', baseToml({ ratchetMode: 'v1', ratchetFile: 'spina.ratchet.json', platforms: ['macos', 'linux'] }));
    writeMinimalSchema(dir);
    wf(dir, 'spina.ratchet.json', JSON.stringify({ schema_version: 1, store_files: {}, store_aggregates: {}, go_files: {} }, null, 2));
    wf(dir, 'apple/Sources/SmallStore.swift', [
      'class SmallStore {',
      '  var mine: Int = 0',
      '  func ok() {}',
      '}',
      'struct HelperItem {',
      '  var other1: Int = 0',
      '  var other2: Int = 0',
      '  func extra() {}',
      '}',
      '',
    ].join('\n'));
    wf(dir, 'linux/huge.go', `package main\n${Array.from({ length: 1005 }, (_, i) => `var x${i} = ${i}`).join('\n')}\n`);
    commitAll(dir, 'v1 baseline');

    // (a) Unrelated HelperItem must NOT inflate SmallStore metrics
    wf(dir, 'spina.toml', baseToml({ ratchetMode: 'v2', ratchetFile: 'spina.ratchet.json', platforms: ['macos', 'linux'] }));
    const cfgV2 = loadSpinaConfig(dir).config;
    const grp = scanStoreClustersV2(dir, cfgV2).clusters.get('apple:SmallStore');
    assert.equal(grp.metrics.mutated_state_fields, 1);
    assert.equal(grp.metrics.public_methods, 1);

    // (b) v1 -> v2 migration must reject inflated caps & nonexistent FutureStore
    wf(dir, 'spina.ratchet.json', JSON.stringify({
      schema_version: 2,
      store_clusters: {
        'apple:SmallStore': { public_methods: 9999 },
        'apple:FutureStore': { public_methods: 50 },
      },
      go_files: {},
    }, null, 2));
    const migRes = checkOneOwnerRatchet(dir, cfgV2, { mode: 'release' });
    assert.equal(migRes.ok, false);
    assert.ok(migRes.errors.some((e) => e.includes('exceeds current measured value')));
    assert.ok(migRes.errors.some((e) => e.includes('FutureStore')));

    // (c) v2 mode must STILL enforce Go daemon 1000-LOC ceiling on uncapped files
    wf(dir, 'spina.ratchet.json', JSON.stringify({ schema_version: 2, store_clusters: {}, go_files: {} }, null, 2));
    const goRes = checkOneOwnerRatchet(dir, cfgV2, { mode: 'dev' });
    assert.equal(goRes.ok, false);
    assert.ok(goRes.errors.some((e) => e.includes('linux/huge.go') && e.includes('1000')));

    // (d) Unreadable file in inventory fails closed in scanStoreClustersV2
    const badPath = path.join(dir, 'apple/Sources/MissingProbe.swift');
    const badRes = scanStoreClustersV2(dir, cfgV2, { inventory: { files: [badPath], readErrors: [] } });
    assert.equal(badRes.readErrors.length, 1);
    assert.ok(badRes.readErrors[0].includes('MissingProbe.swift'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // (e) Per-capability origin_platforms & symbol_anchors on shared Swift file
  const dir2 = mkTemp('spina-w4-r1-classify-');
  try {
    initGit(dir2);
    wf(dir2, 'spina.toml', baseToml({ ownership: true, platforms: ['macos', 'ios'] }));
    writeMinimalSchema(dir2);
    wf(dir2, 'apple/Views/Shared.swift', [
      'struct AuthSection {',
      '  func render() -> String { return "a" }',
      '}',
      'struct ThemeSection {',
      '  func render() -> String { return "light" }',
      '}',
      '',
    ].join('\n'));
    wf(dir2, 'contracts/capabilities/CAP_AUTH.json', JSON.stringify({
      schema_version: 1,
      id: 'CAP_AUTH',
      title: 'Auth section owner',
      applicable_platforms: ['ios', 'macos'],
      files: { ios: ['apple/Views/Shared.swift#AuthSection'] },
    }, null, 2));
    wf(dir2, 'contracts/capabilities/CAP_THEME.json', JSON.stringify({
      schema_version: 1,
      id: 'CAP_THEME',
      title: 'Theme section owner',
      applicable_platforms: ['ios', 'macos'],
      files: { macos: ['apple/Views/Shared.swift#ThemeSection'] },
    }, null, 2));
    const base = commitAll(dir2, 'base');

    // Edit only ThemeSection (owned by macos) -> ios must stay required!
    wf(dir2, 'apple/Views/Shared.swift', fs.readFileSync(path.join(dir2, 'apple/Views/Shared.swift'), 'utf8').replace('"light"', '"dark"'));
    const h1 = commitAll(dir2, 'theme');
    const cfg2 = loadSpinaConfig(dir2).config;
    const c1 = runClassify(dir2, cfg2, { base, head: h1 });
    assert.deepEqual(c1.obligations.map((o) => o.capability_id), ['CAP_THEME']);
    assert.deepEqual(c1.obligations[0].origin_platforms, ['macos']);
    assert.deepEqual(c1.obligations[0].required_platforms, ['ios']);

    // Edit both AuthSection and ThemeSection -> disjoint per-capability anchors!
    wf(dir2, 'apple/Views/Shared.swift', fs.readFileSync(path.join(dir2, 'apple/Views/Shared.swift'), 'utf8').replace('"a"', '"b"').replace('"dark"', '"dim"'));
    const h2 = commitAll(dir2, 'both');
    const c2 = runClassify(dir2, cfg2, { base: h1, head: h2 });
    const authObl = c2.obligations.find((o) => o.capability_id === 'CAP_AUTH');
    const themeObl = c2.obligations.find((o) => o.capability_id === 'CAP_THEME');
    assert.deepEqual(authObl.symbol_anchors, ['apple/Views/Shared.swift#AuthSection.render']);
    assert.deepEqual(themeObl.symbol_anchors, ['apple/Views/Shared.swift#ThemeSection.render']);
  } finally {
    fs.rmSync(dir2, { recursive: true, force: true });
  }
});

test('W4 audit R1 regressions: Swift/Kotlin/TS parser edge cases (extension remainder, class func, wrapped ->/:, ctor, mod leak, ns extends, JSX space, require/import, init order)', () => {
  // Swift: extension computed var change sets topLevelChanged=true; `class func` is method; wrapped `->` stays parsed; prev `private var` does not leak
  const extDiff = diffLangSymbols(
    'a.swift',
    'struct Auth { func r() {} }\nextension Auth { var x: Int { 1 }\nfunc g() {} }\n',
    'struct Auth { func r() {} }\nextension Auth { var x: Int { 2 }\nfunc g() {} }\n',
  );
  assert.equal(extDiff.topLevelChanged, true);

  const sw = extractLangSymbols('a.swift', [
    'class AlphaStore {',
    '  private var count: Int = 0',
    '  func render()',
    '    -> Int { return count }',
    '  class func reset() { }',
    '}',
    '',
  ].join('\n'));
  assert.ok(sw.symbols.some((s) => s.qualifiedName === 'AlphaStore.render' && s.exported));
  assert.ok(sw.symbols.some((s) => s.qualifiedName === 'AlphaStore.reset' && s.kind === 'method' && s.exported));

  // Kotlin: wrapped `:` superclass, `@Inject constructor`, no modifier leak from `private var`
  const kt = extractLangSymbols('a.kt', [
    'class DroidStore @Inject constructor(private val repo: Repo) :',
    '  ViewModel() {',
    '  private var count = 0',
    '  fun render() { count++ }',
    '}',
    '',
  ].join('\n'));
  assert.ok(kt.types.some((t) => t.name === 'DroidStore' && t.extendsOrImplements.includes('ViewModel')));
  assert.ok(kt.symbols.some((s) => s.qualifiedName === 'DroidStore.render' && s.exported));

  // TS: namespace-qualified extends, constructor param property, dynamic import/require, superclass change, JSX space, init order
  const ts = extractLangSymbols('a.ts', [
    "import * as stores from './WebStore';",
    'export class Sub extends stores.WebStore {',
    '  constructor(public count = 0, readonly id = "1") { super(); }',
    '  load() { return require("react").createElement("div") || import("vue"); }',
    '}',
    '',
  ].join('\n'));
  assert.ok(ts.types[0].extendsOrImplements.includes('WebStore'));
  assert.deepEqual(ts.fields.map((f) => f.name), ['count']);
  assert.ok(ts.imports.includes('react'));
  assert.ok(ts.imports.includes('vue'));

  const supDiff = diffLangSymbols(
    'a.tsx',
    'export class ErrorBoundary extends React.Component<{}, {}> { render() { return null; } }\nexport function renderTheme() { return 1; }\n',
    'export class ErrorBoundary extends React.PureComponent<{}, {}> { render() { return null; } }\nexport function renderTheme() { return 2; }\n',
  );
  assert.ok(supDiff.touched.includes('ErrorBoundary'));
  assert.ok(supDiff.touched.includes('renderTheme'));

  const jsxDiff = diffLangSymbols(
    'a.tsx',
    'export function Auth({ name }) { return <Card>{name} signed in</Card>; }\n',
    'export function Auth({ name }) { return <Card>{name}signed in</Card>; }\n',
  );
  assert.deepEqual(jsxDiff.touched, ['Auth']);

  const orderDiff = diffLangSymbols(
    'a.ts',
    'export const auth = registerAuth();\ninstallRoutes();\nexport function renderTheme() { return 1; }\n',
    'installRoutes();\nexport const auth = registerAuth();\nexport function renderTheme() { return 2; }\n',
  );
  assert.equal(orderDiff.topLevelChanged, true);
});

test('W4 audit R2 regressions: import alias cluster, per-platform symbol ownership, wrapped binary +, C# private method, ratchet-cli readErrors', () => {
  // (a) Import alias `import { WebStore as Base } from './WebStore'; class Sub extends Base`
  const dir = mkTemp('spina-w4-r2-');
  try {
    wf(dir, 'spina.toml', baseToml({ ratchetMode: 'v2', platforms: ['web'] }));
    writeMinimalSchema(dir);
    const methods = (n, pfx) => Array.from({ length: n }, (_, i) => `${pfx}${i}() { return ${i}; }`).join('\n');
    wf(dir, 'web/WebStore.ts', `export class WebStore {\n${methods(15, 'base')}\n}\n`);
    wf(dir, 'web/alias-probe.ts', `export class AliasProbe extends Base {\n${methods(12, 'ext')}\n}\nimport { WebStore as Base } from './WebStore';\n`);
    const cfg = loadSpinaConfig(dir).config;
    const grp = scanStoreClustersV2(dir, cfg).clusters.get('web:WebStore');
    assert.equal(grp.metrics.public_methods, 27);
    assert.equal(checkOneOwnerRatchet(dir, cfg).ok, false);

    // (e) ratchetInit / ratchetStatus / ratchetTighten fail closed on unreadable v2 files
    const badDir = mkTemp('spina-w4-r2-err-');
    try {
      wf(badDir, 'spina.toml', baseToml({ ratchetMode: 'v2', platforms: ['macos'] }));
      writeMinimalSchema(badDir);
      const unred = path.join(badDir, 'apple/AuthProbe.swift');
      fs.mkdirSync(path.dirname(unred), { recursive: true });
      fs.writeFileSync(unred, 'extension AStore { func x() {} }\n', { mode: 0o000 });
      try {
        // Skip only when running as root where chmod 000 stays readable.
        let canRead = false;
        try { fs.readFileSync(unred); canRead = true; } catch {}
        if (!canRead) {
          assert.equal(ratchetInit(badDir).ok, false);
          wf(badDir, 'spina.toml', baseToml({ ratchetMode: 'v2', ratchetFile: 'spina.ratchet.json', platforms: ['macos'] }));
          wf(badDir, 'spina.ratchet.json', JSON.stringify({ schema_version: 2, store_clusters: { 'apple:AStore': { public_methods: 30 } }, go_files: {} }));
          assert.equal(ratchetStatus(badDir).ok, false);
          assert.equal(ratchetTighten(badDir).ok, false);
        }
      } finally {
        try { fs.chmodSync(unred, 0o644); } catch {}
      }
    } finally {
      fs.rmSync(badDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // (b) Same capability mapping ios: Shared.swift#IOSSettings and macos: Shared.swift#MacSettings
  const dir2 = mkTemp('spina-w4-r2-plat-');
  try {
    initGit(dir2);
    wf(dir2, 'spina.toml', baseToml({ ownership: true, platforms: ['macos', 'ios'] }));
    writeMinimalSchema(dir2);
    wf(dir2, 'apple/Shared.swift', 'struct IOSSettings { func r() -> Int { 1 } }\nstruct MacSettings { func r() -> Int { 1 } }\n');
    wf(dir2, 'contracts/capabilities/SETTINGS.json', JSON.stringify({
      schema_version: 1,
      id: 'SETTINGS',
      title: 'Shared settings per platform',
      applicable_platforms: ['ios', 'macos'],
      files: {
        ios: ['apple/Shared.swift#IOSSettings'],
        macos: ['apple/Shared.swift#MacSettings'],
      },
    }, null, 2));
    const base = commitAll(dir2, 'base');
    wf(dir2, 'apple/Shared.swift', 'struct IOSSettings { func r() -> Int { 1 } }\nstruct MacSettings { func r() -> Int { 2 } }\n');
    const head = commitAll(dir2, 'mac only');
    const cls = runClassify(dir2, loadSpinaConfig(dir2).config, { base, head });
    assert.deepEqual(cls.obligations[0].origin_platforms, ['macos']);
    assert.deepEqual(cls.obligations[0].required_platforms, ['ios']);
  } finally {
    fs.rmSync(dir2, { recursive: true, force: true });
  }

  // (c) Wrapping binary `+` or `=` onto the next line preserves statement count
  const s1 = extractLangSymbols('a.swift', 'class S { func f() { let x = a + b } }').symbols.find((s) => s.name === 'f');
  const s2 = extractLangSymbols('a.swift', 'class S { func f() { let x = a\n  + b } }').symbols.find((s) => s.name === 'f');
  const s3 = extractLangSymbols('a.swift', 'class S { func f() { let x\n  = a + b } }').symbols.find((s) => s.name === 'f');
  assert.equal(s1.statementCount, s2.statementCount);
  assert.equal(s1.statementCount, s3.statementCount);

  // (f) Object.prototype symbol names (`toString`, `constructor`) never crash ownership manifest validation
  const protoDir = mkTemp('spina-w4-proto-');
  try {
    wf(protoDir, 'spina.toml', baseToml({ ownership: true, platforms: ['web'] }));
    writeMinimalSchema(protoDir);
    wf(protoDir, 'web/WebStore.ts', 'export function toString() { return "x"; }\nexport function constructor() {}\n');
    wf(protoDir, 'contracts/capabilities/PROTO.json', JSON.stringify({
      schema_version: 1,
      id: 'PROTO',
      title: 'Prototype symbol names',
      applicable_platforms: ['web'],
      files: { web: ['web/WebStore.ts#toString', 'web/WebStore.ts#constructor'] },
    }, null, 2));
    const g = buildOwnershipGraph(protoDir, loadSpinaConfig(protoDir).config);
    assert.equal(g.ok, true, g.errors.join('; '));
  } finally {
    fs.rmSync(protoDir, { recursive: true, force: true });
  }

  // (d) Private C# method with return type between `private` and method name stays non-exported
  const cs = extractLangSymbols('a.cs', 'public class VaultStore { private async Task<bool> ApplySnapshot() { return true; } public void Open() {} }');
  assert.equal(cs.symbols.find((s) => s.name === 'ApplySnapshot').exported, false);
  assert.equal(cs.symbols.find((s) => s.name === 'Open').exported, true);
});
