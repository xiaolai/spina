import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { defaultAdaptiveDoc } from '../src/invariants/adaptive.mjs';
import { checkAdaptive } from '../src/invariants/check-adaptive.mjs';
import { checkRtAndWiringIsolation } from '../src/invariants/check-rt-wiring.mjs';
import { loadSpinaConfig, validateAndExpandConfig } from '../src/kernel/config.mjs';
import { isManagedOutputPath } from '../src/kernel/constants.mjs';
import { formatSpinaToml } from '../src/kernel/hash.mjs';
import { hashCoreSources } from '../src/kernel/hash-abi.mjs';
import { runGen } from '../src/emitters/gen.mjs';
import { runCheck } from '../src/invariants/check.mjs';
import { parseToml } from '../src/kernel/toml.mjs';

function mkTmp(prefix = 'spina-paths-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function wf(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function seedBrownfieldClaviger(root) {
  wf(root, 'spina.toml', [
    'schema_version = 1',
    'app_name = "claviger"',
    'archetype = "inproc"',
    'platforms = ["macos", "ios", "android", "harmony", "windows", "linux", "web"]',
    '',
    '[paths]',
    'apple = "apps/apple"',
    'android = "apps/android"',
    'harmony = "apps/harmonyos"',
    'windows = "apps/desktop/windows-winui"',
    'linux = "apps/desktop/linux"',
    'web = "apps/web"',
    '',
    '[core]',
    'bridge = "cabi-bytes"',
    'audio_rt = false',
    '',
    '[adaptive]',
    'enabled = true',
    '',
    '[contracts]',
    'tokens = "dtcg"',
    'i18n = "json"',
    'schema = "json-lossless"',
    '',
  ].join('\n'));
  wf(root, 'contracts/tokens.json', JSON.stringify({
    $schema: 'https://tr.designtokens.org/format/2025.10',
    space: { sm: { $value: '8px', $type: 'dimension' } },
    radius: { sm: { $value: '6px', $type: 'dimension' } },
    shadow: { sm: { $value: '2px', $type: 'dimension' } },
    fontSize: { body: { $value: '14px', $type: 'dimension' } },
    motion: { fast: { $value: '150ms', $type: 'duration' } },
    color: {
      light: { primary: { $value: '#175DDC', $type: 'color' } },
      dark: { primary: { $value: '#3B82F6', $type: 'color' } },
    },
  }, null, 2) + '\n');
  wf(root, 'contracts/schema_v1.json', JSON.stringify({
    schema_version: 1,
    settings: { autoLock: { owner: 'core', type: 'bool', default: true } },
  }, null, 2) + '\n');
  wf(root, 'contracts/adaptive.json', JSON.stringify(defaultAdaptiveDoc(['android', 'harmony']), null, 2) + '\n');
  wf(root, 'contracts/i18n/en.json', JSON.stringify({ 'app.title': 'Claviger' }, null, 2) + '\n');
  wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify({ 'app.title': 'Claviger' }, null, 2) + '\n');
  wf(root, 'contracts/surfaces.json', JSON.stringify({ commands: ['vault.ping'] }, null, 2) + '\n');
  wf(root, 'core/src/lib.rs', 'pub fn ping() -> &\'static str { "vault.ping" }\n');
  wf(root, 'apps/web/src/app.ts', 'export const cmd = "vault.ping";\n');
}

test('[paths] emits all generated outputs under configured brownfield roots and passes clean-gen + round-trip', () => {
  const root = mkTmp();
  try {
    seedBrownfieldClaviger(root);
    const gen = runGen(root);
    assert.equal(gen.ok, true, JSON.stringify(gen.errors));
    for (const rel of [
      'core/include/spina_kernel.h',
      'core/generated/spina_defaults.rs',
      'apps/apple/Generated/SpinaTokens.generated.swift',
      'apps/apple/Generated/SpinaAdaptive.generated.swift',
      'apps/apple/Generated/Localizable.xcstrings',
      'apps/android/generated/SpinaAdaptive.generated.kt',
      'apps/android/generated/res/values/strings.xml',
      'apps/harmonyos/generated/SpinaTokens.generated.ets',
      'apps/harmonyos/entry/src/main/resources/base/element/color.json',
      'apps/harmonyos/entry/src/main/resources/dark/element/color.json',
      'apps/desktop/windows-winui/Generated/SpinaTokens.generated.xaml',
      'apps/desktop/windows-winui/Generated/SpinaAdaptive.generated.cs',
      'apps/desktop/windows-winui/Generated/SpinaKernelBridge.g.cs',
      'apps/desktop/linux/generated/spina-adaptive.generated.css',
      'apps/desktop/linux/generated/spina_adaptive.rs',
      'apps/web/generated/spina-adaptive.generated.ts',
      'apps/web/generated/i18n.generated.json',
    ]) {
      assert.ok(fs.existsSync(path.join(root, rel)), `expected generated file ${rel}`);
    }
    for (const old of ['apple', 'android', 'harmony', 'windows', 'linux', 'web']) {
      assert.equal(fs.existsSync(path.join(root, old)), false, `unexpected top-level ${old}/ dir`);
    }
    assert.equal(runGen(root, { check: true }).ok, true);

    const cfg = loadSpinaConfig(root).config;
    const rt = formatSpinaToml(cfg);
    assert.match(rt, /\[paths\]/);
    const reparsed = validateAndExpandConfig(parseToml(rt));
    assert.equal(reparsed.ok, true, JSON.stringify(reparsed.errors));
    assert.deepEqual(reparsed.config.paths, cfg.paths);

    // Backwards compatibility: default config omits [paths] completely.
    const def = validateAndExpandConfig({ schema_version: 1, app_name: 'plain', archetype: 'inproc', platforms: ['macos', 'web'] });
    assert.equal(def.ok, true);
    assert.doesNotMatch(formatSpinaToml(def.config), /\[paths\]/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('[paths] enforces cleanGen, adaptive hardcode guard, HarmonyOS DTO boundary, store ceiling, and shell purity under apps/*', () => {
  const root = mkTmp();
  try {
    seedBrownfieldClaviger(root);
    assert.equal(runGen(root).ok, true);
    const tcAll = { macos: true, ios: true, android: true, harmony: true, windows: true, linux: true, web: true };

    const clean = runCheck(root, { mode: 'dev', toolchains: tcAll });
    assert.equal(clean.invariants.INV_SPINA_CLEAN_GEN.ok, true, JSON.stringify(clean.invariants.INV_SPINA_CLEAN_GEN.errors));
    assert.equal(clean.invariants.INV_ONE_OWNER_RATCHET.ok, true, JSON.stringify(clean.invariants.INV_ONE_OWNER_RATCHET.errors));
    assert.equal(clean.invariants.INV_RT_AND_WIRING_ISOLATION.ok, true, JSON.stringify(clean.invariants.INV_RT_AND_WIRING_ISOLATION.errors));
    assert.equal(clean.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.ok, true, JSON.stringify(clean.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors));
    assert.equal(clean.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.ok, true, JSON.stringify(clean.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.errors));

    // Inject violations across brownfield apps/* paths
    wf(root, 'apps/apple/Generated/stray.swift', '// stray\n');
    wf(root, 'apps/desktop/windows-winui/Bad.cs', 'class B { string f = AnalyticsInfo.VersionInfo.DeviceFamily; }\n');
    wf(root, 'apps/desktop/linux/src/bad.rs', 'fn f() { monitor.geometry(); }\n');
    wf(root, 'apps/harmonyos/entry/src/main/ets/dto/BadDTO.ets', 'export interface BadDTO { x: any; }\n');
    wf(root, 'apps/desktop/windows-winui/BigVaultStore.cs', Array.from({ length: 501 }, (_, i) => `int v${i} = ${i};`).join('\n') + '\n');
    wf(root, 'apps/desktop/windows-winui/BadTcc.cs', '// packaging/macos-tcc/libclavigerd.dylib\n');
    wf(root, 'apps/web/src/impure.ts', 'const db = require("better-sqlite3");\n');

    const bad = runCheck(root, { mode: 'dev', toolchains: tcAll });
    assert.equal(bad.invariants.INV_SPINA_CLEAN_GEN.ok, false);
    assert.match(bad.invariants.INV_SPINA_CLEAN_GEN.errors.join('\n'), /apps\/apple\/Generated\/stray\.swift/);
    assert.equal(bad.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.ok, false);
    const surfaces = new Set(bad.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.findings.map((f) => f.surface));
    assert.ok(surfaces.has('windows') && surfaces.has('linux'));
    assert.equal(bad.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.ok, false);
    assert.match(bad.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors.join('\n'), /BadDTO.*@Sendable/);
    assert.match(bad.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors.join('\n'), /windows-winui\/BadTcc\.cs/);
    assert.equal(bad.invariants.INV_ONE_OWNER_RATCHET.ok, false);
    assert.match(bad.invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /BigVaultStore\.cs.*501 LOC/);
    assert.equal(bad.invariants.INV_RT_AND_WIRING_ISOLATION.ok, false);
    assert.match(bad.invariants.INV_RT_AND_WIRING_ISOLATION.errors.join('\n'), /shell-purity.*apps\/web\/src\/impure\.ts/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('[paths] rejects traversal, absolute paths, slashes, unknown keys, overlapping/duplicate roots, and symlinks', () => {
  const base = (paths) => validateAndExpandConfig({
    schema_version: 1, app_name: 'demo', archetype: 'inproc', platforms: ['macos', 'linux', 'windows'], paths,
  });
  assert.equal(base({ windows: '../outside' }).ok, false);
  assert.equal(base({ windows: 'apps/../win' }).ok, false);
  assert.equal(base({ windows: '/abs/win' }).ok, false);
  assert.equal(base({ windows: 'apps\\win' }).ok, false);
  assert.equal(base({ windows: 'apps/win/' }).ok, false);
  assert.equal(base({ bogus_root: 'apps/bogus' }).ok, false);
  assert.equal(base({ windows: 'apps/same', linux: 'apps/same' }).ok, false);
  assert.equal(base({ windows: 'apps/desktop', linux: 'apps/desktop/linux' }).ok, false);
  assert.equal(base({ windows: 'Apps/Win', linux: 'apps/win' }).ok, false);
  assert.equal(base({ windows: 'contracts/win' }).ok, false);
  assert.equal(base({ windows: '.git/hooks' }).ok, false);
  assert.equal(base({ apple: 'generated' }).ok, false);
  assert.equal(base({ apple: 'generated/apple' }).ok, false);
  assert.equal(isManagedOutputPath('generated/ffi-coverage.json', { paths: { apple: 'generated' } }), true);
  assert.equal(isManagedOutputPath('generated/ffi-profile.json', { paths: { apple: 'generated' } }), true);

  const root = mkTmp();
  try {
    const out = path.join(root, 'outside');
    const repo = path.join(root, 'repo');
    fs.mkdirSync(out, { recursive: true });
    fs.mkdirSync(path.join(repo, 'apps'), { recursive: true });
    fs.symlinkSync(out, path.join(repo, 'apps/winlink'));
    wf(repo, 'spina.toml', 'schema_version = 1\napp_name = "demo"\narchetype = "inproc"\nplatforms = ["windows"]\n[paths]\nwindows = "apps/winlink"\n');
    const cfg = loadSpinaConfig(repo);
    assert.equal(cfg.ok, false);
    assert.match(cfg.errors.join('\n'), /Symlink rejected/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('[paths] codex R1 regressions: root-move cleanup, precedence, stale shell wiring, generated subpath, and relocated core hash', () => {
  const root = mkTmp();
  try {
    // 1. Relocating apple root cleans unmodified old artifacts and flags stale ones in checkCleanGen.
    seedBrownfieldClaviger(root);
    assert.equal(runGen(root).ok, true);
    const oldTokenPath = path.join(root, 'apps/apple/Generated/SpinaTokens.generated.swift');
    assert.ok(fs.existsSync(oldTokenPath));
    const tomlPath = path.join(root, 'spina.toml');
    fs.writeFileSync(tomlPath, fs.readFileSync(tomlPath, 'utf8').replace('apple = "apps/apple"', 'apple = "clients/apple"'));
    const staleCheck = runGen(root, { check: true });
    assert.equal(staleCheck.ok, false);
    assert.match(staleCheck.errors.join('\n'), /Obsolete generated artifact remains on disk: apps\/apple\/Generated\/SpinaTokens\.generated\.swift/);
    assert.equal(runGen(root).ok, true);
    assert.equal(fs.existsSync(oldTokenPath), false, 'old apps/apple artifact should be cleaned after root move');
    assert.ok(fs.existsSync(path.join(root, 'clients/apple/Generated/SpinaTokens.generated.swift')));

    // Local edits in obsolete relocated file block deletion.
    fs.appendFileSync(path.join(root, 'clients/apple/Generated/SpinaTokens.generated.swift'), '// local edit\n');
    fs.writeFileSync(tomlPath, fs.readFileSync(tomlPath, 'utf8').replace('apple = "clients/apple"', 'apple = "apps/apple"'));
    const blocked = runGen(root);
    assert.equal(blocked.ok, false);
    assert.match(blocked.errors.join('\n'), /locally edited/);

    // 2. Configured android="apple/android" beats legacy apple/ prefix in INV_ADAPTIVE_NO_DEVICE_HARDCODE.
    const r2 = mkTmp();
    try {
      seedBrownfieldClaviger(r2);
      wf(r2, 'spina.toml', fs.readFileSync(path.join(r2, 'spina.toml'), 'utf8').replace('android = "apps/android"', 'android = "apple/android"'));
      wf(r2, 'apple/android/Bad.kt', 'class B { val f = Build.MANUFACTURER }\n');
      const res2 = checkAdaptive(r2, loadSpinaConfig(r2).config);
      assert.equal(res2.ok, false);
      assert.equal(res2.findings[0].surface, 'android');

      // 3. Stale apple/Old.swift does NOT satisfy wiring when apple="apps/apple".
      wf(r2, 'apple/Old.swift', 'let x = "vault.ping"\n');
      fs.rmSync(path.join(r2, 'apps/web/src/app.ts'), { force: true });
      const res3 = checkRtAndWiringIsolation(r2, loadSpinaConfig(r2).config);
      assert.equal(res3.ok, false);
      assert.match(res3.errors.join('\n'), /vault\.ping.*unwired/);

      // 4. Mapping apple="apps/generated/apple" still enforces wiring & adaptive checks.
      wf(r2, 'spina.toml', fs.readFileSync(path.join(r2, 'spina.toml'), 'utf8').replace('apple = "apps/apple"', 'apple = "apps/generated/apple"'));
      wf(r2, 'apps/generated/apple/Shell.swift', 'let x = "vault.ping"\nlet y = UIDevice.current.userInterfaceIdiom\n');
      const cfg4 = loadSpinaConfig(r2).config;
      assert.equal(checkRtAndWiringIsolation(r2, cfg4).ok, true);
      assert.equal(checkAdaptive(r2, cfg4).ok, false);

      // 5. Relocated core & core_rt affect hashCoreSources and exclude generated core outputs.
      wf(r2, 'spina.toml', fs.readFileSync(path.join(r2, 'spina.toml'), 'utf8').replace('web = "apps/web"', 'web = "apps/web"\ncore = "crates/core"\ncore_rt = "crates/rt"'));
      const cfg5 = loadSpinaConfig(r2).config;
      wf(r2, 'crates/core/src/lib.rs', 'pub fn a() {}\n');
      wf(r2, 'crates/rt/src/lib.rs', 'pub fn b() {}\n');
      const h0 = hashCoreSources(r2, cfg5);
      wf(r2, 'crates/core/generated/spina_defaults.rs', '// gen\n');
      wf(r2, 'crates/core/include/spina_kernel.h', '// gen\n');
      assert.equal(hashCoreSources(r2, cfg5), h0, 'generated files under relocated core must be excluded');
      wf(r2, 'crates/core/src/lib.rs', 'pub fn a() { let _ = 1; }\n');
      const h1 = hashCoreSources(r2, cfg5);
      assert.notEqual(h1, h0, 'edits under relocated core must change hashCoreSources');
      wf(r2, 'crates/rt/src/lib.rs', 'pub fn b() { let _ = 2; }\n');
      assert.notEqual(hashCoreSources(r2, cfg5), h1, 'edits under relocated core_rt must change hashCoreSources');
    } finally {
      fs.rmSync(r2, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
