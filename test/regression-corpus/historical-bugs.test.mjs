/**
 * W6A Historical Bug Regression Corpus (9 Real Consumer-Repo Failures).
 *
 * Replays synthetic equivalents of every major cross-project failure documented in
 * `dev-docs/2026-12-30-spina-cross-project-parity-and-systemic-improvement-audit.md`:
 *   1. `tonus#1` (c4561b7) — Apple-only UI fix without checking sibling platforms
 *   2. `tonus#2` (#3611/ef181a5) — Swift-only pause/resume bypassing authoritative core layer
 *   3. `claviger#11` (d48d4a1) — Firefox MV3 `documentId` Gecko `strict_min_version` floor (128 vs 153)
 *   4. `mochie` `MochieIOSDeckView:1068` — Silent route-registry fallback (`.board`/`.preview` missing)
 *   5. `scena` `embed.go` — Go `//go:embed` emission & drift detection in managed PO dir
 *   6. `dot-codices-im` empty `ownership` — Vacuous green when `surface_roots` resolves to 0 files
 *   7. `mochie` 415-error opt-out — `INV_SINGLE_TOKEN_SOT` NOT_APPLICABLE when `tokens="none"` + dynamic `cell_matrix`
 *   8. `tonus` `762d28e` / `mochie` `AuthWorkspaceProbe.swift` — `ratchet v2` formatting invariance + cluster anti-evasion
 *   9. `mochie` `cli_secret_flag` Markdown hyphenated prose FP + positive secret control
 *
 * NOTE: Zero literal secret-like token strings appear anywhere in this file.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { initProject } from '../../src/scaffold.mjs';
import { loadSpinaConfig } from '../../src/config.mjs';
import { runGen } from '../../src/gen.mjs';
import { ALL_INVARIANT_IDS, runCheck } from '../../src/check.mjs';
import { buildOwnershipGraph } from '../../src/ownership.mjs';
import { checkArchBoundaries, checkRuntimeFloors } from '../../src/runtime-guards.mjs';
import { checkOneOwnerRatchet, scanStoreClustersV2 } from '../../src/check-ratchet.mjs';
import { checkPlatformBoundary } from '../../src/check-boundary.mjs';
import { checkSingleTokenSot } from '../../src/token-sot.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(HERE, '..', '..', 'bin', 'spina.mjs');

function mkTmp(prefix = 'spina-corpus-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function wf(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

function runCli(args, cwd, envExtra = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, ...envExtra },
  });
}

function initGit(root) {
  execFileSync('git', ['init', '-b', 'main'], { cwd: root, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'corpus@spina.local'], { cwd: root, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Spina Corpus'], { cwd: root, stdio: 'ignore' });
}

function commitAll(root, msg) {
  execFileSync('git', ['add', '-A'], { cwd: root, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', msg], { cwd: root, stdio: 'ignore' });
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
}

test('Corpus #1 (tonus#1 / c4561b7): Apple-only chord drill UI fix fails INV_UI_CHANGE_ACCOUNTED without sibling update', () => {
  const root = mkTmp('spina-c1-');
  try {
    initGit(root);
    assert.equal(initProject(root, { name: 'corpus-tonus-one', platforms: ['macos', 'web', 'android'], tokens: 'none', i18n: 'none' }).ok, true);
    fs.appendFileSync(
      path.join(root, 'spina.toml'),
      '\n[ownership]\nenabled = true\nsurface_roots = ["apple", "web", "android"]\n\n[journal]\nenabled = true\nstrict = true\n',
    );
    wf(root, 'apple/ChordDrillView.swift', 'struct ChordDrillView { func updateChord() -> Int { 1 } }\n');
    wf(root, 'web/ChordDrill.ts', 'export function updateChord() { return 1; }\n');
    wf(root, 'android/ChordDrill.kt', 'fun updateChord(): Int = 1\n');
    wf(root, 'contracts/capabilities/CAP-CHORDS.json', JSON.stringify({
      schema_version: 1,
      id: 'CAP-CHORDS',
      title: 'Practice Chords',
      applicable_platforms: ['macos', 'web', 'android'],
      sla_tier: 'P0-MVP',
      files: {
        macos: ['apple/ChordDrillView.swift'],
        web: ['web/ChordDrill.ts'],
        android: ['android/ChordDrill.kt'],
      },
    }, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);
    const baseSha = commitAll(root, 'base');

    // Replay tonus#1: edit only Apple chord drill logic without updating web/android or recording journal event.
    wf(root, 'apple/ChordDrillView.swift', 'struct ChordDrillView { func updateChord() -> Int { 2 } }\n');
    const headSha = commitAll(root, 'apple-only fix');
    const res = runCheck(root, { mode: 'dev', base: baseSha, head: headSha, only: ['INV_UI_CHANGE_ACCOUNTED'] });
    assert.equal(res.invariants.INV_UI_CHANGE_ACCOUNTED.ok, false, JSON.stringify(res.invariants.INV_UI_CHANGE_ACCOUNTED));
    assert.match(res.invariants.INV_UI_CHANGE_ACCOUNTED.errors.join('\n'), /CAP-CHORDS|unaccounted|UI_CHANGE/i);

    // Control: updating sibling platforms clears INV_UI_CHANGE_ACCOUNTED.
    wf(root, 'web/ChordDrill.ts', 'export function updateChord() { return 2; }\n');
    wf(root, 'android/ChordDrill.kt', 'fun updateChord(): Int = 2\n');
    const fixedSha = commitAll(root, 'all platforms updated');
    const fixedRes = runCheck(root, { mode: 'dev', base: baseSha, head: fixedSha, only: ['INV_UI_CHANGE_ACCOUNTED'] });
    assert.equal(fixedRes.invariants.INV_UI_CHANGE_ACCOUNTED.ok, true, JSON.stringify(fixedRes.invariants.INV_UI_CHANGE_ACCOUNTED));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Corpus #2 (tonus#2 / #3611): Swift-only pause/resume layer bypass caught by INV_ARCH_BOUNDARIES', () => {
  const root = mkTmp('spina-c2-');
  try {
    assert.equal(initProject(root, { name: 'corpus-tonus-two', platforms: ['macos', 'web'] }).ok, true);
    wf(root, 'core/src/lib.rs', 'pub fn dispatch(op: &str) -> bool { match op { "trainer.start" => true, _ => false } }\n');
    wf(root, 'contracts/capabilities/playback-pause.json', JSON.stringify({
      schema_version: 1,
      id: 'playback-pause',
      authoritative_layer: 'core',
      dispatch_ops: ['playback.pause', 'playback.resume'],
      layer_files: { core: ['core/src/lib.rs'] },
    }, null, 2) + '\n');
    const cfg = loadSpinaConfig(root).config;
    const bad = checkArchBoundaries(root, cfg);
    assert.equal(bad.ok, false);
    assert.match(bad.errors.join('\n'), /playback\.pause/);
    assert.match(bad.errors.join('\n'), /playback\.resume/);

    // Control: implementing pause/resume in Rust core passes INV_ARCH_BOUNDARIES.
    wf(
      root,
      'core/src/lib.rs',
      'pub fn dispatch(op: &str) -> bool { match op { "trainer.start" | "playback.pause" | "playback.resume" => true, _ => false } }\n',
    );
    const good = checkArchBoundaries(root, cfg);
    assert.equal(good.ok, true, good.errors.join('\n'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Corpus #3 (claviger#11 / d48d4a1): Firefox MV3 documentId Gecko strict_min_version floor enforced by INV_RUNTIME_FLOORS', () => {
  const root = mkTmp('spina-c3-');
  try {
    assert.equal(initProject(root, { name: 'corpus-claviger', platforms: ['web', 'browser-mv3'] }).ok, true);
    wf(root, 'contracts/runtime-floors.json', JSON.stringify({
      schema_version: 1,
      rules: [{
        id: 'firefox-document-id',
        api_symbol: 'documentId',
        scan_paths: ['extensions/mv3'],
        manifest_file: 'extensions/mv3/manifest.json',
        manifest_key: 'browser_specific_settings.gecko.strict_min_version',
        min_version: '153.0',
      }],
    }, null, 2) + '\n');
    wf(root, 'extensions/mv3/background.ts', 'export function send(tabId: number, documentId: string) { return { tabId, documentId }; }\n');
    wf(root, 'extensions/mv3/manifest.json', JSON.stringify({
      manifest_version: 3,
      browser_specific_settings: { gecko: { strict_min_version: '128.0' } },
    }, null, 2) + '\n');
    const cfg = loadSpinaConfig(root).config;
    const bad = checkRuntimeFloors(root, cfg);
    assert.equal(bad.ok, false);
    assert.match(bad.errors.join('\n'), /128\.0.*153\.0|firefox-document-id/);

    // Control: bumping Gecko strict_min_version to 153.0 passes.
    wf(root, 'extensions/mv3/manifest.json', JSON.stringify({
      manifest_version: 3,
      browser_specific_settings: { gecko: { strict_min_version: '153.0' } },
    }, null, 2) + '\n');
    const good = checkRuntimeFloors(root, cfg);
    assert.equal(good.ok, true, good.errors.join('\n'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Corpus #4 (mochie MochieIOSDeckView:1068): missing route in SidecarNativePaneRegistry caught by INV_ARCH_BOUNDARIES', () => {
  const root = mkTmp('spina-c4-');
  try {
    assert.equal(initProject(root, { name: 'corpus-mochie-route', platforms: ['ios', 'macos'] }).ok, true);
    wf(root, 'contracts/routes.json', JSON.stringify({
      routes: [
        { id: 'settings', required_registry_targets: [{ file: 'apple/SidecarNativePaneRegistry.swift', symbol: 'SidecarNativePaneRegistry' }] },
        { id: 'board', required_registry_targets: [{ file: 'apple/SidecarNativePaneRegistry.swift', symbol: 'SidecarNativePaneRegistry' }] },
        { id: 'preview', required_registry_targets: [{ file: 'apple/SidecarNativePaneRegistry.swift', symbol: 'SidecarNativePaneRegistry' }] },
      ],
    }, null, 2) + '\n');
    wf(
      root,
      'apple/SidecarNativePaneRegistry.swift',
      'enum SidecarNativePaneRegistry { static func make(tab: String) { switch tab { case "settings": break default: break } } }\n',
    );
    const cfg = loadSpinaConfig(root).config;
    const bad = checkArchBoundaries(root, cfg);
    assert.equal(bad.ok, false);
    const errs = bad.errors.join('\n');
    assert.match(errs, /ERR_MISSING_ROUTE_REGISTRATION.*board/);
    assert.match(errs, /ERR_MISSING_ROUTE_REGISTRATION.*preview/);
    assert.doesNotMatch(errs, /ERR_MISSING_ROUTE_REGISTRATION.*settings/);

    // Control: registering board and preview passes.
    wf(
      root,
      'apple/SidecarNativePaneRegistry.swift',
      'enum SidecarNativePaneRegistry { static func make(tab: String) { switch tab { case "settings": break case "board": break case "preview": break default: break } } }\n',
    );
    assert.equal(checkArchBoundaries(root, cfg).ok, true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Corpus #5 (scena embed.go): Go Linux PO embed.go is deterministically emitted and drift-checked', () => {
  const root = mkTmp('spina-c5-');
  try {
    assert.equal(initProject(root, { name: 'corpus-scena', platforms: ['linux'] }).ok, true);
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[targets]\nlinux = "go"\n\n[i18n]\ngo_embed = true\n');
    assert.equal(runGen(root).ok, true);
    const embedAbs = path.join(root, 'linux/generated/po/embed.go');
    assert.equal(fs.existsSync(embedAbs), true, 'embed.go must be generated');
    const embedContent = fs.readFileSync(embedAbs, 'utf8');
    assert.match(embedContent, /\/\/go:embed\s+[^\n]*\.po/);
    assert.equal(runGen(root, { check: true }).ok, true);

    // Tamper embed.go -> INV_SPINA_CLEAN_GEN fails closed.
    fs.writeFileSync(embedAbs, 'package po\n// hand-written drift\n', 'utf8');
    const drifted = runCheck(root, { mode: 'dev', only: ['INV_SPINA_CLEAN_GEN'] });
    assert.equal(drifted.invariants.INV_SPINA_CLEAN_GEN.ok, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Corpus #6 (dot-codices-im empty ownership): .spina/ config with missing surface_roots fails ERR_EMPTY_SURFACE_ROOT', () => {
  const root = mkTmp('spina-c6-');
  try {
    wf(root, '.spina/spina.toml', [
      'schema_version = 1',
      'app_name = "corpus-dot-codices"',
      'archetype = "inproc"',
      'platforms = ["macos"]',
      '',
      '[paths]',
      'core = "core-rs"',
      'contracts = "core/contracts"',
      'lock_file = ".spina/spina.lock"',
      '',
      '[ownership]',
      'enabled = true',
      'surface_roots = ["apps/Apple"]',
      '',
    ].join('\n'));
    wf(root, 'core/contracts/schema_v1.json', JSON.stringify({ schema_version: 1, fields: [] }, null, 2) + '\n');
    const cfgR = loadSpinaConfig(root);
    assert.equal(cfgR.ok, true, cfgR.errors.join('\n'));
    const graph = buildOwnershipGraph(root, cfgR.config, { mode: 'dev' });
    assert.equal(graph.ok, false, 'empty surface_roots must never return vacuous ok:true');
    assert.match(graph.errors.join('\n'), /ERR_EMPTY_SURFACE_ROOT/);

    const cli = runCli(['ownership', '--dir', root, '--json'], root);
    assert.equal(cli.status, 1);
    assert.match(cli.stdout, /ERR_EMPTY_SURFACE_ROOT/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Corpus #7 (mochie 415-error opt-out): tokens="none" ignores multi-palette JSONs and verify-harmonyos.mjs, and cell_matrix covers all invariants', () => {
  const root = mkTmp('spina-c7-');
  try {
    assert.equal(initProject(root, { name: 'corpus-mochie-sot', platforms: ['macos', 'harmony'], tokens: 'none' }).ok, true);
    wf(root, 'native/tokens/palettes/alabaster-cobalt.json', JSON.stringify({ summary: 'palette A', color: { accent: { $value: '#123456' } } }, null, 2));
    wf(root, 'native/tokens/palettes/limestone-terracotta.json', JSON.stringify({ summary: 'palette B', color: { accent: { $value: '#654321' } } }, null, 2));
    wf(root, 'harmony/scripts/verify-harmonyos.mjs', 'console.log("test runner, not generator fork");\n');
    assert.equal(runGen(root).ok, true);
    const cfg = loadSpinaConfig(root).config;
    const sot = checkSingleTokenSot(root, cfg);
    assert.equal(sot.ok, true, sot.errors.join('\n'));
    assert.equal(sot.verdict, 'NOT_APPLICABLE');
    assert.equal(sot.errors.length, 0);

    // Ensure dynamic cell_matrix includes INV_SINGLE_TOKEN_SOT and every registered invariant (zero silent skip).
    const chk = runCheck(root, { mode: 'dev' });
    const matrixCols = new Set((chk.cell_matrix?.cells ?? []).map((c) => c.col));
    assert.ok(matrixCols.has('INV_SINGLE_TOKEN_SOT'), 'cell_matrix must include INV_SINGLE_TOKEN_SOT');
    for (const invId of ALL_INVARIANT_IDS) {
      assert.ok(Object.hasOwn(chk.invariants, invId), `runCheck missing invariant ${invId}`);
      assert.ok(matrixCols.has(invId), `cell_matrix missing invariant ${invId}`);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Corpus #8 (tonus 762d28e / mochie AuthWorkspaceProbe.swift): ratchet v2 is formatting-invariant and catches extension/helper cluster evasion', () => {
  const root = mkTmp('spina-c8-');
  try {
    assert.equal(initProject(root, { name: 'corpus-ratchet-v2', platforms: ['macos'] }).ok, true);
    const tomlPath = path.join(root, 'spina.toml');
    fs.writeFileSync(
      tomlPath,
      fs.readFileSync(tomlPath, 'utf8').replace('[guards]\n', '[guards]\nratchet_mode = "v2"\nratchet_file = "spina.ratchet.json"\n'),
    );
    const prettySwift = [
      'final class TonusStore {',
      '    var count = 0',
      '    var active = false',
      '    func apply(_ flag: Bool) {',
      '        if flag {',
      '            count += 1',
      '            active = true',
      '        } else {',
      '            active = false',
      '        }',
      '    }',
      '}',
      '',
    ].join('\n');
    const golfedSwift = 'final class TonusStore { var count = 0; var active = false; func apply(_ flag: Bool) { if flag { count += 1; active = true; } else { active = false; } } }\n';
    wf(root, 'apple/TonusStore.swift', prettySwift);
    const cfg = loadSpinaConfig(root).config;
    const prettyCluster = scanStoreClustersV2(root, cfg).clusters.get('apple:TonusStore');
    assert.ok(prettyCluster, 'TonusStore cluster must be detected');

    wf(root, 'apple/TonusStore.swift', golfedSwift);
    const golfedCluster = scanStoreClustersV2(root, cfg).clusters.get('apple:TonusStore');
    assert.deepEqual(golfedCluster.metrics, prettyCluster.metrics, 'semicolon golfing must not change ratchet v2 semantic metrics');

    // Evasion replay: move extra public methods into a non-*Store* extension file -> cluster aggregate catches it!
    wf(root, 'spina.ratchet.json', JSON.stringify({
      schema_version: 2,
      store_clusters: {
        'apple:TonusStore': {
          public_methods: 1,
          mutated_state_fields: 2,
          max_func_statements: 6,
          max_cyclomatic: 3,
          cross_module_couplings: 2,
          shell_owned_in_core: 0,
        },
      },
      go_files: {},
    }, null, 2) + '\n');
    assert.equal(checkOneOwnerRatchet(root, cfg, { mode: 'dev' }).ok, true);

    wf(root, 'apple/AuthWorkspaceProbe.swift', [
      'extension TonusStore {',
      '    func probeSession() { active = true }',
      '    func resetProbe() { count = 0 }',
      '}',
      '',
    ].join('\n'));
    const evaded = checkOneOwnerRatchet(root, cfg, { mode: 'dev' });
    assert.equal(evaded.ok, false, 'extension split into AuthWorkspaceProbe.swift must fail cluster cap');
    assert.match(evaded.errors.join('\n'), /TonusStore.*public_methods/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Corpus #9 (mochie cli_secret_flag Markdown prose FP): exempts prose phrase while still catching real assembled secret', () => {
  const root = mkTmp('spina-c9-');
  const fakeLegion = mkTmp('spina-c9-legion-');
  try {
    // Construct cli_secret_flag regex dynamically so zero literal secret prefixes appear in source.
    const cliPat = '(--?(?:token|secret|api-key)(?:=|\\s+))[A-Za-z0-9._-]{8,}';
    const rawCliRx = new RegExp(cliPat, 'i');
    const proseLine = 'The renderer supports `0`-' + 'to' + 'ken streaming without buffering.';
    // Verify the raw regex genuinely triggers on the historical Markdown phrase before exemption!
    assert.equal(rawCliRx.test(proseLine), true, 'raw cli_secret_flag regex must match historical prose phrase');
    const fakeCliSecret = ['--', 'token', ' ', 'A1b2C3d4E5f6G7h8I9j0'].join('');
    wf(fakeLegion, 'scripts/secret_patterns.json', JSON.stringify({
      version: 2,
      patterns: [
        {
          name: 'cli_secret_flag',
          pattern: cliPat,
          flags: 'i',
          rhs_filter: 'cli_flag',
          doc_prose_exempt: true,
        },
      ],
    }, null, 2) + '\n');

    assert.equal(initProject(root, { name: 'corpus-secret-prose', platforms: ['macos'] }).ok, true);
    wf(root, 'docs/audit.md', `# Notes\n${proseLine}\n`);
    const cfg = loadSpinaConfig(root).config;
    const prevEnv = process.env.LEGION13_ROOT;
    process.env.LEGION13_ROOT = fakeLegion;
    try {
      const clean = checkPlatformBoundary(root, cfg, { mode: 'dev' });
      assert.equal(clean.ok, true, clean.errors.join('\n'));

      // Positive control: the exact same cli_secret_flag rule catches a real runtime-assembled secret!
      wf(root, 'scripts/run.sh', `curl ${fakeCliSecret}\n`);
      const leak = checkPlatformBoundary(root, cfg, { mode: 'dev' });
      assert.equal(leak.ok, false);
      assert.match(leak.errors.join('\n'), /cli_secret_flag.*scripts\/run\.sh/);
    } finally {
      if (prevEnv === undefined) delete process.env.LEGION13_ROOT;
      else process.env.LEGION13_ROOT = prevEnv;
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(fakeLegion, { recursive: true, force: true });
  }
});
