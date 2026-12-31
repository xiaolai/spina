/**
 * W5 Comprehensive Test Suite — ABI strict-platforms & exit codes 0/2/3,
 * committed hermetic `contracts/abi-index.json`, `native_port` & `browser-mv3`/`cli`
 * surfaces, `contracts/dispatch_ops.json`, `contracts/capabilities.json` wired to
 * `INV_EVIDENCE_COVERAGE`, `--mode pr`, `[runtime_floors]` (`claviger#11`),
 * `authoritative_layer` + `required_registry_targets` (`tonus#1/#2`, route registry drop),
 * and 0.5.x/0.6.x backward compatibility.
 *
 * NOTE: Zero literal secret-like token strings anywhere in this file.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ALL_PLATFORMS, ALL_SURFACES, CABI_BYTES_ABI_VERSION, CABI_BYTES_SYMBOLS } from '../src/kernel/constants.mjs';
import { runCommand } from '../src/cli/main.mjs';
import { loadSpinaConfig } from '../src/kernel/config.mjs';
import { hashAbiSurface } from '../src/kernel/hash-abi.mjs';
import { hashContractsDir, formatSpinaToml } from '../src/kernel/hash.mjs';
import { initProject, addPlatforms } from '../src/emitters/scaffold.mjs';
import { runGen } from '../src/emitters/gen.mjs';
import { runCheck } from '../src/invariants/check.mjs';
import { runImpact } from '../src/proofs/impact.mjs';
import { runGate } from '../src/proofs/gate.mjs';
import { buildGateReceipt } from '../src/kernel/lifecycle.mjs';
import { buildAbi, buildCargoArgs, verifyAbi } from '../src/invariants/abi.mjs';
import { peExportsMatch } from '../src/invariants/cell-matrix.mjs';
import { compareVersions, checkRuntimeFloors } from '../src/invariants/runtime-floors.mjs';
import { checkArchBoundaries } from '../src/invariants/arch-boundaries.mjs';
import { checkDispatchOps } from '../src/invariants/dispatch-ops.mjs';
import { runEvidence } from '../src/proofs/evidence.mjs';


function mkTmp(prefix = 'spina-w5-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function wf(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

function runCli(args, cwd) {
  return runCommand(args, { cwd });
}

function initGit(root) {
  execFileSync('git', ['init', '-b', 'main'], { cwd: root, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'test@spina.local'], { cwd: root, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Spina Test'], { cwd: root, stdio: 'ignore' });
}

function commitAll(root, msg) {
  execFileSync('git', ['add', '-A'], { cwd: root, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', msg], { cwd: root, stdio: 'ignore' });
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
}

test('W5 (1): abi verify exit codes 0/2/3, --strict-platforms, native_port mode, browser-mv3/cli surfaces, and hermetic abi-index.json', () => {
  const root = mkTmp();
  try {
    assert.equal(ALL_PLATFORMS.length, 8);
    assert.ok(ALL_SURFACES.includes('browser-mv3'));
    assert.ok(ALL_SURFACES.includes('cli'));

    assert.equal(initProject(root, { name: 'w5abi', platforms: ['macos', 'android', 'web'] }).ok, true);
    // Missing manifest -> exit 2
    const miss = runCli(['abi', 'verify', '--dir', root, '--json'], root);
    assert.equal(miss.status, 2, miss.stdout + miss.stderr);
    assert.equal(JSON.parse(miss.stdout).exit_code, 2);

    // Enable browser-mv3, cli, and mark android as native_port in spina.toml
    const tomlPath = path.join(root, 'spina.toml');
    const orig = fs.readFileSync(tomlPath, 'utf8');
    fs.writeFileSync(
      tomlPath,
      orig.replace('platforms = ["macos", "android", "web"]', 'platforms = ["macos", "android", "web", "browser-mv3", "cli"]')
        + '\n[abi]\nindex_file = "contracts/abi-index.json"\n\n[abi.platform_modes]\nandroid = "native_port"\n',
    );
    const cfgR = loadSpinaConfig(root);
    assert.equal(cfgR.ok, true, cfgR.errors.join('; '));
    // Round-trip formatSpinaToml preserves [abi] and [abi.platform_modes]
    const formatted = formatSpinaToml(cfgR.config);
    assert.match(formatted, /\[abi\]/);
    assert.match(formatted, /index_file = "contracts\/abi-index\.json"/);
    assert.match(formatted, /\[abi\.platform_modes\]/);
    assert.match(formatted, /android = "native_port"/);
    assert.equal(runGen(root).ok, true);

    // Build web cdylib + emit hermetic contracts/abi-index.json
    const built = runCli(['abi', 'build', '--platforms', 'web', '--emit-index', '--dir', root, '--json'], root);
    assert.equal(built.status, 0, built.stdout + built.stderr);
    const idxAbs = path.join(root, 'contracts/abi-index.json');
    assert.ok(fs.existsSync(idxAbs));
    const idxDoc = JSON.parse(fs.readFileSync(idxAbs, 'utf8'));
    assert.equal(idxDoc.schema_version, 1);
    assert.equal(idxDoc.manifest_version, 2);
    assert.equal(idxDoc.platforms.android.mode, 'native_port');
    assert.equal(idxDoc.platforms.web.mode, 'cabi-bytes');
    assert.equal(Object.hasOwn(idxDoc, 'generated_at'), false);

    // Ordinary verify passes (exit 0) even with macos unprovisioned; android is native_port (not unprovisioned!)
    const okPartial = runCli(['abi', 'verify', '--dir', root, '--json'], root);
    assert.equal(okPartial.status, 0, okPartial.stdout);
    const pJson = JSON.parse(okPartial.stdout);
    assert.equal(pJson.exit_code, 0);
    assert.deepEqual(pJson.verified, ['web']);
    assert.ok(pJson.native_port_platforms.includes('android'));
    assert.ok(pJson.native_port_platforms.includes('browser-mv3'));
    assert.ok(pJson.native_port_platforms.includes('cli'));
    assert.deepEqual(pJson.unprovisioned.map((u) => u.platform), ['macos']);

    // --strict-platforms fails closed with exit 3 citing macos (NOT android/browser-mv3/cli!)
    const strictFail = runCli(['abi', 'verify', '--strict-platforms', '--dir', root, '--json'], root);
    assert.equal(strictFail.status, 3, strictFail.stdout);
    const sJson = JSON.parse(strictFail.stdout);
    assert.equal(sJson.ok, false);
    assert.equal(sJson.exit_code, 3);
    assert.equal(sJson.status, 'UNPROVISIONED');
    assert.deepEqual(sJson.missing_required, ['macos']);

    // Remove gitignored generated/abi-verified.json -> falls back cleanly to committed hermetic contracts/abi-index.json
    fs.rmSync(path.join(root, 'generated/abi-verified.json'));
    const viaIdx = runCli(['abi', 'verify', '--dir', root, '--json'], root);
    assert.equal(viaIdx.status, 0, viaIdx.stdout);
    assert.equal(JSON.parse(viaIdx.stdout).manifest_source, 'contracts/abi-index.json');
    assert.equal(JSON.parse(viaIdx.stdout).artifact_modes.web, 'digest_only');

    // --strict-platforms on abi-index.json also returns exit 3 when macos missing
    assert.equal(runCli(['abi', 'verify', '--strict-platforms', '--dir', root, '--json'], root).status, 3);

    // Cell matrix marks android/browser-mv3/cli cabi_x_platform as NOT_APPLICABLE (not silently dropped!)
    const chk = runCheck(root, { mode: 'dev', toolchains: { macos: true, android: true, web: true, 'browser-mv3': true, cli: true }, skipEvidence: true });
    const cabiAndroid = chk.cell_matrix.cells.filter((c) => c.axis === 'cabi_x_platform' && c.col === 'android');
    assert.equal(cabiAndroid.length, CABI_BYTES_SYMBOLS.length);
    assert.ok(cabiAndroid.every((c) => c.status === 'NOT_APPLICABLE' && /native_port/.test(c.reason)));
    const cabiWeb = chk.cell_matrix.cells.filter((c) => c.axis === 'cabi_x_platform' && c.col === 'web');
    assert.ok(cabiWeb.every((c) => c.status === 'PASS'));

    // Tamper stale abi-index.json -> exit 2
    idxDoc.abi_surface_sha256 = '0'.repeat(64);
    fs.writeFileSync(idxAbs, JSON.stringify(idxDoc, null, 2) + '\n');
    const staleIdx = runCli(['abi', 'verify', '--dir', root, '--json'], root);
    assert.equal(staleIdx.status, 2, staleIdx.stdout);

    // Banned timestamp key in abi-index.json -> exit 2
    const freshDomains = hashContractsDir(root, cfgR.config).domains;
    fs.writeFileSync(idxAbs, JSON.stringify({
      schema_version: 1,
      manifest_version: 2,
      abi_version: CABI_BYTES_ABI_VERSION,
      abi_sha256: freshDomains.abi_sha256,
      schema_sha256: freshDomains.schema_sha256,
      abi_surface_sha256: hashAbiSurface(root, cfgR.config),
      generated_at: '2026-12-30T00:00:00Z',
      platforms: { android: { mode: 'native_port' } },
    }));
    assert.equal(runCli(['abi', 'verify', '--index', 'contracts/abi-index.json', '--dir', root, '--json'], root).status, 2);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W5 (1b): stale generated/abi-verified.json is NEVER masked by a valid contracts/abi-index.json', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'abimask', platforms: ['web'] }).ok, true);
    assert.equal(buildAbi(root, { platforms: ['web'], emitIndex: true }).ok, true);
    // Corrupt local generated/abi-verified.json while contracts/abi-index.json remains valid.
    wf(root, 'generated/abi-verified.json', JSON.stringify({ manifest_version: 2, abi_version: 1, abi_sha256: '0'.repeat(64), schema_sha256: '0'.repeat(64), abi_surface_sha256: '0'.repeat(64), platforms: {} }));
    const res = verifyAbi(root, { strictPlatforms: true });
    assert.equal(res.ok, false);
    assert.equal(res.exit_code, 2);
    assert.equal(res.manifest_source, 'generated/abi-verified.json');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W5 (2): contracts/dispatch_ops.json scans Swift/C#/Go wrappers vs prod callers and catches wrapped_unused + unwrapped', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'w5ops', platforms: ['macos', 'windows', 'linux'] }).ok, true);
    wf(root, 'contracts/dispatch_ops.json', JSON.stringify({
      schema_version: 1,
      strict: false,
      ops: [
        { op: 'subtitle.parse', namespace: 'subtitle', owner: 'core', required_platforms: ['macos', 'windows', 'linux'] },
        { op: 'ratings.import_gzip', namespace: 'ratings', owner: 'core', required_platforms: ['macos', 'windows', 'linux'] },
        { op: 'watch_history.save_atomic', namespace: 'watch_history', owner: 'core', required_platforms: ['macos', 'windows', 'linux'] },
      ],
    }, null, 2));

    // macOS Swift bridge: wraps subtitle.parse (called), ratings.import_gzip (unused), omits watch_history.save_atomic
    wf(root, 'apple/Sources/CoreBridge.swift', [
      'public final class CoreBridge {',
      '  public func parseSubtitle(_ s: String) -> String {',
      '    return spina_kernel_dispatch("subtitle.parse")',
      '  }',
      '  public func importRatings() {',
      '    _ = spina_kernel_dispatch("ratings.import_gzip")',
      '  }',
      '  // watch_history.save_atomic mentioned only in comment',
      '}',
    ].join('\n'));
    wf(root, 'apple/Sources/PlayerView.swift', 'func run(b: CoreBridge) { _ = b.parseSubtitle("x") }\n');
    // Test file calling importRatings MUST NOT count as prod caller!
    wf(root, 'apple/Tests/CoreBridgeTests.swift', 'func testImp(b: CoreBridge) { b.importRatings() }\n');

    // Windows C# bridge: wraps & calls all 3
    wf(root, 'windows/Services/CoreKernelService.cs', [
      'public class CoreKernelService {',
      '  public void ParseSub() { Dispatch("subtitle.parse"); }',
      '  public void ImportGz() { Dispatch("ratings.import_gzip"); }',
      '  public void SaveHist() { Dispatch("watch_history.save_atomic"); }',
      '}',
    ].join('\n'));
    wf(root, 'windows/Views/MainPage.cs', 'class MainPage { void Go(CoreKernelService k) { k.ParseSub(); k.ImportGz(); k.SaveHist(); } }\n');

    // Linux Go bridge: wraps subtitle.parse (called) and watch_history.save_atomic (unused)
    wf(root, 'linux/internal/coreabi/kernel.go', [
      'package coreabi',
      'func (k *Kernel) ParseSubtitle() { k.Dispatch("subtitle.parse") }',
      'func (k *Kernel) SaveHistory() { k.Dispatch("watch_history.save_atomic") }',
    ].join('\n'));
    wf(root, 'linux/internal/ui/view.go', 'package ui\nfunc Render(k *Kernel) { k.ParseSubtitle() }\n');

    const cfg = loadSpinaConfig(root).config;
    const devRes = checkDispatchOps(root, cfg, { mode: 'dev' });
    assert.equal(devRes.ok, true);
    assert.equal(devRes.platforms.macos.wrapped_ratio, '2/3');
    assert.equal(devRes.platforms.macos.called_ratio, '1/3');
    assert.deepEqual(devRes.platforms.macos.wrapped_unused, ['ratings.import_gzip']);
    assert.deepEqual(devRes.platforms.macos.unwrapped, ['watch_history.save_atomic']);
    assert.equal(devRes.platforms.windows.called_ratio, '3/3');
    assert.equal(devRes.platforms.linux.wrapped_ratio, '2/3');
    assert.equal(devRes.platforms.linux.called_ratio, '1/3');
    assert.deepEqual(devRes.platforms.linux.wrapped_unused, ['watch_history.save_atomic']);
    assert.deepEqual(devRes.platforms.linux.unwrapped, ['ratings.import_gzip']);

    // In --mode pr (and strict/release), missing prod callers FAIL CLOSED!
    const prRes = checkDispatchOps(root, cfg, { mode: 'pr' });
    assert.equal(prRes.ok, false);
    assert.equal(prRes.verdict, 'FAIL');
    assert.match(prRes.errors.join('\n'), /macos.*1\/3/);
    assert.match(prRes.errors.join('\n'), /linux.*1\/3/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W5 (2b): DISPATCH_CALL_RE matches C# Dispatch<T>(, DispatchData(, and sibling languages while rejecting comments/false positives', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, {
      name: 'w5csgen',
      platforms: ['windows', 'macos', 'linux', 'web', 'android'],
    }).ok, true);
    wf(root, 'contracts/dispatch_ops.json', JSON.stringify({
      schema_version: 1,
      strict: false,
      ops: [
        { op: 'cs.simple', namespace: 'cs', owner: 'core', required_platforms: ['windows'] },
        { op: 'cs.nullable', namespace: 'cs', owner: 'core', required_platforms: ['windows'] },
        { op: 'cs.nested', namespace: 'cs', owner: 'core', required_platforms: ['windows'] },
        { op: 'cs.deep', namespace: 'cs', owner: 'core', required_platforms: ['windows'] },
        { op: 'cs.tuple', namespace: 'cs', owner: 'core', required_platforms: ['windows'] },
        { op: 'cs.expr', namespace: 'cs', owner: 'core', required_platforms: ['windows'] },
        { op: 'cs.data', namespace: 'cs', owner: 'core', required_platforms: ['windows'] },
        { op: 'cs.unused_wrap', namespace: 'cs', owner: 'core', required_platforms: ['windows'] },
        { op: 'neg.comment', namespace: 'neg', owner: 'core', required_platforms: ['windows'] },
        { op: 'neg.const', namespace: 'neg', owner: 'core', required_platforms: ['windows'] },
        { op: 'neg.queue', namespace: 'neg', owner: 'core', required_platforms: ['windows'] },
        { op: 'neg.helper', namespace: 'neg', owner: 'core', required_platforms: ['windows'] },
        { op: 'neg.prefix', namespace: 'neg', owner: 'core', required_platforms: ['windows'] },
        { op: 'neg.compare', namespace: 'neg', owner: 'core', required_platforms: ['windows'] },
        { op: 'neg.ternary', namespace: 'neg', owner: 'core', required_platforms: ['windows'] },
        { op: 'neg.unclosed', namespace: 'neg', owner: 'core', required_platforms: ['windows'] },
        { op: 'sib.swift', namespace: 'sib', owner: 'core', required_platforms: ['macos'] },
        { op: 'sib.go', namespace: 'sib', owner: 'core', required_platforms: ['linux'] },
        { op: 'sib.ts', namespace: 'sib', owner: 'core', required_platforms: ['web'] },
        { op: 'sib.kt', namespace: 'sib', owner: 'core', required_platforms: ['android'] },
      ],
    }, null, 2));

    // Non-bridge filename on purpose to verify DISPATCH_CALL_RE triggers bridge detection for Dispatch<T>( / DispatchData(.
    wf(root, 'windows/Models/KernelAdapter.cs', [
      'using System.Collections.Generic;',
      'public class KernelAdapter {',
      '  private const string InertConst = "neg.const";',
      '  public Foo Simple() => Dispatch<NavigationDecisionResult>("cs.simple", new {});',
      '  public Foo.Bar? NullableNs() {',
      '    return Dispatch<global::My.Ns.Foo.Bar?>("cs.nullable", new {});',
      '  }',
      '  public Dictionary<string, List<Foo.Bar?>> Nested() {',
      '    return Dispatch<Dictionary<string, List<Foo.Bar?>>>("cs.nested", new {});',
      '  }',
      '  public Result Deep() {',
      '    return Dispatch<Result<Dictionary<string, List<int?>>, Err>>("cs.deep", new {});',
      '  }',
      '  public (string, int?) TupleAndArray() {',
      '    _ = Dispatch<Foo[]?>("cs.tuple", new {});',
      '    return Dispatch<(string Key, int? Value)>("cs.tuple", new {});',
      '  }',
      '  public ClearRes ExprBody(string id) =>',
      '    Dispatch<ClearRes>("cs.expr", new { id });',
      '  public void DataCall() {',
      '    var d = DispatchData("cs.data", new {});',
      '  }',
      '  public void UnusedWrap() {',
      '    _ = Dispatch<Foo.Bar?>("cs.unused_wrap", new {});',
      '  }',
      '  public void Negatives(int Dispatch, int a, int b, int c) {',
      '    // Dispatch<Foo>("neg.comment", new {});',
      '    /* DispatchData("neg.comment"); */',
      '    string literal = "DispatchData(\\"neg.const\\")";',
      '    DispatchQueue("neg.queue");',
      '    DispatchData_Helper("neg.helper");',
      '    MyDispatch<Foo>("neg.prefix");',
      '    if (Dispatch < a && b > (c)) Foo("neg.compare");',
      '    if (Dispatch < a ? b : c > (c)) Foo("neg.ternary");',
      '    var x = Dispatch<aaaaaaaaaaaaaaaaaaaaaaaaaaaa<bbbbbbbbbbbbbbbbbbbbbbbbbbbb; Foo("neg.unclosed");',
      '  }',
      '}',
    ].join('\n'));
    wf(root, 'windows/Views/MainPage.cs', [
      'class MainPage {',
      '  void Run(KernelAdapter k) {',
      '    k.Simple();',
      '    k.NullableNs();',
      '    k.Nested();',
      '    k.Deep();',
      '    k.TupleAndArray();',
      '    k.ExprBody("1");',
      '    k.DataCall();',
      '  }',
      '}',
    ].join('\n'));

    // Sibling languages: Swift, Go, TS, Kotlin
    wf(root, 'apple/Sources/Bridge.swift', 'final class Bridge { func go() { _ = dispatch(op: "sib.swift") } }\nfunc main(b: Bridge) { b.go() }\n');
    wf(root, 'linux/internal/app/call.go', 'package app\nfunc callOp() { CallDispatch("sib.go") }\nfunc run() { callOp() }\n');
    wf(root, 'web/src/client.ts', 'export function callOp() { return dispatch<string | null>("sib.ts"); }\nexport function run() { return callOp(); }\n');
    wf(root, 'android/src/Bridge.kt', 'fun callOp() { dispatch<String>("sib.kt") }\nfun main() { callOp() }\n');

    const cfg = loadSpinaConfig(root).config;
    const t0 = Date.now();
    const res = checkDispatchOps(root, cfg, { mode: 'dev' });
    const elapsedMs = Date.now() - t0;
    assert.ok(elapsedMs < 2000, `expected fast scan without ReDoS, took ${elapsedMs}ms`);
    assert.equal(res.ok, true);

    const win = res.platforms.windows;
    assert.deepEqual(win.wrapped_ops, [
      'cs.data',
      'cs.deep',
      'cs.expr',
      'cs.nested',
      'cs.nullable',
      'cs.simple',
      'cs.tuple',
      'cs.unused_wrap',
    ]);
    assert.deepEqual(win.called_ops, [
      'cs.data',
      'cs.deep',
      'cs.expr',
      'cs.nested',
      'cs.nullable',
      'cs.simple',
      'cs.tuple',
    ]);
    assert.deepEqual(win.wrapped_unused, ['cs.unused_wrap']);
    assert.deepEqual(win.unwrapped, [
      'neg.comment',
      'neg.compare',
      'neg.const',
      'neg.helper',
      'neg.prefix',
      'neg.queue',
      'neg.ternary',
      'neg.unclosed',
    ]);

    assert.equal(res.platforms.macos.called_ratio, '1/1');
    assert.equal(res.platforms.linux.called_ratio, '1/1');
    assert.equal(res.platforms.web.called_ratio, '1/1');
    assert.equal(res.platforms.android.called_ratio, '1/1');

    // Strict/PR mode fails closed on the negative controls + wrapped_unused
    const prRes = checkDispatchOps(root, cfg, { mode: 'pr' });
    assert.equal(prRes.ok, false);
    assert.match(prRes.errors.join('\n'), /windows.*wrapped=8\/16, called=7\/16/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W5 (3): contracts/capabilities.json wires cleanly into INV_EVIDENCE_COVERAGE and rejects duplicate IDs with coverage.json', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'w5caps', platforms: ['web'] }).ok, true);
    const tomlPath = path.join(root, 'spina.toml');
    fs.appendFileSync(tomlPath, '\n[evidence_targets.web-smoke]\ncommand = "node -e \\"process.exit(0)\\""\nplatform = "web"\nscope = "fixture"\n');
    wf(root, 'contracts/capabilities.json', JSON.stringify({
      schema_version: 1,
      strict: false,
      capabilities: [{
        id: 'cap.playback',
        surface: 'player',
        required: true,
        implemented: true,
        evidence_level: 'fixture',
        authoritative_layer: 'core',
        scopes: [{ platform: 'web', supported: true, targets: ['web-smoke'] }],
      }],
    }, null, 2));

    const chk = runCheck(root, { mode: 'dev', toolchains: { web: true } });
    assert.equal(chk.coverage.counts.declared, 1);
    assert.equal(chk.invariants.INV_EVIDENCE_COVERAGE.ok, true);
    assert.equal(chk.invariants.INV_EVIDENCE_COVERAGE.mode, 'ratchet');

    // Duplicate ID across coverage.json + capabilities.json fails closed.
    wf(root, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: false,
      capabilities: [{
        id: 'cap.playback',
        required: true,
        implemented: true,
        evidence_level: 'fixture',
        scopes: [{ platform: 'web', supported: true, targets: ['web-smoke'] }],
      }],
    }));
    const dupChk = runCheck(root, { mode: 'dev', toolchains: { web: true } });
    assert.equal(dupChk.invariants.INV_EVIDENCE_COVERAGE.ok, false);
    assert.match(dupChk.invariants.INV_EVIDENCE_COVERAGE.errors.join('\n'), /duplicate capability id/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W5 (4): --mode pr fails closed on unexpected UNPROVISIONED cells and honors [pr].allow_unprovisioned strictly in pr (never release)', () => {
  const root = mkTmp();
  try {
    initGit(root);
    assert.equal(initProject(root, { name: 'w5pr', platforms: ['macos', 'web'] }).ok, true);
    commitAll(root, 'init');

    // No generated/abi-verified.json -> macos/web C-ABI cells are UNPROVISIONED.
    // dev mode passes with warning; pr mode FAILS CLOSED on unexpected UNPROVISIONED!
    const devRes = runCli(['check', '--mode', 'dev', '--dir', root, '--json'], root);
    assert.equal(devRes.status, 0, devRes.stdout + devRes.stderr);
    const prFail = runCli(['check', '--mode', 'pr', '--dir', root, '--json'], root);
    assert.equal(prFail.status, 1, prFail.stdout);
    const prJson = JSON.parse(prFail.stdout);
    assert.equal(prJson.ok, false);
    assert.ok(prJson.cell_matrix.counts.unexpected_unprovisioned > 0);
    assert.match(prJson.errors.join('\n'), /INV_NO_SILENT_SKIP \(pr mode\):.*unexpected UNPROVISIONED/);

    // Allow-list macos & web in [pr].allow_unprovisioned -> pr passes with UNPROVISIONED_ALLOWED,
    // while --mode release STILL FAILS CLOSED (never honors [pr].allow_unprovisioned)!
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[pr]\nallow_unprovisioned = ["macos", "web"]\n');
    const cfgR = loadSpinaConfig(root);
    assert.equal(cfgR.ok, true, cfgR.errors.join('; '));
    assert.match(formatSpinaToml(cfgR.config), /allow_unprovisioned = \["macos", "web"\]/);
    commitAll(root, 'allow unprov in pr');

    // Set SPINA_TOOLCHAINS_OVERRIDE in pr -> forbidden!
    const prEnvBad = runCommand(['check', '--mode', 'pr', '--dir', root, '--json'], {
      cwd: root, encoding: 'utf8', env: { ...process.env, SPINA_TOOLCHAINS_OVERRIDE: 'web,macos' },
    });
    assert.equal(prEnvBad.status, 1);
    assert.match(prEnvBad.stdout, /forbidden in pr checks/);

    const prAllowed = runCli(['check', '--mode', 'pr', '--only', 'INV_SPINA_CLEAN_GEN,INV_NO_SILENT_SKIP', '--dir', root, '--json'], root);
    assert.equal(prAllowed.status, 0, prAllowed.stdout + prAllowed.stderr);
    const paJson = JSON.parse(prAllowed.stdout);
    assert.equal(paJson.cell_matrix.verdict, 'UNPROVISIONED_ALLOWED');
    assert.equal(paJson.cell_matrix.counts.unexpected_unprovisioned, 0);
    assert.ok(paJson.cell_matrix.counts.expected_unprovisioned > 0);

    const relStillFails = runCli(['check', '--mode', 'release', '--dir', root, '--json'], root);
    assert.equal(relStillFails.status, 1);
    assert.match(relStillFails.stdout, /INV_NO_SILENT_SKIP \(release mode\):/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W5 (5): [runtime_floors] catches claviger#11 Firefox MV3 documentId < 153.0 and supports plist/gradle/package-swift/toml/text', () => {
  assert.equal(compareVersions('128.0', '153.0'), -1);
  assert.equal(compareVersions('153.0', '153.0'), 0);
  assert.equal(compareVersions('153.1', '153.0'), 1);
  assert.equal(compareVersions('153.0-beta.1', '153.0'), -1);
  assert.equal(compareVersions('invalid', '153.0'), null);

  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'w5rf', platforms: ['web', 'macos', 'android'] }).ok, true);
    fs.writeFileSync(
      path.join(root, 'spina.toml'),
      fs.readFileSync(path.join(root, 'spina.toml'), 'utf8')
        .replace('platforms = ["macos", "android", "web"]', 'platforms = ["macos", "android", "web", "browser-mv3"]')
        + '\n[runtime_floors]\nenabled = true\n',
    );
    wf(root, 'contracts/runtime-floors.json', JSON.stringify({
      schema_version: 1,
      rules: [
        {
          id: 'firefox-mv3-document-id',
          platform: 'browser-mv3',
          api_symbol: 'documentId',
          scan_paths: ['extensions/mv3'],
          manifest_file: 'extensions/mv3/manifest.json',
          manifest_format: 'webext-gecko',
          min_version: '153.0',
          reason: 'claviger#11: documentId requires Firefox >= 153.0',
        },
        {
          id: 'macos-swift-floor',
          platform: 'macos',
          always_check: true,
          manifest_file: 'apple/Package.swift',
          manifest_format: 'package-swift',
          manifest_key: 'macOS',
          min_version: '14.0',
        },
        {
          id: 'android-minsdk',
          platform: 'android',
          always_check: true,
          manifest_file: 'android/app/build.gradle.kts',
          manifest_format: 'gradle',
          manifest_key: 'minSdk',
          min_version: '26',
        },
      ],
    }, null, 2));

    wf(root, 'extensions/mv3/bg.js', 'chrome.tabs.sendMessage(tabId, msg, { documentId });\n');
    wf(root, 'extensions/mv3/manifest.json', JSON.stringify({
      manifest_version: 3,
      browser_specific_settings: { gecko: { strict_min_version: '128.0' } },
    }));
    wf(root, 'apple/Package.swift', 'let p = Package(name: "A", platforms: [.macOS(.v14)])\n');
    wf(root, 'android/app/build.gradle.kts', 'android { defaultConfig { minSdk = 26 } }\n');

    const cfg = loadSpinaConfig(root).config;
    const bad = checkRuntimeFloors(root, cfg);
    assert.equal(bad.ok, false);
    assert.match(bad.errors.join('\n'), /firefox-mv3-document-id.*128\.0.*below required floor 153\.0/);

    // Comment-only mention must NOT trigger
    wf(root, 'extensions/mv3/bg.js', '// future: documentId support\nchrome.tabs.sendMessage(tabId, msg);\n');
    assert.equal(checkRuntimeFloors(root, cfg).ok, true);

    // Real usage + bumped Gecko floor to 153.0 -> PASS
    wf(root, 'extensions/mv3/bg.js', 'chrome.scripting.executeScript({ target: { tabId, documentIds: [frame.documentId] } });\n');
    wf(root, 'extensions/mv3/manifest.json', JSON.stringify({
      manifest_version: 3,
      browser_specific_settings: { gecko: { strict_min_version: '153.0' } },
    }));
    const good = checkRuntimeFloors(root, cfg);
    assert.equal(good.ok, true, good.errors.join('; '));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W5 (6): INV_ARCH_BOUNDARIES catches tonus#2 shell bypass, tonus#1 sibling drift, and MochieIOSDeckView missing route registration', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'w5arch', platforms: ['macos', 'ios', 'web'] }).ok, true);
    wf(root, 'contracts/routes.json', JSON.stringify({
      schema_version: 1,
      routes: [
        {
          id: 'board',
          required_registry_targets: [
            { platform: 'ios', file: 'apple/Apps/AppIOS/SidecarNativePaneRegistry.swift', symbol: 'SidecarNativePaneRegistry', forbid_default_fallback: true },
          ],
        },
        {
          id: 'practice_pause',
          authoritative_layer: 'core',
          core_symbols: ['pause_session'],
          forbidden_shell_patterns: ['var\\s+isPaused\\s*:\\s*Bool'],
          shell_files: ['apple/Sources/PracticeStore.swift'],
        },
      ],
    }, null, 2));
    wf(root, 'contracts/capabilities/CHORD-01.json', JSON.stringify({
      schema_version: 1,
      id: 'CHORD-01',
      title: 'Chord practice sync',
      authoritative_layer: 'core',
      applicable_platforms: ['macos', 'web'],
      layer_files: {
        core: ['core/src/practice.rs'],
      },
      files: {
        macos: ['apple/Sources/ChordView.swift'],
      },
    }, null, 2));
    wf(root, 'core/src/practice.rs', 'pub fn other_fn() {}\n');
    wf(root, 'apple/Sources/ChordView.swift', 'struct ChordView {}\n');
    wf(root, 'apple/Sources/PracticeStore.swift', 'class PracticeStore { var isPaused: Bool = false }\n');
    wf(root, 'apple/Apps/AppIOS/SidecarNativePaneRegistry.swift', [
      'enum SidecarNativePaneRegistry {',
      '  static func view(for tab: String) -> String {',
      '    switch tab {',
      '    case .settings: return "Settings"',
      '    case .machines: return "Machines"',
      '    default: return "Settings"',
      '    }',
      '  }',
      '}',
    ].join('\n'));

    const cfg = loadSpinaConfig(root).config;
    const bad = checkArchBoundaries(root, cfg);
    assert.equal(bad.ok, false);
    const errText = bad.errors.join('\n');
    assert.match(errText, /ERR_MISSING_ROUTE_REGISTRATION.*board.*SidecarNativePaneRegistry/);
    assert.match(errText, /forbidden silent default fallback/);
    assert.match(errText, /core_symbol "pause_session" not found/);
    assert.match(errText, /shell layer bypass.*PracticeStore\.swift/);
    assert.match(errText, /missing sibling platform implementation\(s\) \[web\]/);

    // Fix all 3 issues -> PASS!
    wf(root, 'core/src/practice.rs', 'pub fn pause_session() {}\n');
    wf(root, 'apple/Sources/PracticeStore.swift', 'class PracticeStore { func pause() { bridge.pause() } }\n');
    wf(root, 'apple/Apps/AppIOS/SidecarNativePaneRegistry.swift', [
      'enum SidecarNativePaneRegistry {',
      '  static func view(for tab: Tab) -> String {',
      '    switch tab {',
      '    case .settings: return "Settings"',
      '    case .machines: return "Machines"',
      '    case .board: return "Board"',
      '    }',
      '  }',
      '}',
    ].join('\n'));
    wf(root, 'web/src/ChordView.tsx', 'export const ChordView = () => null;\n');
    wf(root, 'contracts/capabilities/CHORD-01.json', JSON.stringify({
      schema_version: 1,
      id: 'CHORD-01',
      title: 'Chord practice sync',
      authoritative_layer: 'core',
      applicable_platforms: ['macos', 'web'],
      layer_files: {
        core: ['core/src/practice.rs'],
      },
      files: {
        macos: ['apple/Sources/ChordView.swift'],
        web: ['web/src/ChordView.tsx'],
      },
    }, null, 2));
    const good = checkArchBoundaries(root, cfg);
    assert.equal(good.ok, true, good.errors.join('; '));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W5 (7): unmodified 0.5.x/0.6.x repos keep all 3 new W5 invariants NOT_APPLICABLE with zero regression', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'w5legacy', platforms: ['web'] }).ok, true);
    const chk = runCheck(root, { mode: 'dev', toolchains: { web: true } });
    assert.equal(chk.ok, true, chk.errors.join('; '));
    assert.equal(chk.invariants.INV_DISPATCH_OPS_PARITY.verdict, 'NOT_APPLICABLE');
    assert.equal(chk.invariants.INV_RUNTIME_FLOORS.verdict, 'NOT_APPLICABLE');
    assert.equal(chk.invariants.INV_ARCH_BOUNDARIES.verdict, 'NOT_APPLICABLE');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W5 (8): Round 1 audit regressions (mode mismatch, index overwrite, addPlatforms, pr gate/receipt, impact, inert ops, expr body, ui_surfaces, missing core, print(), object routes)', () => {
  const root = mkTmp();
  try {
    initGit(root);
    assert.equal(initProject(root, { name: 'w5r1', platforms: ['macos', 'android', 'windows', 'linux', 'web'] }).ok, true);
    const tomlPath = path.join(root, 'spina.toml');
    const orig = fs.readFileSync(tomlPath, 'utf8');

    // (a) abi.index_file cannot overwrite contracts/abi.json or enter contracts/abi/
    fs.writeFileSync(tomlPath, orig + '\n[abi]\nindex_file = "contracts/abi.json"\n');
    assert.equal(loadSpinaConfig(root).ok, false);
    fs.writeFileSync(tomlPath, orig + '\n[abi]\nindex_file = "contracts/abi/abi-index.json"\n');
    assert.equal(loadSpinaConfig(root).ok, false);

    // (b) addPlatforms preserves browser-mv3 and cli
    fs.writeFileSync(tomlPath, orig.replace(
      'platforms = ["macos", "android", "windows", "linux", "web"]',
      'platforms = ["macos", "web", "browser-mv3", "cli"]',
    ) + '\n[abi]\nindex_file = "contracts/abi-index.json"\n\n[abi.platform_modes]\nandroid = "native_port"\n'.replace('android = "native_port"\n', ''));
    const added = addPlatforms(root, ['android']);
    assert.equal(added.ok, true, added.errors?.join('; '));
    assert.ok(added.platforms.includes('browser-mv3'));
    assert.ok(added.platforms.includes('cli'));
    assert.ok(added.platforms.includes('android'));

    // (c) Stale index native_port cannot exempt a platform now configured as cabi-bytes
    assert.equal(buildAbi(root, { platforms: ['web'], emitIndex: true }).ok, true);
    fs.rmSync(path.join(root, 'generated/abi-verified.json'));
    const idxAbs = path.join(root, 'contracts/abi-index.json');
    const idxDoc = JSON.parse(fs.readFileSync(idxAbs, 'utf8'));
    idxDoc.platforms.android = { mode: 'native_port' };
    fs.writeFileSync(idxAbs, JSON.stringify(idxDoc, null, 2) + '\n');
    const modeMismatch = verifyAbi(root, { requirePlatforms: ['android'] });
    assert.equal(modeMismatch.ok, false);
    assert.equal(modeMismatch.exit_code, 2);
    assert.match(modeMismatch.errors.join('\n'), /contradicts spina\.toml expected mode/);

    // (d) PR receipt honors expected/unexpected unprovisioned; gate --mode pr rejects unprovisioned evidence
    const prRecAllowed = buildGateReceipt({
      repoSha: 'a'.repeat(40),
      dirty: false,
      contractSha256: 'b'.repeat(64),
      mode: 'pr',
      checkResult: {
        ok: true,
        invariants: {},
        cell_matrix: { counts: { total: 7, pass: 0, fail: 0, not_applicable: 0, unprovisioned: 7, expected_unprovisioned: 7, unexpected_unprovisioned: 0 }, cells: [] },
      },
    });
    assert.equal(prRecAllowed.verdict, 'PASS_WITH_UNPROVISIONED');

    // (e) runtime-guards: inert string, multiline/expr-body C# wrapper, ui_surfaces glob, missing core, print("board"), object-keyed routes
    fs.writeFileSync(tomlPath, orig + '\n[ui_surfaces]\nlinux = ["linux/internal/ui/**/*.go"]\n');
    wf(root, 'contracts/dispatch_ops.json', JSON.stringify({
      schema_version: 1,
      ops: [
        { op: 'subtitle.parse', namespace: 'subtitle', owner: 'core', required_platforms: ['windows', 'linux'] },
        { op: 'ratings.clear', namespace: 'ratings', owner: 'core', required_platforms: ['windows'] },
        { op: 'web.decide', namespace: 'web', owner: 'core', required_platforms: ['windows'] },
      ],
    }));
    wf(root, 'windows/Views/MainPage.cs', 'class MainPage { const string ParseOp = "subtitle.parse"; }\n');
    wf(root, 'windows/Services/CoreKernelService.cs', [
      'class CoreKernelService {',
      '  public Task ClearExpiredRatingsCache() =>',
      '    Dispatch("ratings.clear");',
      '  public string DecideNavigation(',
      '    string url,',
      '    string mode,',
      '    bool allowExternal)',
      '  {',
      '    return Dispatch("web.decide", url, mode, allowExternal);',
      '  }',
      '}',
    ].join('\n'));
    wf(root, 'linux/internal/coreabi/kernel.go', 'package coreabi\nfunc (k *Kernel) Parse() { k.Dispatch("subtitle.parse") }\n');
    wf(root, 'linux/internal/ui/view.go', 'package ui\nfunc Show(k *Kernel) { k.Parse() }\n');
    const cfg = loadSpinaConfig(root).config;
    const opsPr = checkDispatchOps(root, cfg, { mode: 'pr' });
    assert.equal(opsPr.ok, false);
    assert.equal(opsPr.platforms.windows.wrapped_count, 2); // excludes inert const string ParseOp
    assert.equal(opsPr.platforms.windows.called_count, 0); // neither ClearExpiredRatingsCache nor DecideNavigation called!
    assert.deepEqual(opsPr.platforms.windows.wrapped_unused, ['ratings.clear', 'web.decide']);
    assert.equal(opsPr.platforms.linux.called_count, 1); // ui_surfaces did NOT hide kernel.go!

    // Object-keyed routes + print("board") + nonexistent core/dispatch_op
    wf(root, 'contracts/routes.json', JSON.stringify({
      board: {
        authoritative_layer: 'core',
        layer_files: { core: ['core/src/deleted.rs'] },
        dispatch_ops: ['missing.op'],
        required_registry_targets: [{ file: 'apple/Registry.swift', symbol: 'Registry' }],
      },
    }));
    wf(root, 'apple/Registry.swift', 'enum Registry { static func run() { print("board") } }\n');
    const archBad = checkArchBoundaries(root, cfg);
    assert.equal(archBad.ok, false);
    assert.match(archBad.errors.join('\n'), /core implementation file missing.*deleted\.rs/);
    assert.match(archBad.errors.join('\n'), /dispatch_op "missing\.op" not implemented/);
    assert.match(archBad.errors.join('\n'), /ERR_MISSING_ROUTE_REGISTRATION.*board/);

    // (f) Impact: abi-index, capabilities.json, and prod files trigger W5 guards
    wf(root, 'contracts/capabilities.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [{ id: 'cap.a', required: true, implemented: true, evidence_level: 'fixture', scopes: [{ platform: 'web', supported: true, targets: ['t-web'] }] }],
    }));
    wf(root, 'contracts/runtime-floors.json', JSON.stringify({
      schema_version: 1,
      rules: [{ id: 'rf-1', api_symbol: 'documentId', scan_paths: ['extensions/mv3'], manifest_file: 'extensions/mv3/manifest.json', min_version: '153.0' }],
    }));
    fs.appendFileSync(tomlPath, '\n[evidence_targets.t-web]\ncommand = "node -e \\"process.exit(0)\\""\nplatform = "web"\nscope = "fixture"\n');
    assert.equal(runGen(root).ok, true);
    const baseSha = commitAll(root, 'r1 base');

    // gate run --mode pr fails closed on unprovisioned required evidence target (remove stale index from (c) first)
    const savedIdx = fs.readFileSync(idxAbs, 'utf8');
    fs.rmSync(idxAbs);
    const prGate = runGate(root, { mode: 'pr' });
    assert.equal(prGate.ok, false);
    assert.match(prGate.errors.join('\n'), /INV_EVIDENCE_COVERAGE \(pr mode\):.*unexpected UNPROVISIONED/);
    fs.writeFileSync(idxAbs, savedIdx);

    // Edit only abi-index.json
    const idx2 = JSON.parse(fs.readFileSync(idxAbs, 'utf8'));
    idx2.platforms.macos = { mode: 'native_port' };
    fs.writeFileSync(idxAbs, JSON.stringify(idx2, null, 2) + '\n');
    const cAbi = commitAll(root, 'edit abi-index');
    const impAbi = runImpact(root, { base: baseSha, head: cAbi });
    assert.ok(impAbi.affected_platforms.includes('web'));
    assert.ok(impAbi.required_invariants.includes('INV_NO_SILENT_SKIP'));

    // Edit only capabilities.json -> triggers INV_SPINA_CLEAN_GEN
    const capDoc = JSON.parse(fs.readFileSync(path.join(root, 'contracts/capabilities.json'), 'utf8'));
    capDoc.capabilities[0].description = 'updated';
    fs.writeFileSync(path.join(root, 'contracts/capabilities.json'), JSON.stringify(capDoc, null, 2) + '\n');
    const cCap = commitAll(root, 'edit caps');
    const impCap = runImpact(root, { base: cAbi, head: cCap });
    assert.ok(impCap.required_invariants.includes('INV_SPINA_CLEAN_GEN'));

    // Edit only prod file -> triggers dispatch_ops, runtime_floors, arch_boundaries
    wf(root, 'linux/internal/ui/view.go', 'package ui\nfunc Show(k *Kernel) {}\n');
    const cProd = commitAll(root, 'drop call');
    const impProd = runImpact(root, { base: cCap, head: cProd });
    assert.ok(impProd.required_invariants.includes('INV_DISPATCH_OPS_PARITY'));
    assert.ok(impProd.required_invariants.includes('INV_RUNTIME_FLOORS'));
    assert.ok(impProd.required_invariants.includes('INV_ARCH_BOUNDARIES'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W5 (9): Round 2 audit regressions (case-insensitive abi.json, matrix strict abi-index, scoped pr evidence, allowlisted evidence_target, daemon/mv3 impact, inert core op, object route key)', () => {
  const root = mkTmp();
  try {
    initGit(root);
    assert.equal(initProject(root, { name: 'w5r2', platforms: ['web', 'macos'] }).ok, true);
    const tomlPath = path.join(root, 'spina.toml');
    const orig = fs.readFileSync(tomlPath, 'utf8');

    // (a) Case-insensitive contracts/ABI.json rejected
    fs.writeFileSync(tomlPath, orig + '\n[abi]\nindex_file = "contracts/ABI.json"\n');
    assert.equal(loadSpinaConfig(root).ok, false);
    fs.writeFileSync(tomlPath, orig + '\n[abi]\nindex_file = "contracts/Abi/index.json"\n');
    assert.equal(loadSpinaConfig(root).ok, false);

    // (b) Scoped check --mode pr --only INV_EVIDENCE_COVERAGE fails closed on unexpected unprovisioned target
    fs.writeFileSync(tomlPath, orig + '\n[evidence_targets.t-web]\ncommand = "node -e \\"process.exit(0)\\""\nplatform = "web"\nscope = "fixture"\n');
    wf(root, 'contracts/capabilities.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [{ id: 'cap.w', required: true, implemented: true, evidence_level: 'fixture', scopes: [{ platform: 'web', supported: true, targets: ['t-web'] }] }],
    }));
    assert.equal(runGen(root).ok, true);
    const prScopedFail = runCheck(root, { mode: 'pr', only: ['INV_EVIDENCE_COVERAGE'] });
    assert.equal(prScopedFail.ok, false);
    assert.equal(prScopedFail.invariants.INV_EVIDENCE_COVERAGE.verdict, 'FAIL');
    assert.match(prScopedFail.errors.join('\n'), /INV_EVIDENCE_COVERAGE \(pr mode\):.*unexpected UNPROVISIONED/);

    // (c) [pr].allow_unprovisioned matches evidence_target col="web:default" in cell-matrix
    fs.appendFileSync(tomlPath, '\n[pr]\nallow_unprovisioned = ["web", "macos"]\n');
    const prEvAllow = runCheck(root, { mode: 'pr' });
    assert.equal(prEvAllow.cell_matrix.counts.unexpected_unprovisioned, 0, JSON.stringify(prEvAllow.errors));

    // (d) cell-matrix rejects banned generated_at key in contracts/abi-index.json
    fs.writeFileSync(tomlPath, orig.replace('platforms = ["macos", "web"]', 'platforms = ["web"]'));
    assert.equal(buildAbi(root, { platforms: ['web'], emitIndex: true }).ok, true);
    fs.rmSync(path.join(root, 'generated/abi-verified.json'));
    const idxAbs = path.join(root, 'contracts/abi-index.json');
    const idxDoc = JSON.parse(fs.readFileSync(idxAbs, 'utf8'));
    idxDoc.generated_at = '2026-12-30T00:00:00Z';
    fs.writeFileSync(idxAbs, JSON.stringify(idxDoc, null, 2) + '\n');
    const cmBad = runCheck(root, { mode: 'dev', toolchains: { web: true }, skipEvidence: true });
    assert.ok(cmBad.cell_matrix.cells.filter((c) => c.axis === 'cabi_x_platform' && c.col === 'web').every((c) => c.status !== 'PASS'));
    fs.rmSync(idxAbs);

    // (e) Inert eprintln!/cfg(test) core op rejected; object-keyed route uses map key (not display name)
    wf(root, 'core/src/lib.rs', 'pub fn dispatch(op: &str) -> bool { eprintln!("practice.pause"); false }\n#[cfg(test)]\nmod tests { fn t() { let _ = "practice.pause" => true; } }\n');
    wf(root, 'contracts/routes.json', JSON.stringify({
      board: {
        name: 'Board',
        authoritative_layer: 'core',
        dispatch_ops: ['practice.pause'],
        required_registry_targets: [{ file: 'apple/Reg.swift', symbol: 'Reg' }],
      },
    }));
    wf(root, 'apple/Reg.swift', 'enum Reg { static func v() { switch x { case "board": break } } }\n');
    const archR2 = checkArchBoundaries(root, loadSpinaConfig(root).config);
    assert.equal(archR2.ok, false);
    assert.match(archR2.errors.join('\n'), /dispatch_op "practice\.pause" not implemented/);
    assert.doesNotMatch(archR2.errors.join('\n'), /ERR_MISSING_ROUTE_REGISTRATION.*board/);

    // Real match arm -> PASS!
    wf(root, 'core/src/lib.rs', 'pub fn dispatch(op: &str) -> bool { match op { "practice.pause" => true, _ => false } }\n');
    assert.equal(checkArchBoundaries(root, loadSpinaConfig(root).config).ok, true);

    // (f) Impact: daemon source triggers INV_ARCH_BOUNDARIES; browser-mv3 triggers INV_DISPATCH_OPS_PARITY
    fs.writeFileSync(tomlPath, orig.replace('platforms = ["macos", "web"]', 'platforms = ["macos", "web", "browser-mv3"]'));
    wf(root, 'contracts/dispatch_ops.json', JSON.stringify({
      schema_version: 1,
      ops: [{ op: 'tab.sync', namespace: 'tab', owner: 'core', required_platforms: ['browser-mv3'] }],
    }));
    wf(root, 'browser-mv3/src/background.ts', 'export function sync() { dispatch("tab.sync"); }\n');
    assert.equal(runGen(root).ok, true);
    const b1 = commitAll(root, 'mv3 base');
    wf(root, 'browser-mv3/src/background.ts', 'export function sync() {}\n');
    const c1 = commitAll(root, 'mv3 edit');
    const impMv3 = runImpact(root, { base: b1, head: c1 });
    assert.ok(impMv3.affected_platforms.includes('browser-mv3'));
    assert.ok(impMv3.required_invariants.includes('INV_DISPATCH_OPS_PARITY'));

    wf(root, 'daemon/internal/service/ping/ping.go', 'package ping\nvar x = 1\n');
    const c2 = commitAll(root, 'daemon edit');
    const impDaemon = runImpact(root, { base: c1, head: c2 });
    assert.ok(impDaemon.required_invariants.includes('INV_ARCH_BOUNDARIES'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

function buildSyntheticPe32Plus(exportNames) {
  const peOff = 0x40;
  const optOff = peOff + 24;
  const sizeOfOpt = 0xf0;
  const secOff = optOff + sizeOfOpt;
  const edataRva = 0x1000;
  const edataOff = 0x200;
  const expDirSize = 40;
  const namesTableOff = edataOff + expDirSize;
  const stringsOff = namesTableOff + exportNames.length * 4;
  let totalStrBytes = 0;
  const encoded = exportNames.map((name) => {
    const b = Buffer.from(`${name}\0`, 'ascii');
    totalStrBytes += b.length;
    return b;
  });
  const edataSize = expDirSize + exportNames.length * 4 + totalStrBytes;
  const buf = Buffer.alloc(edataOff + edataSize, 0);
  // DOS header
  buf[0] = 0x4d;
  buf[1] = 0x5a;
  buf.writeUInt32LE(peOff, 60);
  // PE signature + COFF header
  buf.writeUInt32BE(0x50450000, peOff);
  buf.writeUInt16LE(0x8664, peOff + 4); // AMD64
  buf.writeUInt16LE(1, peOff + 6); // NumberOfSections
  buf.writeUInt16LE(sizeOfOpt, peOff + 20);
  buf.writeUInt16LE(0x2022, peOff + 22); // IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE
  // Optional Header PE32+
  buf.writeUInt16LE(0x20b, optOff);
  buf.writeUInt32LE(16, optOff + 108); // NumberOfRvaAndSizes
  buf.writeUInt32LE(edataRva, optOff + 112); // Export Table RVA
  buf.writeUInt32LE(edataSize, optOff + 116); // Export Table Size
  // .edata section header
  buf.write('.edata', secOff, 'ascii');
  buf.writeUInt32LE(edataSize, secOff + 8); // VirtualSize
  buf.writeUInt32LE(edataRva, secOff + 12); // VirtualAddress
  buf.writeUInt32LE(edataSize, secOff + 16); // SizeOfRawData
  buf.writeUInt32LE(edataOff, secOff + 20); // PointerToRawData
  // IMAGE_EXPORT_DIRECTORY
  buf.writeUInt32LE(exportNames.length, edataOff + 20); // NumberOfFunctions
  buf.writeUInt32LE(exportNames.length, edataOff + 24); // NumberOfNames
  buf.writeUInt32LE(edataRva + (namesTableOff - edataOff), edataOff + 32); // AddressOfNames
  // AddressOfNames RVAs + null-terminated ASCII strings
  let cursor = stringsOff;
  for (let i = 0; i < encoded.length; i++) {
    buf.writeUInt32LE(edataRva + (cursor - edataOff), namesTableOff + i * 4);
    encoded[i].copy(buf, cursor);
    cursor += encoded[i].length;
  }
  return buf;
}

test('W5 (10): P00 regressions (C# Dispatch<T>/DispatchData, Swift do-block & domain caller, Go method value, peExportsMatch, foreign-OS tool_probes)', () => {
  // (d) Synthetic PE32+ export table parsing (positive + missing-symbol/malformed negative controls)
  const peFull = buildSyntheticPe32Plus(CABI_BYTES_SYMBOLS);
  assert.equal(peExportsMatch(peFull, CABI_BYTES_SYMBOLS), true);
  const peMissingOne = buildSyntheticPe32Plus(CABI_BYTES_SYMBOLS.slice(0, -1));
  assert.equal(peExportsMatch(peMissingOne, CABI_BYTES_SYMBOLS), false);
  assert.equal(peExportsMatch(Buffer.alloc(32), CABI_BYTES_SYMBOLS), false);

  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'w5p00', platforms: ['macos', 'windows', 'linux'] }).ok, true);
    wf(root, 'contracts/dispatch_ops.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      ops: [
        { op: 'catalog.fetch', namespace: 'catalog', owner: 'core', required_platforms: ['windows'] },
        { op: 'expr.fetch', namespace: 'expr', owner: 'core', required_platforms: ['windows'] },
        { op: 'ratings.blob', namespace: 'ratings', owner: 'core', required_platforms: ['windows'] },
        { op: 'podcast.parse', namespace: 'podcast', owner: 'core', required_platforms: ['macos'] },
        { op: 'subtitle.parse', namespace: 'subtitle', owner: 'core', required_platforms: ['macos'] },
        { op: 'podcast.parse_xiaoyuzhou_html', namespace: 'podcast', owner: 'core', required_platforms: ['linux'] },
      ],
    }, null, 2));

    // (a) C# generic Dispatch<T>( and DispatchData( inside lock (...) { ... }
    wf(root, 'windows/Services/CoreKernelService.cs', [
      'public class CoreKernelService {',
      '  private readonly object _gate = new();',
      '  public T FetchCatalog<T>() {',
      '    lock (_gate) {',
      '      return Dispatch<T>("catalog.fetch");',
      '    }',
      '  }',
      '  public byte[] GetRatingsBlob() {',
      '    lock (_gate) {',
      '      return DispatchData("ratings.blob");',
      '    }',
      '  }',
      '  public string FetchExpr(string id, long? ts = null) =>',
      '    Dispatch<string>("expr.fetch");',
      '}',
    ].join('\n'));
    wf(root, 'windows/Views/MainPage.cs', [
      'class MainPage {',
      '  void Load(CoreKernelService k) { _ = k.FetchCatalog<string>(); _ = k.GetRatingsBlob(); _ = k.FetchExpr("x"); }',
      '}',
    ].join('\n'));

    // (b) Swift `do { try bridge.dispatch(...) }` inside a func in both bridge & non-bridge domain caller
    wf(root, 'apple/Sources/CoreBridge.swift', [
      'public final class CoreBridge {',
      '  public func parseSubtitle(_ s: String) throws -> String {',
      '    do {',
      '      return try spina_kernel_dispatch("subtitle.parse")',
      '    } catch {',
      '      throw error',
      '    }',
      '  }',
      '}',
    ].join('\n'));
    wf(root, 'apple/Sources/PodcastFeedParser.swift', [
      'final class PodcastFeedParser {',
      '  func parse(_ bridge: CoreBridge) throws {',
      '    do {',
      '      _ = try bridge.dispatch("podcast.parse")',
      '    } catch {}',
      '    _ = try bridge.parseSubtitle("srt")',
      '  }',
      '}',
    ].join('\n'));

    // (c) Go method-value reference `s.kernel.ParseXiaoyuzhouHTML` with `if` block around Dispatch
    wf(root, 'linux/internal/coreabi/kernel.go', [
      'package coreabi',
      'func (k *Kernel) ParseXiaoyuzhouHTML() {',
      '  if k != nil {',
      '    k.Dispatch("podcast.parse_xiaoyuzhou_html")',
      '  }',
      '}',
    ].join('\n'));
    wf(root, 'linux/internal/podcasts/handler.go', [
      'package podcasts',
      'func Handler(s *Server) any {',
      '  return s.kernel.ParseXiaoyuzhouHTML',
      '}',
    ].join('\n'));

    const cfg = loadSpinaConfig(root).config;
    const opsRes = checkDispatchOps(root, cfg, { mode: 'pr' });
    assert.equal(opsRes.ok, true, opsRes.errors.join('\n'));
    assert.equal(opsRes.platforms.windows.called_ratio, '3/3');
    assert.equal(opsRes.platforms.macos.called_ratio, '2/2');
    assert.equal(opsRes.platforms.linux.called_ratio, '1/1');

    // (e) Foreign-OS evidence target returns clean host OS unavailable reason without running foreign tool_probes
    const foreignOs = process.platform === 'win32' ? 'darwin' : 'win32';
    const tomlPath = path.join(root, 'spina.toml');
    fs.appendFileSync(tomlPath, [
      '',
      '[evidence_targets.win-ps-smoke]',
      'command = "pwsh -NoProfile -Command exit 0"',
      'platform = "windows"',
      'scope = "fixture"',
      `os = ["${foreignOs}"]`,
      'tool_probes = ["pwsh"]',
      '',
    ].join('\n'));
    wf(root, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: false,
      capabilities: [{
        id: 'cap.win.smoke',
        required: true,
        implemented: true,
        evidence_level: 'fixture',
        scopes: [{ platform: 'windows', supported: true, targets: ['win-ps-smoke'] }],
      }],
    }, null, 2));
    assert.equal(runGen(root).ok, true);
    const evCfg = loadSpinaConfig(root).config;
    const evRes = runEvidence(root, evCfg, { mode: 'dev', execute: false });
    const entry = evRes.entries.find((e) => e.target_id === 'win-ps-smoke');
    assert.ok(entry);
    assert.equal(entry.status, 'unavailable');
    assert.equal(entry.reason, `host OS "${process.platform}" not in target os=[${foreignOs}]`);
    assert.doesNotMatch(entry.reason, /pwsh|ENOTDIR|tool probe/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('R-01: [abi.platform_features] parsing, round-trip, Cargo --features forwarding, and wasm32+host hard rejection', () => {
  const root = mkTmp('spina-r01-');
  try {
    assert.equal(initProject(root, { name: 'r01feat', platforms: ['macos', 'ios', 'web'] }).ok, true);
    const tomlPath = path.join(root, 'spina.toml');
    const baseToml = fs.readFileSync(tomlPath, 'utf8');

    // Valid per-platform features (including empty array for web) + formatSpinaToml round-trip
    fs.writeFileSync(
      tomlPath,
      baseToml + '\n[abi.platform_features]\nmacos = ["host", "extra", "host"]\nios = ["host"]\nweb = []\n',
    );
    const validCfg = loadSpinaConfig(root);
    assert.equal(validCfg.ok, true, validCfg.errors.join('; '));
    assert.deepEqual(validCfg.config.abi.platform_features, {
      macos: ['host', 'extra'],
      ios: ['host'],
      web: [],
    });
    const formatted = formatSpinaToml(validCfg.config);
    assert.match(formatted, /\[abi\.platform_features\]/);
    assert.match(formatted, /macos = \["host", "extra"\]/);
    assert.match(formatted, /ios = \["host"\]/);
    assert.match(formatted, /web = \[\]/);

    // Direct buildCargoArgs checks (including wasm32+host hard rejection)
    assert.deepEqual(
      buildCargoArgs({ triple: 'aarch64-apple-darwin', builder: 'cargo' }, ['host', 'extra', 'host']),
      ['build', '--release', '--target', 'aarch64-apple-darwin', '--message-format=json', '--features', 'host,extra'],
    );
    assert.deepEqual(
      buildCargoArgs({ triple: 'aarch64-pc-windows-msvc', builder: 'cargo-xwin' }, ['host']),
      ['xwin', 'build', '--release', '--target', 'aarch64-pc-windows-msvc', '--message-format=json', '--features', 'host'],
    );
    assert.deepEqual(
      buildCargoArgs({ triple: 'wasm32-unknown-unknown', builder: 'cargo' }, ['extra']),
      ['build', '--release', '--target', 'wasm32-unknown-unknown', '--message-format=json', '--features', 'extra'],
    );
    assert.deepEqual(
      buildCargoArgs({ triple: 'wasm32-unknown-unknown', builder: 'cargo' }, []),
      ['build', '--release', '--target', 'wasm32-unknown-unknown', '--message-format=json'],
    );
    for (const bad of [['host'], ['dep:host'], ['crate/host'], ['host/sub'], ['host?/sub']]) {
      assert.throws(
        () => buildCargoArgs({ triple: 'wasm32-unknown-unknown', builder: 'cargo' }, bad),
        /forbids "host" feature on target wasm32-unknown-unknown/,
      );
    }

    // Config validation rejects wasm32+host, invalid feature strings, non-array, disabled platform, unknown surface
    for (const [snippet, pattern] of [
      ['\n[abi.platform_features]\nweb = ["host"]\n', /web forbids feature "host"/],
      ['\n[abi.platform_features]\nweb = ["dep:host"]\n', /web forbids feature "host"/],
      ['\n[abi.platform_features]\nweb = ["sub/host"]\n', /web forbids feature "host"/],
      ['\n[abi.platform_features]\nmacos = "host"\n', /must be an array/],
      ['\n[abi.platform_features]\nmacos = ["host,extra"]\n', /valid Cargo feature/],
      ['\n[abi.platform_features]\nmacos = ["--all-features"]\n', /valid Cargo feature/],
      ['\n[abi.platform_features]\nandroid = ["host"]\n', /not enabled in platforms/],
      ['\n[abi.platform_features]\nbogus = ["host"]\n', /abi\.platform_features\.bogus/],
    ]) {
      fs.writeFileSync(tomlPath, baseToml + snippet);
      const badCfg = loadSpinaConfig(root);
      assert.equal(badCfg.ok, false, `expected failure for ${snippet}`);
      assert.match(badCfg.errors.join('\n'), pattern);
    }

    // buildAbi fails closed when features are set without Cargo.toml
    fs.writeFileSync(tomlPath, baseToml + '\n[abi.platform_features]\nmacos = ["host"]\n');
    const noCargo = buildAbi(root, { platforms: ['macos'] });
    if (process.platform === 'darwin') {
      assert.equal(noCargo.ok, false);
      assert.match(noCargo.errors.join('\n'), /requires Cargo\.toml/);
    }

    // Real Cargo cdylib build proves --features host is forwarded on macos and absent on web
    const hostPlat = process.platform === 'darwin' ? 'macos' : (process.platform === 'linux' ? 'linux' : null);
    if (hostPlat) {
      const cDir = path.join(root, 'featcargo');
      assert.equal(initProject(cDir, { name: 'featcargo', platforms: [hostPlat, 'web'] }).ok, true);
      const cToml = path.join(cDir, 'spina.toml');
      fs.appendFileSync(cToml, `\n[abi.platform_features]\n${hostPlat} = ["host"]\nweb = ["extra"]\n`);
      wf(
        cDir,
        'core/Cargo.toml',
        '[package]\nname = "featcargo_core"\nversion = "0.1.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["cdylib"]\n\n[features]\ndefault = []\nhost = []\nextra = []\n',
      );
      const libRsPath = path.join(cDir, 'core/src/lib.rs');
      fs.appendFileSync(
        libRsPath,
        '\n#[cfg(feature = "host")]\n#[used]\nstatic SPINA_HOST_MARKER: [u8; 16] = *b"host.vm.snapshot";\n#[cfg(feature = "extra")]\n#[used]\nstatic SPINA_EXTRA_MARKER: [u8; 16] = *b"spina.extra.feat";\n',
      );
      const res = buildAbi(cDir, { platforms: [hostPlat, 'web'] });
      assert.equal(res.ok, true, res.errors.join('\n'));
      const hostExt = hostPlat === 'macos' ? 'dylib' : 'so';
      const hostBuf = fs.readFileSync(path.join(cDir, `generated/artifacts/${hostPlat}.${hostExt}`));
      const webBuf = fs.readFileSync(path.join(cDir, 'generated/artifacts/web.wasm'));
      assert.equal(hostBuf.includes(Buffer.from('host.vm.snapshot')), true);
      assert.equal(webBuf.includes(Buffer.from('host.vm.snapshot')), false);
      assert.equal(webBuf.includes(Buffer.from('spina.extra.feat')), true);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
