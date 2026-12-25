import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { SPINA_VERSION } from '../src/constants.mjs';
import { hashCoreSources } from '../src/hash.mjs';
import { loadSpinaConfig } from '../src/config.mjs';
import { runCheck } from '../src/check.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN = path.join(REPO_ROOT, 'bin', 'spina.mjs');

const mkTmp = (prefix = 'spina-lc-') => fs.mkdtempSync(path.join(os.tmpdir(), prefix));
const cleanGitEnv = (extra = {}) => {
  const env = { ...process.env, ...extra };
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR']) delete env[k];
  return env;
};

function runCli(args, { cwd = REPO_ROOT, env = {} } = {}) {
  try {
    const stdout = execFileSync('node', [BIN, ...args], { cwd, encoding: 'utf8', env: cleanGitEnv(env), stdio: ['ignore', 'pipe', 'pipe'] });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return { status: err.status ?? 1, stdout: err.stdout ?? '', stderr: err.stderr ?? '' };
  }
}

function git(dir, args) {
  return execFileSync('git', ['-C', dir, ...args], { env: cleanGitEnv(), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function initGit(dir, msg = 'init') {
  if (!fs.existsSync(path.join(dir, '.git'))) {
    git(dir, ['init', '-q']);
    git(dir, ['config', 'user.email', 'lc@spina.local']);
    git(dir, ['config', 'user.name', 'Spina LC']);
  }
  git(dir, ['add', '-A']);
  git(dir, ['commit', '--no-verify', '-q', '-m', msg]);
}

const makeLines = (n, prefix = 'let x') => Array.from({ length: n }, (_, i) => `${prefix}${i} = ${i};`).join('\n') + '\n';

test('B1: non-adaptive repo prints [NOT_APPLICABLE] INV_ADAPTIVE_NO_DEVICE_HARDCODE (never [PASS])', () => {
  const root = mkTmp();
  const dir = path.join(root, 'b1');
  try {
    assert.equal(runCli(['init', 'b1', '--dir', dir]).status, 0);
    const out = runCli(['check', '--mode', 'dev', '--dir', dir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' } });
    assert.match(out.stdout, /\[NOT_APPLICABLE\] INV_ADAPTIVE_NO_DEVICE_HARDCODE \(adaptive contract not enabled\)/);
    assert.doesNotMatch(out.stdout, /\[PASS\] INV_ADAPTIVE_NO_DEVICE_HARDCODE/);
    const js = JSON.parse(runCli(['check', '--mode', 'dev', '--json', '--dir', dir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' } }).stdout);
    assert.equal(js.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.verdict, 'NOT_APPLICABLE');
    assert.equal(js.command, 'check');
    assert.equal(js.spina_version, SPINA_VERSION);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('B2: brownfield [paths] platform add & add-platform alias place files under apps/harmonyos without top-level harmony/', () => {
  const root = mkTmp();
  const dir = path.join(root, 'b2');
  try {
    assert.equal(runCli(['init', 'b2', '--dir', dir, '--platforms', 'macos,web']).status, 0);
    const tp = path.join(dir, 'spina.toml');
    fs.writeFileSync(tp, fs.readFileSync(tp, 'utf8') + '\n[paths]\napple = "apps/apple"\nharmony = "apps/harmonyos"\n');
    fs.rmSync(path.join(dir, 'apple'), { recursive: true, force: true });
    assert.equal(runCli(['gen', '--dir', dir]).status, 0);
    assert.ok(fs.existsSync(path.join(dir, 'apps/apple/Generated/Localizable.xcstrings')));

    const add = runCli(['platform', 'add', 'harmony', '--dir', dir, '--json']);
    assert.equal(add.status, 0, add.stdout + add.stderr);
    assert.ok(fs.existsSync(path.join(dir, 'apps/harmonyos/entry/src/main/ets/dto/AppStateDTO.ets')));
    assert.ok(!fs.existsSync(path.join(dir, 'harmony')));

    const alias = runCli(['add-platform', 'android', '--dir', dir, '--json']);
    assert.equal(alias.status, 0, alias.stdout + alias.stderr);
    assert.equal(JSON.parse(alias.stdout).command, 'platform add');
    assert.ok(JSON.parse(alias.stdout).platforms.includes('android'));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('B3: ratchet allows schema_version 1, rejects unknown keys (tracked_shell_files) and schema_version 2', () => {
  const root = mkTmp();
  const dir = path.join(root, 'b3');
  try {
    assert.equal(runCli(['init', 'b3', '--dir', dir, '--platforms', 'macos']).status, 0);
    const tp = path.join(dir, 'spina.toml');
    fs.writeFileSync(tp, fs.readFileSync(tp, 'utf8').replace('[guards]\n', '[guards]\nratchet_file = "spina.ratchet.json"\n'));

    fs.writeFileSync(path.join(dir, 'spina.ratchet.json'), JSON.stringify({ schema_version: 1, store_files: {}, store_aggregates: {}, go_files: {} }));
    initGit(dir, 'base');
    fs.writeFileSync(path.join(dir, 'README.md'), 'baseline\n');
    initGit(dir, 'after base');
    const okRes = runCli(['check', '--mode', 'dev', '--json', '--dir', dir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos' } });
    assert.equal(JSON.parse(okRes.stdout).invariants.INV_ONE_OWNER_RATCHET.ok, true, okRes.stdout);

    fs.writeFileSync(path.join(dir, 'spina.ratchet.json'), JSON.stringify({ schema_version: 1, store_files: {}, store_aggregates: {}, go_files: {}, tracked_shell_files: { 'web/src/app.ts': 2435 } }));
    const badKey = runCli(['check', '--mode', 'dev', '--json', '--dir', dir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos' } });
    assert.equal(badKey.status, 1);
    assert.match(JSON.parse(badKey.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /unknown key "tracked_shell_files"/i);
    assert.equal(runCli(['ratchet', 'status', '--dir', dir, '--json']).status, 1);
    assert.equal(runCli(['ratchet', 'tighten', '--dry-run', '--dir', dir, '--json']).status, 1);

    fs.writeFileSync(path.join(dir, 'spina.ratchet.json'), JSON.stringify({ schema_version: 2, store_files: {}, store_aggregates: {}, go_files: {} }));
    const badVer = runCli(['check', '--mode', 'dev', '--json', '--dir', dir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos' } });
    assert.equal(badVer.status, 1);
    assert.match(JSON.parse(badVer.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /unsupported schema_version 2/i);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('B4: cell-matrix attributes Android drift only to android (never blames android on macos/ios/web)', () => {
  const root = mkTmp();
  const dir = path.join(root, 'b4');
  try {
    assert.equal(runCli(['init', 'b4', '--dir', dir, '--platforms', 'macos,ios,android,web']).status, 0);
    fs.appendFileSync(path.join(dir, 'android/generated/SpinaTokens.generated.kt'), '// drift\n');
    const res = runCheck(dir, { mode: 'dev', toolchains: { macos: true, ios: true, android: true, web: true } });
    const cgCells = res.cell_matrix.cells.filter((c) => c.axis === 'platform_x_verifier' && c.col === 'INV_SPINA_CLEAN_GEN');
    const andCell = cgCells.find((c) => c.row === 'android');
    assert.match(andCell.detail, /android\/generated\/SpinaTokens\.generated\.kt/);
    for (const p of ['macos', 'ios', 'web']) {
      const c = cgCells.find((x) => x.row === p);
      assert.doesNotMatch(c.detail, /android\/generated/);
      assert.match(c.detail, /shared\/cross-platform INV_SPINA_CLEAN_GEN failure/);
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('Real abi build & abi verify compile 7-symbol core/src/lib.rs (macOS, iOS, WASM32), keep core_sha256 stable, reject tampering', () => {
  const root = mkTmp();
  const dir = path.join(root, 'abidemo');
  try {
    assert.equal(runCli(['init', 'abidemo', '--dir', dir, '--archetype', 'inproc', '--all']).status, 0);
    const cfg = loadSpinaConfig(dir).config;
    const coreShaBefore = hashCoreSources(dir, cfg);

    const buildRes = runCli(['abi', 'build', '--dir', dir, '--json']);
    assert.equal(buildRes.status, 0, buildRes.stdout + buildRes.stderr);
    const bJson = JSON.parse(buildRes.stdout);
    assert.deepEqual(bJson.built, ['ios', 'macos', 'web']);
    assert.equal(bJson.core_sha256, coreShaBefore);
    assert.equal(hashCoreSources(dir, cfg), coreShaBefore);
    assert.ok(bJson.unprovisioned.some((u) => u.platform === 'android'));
    assert.ok(bJson.unprovisioned.some((u) => u.platform === 'harmony'));
    assert.ok(bJson.unprovisioned.some((u) => u.platform === 'windows'));
    assert.ok(fs.existsSync(path.join(dir, 'generated/artifacts/macos.dylib')));
    assert.ok(fs.existsSync(path.join(dir, 'generated/artifacts/ios.dylib')));
    assert.ok(fs.existsSync(path.join(dir, 'generated/artifacts/web.wasm')));

    const verOk = runCli(['abi', 'verify', '--dir', dir, '--json']);
    assert.equal(verOk.status, 0, verOk.stdout + verOk.stderr);
    assert.deepEqual(JSON.parse(verOk.stdout).verified, ['ios', 'macos', 'web']);

    // Tamper with binary -> abi verify fails closed
    fs.appendFileSync(path.join(dir, 'generated/artifacts/web.wasm'), Buffer.from([0xff]));
    const verBad = runCli(['abi', 'verify', '--dir', dir, '--json']);
    assert.equal(verBad.status, 1);
    assert.match(JSON.parse(verBad.stdout).errors.join('\n'), /failed verification for "web"/i);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('diff 3-way classifier & upgrade (--check, --dry-run, conflict refusal, --pin) + gen --dry-run', () => {
  const root = mkTmp();
  const dir = path.join(root, 'upg');
  try {
    assert.equal(runCli(['init', 'upg', '--dir', dir, '--platforms', 'macos,web']).status, 0);
    // Simulate harmless older banner version 0.1.1 with matching lock hashes
    const cssRel = 'web/generated/spina-tokens.generated.css';
    const cssAbs = path.join(dir, cssRel);
    const oldCss = fs.readFileSync(cssAbs, 'utf8').replace(`spina ${SPINA_VERSION}`, 'spina 0.1.1');
    fs.writeFileSync(cssAbs, oldCss);
    const lp = path.join(dir, 'spina.lock');
    const lk = JSON.parse(fs.readFileSync(lp, 'utf8'));
    lk.spina_version = '0.1.1';
    const { sha256String } = requireHashSync();
    lk.generated[cssRel] = sha256String(oldCss);
    fs.writeFileSync(lp, JSON.stringify(lk, null, 2) + '\n');

    const chkOld = runCli(['upgrade', '--check', '--dir', dir, '--json']);
    assert.equal(chkOld.status, 1);
    assert.match(chkOld.stdout, /0\.1\.1/);

    const diffRes = JSON.parse(runCli(['diff', '--dir', dir, '--json']).stdout);
    assert.equal(diffRes.summary.BANNER_ONLY, 1);
    assert.equal(diffRes.summary.LOCAL_EDIT_CONFLICT, 0);

    const genDry = JSON.parse(runCli(['gen', '--dry-run', '--dir', dir, '--json']).stdout);
    assert.equal(genDry.dry_run, true);
    assert.deepEqual(genDry.update, [cssRel]);

    // Apply upgrade + --pin
    const upgOk = runCli(['upgrade', '--pin', '--dir', dir, '--json']);
    assert.equal(upgOk.status, 0, upgOk.stdout + upgOk.stderr);
    assert.equal(JSON.parse(upgOk.stdout).pinned, SPINA_VERSION);
    assert.match(fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8'), new RegExp(`spina_version = "${SPINA_VERSION}"`));
    assert.equal(runCli(['upgrade', '--check', '--dir', dir, '--json']).status, 0);

    // Local edit causes LOCAL_EDIT_CONFLICT and blocks upgrade
    fs.appendFileSync(cssAbs, '/* hand edit */\n');
    const diffConflict = JSON.parse(runCli(['diff', '--dir', dir, '--json']).stdout);
    assert.equal(diffConflict.summary.LOCAL_EDIT_CONFLICT, 1);
    const upgBlocked = runCli(['upgrade', '--dir', dir, '--json']);
    assert.equal(upgBlocked.status, 1);
    assert.match(upgBlocked.stdout, /LOCAL_EDIT_CONFLICT/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

import crypto from 'node:crypto';
const requireHashSync = () => ({ sha256String: (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex') });

test('ratchet init | status | tighten monotonic workflow & platform list | remove & adaptive init | status', () => {
  const root = mkTmp();
  const dir = path.join(root, 'rat');
  try {
    assert.equal(runCli(['init', 'rat', '--dir', dir, '--archetype', 'daemon', '--platforms', 'macos,web']).status, 0);
    fs.mkdirSync(path.join(dir, 'apple/Sources'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'apple/Sources/LegacyStore.swift'), makeLines(560));

    const rDry = JSON.parse(runCli(['ratchet', 'init', '--dry-run', '--dir', dir, '--json']).stdout);
    assert.equal(rDry.entry_count, 1);
    assert.ok(!fs.existsSync(path.join(dir, 'spina.ratchet.json')));

    assert.equal(runCli(['ratchet', 'init', '--dir', dir, '--json']).status, 0);
    assert.equal(runCli(['ratchet', 'init', '--dir', dir, '--json']).status, 1); // refuses overwrite

    // Shrink file -> tighten lowers cap 560 -> 520
    fs.writeFileSync(path.join(dir, 'apple/Sources/LegacyStore.swift'), makeLines(520));
    const st1 = JSON.parse(runCli(['ratchet', 'status', '--dir', dir, '--json']).stdout);
    assert.equal(st1.summary.tightenable, 1);
    assert.equal(st1.summary.reclaimable_loc, 40);
    const t1 = JSON.parse(runCli(['ratchet', 'tighten', '--dir', dir, '--json']).stdout);
    assert.equal(t1.lowered[0].new_cap, 520);

    // Grow file -> tighten NEVER raises cap
    fs.writeFileSync(path.join(dir, 'apple/Sources/LegacyStore.swift'), makeLines(580));
    const t2 = JSON.parse(runCli(['ratchet', 'tighten', '--dir', dir, '--json']).stdout);
    assert.equal(t2.ratchet.store_files['apple/Sources/LegacyStore.swift'], 520);

    // Shrink under ceiling -> removed cleanly
    fs.writeFileSync(path.join(dir, 'apple/Sources/LegacyStore.swift'), makeLines(480));
    const t3 = JSON.parse(runCli(['ratchet', 'tighten', '--dir', dir, '--json']).stdout);
    assert.equal(t3.removed.length, 1);
    assert.equal(Object.keys(t3.ratchet.store_files).length, 0);

    // platform list / remove safety
    const pList = JSON.parse(runCli(['platform', 'list', '--dir', dir, '--json']).stdout);
    assert.deepEqual(pList.platforms, ['macos', 'web']);
    assert.equal(runCli(['platform', 'remove', 'macos', '--dir', dir, '--json']).status, 1); // daemon macos_unified_tcc dep
    assert.equal(runCli(['platform', 'remove', 'web', '--dir', dir, '--json']).status, 0);
    assert.equal(runCli(['platform', 'remove', 'macos', '--dir', dir, '--json']).status, 1); // last platform + tcc

    // adaptive init & status
    assert.equal(runCli(['adaptive', 'status', '--dir', dir, '--json']).stdout.includes('"NOT_APPLICABLE"'), true);
    const aInit = runCli(['adaptive', 'init', '--compact-height-max', '420', '--dir', dir, '--json']);
    assert.equal(aInit.status, 0, aInit.stdout + aInit.stderr);
    const aSt = JSON.parse(runCli(['adaptive', 'status', '--dir', dir, '--json']).stdout);
    assert.equal(aSt.enabled, true);
    assert.equal(aSt.compact_height_max, 420);
    // Adding android when min_touch_target=44 fails closed cleanly without partial write
    const badAdd = runCli(['platform', 'add', 'android', '--dir', dir, '--json']);
    assert.equal(badAdd.status, 1);
    assert.match(badAdd.stdout, /min_touch_target.*48/);
    assert.deepEqual(JSON.parse(runCli(['platform', 'list', '--dir', dir, '--json']).stdout).platforms, ['macos']);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('adopt dry-run & write, gate run/install-hooks/init-ci, read-only ledger, doctor, status, --only/--skip* exit 2', () => {
  const root = mkTmp();
  const dir = path.join(root, 'brown');
  try {
    // Brownfield layout with .env* ignored
    fs.mkdirSync(path.join(dir, 'apps/apple/Sources'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'apps/apple/iOS'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'apps/web/src'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'core/src'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'core/Cargo.toml'), '[package]\nname = "core"\nversion = "0.1.0"\n');
    fs.writeFileSync(path.join(dir, 'core/src/lib.rs'), 'pub fn handle_command(c: &str) -> &str { if c == "spina.ping" { "pong" } else { "x" } }\n');
    fs.writeFileSync(path.join(dir, 'apps/web/src/app.ts'), 'export const x = 1;\n');
    fs.writeFileSync(path.join(dir, '.env'), 'SAMPLE_VAR=do_not_read\n');
    fs.mkdirSync(path.join(dir, 'contracts'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'contracts/surfaces.json'), '{"commands":["spina.ping"]}\n');

    const aDry = JSON.parse(runCli(['adopt', '--dry-run', '--dir', dir, '--json']).stdout);
    assert.equal(aDry.ok, true);
    assert.deepEqual(aDry.detected_platforms, ['macos', 'ios', 'web']);
    assert.equal(aDry.proposed_paths.apple, 'apps/apple');
    assert.equal(aDry.proposed_paths.web, 'apps/web');
    assert.ok(!fs.existsSync(path.join(dir, 'spina.toml')));

    const aWrite = JSON.parse(runCli(['adopt', '--write', '--dir', dir, '--json']).stdout);
    assert.equal(aWrite.ok, true);
    assert.ok(aWrite.skipped_existing.includes('contracts/surfaces.json'));
    assert.equal(fs.readFileSync(path.join(dir, 'contracts/surfaces.json'), 'utf8'), '{"commands":["spina.ping"]}\n');

    // Init clean project for gate / hooks / ci / ledger / doctor / status
    const gDir = path.join(root, 'gov');
    assert.equal(runCli(['init', 'gov', '--dir', gDir, '--dry-run', '--json']).status, 0);
    assert.ok(!fs.existsSync(gDir));
    assert.equal(runCli(['init', 'gov', '--dir', gDir, '--platforms', 'macos,web']).status, 0);
    assert.equal(runCli(['gate', 'init-ci', '--provider', 'github', '--dir', gDir, '--json']).status, 0);
    assert.equal(runCli(['gate', 'init-ci', '--provider', 'github', '--dir', gDir, '--json']).status, 1); // no overwrite
    assert.equal(runCli(['gate', 'init-ci', '--provider', 'legion', '--dir', gDir, '--json']).status, 0);
    assert.equal(runCli(['ledger', '--dir', gDir, '--json']).status, 1); // outside git

    initGit(gDir, 'initial spina');
    git(gDir, ['config', '--local', 'core.hooksPath', path.join(gDir, '.git/hooks')]);
    const hookOk = runCli(['gate', 'install-hooks', '--dir', gDir, '--json']);
    assert.equal(hookOk.status, 0, hookOk.stdout + hookOk.stderr);
    const hookPath = path.join(gDir, '.git/hooks/pre-push');
    assert.match(fs.readFileSync(hookPath, 'utf8'), /spina gate run --mode dev/);
    fs.writeFileSync(hookPath, '#!/bin/sh\necho custom\n');
    assert.equal(runCli(['gate', 'install-hooks', '--dir', gDir, '--json']).status, 1); // refuses foreign hook

    const receiptPath = path.join(root, 'receipt.json');
    const gateDev = runCli(['gate', 'run', '--mode', 'dev', '--receipt', receiptPath, '--dir', gDir, '--json']);
    assert.equal(gateDev.status, 0, gateDev.stdout + gateDev.stderr);
    const recObj = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
    assert.match(recObj.digest_sha256, /^[0-9a-f]{64}$/);
    assert.equal(recObj.verdict, 'PASS_WITH_UNPROVISIONED');

    // Release gate fails closed on dirty tree and on UNPROVISIONED
    assert.equal(runCli(['gate', 'run', '--mode', 'release', '--dir', gDir, '--json']).status, 1);
    fs.appendFileSync(path.join(gDir, 'README.md'), 'dirty\n');
    const gateDirty = runCli(['gate', 'run', '--mode', 'release', '--dir', gDir, '--json']);
    assert.equal(gateDirty.status, 1);
    assert.match(gateDirty.stdout, /dirty/i);

    const ledger = JSON.parse(runCli(['ledger', '--dir', gDir, '--json']).stdout);
    assert.equal(ledger.ok, true);
    assert.equal(ledger.count, 1);

    const doc = JSON.parse(runCli(['doctor', '--dir', gDir, '--json']).stdout);
    assert.equal(doc.command, 'doctor');
    assert.equal(doc.toolchains.hvigorw, 'UNPROVISIONED');
    const st = JSON.parse(runCli(['status', '--dir', gDir, '--json']).stdout);
    assert.equal(st.command, 'status');
    assert.equal(st.app_name, 'gov');

    // --only forbidden in release, allowed in dev; --skip* exit 2 everywhere
    assert.equal(runCli(['check', '--mode', 'release', '--only', 'INV_SPINA_CLEAN_GEN', '--dir', gDir]).status, 2);
    const onlyDev = runCli(['check', '--mode', 'dev', '--only', 'INV_SPINA_CLEAN_GEN', '--explain', '--dir', gDir, '--json']);
    assert.equal(JSON.parse(onlyDev.stdout).invariants.INV_ONE_OWNER_RATCHET.display_status, 'NOT_REQUESTED');
    assert.equal(runCli(['doctor', '--skip-check', '--dir', gDir, '--json']).status, 2);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
