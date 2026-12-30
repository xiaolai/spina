import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { SPINA_VERSION } from '../src/constants.mjs';
import { hashAbiSurface, hashCoreSources } from '../src/hash.mjs';
import { loadSpinaConfig } from '../src/config.mjs';
import { detectLocalRustTargets } from '../src/cell-matrix.mjs';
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

test('B3: ratchet allows schema_version 1, rejects unknown keys (tracked_shell_files), schema_version 2 in v1 mode, and schema_version 3', () => {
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
    const v2InV1 = runCli(['check', '--mode', 'dev', '--json', '--dir', dir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos' } });
    assert.equal(v2InV1.status, 1);
    assert.match(JSON.parse(v2InV1.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /schema_version 2.*ratchet_mode = "v2"/i);

    fs.writeFileSync(path.join(dir, 'spina.ratchet.json'), JSON.stringify({ schema_version: 3, store_files: {}, store_aggregates: {}, go_files: {} }));
    const badVer = runCli(['check', '--mode', 'dev', '--json', '--dir', dir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos' } });
    assert.equal(badVer.status, 1);
    assert.match(JSON.parse(badVer.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /unsupported schema_version 3/i);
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

test('Real abi build & abi verify compile 7-symbol core/src/lib.rs (host-aware), execute all 7 C-ABI fns at runtime, keep core_sha256 stable, reject empty symbols & tampering', () => {
  const root = mkTmp();
  const dir = path.join(root, 'abidemo');
  try {
    assert.equal(runCli(['init', 'abidemo', '--dir', dir, '--archetype', 'inproc', '--all']).status, 0);
    const cfg = loadSpinaConfig(dir).config;
    const coreShaBefore = hashCoreSources(dir, cfg);
    const abiSurfaceBefore = hashAbiSurface(dir, cfg);
    const hasSdk = (n) => { if (process.platform !== 'darwin') return false; try { return fs.existsSync(execFileSync('xcrun', ['--sdk', n, '--show-sdk-path'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()); } catch { return false; } };
    const hostTarget = process.platform === 'darwin'
      ? (process.arch === 'arm64' ? 'aarch64-apple-darwin' : 'x86_64-apple-darwin')
      : (process.platform === 'linux' ? (process.arch === 'arm64' ? 'aarch64-unknown-linux-gnu' : 'x86_64-unknown-linux-gnu') : null);
    const targets = new Set(detectLocalRustTargets());
    const expectedBuilt = [
      ...(process.platform === 'darwin' && targets.has('aarch64-apple-ios') && hasSdk('iphoneos') ? ['ios'] : []),
      ...(process.platform === 'darwin' && hostTarget && targets.has(hostTarget) && hasSdk('macosx') ? ['macos'] : []),
      ...(process.platform === 'linux' && hostTarget && targets.has(hostTarget) ? ['linux'] : []),
      ...(targets.has('wasm32-unknown-unknown') ? ['web'] : []),
    ].sort();

    const buildRes = runCli(['abi', 'build', '--dir', dir, '--json']);
    assert.equal(buildRes.status, 0, buildRes.stdout + buildRes.stderr);
    const bJson = JSON.parse(buildRes.stdout);
    assert.deepEqual(bJson.built, expectedBuilt);
    assert.equal(bJson.manifest_version, 2);
    assert.equal(bJson.abi_surface_sha256, abiSurfaceBefore);
    assert.equal(hashAbiSurface(dir, cfg), abiSurfaceBefore);
    assert.equal(hashCoreSources(dir, cfg), coreShaBefore);
    assert.ok(bJson.unprovisioned.some((u) => u.platform === 'android'));
    assert.ok(bJson.unprovisioned.some((u) => u.platform === 'harmony'));
    assert.ok(bJson.unprovisioned.some((u) => u.platform === 'windows'));

    const verOk = runCli(['abi', 'verify', '--dir', dir, '--json']);
    assert.equal(verOk.status, 0, verOk.stdout + verOk.stderr);
    assert.deepEqual(JSON.parse(verOk.stdout).verified, expectedBuilt);

    // P1-24: real runtime execution of all 7 extern "C" functions on host macOS dylib
    if (process.platform === 'darwin' && expectedBuilt.includes('macos')) {
      const probeC = path.join(root, 'abi_probe.c');
      const probeBin = path.join(root, 'abi_probe');
      fs.writeFileSync(probeC, `#include <assert.h>
#include <string.h>
#include "spina_kernel.h"
int main(void) {
  assert(spina_kernel_abi_version() == 1u);
  SpinaKernelHandle *h = NULL; SpinaBuf b = {0};
  assert(spina_kernel_open(NULL, 0, NULL, &b) == -1);
  assert(spina_kernel_open(NULL, 0, &h, &b) == 0 && h != NULL && b.ptr == NULL);
  const char *ping = "spina.ping";
  assert(spina_kernel_dispatch(h, (const uint8_t *)ping, strlen(ping), &b) == 0);
  assert(b.len == 4 && memcmp(b.ptr, "pong", 4) == 0); spina_buf_free(b);
  const char *unk = "nope";
  assert(spina_kernel_dispatch(h, (const uint8_t *)unk, strlen(unk), &b) == 0);
  assert(b.len == 7 && memcmp(b.ptr, "unknown", 7) == 0); spina_buf_free(b);
  assert(spina_kernel_snapshot(h, &b) == 0);
  assert(b.len == 13 && memcmp(b.ptr, "{\\"open\\":true}", 13) == 0); spina_buf_free(b);
  assert(spina_kernel_poll_effects(h, 4, &b) == 0 && b.ptr == NULL && b.len == 0);
  assert(spina_kernel_dispatch(NULL, (const uint8_t *)ping, strlen(ping), &b) == -1);
  spina_kernel_close(h);
  return 0;
}
`);
      execFileSync('cc', ['-I', path.join(dir, 'core/include'), probeC, path.join(dir, 'generated/artifacts/macos.dylib'), '-Wl,-rpath,' + path.join(dir, 'generated/artifacts'), '-o', probeBin]);
      execFileSync(probeBin);
    }

    // P0-1: empty symbols: [] MUST fail abi verify, doctor, and status
    const manifestPath = path.join(dir, 'generated/abi-verified.json');
    const origManifest = fs.readFileSync(manifestPath, 'utf8');
    const badSym = JSON.parse(origManifest);
    const symPlat = expectedBuilt.includes('web') ? 'web' : expectedBuilt[0];
    if (symPlat && badSym.platforms[symPlat]) {
      badSym.platforms[symPlat].symbols = [];
      fs.writeFileSync(manifestPath, JSON.stringify(badSym, null, 2) + '\n');
      assert.equal(runCli(['abi', 'verify', '--dir', dir, '--json']).status, 2);
      assert.equal(JSON.parse(runCli(['doctor', '--dir', dir, '--json']).stdout).abi.status, 'FAIL');
      assert.equal(JSON.parse(runCli(['status', '--dir', dir, '--json']).stdout).abi.status, 'FAIL');
      fs.writeFileSync(manifestPath, origManifest);
    }

    // P0-3: unowned/edited artifact refused; publication failure rolls back original binary via rename
    if (expectedBuilt.length > 0) {
      const testPlat = expectedBuilt[0];
      const ext = testPlat === 'web' ? 'wasm' : (testPlat === 'linux' ? 'so' : 'dylib');
      const artPath = path.join(dir, `generated/artifacts/${testPlat}.${ext}`);
      const origArt = fs.readFileSync(artPath);
      fs.appendFileSync(artPath, Buffer.from([0xee]));
      const unownedRes = runCli(['abi', 'build', '--platforms', testPlat, '--dir', dir, '--json']);
      assert.equal(unownedRes.status, 1);
      assert.match(JSON.parse(unownedRes.stdout).errors.join('\n'), /unowned or locally edited/i);
      fs.writeFileSync(artPath, origArt); // restore owned bytes

      // Force manifest publication failure (EISDIR) AFTER staging & swap -> original binary restored byte-for-byte
      fs.rmSync(manifestPath);
      fs.mkdirSync(manifestPath);
      const rbRes = runCli(['abi', 'build', '--platforms', testPlat, '--dir', dir, '--json']);
      assert.equal(rbRes.status, 1);
      assert.equal(Buffer.compare(fs.readFileSync(artPath), origArt), 0);
      fs.rmSync(manifestPath, { recursive: true, force: true });
      fs.writeFileSync(manifestPath, origManifest);
    }

    // Tamper with binary -> abi verify fails closed
    if (expectedBuilt.length > 0) {
      const tamperPlat = expectedBuilt.includes('web') ? 'web' : expectedBuilt[0];
      const tamperExt = tamperPlat === 'web' ? 'wasm' : (tamperPlat === 'linux' ? 'so' : 'dylib');
      fs.appendFileSync(path.join(dir, `generated/artifacts/${tamperPlat}.${tamperExt}`), Buffer.from([0xff]));
      const verBad = runCli(['abi', 'verify', '--dir', dir, '--json']);
      assert.equal(verBad.status, 2);
      assert.match(JSON.parse(verBad.stdout).errors.join('\n'), new RegExp(`failed verification for "${tamperPlat}"`, 'i'));
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('Task #3224: abi build without rustup on PATH probes rustc sysroot (incl. symlinks, rejecting partial/rmeta-only targets) and marks missing cross-targets UNPROVISIONED', () => {
  const root = mkTmp();
  const dir = path.join(root, 'norustup');
  const fakeBin = path.join(root, 'bin');
  const fakeSysroot = path.join(root, 'sysroot');
  const extTargetDir = path.join(root, 'external-wasm32');
  try {
    assert.equal(runCli(['init', 'norustup', '--dir', dir, '--archetype', 'inproc', '--platforms', 'macos,ios,linux,web']).status, 0);
    const hostTriple = process.platform === 'darwin'
      ? (process.arch === 'arm64' ? 'aarch64-apple-darwin' : 'x86_64-apple-darwin')
      : (process.arch === 'arm64' ? 'aarch64-unknown-linux-gnu' : 'x86_64-unknown-linux-gnu');
    fs.mkdirSync(fakeBin, { recursive: true });
    // Isolate node, which, and platform linker/SDK tools in fakeBin with zero /usr/bin or /bin on PATH so system rustup cannot leak in.
    fs.symlinkSync(process.execPath, path.join(fakeBin, 'node'));
    for (const tool of ['which', 'sh', 'cc', 'ld', 'nm', 'ar', 'clang', ...(process.platform === 'darwin' ? ['xcrun', 'otool'] : [])]) {
      try {
        const resolved = execFileSync('which', [tool], { encoding: 'utf8' }).trim();
        if (resolved) fs.symlinkSync(resolved, path.join(fakeBin, tool));
      } catch {}
    }
    // Valid host target with libstd-*.rlib
    fs.mkdirSync(path.join(fakeSysroot, 'lib', 'rustlib', hostTriple, 'lib'), { recursive: true });
    fs.writeFileSync(path.join(fakeSysroot, 'lib', 'rustlib', hostTriple, 'lib', 'libstd-mock.rlib'), '');
    // Partial / metadata-only / dangling-symlink / directory-named libstd targets MUST be rejected
    fs.mkdirSync(path.join(fakeSysroot, 'lib', 'rustlib', 'aarch64-apple-ios', 'lib'), { recursive: true });
    fs.writeFileSync(path.join(fakeSysroot, 'lib', 'rustlib', 'aarch64-apple-ios', 'lib', 'libother-mock.rlib'), '');
    fs.writeFileSync(path.join(fakeSysroot, 'lib', 'rustlib', 'aarch64-apple-ios', 'lib', 'libstd-mock.rmeta'), '');
    fs.symlinkSync(path.join(root, 'nonexistent-libstd.rlib'), path.join(fakeSysroot, 'lib', 'rustlib', 'aarch64-apple-ios', 'lib', 'libstd-dangling.rlib'));
    fs.mkdirSync(path.join(fakeSysroot, 'lib', 'rustlib', 'aarch64-apple-ios', 'lib', 'libstd-dir.rlib'));
    // Symlinked target directory with regular-file libstd-*.rlib MUST be discovered by detectLocalRustTargets
    fs.mkdirSync(path.join(extTargetDir, 'lib'), { recursive: true });
    fs.writeFileSync(path.join(extTargetDir, 'lib', 'libstd-wasm.rlib'), '');
    fs.symlinkSync(extTargetDir, path.join(fakeSysroot, 'lib', 'rustlib', 'wasm32-unknown-unknown'));

    const realRustc = execFileSync('which', ['rustc'], { encoding: 'utf8' }).trim();
    const fakeRustc = path.join(fakeBin, 'rustc');
    fs.writeFileSync(fakeRustc, `#!/bin/sh\nif [ "$1" = "--print" ] && [ "$2" = "sysroot" ]; then\n  printf '%s\\n' '${fakeSysroot}'\n  exit 0\nfi\nexec '${realRustc}' "$@"\n`, { mode: 0o755 });
    const minPath = fakeBin;

    // Verify detectLocalRustTargets directly under completely isolated PATH (no rustup anywhere on PATH).
    const probeOut = execFileSync(
      path.join(fakeBin, 'node'),
      ['--input-type=module', '-e', `import { probeLocalRustTargets } from ${JSON.stringify(path.join(REPO_ROOT, 'src', 'cell-matrix.mjs'))}; console.log(JSON.stringify(probeLocalRustTargets()));`],
      { encoding: 'utf8', env: cleanGitEnv({ PATH: minPath }) },
    ).trim();
    const probeJson = JSON.parse(probeOut);
    assert.equal(probeJson.ok, true);
    assert.deepEqual(probeJson.targets, [hostTriple, 'wasm32-unknown-unknown'].sort());

    // Remove symlinked fake wasm32 target and verify abi build builds host & marks ios/web UNPROVISIONED.
    fs.rmSync(path.join(fakeSysroot, 'lib', 'rustlib', 'wasm32-unknown-unknown'));
    const res = runCli(['abi', 'build', '--dir', dir, '--json'], { env: { PATH: minPath } });
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const out = JSON.parse(res.stdout);
    if (process.platform === 'darwin') {
      assert.deepEqual(out.built, ['macos']);
      assert.ok(out.unprovisioned.some((u) => u.platform === 'ios' && /not installed/i.test(u.reason)));
    } else if (process.platform === 'linux') {
      assert.deepEqual(out.built, ['linux']);
    }
    assert.ok(out.unprovisioned.some((u) => u.platform === 'web' && /not installed/i.test(u.reason)));

    // Broken rustc target discovery MUST fail closed (never convert discovery errors into UNPROVISIONED).
    fs.writeFileSync(fakeRustc, '#!/bin/sh\necho "simulated rustc failure" >&2\nexit 1\n', { mode: 0o755 });
    const failRes = runCli(['abi', 'build', '--dir', dir, '--json'], { env: { PATH: minPath } });
    assert.equal(failRes.status, 1, failRes.stdout + failRes.stderr);
    const failOut = JSON.parse(failRes.stdout);
    assert.equal(failOut.ok, false);
    assert.ok(failOut.errors.some((e) => /target discovery failed/i.test(e)));

    // Filesystem inspection errors (EACCES) during rustlib scanning MUST fail closed (never treated as missing target).
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      fs.writeFileSync(fakeRustc, `#!/bin/sh\nif [ "$1" = "--print" ] && [ "$2" = "sysroot" ]; then\n  printf '%s\\n' '${fakeSysroot}'\n  exit 0\nfi\nexec '${realRustc}' "$@"\n`, { mode: 0o755 });
      const hostLibDir = path.join(fakeSysroot, 'lib', 'rustlib', hostTriple, 'lib');
      fs.chmodSync(hostLibDir, 0o000);
      try {
        const permProbe = JSON.parse(execFileSync(
          path.join(fakeBin, 'node'),
          ['--input-type=module', '-e', `import { probeLocalRustTargets } from ${JSON.stringify(path.join(REPO_ROOT, 'src', 'cell-matrix.mjs'))}; console.log(JSON.stringify(probeLocalRustTargets()));`],
          { encoding: 'utf8', env: cleanGitEnv({ PATH: minPath }) },
        ).trim());
        assert.equal(permProbe.ok, false);
        assert.match(permProbe.error, /EACCES|permission/i);
        const permRes = runCli(['abi', 'build', '--dir', dir, '--json'], { env: { PATH: minPath } });
        assert.equal(permRes.status, 1);
        assert.equal(JSON.parse(permRes.stdout).ok, false);
      } finally {
        fs.chmodSync(hostLibDir, 0o755);
      }
    }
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
    const oldCss = fs.readFileSync(cssAbs, 'utf8').replace(/(?:spina \S+|spina-gen\/\d+)/, 'spina 0.1.1');
    fs.writeFileSync(cssAbs, oldCss);
    const lp = path.join(dir, 'spina.lock');
    const lk = JSON.parse(fs.readFileSync(lp, 'utf8'));
    lk.spina_version = '0.1.1';
    delete lk.lock_schema_version;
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
    assert.equal(st.spina_version, SPINA_VERSION);
    assert.equal(st.versions.cli, SPINA_VERSION);
    assert.equal(st.app_name, 'gov');

    // --only forbidden in release, allowed in dev; --skip* exit 2 everywhere
    assert.equal(runCli(['check', '--mode', 'release', '--only', 'INV_SPINA_CLEAN_GEN', '--dir', gDir]).status, 2);
    const onlyDev = runCli(['check', '--mode', 'dev', '--only', 'INV_SPINA_CLEAN_GEN', '--explain', '--dir', gDir, '--json']);
    assert.equal(JSON.parse(onlyDev.stdout).invariants.INV_ONE_OWNER_RATCHET.display_status, 'NOT_REQUESTED');
    assert.equal(runCli(['doctor', '--skip-check', '--dir', gDir, '--json']).status, 2);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('Audit R1 regressions: receipt safety, ratchet alias/strict cap/legacy migration, XML banner diff, init rollback, Cargo ABI, ledger limit/delete', () => {
  const root = mkTmp();
  try {
    // P1-11: init --with-hooks outside git AND inside existing git with foreign hook leave zero partial files
    const noGit = path.join(root, 'nogit');
    assert.equal(runCli(['init', 'nogit', '--dir', noGit, '--with-hooks', '--json']).status, 1);
    assert.ok(!fs.existsSync(noGit));
    const foreignRepo = path.join(root, 'foreign');
    fs.mkdirSync(foreignRepo, { recursive: true });
    git(foreignRepo, ['init', '-q']);
    git(foreignRepo, ['config', '--local', 'core.hooksPath', path.join(foreignRepo, '.git/hooks')]);
    fs.writeFileSync(path.join(foreignRepo, '.git/hooks/pre-push'), '#!/bin/sh\necho keep-me\n');
    assert.equal(runCli(['init', 'foreign', '--dir', foreignRepo, '--with-ci', 'github', '--with-hooks', '--json']).status, 1);
    assert.ok(!fs.existsSync(path.join(foreignRepo, 'spina.toml')));
    assert.ok(!fs.existsSync(path.join(foreignRepo, '.github/workflows/spina.yml')));

    // P0-5 / P1-14: --receipt refuses to overwrite spina.toml, unrelated JSON with fake fields, and directories
    const dir = path.join(root, 'reg');
    assert.equal(runCli(['init', 'reg', '--dir', dir, '--platforms', 'macos,android,windows,web']).status, 0);
    const origToml = fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8');
    const badRec = runCli(['check', '--receipt', path.join(dir, 'spina.toml'), '--dir', dir, '--json']);
    assert.equal(badRec.status, 1);
    assert.equal(fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8'), origToml);
    const fakeJsonPath = path.join(root, 'user-data.json');
    const fakeJsonBody = JSON.stringify({ schema_version: 1, verdict: 'PASS', digest_sha256: '0'.repeat(64), important_user_data: 42 });
    fs.writeFileSync(fakeJsonPath, fakeJsonBody);
    const badFake = runCli(['check', '--receipt', fakeJsonPath, '--dir', dir, '--json']);
    assert.equal(badFake.status, 1);
    assert.equal(fs.readFileSync(fakeJsonPath, 'utf8'), fakeJsonBody);
    const badDirRec = runCli(['check', '--receipt', dir, '--dir', dir, '--json']);
    assert.equal(badDirRec.status, 1);
    assert.match(JSON.parse(badDirRec.stdout).errors.join('\n'), /non-file/i);

    // P0-9: GitHub workflow has fetch-depth: 0 and installs spina
    assert.equal(runCli(['gate', 'init-ci', '--provider', 'github', '--dir', dir, '--json']).status, 0);
    const wf = fs.readFileSync(path.join(dir, '.github/workflows/spina.yml'), 'utf8');
    assert.match(wf, /fetch-depth:\s*0/);
    assert.match(wf, /npm install --global/);

    // P1-17: XML declaration line 1 + @generated banner line 2 -> BANNER_ONLY
    const xmlRel = 'android/generated/res/values/strings.xml';
    const reswRel = 'windows/Generated/Strings/en-US/Resources.resw';
    const lp = path.join(dir, 'spina.lock');
    const lk = JSON.parse(fs.readFileSync(lp, 'utf8'));
    for (const r of [xmlRel, reswRel]) {
      const p = path.join(dir, r);
      const oldTxt = fs.readFileSync(p, 'utf8').replace(/(?:spina \S+|spina-gen\/\d+)/, 'spina 0.1.1');
      fs.writeFileSync(p, oldTxt);
      lk.generated[r] = requireHashSync().sha256String(oldTxt);
    }
    lk.spina_version = '0.1.1';
    delete lk.lock_schema_version;
    fs.writeFileSync(lp, JSON.stringify(lk, null, 2) + '\n');
    const dXml = JSON.parse(runCli(['diff', '--dir', dir, '--json']).stdout);
    assert.equal(dXml.summary.BANNER_ONLY, 2);
    assert.equal(dXml.summary.SEMANTIC_GEN_DRIFT, 0);
    assert.equal(runCli(['upgrade', '--dir', dir, '--json']).status, 0);

    // P0-7 / P0-8 / P1-18 / P1-19: ratchet normalized alias, stricter-than-ceiling cap, missing file, legacy history repair
    fs.writeFileSync(path.join(dir, 'spina.toml'), origToml.replace('[guards]\n', '[guards]\nratchet_file = "spina.ratchet.json"\n'));
    assert.equal(runCli(['ratchet', 'status', '--dir', dir, '--json']).status, 1); // P1-18 missing configured ratchet
    fs.mkdirSync(path.join(dir, 'apple/Sources'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'apple/Sources/AliasStore.swift'), makeLines(540));
    fs.writeFileSync(path.join(dir, 'apple/Sources/TightStore.swift'), makeLines(390));
    fs.writeFileSync(path.join(dir, 'spina.ratchet.json'), JSON.stringify({
      schema_version: 1,
      store_files: { './apple/Sources/AliasStore.swift': 560, 'apple/Sources/TightStore.swift': 400 },
      store_aggregates: {},
      go_files: {},
      tracked_shell_files: { 'web/src/app.ts': 100 },
    }));
    initGit(dir, 'legacy commit with unknown key');
    fs.writeFileSync(path.join(dir, 'spina.ratchet.json'), JSON.stringify({
      schema_version: 1,
      store_files: { './apple/Sources/AliasStore.swift': 560, 'apple/Sources/TightStore.swift': 400 },
      store_aggregates: {},
      go_files: {},
    }));
    initGit(dir, 'remove tracked_shell_files');
    const repaired = JSON.parse(runCli(['check', '--mode', 'dev', '--dir', dir, '--json'], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,android,windows,web' } }).stdout);
    assert.equal(repaired.invariants.INV_ONE_OWNER_RATCHET.ok, true, JSON.stringify(repaired.invariants.INV_ONE_OWNER_RATCHET.errors));

    fs.writeFileSync(path.join(dir, 'apple/Sources/TightStore.swift'), makeLines(450));
    const tightened = JSON.parse(runCli(['ratchet', 'tighten', '--dir', dir, '--json']).stdout);
    assert.equal(tightened.ratchet.store_files['./apple/Sources/AliasStore.swift'], 540);
    assert.equal(tightened.ratchet.store_files['apple/Sources/TightStore.swift'], 400);

    // P1-16: ledger --limit 1 computes real predecessor delta & deletion delta
    fs.writeFileSync(path.join(dir, 'spina.ratchet.json'), JSON.stringify({ schema_version: 1, store_files: { './apple/Sources/AliasStore.swift': 530 }, store_aggregates: {}, go_files: {} }));
    initGit(dir, 'lower cap');
    const led1 = JSON.parse(runCli(['ledger', '--limit', '1', '--dir', dir, '--json']).stdout);
    assert.equal(led1.events[0].ratchet_deltas['store_files../apple/Sources/AliasStore.swift']?.delta, -30);
    fs.rmSync(path.join(dir, 'spina.ratchet.json'));
    initGit(dir, 'delete ratchet');
    const ledDel = JSON.parse(runCli(['ledger', '--limit', '1', '--dir', dir, '--json']).stdout);
    assert.equal(ledDel.events[0].ratchet_deltas['store_files../apple/Sources/AliasStore.swift']?.next, null);

    // P0-2 / P1-10: real Cargo cdylib build (creates Cargo.lock, ignores competing stale libaaa_stale) passes abi verify
    const hostPlat = process.platform === 'darwin' ? 'macos' : (process.platform === 'linux' ? 'linux' : null);
    if (hostPlat) {
      const triple = process.platform === 'darwin'
        ? (process.arch === 'arm64' ? 'aarch64-apple-darwin' : 'x86_64-apple-darwin')
        : (process.arch === 'arm64' ? 'aarch64-unknown-linux-gnu' : 'x86_64-unknown-linux-gnu');
      const ext = hostPlat === 'macos' ? 'dylib' : 'so';
      const cDir = path.join(root, 'cargoabi');
      assert.equal(runCli(['init', 'cargoabi', '--dir', cDir, '--archetype', 'inproc', '--platforms', hostPlat]).status, 0);
      fs.writeFileSync(path.join(cDir, 'core/Cargo.toml'), '[package]\nname = "cargoabi_core"\nversion = "0.1.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["cdylib"]\n');
      const staleDir = path.join(cDir, 'core/target', triple, 'release');
      fs.mkdirSync(staleDir, { recursive: true });
      const staleBytes = Buffer.from('NOT_THE_RIGHT_LIBRARY');
      fs.writeFileSync(path.join(staleDir, `libaaa_stale.${ext}`), staleBytes);
      const cBuild = runCli(['abi', 'build', '--dir', cDir, '--json']);
      assert.equal(cBuild.status, 0, cBuild.stdout + cBuild.stderr);
      const cJson = JSON.parse(cBuild.stdout);
      assert.deepEqual(cJson.built, [hostPlat]);
      assert.ok(fs.existsSync(path.join(cDir, 'core/Cargo.lock')));
      assert.notEqual(Buffer.compare(fs.readFileSync(path.join(cDir, `generated/artifacts/${hostPlat}.${ext}`)), staleBytes), 0);
      const cVer = runCli(['abi', 'verify', '--dir', cDir, '--json']);
      assert.equal(cVer.status, 0, cVer.stdout + cVer.stderr);
      assert.deepEqual(JSON.parse(cVer.stdout).verified, [hostPlat]);
    }

    // P0-4: platform remove ignores unchecked non-managed / escaping paths in spina.lock
    const outside = path.join(root, 'secret_outside.txt');
    fs.writeFileSync(outside, 'DO_NOT_READ');
    const pDir = path.join(root, 'rmsafe');
    assert.equal(runCli(['init', 'rmsafe', '--dir', pDir, '--platforms', 'macos,web']).status, 0);
    const pLockPath = path.join(pDir, 'spina.lock');
    const pLock = JSON.parse(fs.readFileSync(pLockPath, 'utf8'));
    pLock.generated['../secret_outside.txt'] = '0'.repeat(64);
    fs.writeFileSync(pLockPath, JSON.stringify(pLock, null, 2) + '\n');
    assert.equal(runCli(['platform', 'remove', 'web', '--dir', pDir, '--json']).status, 0);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
