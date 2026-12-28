import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { CABI_BYTES_ABI_VERSION, CABI_BYTES_SYMBOLS, CABI_BYTES_WASM_SIGNATURES, SPINA_VERSION } from '../src/constants.mjs';
import { hashContractsDir, hashCoreSources, sha256File } from '../src/hash.mjs';
import { runCheck } from '../src/check.mjs';

function buildValidWasmStub(tagByte, symbols) {
  const uleb = (n) => { const out = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; out.push(b); } while (n); return out; };
  const sec = (id, payload) => [id, ...uleb(payload.length), ...payload];
  const types = [];
  const funcTypeIdxs = [];
  const bodies = [];
  for (const sym of symbols) {
    const sig = CABI_BYTES_WASM_SIGNATURES[sym] ?? { params: [], results: [] };
    types.push([0x60, ...uleb(sig.params.length), ...sig.params, ...uleb(sig.results.length), ...sig.results]);
    funcTypeIdxs.push(types.length - 1);
    const body = sig.results.length === 1 && sig.results[0] === 0x7f
      ? [0, 0x41, 0x00, 0x0b]
      : [0, 0x0b];
    bodies.push([...uleb(body.length), ...body]);
  }
  const typeSec = sec(1, [...uleb(types.length), ...types.flat()]);
  const funcSec = sec(3, [...uleb(symbols.length), ...funcTypeIdxs]);
  const expBytes = symbols.flatMap((s, i) => { const b = Buffer.from(s, 'utf8'); return [...uleb(b.length), ...b, 0, ...uleb(i)]; });
  const expSec = sec(7, [...uleb(symbols.length), ...expBytes]);
  const codeSec = sec(10, [...uleb(symbols.length), ...bodies.flat()]);
  const cust = Buffer.from(`tag_${tagByte}`, 'utf8');
  const custSec = sec(0, [...uleb(cust.length), ...cust]);
  return Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...expSec, ...codeSec, ...custSec]);
}

function writeAbiManifest(appDir, platforms) {
  const artDir = path.join(appDir, 'generated', 'artifacts');
  fs.mkdirSync(artDir, { recursive: true });
  const platMap = {};
  const macSdk = execFileSync('xcrun', ['--sdk', 'macosx', '--show-sdk-path'], { encoding: 'utf8' }).trim();
  const iosSdk = execFileSync('xcrun', ['--sdk', 'iphoneos', '--show-sdk-path'], { encoding: 'utf8' }).trim();
  for (const p of platforms) {
    const ext = p === 'web' ? 'wasm' : 'dylib';
    const rel = `generated/artifacts/${p}.${ext}`;
    const abs = path.join(appDir, rel);
    if (p === 'web') {
      fs.writeFileSync(abs, buildValidWasmStub(p, [...CABI_BYTES_SYMBOLS]));
    } else if (p === 'macos' || p === 'ios') {
      const src = [
        '#include <stdint.h>',
        '#include <stddef.h>',
        'typedef struct SpinaKernelHandle SpinaKernelHandle;',
        'typedef struct { uint8_t *ptr; size_t len; size_t cap; } SpinaBuf;',
        `const char *spina_test_platform(void) { return ${JSON.stringify(p)}; }`,
        'uint32_t spina_kernel_abi_version(void) { return 1; }',
        'int32_t spina_kernel_open(const uint8_t *a, size_t b, SpinaKernelHandle **c, SpinaBuf *d) { (void)a;(void)b;(void)c;(void)d; return 0; }',
        'int32_t spina_kernel_dispatch(SpinaKernelHandle *a, const uint8_t *b, size_t c, SpinaBuf *d) { (void)a;(void)b;(void)c;(void)d; return 0; }',
        'int32_t spina_kernel_snapshot(SpinaKernelHandle *a, SpinaBuf *b) { (void)a;(void)b; return 0; }',
        'int32_t spina_kernel_poll_effects(SpinaKernelHandle *a, uint32_t b, SpinaBuf *c) { (void)a;(void)b;(void)c; return 0; }',
        'void spina_kernel_close(SpinaKernelHandle *a) { (void)a; }',
        'void spina_buf_free(SpinaBuf a) { (void)a; }',
      ].join('\n');
      const target = p === 'ios' ? 'arm64-apple-ios18.0' : 'arm64-apple-macos14.0';
      const sdk = p === 'ios' ? iosSdk : macSdk;
      execFileSync('clang', ['-shared', '-target', target, '-isysroot', sdk, '-x', 'c', '-', '-o', abs], { input: src, stdio: ['pipe', 'ignore', 'pipe'] });
    } else {
      throw new Error(`No native shared-library cross-linker provisioned on macOS for ${p}`);
    }
    platMap[p] = { artifact_path: rel, artifact_sha256: sha256File(abs), symbols: [...CABI_BYTES_SYMBOLS] };
  }
  const manifest = { abi_version: CABI_BYTES_ABI_VERSION, contract_sha256: hashContractsDir(appDir).contractSha256, core_sha256: hashCoreSources(appDir), platforms: platMap };
  fs.writeFileSync(path.join(appDir, 'generated/abi-verified.json'), JSON.stringify(manifest) + '\n');
  return manifest;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN = path.join(REPO_ROOT, 'bin', 'spina.mjs');

function mkTmp(prefix = 'spina-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function cleanGitEnv(extra = {}) {
  const env = { ...process.env, ...extra };
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR']) {
    delete env[k];
  }
  return env;
}

function runCli(args, { cwd = REPO_ROOT, env = {} } = {}) {
  try {
    const stdout = execFileSync('node', [BIN, ...args], {
      cwd,
      encoding: 'utf8',
      env: cleanGitEnv(env),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return { status: err.status ?? 1, stdout: err.stdout ?? '', stderr: err.stderr ?? '' };
  }
}

test('CLI rejects any --skip-* flag fail-closed', () => {
  const r = runCli(['check', '--skip-rt']);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /forbids skip flags/i);
});

test('spina init default (inproc, 4 platforms, cabi-bytes 7 symbols) passes check in dev with full toolchains', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'my-app');
  try {
    const init = runCli(['init', 'my-app', '--dir', appDir]);
    assert.equal(init.status, 0, init.stderr);
    assert.ok(fs.existsSync(path.join(appDir, 'spina.toml')));
    assert.ok(fs.existsSync(path.join(appDir, 'spina.lock')));

    const header = fs.readFileSync(path.join(appDir, 'core/include/spina_kernel.h'), 'utf8');
    for (const sym of CABI_BYTES_SYMBOLS) {
      assert.ok(header.includes(sym), `missing symbol ${sym} in header`);
    }
    assert.match(header, new RegExp(`@generated by spina ${SPINA_VERSION.replace(/\./g, '\\.')} abi_sha256:[a-f0-9]{64} — DO NOT EDIT`));

    const genCheck = runCli(['gen', '--check', '--dir', appDir]);
    assert.equal(genCheck.status, 0, genCheck.stderr);

    // P0 #3: without compiled ABI manifest, cabi_x_platform stays UNPROVISIONED (not fake-green PASS).
    const devChk = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], {
      env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' },
    });
    assert.equal(devChk.status, 0, devChk.stdout + devChk.stderr);
    const devParsed = JSON.parse(devChk.stdout);
    assert.equal(devParsed.cell_matrix.counts.fail, 0);
    assert.ok(devParsed.cell_matrix.counts.unprovisioned > 0);
    assert.equal(devParsed.invariants.INV_NO_SILENT_SKIP.verdict, 'UNPROVISIONED');

    // Once compiled ABI manifest matches current contract_sha256, dev check with explicit toolchains passes cleanly
    // while release mode strictly rejects injected toolchains and stale manifests.
    fs.mkdirSync(path.join(appDir, 'generated'), { recursive: true });
    const abiManifest = writeAbiManifest(appDir, ['macos', 'ios', 'web']);
    const tcAll = { macos: true, ios: true, android: true, web: true };
    const fullDev = runCheck(appDir, { mode: 'dev', toolchains: tcAll });
    assert.equal(fullDev.cell_matrix.counts.fail, 0, JSON.stringify(fullDev.errors));
    assert.equal(fullDev.cell_matrix.counts.unprovisioned, 7);
    const relInj = runCheck(appDir, { mode: 'release', toolchains: tcAll });
    assert.equal(relInj.ok, false);
    assert.match(relInj.errors.join('\n'), /injected toolchains are forbidden in release/i);
    // Copied platform artifact record is rejected (UNPROVISIONED)
    const copied = { ...abiManifest, platforms: { ...abiManifest.platforms, ios: abiManifest.platforms.macos } };
    fs.writeFileSync(path.join(appDir, 'generated/abi-verified.json'), JSON.stringify(copied) + '\n');
    assert.equal(runCheck(appDir, { mode: 'dev', toolchains: tcAll }).cell_matrix.cells.filter((c) => c.row === 'spina_kernel_open' && c.col === 'ios' && c.status === 'UNPROVISIONED').length, 1);
    fs.writeFileSync(path.join(appDir, 'generated/abi-verified.json'), JSON.stringify({ ...abiManifest, contract_sha256: '0'.repeat(64) }) + '\n');
    const staleDev = runCheck(appDir, { mode: 'dev', toolchains: tcAll });
    assert.equal(staleDev.cell_matrix.cells.filter((c) => c.axis === 'cabi_x_platform' && c.status === 'UNPROVISIONED').length, 28);
    const staleRel = runCheck(appDir, { mode: 'release' });
    assert.equal(staleRel.ok, false);
    assert.ok(staleRel.cell_matrix.cells.filter((c) => c.axis === 'cabi_x_platform' && c.status === 'UNPROVISIONED').length === 28);
    // Non-function C identifier fails DECLARED check + empty SDK dirs report unavailable
    const hdr = path.join(appDir, 'core/include/spina_kernel.h');
    const origHdr = fs.readFileSync(hdr, 'utf8');
    fs.writeFileSync(hdr, origHdr.replace(/int32_t spina_kernel_open\([^;]*\);/, 'int spina_kernel_open;'));
    assert.equal(runCheck(appDir, { mode: 'dev', toolchains: tcAll }).cell_matrix.cells.some((c) => c.row === 'spina_kernel_open' && c.declaration_status === 'MISSING'), true);
    fs.writeFileSync(hdr, origHdr);
    const emptySdk = path.join(root, 'empty-sdk');
    fs.mkdirSync(path.join(emptySdk, 'cmdline-tools'), { recursive: true });
    fs.mkdirSync(path.join(emptySdk, 'hmscore'), { recursive: true });
    const sdkChk = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], { env: { ANDROID_HOME: emptySdk, DEVECO_SDK_HOME: emptySdk, PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin` } });
    assert.ok(JSON.parse(sdkChk.stdout).cell_matrix.cells.some((c) => c.row === 'android' && c.status === 'UNPROVISIONED'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('spina init --archetype inproc --audio-rt --all + add-platform generate HarmonyOS $r(app.color.*) + dark parity', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'synth-app');
  try {
    const init = runCli(['init', 'synth-app', '--dir', appDir, '--archetype', 'inproc', '--audio-rt', '--all']);
    assert.equal(init.status, 0, init.stderr);

    const ets = fs.readFileSync(path.join(appDir, 'harmony/generated/SpinaTokens.generated.ets'), 'utf8');
    assert.match(ets, /\$r\('app\.color\.spina_/);
    assert.doesNotMatch(ets, /['"]#[0-9A-Fa-f]{6,8}['"]/);
    assert.ok(fs.existsSync(path.join(appDir, 'harmony/entry/src/main/resources/base/element/color.json')));
    assert.ok(fs.existsSync(path.join(appDir, 'harmony/entry/src/main/resources/dark/element/color.json')));
    assert.ok(fs.existsSync(path.join(appDir, 'linux/generated/po/en.po')));
    assert.ok(fs.existsSync(path.join(appDir, 'windows/Generated/Strings/en-US/Resources.resw')));
    assert.ok(fs.existsSync(path.join(appDir, 'android/generated/res/values/strings.xml')));
    assert.ok(fs.existsSync(path.join(appDir, 'android/generated/res/values-b+zh+Hans/strings.xml')));
    assert.ok(fs.existsSync(path.join(appDir, 'apple/Generated/Localizable.xcstrings')));
    assert.ok(fs.existsSync(path.join(appDir, 'web/generated/i18n.generated.json')));

    // macOS/iOS (distinct LC_BUILD_VERSION Mach-O MH_DYLIB) & Web (valid WASM) verified; android/harmony/windows stay honestly UNPROVISIONED (21 cells).
    writeAbiManifest(appDir, ['macos', 'ios', 'web']);
    const chk = runCheck(appDir, { mode: 'dev', toolchains: { macos: true, ios: true, android: true, harmony: true, windows: true, linux: true, web: true, tui: true } });
    assert.equal(chk.cell_matrix.counts.fail, 0, JSON.stringify(chk.errors));
    assert.equal(chk.cell_matrix.counts.unprovisioned, 21);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('spina init --archetype daemon --timeline-diff vector-diff --all + add-platform workflow', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'chat-app');
  try {
    const init = runCli(['init', 'chat-app', '--dir', appDir, '--archetype', 'daemon', '--timeline-diff', 'vector-diff', '--platforms', 'macos,web']);
    assert.equal(init.status, 0, init.stderr);
    assert.ok(fs.existsSync(path.join(appDir, 'packaging/macos-tcc/README.md')));
    assert.ok(fs.existsSync(path.join(appDir, 'daemon/internal/generated/defaults_gen.go')));

    const add = runCli(['add-platform', 'harmony', 'linux', '--dir', appDir]);
    assert.equal(add.status, 0, add.stderr);
    assert.ok(fs.existsSync(path.join(appDir, 'harmony/generated/SpinaTokens.generated.ets')));
    assert.ok(fs.existsSync(path.join(appDir, 'linux/generated/spina-tokens.generated.css')));

    const chk = runCheck(appDir, { mode: 'dev', toolchains: { macos: true, harmony: true, linux: true, web: true } });
    assert.equal(chk.ok, true, JSON.stringify(chk.errors));
    assert.equal(chk.cell_matrix.counts.unprovisioned, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('spina.toml rejects cross-archetype conflicts and unknown keys', () => {
  const root = mkTmp();
  try {
    assert.equal(runCli(['init', 'bad1', '--dir', path.join(root, 'bad1'), '--archetype', 'daemon', '--audio-rt']).status, 1);
    assert.equal(runCli(['init', 'bad2', '--dir', path.join(root, 'bad2'), '--archetype', 'daemon', '--bridge', 'cabi-bytes']).status, 1);
    assert.equal(runCli(['init', 'bad3', '--dir', path.join(root, 'bad3'), '--archetype', 'inproc', '--transport', 'uds']).status, 1);

    const ukDir = path.join(root, 'uk');
    assert.equal(runCli(['init', 'uk', '--dir', ukDir]).status, 0);
    fs.appendFileSync(path.join(ukDir, 'spina.toml'), '\nunknown_magic_key = true\n');
    const r = runCli(['check', '--json', '--dir', ukDir]);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /Unknown key/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('NEGATIVE CONTROL 1 — INV_SPINA_CLEAN_GEN fails on edited output and forked generator script', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'nc1');
  try {
    assert.equal(runCli(['init', 'nc1', '--dir', appDir]).status, 0);
    fs.appendFileSync(path.join(appDir, 'web/generated/spina-tokens.generated.css'), '/* drift */\n');
    const drift = runCli(['check', '--json', '--dir', appDir], {
      env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' },
    });
    assert.equal(drift.status, 1);
    assert.equal(JSON.parse(drift.stdout).invariants.INV_SPINA_CLEAN_GEN.ok, false);

    const editedCss = path.join(appDir, 'web/generated/spina-tokens.generated.css');
    const refused = runCli(['gen', '--dir', appDir]);
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /local edits/i);
    fs.rmSync(editedCss);
    assert.equal(runCli(['gen', '--dir', appDir]).status, 0);
    fs.mkdirSync(path.join(appDir, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'scripts/gen-ui-tokens.mjs'), '// fork\n');
    const fork = runCli(['check', '--json', '--dir', appDir], {
      env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' },
    });
    assert.equal(fork.status, 1);
    assert.match(fork.stdout, /forbidden local generator fork/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('NEGATIVE CONTROL 2 — INV_NO_SILENT_SKIP surfaces UNPROVISIONED in dev, fails closed in release', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'nc2');
  try {
    assert.equal(runCli(['init', 'nc2', '--dir', appDir, '--all']).status, 0);
    const dev = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], {
      env: { SPINA_TOOLCHAINS_OVERRIDE: 'web' },
    });
    assert.equal(dev.status, 0);
    const devJson = JSON.parse(dev.stdout);
    assert.equal(devJson.invariants.INV_NO_SILENT_SKIP.verdict, 'UNPROVISIONED');
    assert.ok(devJson.cell_matrix.counts.unprovisioned > 0);

    const rel = runCli(['check', '--mode', 'release', '--json', '--dir', appDir], {
      env: { SPINA_TOOLCHAINS_OVERRIDE: 'web' },
    });
    assert.equal(rel.status, 1);
    const relJson = JSON.parse(rel.stdout);
    assert.equal(relJson.invariants.INV_NO_SILENT_SKIP.ok, false);
    assert.equal(relJson.invariants.INV_NO_SILENT_SKIP.verdict, 'FAIL');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('NEGATIVE CONTROL 3 — INV_ONE_OWNER_RATCHET fails on multi-owner, >500 file, >1200 agg, ratchet growth, and Go cycle', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'nc3');
  try {
    assert.equal(runCli(['init', 'nc3', '--dir', appDir, '--archetype', 'daemon']).status, 0);

    // 3a: duplicate owner in schema_v1.json
    const schemaPath = path.join(appDir, 'contracts/schema_v1.json');
    const badSchema = { schema_version: 1, settings: { foo: { owners: ['core', 'shell'], type: 'bool', default: true } } };
    fs.writeFileSync(schemaPath, JSON.stringify(badSchema, null, 2) + '\n');
    const rOwner = runCli(['check', '--json', '--dir', appDir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' } });
    assert.equal(rOwner.status, 1);
    assert.equal(JSON.parse(rOwner.stdout).invariants.INV_ONE_OWNER_RATCHET.ok, false);

    // restore schema
    fs.writeFileSync(schemaPath, JSON.stringify({ schema_version: 1, settings: { foo: { owner: 'core', type: 'bool', default: true } } }, null, 2) + '\n');
    assert.equal(runCli(['gen', '--dir', appDir]).status, 0);

    // 3b: aggregate native store > 1,200 LOC across subfolders (apple:BigStore ceiling cannot be evaded)
    fs.mkdirSync(path.join(appDir, 'apple/Sources/Net'), { recursive: true });
    fs.mkdirSync(path.join(appDir, 'apple/Sources/UI'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'apple/Sources/BigStore+Core.swift'), Array.from({ length: 420 }, (_, i) => `let v${i} = ${i}`).join('\n') + '\n');
    fs.writeFileSync(path.join(appDir, 'apple/Sources/Net/BigStore+Net.swift'), Array.from({ length: 420 }, (_, i) => `let n${i} = ${i}`).join('\n') + '\n');
    fs.writeFileSync(path.join(appDir, 'apple/Sources/UI/BigStore+UI.swift'), Array.from({ length: 420 }, (_, i) => `let u${i} = ${i}`).join('\n') + '\n');
    const rAgg = runCli(['check', '--json', '--dir', appDir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' } });
    assert.equal(rAgg.status, 1);
    assert.match(rAgg.stdout, /apple:BigStore.*aggregate LOC/i);

    // 3c: single native store file > 500 LOC & Go file > 1,000 LOC
    fs.rmSync(path.join(appDir, 'apple/Sources'), { recursive: true, force: true });
    fs.mkdirSync(path.join(appDir, 'apple/Sources'), { recursive: true });
    fs.writeFileSync(
      path.join(appDir, 'apple/Sources/SoloStore.swift'),
      Array.from({ length: 501 }, (_, i) => `let s${i} = ${i}`).join('\n') + '\n',
    );
    fs.writeFileSync(
      path.join(appDir, 'daemon/internal/service/ping/huge.go'),
      'package ping\n' + Array.from({ length: 1001 }, (_, i) => `var G${i} = ${i}`).join('\n') + '\n',
    );
    const rCeil = runCli(['check', '--json', '--dir', appDir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' } });
    assert.equal(rCeil.status, 1);
    const ceilErrs = JSON.parse(rCeil.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n');
    assert.match(ceilErrs, /SoloStore\.swift.*501 LOC/);
    assert.match(ceilErrs, /huge\.go.*1002 LOC/);

    // 3d: ratchet cap regression, new exemption, and malformed JSON (structured error, no crash)
    fs.rmSync(path.join(appDir, 'apple/Sources/SoloStore.swift'));
    fs.rmSync(path.join(appDir, 'daemon/internal/service/ping/huge.go'));
    const tomlPath = path.join(appDir, 'spina.toml');
    const origToml = fs.readFileSync(tomlPath, 'utf8');
    fs.writeFileSync(tomlPath, origToml.replace('[guards]\n', '[guards]\nratchet_file = "spina.ratchet.json"\n'));
    fs.writeFileSync(path.join(appDir, 'spina.ratchet.json'), '{bad json');
    const rBadJson = runCli(['check', '--json', '--dir', appDir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' } });
    assert.equal(rBadJson.status, 1);
    assert.match(JSON.parse(rBadJson.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /invalid JSON/i);

    fs.writeFileSync(path.join(appDir, 'spina.ratchet.json.prev'), JSON.stringify({ store_files: { 'a.swift': 600 }, store_aggregates: {}, go_files: {} }));
    fs.writeFileSync(path.join(appDir, 'spina.ratchet.json'), JSON.stringify({ store_files: { 'a.swift': 601, 'b.swift': 550 }, store_aggregates: {}, go_files: {} }));
    const rReg = runCli(['check', '--json', '--dir', appDir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' } });
    assert.equal(rReg.status, 1);
    const regErrs = JSON.parse(rReg.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n');
    assert.match(regErrs, /ratchet regression.*600 -> 601/i);
    assert.match(regErrs, /new legacy exemption.*b\.swift/i);

    // 3d-git: committed ratchet raise caught via SPINA_RATCHET_BASE_REF and HEAD~1 (plus committed .prev rejected)
    fs.rmSync(path.join(appDir, 'spina.ratchet.json.prev'));
    fs.writeFileSync(path.join(appDir, 'spina.ratchet.json'), JSON.stringify({ store_files: { 'a.swift': 600 }, store_aggregates: {}, go_files: {} }));
    execFileSync('git', ['init', '-q'], { cwd: appDir, env: cleanGitEnv() });
    execFileSync('git', ['config', 'user.email', 'test@spina.local'], { cwd: appDir, env: cleanGitEnv() });
    execFileSync('git', ['config', 'user.name', 'Spina Test'], { cwd: appDir, env: cleanGitEnv() });
    execFileSync('git', ['add', 'spina.ratchet.json'], { cwd: appDir, env: cleanGitEnv() });
    execFileSync('git', ['commit', '--no-verify', '-q', '-m', 'base ratchet'], { cwd: appDir, env: cleanGitEnv() });
    const baseSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: appDir, env: cleanGitEnv(), encoding: 'utf8' }).trim();
    fs.writeFileSync(path.join(appDir, 'spina.ratchet.json'), JSON.stringify({ store_files: { 'a.swift': 650 }, store_aggregates: {}, go_files: {} }));
    execFileSync('git', ['add', 'spina.ratchet.json'], { cwd: appDir, env: cleanGitEnv() });
    execFileSync('git', ['commit', '--no-verify', '-q', '-m', 'raise ratchet'], { cwd: appDir, env: cleanGitEnv() });
    const rGitReg = runCli(['check', '--json', '--dir', appDir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' } });
    assert.equal(rGitReg.status, 1);
    assert.match(JSON.parse(rGitReg.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /600 -> 650/i);
    const rBaseRef = runCli(['check', '--json', '--dir', appDir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web', SPINA_RATCHET_BASE_REF: baseSha } });
    assert.equal(rBaseRef.status, 1);
    assert.match(JSON.parse(rBaseRef.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /600 -> 650/i);
    const rBadRef = runCli(['check', '--json', '--dir', appDir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web', SPINA_RATCHET_BASE_REF: 'nonexistent-ref' } });
    assert.equal(rBadRef.status, 1);
    assert.match(JSON.parse(rBadRef.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /not found/i);
    fs.rmSync(path.join(appDir, '.git'), { recursive: true, force: true });

    // 3d-cap: real store file within cap passes, above cap fails with "exceeds ratchet cap"
    fs.writeFileSync(path.join(appDir, 'apple/Sources/SoloStore.swift'), Array.from({ length: 520 }, (_, i) => `let s${i} = ${i}`).join('\n') + '\n');
    fs.writeFileSync(path.join(appDir, 'spina.ratchet.json'), JSON.stringify({ store_files: { 'apple/Sources/SoloStore.swift': 520 }, store_aggregates: {}, go_files: {} }));
    const rCapOk = runCli(['check', '--json', '--dir', appDir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' } });
    assert.equal(rCapOk.status, 0, rCapOk.stdout);
    fs.writeFileSync(path.join(appDir, 'apple/Sources/SoloStore.swift'), Array.from({ length: 521 }, (_, i) => `let s${i} = ${i}`).join('\n') + '\n');
    const rCapOver = runCli(['check', '--json', '--dir', appDir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' } });
    assert.equal(rCapOver.status, 1);
    assert.match(JSON.parse(rCapOver.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /exceeds ratchet cap 520/i);
    fs.rmSync(path.join(appDir, 'apple/Sources/SoloStore.swift'));

    fs.rmSync(path.join(appDir, 'spina.ratchet.json'));
    fs.writeFileSync(tomlPath, origToml);

    // 3e: Go ArchDAG cycle (including '// glob pkg/*' and ')' inside comments)
    fs.writeFileSync(
      path.join(appDir, 'daemon/internal/service/ping/ping.go'),
      'package ping\n// glob pkg/*\nimport (\n  // (legacy note)\n  "example.com/nc3/daemon/internal/gateway"\n)\n/* end */\nconst Command = "spina.ping"\nfunc X() string { return gateway.PingCommand() }\n',
    );
    const rDag = runCli(['check', '--json', '--dir', appDir], { env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' } });
    assert.equal(rDag.status, 1);
    assert.match(rDag.stdout, /ArchDAG/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('NEGATIVE CONTROL 4 — INV_RT_AND_WIRING_ISOLATION catches catch_unwind, glib timer, DOM worklet, unwired cmd, raw-url', () => {
  const root = mkTmp();
  const rtDir = path.join(root, 'nc4-rt');
  const dmDir = path.join(root, 'nc4-dm');
  try {
    assert.equal(runCli(['init', 'nc4-rt', '--dir', rtDir, '--archetype', 'inproc', '--audio-rt', '--all']).status, 0);
    fs.appendFileSync(path.join(rtDir, 'core-rt/src/lib.rs'), '\npub fn bad() { let _ = std::panic::catch_unwind(|| {}); }\n');
    fs.appendFileSync(path.join(rtDir, 'linux/src/audio_pipewire.rs'), 'fn timer() { glib::timeout_add_local(16, || {}); }\n');
    fs.appendFileSync(path.join(rtDir, 'web/src/spina-audio-worklet.ts'), 'export const bad = window.location.href;\n');
    fs.writeFileSync(path.join(rtDir, 'contracts/surfaces.json'), JSON.stringify({ commands: ['spina.ping', 'spina.fakeToggle'] }) + '\n');
    assert.equal(runCli(['gen', '--dir', rtDir]).status, 0);

    const r1 = runCli(['check', '--json', '--dir', rtDir], {
      env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,harmony,windows,linux,web' },
    });
    assert.equal(r1.status, 1);
    const errs1 = JSON.parse(r1.stdout).invariants.INV_RT_AND_WIRING_ISOLATION.errors.join('\n');
    assert.match(errs1, /catch_unwind/i);
    assert.match(errs1, /glib::timeout_add/i);
    assert.match(errs1, /zero-DOM/i);
    assert.match(errs1, /spina\.fakeToggle/);

    assert.equal(runCli(['init', 'nc4-dm', '--dir', dmDir, '--archetype', 'daemon']).status, 0);
    fs.appendFileSync(path.join(dmDir, 'web/src/app.ts'), '\nexport const url = "http://127.0.0.1:9999/api";\n');
    const r2 = runCli(['check', '--json', '--dir', dmDir], {
      env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' },
    });
    assert.equal(r2.status, 1);
    assert.match(r2.stdout, /raw-url/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('NEGATIVE CONTROL 5 — INV_PLATFORM_BOUNDARY_AND_FAST_LOOP catches TCC leak, SPINA_LOCAL_CORE=1, ArkTS any, brand leak, forked secret_patterns.json', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'nc5');
  try {
    assert.equal(runCli(['init', 'nc5', '--dir', appDir, '--archetype', 'daemon', '--all']).status, 0);
    fs.mkdirSync(path.join(appDir, 'ios'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'ios/Bad.swift'), '// packaging/macos-tcc/libnc5d.dylib\n');
    fs.writeFileSync(path.join(appDir, 'harmony/entry/src/main/ets/dto/BadDTO.ets'), 'export interface BadDTO { x: any; }\n');
    fs.writeFileSync(path.join(appDir, 'contracts/brand.json'), JSON.stringify({ forbidden_terms: ['OldBrand'], allow_masks: [], allow_paths: [] }) + '\n');
    fs.writeFileSync(path.join(appDir, 'web/src/leak.ts'), 'export const name = "OldBrand";\n');
    fs.writeFileSync(path.join(appDir, 'secret_patterns.json'), '[]\n');
    assert.equal(runCli(['gen', '--dir', appDir]).status, 0);

    const r = runCli(['check', '--mode', 'release', '--json', '--dir', appDir], {
      env: {
        SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,harmony,windows,linux,web',
        SPINA_LOCAL_CORE: '1',
      },
    });
    assert.equal(r.status, 1);
    const errs = JSON.parse(r.stdout).invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors.join('\n');
    assert.match(errs, /macos-tcc/i);
    assert.match(errs, /SPINA_LOCAL_CORE=1/i);
    assert.match(errs, /any\/unknown/i);
    assert.match(errs, /@Sendable/i);
    assert.match(errs, /OldBrand/);
    assert.match(errs, /forked local secret catalog.*secret_patterns\.json/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Token Tier-2 OS chrome rejection, i18n .ftl rejection, and mutually exclusive uniffi profile', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'guards');
  try {
    assert.equal(runCli(['init', 'guards', '--dir', appDir, '--bridge', 'uniffi']).status, 0);
    assert.ok(fs.existsSync(path.join(appDir, 'generated/ffi-profile.json')));
    assert.ok(!fs.existsSync(path.join(appDir, 'core/include/spina_kernel.h')));

    // Tier-2 token rejected
    const tokPath = path.join(appDir, 'contracts/tokens.json');
    const tok = JSON.parse(fs.readFileSync(tokPath, 'utf8'));
    tok.color.light.liquidGlassBg = { $value: '#FFFFFF', $type: 'color' };
    tok.color.dark.liquidGlassBg = { $value: '#000000', $type: 'color' };
    fs.writeFileSync(tokPath, JSON.stringify(tok, null, 2) + '\n');
    const rTok = runCli(['gen', '--dir', appDir]);
    assert.equal(rTok.status, 1);
    assert.match(rTok.stderr, /Tier-2 OS chrome/i);

    // .ftl rejected
    delete tok.color.light.liquidGlassBg;
    delete tok.color.dark.liquidGlassBg;
    fs.writeFileSync(tokPath, JSON.stringify(tok, null, 2) + '\n');
    fs.writeFileSync(path.join(appDir, 'contracts/i18n/en.ftl'), 'hello = Hi\n');
    const rFtl = runCli(['gen', '--dir', appDir]);
    assert.equal(rFtl.status, 1);
    assert.match(rFtl.stderr, /Fluent/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Audit P1/P2 regressions — [guards] type checks, __proto__ defense, duplicate sections, prebuilt traversal', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'sec');
  try {
    assert.equal(runCli(['init', 'sec', '--dir', appDir]).status, 0);
    const tomlPath = path.join(appDir, 'spina.toml');
    const baseToml = fs.readFileSync(tomlPath, 'utf8');

    // Non-string ratchet_file & leak_patterns_ref rejected cleanly (no crash, no silent disable)
    fs.writeFileSync(tomlPath, baseToml + 'ratchet_file = true\n');
    const rBadRatchet = runCli(['check', '--json', '--dir', appDir]);
    assert.equal(rBadRatchet.status, 1);
    assert.match(rBadRatchet.stdout, /ratchet_file must be a non-empty string/i);

    fs.writeFileSync(tomlPath, baseToml.replace(/leak_patterns_ref = .*/, 'leak_patterns_ref = 5'));
    const rBadLeak = runCli(['check', '--json', '--dir', appDir]);
    assert.equal(rBadLeak.status, 1);
    assert.match(rBadLeak.stdout, /leak_patterns_ref must be a non-empty string/i);

    // __proto__ section & key rejected
    fs.writeFileSync(tomlPath, baseToml + '\n[__proto__]\nbogus = 1\n');
    const rProtoSec = runCli(['check', '--json', '--dir', appDir]);
    assert.equal(rProtoSec.status, 1);
    assert.match(rProtoSec.stdout, /Invalid TOML section header/i);

    fs.writeFileSync(tomlPath, baseToml + '\n__proto__ = "x"\n');
    const rProtoKey = runCli(['check', '--json', '--dir', appDir]);
    assert.equal(rProtoKey.status, 1);
    assert.match(rProtoKey.stdout, /Invalid TOML key/i);

    // Duplicate [core] section rejected
    fs.writeFileSync(tomlPath, baseToml + '\n[core]\ntimeline_diff = "none"\n');
    const rDupSec = runCli(['check', '--json', '--dir', appDir]);
    assert.equal(rDupSec.status, 1);
    assert.match(rDupSec.stdout, /Duplicate or colliding TOML section header/i);

    // [schema_version] null-prototype table header returns structured error (no TypeError crash)
    fs.writeFileSync(tomlPath, baseToml.replace(/^schema_version = 1\n/, '') + '\n[schema_version]\nx = 1\n');
    const rSchemaSec = runCli(['check', '--json', '--dir', appDir]);
    assert.equal(rSchemaSec.status, 1);
    assert.match(JSON.parse(rSchemaSec.stdout).errors.join('\n'), /Unsupported schema_version/i);

    // Prebuilt path traversal blocked
    fs.writeFileSync(tomlPath, baseToml);
    const lockPath = path.join(appDir, 'spina.lock');
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    lock.prebuilt_artifacts = { '../../escape.zip': '0'.repeat(64) };
    fs.writeFileSync(lockPath, JSON.stringify(lock, null, 2) + '\n');
    const rTrav = runCli(['check', '--json', '--dir', appDir], {
      env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web' },
    });
    assert.equal(rTrav.status, 1);
    assert.match(rTrav.stdout, /escapes repository root/i);

    // Directory named spina.toml returns structured read error (non-ENOENT)
    const dirToml = path.join(root, 'dir-toml');
    fs.mkdirSync(path.join(dirToml, 'spina.toml'), { recursive: true });
    const rDirErr = runCli(['check', '--json', '--dir', dirToml]);
    assert.equal(rDirErr.status, 1);
    assert.match(JSON.parse(rDirErr.stdout).errors.join('\n'), /Failed to read spina\.toml/i);

    // P0 regression: symlink write escape blocked on init & gen
    const outside = path.join(root, 'outside.txt');
    fs.writeFileSync(outside, 'SAFE');
    const symDir = path.join(root, 'sym-app');
    fs.mkdirSync(path.join(symDir, 'core/include'), { recursive: true });
    assert.equal(runCli(['init', 'sym-app', '--dir', symDir]).status, 0);
    fs.rmSync(path.join(symDir, 'core/include/spina_kernel.h'));
    fs.symlinkSync(outside, path.join(symDir, 'core/include/spina_kernel.h'));
    assert.equal(runCli(['gen', '--dir', symDir]).status, 1);
    assert.equal(fs.readFileSync(outside, 'utf8'), 'SAFE');

    // P0 regression: token name injection rejected
    fs.rmSync(path.join(symDir, 'core/include/spina_kernel.h'));
    assert.equal(runCli(['gen', '--dir', symDir]).status, 0);
    const tPath = path.join(symDir, 'contracts/tokens.json');
    const tokDoc = JSON.parse(fs.readFileSync(tPath, 'utf8'));
    tokDoc.space['gap: CGFloat = 0 //'] = { $value: '4px', $type: 'dimension' };
    fs.writeFileSync(tPath, JSON.stringify(tokDoc, null, 2) + '\n');
    assert.match(runCli(['gen', '--dir', symDir]).stderr, /Invalid token key/i);

    // P0 regression: conflicting owner + owners rejected
    const sPath = path.join(symDir, 'contracts/schema_v1.json');
    fs.writeFileSync(sPath, JSON.stringify({ schema_version: 1, settings: { x: { owner: 'core', owners: ['shell'], type: 'bool', default: true } } }) + '\n');
    const rConfOwner = runCli(['check', '--json', '--dir', symDir]);
    assert.equal(rConfOwner.status, 1);
    assert.match(JSON.parse(rConfOwner.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /both "owner" and "owners"/i);

    // P0 regression: missing secret_patterns.json fails closed in release mode (with clean lockfile)
    const validLock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    validLock.prebuilt_artifacts = {};
    fs.writeFileSync(lockPath, JSON.stringify(validLock, null, 2) + '\n');
    const rMissSec = runCli(['check', '--mode', 'release', '--json', '--dir', appDir], {
      env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web', LEGION13_ROOT: path.join(root, 'missing-legion') },
    });
    assert.equal(rMissSec.status, 1);
    assert.match(JSON.parse(rMissSec.stdout).invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors.join('\n'), /leak_patterns_ref missing in release mode/i);

    // P1 regression: --dir refuses flag value (--check cannot be swallowed)
    assert.equal(runCli(['gen', '--dir', '--check']).status, 2);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Wave 1.0 — Draft 2020-12 schema, nested i18n flattening, obsolete isFile guard, dev UNPROVISIONED secret catalog, ERR_VALIDATION', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'w10');
  try {
    assert.equal(runCli(['init', 'w10', '--dir', appDir]).status, 0);

    // 1. Draft 2020-12 JSON Schema (properties recursion + x-spina-owner)
    const schemaPath = path.join(appDir, 'contracts/schema_v1.json');
    fs.writeFileSync(schemaPath, JSON.stringify({
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      type: 'object',
      properties: {
        schema_version: { const: 1 },
        left_handed: { type: 'boolean', default: false, 'x-spina-owner': 'shell' },
        tuner: {
          type: 'object',
          'x-spina-owner': 'core',
          properties: {
            noise_gate_rms: { type: 'number', default: 0.015 },
            a4_hz: { type: 'integer', default: 440 },
          },
        },
        untyped_nullable: { type: ['string', 'null'] },
      },
    }, null, 2) + '\n');

    // 2. Nested plain-object i18n tree (sorted) + structured leaf ($leaf: true) + plural
    fs.writeFileSync(path.join(appDir, 'contracts/i18n/en.json'), JSON.stringify({
      appName: 'Tonus',
      greet: { $leaf: true, description: 'Greeting', plural: { one: '{n} note', other: '{n} notes' }, value: 'Hi {name}' },
      nav: { settings: 'Settings', tuner: 'Tuner' },
    }, null, 2) + '\n');
    fs.writeFileSync(path.join(appDir, 'contracts/i18n/zh-Hans.json'), JSON.stringify({
      appName: 'Tonus',
      greet: { $leaf: true, description: 'Greeting', plural: { one: '{n} 个音', other: '{n} 个音' }, value: '你好 {name}' },
      nav: { settings: '设置', tuner: '调音' },
    }, null, 2) + '\n');

    const gen = runCli(['gen', '--dir', appDir]);
    assert.equal(gen.status, 0, gen.stderr);
    const rsDefs = fs.readFileSync(path.join(appDir, 'core/generated/spina_defaults.rs'), 'utf8');
    assert.match(rsDefs, /DEFAULT_TUNER_NOISE_GATE_RMS: f64 = 0\.015; \/\/ owner: core/);
    assert.match(rsDefs, /DEFAULT_LEFT_HANDED: bool = false; \/\/ owner: shell/);
    const webI18n = JSON.parse(fs.readFileSync(path.join(appDir, 'web/generated/i18n.generated.json'), 'utf8'));
    assert.equal(webI18n.messages.en['nav.tuner'], 'Tuner');
    assert.equal(webI18n.messages['zh-Hans']['nav.tuner'], '调音');
    assert.equal(webI18n.messages.en.greet, 'Hi {name}');

    // 3. Draft 2020-12 leaf with default missing x-spina-owner fails closed
    fs.writeFileSync(schemaPath, JSON.stringify({
      type: 'object',
      properties: { bad_leaf: { type: 'boolean', default: true } },
    }) + '\n');
    assert.match(runCli(['gen', '--dir', appDir]).stderr, /x-spina-owner/i);
    // Restore valid Draft 2020-12 schema
    fs.writeFileSync(schemaPath, JSON.stringify({
      type: 'object',
      properties: { ok_leaf: { type: 'boolean', default: true, 'x-spina-owner': 'core' } },
    }) + '\n');
    assert.equal(runCli(['gen', '--dir', appDir]).status, 0);

    // 4. Obsolete entry pointing to a directory does not crash sha256File
    const lockPath = path.join(appDir, 'spina.lock');
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    fs.mkdirSync(path.join(appDir, 'stale_dir'), { recursive: true });
    lock.generated['stale_dir'] = '0'.repeat(64);
    fs.writeFileSync(lockPath, JSON.stringify(lock, null, 2) + '\n');
    assert.equal(runCli(['gen', '--dir', appDir]).status, 0);
    assert.ok(fs.existsSync(path.join(appDir, 'stale_dir')));

    // 5. Dev mode surfaces UNPROVISIONED cell & warning when external secret_patterns.json is absent
    const devMiss = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], {
      env: { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,web', LEGION13_ROOT: path.join(root, 'no-legion') },
    });
    assert.equal(devMiss.status, 0, devMiss.stdout + devMiss.stderr);
    const devJson = JSON.parse(devMiss.stdout);
    assert.equal(devJson.invariants.INV_NO_SILENT_SKIP.verdict, 'UNPROVISIONED');
    assert.ok(devJson.cell_matrix.cells.some((c) => c.col === 'secret-scan' && c.status === 'UNPROVISIONED'));
    assert.match(devJson.cell_matrix.warnings.join('\n'), /secret-scan.*UNPROVISIONED/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
