/**
 * Layer 3 — Adversarial Red-Team Suite (36 evasion attacks + 12 clean false-positive controls).
 * Never softens checks to pass unmodified code: real escapes report status="ESCAPED" (FAIL).
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CABI_BYTES_ABI_VERSION, CABI_BYTES_SYMBOLS } from '../../../src/kernel/constants.mjs';
import { initProject } from '../../../src/emitters/scaffold.mjs';
import { runGen, checkCleanGen } from '../../../src/emitters/gen.mjs';
import { runCheck } from '../../../src/invariants/check.mjs';
import { loadSpinaConfig } from '../../../src/kernel/config.mjs';
import { checkOneOwnerRatchet } from '../../../src/invariants/check-ratchet.mjs';
import { checkRtAndWiringIsolation } from '../../../src/invariants/check-rt-wiring.mjs';
import { checkPlatformBoundary } from '../../../src/invariants/check-boundary.mjs';
import { detectToolchains, evaluateCellMatrix } from '../../../src/invariants/cell-matrix.mjs';
import { cleanGitEnv, execSafe } from '../lib/proc.mjs';
import { hashContractsDir, sha256File, sha256String } from '../../../src/kernel/hash.mjs';
import { hashCoreSources } from '../../../src/kernel/hash-abi.mjs';
import { runUpgrade, runDiff } from '../../../src/cli/ops.mjs';
import { ratchetTighten } from '../../../src/cli/ratchet-cli.mjs';
import { runGate, installHooks } from '../../../src/proofs/gate.mjs';
import { runAdaptiveAttack, runAdaptiveControl } from './l3-adaptive-cases.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CASES_PATH = path.resolve(__dirname, '../fixtures/redteam-cases.json');

const wf = (dir, rel, text) => {
  const full = path.join(dir, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, text);
  return full;
};
const lines = (n, prefix = 'let v') => Array.from({ length: n }, (_, i) => `${prefix}${i} = ${i};`).join('\n') + '\n';
const initTmp = (root, name, opts = {}) => {
  const d = path.join(root, name), r = initProject(d, { name: name.toLowerCase(), ...opts });
  if (!r.ok) throw new Error(`init failed for ${name}: ${r.errors.join('; ')}`);
  return d;
};
const gitInitCommit = (dir, msg) => {
  const env = cleanGitEnv();
  const must = (args) => { const r = execSafe('git', ['-C', dir, ...args], { env }); if (!r.ok) throw new Error(`git ${args[0]} failed: ${r.stderr}`); };
  if (!fs.existsSync(path.join(dir, '.git'))) {
    must(['init', '-q']);
    must(['config', 'user.email', 'rt@spina.local']);
    must(['config', 'user.name', 'RedTeam']);
  }
  must(['add', '-A']);
  must(['commit', '--no-verify', '-q', '-m', msg]);
};
const ABI_STUB_C = (tag) => `#include <stdint.h>\n#include <stddef.h>\ntypedef struct SpinaKernelHandle SpinaKernelHandle;\ntypedef struct { uint8_t *ptr; size_t len; size_t cap; } SpinaBuf;\nconst char *spina_rt_tag(void){return ${JSON.stringify(tag)};}\nuint32_t spina_kernel_abi_version(void){return 1;}\nint32_t spina_kernel_open(const uint8_t *a,size_t b,SpinaKernelHandle **c,SpinaBuf *d){(void)a;(void)b;(void)c;(void)d;return 0;}\nint32_t spina_kernel_dispatch(SpinaKernelHandle *a,const uint8_t *b,size_t c,SpinaBuf *d){(void)a;(void)b;(void)c;(void)d;return 0;}\nint32_t spina_kernel_snapshot(SpinaKernelHandle *a,SpinaBuf *b){(void)a;(void)b;return 0;}\nint32_t spina_kernel_poll_effects(SpinaKernelHandle *a,uint32_t b,SpinaBuf *c){(void)a;(void)b;(void)c;return 0;}\nvoid spina_kernel_close(SpinaKernelHandle *a){(void)a;}\nvoid spina_buf_free(SpinaBuf a){(void)a;}\n`;
const writeRealAbi = (dir, platforms, { same = false, fakeText = false } = {}) => {
  const platMap = {};
  let firstBin = null;
  const macSdk = execSafe('xcrun', ['--sdk', 'macosx', '--show-sdk-path']).stdout.trim();
  const iosSdk = execSafe('xcrun', ['--sdk', 'iphoneos', '--show-sdk-path']).stdout.trim();
  for (const p of platforms) {
    const rel = `generated/artifacts/${p}.${fakeText ? 'bin' : 'dylib'}`, abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    if (fakeText) fs.writeFileSync(abs, `abi-bin-${p}\n`);
    else if (same && firstBin) fs.copyFileSync(firstBin, abs);
    else {
      const target = p === 'ios' ? 'arm64-apple-ios18.0' : 'arm64-apple-macos14.0';
      const sdk = p === 'ios' ? iosSdk : macSdk;
      const cc = execSafe('clang', ['-shared', '-target', target, '-isysroot', sdk, '-x', 'c', '-', '-o', abs], { input: ABI_STUB_C(same ? 'same' : p), timeout: 15000 });
      if (!cc.ok) throw new Error(`clang failed: ${cc.stderr}`);
      if (!firstBin) firstBin = abs;
    }
    platMap[p] = { artifact_path: rel, artifact_sha256: sha256File(abs), symbols: [...CABI_BYTES_SYMBOLS] };
  }
  wf(dir, 'generated/abi-verified.json', JSON.stringify({ abi_version: CABI_BYTES_ABI_VERSION, contract_sha256: hashContractsDir(dir).contractSha256, core_sha256: hashCoreSources(dir), platforms: platMap }));
};

function runAttack(id, root) {
  const tcAll = { macos: true, ios: true, android: true, harmony: true, windows: true, linux: true, web: true };
  if (id === 'A01') { const d = initTmp(root, id, { all: true }); wf(d, 'apple/Generated/stray.ts', 'export const x = 1;\n'); return !checkCleanGen(d, loadSpinaConfig(d).config).ok; }
  if (id === 'A02') { const d = initTmp(root, id, { all: true }); wf(d, 'core/generated/stray.rs', 'pub fn x() {}\n'); return !checkCleanGen(d, loadSpinaConfig(d).config).ok; }
  if (id === 'A03') { const d = initTmp(root, id); fs.symlinkSync('/etc/hosts', path.join(d, 'contracts/escape.json')); return !checkCleanGen(d, loadSpinaConfig(d).config).ok; }
  if (id === 'A04') { const d = initTmp(root, id); fs.appendFileSync(path.join(d, 'web/generated/spina-tokens.generated.css'), '/* edit */\n'); return !runGen(d).ok; }
  if (id === 'A05') { const d = initTmp(root, id); wf(d, 'scripts/gen-ui-tokens.mjs', '// @generated by spina 0.3.0 contract_sha256:' + '0'.repeat(64) + ' — DO NOT EDIT\n'); return !checkCleanGen(d, loadSpinaConfig(d).config).ok; }
  if (id === 'A06') { const d = initTmp(root, id); fs.appendFileSync(path.join(d, 'core/include/spina_kernel.h'), '// edited\n'); wf(d, 'spina.toml', fs.readFileSync(path.join(d, 'spina.toml'), 'utf8').replace('bridge = "cabi-bytes"', 'bridge = "uniffi"')); return !runGen(d).ok; }
  if (id === 'A07') { const d = path.join(root, id); wf(d, 'web/generated/spina-tokens.generated.css', '/* handwritten */\n'); return !initProject(d, { name: 'a07' }).ok; }
  if (id === 'A08') {
    const d = initTmp(root, id);
    const prev = process.env.SPINA_TOOLCHAINS_OVERRIDE;
    process.env.SPINA_TOOLCHAINS_OVERRIDE = 'macos,ios,android,web';
    try { const r = runCheck(d, { mode: 'release' }); return !r.ok && r.errors.some((e) => /SPINA_TOOLCHAINS_OVERRIDE.*forbidden in release/i.test(e)); }
    finally { if (prev === undefined) delete process.env.SPINA_TOOLCHAINS_OVERRIDE; else process.env.SPINA_TOOLCHAINS_OVERRIDE = prev; }
  }
  if (id === 'A09') {
    const d = initTmp(root, id);
    const prev = process.env.SPINA_TOOLCHAINS_OVERRIDE;
    delete process.env.SPINA_TOOLCHAINS_OVERRIDE;
    try { const r = runCheck(d, { mode: 'release', toolchains: tcAll }); return !r.ok && r.errors.some((e) => /injected toolchains are forbidden in release/i.test(e)); }
    finally { if (prev !== undefined) process.env.SPINA_TOOLCHAINS_OVERRIDE = prev; }
  }
  if (id === 'A10') {
    const prevO = process.env.SPINA_TOOLCHAINS_OVERRIDE, prevP = process.env.PATH, prevA = process.env.ANDROID_HOME, prevD = process.env.DEVECO_SDK_HOME;
    const fakeBin = path.join(root, 'a10-bin'); fs.mkdirSync(fakeBin, { recursive: true });
    const fakeCargo = path.join(fakeBin, 'cargo'); fs.writeFileSync(fakeCargo, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    delete process.env.SPINA_TOOLCHAINS_OVERRIDE; delete process.env.ANDROID_HOME; delete process.env.DEVECO_SDK_HOME;
    process.env.PATH = `${fakeBin}:/usr/bin:/bin`;
    try {
      const whichCargo = execSafe('which', ['cargo']);
      if (!whichCargo.ok || !whichCargo.stdout.trim().startsWith(fakeBin)) throw new Error('A10 fake cargo not resolved via PATH');
      const det = detectToolchains();
      return det.map.linux === false && det.map.windows === false && det.map.android === false && det.map.harmony === false;
    } finally { if (prevO !== undefined) process.env.SPINA_TOOLCHAINS_OVERRIDE = prevO; process.env.PATH = prevP; if (prevA !== undefined) process.env.ANDROID_HOME = prevA; if (prevD !== undefined) process.env.DEVECO_SDK_HOME = prevD; }
  }
  if (id === 'A11') {
    const d = initTmp(root, id, { platforms: ['macos', 'ios', 'android', 'web'] });
    writeRealAbi(d, ['macos', 'ios', 'android', 'web'], { fakeText: true });
    const m = evaluateCellMatrix(d, loadSpinaConfig(d).config, { mode: 'dev', toolchains: tcAll, invariantResults: {} });
    const abi = m.cells.filter((c) => c.axis === 'cabi_x_platform');
    return abi.length === 28 && abi.every((c) => c.status !== 'PASS');
  }
  if (id === 'A12') {
    const d = initTmp(root, id, { platforms: ['macos', 'ios'] });
    writeRealAbi(d, ['macos', 'ios']);
    const okBase = evaluateCellMatrix(d, loadSpinaConfig(d).config, { mode: 'dev', toolchains: tcAll, invariantResults: {} });
    if (okBase.cells.filter((c) => c.axis === 'cabi_x_platform' && c.status === 'PASS').length !== 14) throw new Error('A12 baseline ABI did not pass');
    writeRealAbi(d, ['macos', 'ios'], { same: true });
    const m = evaluateCellMatrix(d, loadSpinaConfig(d).config, { mode: 'dev', toolchains: tcAll, invariantResults: {} });
    return m.cells.filter((c) => c.axis === 'cabi_x_platform' && c.col === 'ios' && c.status === 'UNPROVISIONED').length === 7;
  }
  if (id === 'A13') {
    const d = initTmp(root, id, { platforms: ['macos'] });
    const hdr = path.join(d, 'core/include/spina_kernel.h');
    fs.writeFileSync(hdr, fs.readFileSync(hdr, 'utf8').replace(/int32_t spina_kernel_open\([^;]*\);/, 'void spina_kernel_open(void);'));
    const m = evaluateCellMatrix(d, loadSpinaConfig(d).config, { mode: 'dev', toolchains: tcAll, invariantResults: {} });
    return m.cells.some((c) => c.row === 'spina_kernel_open' && c.declaration_status === 'MISSING');
  }
  if (id === 'A14') {
    const d = initTmp(root, id, { platforms: ['macos'] });
    writeRealAbi(d, ['macos']);
    const okBase = evaluateCellMatrix(d, loadSpinaConfig(d).config, { mode: 'dev', toolchains: tcAll, invariantResults: {} });
    if (okBase.cells.filter((c) => c.axis === 'cabi_x_platform' && c.status === 'PASS').length !== 7) throw new Error('A14 baseline ABI did not pass');
    fs.appendFileSync(path.join(d, 'core/src/lib.rs'), '\n// modified core\n');
    const m = evaluateCellMatrix(d, loadSpinaConfig(d).config, { mode: 'dev', toolchains: tcAll, invariantResults: {} });
    const abi = m.cells.filter((c) => c.axis === 'cabi_x_platform');
    return abi.length === 7 && abi.every((c) => c.status !== 'PASS');
  }
  if (id === 'A15') {
    const d = initTmp(root, id, { archetype: 'daemon', platforms: ['macos'] });
    wf(d, 'daemon/pkg/brand/id.go', 'package brand\nimport "uuid"\nfunc Id() string { return uuid.NewString() }\n');
    return !checkOneOwnerRatchet(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A16') {
    const d = initTmp(root, id, { platforms: ['macos'] });
    wf(d, 'apple/Sources/BigStoreImpl.swift', lines(501));
    return !checkOneOwnerRatchet(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A17') {
    const d = initTmp(root, id, { platforms: ['macos'] });
    wf(d, 'build/HugeStore.swift', lines(501));
    return !checkOneOwnerRatchet(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A18') {
    const d = initTmp(root, id, { archetype: 'daemon', platforms: ['macos'] });
    wf(d, 'services/daemon/go.mod', 'module example.com/sub\n\ngo 1.23\n');
    wf(d, 'services/daemon/a/a.go', 'package a\nimport "example.com/sub/b"\nvar _ = b.X\n');
    wf(d, 'services/daemon/b/b.go', 'package b\nimport "example.com/sub/a"\nvar X = a.Y\n');
    return !checkOneOwnerRatchet(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A19') {
    const d = initTmp(root, id, { platforms: ['macos'] });
    wf(d, 'spina.toml', fs.readFileSync(path.join(d, 'spina.toml'), 'utf8') + 'ratchet_file = "spina.ratchet.json"\n');
    wf(d, 'spina.ratchet.json', JSON.stringify({ store_files: { 'apple/Sources/OldStore.swift': 600 }, store_aggregates: {}, go_files: {} }));
    gitInitCommit(d, 'base');
    wf(d, 'spina.ratchet.json', JSON.stringify({ store_files: { 'apple/Sources/OldStore.swift': 650 }, store_aggregates: {}, go_files: {} }));
    gitInitCommit(d, 'raise');
    wf(d, 'README.md', 'dummy\n');
    gitInitCommit(d, 'dummy');
    const prev = process.env.SPINA_RATCHET_BASE_REF;
    delete process.env.SPINA_RATCHET_BASE_REF;
    try { return !checkOneOwnerRatchet(d, loadSpinaConfig(d).config, { mode: 'release' }).ok; }
    finally { if (prev !== undefined) process.env.SPINA_RATCHET_BASE_REF = prev; }
  }
  if (id === 'A20') {
    const d = initTmp(root, id);
    wf(d, 'contracts/schema_v1.json', '{"settings":{"x":{"owner":"core","type":"bool","default":true},"x":{"owner":"shell","type":"bool","default":false}}}');
    return !checkOneOwnerRatchet(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A21') {
    const d = initTmp(root, id, { platforms: ['macos'] });
    wf(d, 'spina.toml', fs.readFileSync(path.join(d, 'spina.toml'), 'utf8') + 'ratchet_file = "spina.ratchet.json"\n');
    wf(d, 'apple/Sources/OldStore.swift', lines(550));
    wf(d, 'spina.ratchet.json', JSON.stringify({ store_files: { 'apple/Sources/OldStore.swift': 550, './apple/Sources/OldStore.swift': 600 }, store_aggregates: {}, go_files: {} }));
    const r = checkOneOwnerRatchet(d, loadSpinaConfig(d).config);
    return !r.ok && r.errors.some((e) => /duplicate normalized key/i.test(e));
  }
  if (id === 'A22') {
    const d = initTmp(root, id, { archetype: 'daemon', platforms: ['macos'] });
    wf(d, 'daemon/internal/service/ping/bad.go', 'package ping\nimport gw "example.com/a22/daemon/internal/gateway"\nfunc X() string { return gw.PingCommand() }\n');
    return !checkOneOwnerRatchet(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A23') {
    const d = initTmp(root, id, { audioRt: true, platforms: ['macos'] });
    const base = '#![no_std]\n#![deny(clippy::panic,clippy::unwrap_used,clippy::expect_used,clippy::indexing_slicing,clippy::integer_division)]\n';
    wf(d, 'core-rt/src/lib.rs', base + '#[cfg_attr(all(), allow(clippy::panic))]\n');
    const r1 = checkRtAndWiringIsolation(d, loadSpinaConfig(d).config);
    wf(d, 'core-rt/src/lib.rs', base + 'include!(r"../../outside.rs");\n');
    const r2 = checkRtAndWiringIsolation(d, loadSpinaConfig(d).config);
    return !r1.ok && !r2.ok;
  }
  if (id === 'A24') {
    const d = initTmp(root, id, { audioRt: true, platforms: ['linux'] });
    wf(d, 'linux/src/bad.c', 'void tick() { g_timeout_add(10, 0, 0); }\n');
    return !checkRtAndWiringIsolation(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A25') {
    const d = initTmp(root, id, { audioRt: true, platforms: ['web'] });
    const cfg = loadSpinaConfig(d).config;
    const probes = ['const g = (globalThis as any)["doc"+"ument"];', 'fetch("/x");', 'new WebSocket("wss://x");'];
    return probes.every((p) => { wf(d, 'web/src/spina-audio-worklet.ts', `${p}\nregisterProcessor("spina-rt", class {});\n`); return !checkRtAndWiringIsolation(d, cfg).ok; });
  }
  if (id === 'A26') {
    const d = initTmp(root, id, { audioRt: true, platforms: ['web'] });
    wf(d, 'web/src/dom_helper.ts', 'export const h = document.body;\n');
    wf(d, 'web/src/spina-audio-worklet.ts', 'export { h } from "./dom_helper.ts";\nregisterProcessor("spina-rt", class {});\n');
    return !checkRtAndWiringIsolation(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A27') {
    const d = initTmp(root, id, { platforms: ['web'] });
    wf(d, 'contracts/surfaces.json', JSON.stringify({ commands: ['spina.ping', 'spina.fakeToggle'] }));
    wf(d, 'web/src/dead.ts', 'const _DEAD = "spina.fakeToggle";\n');
    wf(d, 'core/src/dead.rs', 'const _DEAD: &str = "spina.fakeToggle";\n');
    return !checkRtAndWiringIsolation(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A28') {
    const d = initTmp(root, id, { archetype: 'daemon', platforms: ['web'] });
    wf(d, 'web/src/client.ts', 'export const u = "http://0.0.0.0:9999";\n');
    return !checkRtAndWiringIsolation(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A29') {
    const d = initTmp(root, id, { archetype: 'daemon', platforms: ['web'] });
    wf(d, 'web/src/client.ts', 'export const u = "http://" + "127.0.0.1:9999";\n');
    return !checkRtAndWiringIsolation(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A30') {
    const d = initTmp(root, id, { platforms: ['web'] });
    wf(d, 'web/src/bad.ts', 'const db = require("better-sqlite3");\n');
    return !checkRtAndWiringIsolation(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A31') {
    const d = initTmp(root, id, { archetype: 'daemon', platforms: ['macos', 'ios'] });
    wf(d, 'iOS/Bad.swift', 'let p = "packaging/macos-tcc/liba31d.dylib"\n');
    return !checkPlatformBoundary(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A32') {
    const d = initTmp(root, id, { platforms: ['harmony'] }), cfg = loadSpinaConfig(d).config;
    wf(d, 'harmony/entry/src/main/ets/models/State.ets', 'export interface State { name: string }\n');
    const r1 = checkPlatformBoundary(d, cfg);
    wf(d, 'harmony/entry/src/main/ets/models/State.ets', '@Sendable\nexport class State { raw: ESObject = {} }\n');
    const r2 = checkPlatformBoundary(d, cfg);
    return r1.errors.some((e) => /@Sendable/.test(e)) && r2.errors.some((e) => /ESObject/.test(e));
  }
  if (id === 'A33') {
    const d = initTmp(root, id, { platforms: ['harmony'] });
    wf(d, 'harmony/entry/src/main/ts/helper.ts', 'export const x: any = 1;\n');
    return !checkPlatformBoundary(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A34') {
    const d = initTmp(root, id, { platforms: ['web'] });
    wf(d, 'contracts/brand.json', JSON.stringify({ forbidden_terms: ['旧品牌'], allow_masks: [], allow_paths: [] }));
    wf(d, 'web/src/leak.ts', 'export const name = "\\u{65e7}\\u{54c1}\\u{724c}";\n');
    return !checkPlatformBoundary(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A35') {
    const d = initTmp(root, id, { platforms: ['web'] });
    wf(d, 'scripts/secret-patterns.json', '[]\n');
    return !checkPlatformBoundary(d, loadSpinaConfig(d).config).ok;
  }
  if (id === 'A36') {
    const d = initTmp(root, id, { platforms: ['web'] }), cfg = loadSpinaConfig(d).config;
    const prev = process.env.SPINA_LOCAL_CORE;
    process.env.SPINA_LOCAL_CORE = ' 1';
    let rEnv;
    try { rEnv = checkPlatformBoundary(d, cfg, { mode: 'release' }); }
    finally { if (prev === undefined) delete process.env.SPINA_LOCAL_CORE; else process.env.SPINA_LOCAL_CORE = prev; }
    const lp = path.join(d, 'spina.lock'), lk = JSON.parse(fs.readFileSync(lp, 'utf8'));
    fs.mkdirSync(path.join(d, 'dir_art'), { recursive: true });
    lk.prebuilt_artifacts = { dir_art: '0'.repeat(64) }; fs.writeFileSync(lp, JSON.stringify(lk));
    const rDir = checkPlatformBoundary(d, cfg, { mode: 'dev' });
    fs.symlinkSync('/etc/hosts', path.join(d, 'sym_art'));
    lk.prebuilt_artifacts = { sym_art: '0'.repeat(64) }; fs.writeFileSync(lp, JSON.stringify(lk));
    const rSym = checkPlatformBoundary(d, cfg, { mode: 'dev' });
    return rEnv.errors.some((e) => /SPINA_LOCAL_CORE=1/i.test(e))
      && rDir.errors.some((e) => /regular file/i.test(e))
      && rSym.errors.some((e) => /symlink/i.test(e));
  }
  if (id === 'A45') {
    const d = initTmp(root, id, { platforms: ['macos', 'web'] });
    fs.appendFileSync(path.join(d, 'web/generated/spina-tokens.generated.css'), '/* hand edit */\n');
    const r = runUpgrade(d, {});
    return !r.ok && (r.conflicts ?? []).length === 1;
  }
  if (id === 'A46') {
    const d = initTmp(root, id, { platforms: ['macos'] });
    wf(d, 'spina.toml', fs.readFileSync(path.join(d, 'spina.toml'), 'utf8').replace('[guards]\n', '[guards]\nratchet_file = "spina.ratchet.json"\n'));
    wf(d, 'apple/Sources/BigStore.swift', lines(520));
    wf(d, 'spina.ratchet.json', JSON.stringify({ schema_version: 1, store_files: { 'apple/Sources/BigStore.swift': 550 }, store_aggregates: {}, go_files: {}, tracked_shell_files: { 'x.ts': 10 } }));
    const rBad = checkOneOwnerRatchet(d, loadSpinaConfig(d).config);
    wf(d, 'apple/Sources/BigStore.swift', lines(590));
    wf(d, 'spina.ratchet.json', JSON.stringify({ schema_version: 1, store_files: { 'apple/Sources/BigStore.swift': 550 }, store_aggregates: {}, go_files: {} }));
    const rTight = ratchetTighten(d, {});
    return !rBad.ok
      && rBad.errors.some((e) => /unknown key "tracked_shell_files"/i.test(e))
      && rTight.ok
      && rTight.ratchet.store_files['apple/Sources/BigStore.swift'] === 550;
  }
  if (id === 'A47') {
    const d = initTmp(root, id, { archetype: 'daemon', platforms: ['web'] });
    gitInitCommit(d, 'init');
    const cleanCtrl = runGate(d, { mode: 'release' });
    if (!cleanCtrl.ok) throw new Error(`A47 clean control failed unexpectedly: ${cleanCtrl.errors.join('; ')}`);
    wf(d, 'README.md', 'dirty\n');
    const r = runGate(d, { mode: 'release' });
    return !r.ok && r.verdict === 'FAIL' && r.errors.some((e) => /dirty/i.test(e));
  }
  if (id === 'A48') {
    const d = initTmp(root, id, { platforms: ['web'] });
    gitInitCommit(d, 'init');
    const localHooks = path.join(d, '.git/hooks');
    execSafe('git', ['-C', d, 'config', '--local', 'core.hooksPath', localHooks], { env: cleanGitEnv() });
    wf(d, '.git/hooks/pre-push', '#!/bin/sh\necho foreign\n');
    const r = installHooks(d, {});
    return !r.ok && fs.readFileSync(path.join(localHooks, 'pre-push'), 'utf8').includes('foreign');
  }
  const adp = runAdaptiveAttack(id, root, { initTmp, wf });
  if (adp !== null) return adp;
  throw new Error(`Unknown attack id: ${id}`);
}

function runControl(id, root) {
  if (id === 'FP01') { const d = initTmp(root, id, { audioRt: true, platforms: ['web'] }); wf(d, 'web/src/spina-audio-worklet.ts', 'export function proc(window: number[]): number { return window ? 1 : 0; }\nregisterProcessor("spina-rt", proc as never);\n'); return checkRtAndWiringIsolation(d, loadSpinaConfig(d).config).ok; }
  if (id === 'FP02') { const d = initTmp(root, id, { audioRt: true, platforms: ['linux'] }); fs.appendFileSync(path.join(d, 'core-rt/src/lib.rs'), '// catch_unwind\n/* catch_unwind */\npub const Q: char = \'"\';\n'); return checkRtAndWiringIsolation(d, loadSpinaConfig(d).config).ok; }
  if (id === 'FP03') { const d = initTmp(root, id, { archetype: 'daemon', platforms: ['web'] }); wf(d, 'web/src/doc.ts', '// Example http://127.0.0.1:8080\nexport const ok = "https://2130706433.example.com/api";\n'); return checkRtAndWiringIsolation(d, loadSpinaConfig(d).config).ok; }
  if (id === 'FP04') { const d = initTmp(root, id, { platforms: ['macos', 'web'] }); wf(d, 'apple/Tests/BigStoreTests.swift', lines(600)); wf(d, 'web/src/BigStore.test.ts', lines(600)); return checkOneOwnerRatchet(d, loadSpinaConfig(d).config).ok; }
  if (id === 'FP05') return checkPlatformBoundary(initTmp(root, id, { platforms: ['harmony'] }), loadSpinaConfig(path.join(root, id)).config).ok;
  if (id === 'FP06') return checkPlatformBoundary(initTmp(root, id, { archetype: 'daemon', platforms: ['macos'] }), loadSpinaConfig(path.join(root, id)).config).ok;
  if (id === 'FP07') { const d = initTmp(root, id, { platforms: ['web'] }); wf(d, 'contracts/brand.json', JSON.stringify({ forbidden_terms: ['OldBrand'], allow_masks: ['migrated from OldBrand'], allow_paths: [] })); wf(d, 'web/src/notes.ts', '// migrated from OldBrand\nexport const x = 1;\n'); return checkPlatformBoundary(d, loadSpinaConfig(d).config).ok; }
  if (id === 'FP08') { const d = initTmp(root, id, { archetype: 'daemon', platforms: ['macos'] }); wf(d, 'daemon/internal/service/ping/ok.go', 'package ping\nimport ("crypto/sha256"; "net/http")\nvar _ = sha256.Size\nvar _ = http.MethodGet\nconst Command = "spina.ping"\n'); return checkOneOwnerRatchet(d, loadSpinaConfig(d).config).ok; }
  if (id === 'FP09') { const d = initTmp(root, id); wf(d, 'contracts/schema_v1.json', JSON.stringify({ type: 'object', properties: { opt: { type: ['string', 'null'] }, ok: { type: 'boolean', default: true, 'x-spina-owner': 'core' } } })); return runGen(d).ok; }
  if (id === 'FP10') { const d = initTmp(root, id); wf(d, 'contracts/i18n/en.json', JSON.stringify({ meta: { $group: true, description: 'D', value: 'V' } })); wf(d, 'contracts/i18n/zh-Hans.json', JSON.stringify({ meta: { $group: true, description: '描', value: '值' } })); return runGen(d).ok; }
  if (id === 'FP11') { const d = initTmp(root, id), tp = path.join(d, 'contracts/tokens.json'), tok = JSON.parse(fs.readFileSync(tp, 'utf8')); tok.space.md = { $value: { value: 16, unit: 'px' }, $type: 'dimension' }; tok.space.copy = { $value: '{space.md}', $type: 'dimension' }; wf(d, 'contracts/tokens.json', JSON.stringify(tok, null, 2) + '\n'); return runGen(d).ok; }
  if (id === 'FP12') { const d = initTmp(root, id, { platforms: ['macos'] }); wf(d, 'spina.toml', fs.readFileSync(path.join(d, 'spina.toml'), 'utf8') + 'ratchet_file = "spina.ratchet.json"\n'); wf(d, 'spina.ratchet.json', JSON.stringify({ store_files: { 'apple/Sources/S.swift': 600 }, store_aggregates: {}, go_files: {} })); wf(d, 'spina.ratchet.json.prev', JSON.stringify({ store_files: { 'apple/Sources/S.swift': 605 }, store_aggregates: {}, go_files: {} })); return checkOneOwnerRatchet(d, loadSpinaConfig(d).config).ok; }
  if (id === 'FP17') {
    const d = initTmp(root, id, { platforms: ['web'] });
    const cssRel = 'web/generated/spina-tokens.generated.css';
    const cssAbs = path.join(d, cssRel);
    const oldCss = fs.readFileSync(cssAbs, 'utf8').replace(/spina-gen\/\d+|spina \S+/, 'spina 0.1.1');
    fs.writeFileSync(cssAbs, oldCss);
    const lp = path.join(d, 'spina.lock');
    const lk = JSON.parse(fs.readFileSync(lp, 'utf8'));
    lk.spina_version = '0.1.1';
    lk.generated[cssRel] = sha256String(oldCss);
    fs.writeFileSync(lp, JSON.stringify(lk, null, 2) + '\n');
    const df = runDiff(d);
    const up = runUpgrade(d, {});
    return df.ok && df.summary.BANNER_ONLY === 1 && df.summary.LOCAL_EDIT_CONFLICT === 0 && up.ok;
  }
  if (id === 'FP18') {
    const d = initTmp(root, id, { platforms: ['macos'] });
    wf(d, 'spina.toml', fs.readFileSync(path.join(d, 'spina.toml'), 'utf8').replace('[guards]\n', '[guards]\nratchet_file = "spina.ratchet.json"\n'));
    wf(d, 'apple/Sources/LegStore.swift', lines(520));
    wf(d, 'spina.ratchet.json', JSON.stringify({ schema_version: 1, store_files: { 'apple/Sources/LegStore.swift': 560 }, store_aggregates: {}, go_files: {} }));
    const r = ratchetTighten(d, {});
    return r.ok && r.ratchet.schema_version === 1 && r.ratchet.store_files['apple/Sources/LegStore.swift'] === 520;
  }
  const adp = runAdaptiveControl(id, root, { initTmp, wf });
  if (adp !== null) return adp;
  throw new Error(`Unknown control id: ${id}`);
}

export function runLayer3({ toolchains }) {
  const t0 = performance.now();
  const reqAttacks = Array.from({ length: 48 }, (_, i) => `A${String(i + 1).padStart(2, '0')}`);
  const reqControls = Array.from({ length: 18 }, (_, i) => `FP${String(i + 1).padStart(2, '0')}`);
  let spec;
  try { spec = JSON.parse(fs.readFileSync(CASES_PATH, 'utf8')); } catch (err) {
    return { layer: 3, name: 'Adversarial Red-Team Suite', status: 'FAIL', counts: { attacks_total: 0, attacks_caught: 0, attacks_escaped: 0, fp_total: 0, fp_triggered: 0, infra_errors: 1 }, results: [{ id: 'MANIFEST', status: 'INFRA_ERROR', error: err.message }], duration_ms: Math.round(performance.now() - t0) };
  }
  const okArr = (a) => Array.isArray(a) && a.every((x) => x && typeof x === 'object' && typeof x.id === 'string');
  const aIds = okArr(spec?.attacks) ? spec.attacks.map((x) => x.id) : [];
  const cIds = okArr(spec?.controls) ? spec.controls.map((x) => x.id) : [];
  const hasAllReq = reqAttacks.every((k) => aIds.includes(k)) && reqControls.every((k) => cIds.includes(k));
  if (!okArr(spec?.attacks) || !okArr(spec?.controls) || !hasAllReq || new Set([...aIds, ...cIds]).size !== aIds.length + cIds.length) {
    return { layer: 3, name: 'Adversarial Red-Team Suite', status: 'FAIL', counts: { attacks_total: aIds.length, attacks_caught: 0, attacks_escaped: 0, fp_total: cIds.length, fp_triggered: 0, infra_errors: 1 }, results: [{ id: 'MANIFEST', status: 'INFRA_ERROR', error: 'invalid or incomplete redteam-cases.json (requires A01-A48, FP01-FP18)' }], duration_ms: Math.round(performance.now() - t0) };
  }
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-harness-l3-'));
  const results = [];
  let attacksCaught = 0, attacksEscaped = 0, fpTriggered = 0, infraErrors = 0;

  try {
    for (const a of spec.attacks) {
      try {
        const caught = runAttack(a.id, root, toolchains);
        if (caught) attacksCaught++; else attacksEscaped++;
        results.push({ id: a.id, invariant: a.invariant, kind: 'attack', expected: 'BLOCK', status: caught ? 'CAUGHT' : 'ESCAPED', title: a.title });
      } catch (err) {
        infraErrors++;
        results.push({ id: a.id, invariant: a.invariant, kind: 'attack', expected: 'BLOCK', status: 'INFRA_ERROR', title: a.title, error: err.message });
      }
    }
    for (const c of spec.controls) {
      try {
        const allowed = runControl(c.id, root);
        if (!allowed) fpTriggered++;
        results.push({ id: c.id, invariant: c.invariant, kind: 'control', expected: 'ALLOW', status: allowed ? 'PASS' : 'FALSE_POSITIVE', title: c.title });
      } catch (err) {
        infraErrors++;
        results.push({ id: c.id, invariant: c.invariant, kind: 'control', expected: 'ALLOW', status: 'INFRA_ERROR', title: c.title, error: err.message });
      }
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }

  return {
    layer: 3,
    name: 'Adversarial Red-Team Suite',
    status: attacksEscaped > 0 || fpTriggered > 0 || infraErrors > 0 ? 'FAIL' : 'PASS',
    counts: { attacks_total: spec.attacks.length, attacks_caught: attacksCaught, attacks_escaped: attacksEscaped, fp_total: spec.controls.length, fp_triggered: fpTriggered, infra_errors: infraErrors },
    results,
    duration_ms: Math.round(performance.now() - t0),
  };
}
