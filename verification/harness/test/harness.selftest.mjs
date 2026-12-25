/**
 * Meta-tests for the Spina 5-layer verification harness itself:
 * PRNG determinism, --skip-* ban (exit 2), .env* & symlink exclusion,
 * scorecard canonical digest stability, and Proof Card rendering.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createPrng, parseSeed } from '../lib/prng.mjs';
import { copyRepoReadOnly, snapshotGitState } from '../lib/shadow-copy.mjs';
import { buildScorecard } from '../lib/schema.mjs';
import { renderProofCard } from '../layers/l5-proof-card.mjs';
import { compareScorecardDeterminism } from '../run.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RUN_BIN = path.resolve(__dirname, '../run.mjs');

test('PRNG determinism across identical seeds and distinct sequences incl. seed 0', () => {
  const s = parseSeed('0x5F3759DF');
  const a = createPrng(s);
  const b = createPrng(s);
  assert.deepEqual(Array.from({ length: 20 }, () => a.int(0, 10000)), Array.from({ length: 20 }, () => b.int(0, 10000)));
  const c1 = createPrng(s);
  const c2 = createPrng(parseSeed('0x12345678'));
  assert.notDeepEqual(Array.from({ length: 10 }, () => c1.int(0, 10000)), Array.from({ length: 10 }, () => c2.int(0, 10000)));
  const z = createPrng(parseSeed('0x00000000'));
  const d = createPrng(s);
  assert.notDeepEqual(Array.from({ length: 10 }, () => z.int(0, 10000)), Array.from({ length: 10 }, () => d.int(0, 10000)));
});

test('run.mjs forbids any --skip-* flag (incl. as option value) and malformed args with exit code 2', () => {
  for (const args of [['--skip-layer1'], ['--skip-redteam'], ['--skip'], ['--out', '--skip-l1'], ['--layers', '1-4'], ['--fuzz-cases', '10e3'], ['--shadow-repos', ',']]) {
    let status = 0;
    try { execFileSync('node', [RUN_BIN, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch (err) { status = err.status; }
    assert.equal(status, 2, `expected exit 2 for ${args.join(' ')}`);
  }
});

test('shadow-copy strictly excludes .env*, .git dir/file, node_modules, target, and symlinks without reading them', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-selftest-'));
  const src = path.join(tmp, 'src');
  const dst = path.join(tmp, 'dst');
  try {
    fs.mkdirSync(path.join(src, '.git'), { recursive: true });
    fs.mkdirSync(path.join(src, 'node_modules/pkg'), { recursive: true });
    fs.mkdirSync(path.join(src, 'target/debug'), { recursive: true });
    fs.mkdirSync(path.join(src, '.next/server/chunks'), { recursive: true });
    fs.mkdirSync(path.join(src, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(src, '.env'), 'SAMPLE_VAR=1\n');
    fs.writeFileSync(path.join(src, '.env.local'), 'SAMPLE_VAR=2\n');
    fs.writeFileSync(path.join(src, 'sub/.env.production'), 'SAMPLE_VAR=3\n');
    fs.writeFileSync(path.join(src, '.git/config'), '[core]\n');
    fs.writeFileSync(path.join(src, 'node_modules/pkg/index.js'), 'x\n');
    fs.writeFileSync(path.join(src, 'target/debug/bin'), 'y\n');
    fs.writeFileSync(path.join(src, '.next/server/chunks/chunk.js'), 'z\n');
    fs.writeFileSync(path.join(src, 'sub/ok.txt'), 'hello\n');
    fs.symlinkSync('/etc/hosts', path.join(src, 'link'));
    const symRoot = path.join(tmp, 'sym-src');
    fs.symlinkSync(src, symRoot);
    const guardCalls = [];
    const orig = { readFileSync: fs.readFileSync, openSync: fs.openSync, copyFileSync: fs.copyFileSync, statSync: fs.statSync };
    const chk = (p, op) => { const s = String(p); if (s.includes('.env') || s.endsWith('/link') || s === '/etc/hosts' || (op !== 'lstat' && (s === symRoot || s === `${symRoot}/`))) guardCalls.push(`${op}:${s}`); };
    fs.readFileSync = (p, ...r) => { chk(p, 'readFileSync'); return orig.readFileSync.call(fs, p, ...r); };
    fs.openSync = (p, ...r) => { chk(p, 'openSync'); return orig.openSync.call(fs, p, ...r); };
    fs.copyFileSync = (s, d, ...r) => { chk(s, 'copyFileSync'); return orig.copyFileSync.call(fs, s, d, ...r); };
    fs.statSync = (p, ...r) => { chk(p, 'statSync'); return orig.statSync.call(fs, p, ...r); };
    let stats;
    try {
      assert.ok(copyRepoReadOnly(`${symRoot}/`, path.join(tmp, 'dst-sym')).read_errors.length > 0);
      stats = copyRepoReadOnly(src, dst);
    } finally { Object.assign(fs, orig); }
    assert.deepEqual(guardCalls, []);
    assert.equal(stats.files_copied, 1);
    assert.equal(stats.excluded_env_count, 3);
    assert.equal(stats.excluded_symlinks, 1);
    assert.equal(stats.excluded_dirs, 4);
    assert.ok(!fs.existsSync(path.join(dst, '.next')));
    assert.ok(fs.existsSync(path.join(dst, 'sub/ok.txt')));
    assert.ok(!fs.existsSync(path.join(dst, '.env')));
    assert.ok(!fs.existsSync(path.join(dst, '.env.local')));
    assert.ok(!fs.existsSync(path.join(dst, 'sub/.env.production')));
    assert.ok(!fs.existsSync(path.join(dst, 'link')));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('scorecard canonical digest binds material evidence, fails on missing layer, and Proof Card renders cleanly', () => {
  const base = {
    spinaHeadSha: 'abc123', spinaDirty: false, seed: 0x5f3759df, fuzzCases: 1000,
    requestedLayers: [1, 3], hostPlatform: 'darwin/arm64', toolchains: { tools: { clang: { status: 'FOUND', version: '21' } } },
    inputSha256: '0'.repeat(64),
  };
  const l3Ok = { layer: 3, name: 'L3', status: 'PASS', counts: { attacks_total: 36, attacks_caught: 36, attacks_escaped: 0, fp_total: 12, fp_triggered: 0 }, results: [], duration_ms: 5 };
  const s1 = buildScorecard({ ...base, layers: { L1: { layer: 1, name: 'L1', status: 'UNPROVISIONED', counts: { pass: 1, unprovisioned: 1 }, cells: [{ profile: 'p', artifact: '/tmp/spina-harness-aaa/x', validator: 'v', status: 'UNPROVISIONED', detail: 'd' }], duration_ms: 123 }, L3: l3Ok } });
  const s2 = buildScorecard({ ...base, layers: { L1: { layer: 1, name: 'L1', status: 'UNPROVISIONED', counts: { pass: 1, unprovisioned: 1 }, cells: [{ profile: 'p', artifact: '/tmp/spina-harness-bbb/x', validator: 'v', status: 'UNPROVISIONED', detail: 'd' }], duration_ms: 9999 }, L3: l3Ok } });
  const s3 = buildScorecard({ ...base, layers: { L1: { layer: 1, name: 'L1', status: 'PASS', counts: { pass: 2, unprovisioned: 0 }, cells: [{ profile: 'p', artifact: '/tmp/spina-harness-aaa/x', validator: 'v', status: 'PASS' }], duration_ms: 123 }, L3: l3Ok } });
  assert.match(s1.canonical_digest_sha256, /^[0-9a-f]{64}$/);
  assert.equal(s1.canonical_digest_sha256, s2.canonical_digest_sha256);
  const sRepeat = buildScorecard({ ...base, layers: { L1: s1.layers.L1, L3: l3Ok } });
  assert.equal(sRepeat.canonical_digest_sha256, s1.canonical_digest_sha256);
  assert.notEqual(s1.canonical_digest_sha256, s3.canonical_digest_sha256);
  assert.equal(s1.overall_verdict, 'PASS_WITH_UNPROVISIONED');
  const sMiss = buildScorecard({ ...base, layers: { L1: s1.layers.L1 } });
  assert.equal(sMiss.overall_verdict, 'FAIL');
  const md = renderProofCard(s1);
  assert.match(md, /# Spina 5-Layer Verification Proof Card/);
  assert.match(md, /PASS_WITH_UNPROVISIONED/);
  assert.match(md, /AMBER `UNPROVISIONED`/);
  assert.doesNotMatch(md, /Executed by: `Atia`/);
  assert.match(md, /unverified local scorecard/i);
});

test('snapshotGitState excludes staged .env files from status_sha256', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-snap-'));
  try {
    const env = { ...process.env };
    for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR']) delete env[k];
    execFileSync('git', ['-C', dir, 'init', '-q'], { env });
    execFileSync('git', ['-C', dir, 'config', 'user.email', 't@spina.local'], { env });
    execFileSync('git', ['-C', dir, 'config', 'user.name', 'Test'], { env });
    fs.writeFileSync(path.join(dir, 'ok.txt'), 'v1\n');
    execFileSync('git', ['-C', dir, 'add', 'ok.txt'], { env });
    execFileSync('git', ['-C', dir, 'commit', '--no-verify', '-q', '-m', 'init'], { env });
    fs.writeFileSync(path.join(dir, '.env'), 'SAMPLE_VAR=ALPHA\n');
    execFileSync('git', ['-C', dir, 'add', '-f', '.env'], { env });
    const a = snapshotGitState(dir);
    fs.writeFileSync(path.join(dir, '.env'), 'SAMPLE_VAR=BRAVO_DIFFERENT\n');
    execFileSync('git', ['-C', dir, 'add', '-f', '.env'], { env });
    const b = snapshotGitState(dir);
    assert.ok(a.status_sha256 && b.status_sha256);
    assert.equal(a.status_sha256, b.status_sha256);
    fs.writeFileSync(path.join(dir, 'ok.txt'), 'v2\n');
    execFileSync('git', ['-C', dir, 'add', 'ok.txt'], { env });
      assert.notEqual(snapshotGitState(dir).status_sha256, b.status_sha256);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('compareScorecardDeterminism passes on identical runs (ignoring duration_ms) and fails on digest drift', () => {
  const mk = (dur, verdict) => buildScorecard({
    spinaHeadSha: 'abc', spinaDirty: false, seed: 0x5f3759df, fuzzCases: 1250,
    requestedLayers: [1], hostPlatform: 'darwin/arm64', toolchains: { tools: {} },
    layers: { L1: { layer: 1, name: 'L1', status: verdict, counts: { pass: verdict === 'PASS' ? 1 : 0 }, cells: [], duration_ms: dur } },
    inputSha256: '0'.repeat(64),
  });
  const ok = compareScorecardDeterminism(mk(100, 'PASS'), mk(999, 'PASS'));
  assert.equal(ok.ok, true);
  const bad = compareScorecardDeterminism(mk(100, 'PASS'), mk(100, 'FAIL'));
  assert.equal(bad.ok, false);
  assert.match(bad.reason, /canonical_digest_sha256 mismatch/);
});

test('redteam-cases.json declares complete v0.3.0 manifest (48 attacks, 18 controls)', () => {
  const spec = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../fixtures/redteam-cases.json'), 'utf8'));
  assert.equal(spec.attacks.length, 48);
  assert.equal(spec.controls.length, 18);
});

test('run.mjs executes main() when invoked through a symlink', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-symcli-'));
  try {
    const link = path.join(dir, 'run-link.mjs');
    fs.symlinkSync(RUN_BIN, link);
    let status = 0;
    let stderr = '';
    try { execFileSync('node', [link, '--bogus-flag'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch (err) { status = err.status; stderr = err.stderr; }
    assert.equal(status, 2);
    assert.match(stderr, /Unknown or incomplete argument/i);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
