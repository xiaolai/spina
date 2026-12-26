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
import { archiveRepoHead, copyRepoReadOnly, probeGitHead, snapshotGitHead, snapshotGitState } from '../lib/shadow-copy.mjs';
import { buildScorecard } from '../lib/schema.mjs';
import { renderProofCard } from '../layers/l5-proof-card.mjs';
import { runLayer4 } from '../layers/l4-shadow.mjs';
import { compareScorecardDeterminism, formatSummaryLine } from '../run.mjs';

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
  assert.match(bad.reason, /drifted:.*layers\.L1\.counts\.pass/);
  assert.match(bad.reason, /layers\.L1\.status/);

  const sWithDet = { ...mk(100, 'FAIL'), overall_verdict: 'FAIL', determinism: bad };
  const line = formatSummaryLine(sWithDet);
  assert.match(line, /determinism=FAIL \(canonical_digest_sha256 mismatch:/);
  assert.match(line, /layers\.L1\.status/);
  const card = renderProofCard(sWithDet);
  assert.match(card, /\*\*Determinism:\*\* `FAIL`/);

  // external_drift is volatile and must not trigger determinism failure
  const withDrift1 = { ...mk(100, 'PASS') };
  const withDrift2 = { ...mk(100, 'PASS') };
  withDrift1.layers.L1.external_drift = ['L4_EXTERNAL_COMMIT: demo a -> b'];
  assert.equal(compareScorecardDeterminism(withDrift1, withDrift2).ok, true);
});

test('archiveRepoHead snapshots pinned HEAD immutably, excludes .env*/symlinks/dirs, and tolerates concurrent commits', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-archive-'));
  const repo = path.join(tmp, 'repo');
  const dst1 = path.join(tmp, 'dst1');
  const dst2 = path.join(tmp, 'dst2');
  const env = { ...process.env };
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR']) delete env[k];
  try {
    fs.mkdirSync(path.join(repo, 'sub/deep/dir/' + 'x'.repeat(90)), { recursive: true });
    fs.mkdirSync(path.join(repo, 'node_modules/pkg'), { recursive: true });
    execFileSync('git', ['init', '-b', 'main', repo], { env, stdio: 'ignore' });
    execFileSync('git', ['-C', repo, 'config', 'user.email', 't@spina.local'], { env });
    execFileSync('git', ['-C', repo, 'config', 'user.name', 'Test'], { env });
    fs.writeFileSync(path.join(repo, 'ok.txt'), 'v1\n');
    const longRel = `sub/deep/dir/${'x'.repeat(90)}/longfile.txt`;
    fs.writeFileSync(path.join(repo, longRel), 'long-ok\n');
    const cjkRel = 'sub/说明_测试.txt';
    fs.writeFileSync(path.join(repo, cjkRel), 'utf8-pax-ok\n');
    fs.writeFileSync(path.join(repo, '.gitattributes'), 'ignored-by-export.txt export-ignore\nsubst.txt export-subst\n');
    fs.writeFileSync(path.join(repo, 'ignored-by-export.txt'), 'must-still-be-hydrated\n');
    fs.writeFileSync(path.join(repo, 'subst.txt'), 'ref=$Format:%D$\n');
    fs.mkdirSync(path.join(repo, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(repo, 'scripts/build'), '#!/bin/sh\necho ok\n', { mode: 0o755 });
    fs.writeFileSync(path.join(repo, '.env'), 'DUMMY_ENV_A=1\n');
    fs.writeFileSync(path.join(repo, 'sub/.env.local'), 'DUMMY_ENV_B=2\n');
    fs.mkdirSync(path.join(repo, '.env.dir'), { recursive: true });
    fs.writeFileSync(path.join(repo, '.env.dir/config.json'), '{"secret":true}\n');
    fs.writeFileSync(path.join(repo, 'node_modules/pkg/index.js'), 'skip\n');
    fs.symlinkSync('/etc/hosts', path.join(repo, 'hosts.link'));
    execFileSync('git', ['-C', repo, 'add', '-f', '.'], { env });
    execFileSync('git', ['-C', repo, 'commit', '--no-verify', '-q', '-m', 'init'], { env });
    const head1 = snapshotGitHead(repo);
    assert.ok(head1);

    // Mutate working tree AND advance HEAD after pinning head1
    fs.writeFileSync(path.join(repo, 'ok.txt'), 'v2\n');
    fs.writeFileSync(path.join(repo, 'untracked.txt'), 'dirty\n');
    execFileSync('git', ['-C', repo, 'add', 'ok.txt'], { env });
    execFileSync('git', ['-C', repo, 'commit', '--no-verify', '-q', '-m', 'concurrent'], { env });
    const head2 = snapshotGitHead(repo);
    assert.notEqual(head1, head2);

    const s1 = archiveRepoHead(repo, head1, dst1, path.join(tmp, 'a1.tar'));
    const attrFile = path.join(tmp, 'local.gitattributes');
    fs.writeFileSync(attrFile, '*.txt text eol=crlf\n');
    fs.writeFileSync(path.join(repo, '.git/info/attributes'), 'ok.txt text eol=crlf\n');
    execFileSync('git', ['-C', repo, 'config', 'core.autocrlf', 'true'], { env });
    execFileSync('git', ['-C', repo, 'config', 'core.attributesFile', attrFile], { env });
    const s2 = archiveRepoHead(repo, head1, dst2, path.join(tmp, 'a2.tar'));
    execFileSync('git', ['-C', repo, 'config', '--unset', 'core.autocrlf'], { env });
    execFileSync('git', ['-C', repo, 'config', '--unset', 'core.attributesFile'], { env });
    fs.rmSync(path.join(repo, '.git/info/attributes'), { force: true });
    assert.deepEqual(s1.read_errors, []);
    assert.deepEqual(s2.read_errors, []);
    assert.equal(s1.archive_sha256, s2.archive_sha256);
    assert.equal(s1.files_copied, s2.files_copied);
    assert.equal(s1.bytes_copied, s2.bytes_copied);
    assert.equal(fs.readFileSync(path.join(dst1, 'ok.txt'), 'utf8'), 'v1\n');
    assert.equal(fs.readFileSync(path.join(dst2, 'ok.txt'), 'utf8'), 'v1\n');
    assert.equal(fs.readFileSync(path.join(dst1, 'scripts/build'), 'utf8'), '#!/bin/sh\necho ok\n');
    assert.equal(fs.readFileSync(path.join(dst1, longRel), 'utf8'), 'long-ok\n');
    assert.equal(fs.readFileSync(path.join(dst1, cjkRel), 'utf8'), 'utf8-pax-ok\n');
    assert.equal(fs.readFileSync(path.join(dst1, 'ignored-by-export.txt'), 'utf8'), 'must-still-be-hydrated\n');
    assert.equal(fs.readFileSync(path.join(dst1, 'subst.txt'), 'utf8'), 'ref=$Format:%D$\n');

    // Subdirectory snapshot must remain strictly scoped to the selected subtree (no repo-root leak/duplication)
    const subDst = path.join(tmp, 'sub-dst');
    const subStats = archiveRepoHead(path.join(repo, 'sub'), head1, subDst, path.join(tmp, 'sub.tar'));
    assert.deepEqual(subStats.read_errors, []);
    assert.equal(fs.existsSync(path.join(subDst, '说明_测试.txt')), true);
    assert.equal(fs.existsSync(path.join(subDst, 'ok.txt')), false);
    assert.equal(fs.existsSync(path.join(subDst, 'sub')), false);
    assert.equal(fs.existsSync(path.join(dst1, 'untracked.txt')), false);
    assert.equal(fs.existsSync(path.join(dst1, '.env')), false);
    assert.equal(fs.existsSync(path.join(dst1, 'sub/.env.local')), false);
    assert.equal(fs.existsSync(path.join(dst1, '.env.dir')), false);
    assert.equal(fs.existsSync(path.join(dst1, '.env.dir/config.json')), false);
    assert.equal(fs.existsSync(path.join(dst1, 'hosts.link')), false);
    assert.equal(fs.existsSync(path.join(dst1, 'node_modules')), false);
    assert.ok(s1.excluded_symlinks >= 1);
    assert.ok(s1.excluded_dirs >= 1);

    // runLayer4 with pinnedHeads pointing to head1 while repo sits at head2 must NOT fail and reports unknown mutation status honestly
    const l4 = runLayer4({ shadowRepoSpecs: [`demo=${repo}`], pinnedHeads: { demo: head1 } });
    assert.equal(l4.source_repos_mutated, 'unknown');
    assert.notEqual(l4.status, 'FAIL', JSON.stringify(l4));
    assert.equal(l4.reports[0].source_head_sha, head1);
    assert.equal(l4.reports[0].source_mutated, 'unknown');
    assert.ok(l4.reports[0].external_drift?.some((w) => w.includes('L4_EXTERNAL_COMMIT')));

    // Symlinked Git source root must be rejected before any git -C probe or archive
    const symRepo = path.join(tmp, 'sym-repo');
    fs.symlinkSync(repo, symRepo);
    const l4Sym = runLayer4({ shadowRepoSpecs: [`sym=${symRepo}`] });
    assert.equal(l4Sym.status, 'FAIL');
    assert.match(l4Sym.reports[0].reason ?? '', /symlink/i);
    assert.ok(l4Sym.reports[0].copy_stats.excluded_symlinks >= 1);
    assert.ok(archiveRepoHead(symRepo, head1, path.join(tmp, 'dst-sym'), path.join(tmp, 'sym.tar')).read_errors.length > 0);

    // Git repo with unborn/invalid HEAD must fail closed instead of downgrading to mutable working-tree copy
    const unborn = path.join(tmp, 'unborn');
    fs.mkdirSync(unborn, { recursive: true });
    execFileSync('git', ['init', '-b', 'main', unborn], { env, stdio: 'ignore' });
    fs.writeFileSync(path.join(unborn, 'file.txt'), 'unborn\n');
    const l4Unborn = runLayer4({ shadowRepoSpecs: [`unborn=${unborn}`] });
    assert.equal(l4Unborn.status, 'FAIL');
    assert.match(l4Unborn.reports[0].reason ?? '', /HEAD probe failed/i);

    // Broken .git metadata (missing .git/HEAD) must fail closed instead of returning non-git
    const brokenGit = path.join(tmp, 'broken-git');
    fs.mkdirSync(path.join(brokenGit, '.git'), { recursive: true });
    fs.writeFileSync(path.join(brokenGit, 'file.txt'), 'broken\n');
    const l4Broken = runLayer4({ shadowRepoSpecs: [`broken=${brokenGit}`] });
    assert.equal(l4Broken.status, 'FAIL');
    assert.match(l4Broken.reports[0].reason ?? '', /probe failed/i);

    // Broken linked worktree (.git file pointing to missing gitdir) must fail closed
    const brokenWt = path.join(tmp, 'broken-wt');
    fs.mkdirSync(brokenWt, { recursive: true });
    fs.writeFileSync(path.join(brokenWt, '.git'), `gitdir: ${path.join(tmp, 'does-not-exist')}\n`);
    fs.writeFileSync(path.join(brokenWt, 'file.txt'), 'wt\n');
    const l4BrokenWt = runLayer4({ shadowRepoSpecs: [`bwt=${brokenWt}`] });
    assert.equal(l4BrokenWt.status, 'FAIL');
    assert.match(l4BrokenWt.reports[0].reason ?? '', /probe failed/i);

    // Passing .git metadata directory or bare repo must fail closed instead of copying raw git objects
    const l4GitDir = runLayer4({ shadowRepoSpecs: [`gitdir=${path.join(repo, '.git')}`] });
    assert.equal(l4GitDir.status, 'FAIL');
    assert.match(l4GitDir.reports[0].reason ?? '', /metadata or bare/i);
    const bareRepo = path.join(tmp, 'bare.git');
    execFileSync('git', ['clone', '--bare', repo, bareRepo], { env, stdio: 'ignore' });
    const l4Bare = runLayer4({ shadowRepoSpecs: [`bare=${bareRepo}`] });
    assert.equal(l4Bare.status, 'FAIL');
    assert.match(l4Bare.reports[0].reason ?? '', /metadata or bare/i);

    // Localized process env (e.g. zh_CN.UTF-8 / fr_FR.UTF-8) must still detect non-git directories cleanly
    const nonGitDir = path.join(tmp, 'plain-non-git');
    fs.mkdirSync(nonGitDir, { recursive: true });
    const savedLc = process.env.LC_ALL;
    const savedLang = process.env.LANG;
    const savedLanguage = process.env.LANGUAGE;
    try {
      process.env.LC_ALL = 'zh_CN.UTF-8';
      process.env.LANG = 'zh_CN.UTF-8';
      process.env.LANGUAGE = 'fr_FR:zh_CN';
      const probe = probeGitHead(nonGitDir);
      assert.equal(probe.state, 'non-git', JSON.stringify(probe));
    } finally {
      if (savedLc === undefined) delete process.env.LC_ALL; else process.env.LC_ALL = savedLc;
      if (savedLang === undefined) delete process.env.LANG; else process.env.LANG = savedLang;
      if (savedLanguage === undefined) delete process.env.LANGUAGE; else process.env.LANGUAGE = savedLanguage;
    }

    // Pinned git HEAD lost (source downgraded to plain non-git dir between runs) must fail closed
    const l4PinnedLost = runLayer4({ shadowRepoSpecs: [`lost=${nonGitDir}`], pinnedHeads: { lost: head1 } });
    assert.equal(l4PinnedLost.status, 'FAIL');
    assert.equal(l4PinnedLost.reports[0].snapshot_scope, 'failed (pinned git HEAD lost)');
    assert.equal(l4PinnedLost.reports[0].copy_stats.read_error_count, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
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
