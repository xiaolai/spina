/**
 * Wave W3 tests (#3831 / Pillar 1 & Pillar 6):
 *  1. Content-addressed <4 KB per-capability proof shards + INV_PROOF_DIFF_BOUNDED (opt-in safe)
 *  2. External provenance receipts (.spina/cache/receipts.jsonl) + formatting-invariant semantic signatures
 *  3. Drift queue & ui-variances.md unification (spina migrate) + deterministic projectJournal
 *  4. INV_HERMETIC_GATE (.legion/verification.yaml & [evidence_targets])
 *  5. [proofs] config validation + CLI smoke tests (proofs check, migrate, project --deterministic)
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { initProject } from '../src/scaffold.mjs';
import { loadSpinaConfig } from '../src/config.mjs';
import { runGen } from '../src/gen.mjs';
import { runCheck } from '../src/check.mjs';
import { checkJournalAppendOnly, checkNoFakeWaiver, loadJournalEvents, projectJournal } from '../src/journal.mjs';
import { runMigrate } from '../src/migrate.mjs';
import {
  appendReceipt,
  checkHermeticGate,
  checkProofDiffBounded,
  computeSemanticSignature,
  hermeticGateVerdict,
  loadReceiptIndex,
  lookupReceiptBySignature,
  normalizeCodeForSemanticHash,
  proofShardVerdict,
  validateProofShard,
  writeProofShard,
} from '../src/proof-shards.mjs';

const BIN = path.resolve('bin/spina.mjs');

function mkTmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'spina-w3-'));
}

function wf(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

function git(root, args) {
  return execFileSync('git', ['-C', root, ...args], {
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Test',
      GIT_AUTHOR_EMAIL: 'test@example.com',
      GIT_COMMITTER_NAME: 'Test',
      GIT_COMMITTER_EMAIL: 'test@example.com',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function initGitRepo(root) {
  git(root, ['init', '-b', 'main']);
  git(root, ['add', '-A']);
  git(root, ['commit', '-m', 'init']);
}

function runCli(args, cwd) {
  return spawnSync(process.execPath, [BIN, ...args], { cwd, encoding: 'utf8' });
}

test('W3 (1): per-capability proof shards (<4 KB), banned keys, closed schema, and INV_PROOF_DIFF_BOUNDED', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'shardapp', platforms: ['macos', 'web'] }).ok, true);
    assert.equal(runGen(root).ok, true);
    initGitRepo(root);
    const baseSha = git(root, ['rev-parse', 'HEAD']);

    // Default unmodified 0.6.x repo with NO [proofs] and monolithic >32 KB legacy lock stays NOT_APPLICABLE.
    const bigLegacy = { capabilities: Object.fromEntries(Array.from({ length: 400 }, (_, i) => [`CAP-${i}`, { result: 'pass', note: 'x'.repeat(80) }])) };
    wf(root, 'contracts/proofs/macos.lock.json', JSON.stringify(bigLegacy, null, 2));
    const legacyCfg = loadSpinaConfig(root).config;
    const legacyChk = checkProofDiffBounded(root, legacyCfg);
    assert.equal(legacyChk.ok, true);
    assert.equal(legacyChk.verdict, 'NOT_APPLICABLE');

    // Remove legacy file, opt in via [proofs] enabled = true, write valid <4 KB shard.
    fs.rmSync(path.join(root, 'contracts/proofs/macos.lock.json'));
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[proofs]\nenabled = true\n');
    const cfg = loadSpinaConfig(root).config;

    const sig = computeSemanticSignature({
      capabilityId: 'AUTH-001',
      surface: 'macos',
      obligation: 'required',
      status: 'verified',
      anchors: [{ file: 'apple/AuthView.swift', symbol: 'body', body: 'let x = 1\n// comment' }],
      contractSha256: 'a'.repeat(64),
      testSource: 'assert(true)',
    });
    const shard = {
      schema_version: 1,
      capability_id: 'AUTH-001',
      surface: 'macos',
      obligation: 'required',
      status: 'verified',
      result: 'pass',
      semantic_signature_sha256: sig,
      evidence_signature: 'required|verified|apple/AuthView.swift#body',
      anchors: ['apple/AuthView.swift#body'],
      test_sha256: 'b'.repeat(64),
    };
    const wRes = writeProofShard(root, cfg, shard);
    assert.equal(wRes.ok, true, wRes.errors.join('; '));
    assert.equal(wRes.path, 'contracts/proofs/macos/AUTH-001.json');
    assert.ok(wRes.byte_size < 4096);

    const passChk = checkProofDiffBounded(root, cfg, { base: baseSha, head: 'HEAD', includeWorkingTree: true });
    assert.equal(passChk.ok, true, passChk.errors.join('; '));
    assert.equal(passChk.verdict, 'PASS');
    assert.equal(passChk.shard_count, 1);

    // Reject banned ephemeral/timestamp keys (including nested) and oversized shards.
    for (const bannedKey of ['timestamp', 'generated_at', 'updated_at', 'created_at', 'recorded_at', 'mtime', 'ran_at', 'runner_head_sha', 'runner_stdout_sha256', 'stdout_sha256', 'wall_time_ms', 'duration_ms']) {
      const bad = validateProofShard({ ...shard, [bannedKey]: 'x' }, { expectedSurface: 'macos', expectedCapId: 'AUTH-001' });
      assert.equal(bad.ok, false, `expected banned key ${bannedKey} to fail`);
      assert.equal(bad.verdict_code, 2);
    }
    const overShard = writeProofShard(root, cfg, { ...shard, anchors: Array.from({ length: 40 }, (_, i) => `apple/LongFileName_${i}_${'z'.repeat(100)}.swift#Sym`) });
    assert.equal(overShard.ok, false);
    assert.equal(overShard.verdict_code, 1);

    // Schema & status negative controls.
    assert.equal(validateProofShard({ ...shard, extra_field: 1 }).verdict_code, 3);
    assert.equal(validateProofShard({ ...shard, surface: 'web' }, { expectedSurface: 'macos', expectedCapId: 'AUTH-001' }).verdict_code, 3);
    assert.equal(validateProofShard({ ...shard, status: 'maybe' }).verdict_code, 4);
    assert.equal(validateProofShard({ ...shard, result: 'yellow' }).verdict_code, 4);
    assert.equal(proofShardVerdict(4097, 4096, 0, 1, 1), 1);
    assert.equal(proofShardVerdict(100, 0, 0, 1, 1), 1);

    // Monolithic >32 KB file inside proofs dir fails INV_PROOF_DIFF_BOUNDED when opted in (both file size and git diff delta).
    wf(root, 'contracts/proofs/macos.lock.json', JSON.stringify(bigLegacy, null, 2));
    git(root, ['add', 'contracts/proofs/macos.lock.json']);
    git(root, ['commit', '-m', 'add large proof file']);
    const headWithBig = git(root, ['rev-parse', 'HEAD']);
    const overFileChk = checkProofDiffBounded(root, cfg, { base: baseSha, head: headWithBig, includeWorkingTree: false });
    assert.equal(overFileChk.ok, false);
    assert.match(overFileChk.errors.join('\n'), /exceeds 32768-byte ceiling/);
    assert.match(overFileChk.errors.join('\n'), /diff delta .* exceeds 32768-byte ceiling/);

    // CLI `spina proofs check --json` reflects the failure cleanly.
    const cliFail = runCli(['proofs', 'check', '--dir', root, '--base', baseSha, '--head', headWithBig, '--json'], root);
    assert.equal(cliFail.status, 1);
    assert.equal(JSON.parse(cliFail.stdout).ok, false);
    fs.rmSync(path.join(root, 'contracts/proofs/macos.lock.json'));

    // Symlink inside proofs dir fails closed.
    const outside = path.join(root, 'outside.json');
    wf(root, 'outside.json', JSON.stringify(shard));
    fs.symlinkSync(outside, path.join(root, 'contracts/proofs/macos/LINK-01.json'));
    const symChk = checkProofDiffBounded(root, cfg);
    assert.equal(symChk.ok, false);
    assert.match(symChk.errors.join('\n'), /symlink rejected/);
    fs.unlinkSync(path.join(root, 'contracts/proofs/macos/LINK-01.json'));

    // [proofs] validation failures.
    const badCfgRoot = mkTmp();
    try {
      initProject(badCfgRoot, { name: 'badproof', platforms: ['web'] });
      fs.appendFileSync(path.join(badCfgRoot, 'spina.toml'), '\n[proofs]\nenabled = true\nmax_shard_bytes = 5000\nmax_file_bytes = 4096\nreceipts_file = "contracts/receipts.jsonl"\n');
      const r = loadSpinaConfig(badCfgRoot);
      assert.equal(r.ok, false);
      assert.match(r.errors.join('\n'), /max_shard_bytes.*cannot exceed/);
      assert.match(r.errors.join('\n'), /receipts_file.*outside contracts/);
    } finally {
      fs.rmSync(badCfgRoot, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W3 (2): .spina/cache/receipts.jsonl semantic hashing survives whitespace/comment refactors & feeds projectJournal', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'recapp', platforms: ['macos', 'web'] }).ok, true);
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[journal]\nenabled = true\n[proofs]\nenabled = true\n');
    const cfg = loadSpinaConfig(root).config;

    // Formatting & comment changes preserve semantic signature identically.
    const bodyV1 = 'func greet() {\n  // old comment\n  let msg = "hello   world"\n  return msg\n}\n';
    const bodyV2 = 'func greet(){/* reformatted */let msg="hello   world"\n\nreturn msg}';
    const bodyChangedStr = 'func greet() { let msg = "hello world"; return msg; }';
    const bodyChangedLogic = 'func greet() { let msg = "hello   world"; return ""; }';

    assert.equal(normalizeCodeForSemanticHash(bodyV1, 'Auth.swift'), normalizeCodeForSemanticHash(bodyV2, 'Auth.swift'));
    assert.notEqual(normalizeCodeForSemanticHash(bodyV1, 'Auth.swift'), normalizeCodeForSemanticHash(bodyChangedStr, 'Auth.swift'));

    const sig1 = computeSemanticSignature({
      capabilityId: 'UI-001',
      surface: 'macos',
      anchors: [{ file: 'apple/Auth.swift', symbol: 'greet', body: bodyV1 }],
      contractSha256: 'c'.repeat(64),
      testSource: 'expect(greet()).toBe("hello   world"); // check',
    });
    const sig2 = computeSemanticSignature({
      capabilityId: 'UI-001',
      surface: 'macos',
      anchors: [{ file: 'apple/Auth.swift', symbol: 'greet', body: bodyV2 }],
      contractSha256: 'c'.repeat(64),
      testSource: 'expect(greet()).toBe("hello   world");\n/* formatted */',
    });
    const sigChanged = computeSemanticSignature({
      capabilityId: 'UI-001',
      surface: 'macos',
      anchors: [{ file: 'apple/Auth.swift', symbol: 'greet', body: bodyChangedLogic }],
      contractSha256: 'c'.repeat(64),
      testSource: 'expect(greet()).toBe("hello   world");',
    });
    assert.equal(sig1, sig2);
    assert.notEqual(sig1, sigChanged);

    const tokenDigest = 'd'.repeat(64);
    const appOk = appendReceipt(root, cfg, {
      schema_version: 1,
      semantic_signature_sha256: sig1,
      capability_id: 'UI-001',
      surface: 'macos',
      runner_head_sha: '1'.repeat(40),
      stdout_sha256: '2'.repeat(64),
      exit_code: 0,
      wall_time_ms: 145,
      ran_at: '2026-12-30T10:00:00.000Z',
      status: 'pass',
      evidence_refs: { token_output_sha256: tokenDigest },
    });
    assert.equal(appOk.ok, true, appOk.errors.join('; '));
    assert.equal(appOk.path, '.spina/cache/receipts.jsonl');

    // Append a failing receipt with a different digest — must NOT satisfy refactor_verified proofs.
    const failDigest = 'e'.repeat(64);
    assert.equal(appendReceipt(root, cfg, {
      schema_version: 1,
      semantic_signature_sha256: sigChanged,
      status: 'fail',
      exit_code: 1,
      evidence_refs: { token_output_sha256: failDigest },
    }).ok, true);

    const idx = loadReceiptIndex(root, cfg);
    assert.equal(idx.ok, true, idx.errors.join('; '));
    assert.equal(lookupReceiptBySignature(idx, sig2)?.status, 'pass');
    assert.equal(lookupReceiptBySignature(idx, sigChanged)?.status, 'fail');

    // Projecting refactor_verified with receipts.jsonl passes for passing digest, fails for failed digest.
    const okProj = projectJournal(root, cfg, {
      receiptsPath: path.join(root, '.spina/cache/receipts.jsonl'),
      deterministic: true,
      events: [{
        schema_version: 1,
        event_id: '20261230T100000Z-AAAAAAAAAAAAAAAA',
        idempotency_key: `sha256:${'3'.repeat(64)}`,
        kind: 'refactor_verified',
        created_at: '2026-12-30T10:00:00Z',
        origin_platforms: ['macos'],
        capability_ids: ['UI-001'],
        summary: 'Whitespace refactor verified via receipts.jsonl',
        evidence_refs: { token_output_sha256: tokenDigest },
      }],
    });
    assert.equal(okProj.ok, true, okProj.errors.join('; '));
    assert.equal('generated_at' in okProj, false);

    const badProj = projectJournal(root, cfg, {
      receiptsPath: path.join(root, '.spina/cache/receipts.jsonl'),
      deterministic: true,
      events: [{
        schema_version: 1,
        event_id: '20261230T100001Z-BBBBBBBBBBBBBBBB',
        idempotency_key: `sha256:${'4'.repeat(64)}`,
        kind: 'refactor_verified',
        created_at: '2026-12-30T10:00:01Z',
        origin_platforms: ['macos'],
        capability_ids: ['UI-001'],
        summary: 'Failed receipt must not verify refactor',
        evidence_refs: { token_output_sha256: failDigest },
      }],
    });
    assert.equal(badProj.ok, false);
    assert.match(badProj.errors.join('\n'), /ERR_REFACTOR_HASH_MISMATCH/);

    // Corrupt JSONL line is reported honestly.
    fs.appendFileSync(path.join(root, '.spina/cache/receipts.jsonl'), '{broken json\n', 'utf8');
    const corruptIdx = loadReceiptIndex(root, cfg);
    assert.equal(corruptIdx.ok, false);
    assert.match(corruptIdx.errors.join('\n'), /invalid JSONL/);

    // Symlink receipts.jsonl rejected.
    fs.rmSync(path.join(root, '.spina/cache/receipts.jsonl'));
    wf(root, 'fake.jsonl', '');
    fs.symlinkSync(path.join(root, 'fake.jsonl'), path.join(root, '.spina/cache/receipts.jsonl'));
    assert.equal(loadReceiptIndex(root, cfg).ok, false);
    assert.equal(appendReceipt(root, cfg, { schema_version: 1, semantic_signature_sha256: sig1, status: 'pass' }).ok, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W3 (3): migrate --from-drift-queue & --from-variances-md reconcile cleanly, enforce idempotency/SLA/expiry, and project --deterministic omits generated_at', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'migapp', platforms: ['macos', 'android', 'harmony', 'windows'] }).ok, true);
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[journal]\nenabled = true\n');
    const cfg = loadSpinaConfig(root).config;
    const fixedNow = new Date('2026-12-30T12:00:00Z');

    // Drift queue with 2 entries, SLA cap = 1 (triggers cap_breaches honestly without dropping drifts).
    const dqPath = wf(root, 'contracts/parity-drift-queue.json', JSON.stringify({
      schema_version: 1,
      max_open_drifts: 1,
      max_open_per_surface: 1,
      max_age_days: 7,
      drifts: [
        {
          id: 'DRIFT-3190-AUTH-001',
          capability_id: 'AUTH-001',
          kind: 'bug_fix',
          origin_surface: 'android',
          missing_surfaces: ['harmonyos', 'win32', 'macos'],
          tracking_task_id: '3190',
          reason: 'Android monotonic unlock deadline missing on sibling clients',
          max_age_days: 7,
          created_at: '2026-11-26T02:14:09Z',
        },
        {
          id: 'DRIFT-3457-THEME-01',
          capability_id: 'UI-THEME-01',
          kind: 'feature_change',
          origin_surface: 'macos',
          missing_surfaces: ['windows'],
          reason: 'Theme contrast token parity pending on Windows',
          created_at: '2026-12-28T09:00:00Z',
        },
      ],
    }, null, 2));

    // Dry-run writes 0 files and reports SLA breach.
    const dqDry = runMigrate(root, { fromDriftQueue: dqPath, write: false, now: fixedNow });
    assert.equal(dqDry.ok, true, dqDry.errors.join('; '));
    assert.equal(dqDry.reconciled, true);
    assert.equal(dqDry.baseline_events_count, 2);
    assert.equal(dqDry.sla_summary.cap_breaches.length, 2); // max_open_drifts + windows per-surface cap
    assert.equal(dqDry.written_count, 0);

    // Write + verify partitioned YYYY-MM folders (2026-11 and 2026-12) and idempotency on rerun.
    const dqWrite = runMigrate(root, { fromDriftQueue: dqPath, write: true, now: fixedNow });
    assert.equal(dqWrite.ok, true, dqWrite.errors.join('; '));
    assert.equal(dqWrite.written_count, 2);
    assert.ok(dqWrite.written.some((p) => p.startsWith('.spina/journal/2026-11/')));
    assert.ok(dqWrite.written.some((p) => p.startsWith('.spina/journal/2026-12/')));

    const dqRerun = runMigrate(root, { fromDriftQueue: dqPath, write: true, now: fixedNow });
    assert.equal(dqRerun.ok, true);
    assert.equal(dqRerun.baseline_events_count, 0);
    assert.equal(dqRerun.skipped_existing_events, 2);

    // Migrate ui-variances.md (with fenced code block containing fake ## header).
    const varPath = wf(root, '.spina/ui-variances.md', [
      '# Native UI differences',
      '',
      '## macOS workspace header',
      'Display bare brand mark in the macOS toolbar header slot.',
      '',
      '```markdown',
      '## Not a real section inside fence',
      '```',
      '',
      '## 2026-12-28 · safe transcript media override (M01)',
      'macOS AppKit bubble renderer preserves native spacing.',
      '',
      '## 2026-12-28 · duplicate heading check (M01)',
      'Second section sharing tag M01 gets unique capability ID.',
      '',
    ].join('\n'));

    // Reject review_by > 90 days.
    const badReview = runMigrate(root, { fromVariancesMd: varPath, reviewBy: '2027-06-01', write: false, now: fixedNow });
    assert.equal(badReview.ok, false);
    assert.match(badReview.errors.join('\n'), /must be within 0\.\.90 days/);

    // Dry-run & write via CLI.
    const cliVar = runCli(['migrate', '--dir', root, '--from-variances-md', varPath, '--review-by', '2027-01-29', '--write', '--json'], root);
    assert.equal(cliVar.status, 0, cliVar.stderr || cliVar.stdout);
    const cliVarJson = JSON.parse(cliVar.stdout);
    assert.equal(cliVarJson.reconciled, true);
    assert.equal(cliVarJson.source_sections, 3);
    assert.equal(cliVarJson.baseline_events_count, 3);

    // Rerunning variances-md is idempotent.
    const cliVarRerun = runCli(['migrate', '--dir', root, '--from-variances-md', varPath, '--review-by', '2027-01-29', '--write', '--json'], root);
    assert.equal(cliVarRerun.status, 0);
    assert.equal(JSON.parse(cliVarRerun.stdout).skipped_existing_events, 3);

    // All 5 migrated journal events pass schema, append-only, and anti-fake-waiver checks (no permanent waivers minted).
    const loaded = loadJournalEvents(root, cfg, { today: '2026-12-30' });
    assert.equal(loaded.ok, true, loaded.errors.join('\n'));
    assert.equal(loaded.events.length, 5);
    const varianceEvs = loaded.events.filter((e) => e.kind === 'platform_variance');
    assert.equal(varianceEvs.length, 3);
    assert.ok(varianceEvs.every((e) => e.permanent === false && e.review_by === '2027-01-29'));
    assert.equal(checkJournalAppendOnly(root, cfg, { today: '2026-12-30' }).ok, true);
    assert.equal(checkNoFakeWaiver(root, cfg, { journalEvents: loaded.events, today: '2026-12-30' }).ok, true);

    // Deterministic projection omits generated_at and is byte-identical across calls.
    const p1 = runCli(['project', '--dir', root, '--deterministic', '--json'], root);
    const p2 = runCli(['project', '--dir', root, '--deterministic', '--json'], root);
    assert.equal(p1.status, 0);
    assert.equal(p2.status, 0);
    const jp1 = JSON.parse(p1.stdout);
    assert.equal('generated_at' in jp1, false);
    assert.equal(p1.stdout, p2.stdout);

    // Symlink variance markdown rejected.
    const symMd = path.join(root, 'sym-variances.md');
    fs.symlinkSync(varPath, symMd);
    assert.equal(runMigrate(root, { fromVariancesMd: symMd, write: false, now: fixedNow }).ok, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W3 (4): INV_HERMETIC_GATE rejects gitignored/untracked/missing/symlinked baselines while allowing tracked scripts & compiled build artifacts', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'hermapp', platforms: ['web'] }).ok, true);
    assert.equal(runGen(root).ok, true);
    initGitRepo(root);

    // No verification.yaml and no evidence_targets -> NOT_APPLICABLE.
    let cfg = loadSpinaConfig(root).config;
    assert.equal(checkHermeticGate(root, cfg).verdict, 'NOT_APPLICABLE');

    // Tracked verifier + ephemeral --receipts .spina/cache/receipts.jsonl + gitignored build output dist/app.js -> PASS.
    wf(root, '.gitignore', '.legion/local-baseline.json\ngenerated/abi-verified.json\ndist/\n.spina/cache/\n');
    wf(root, 'scripts/gate.mjs', 'console.log("ok");\n');
    wf(root, 'contracts/policy.json', '{}\n');
    wf(root, '.legion/verification.yaml', [
      'version: 1',
      'verifiers:',
      '  tracked_gate:',
      '    repo: "."',
      '    runner: "local"',
      '    command: "node scripts/gate.mjs --policy contracts/policy.json --receipts .spina/cache/receipts.jsonl --out .spina/cache/out.json"',
      '    watch_paths:',
      '      - "dist/**"',
      '',
    ].join('\n'));
    fs.appendFileSync(path.join(root, 'spina.toml'), [
      '',
      '[evidence_targets.web-build]',
      'command = "node scripts/gate.mjs"',
      'platform = "web"',
      'scope = "fixture"',
      'artifacts = ["dist/app.js"]',
      '',
    ].join('\n'));
    git(root, ['add', '-A']);
    git(root, ['commit', '-m', 'add hermetic gate']);

    cfg = loadSpinaConfig(root).config;
    const passRes = checkHermeticGate(root, cfg);
    assert.equal(passRes.ok, true, passRes.errors.join('\n'));
    assert.equal(passRes.verdict, 'PASS');

    // Gitignored baseline referenced in verification.yaml (even when absent on clean checkout!) -> ERR_GITIGNORED_BASELINE.
    wf(root, '.legion/verification.yaml', [
      'version: 1',
      'verifiers:',
      '  bad_gate:',
      '    command: "node scripts/gate.mjs --baseline .legion/local-baseline.json"',
      '',
    ].join('\n'));
    const ignRes = checkHermeticGate(root, cfg);
    assert.equal(ignRes.ok, false);
    assert.equal(ignRes.violations[0].verdict_code, 2);
    assert.match(ignRes.errors.join('\n'), /ERR_GITIGNORED_BASELINE/);

    // Gitignored generated/abi-verified.json referenced via [evidence_targets].artifacts -> ERR_GITIGNORED_BASELINE.
    wf(root, '.legion/verification.yaml', 'version: 1\nverifiers:\n  ok_gate:\n    command: "node scripts/gate.mjs"\n');
    const badCfgRoot = mkTmp();
    try {
      initProject(badCfgRoot, { name: 'hermabi', platforms: ['web'] });
      wf(badCfgRoot, '.gitignore', 'generated/abi-verified.json\n');
      wf(badCfgRoot, 'scripts/gate.mjs', 'console.log("ok");\n');
      fs.appendFileSync(path.join(badCfgRoot, 'spina.toml'), '\n[evidence_targets.abi-check]\ncommand = "node scripts/gate.mjs"\nplatform = "web"\nscope = "native"\nartifacts = ["generated/abi-verified.json"]\n');
      initGitRepo(badCfgRoot);
      const abiRes = checkHermeticGate(badCfgRoot, loadSpinaConfig(badCfgRoot).config);
      assert.equal(abiRes.ok, false);
      assert.match(abiRes.errors.join('\n'), /ERR_GITIGNORED_BASELINE.*abi-verified\.json/);
    } finally {
      fs.rmSync(badCfgRoot, { recursive: true, force: true });
    }

    // Untracked baseline file -> ERR_UNTRACKED_BASELINE.
    wf(root, 'contracts/untracked-baseline.json', '{}\n');
    wf(root, '.legion/verification.yaml', 'version: 1\nverifiers:\n  u:\n    baseline: "contracts/untracked-baseline.json"\n');
    const untrackedRes = checkHermeticGate(root, cfg);
    assert.equal(untrackedRes.ok, false);
    assert.equal(untrackedRes.violations[0].verdict_code, 3);
    assert.match(untrackedRes.errors.join('\n'), /ERR_UNTRACKED_BASELINE/);

    // Tracked-then-deleted baseline file -> ERR_MISSING_BASELINE.
    fs.rmSync(path.join(root, 'contracts/policy.json'));
    wf(root, '.legion/verification.yaml', 'version: 1\nverifiers:\n  m:\n    command: "node scripts/gate.mjs --policy contracts/policy.json"\n');
    const missRes = checkHermeticGate(root, cfg);
    assert.equal(missRes.ok, false);
    assert.equal(missRes.violations[0].verdict_code, 4);
    assert.match(missRes.errors.join('\n'), /ERR_MISSING_BASELINE/);

    // Symlink baseline -> ERR_SYMLINK_ESCAPE.
    wf(root, 'real.json', '{}\n');
    fs.symlinkSync(path.join(root, 'real.json'), path.join(root, 'contracts/sym-baseline.json'));
    wf(root, '.legion/verification.yaml', 'version: 1\nverifiers:\n  s:\n    baseline: "contracts/sym-baseline.json"\n');
    const symRes = checkHermeticGate(root, cfg);
    assert.equal(symRes.ok, false);
    assert.equal(symRes.violations[0].verdict_code, 1);
    assert.match(symRes.errors.join('\n'), /ERR_SYMLINK_ESCAPE/);

    // Symlink .legion/verification.yaml itself -> ERR_SYMLINK_ESCAPE.
    fs.rmSync(path.join(root, '.legion/verification.yaml'));
    wf(root, 'real-v.yaml', 'version: 1\nverifiers: {}\n');
    fs.symlinkSync(path.join(root, 'real-v.yaml'), path.join(root, '.legion/verification.yaml'));
    const symYamlRes = checkHermeticGate(root, cfg);
    assert.equal(symYamlRes.ok, false);
    assert.equal(symYamlRes.violations[0].verdict_code, 1);

    // Opt-in compatibility: enforce=false surfaces UNPROVISIONED warnings on gitignored baselines without breaking unmodified 0.5.x/0.6.x dev checks.
    fs.rmSync(path.join(root, '.legion/verification.yaml'));
    wf(root, '.legion/verification.yaml', 'version: 1\nverifiers:\n  bad_gate:\n    command: "node scripts/gate.mjs --baseline .legion/local-baseline.json"\n');
    const warnOnly = checkHermeticGate(root, cfg, { enforce: false });
    assert.equal(warnOnly.ok, true);
    assert.equal(warnOnly.verdict, 'UNPROVISIONED');
    assert.ok(warnOnly.warnings.length > 0);

    // Direct Rattle verdict edge check: symlink escape overrides ephemeral exemption.
    assert.equal(hermeticGateVerdict(1, 0, 1, 1, 1), 1);
    assert.equal(hermeticGateVerdict(0, 1, 0, 1, 0), 0);
    assert.equal(hermeticGateVerdict(0, 1, 0, 2, 0), 2);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W3 (5): runCheck integrates INV_PROOF_DIFF_BOUNDED and INV_HERMETIC_GATE with clean 0.6.x opt-in defaults', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'chkapp', platforms: ['web'] }).ok, true);
    assert.equal(runGen(root).ok, true);
    const res = runCheck(root, { mode: 'dev', toolchains: { web: true }, skipEvidence: true });
    assert.equal(res.ok, true, res.errors.join('\n'));
    assert.equal(res.invariants.INV_PROOF_DIFF_BOUNDED.verdict, 'NOT_APPLICABLE');
    assert.equal(res.invariants.INV_HERMETIC_GATE.verdict, 'NOT_APPLICABLE');
    const cols = new Set(res.cell_matrix.cells.filter((c) => c.axis === 'platform_x_verifier').map((c) => c.col));
    assert.ok(cols.has('INV_PROOF_DIFF_BOUNDED'));
    assert.ok(cols.has('INV_HERMETIC_GATE'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
