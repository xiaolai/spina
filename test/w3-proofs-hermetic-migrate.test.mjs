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
import { execFileSync } from 'node:child_process';
import { initProject } from '../src/emitters/scaffold.mjs';
import { runCommand } from '../src/cli/main.mjs';
import { loadSpinaConfig, validateAndExpandConfig } from '../src/kernel/config.mjs';
import { parseToml } from '../src/kernel/toml.mjs';
import { formatSpinaToml } from '../src/kernel/hash.mjs';
import { runGen } from '../src/emitters/gen.mjs';
import { runCheck } from '../src/invariants/check.mjs';
import { runImpact } from '../src/proofs/impact.mjs';
import { checkJournalAppendOnly, checkNoFakeWaiver, loadJournalEvents } from '../src/proofs/journal.mjs';
import { projectJournal } from '../src/proofs/journal-ops.mjs';
import { runMigrate } from '../src/proofs/migrate.mjs';
import { appendReceipt, checkProofDiffBounded, computeSemanticSignature, hermeticGateVerdict, loadReceiptIndex, lookupReceiptBySignature, normalizeCodeForSemanticHash, proofShardVerdict, validateProofShard, writeProofShard } from '../src/proofs/proof-shards.mjs';
import { checkHermeticGate } from '../src/proofs/proof-hermetic.mjs';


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
  return runCommand(args, { cwd });
}

test('W3 (1): per-capability proof shards (<4 KB), banned keys, closed schema, and INV_PROOF_DIFF_BOUNDED', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'shardapp', platforms: ['macos', 'web'] }).ok, true);
    assert.equal(runGen(root).ok, true);
    initGitRepo(root);
    const baseSha = git(root, ['rev-parse', 'HEAD']);

    // Default unmodified 0.6.x repo with NO [proofs] and monolithic >32 KB legacy lock + nested Rattle dir stays NOT_APPLICABLE.
    const bigLegacy = { capabilities: Object.fromEntries(Array.from({ length: 400 }, (_, i) => [`CAP-${i}`, { result: 'pass', note: 'x'.repeat(80) }])) };
    wf(root, 'contracts/proofs/macos.lock.json', JSON.stringify(bigLegacy, null, 2));
    wf(root, 'contracts/proofs/conversation-switcher/proof_receipt.json', JSON.stringify({ target: 'conversation-switcher' }));
    wf(root, 'contracts/proofs/conversation-switcher/vectors.json', JSON.stringify({ vectors: [] }));
    const legacyCfg = loadSpinaConfig(root).config;
    const legacyChk = checkProofDiffBounded(root, legacyCfg);
    assert.equal(legacyChk.ok, true);
    assert.equal(legacyChk.verdict, 'NOT_APPLICABLE');

    // Remove legacy files, opt in via [proofs] enabled = true, write valid <4 KB shard.
    fs.rmSync(path.join(root, 'contracts/proofs'), { recursive: true, force: true });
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

    // Exact strict <4 KB boundary: 4095 bytes PASS, 4096 bytes FAIL (even if caller tries maxShardBytes: 8192).
    const mkSizedShard = (targetBytes) => {
      const anchors = Array.from({ length: 24 }, (_, i) => `apple/Views/AuthViewPart_${String(i).padStart(2, '0')}_${'a'.repeat(100)}.swift#Body`);
      const base = { ...shard, anchors, reason: '' };
      const overhead = Buffer.byteLength(JSON.stringify(Object.fromEntries(Object.keys(base).sort().map((k) => [k, base[k]])), null, 2) + '\n', 'utf8');
      const pad = targetBytes - overhead;
      assert.ok(pad >= 0 && pad <= 512, `expected reason pad in [0, 512], got ${pad}`);
      return { ...base, reason: 'r'.repeat(pad) };
    };
    const s4095 = mkSizedShard(4095);
    const s4096 = mkSizedShard(4096);
    assert.equal(validateProofShard(s4095, { expectedSurface: 'macos', expectedCapId: 'AUTH-001' }).ok, true);
    assert.equal(validateProofShard(s4095, { expectedSurface: 'macos', expectedCapId: 'AUTH-001' }).byte_size, 4095);
    const fail4096 = validateProofShard(s4096, { expectedSurface: 'macos', expectedCapId: 'AUTH-001' });
    assert.equal(fail4096.ok, false);
    assert.equal(fail4096.byte_size, 4096);
    assert.equal(fail4096.verdict_code, 1);
    assert.equal(validateProofShard(s4096, { expectedSurface: 'macos', expectedCapId: 'AUTH-001', maxShardBytes: 8192 }).ok, false);

    // Schema & status negative controls.
    assert.equal(validateProofShard({ ...shard, extra_field: 1 }).verdict_code, 3);
    assert.equal(validateProofShard({ ...shard, surface: 'web' }, { expectedSurface: 'macos', expectedCapId: 'AUTH-001' }).verdict_code, 3);
    assert.equal(validateProofShard({ ...shard, status: 'maybe' }).verdict_code, 4);
    assert.equal(validateProofShard({ ...shard, result: 'yellow' }).verdict_code, 4);
    assert.equal(proofShardVerdict(4095, 4095, 0, 1, 1), 0);
    assert.equal(proofShardVerdict(4096, 4095, 0, 1, 1), 1);
    assert.equal(proofShardVerdict(100, 0, 0, 1, 1), 1);

    // Explicit --base/--head validates committed blobs at --head even after working tree is fixed or deleted.
    const badHeadShard = { ...shard, capability_id: 'BAD-HEAD', runner_head_sha: '1'.repeat(40) };
    wf(root, 'contracts/proofs/macos/BAD-HEAD.json', JSON.stringify(badHeadShard, null, 2) + '\n');
    git(root, ['add', 'contracts/proofs/macos/BAD-HEAD.json']);
    git(root, ['commit', '-m', 'add banned shard']);
    const badHeadSha = git(root, ['rev-parse', 'HEAD']);
    fs.rmSync(path.join(root, 'contracts/proofs'), { recursive: true, force: true });
    const headChk = checkProofDiffBounded(root, cfg, { base: baseSha, head: badHeadSha, includeWorkingTree: false });
    assert.equal(headChk.ok, false);
    assert.match(headChk.errors.join('\n'), /runner_head_sha/);
    const cliBadHead = runCli(['proofs', 'check', '--dir', root, '--base', baseSha, '--head', badHeadSha, '--json'], root);
    assert.equal(cliBadHead.status, 1);

    // Explicit `--head HEAD` inspects committed HEAD tree (not deleted working tree).
    const cliHeadTree = runCli(['proofs', 'check', '--dir', root, '--head', 'HEAD', '--json'], root);
    assert.equal(cliHeadTree.status, 1);
    assert.match(cliHeadTree.stdout, /runner_head_sha/);

    // Committed symlink in auto-detect mode (even with no [proofs]) fails closed instead of returning NOT_APPLICABLE.
    const symGitRoot = mkTmp();
    try {
      initProject(symGitRoot, { name: 'symgit', platforms: ['macos'] });
      wf(symGitRoot, 'contracts/proofs/macos/BAD-HEAD.json', JSON.stringify(badHeadShard, null, 2) + '\n');
      fs.symlinkSync('macos/BAD-HEAD.json', path.join(symGitRoot, 'contracts/proofs/link'));
      initGitRepo(symGitRoot);
      const symGitCfg = loadSpinaConfig(symGitRoot).config;
      const symGitRes = checkProofDiffBounded(symGitRoot, symGitCfg, { head: 'HEAD', includeWorkingTree: false });
      assert.equal(symGitRes.ok, false);
      assert.match(symGitRes.errors.join('\n'), /symlink rejected/);
    } finally {
      fs.rmSync(symGitRoot, { recursive: true, force: true });
    }

    // Claviger's `harmonyos` surface is enforced under the strict <4 KB cap.
    const harmOversize = { ...shard, surface: 'harmonyos', capability_id: 'I18N-22', anchors: Array.from({ length: 40 }, (_, i) => `harmony/Views/V${i}_${'z'.repeat(100)}.ets#Body`) };
    wf(root, 'contracts/proofs/harmonyos/I18N-22.json', JSON.stringify(harmOversize, null, 2) + '\n');
    const harmChk = checkProofDiffBounded(root, cfg);
    assert.equal(harmChk.ok, false);
    assert.match(harmChk.errors.join('\n'), /I18N-22.*exceeds 4095-byte/);
    fs.rmSync(path.join(root, 'contracts/proofs/harmonyos'), { recursive: true, force: true });

    // runImpact schedules INV_PROOF_DIFF_BOUNDED on proof shard changes.
    const impProofs = runImpact(root, { base: baseSha, head: badHeadSha });
    assert.ok(impProofs.required_invariants.includes('INV_PROOF_DIFF_BOUNDED'));

    // formatSpinaToml round-trips [proofs] cleanly without silently dropping settings.
    const rtRoot = mkTmp();
    try {
      initProject(rtRoot, { name: 'roundtrip', platforms: ['macos', 'web'] });
      fs.appendFileSync(path.join(rtRoot, 'spina.toml'), '\n[proofs]\nenabled = true\ndir = "contracts/per-cap"\nmax_shard_bytes = 2048\nmax_file_bytes = 16384\nreceipts_file = ".spina/cache/custom-receipts.jsonl"\n');
      const loadedCfg = loadSpinaConfig(rtRoot).config;
      const serialized = formatSpinaToml(loadedCfg);
      const reparsed = validateAndExpandConfig(parseToml(serialized));
      assert.equal(reparsed.ok, true, reparsed.errors.join('; '));
      assert.deepEqual(reparsed.config.proofs, loadedCfg.proofs);
    } finally {
      fs.rmSync(rtRoot, { recursive: true, force: true });
    }
    fs.mkdirSync(path.join(root, 'contracts/proofs/macos'), { recursive: true });
    writeProofShard(root, cfg, shard);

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

    // [proofs] validation failures (rejects relaxing strict <4 KB / 32 KB ceilings and overlapping receipts path).
    const badCfgRoot = mkTmp();
    try {
      initProject(badCfgRoot, { name: 'badproof', platforms: ['web'] });
      fs.appendFileSync(path.join(badCfgRoot, 'spina.toml'), '\n[proofs]\nenabled = true\nmax_shard_bytes = 4096\nmax_file_bytes = 65536\nreceipts_file = "contracts/receipts.jsonl"\n');
      const r = loadSpinaConfig(badCfgRoot);
      assert.equal(r.ok, false);
      assert.match(r.errors.join('\n'), /max_shard_bytes.*4095/);
      assert.match(r.errors.join('\n'), /max_file_bytes.*32768/);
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

    // Formatting & comment changes preserve semantic signature identically (isolated string-literal whitespace & JS operator/ASI checks).
    const bodyV1 = 'func greet() {\n  // old comment\n  let msg = "hello   world"\n  return msg\n}\n';
    const bodyV2 = 'func greet(){/* reformatted */let msg="hello   world"\n\nreturn msg}';
    const bodyChangedStr = 'func greet() {\n  let msg = "hello world"\n  return msg\n}\n';
    const bodyChangedLogic = 'func greet() { let msg = "hello   world"\n  return "" }';

    assert.equal(normalizeCodeForSemanticHash(bodyV1, 'Auth.swift'), normalizeCodeForSemanticHash(bodyV2, 'Auth.swift'));
    assert.notEqual(normalizeCodeForSemanticHash(bodyV1, 'Auth.swift'), normalizeCodeForSemanticHash(bodyChangedStr, 'Auth.swift'));
    // JS operator spacing invariant + ASI newline preserved + regex literals never conflated.
    assert.equal(normalizeCodeForSemanticHash('return embedHits + litHits;', 'a.mjs'), normalizeCodeForSemanticHash('return embedHits+litHits;', 'a.mjs'));
    assert.equal(normalizeCodeForSemanticHash('if (a && b) return c / d;', 'a.mjs'), normalizeCodeForSemanticHash('if(a&&b)return c/d;', 'a.mjs'));
    assert.notEqual(normalizeCodeForSemanticHash('return embedHits;', 'a.mjs'), normalizeCodeForSemanticHash('return\nembedHits;', 'a.mjs'));
    assert.notEqual(normalizeCodeForSemanticHash('const m = line.match(/^diff --git /);', 'a.mjs'), normalizeCodeForSemanticHash('const m = line.match(/^diff--git /);', 'a.mjs'));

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

    // Latest receipt per semantic signature wins: pass superseded by fail MUST NOT verify refactor.
    const supSig = '5'.repeat(64);
    const supDigest = '6'.repeat(64);
    const supPath = path.join(root, '.spina/cache/superseded.jsonl');
    wf(root, '.spina/cache/superseded.jsonl', [
      JSON.stringify({ schema_version: 1, semantic_signature_sha256: supSig, status: 'pass', evidence_refs: { token_output_sha256: supDigest } }),
      JSON.stringify({ schema_version: 1, semantic_signature_sha256: supSig, status: 'fail', evidence_refs: { token_output_sha256: supDigest } }),
    ].join('\n') + '\n');
    const supProj = projectJournal(root, cfg, {
      receiptsPath: supPath,
      strict: true,
      events: [{
        schema_version: 1,
        event_id: '20261230T100002Z-CCCCCCCCCCCCCCCC',
        idempotency_key: `sha256:${'7'.repeat(64)}`,
        kind: 'refactor_verified',
        created_at: '2026-12-30T10:00:02Z',
        origin_platforms: ['macos'],
        capability_ids: ['UI-001'],
        summary: 'Superseded pass receipt must fail closed',
        evidence_refs: { token_output_sha256: supDigest },
      }],
    });
    assert.equal(supProj.ok, false);

    // Latest receipt per semantic signature wins across multiple JSONL files in a directory too.
    const supDir = path.join(root, '.spina/cache/sup-dir');
    wf(root, '.spina/cache/sup-dir/01.jsonl', JSON.stringify({ schema_version: 1, semantic_signature_sha256: supSig, status: 'pass', evidence_refs: { token_output_sha256: supDigest } }) + '\n');
    wf(root, '.spina/cache/sup-dir/02.jsonl', JSON.stringify({ schema_version: 1, semantic_signature_sha256: supSig, status: 'fail', evidence_refs: { token_output_sha256: supDigest } }) + '\n');
    const supDirProj = projectJournal(root, cfg, {
      receiptsPath: supDir,
      strict: true,
      events: [{
        schema_version: 1,
        event_id: '20261230T100004Z-EEEEEEEEEEEEEEEE',
        idempotency_key: `sha256:${'9'.repeat(64)}`,
        kind: 'refactor_verified',
        created_at: '2026-12-30T10:00:04Z',
        origin_platforms: ['macos'],
        capability_ids: ['UI-001'],
        summary: 'Directory superseded pass receipt must fail closed',
        evidence_refs: { token_output_sha256: supDigest },
      }],
    });
    assert.equal(supDirProj.ok, false);

    // Statusless/invalid JSONL receipt line fails closed even under strict projection.
    const invalidPath = path.join(root, '.spina/cache/invalid-receipt.jsonl');
    wf(root, '.spina/cache/invalid-receipt.jsonl', JSON.stringify({ schema_version: 1, semantic_signature_sha256: supSig, evidence_refs: { token_output_sha256: supDigest } }) + '\n');
    const invProj = projectJournal(root, cfg, {
      receiptsPath: invalidPath,
      strict: true,
      events: [{
        schema_version: 1,
        event_id: '20261230T100003Z-DDDDDDDDDDDDDDDD',
        idempotency_key: `sha256:${'8'.repeat(64)}`,
        kind: 'refactor_verified',
        created_at: '2026-12-30T10:00:03Z',
        origin_platforms: ['macos'],
        capability_ids: ['UI-001'],
        summary: 'Invalid receipt line must fail closed',
        evidence_refs: { token_output_sha256: supDigest },
      }],
    });
    assert.equal(invProj.ok, false);
    assert.match(invProj.errors.join('\n'), /invalid receipt/);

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

    // Migrate ui-variances.md (with fenced code block containing fake ## header, ### child entry, #### sub-step, and prose "compact windows").
    const varPath = wf(root, '.spina/ui-variances.md', [
      '# Native UI differences',
      '',
      '## macOS workspace header',
      'Display bare brand mark in compact windows with UIKit fallback notes.',
      '',
      '```markdown',
      '## Not a real section inside fence',
      '### Also ignored inside fence',
      '```',
      '',
      '## Parent section with nested entries',
      '',
      '### 2026-12-28 · safe transcript media override (M01)',
      'macOS AppKit bubble renderer preserves native spacing.',
      '#### Sub-step stays folded inside M01',
      'Detail line.',
      '',
      '### 2026-12-28 · duplicate heading check (M01)',
      'Second section sharing tag M01 gets unique capability ID.',
      '',
    ].join('\n'));

    // Reject review_by > 90 days.
    const badReview = runMigrate(root, { fromVariancesMd: varPath, reviewBy: '2027-06-01', write: false, now: fixedNow });
    assert.equal(badReview.ok, false);
    assert.match(badReview.errors.join('\n'), /must be within 0\.\.90 days/);

    // Compute dynamic future review date so test never expires across calendar dates.
    const futureDt = new Date(Date.now() + 30 * 86400000);
    const futureReviewBy = futureDt.toISOString().slice(0, 10);

    // Dry-run & write via CLI with absolute --journal-dir (tests idempotency across absolute paths).
    const absJournalDir = path.join(root, '.spina/journal');
    const cliVar = runCli(['migrate', '--dir', root, '--from-variances-md', varPath, '--journal-dir', absJournalDir, '--review-by', futureReviewBy, '--write', '--json'], root);
    assert.equal(cliVar.status, 0, cliVar.stderr || cliVar.stdout);
    const cliVarJson = JSON.parse(cliVar.stdout);
    assert.equal(cliVarJson.reconciled, true);
    assert.equal(cliVarJson.source_sections, 3);
    assert.equal(cliVarJson.baseline_events_count, 3);

    // Rerunning variances-md with absolute --journal-dir is strictly idempotent.
    const cliVarRerun = runCli(['migrate', '--dir', root, '--from-variances-md', varPath, '--journal-dir', absJournalDir, '--review-by', futureReviewBy, '--write', '--json'], root);
    assert.equal(cliVarRerun.status, 0);
    assert.equal(JSON.parse(cliVarRerun.stdout).skipped_existing_events, 3);

    // All 5 migrated journal events pass schema, append-only, and anti-fake-waiver checks (no permanent waivers minted; no false windows/ios from prose).
    const loaded = loadJournalEvents(root, cfg, { today: new Date().toISOString().slice(0, 10) });
    assert.equal(loaded.ok, true, loaded.errors.join('\n'));
    assert.equal(loaded.events.length, 5);
    const varianceEvs = loaded.events.filter((e) => e.kind === 'platform_variance');
    assert.equal(varianceEvs.length, 3);
    assert.ok(varianceEvs.every((e) => e.permanent === false && e.review_by === futureReviewBy));
    const headerEv = varianceEvs.find((e) => e.summary.includes('macOS workspace header'));
    assert.deepEqual(headerEv.origin_platforms, ['macos']);
    assert.equal(checkJournalAppendOnly(root, cfg, { today: new Date().toISOString().slice(0, 10) }).ok, true);
    assert.equal(checkNoFakeWaiver(root, cfg, { journalEvents: loaded.events, today: new Date().toISOString().slice(0, 10) }).ok, true);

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

    // Gitignored baseline referenced in rules[].match (matching mochie/clients/.legion/verification.yaml:947) -> ERR_GITIGNORED_BASELINE.
    wf(root, '.legion/verification.yaml', [
      'version: 1',
      'rules:',
      '  - name: spina-contracts',
      '    match:',
      '      - "apple/**"',
      '      - ".legion/local-baseline.json"',
      '    verifiers:',
      '      - ok_gate',
      '',
    ].join('\n'));
    const ruleIgnRes = checkHermeticGate(root, cfg);
    assert.equal(ruleIgnRes.ok, false);
    assert.equal(ruleIgnRes.violations[0].verdict_code, 2);
    assert.match(ruleIgnRes.errors.join('\n'), /ERR_GITIGNORED_BASELINE.*local-baseline\.json/);

    // runImpact schedules INV_HERMETIC_GATE when .legion/verification.yaml changes.
    const prevSha = git(root, ['rev-parse', 'HEAD']);
    git(root, ['add', '-f', '.legion/verification.yaml']);
    git(root, ['commit', '-m', 'touch verification yaml']);
    const nextSha = git(root, ['rev-parse', 'HEAD']);
    assert.ok(runImpact(root, { base: prevSha, head: nextSha }).required_invariants.includes('INV_HERMETIC_GATE'));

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

    // Tracked-then-deleted baseline file referenced via --policy (even without *-baseline* filename) triggers ERR_MISSING_BASELINE & runImpact INV_HERMETIC_GATE.
    wf(root, '.legion/verification.yaml', 'version: 1\nverifiers:\n  m:\n    command: "node scripts/gate.mjs --policy contracts/policy.json"\n');
    git(root, ['add', '-f', '.legion/verification.yaml']);
    git(root, ['commit', '-m', 'policy ref yaml']);
    const beforeDelSha = git(root, ['rev-parse', 'HEAD']);
    fs.rmSync(path.join(root, 'contracts/policy.json'));
    const missRes = checkHermeticGate(root, cfg);
    assert.equal(missRes.ok, false);
    assert.equal(missRes.violations[0].verdict_code, 4);
    assert.match(missRes.errors.join('\n'), /ERR_MISSING_BASELINE/);
    git(root, ['add', '-A']);
    git(root, ['commit', '-m', 'delete policy']);
    const afterDelSha = git(root, ['rev-parse', 'HEAD']);
    assert.ok(runImpact(root, { base: beforeDelSha, head: afterDelSha }).required_invariants.includes('INV_HERMETIC_GATE'));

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
