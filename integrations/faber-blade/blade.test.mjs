import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { buildGateReceipt, canonicalJsonDigest } from '../../src/lifecycle.mjs';
import { buildReviewSnapshot } from '../../src/review-snapshot.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BLADE_PATH = path.join(__dirname, 'blade.mjs');
const MANIFEST_PATH = path.join(__dirname, 'blade.json');
const CLAVIGER_ROOT = process.env.CLAVIGER_ROOT || [
  path.resolve(__dirname, '..', '..', '..', '..', 'claviger', 'main'),
  path.resolve(__dirname, '..', '..', '..', '..', '..', 'claviger', 'main'),
].find((p) => fs.existsSync(path.join(p, 'spina.toml'))) || '';

function makeTempDir(prefix = 'spina-blade-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rpcSession(requests) {
  const input = requests.map((r) => (typeof r === 'string' ? r : JSON.stringify(r))).join('\n') + '\n';
  const proc = spawnSync(process.execPath, [BLADE_PATH], {
    input,
    encoding: 'utf8',
    timeout: 15000,
  });
  assert.equal(proc.status, 0, `blade exited ${proc.status}: ${proc.stderr}`);
  return proc.stdout
    .split('\n')
    .filter((ln) => ln.trim())
    .map((ln) => JSON.parse(ln));
}

function rpcCall(method, params = {}) {
  const [res] = rpcSession([{ jsonrpc: '2.0', id: 1, method, params }]);
  return res;
}

function signSnapshot(body) {
  const normalized = JSON.parse(JSON.stringify(body));
  return { ...normalized, digest_sha256: canonicalJsonDigest(normalized) };
}

function cleanSnapshotBody() {
  const makePass = (id) => ({ invariant: id, ok: true, verdict: 'PASS', errors: [] });
  return {
    schema: 'spina.review-snapshot.v1',
    schema_version: 1,
    generated_at: '2026-12-26T15:00:00.000Z',
    spina_version: '0.3.1',
    repo_sha: 'a'.repeat(40),
    dirty: false,
    app_name: 'demo-clean',
    archetype: 'inproc',
    platforms: ['macos', 'web'],
    status: {
      ok: true,
      app_name: 'demo-clean',
      versions: { cli: '0.3.1', pin: '0.3.1', lock: '0.3.1' },
      contract_sha256: 'b'.repeat(64),
      drift_summary: { CLEAN: 4, NEW_FILE: 0, OBSOLETE_FILE: 0, BANNER_ONLY: 0, CONTRACT_DRIFT: 0, SEMANTIC_GEN_DRIFT: 0, LOCAL_EDIT_CONFLICT: 0 },
    },
    check: {
      ok: true,
      mode: 'dev',
      app_name: 'demo-clean',
      invariants: {
        INV_SPINA_CLEAN_GEN: { invariant: 'INV_SPINA_CLEAN_GEN', ok: true, errors: [], drifted: [] },
        INV_ONE_OWNER_RATCHET: makePass('INV_ONE_OWNER_RATCHET'),
        INV_RT_AND_WIRING_ISOLATION: makePass('INV_RT_AND_WIRING_ISOLATION'),
        INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: makePass('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP'),
        INV_ADAPTIVE_NO_DEVICE_HARDCODE: makePass('INV_ADAPTIVE_NO_DEVICE_HARDCODE'),
        INV_VARIANCE_HONESTY: makePass('INV_VARIANCE_HONESTY'),
        INV_CONTRACT_CONSUMPTION: makePass('INV_CONTRACT_CONSUMPTION'),
        INV_NO_SILENT_SKIP: { invariant: 'INV_NO_SILENT_SKIP', ok: true, verdict: 'PASS', errors: [], warnings: [] },
      },
      cell_matrix: {
        ok: true,
        verdict: 'PASS',
        counts: { total: 4, pass: 4, fail: 0, not_applicable: 0, unprovisioned: 0 },
        cells: [],
        warnings: [],
        errors: [],
      },
      explanations: {},
      errors: [],
    },
    diff: {
      ok: true,
      lock_spina_version: '0.3.1',
      contract_sha256: 'b'.repeat(64),
      summary: { CLEAN: 4, NEW_FILE: 0, OBSOLETE_FILE: 0, BANNER_ONLY: 0, CONTRACT_DRIFT: 0, SEMANTIC_GEN_DRIFT: 0, LOCAL_EDIT_CONFLICT: 0 },
      entries: [],
    },
    adaptive: { ok: true, enabled: false },
    ratchet: { ok: true, entries: [], summary: { total: 0, ok: 0, tightenable: 0, over_cap: 0, gone: 0, reclaimable_loc: 0 } },
    doctor: { ok: true, versions: { cli: '0.3.1', spina_toml_pin: '0.3.1', spina_lock: '0.3.1' } },
    variances: null,
  };
}

function assertValidAuditReceiptDigest(receipt) {
  assert.equal(receipt.schema, 'audit-receipt.v2');
  assert.equal(receipt.source, 'spina.contracts');
  const { digest, ...body } = receipt;
  assert.match(digest, /^[0-9a-f]{64}$/);
  assert.equal(canonicalJsonDigest(body), digest);
}

test('manifest declares maximum Seatbelt lockdown and zero relative imports in blade.mjs', () => {
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  assert.equal(manifest.schemaVersion, '1.0');
  assert.equal(manifest.id, 'spina.contracts');
  assert.equal(manifest.uiTier, 'tier0_ir');
  assert.deepEqual(manifest.permissions, { fs: 'read-packet-only', network: false, exec: false });
  assert.equal(manifest.capabilities.edit, false);
  assert.equal(manifest.capabilities.scar, true);
  assert.equal(manifest.capabilities.renderIR, 'review-view.v1');
  assert.deepEqual(manifest.transport.command, ['node', 'blade.mjs']);

  const src = fs.readFileSync(BLADE_PATH, 'utf8');
  assert.doesNotMatch(src, /from\s+['"]\./, 'blade.mjs must have zero relative imports');
  assert.doesNotMatch(src, /child_process/, 'blade.mjs must never import child_process');

  const manifestRpc = rpcCall('manifest');
  assert.equal(manifestRpc.result.id, 'spina.contracts');
});

test('real Claviger snapshot yields FAIL receipt with code:/ext: anchors, version skew advisory, and review-view.v1 IR', { skip: !CLAVIGER_ROOT || !fs.existsSync(path.join(CLAVIGER_ROOT, 'spina.toml')) }, () => {
  const dir = makeTempDir();
  try {
    const built = buildReviewSnapshot(CLAVIGER_ROOT, { mode: 'dev' });
    assert.equal(built.ok, true);
    const snapPath = path.join(dir, 'claviger.spina-review.json');
    fs.writeFileSync(snapPath, JSON.stringify(built.snapshot, null, 2));

    const matchRes = rpcCall('match', { path: snapPath }).result;
    assert.equal(matchRes.matches, true);
    assert.equal(matchRes.mediaType, 'application/vnd.spina.review-snapshot+json');

    const insp = rpcCall('inspect', { sourcePath: snapPath }).result;
    assertValidAuditReceiptDigest(insp);
    assert.equal(insp.status, 'FAIL');
    assert.equal(insp.exitCode, 1);
    assert.ok(insp.blocking > 0);
    assert.ok(insp.findings.some((f) => f.anchor.startsWith('code:') && f.id === 'INV_SPINA_CLEAN_GEN'));
    assert.ok(insp.findings.some((f) => f.anchor.startsWith('code:') && f.id === 'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP'));
    assert.ok(insp.findings.some((f) => f.anchor.startsWith('ext:spina.contracts:')));
    assert.ok(insp.findings.some((f) => f.id === 'SPINA-CELL-UNPROVISIONED' && f.severity === 'advisory'));
    // Current Claviger lock is 0.3.0 vs CLI 0.3.1 -> verify skew surfaced whenever lock != cli
    if (built.snapshot.status.versions.lock !== built.snapshot.status.versions.cli) {
      assert.ok(insp.findings.some((f) => f.id === 'SPINA-VERSION-SKEW' && f.severity === 'advisory'));
    }

    const view = rpcCall('render', {
      sourcePath: snapPath,
      packet: { packetId: 'pkt_clv', revisionId: 'rev_1' },
    }).result;
    assert.equal(view.schema, 'review-view.v1');
    assert.equal(view.bladeId, 'spina.contracts');
    assert.equal(view.surface, 'document');
    assert.equal(view.compareMode, 'structural');
    assert.ok(view.metrics.some((m) => m.id === 'app_name' && m.value === 'claviger'));
    assert.ok(view.items.filter((it) => it.kind === 'invariant').length >= 8);
    assert.ok(view.overlays.length > 0);

    // Regression: >64KB render response immediately followed by shutdown must flush completely without truncation.
    const multi = rpcSession([
      { jsonrpc: '2.0', id: 1, method: 'render', params: { sourcePath: snapPath, packet: { packetId: 'pkt_flush', revisionId: 'rev_1' } } },
      { jsonrpc: '2.0', id: 2, method: 'shutdown', params: {} },
    ]);
    assert.equal(multi.length, 2);
    assert.equal(multi[0].result.schema, 'review-view.v1');
    assert.deepEqual(multi[1].result, { ok: true });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('synthetic clean snapshot returns PASS receipt with 0 blocking; release unprovisioned returns FAIL', () => {
  const dir = makeTempDir();
  try {
    const cleanPath = path.join(dir, 'clean.spina-review.json');
    fs.writeFileSync(cleanPath, JSON.stringify(signSnapshot(cleanSnapshotBody()), null, 2));
    const cleanInsp = rpcCall('inspect', { sourcePath: cleanPath }).result;
    assertValidAuditReceiptDigest(cleanInsp);
    assert.equal(cleanInsp.status, 'PASS');
    assert.equal(cleanInsp.exitCode, 0);
    assert.equal(cleanInsp.blocking, 0);

    const relBody = cleanSnapshotBody();
    relBody.check.mode = 'release';
    relBody.check.invariants.INV_NO_SILENT_SKIP = { invariant: 'INV_NO_SILENT_SKIP', ok: false, verdict: 'FAIL', errors: ['1 cell(s) UNPROVISIONED'] };
    relBody.check.cell_matrix.counts = { total: 4, pass: 3, fail: 0, not_applicable: 0, unprovisioned: 1 };
    relBody.check.cell_matrix.cells = [{ axis: 'platform_toolchain', row: 'harmony', col: 'hvigorw', status: 'UNPROVISIONED', missing_toolchain: 'hvigorw' }];
    const relPath = path.join(dir, 'rel.spina-review.json');
    fs.writeFileSync(relPath, JSON.stringify(signSnapshot(relBody), null, 2));
    const relInsp = rpcCall('inspect', { sourcePath: relPath }).result;
    assert.equal(relInsp.status, 'FAIL');
    assert.ok(relInsp.findings.some((f) => f.id === 'SPINA-CELL-UNPROVISIONED' && f.severity === 'blocking'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('tampered snapshot, duplicate-key snapshot, and tampered gate receipt fail closed', () => {
  const dir = makeTempDir();
  try {
    const tamperedSnap = signSnapshot(cleanSnapshotBody());
    tamperedSnap.app_name = 'evil-spoof';
    const tsPath = path.join(dir, 'tampered.spina-review.json');
    fs.writeFileSync(tsPath, JSON.stringify(tamperedSnap, null, 2));
    const tsInsp = rpcCall('inspect', { sourcePath: tsPath }).result;
    assertValidAuditReceiptDigest(tsInsp);
    assert.equal(tsInsp.status, 'FAIL');
    assert.ok(tsInsp.findings.some((f) => f.id === 'SPINA-SNAPSHOT-TAMPERED' && f.severity === 'blocking'));

    const dupPath = path.join(dir, 'dup.spina-review.json');
    const validStr = JSON.stringify(signSnapshot(cleanSnapshotBody()));
    fs.writeFileSync(dupPath, validStr.replace('"app_name":"demo-clean"', '"app_name":"a","app_name":"demo-clean"'));
    const dupInsp = rpcCall('inspect', { sourcePath: dupPath }).result;
    assert.equal(dupInsp.status, 'FAIL');
    assert.ok(dupInsp.findings.some((f) => f.id === 'SPINA-DUPLICATE-KEY'));

    // Official gate receipt (valid PASS vs tampered)
    const gateRec = buildGateReceipt({
      repoSha: 'c'.repeat(40),
      dirty: false,
      contractSha256: 'd'.repeat(64),
      mode: 'dev',
      checkResult: {
        ok: true,
        invariants: { INV_SPINA_CLEAN_GEN: { ok: true } },
        cell_matrix: { counts: { total: 2, pass: 2, fail: 0, not_applicable: 0, unprovisioned: 0 }, cells: [] },
      },
    });
    const recPath = path.join(dir, 'spina-receipt.json');
    fs.writeFileSync(recPath, JSON.stringify(gateRec, null, 2));
    assert.equal(rpcCall('match', { path: recPath }).result.mediaType, 'application/vnd.spina.gate-receipt+json');
    const recPass = rpcCall('inspect', { sourcePath: recPath }).result;
    assertValidAuditReceiptDigest(recPass);
    assert.equal(recPass.status, 'PASS');

    const badRec = { ...gateRec, verdict: 'PASS', dirty: true };
    const badRecPath = path.join(dir, 'bad-receipt.json');
    fs.writeFileSync(badRecPath, JSON.stringify(badRec, null, 2));
    const recFail = rpcCall('inspect', { sourcePath: badRecPath }).result;
    assert.equal(recFail.status, 'FAIL');
    assert.ok(recFail.findings.some((f) => f.id === 'SPINA-RECEIPT-TAMPERED' && f.severity === 'blocking'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('direct spina.toml, spina.lock, spina.ratchet.json, and variances.json (including expired waiver)', () => {
  const dir = makeTempDir();
  try {
    const tomlPath = path.join(dir, 'spina.toml');
    fs.writeFileSync(tomlPath, 'schema_version = 1\napp_name = "demo"\narchetype = "inproc"\nplatforms = ["macos", "web"]\n\n[core]\nbridge = "cabi-bytes"\n');
    assert.equal(rpcCall('match', { path: tomlPath }).result.matches, true);
    const tomlInsp = rpcCall('inspect', { sourcePath: tomlPath }).result;
    assert.equal(tomlInsp.status, 'PASS');
    assert.ok(tomlInsp.findings.some((f) => f.id === 'SPINA-STATIC-ONLY' && f.severity === 'advisory'));

    const lockPath = path.join(dir, 'spina.lock');
    fs.writeFileSync(lockPath, JSON.stringify({
      spina_version: '0.3.1',
      contract_sha256: 'e'.repeat(64),
      generated: { 'web/generated/spina-tokens.generated.css': 'f'.repeat(64) },
    }));
    assert.equal(rpcCall('match', { path: lockPath }).result.matches, true);
    assert.equal(rpcCall('inspect', { sourcePath: lockPath }).result.status, 'PASS');

    const ratchetPath = path.join(dir, 'spina.ratchet.json');
    fs.writeFileSync(ratchetPath, JSON.stringify({
      schema_version: 1,
      store_files: { 'apple/Store.swift': 420, 'apple/BigStore.swift': 620 },
      store_aggregates: {},
      go_files: {},
    }));
    assert.equal(rpcCall('match', { path: ratchetPath }).result.matches, true);
    const ratchetInsp = rpcCall('inspect', { sourcePath: ratchetPath }).result;
    assert.equal(ratchetInsp.status, 'PASS');
    assert.ok(ratchetInsp.findings.some((f) => f.id === 'SPINA-RATCHET-TIGHTENABLE'));

    const expiredVarPath = path.join(dir, 'variances.json');
    fs.writeFileSync(expiredVarPath, JSON.stringify({
      schema_version: 1,
      variances: [{
        id: 'old-ios-override',
        platform: 'ios',
        files: ['apple/ios/View.swift'],
        contract_key: 'space.md',
        reason: 'Legacy spacing waiver',
        permanent: false,
        review_by: '2020-01-01',
      }],
    }));
    assert.equal(rpcCall('match', { path: expiredVarPath }).result.matches, true);
    const expInsp = rpcCall('inspect', { sourcePath: expiredVarPath }).result;
    assert.equal(expInsp.status, 'FAIL');
    assert.ok(expInsp.findings.some((f) => f.id === 'SPINA-VARIANCE-EXPIRED' && f.severity === 'blocking' && f.anchor === 'code:apple/ios/View.swift:1-1'));

    const validVarPath = path.join(dir, 'valid-variances.json');
    fs.writeFileSync(validVarPath, JSON.stringify({
      schema_version: 1,
      variances: [{
        id: 'active-web-override',
        platform: 'web',
        files: ['web/styles.css'],
        contract_key: 'space.md',
        reason: 'Approved temporary exception',
        permanent: false,
        review_by: '2099-12-31',
      }],
    }));
    assert.equal(rpcCall('inspect', { sourcePath: validVarPath }).result.status, 'PASS');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('match rejects binary/polyglot spoofs, symlinks, unrelated package.json, and unrelated TOML', () => {
  const dir = makeTempDir();
  try {
    const cases = [
      ['spina.toml', Buffer.from('\x7fELF\x02\x01\x01\x00')],
      ['spoof-poly.spina-review.json', Buffer.from('\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR%PDF-1.7')],
      ['spoof-nul.json', Buffer.from('{"schema":"spina.review-snapshot.v1"\x00}')],
      ['spoof-xss.json', Buffer.from('<script>alert(1)</script>{"schema":"spina.review-snapshot.v1"}')],
      ['package.json', Buffer.from(JSON.stringify({ name: 'foo', version: '1.0.0' }))],
      ['Cargo.toml', Buffer.from('[package]\nname = "demo"\nversion = "0.1.0"\n')],
      ['random.json', Buffer.from('{"hello":"world"}')],
    ];
    for (const [name, content] of cases) {
      const p = path.join(dir, name);
      fs.writeFileSync(p, content);
      const res = rpcCall('match', { path: p }).result;
      assert.equal(res.matches, false, `expected spoof/unrelated ${name} to be rejected`);
    }

    const real = path.join(dir, 'real.json');
    fs.writeFileSync(real, JSON.stringify(signSnapshot(cleanSnapshotBody())));
    const sym = path.join(dir, 'sym.spina-review.json');
    fs.symlinkSync(real, sym);
    assert.equal(rpcCall('match', { path: sym }).result.matches, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('edit fails closed with editUnsupported, scar implements Stage B, malformed JSON and shutdown behave cleanly', () => {
  const dir = makeTempDir();
  try {
    const target = path.join(dir, 'spina.toml');
    const orig = 'schema_version = 1\napp_name = "ro"\narchetype = "inproc"\nplatforms = ["web"]\n';
    fs.writeFileSync(target, orig);

    const editRpc = rpcCall('edit', { sourcePath: target });
    assert.ok(editRpc.error);
    assert.equal(editRpc.error.data?.code, 'editUnsupported');
    assert.equal(fs.readFileSync(target, 'utf8'), orig);

    const bad = path.join(dir, 'bad.json');
    const good = path.join(dir, 'good.json');
    const clean = path.join(dir, 'clean.json');
    fs.writeFileSync(bad, 'SCAR_FAIL marker');
    fs.writeFileSync(good, 'clean line');
    fs.writeFileSync(clean, 'ordinary corpus');

    const pass = rpcCall('scar', { fixtureBundle: { mode: 'check', badPath: bad, goodPath: good, cleanPath: clean, rule: { detect: 'SCAR_FAIL' } } }).result;
    assert.equal(pass.ok, true);
    assert.equal(pass.status, 'PROMOTABLE');

    const fp = rpcCall('scar', { fixtureBundle: { mode: 'check', badPath: bad, goodPath: good, cleanPath: bad, rule: { detect: 'SCAR_FAIL' } } }).result;
    assert.equal(fp.ok, false);
    assert.equal(fp.status, 'REJECTED');

    const noBad = rpcCall('scar', { fixtureBundle: { mode: 'check', badPath: good, goodPath: good, cleanPath: clean, rule: { detect: 'SCAR_FAIL' } } }).result;
    assert.equal(noBad.ok, false);
    assert.equal(noBad.status, 'REJECTED');

    const symBad = path.join(dir, 'sym-bad.json');
    fs.symlinkSync(bad, symBad);
    const symRes = rpcCall('scar', { fixtureBundle: { mode: 'check', badPath: symBad, goodPath: good, cleanPath: clean, rule: { detect: 'SCAR_FAIL' } } }).result;
    assert.equal(symRes.ok, false);
    assert.equal(symRes.status, 'REJECTED');

    const scaffold = rpcCall('scar', { issue: { id: 'abc-123', detect: 'FOO' }, fixtureBundle: { mode: 'scaffold' } }).result;
    assert.equal(scaffold.ok, true);
    assert.equal(scaffold.mode, 'scaffold');

    // Malformed line + unknown method + shutdown
    const responses = rpcSession([
      '{bad json',
      { jsonrpc: '2.0', id: 2, method: 'nope', params: {} },
      { jsonrpc: '2.0', id: 3, method: 'shutdown', params: {} },
    ]);
    assert.equal(responses[0].error.code, -32700);
    assert.equal(responses[1].error.code, -32601);
    assert.deepEqual(responses[2].result, { ok: true });

    // --manifest works standalone
    const manifestCli = JSON.parse(execFileSync(process.execPath, [BLADE_PATH, '--manifest'], { encoding: 'utf8' }));
    assert.equal(manifestCli.id, 'spina.contracts');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
