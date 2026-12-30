import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { buildGateReceipt, canonicalJsonDigest } from '../../src/kernel/lifecycle.mjs';
import { buildReviewSnapshot } from '../../src/proofs/review-snapshot.mjs';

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
        cells: [
          { axis: 'toolchain', row: 'macos', col: 'swiftc', status: 'PASS' },
          { axis: 'toolchain', row: 'web', col: 'tsc', status: 'PASS' },
          { axis: 'gen', row: 'macos', col: 'clean', status: 'PASS' },
          { axis: 'gen', row: 'web', col: 'clean', status: 'PASS' },
        ],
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

test('opt-in live Claviger snapshot yields valid audit receipt and review-view.v1 IR', { skip: process.env.SPINA_LIVE_CLAVIGER_TEST !== '1' || !CLAVIGER_ROOT || !fs.existsSync(path.join(CLAVIGER_ROOT, 'spina.toml')) }, () => {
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
    assert.ok(insp.findings.length >= 170, `expected >=170 findings on Claviger, got ${insp.findings.length}`);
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
    assert.equal(view.metrics.find((m) => m.id === 'unprovisioned_cells')?.label, 'Unprovisioned');
    assert.ok(view.items.filter((it) => it.kind === 'invariant').length >= 8);
    assert.ok(view.items.length <= 15, `expected compact view.items on Claviger, got ${view.items.length}`);
    assert.ok(view.items.some((it) => it.kind === 'drift' && it.id === 'drift:summary'));
    assert.ok(view.items.some((it) => it.kind === 'cell' && it.id === 'cell:unprovisioned-summary'));
    assert.ok(view.overlays.length >= 170);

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

test('deterministic local snapshot exercises render IR, adaptive/variances items, UNPROVISIONED warning status, and >64KB shutdown flush', () => {
  const dir = makeTempDir();
  try {
    const body = cleanSnapshotBody();
    const drifted = [];
    const errors = [];
    for (let i = 0; i < 199; i++) {
      const rel = `apps/web/generated/nested/subdir/artifact-${String(i).padStart(3, '0')}-very-long-generated-contract-output-with-extra-identifying-slug-segment-for-overlay-payload-flush-check.ts`;
      drifted.push({ path: rel, status: 'CONTRACT_DRIFT' });
      errors.push(`Byte-diff drift in generated artifact: ${rel}`);
    }
    body.check.ok = false;
    body.check.invariants.INV_SPINA_CLEAN_GEN = { invariant: 'INV_SPINA_CLEAN_GEN', ok: false, errors, drifted: drifted.map((d) => d.path) };
    body.check.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP = {
      invariant: 'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
      ok: false,
      errors: ['INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): pattern "account_id" matched in apps/web/local.js'],
    };
    const extraUnprov = [
      { axis: 'toolchain', row: 'android', col: 'kotlinc', status: 'UNPROVISIONED', missing_toolchain: 'kotlinc' },
      { axis: 'toolchain', row: 'windows', col: 'dotnet', status: 'UNPROVISIONED', missing_toolchain: 'dotnet' },
      { axis: 'toolchain', row: 'linux', col: 'gtk4', status: 'UNPROVISIONED', missing_toolchain: 'gtk4' },
    ];
    body.check.cell_matrix.counts.unprovisioned = extraUnprov.length;
    body.check.cell_matrix.cells.push(...extraUnprov);
    body.diff.entries = drifted;
    body.diff.summary.CONTRACT_DRIFT = drifted.length;
    body.status.versions.lock = '0.3.0';
    body.adaptive = { ok: true, enabled: true, contract: 'contracts/adaptive.json', hardcode_findings: 0 };
    body.variances = {
      schema_version: 1,
      variances: [{ id: 'web-spacing', platform: 'web', files: ['web/styles.css'], contract_key: 'space.md', reason: 'note', permanent: true }],
    };

    const snapPath = path.join(dir, 'large.spina-review.json');
    fs.writeFileSync(snapPath, JSON.stringify(signSnapshot(body), null, 2));

    const largeInsp = rpcCall('inspect', { sourcePath: snapPath }).result;
    assert.ok(largeInsp.findings.length >= 200, `expected all >=200 findings preserved, got ${largeInsp.findings.length}`);
    assert.equal(largeInsp.findings.filter((f) => f.id === 'INV_SPINA_CLEAN_GEN').length, 199);
    assert.equal(largeInsp.findings.filter((f) => f.id === 'SPINA-CELL-UNPROVISIONED').length, 3);

    const multi = rpcSession([
      { jsonrpc: '2.0', id: 1, method: 'render', params: { sourcePath: snapPath, packet: { packetId: 'pkt_flush', revisionId: 'rev_1' } } },
      { jsonrpc: '2.0', id: 2, method: 'shutdown', params: {} },
    ]);
    assert.equal(multi.length, 2);
    assert.ok(Buffer.byteLength(JSON.stringify(multi[0]), 'utf8') > 65536, 'expected render response > 64 KiB');
    const view = multi[0].result;
    assert.equal(view.schema, 'review-view.v1');
    assert.equal(view.surface, 'document');
    assert.equal(view.compareMode, 'structural');
    assert.equal(view.metrics.find((m) => m.id === 'unprovisioned_cells')?.label, 'Unprovisioned');
    assert.ok(view.items.length <= 15, `expected concise view.items, got ${view.items.length}`);
    assert.ok(view.items.some((it) => it.kind === 'drift' && it.id === 'drift:summary'));
    assert.ok(view.items.some((it) => it.kind === 'cell' && it.id === 'cell:unprovisioned-summary'));
    assert.ok(view.items.some((it) => it.kind === 'adaptive'));
    assert.ok(view.items.some((it) => it.kind === 'variance' && it.title === 'web-spacing'));
    assert.equal(view.overlays.length, 200);
    assert.ok(view.overlays.some((o) => o.anchor === 'code:apps/web/local.js:1-1'));

    // Dev-mode UNPROVISIONED verdict must render with status=warn (never pass)
    const unprovBody = cleanSnapshotBody();
    unprovBody.check.invariants.INV_NO_SILENT_SKIP = { invariant: 'INV_NO_SILENT_SKIP', ok: true, verdict: 'UNPROVISIONED', errors: [] };
    unprovBody.check.cell_matrix.verdict = 'UNPROVISIONED';
    unprovBody.check.cell_matrix.counts.unprovisioned = 1;
    unprovBody.check.cell_matrix.cells = [{ axis: 'toolchain', row: 'harmony', col: 'hvigorw', status: 'UNPROVISIONED', missing_toolchain: 'hvigorw' }];
    const unprovPath = path.join(dir, 'unprov.spina-review.json');
    fs.writeFileSync(unprovPath, JSON.stringify(signSnapshot(unprovBody), null, 2));
    const unprovView = rpcCall('render', { sourcePath: unprovPath, packet: { packetId: 'pkt_u', revisionId: 'rev_1' } }).result;
    const verdictMetric = unprovView.metrics.find((m) => m.id === 'verdict');
    assert.equal(verdictMetric.value, 'UNPROVISIONED');
    assert.equal(verdictMetric.status, 'warn');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('incomplete or explicitly failed snapshots and contradictory gate receipts fail closed', () => {
  const dir = makeTempDir();
  try {
    // Digest-valid snapshot with check.ok=false and missing invariants -> MUST FAIL
    const incomplete = cleanSnapshotBody();
    incomplete.check = { ok: false, mode: 'release', invariants: {}, cell_matrix: { counts: { total: 0, pass: 0, fail: 0, not_applicable: 0, unprovisioned: 0 }, cells: [] }, errors: ['boom'] };
    const incPath = path.join(dir, 'incomplete.spina-review.json');
    fs.writeFileSync(incPath, JSON.stringify(signSnapshot(incomplete), null, 2));
    const incInsp = rpcCall('inspect', { sourcePath: incPath }).result;
    assert.equal(incInsp.status, 'FAIL');
    assert.ok(incInsp.findings.some((f) => f.id === 'SPINA-INVARIANT-MISSING' && f.severity === 'blocking'));

    // Digest-valid snapshot with non-boolean invariant ok -> MUST FAIL
    const nonBool = cleanSnapshotBody();
    nonBool.check.invariants.INV_SPINA_CLEAN_GEN.ok = 'false';
    const nbPath = path.join(dir, 'nonbool.spina-review.json');
    fs.writeFileSync(nbPath, JSON.stringify(signSnapshot(nonBool), null, 2));
    assert.equal(rpcCall('inspect', { sourcePath: nbPath }).result.status, 'FAIL');

    // Digest-valid FAIL gate receipt produced by buildGateReceipt
    const validFailRec = buildGateReceipt({
      repoSha: 'c'.repeat(40),
      dirty: false,
      contractSha256: 'd'.repeat(64),
      mode: 'dev',
      checkResult: {
        ok: false,
        invariants: { INV_SPINA_CLEAN_GEN: { ok: false }, INV_VARIANCE_HONESTY: { ok: false } },
        cell_matrix: { counts: { total: 2, pass: 1, fail: 1, not_applicable: 0, unprovisioned: 0 }, cells: [] },
      },
    });
    const vfPath = path.join(dir, 'valid-fail-receipt.json');
    fs.writeFileSync(vfPath, JSON.stringify(validFailRec, null, 2));
    const vfInsp = rpcCall('inspect', { sourcePath: vfPath }).result;
    assert.equal(vfInsp.status, 'FAIL');
    assert.equal(vfInsp.exitCode, 1);
    assert.ok(vfInsp.findings.some((f) => f.id === 'SPINA-GATE-FAIL' && f.severity === 'blocking'));
    const vfView = rpcCall('render', { sourcePath: vfPath, packet: { packetId: 'pkt_vf', revisionId: 'rev_1' } }).result;
    assert.equal(vfView.metrics.find((m) => m.id === 'invariants_failed').value, '>=1 (boolean)');

    // Digest-valid dev receipt with dirty=true surfaces dirty metric + advisory
    const dirtyDev = buildGateReceipt({
      repoSha: 'c'.repeat(40),
      dirty: true,
      contractSha256: 'd'.repeat(64),
      mode: 'dev',
      checkResult: {
        ok: true,
        invariants: { INV_SPINA_CLEAN_GEN: { ok: true } },
        cell_matrix: { counts: { total: 1, pass: 1, fail: 0, not_applicable: 0, unprovisioned: 0 }, cells: [] },
      },
    });
    const ddPath = path.join(dir, 'dirty-dev-receipt.json');
    fs.writeFileSync(ddPath, JSON.stringify(dirtyDev, null, 2));
    const ddInsp = rpcCall('inspect', { sourcePath: ddPath }).result;
    assert.equal(ddInsp.status, 'PASS');
    assert.ok(ddInsp.findings.some((f) => f.id === 'SPINA-DIRTY-TREE' && f.severity === 'advisory'));
    const ddView = rpcCall('render', { sourcePath: ddPath, packet: { packetId: 'pkt_dd', revisionId: 'rev_1' } }).result;
    assert.equal(ddView.metrics.find((m) => m.id === 'dirty').value, 'true');

    // Correctly digested contradictory gate receipt (verdict=PASS with cell_counts.fail=1) -> MUST FAIL
    const contraBody = {
      schema_version: 1,
      repo_sha: 'c'.repeat(40),
      dirty: false,
      spina_version: '0.3.1',
      contract_sha256: 'd'.repeat(64),
      mode: 'release',
      verdict: 'PASS',
      invariant_fail: false,
      cell_counts: { total: 2, pass: 1, fail: 1, not_applicable: 0, unprovisioned: 0 },
      unprovisioned_cells: [],
    };
    const contraPath = path.join(dir, 'contra-receipt.json');
    fs.writeFileSync(contraPath, JSON.stringify({ ...contraBody, digest_sha256: canonicalJsonDigest(contraBody) }, null, 2));
    const contraInsp = rpcCall('inspect', { sourcePath: contraPath }).result;
    assert.equal(contraInsp.status, 'FAIL');
    assert.ok(contraInsp.findings.some((f) => f.id === 'SPINA-CELL-FAIL' && f.severity === 'blocking'));

    // Digest-valid release snapshot with all ok=true but INV_NO_SILENT_SKIP.verdict='FAIL' -> MUST FAIL
    const failVerdict = cleanSnapshotBody();
    failVerdict.check.mode = 'release';
    failVerdict.check.invariants.INV_NO_SILENT_SKIP.verdict = 'FAIL';
    const fvPath = path.join(dir, 'fail-verdict.spina-review.json');
    fs.writeFileSync(fvPath, JSON.stringify(signSnapshot(failVerdict), null, 2));
    assert.equal(rpcCall('inspect', { sourcePath: fvPath }).result.status, 'FAIL');

    // Digest-valid release snapshot with counts.unprovisioned=1 and empty cells[] -> MUST FAIL
    const incMatrix = cleanSnapshotBody();
    incMatrix.check.mode = 'release';
    incMatrix.check.cell_matrix.counts.unprovisioned = 1;
    incMatrix.check.cell_matrix.cells = [];
    const imPath = path.join(dir, 'inc-matrix.spina-review.json');
    fs.writeFileSync(imPath, JSON.stringify(signSnapshot(incMatrix), null, 2));
    assert.equal(rpcCall('inspect', { sourcePath: imPath }).result.status, 'FAIL');

    // Digest-valid snapshot with FAIL cell while counts.fail=0 -> MUST FAIL
    const hiddenFailCell = cleanSnapshotBody();
    hiddenFailCell.check.cell_matrix.counts.fail = 0;
    hiddenFailCell.check.cell_matrix.cells = [{ axis: 'toolchain', row: 'web', col: 'tsc', status: 'FAIL' }];
    const hfPath = path.join(dir, 'hidden-fail-cell.spina-review.json');
    fs.writeFileSync(hfPath, JSON.stringify(signSnapshot(hiddenFailCell), null, 2));
    assert.equal(rpcCall('inspect', { sourcePath: hfPath }).result.status, 'FAIL');

    // Digest-valid snapshot with cell_matrix.ok=false & verdict='FAIL' despite all ok=true -> MUST FAIL
    const matrixFail = cleanSnapshotBody();
    matrixFail.check.cell_matrix.ok = false;
    matrixFail.check.cell_matrix.verdict = 'FAIL';
    const mfPath = path.join(dir, 'matrix-fail.spina-review.json');
    fs.writeFileSync(mfPath, JSON.stringify(signSnapshot(matrixFail), null, 2));
    assert.equal(rpcCall('inspect', { sourcePath: mfPath }).result.status, 'FAIL');

    // Digest-valid release receipt with contradictory renderer ok=true & exit_code=1 -> MUST FAIL
    const badRtBody = {
      schema_version: 1,
      repo_sha: 'c'.repeat(40),
      dirty: false,
      spina_version: '0.3.1',
      contract_sha256: 'd'.repeat(64),
      mode: 'release',
      verdict: 'PASS',
      invariant_fail: false,
      cell_counts: { total: 1, pass: 1, fail: 0, not_applicable: 0, unprovisioned: 0 },
      unprovisioned_cells: [],
      renderer_tests: [{ platform: 'web', ok: true, exit_code: 1 }],
    };
    const badRtPath = path.join(dir, 'bad-rt-receipt.json');
    fs.writeFileSync(badRtPath, JSON.stringify({ ...badRtBody, digest_sha256: canonicalJsonDigest(badRtBody) }, null, 2));
    assert.equal(rpcCall('inspect', { sourcePath: badRtPath }).result.status, 'FAIL');

    // Correctly digested receipt with numeric repo_sha -> validation finding (NOT RPC crash)
    const badShaBody = { ...contraBody, repo_sha: 12345, cell_counts: { total: 1, pass: 1, fail: 0, not_applicable: 0, unprovisioned: 0 } };
    const badShaPath = path.join(dir, 'bad-sha-receipt.json');
    fs.writeFileSync(badShaPath, JSON.stringify({ ...badShaBody, digest_sha256: canonicalJsonDigest(badShaBody) }, null, 2));
    const badShaRpc = rpcCall('inspect', { sourcePath: badShaPath });
    assert.ok(badShaRpc.result && !badShaRpc.error);
    assert.equal(badShaRpc.result.status, 'FAIL');

    // Valid dev receipt with PASS_WITH_UNPROVISIONED caused solely by renderer_tests -> MUST PASS with advisory
    const rtUnprovBody = {
      schema_version: 1,
      repo_sha: 'c'.repeat(40),
      dirty: false,
      spina_version: '0.3.1',
      contract_sha256: 'd'.repeat(64),
      mode: 'dev',
      verdict: 'PASS_WITH_UNPROVISIONED',
      invariant_fail: false,
      cell_counts: { total: 1, pass: 1, fail: 0, not_applicable: 0, unprovisioned: 0 },
      unprovisioned_cells: [],
      renderer_tests: [{ platform: 'web', status: 'UNPROVISIONED', ok: null, exit_code: null }],
    };
    const rtuPath = path.join(dir, 'rt-unprov-receipt.json');
    fs.writeFileSync(rtuPath, JSON.stringify({ ...rtUnprovBody, digest_sha256: canonicalJsonDigest(rtUnprovBody) }, null, 2));
    const rtuInsp = rpcCall('inspect', { sourcePath: rtuPath }).result;
    assert.equal(rtuInsp.status, 'PASS');
    assert.ok(rtuInsp.findings.some((f) => f.id === 'SPINA-RENDERER-UNPROVISIONED' && f.severity === 'advisory'));

    // Contradictory renderer entry with status='UNPROVISIONED' + ok=true + exit_code=0 MUST FAIL (status checked before ok/exit_code)
    const spoofedUnprovBody = {
      schema_version: 1,
      repo_sha: 'c'.repeat(40),
      dirty: false,
      spina_version: '0.3.2',
      contract_sha256: 'd'.repeat(64),
      mode: 'dev',
      verdict: 'PASS_WITH_UNPROVISIONED',
      invariant_fail: false,
      cell_counts: { total: 1, pass: 1, fail: 0, not_applicable: 0, unprovisioned: 0 },
      unprovisioned_cells: [],
      renderer_tests: [{ platform: 'web', status: 'UNPROVISIONED', ok: true, exit_code: 0 }],
    };
    const spoofUnprovPath = path.join(dir, 'spoof-unprov-receipt.json');
    fs.writeFileSync(spoofUnprovPath, JSON.stringify({ ...spoofedUnprovBody, digest_sha256: canonicalJsonDigest(spoofedUnprovBody) }, null, 2));
    const spoofUnprovInsp = rpcCall('inspect', { sourcePath: spoofUnprovPath }).result;
    assert.equal(spoofUnprovInsp.status, 'FAIL');
    assert.ok(spoofUnprovInsp.findings.some((f) => f.id === 'SPINA-RENDERER-FAIL' && f.severity === 'blocking'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('direct spina.toml, spina.lock, spina.ratchet.json, and variances.json match Spina v0.3.1 rules', () => {
  const dir = makeTempDir();
  try {
    // Minimal spina.toml using defaults (archetype=inproc, platforms=DEFAULT_PLATFORMS)
    const minToml = path.join(dir, 'spina.toml');
    fs.writeFileSync(minToml, 'app_name = "demo"\n');
    assert.equal(rpcCall('match', { path: minToml }).result.matches, true);
    const minInsp = rpcCall('inspect', { sourcePath: minToml }).result;
    assert.equal(minInsp.status, 'PASS');
    assert.ok(minInsp.findings.some((f) => f.id === 'SPINA-STATIC-ONLY' && f.severity === 'advisory'));

    // inproc with core.macos_unified_tcc=true -> FAIL
    const badInproc = path.join(dir, 'bad-inproc.toml');
    fs.writeFileSync(badInproc, 'app_name = "demo"\narchetype = "inproc"\nplatforms = ["macos"]\n\n[core]\nmacos_unified_tcc = true\n');
    assert.equal(rpcCall('inspect', { sourcePath: badInproc }).result.status, 'FAIL');

    // daemon with core.audio_rt=false (present!) -> FAIL
    const badDaemon = path.join(dir, 'bad-daemon.toml');
    fs.writeFileSync(badDaemon, 'app_name = "demo"\narchetype = "daemon"\nplatforms = ["macos"]\n\n[core]\naudio_rt = false\n');
    assert.equal(rpcCall('inspect', { sourcePath: badDaemon }).result.status, 'FAIL');

    // Unknown top-level [packaging] table -> FAIL
    const badPkg = path.join(dir, 'bad-pkg.toml');
    fs.writeFileSync(badPkg, 'app_name = "demo"\narchetype = "inproc"\nplatforms = ["macos"]\n\n[packaging]\nmacos_tcc = true\n');
    assert.equal(rpcCall('inspect', { sourcePath: badPkg }).result.status, 'FAIL');

    // schema_version=2 and invalid core.bridge enum -> FAIL
    const badVerDir = path.join(dir, 'bad-ver');
    fs.mkdirSync(badVerDir);
    const badVer = path.join(badVerDir, 'spina.toml');
    fs.writeFileSync(badVer, 'schema_version = 2\napp_name = "demo"\n');
    assert.equal(rpcCall('inspect', { sourcePath: badVer }).result.status, 'FAIL');
    const badBridgeDir = path.join(dir, 'bad-bridge');
    fs.mkdirSync(badBridgeDir);
    const badBridge = path.join(badBridgeDir, 'spina.toml');
    fs.writeFileSync(badBridge, 'app_name = "demo"\n\n[core]\nbridge = "native"\n');
    assert.equal(rpcCall('inspect', { sourcePath: badBridge }).result.status, 'FAIL');

    // Valid spina.toml with nested [viewports], [ui_surfaces], and [renderers.<plat>] + consumption_check enum -> PASS
    const nestedToml = path.join(dir, 'nested.toml');
    fs.writeFileSync(nestedToml, [
      'schema_version = 1',
      'app_name = "demo"',
      'archetype = "inproc"',
      'platforms = ["macos", "web"]',
      '',
      '[viewports]',
      'macos = ["desktop_compact", "desktop_wide"]',
      'web = ["mobile_390", "desktop_1440"]',
      '',
      '[ui_surfaces]',
      'web = ["apps/web/src/**/*.{ts,tsx}"]',
      '',
      '[renderers.web]',
      'consumption_check = "enforce"',
      'test_cmd = "npm test"',
      '',
    ].join('\n'));
    assert.equal(rpcCall('match', { path: nestedToml }).result.matches, true);
    assert.equal(rpcCall('inspect', { sourcePath: nestedToml }).result.status, 'PASS');

    // Invalid consumption_check enum, unknown renderer key, unconfigured platform, invalid glob -> FAIL
    const badCc = path.join(dir, 'bad-cc.toml');
    fs.writeFileSync(badCc, 'app_name = "demo"\nplatforms = ["web"]\n\n[renderers.web]\nconsumption_check = "strict"\n');
    assert.equal(rpcCall('inspect', { sourcePath: badCc }).result.status, 'FAIL');

    const badRendererPlat = path.join(dir, 'bad-rplat.toml');
    fs.writeFileSync(badRendererPlat, 'app_name = "demo"\nplatforms = ["web"]\n\n[renderers.ios]\nconsumption_check = "warn"\n');
    assert.equal(rpcCall('inspect', { sourcePath: badRendererPlat }).result.status, 'FAIL');

    const badVpSlug = path.join(dir, 'bad-vp.toml');
    fs.writeFileSync(badVpSlug, 'app_name = "demo"\nplatforms = ["web"]\n\n[viewports]\nweb = ["BadSlug!"]\n');
    assert.equal(rpcCall('inspect', { sourcePath: badVpSlug }).result.status, 'FAIL');

    const badUiGlob = path.join(dir, 'bad-ui.toml');
    fs.writeFileSync(badUiGlob, 'app_name = "demo"\nplatforms = ["web"]\n\n[ui_surfaces]\nweb = ["../outside/*.ts"]\n');
    assert.equal(rpcCall('inspect', { sourcePath: badUiGlob }).result.status, 'FAIL');

    // Empty valid ratchet {"schema_version": 1} named spina.ratchet.json matches & passes
    const emptyRatchet = path.join(dir, 'spina.ratchet.json');
    fs.writeFileSync(emptyRatchet, JSON.stringify({ schema_version: 1 }));
    assert.equal(rpcCall('match', { path: emptyRatchet }).result.matches, true);
    assert.equal(rpcCall('inspect', { sourcePath: emptyRatchet }).result.status, 'PASS');
    fs.unlinkSync(emptyRatchet);

    // Lock rejects malformed domains / contracts / docs_sha256, non-empty docs with docs_sha256: null, and unsafe prebuilt_artifacts
    const badLockMeta = path.join(dir, 'bad-meta.lock');
    fs.writeFileSync(badLockMeta, JSON.stringify({ spina_version: '0.3.2', contract_sha256: 'e'.repeat(64), generated: {}, domains: [], docs_sha256: 'bad' }));
    assert.equal(rpcCall('match', { path: badLockMeta }).result.matches, true);
    assert.equal(rpcCall('inspect', { sourcePath: badLockMeta }).result.status, 'FAIL');

    const nonEmptyDocsNull = path.join(dir, 'docs-null.lock');
    fs.writeFileSync(nonEmptyDocsNull, JSON.stringify({
      spina_version: '0.3.2',
      contract_sha256: 'e'.repeat(64),
      docs_sha256: null,
      docs: { 'contracts/README.md': 'a'.repeat(64) },
      generated: {},
      prebuilt_artifacts: {},
    }));
    assert.equal(rpcCall('inspect', { sourcePath: nonEmptyDocsNull }).result.status, 'FAIL');

    const emptyDocsNullValid = path.join(dir, 'empty-docs-null.lock');
    fs.writeFileSync(emptyDocsNullValid, JSON.stringify({
      spina_version: '0.3.2',
      contract_sha256: 'e'.repeat(64),
      docs_sha256: null,
      docs: {},
      generated: {},
      prebuilt_artifacts: { 'apps/web/dist/core.wasm': 'b'.repeat(64) },
    }));
    assert.equal(rpcCall('inspect', { sourcePath: emptyDocsNullValid }).result.status, 'PASS');

    const badPrebuiltLock = path.join(dir, 'bad-prebuilt.lock');
    fs.writeFileSync(badPrebuiltLock, JSON.stringify({
      spina_version: '0.3.2',
      contract_sha256: 'e'.repeat(64),
      generated: {},
      prebuilt_artifacts: { '../escape.wasm': 'b'.repeat(64) },
    }));
    assert.equal(rpcCall('inspect', { sourcePath: badPrebuiltLock }).result.status, 'FAIL');

    // Variance rejects reason shorter than 12 trimmed chars
    const shortReason = path.join(dir, 'short-reason-variances.json');
    fs.writeFileSync(shortReason, JSON.stringify({
      schema_version: 1,
      variances: [{ id: 'short-reason', platform: 'web', files: ['web/styles.css'], contract_key: 'space.md', reason: 'too short', permanent: true }],
    }));
    assert.equal(rpcCall('inspect', { sourcePath: shortReason }).result.status, 'FAIL');

    // spina.lock validates ALL entries past 120 and rejects missing generated map
    const lockGenerated = {};
    for (let i = 0; i < 120; i++) lockGenerated[`web/generated/f${i}.ts`] = 'f'.repeat(64);
    lockGenerated['web/generated/f120.ts'] = 'NOT_A_HASH';
    const bigLock = path.join(dir, 'spina.lock');
    fs.writeFileSync(bigLock, JSON.stringify({ spina_version: '0.3.1', contract_sha256: 'e'.repeat(64), generated: lockGenerated }));
    assert.equal(rpcCall('inspect', { sourcePath: bigLock }).result.status, 'FAIL');

    // spina.ratchet.json accepts 0, rejects ../ escape & duplicate normalized keys, does NOT claim TIGHTENABLE without LOC measurement
    const zeroRatchet = path.join(dir, 'spina.ratchet.json');
    fs.writeFileSync(zeroRatchet, JSON.stringify({
      schema_version: 1,
      store_files: { 'apple/Store.swift': 0, 'apple/BigStore.swift': 620 },
      store_aggregates: {},
      go_files: { '-legacy/daemon/server.go': 12 },
    }));
    const zeroInsp = rpcCall('inspect', { sourcePath: zeroRatchet }).result;
    assert.equal(zeroInsp.status, 'PASS');
    assert.ok(!zeroInsp.findings.some((f) => f.id === 'SPINA-RATCHET-TIGHTENABLE'));
    assert.ok(zeroInsp.findings.some((f) => f.id === 'SPINA-RATCHET-CHECK-CEILING'));

    const escRatchet = path.join(dir, 'esc-ratchet.json');
    fs.writeFileSync(escRatchet, JSON.stringify({ schema_version: 1, go_files: { '../other.go': 1200 } }));
    assert.equal(rpcCall('inspect', { sourcePath: escRatchet }).result.status, 'FAIL');

    const dupRatchet = path.join(dir, 'dup-ratchet.json');
    fs.writeFileSync(dupRatchet, JSON.stringify({ schema_version: 1, go_files: { 'daemon/a.go': 100, 'daemon/./a.go': 100 } }));
    assert.equal(rpcCall('inspect', { sourcePath: dupRatchet }).result.status, 'FAIL');

    // variances.json rejects expired temp waiver AND permanent=true with review_by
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

    const permWithDate = path.join(dir, 'perm-date-variances.json');
    fs.writeFileSync(permWithDate, JSON.stringify({
      schema_version: 1,
      variances: [{
        id: 'perm-with-date',
        platform: 'web',
        files: ['web/styles.css'],
        contract_key: 'space.md',
        reason: 'Permanent override',
        permanent: true,
        review_by: '2020-01-01',
      }],
    }));
    assert.equal(rpcCall('inspect', { sourcePath: permWithDate }).result.status, 'FAIL');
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

    // Empty dir and /dev/null clean corpus MUST be rejected (cannot certify 0 FP without scanning eligible fixtures)
    const emptyDir = path.join(dir, 'empty-corpus');
    fs.mkdirSync(emptyDir);
    const emptyRes = rpcCall('scar', { fixtureBundle: { mode: 'check', badPath: bad, goodPath: good, cleanPath: emptyDir, rule: { detect: 'SCAR_FAIL' } } }).result;
    assert.equal(emptyRes.ok, false);
    assert.equal(emptyRes.status, 'REJECTED');
    if (fs.existsSync('/dev/null')) {
      const devNullRes = rpcCall('scar', { fixtureBundle: { mode: 'check', badPath: bad, goodPath: good, cleanPath: '/dev/null', rule: { detect: 'SCAR_FAIL' } } }).result;
      assert.equal(devNullRes.ok, false);
      assert.equal(devNullRes.status, 'REJECTED');
    }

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
