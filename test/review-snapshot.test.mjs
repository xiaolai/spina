import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { canonicalJsonDigest } from '../src/lifecycle.mjs';
import { buildReviewSnapshot, runReviewSnapshot } from '../src/review-snapshot.mjs';
import { initProject } from '../src/scaffold.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(__dirname, '..', 'bin', 'spina.mjs');

function makeTempDir(prefix = 'spina-review-snap-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('spina review-snapshot emits canonical-digest-signed immutable envelope for clean scaffold', () => {
  const dir = makeTempDir();
  try {
    const repo = path.join(dir, 'demo-app');
    const init = initProject(repo, { name: 'demo-app', archetype: 'inproc', platforms: ['macos', 'web'] });
    assert.equal(init.ok, true, (init.errors || []).join('; '));

    const built = buildReviewSnapshot(repo, { mode: 'dev' });
    assert.equal(built.ok, true);
    const snap = built.snapshot;
    assert.equal(snap.schema, 'spina.review-snapshot.v1');
    assert.equal(snap.schema_version, 1);
    assert.equal(snap.app_name, 'demo-app');
    assert.equal(snap.archetype, 'inproc');
    assert.deepEqual(snap.platforms, ['macos', 'web']);
    assert.match(snap.digest_sha256, /^[0-9a-f]{64}$/);
    assert.equal(typeof snap.generated_at, 'string');
    assert.equal(snap.variances, null);

    const { digest_sha256, ...body } = snap;
    assert.equal(canonicalJsonDigest(body), digest_sha256);

    // All 8 v0.3.1 invariants must be present in check.invariants
    const invKeys = Object.keys(snap.check.invariants);
    for (const inv of [
      'INV_SPINA_CLEAN_GEN',
      'INV_ONE_OWNER_RATCHET',
      'INV_RT_AND_WIRING_ISOLATION',
      'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
      'INV_ADAPTIVE_NO_DEVICE_HARDCODE',
      'INV_VARIANCE_HONESTY',
      'INV_CONTRACT_CONSUMPTION',
      'INV_NO_SILENT_SKIP',
    ]) {
      assert.ok(invKeys.includes(inv), `missing invariant ${inv}`);
    }
    assert.ok(snap.check.cell_matrix && typeof snap.check.cell_matrix === 'object');
    assert.ok(snap.status && snap.diff && snap.adaptive && snap.ratchet && snap.doctor);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('spina review-snapshot writes atomically with --out, rejects symlink target, and reports missing faber honestly on --open', () => {
  const dir = makeTempDir();
  try {
    const repo = path.join(dir, 'app');
    const init = initProject(repo, { name: 'app', archetype: 'inproc', platforms: ['web'] });
    assert.equal(init.ok, true);

    // --out via CLI writes exact signed snapshot envelope
    const outFile = path.join(dir, 'nested', 'out.spina-review.json');
    const stdout = execFileSync(process.execPath, [BIN, 'review-snapshot', '--dir', repo, '--out', outFile, '--json'], {
      encoding: 'utf8',
    });
    const summary = JSON.parse(stdout);
    assert.equal(summary.ok, true);
    assert.equal(summary.out_path, path.resolve(outFile));
    assert.equal(summary.schema, 'spina.review-snapshot.v1');
    const written = JSON.parse(fs.readFileSync(outFile, 'utf8'));
    const { digest_sha256, ...body } = written;
    assert.equal(canonicalJsonDigest(body), digest_sha256);
    assert.equal(summary.digest_sha256, digest_sha256);

    // --json without --out streams the exact signed snapshot envelope
    const rawSnapOut = execFileSync(process.execPath, [BIN, 'review-snapshot', '--dir', repo, '--json'], {
      encoding: 'utf8',
    });
    const streamed = JSON.parse(rawSnapOut);
    assert.equal(streamed.schema, 'spina.review-snapshot.v1');
    const { digest_sha256: sDigest, ...sBody } = streamed;
    assert.equal(canonicalJsonDigest(sBody), sDigest);

    // Symlink target refused
    const sym = path.join(dir, 'link.spina-review.json');
    fs.symlinkSync(outFile, sym);
    const symRes = runReviewSnapshot(repo, { mode: 'dev', outPath: sym, open: false });
    assert.equal(symRes.ok, false);
    assert.match(symRes.errors.join(' '), /symlink/i);

    // Missing faber on PATH reports honest error while still writing default .spina snapshot
    const oldPath = process.env.PATH;
    process.env.PATH = dir;
    try {
      const openRes = runReviewSnapshot(repo, { mode: 'dev', open: true });
      assert.equal(openRes.ok, false);
      assert.equal(openRes.opened, false);
      assert.ok(fs.existsSync(path.join(repo, '.spina', 'review-snapshot.spina-review.json')));
      assert.match(openRes.errors.join(' '), /faber/i);
    } finally {
      process.env.PATH = oldPath;
    }

    // --help advertises review-snapshot
    const help = execFileSync(process.execPath, [BIN, '--help'], { encoding: 'utf8' });
    assert.match(help, /review-snapshot/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('spina review-snapshot includes contracts/variances.json and rejects invalid --mode', () => {
  const dir = makeTempDir();
  try {
    const repo = path.join(dir, 'var-app');
    const init = initProject(repo, { name: 'var-app', archetype: 'inproc', platforms: ['web'] });
    assert.equal(init.ok, true);
    const variances = {
      schema_version: 1,
      variances: [
        {
          id: 'web-font-override',
          platform: 'web',
          files: ['web/index.html'],
          contract_key: 'fontSize.base',
          reason: 'Fallback font sizing',
          permanent: false,
          review_by: '2099-01-01',
        },
      ],
    };
    fs.writeFileSync(path.join(repo, 'contracts', 'variances.json'), JSON.stringify(variances, null, 2));
    const built = buildReviewSnapshot(repo, { mode: 'release' });
    assert.equal(built.ok, true);
    assert.deepEqual(built.snapshot.variances, variances);
    assert.equal(built.snapshot.check.mode, 'release');

    const badMode = buildReviewSnapshot(repo, { mode: 'staging' });
    assert.equal(badMode.ok, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
