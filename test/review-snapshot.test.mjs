import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runGen } from '../src/gen.mjs';
import { canonicalJsonDigest } from '../src/lifecycle.mjs';
import { buildReviewSnapshot, runReviewSnapshot } from '../src/review-snapshot.mjs';
import { initProject } from '../src/scaffold.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(__dirname, '..', 'bin', 'spina.mjs');

function makeTempDir(prefix = 'spina-review-snap-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('spina review-snapshot emits canonical-digest-consistent envelope for clean scaffold', () => {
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

test('spina review-snapshot writes --out cleanly, refuses non-snapshot overwrite and symlinks, emits JSON error envelope on failure, and reports missing faber honestly', () => {
  const dir = makeTempDir();
  try {
    const repo = path.join(dir, 'app');
    const init = initProject(repo, { name: 'app', archetype: 'inproc', platforms: ['web'] });
    assert.equal(init.ok, true);

    // --out via CLI writes canonical-digest-consistent snapshot envelope and allows replacing an existing valid snapshot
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

    const overwriteValid = runReviewSnapshot(repo, { mode: 'dev', outPath: outFile, open: false });
    assert.equal(overwriteValid.ok, true);

    // Existing non-snapshot file (e.g. spina.toml) is refused and preserved untouched
    const tomlPath = path.join(repo, 'spina.toml');
    const tomlBefore = fs.readFileSync(tomlPath, 'utf8');
    const clobberRes = runReviewSnapshot(repo, { mode: 'dev', outPath: tomlPath, open: false });
    assert.equal(clobberRes.ok, false);
    assert.match(clobberRes.errors.join(' '), /non-snapshot/i);
    assert.equal(fs.readFileSync(tomlPath, 'utf8'), tomlBefore);

    // CLI --out failure with --json returns failure envelope (never hides errors behind raw snapshot)
    const cliFail = spawnSync(process.execPath, [BIN, 'review-snapshot', '--dir', repo, '--out', tomlPath, '--json'], {
      encoding: 'utf8',
    });
    assert.equal(cliFail.status, 1);
    const parsedFailBody = JSON.parse(cliFail.stdout);
    assert.equal(parsedFailBody.ok, false);
    assert.ok(Array.isArray(parsedFailBody.errors) && parsedFailBody.errors.length > 0);
    assert.equal(fs.readFileSync(tomlPath, 'utf8'), tomlBefore);

    // --json without --out streams the exact snapshot envelope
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

    // Symlinked .spina directory inside repo refuses explicit --out inside repo
    const outsideDir = makeTempDir('spina-outside-');
    try {
      const symSpina = path.join(repo, '.spina');
      fs.symlinkSync(outsideDir, symSpina);
      const escapeRes = runReviewSnapshot(repo, { mode: 'dev', outPath: path.join(symSpina, 'review-snapshot.spina-review.json'), open: false });
      assert.equal(escapeRes.ok, false);
      assert.match(escapeRes.errors.join(' '), /symlink/i);
      assert.equal(fs.existsSync(path.join(outsideDir, 'review-snapshot.spina-review.json')), false);
      fs.unlinkSync(symSpina);
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }

    // Missing faber on PATH reports honest error and leaves repo completely clean (zero .spina created)
    const oldPath = process.env.PATH;
    process.env.PATH = dir;
    try {
      const openRes = runReviewSnapshot(repo, { mode: 'dev', open: true });
      assert.equal(openRes.ok, false);
      assert.equal(openRes.opened, false);
      assert.equal(openRes.out_path, null);
      assert.equal(fs.existsSync(path.join(repo, '.spina')), false);
      assert.match(openRes.errors.join(' '), /faber/i);
    } finally {
      process.env.PATH = oldPath;
    }

    // Malformed generated artifact (directory where file expected) returns JSON failure envelope instead of throwing
    const badGenDir = path.join(dir, 'broken-app');
    initProject(badGenDir, { name: 'broken-app', archetype: 'inproc', platforms: ['web'] });
    const hdrPath = path.join(badGenDir, 'core', 'include', 'spina_kernel.h');
    fs.rmSync(hdrPath, { force: true });
    fs.mkdirSync(hdrPath, { recursive: true });
    const badCli = spawnSync(process.execPath, [BIN, 'review-snapshot', '--dir', badGenDir, '--json'], { encoding: 'utf8' });
    assert.equal(badCli.status, 1);
    const badCliJson = JSON.parse(badCli.stdout);
    assert.equal(badCliJson.ok, false);
    assert.ok(Array.isArray(badCliJson.errors) && badCliJson.errors.length > 0);

    // --help advertises review-snapshot
    const help = execFileSync(process.execPath, [BIN, '--help'], { encoding: 'utf8' });
    assert.match(help, /review-snapshot/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('spina review-snapshot reports FAIL verdict and surfaces INV_VARIANCE_HONESTY inside dynamic cell_matrix', () => {
  const dir = makeTempDir();
  try {
    const repo = path.join(dir, 'var-fail');
    const init = initProject(repo, { name: 'var-fail', archetype: 'inproc', platforms: ['web'] });
    assert.equal(init.ok, true);
    fs.writeFileSync(path.join(repo, 'contracts', 'variances.json'), JSON.stringify({
      schema_version: 1,
      variances: [{ id: 'bad-var', platform: 'web', files: ['web/nonexistent.html'], contract_key: 'space.md', reason: 'test', permanent: false, review_by: '2020-01-01' }],
    }));
    const genRes = runGen(repo);
    assert.equal(genRes.ok, true);
    const res = runReviewSnapshot(repo, { mode: 'dev' });
    assert.equal(res.ok, true);
    assert.equal(res.snapshot.check.invariants.INV_SPINA_CLEAN_GEN.ok, true);
    assert.equal(res.snapshot.check.invariants.INV_VARIANCE_HONESTY.ok, false);
    assert.equal(res.snapshot.check.invariants.INV_NO_SILENT_SKIP.ok, false);
    assert.equal(res.snapshot.check.cell_matrix.ok, false);
    assert.equal(
      res.snapshot.check.cell_matrix.cells.find((c) => c.axis === 'platform_x_verifier' && c.row === 'web' && c.col === 'INV_VARIANCE_HONESTY')?.status,
      'FAIL',
    );
    assert.equal(res.snapshot.check.ok, false);
    assert.equal(res.verdict, 'FAIL');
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
