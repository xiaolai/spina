import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { SPINA_VERSION } from '../src/kernel/constants.mjs';
import { runCommand } from '../src/cli/main.mjs';
import { loadSpinaConfig, validateAndExpandConfig } from '../src/kernel/config.mjs';
import { runGen } from '../src/emitters/gen.mjs';
import { runGate } from '../src/proofs/gate.mjs';
import { formatSpinaToml, hashContractsDir, sha256String } from '../src/kernel/hash.mjs';
import { canonicalJsonDigest } from '../src/kernel/lifecycle.mjs';
import { parseToml } from '../src/kernel/toml.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function mkTmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'spina-evidence-'));
}

function cleanEnv(extra = {}) {
  const env = { ...process.env, ...extra };
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR', 'SPINA_TOOLCHAINS_OVERRIDE']) {
    delete env[k];
  }
  return env;
}

function git(dir, args) {
  return execFileSync('git', ['-C', dir, ...args], {
    env: cleanEnv(),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function runCli(args, { env = {} } = {}) {
  return runCommand(args, { env: { GIT_DIR: undefined, GIT_WORK_TREE: undefined, GIT_INDEX_FILE: undefined, GIT_OBJECT_DIRECTORY: undefined, GIT_COMMON_DIR: undefined, SPINA_TOOLCHAINS_OVERRIDE: undefined, ...env } });
}

function wf(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

function initGitApp(root, name, initArgs = ['--archetype', 'daemon', '--platforms', 'web']) {
  const dir = path.join(root, name);
  const res = runCli(['init', name, '--dir', dir, ...initArgs, '--json']);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  git(dir, ['init', '-b', 'main']);
  git(dir, ['config', 'user.name', 'Spina Test']);
  git(dir, ['config', 'user.email', 'test@spina.local']);
  git(dir, ['add', '-A']);
  git(dir, ['commit', '-m', 'chore: initial scaffold']);
  return dir;
}

function commitAll(dir, msg) {
  git(dir, ['add', '-A']);
  git(dir, ['commit', '-m', msg]);
}

function genAndCommit(dir, msg) {
  const g = runGen(dir);
  assert.equal(g.ok, true, JSON.stringify(g.errors));
  commitAll(dir, msg);
}

function sign(body) {
  return { ...body, digest_sha256: canonicalJsonDigest(body) };
}

function hasLocalAbiToolchain() {
  const probe = spawnSync('which', ['rustc'], { stdio: 'ignore' });
  if (probe.status !== 0) return false;
  const target = process.platform === 'darwin'
    ? (process.arch === 'arm64' ? 'aarch64-apple-darwin' : 'x86_64-apple-darwin')
    : (process.platform === 'linux' ? (process.arch === 'arm64' ? 'aarch64-unknown-linux-gnu' : 'x86_64-unknown-linux-gnu') : null);
  return Boolean(target);
}

test('AT1: ordered UI surface semantic probe catches swapped sections even when contract hashes are unchanged', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'ui-order-app', ['--archetype', 'daemon', '--platforms', 'web']);
    wf(dir, 'web/settings-model.mjs', `export const SECTIONS = ['general', 'privacy', 'advanced'];\nexport const LABELS = { general: 'General', privacy: 'Privacy', advanced: 'Advanced' };\n`);
    wf(dir, 'probes/check-settings.mjs', [
      "import assert from 'node:assert/strict';",
      "import { SECTIONS, LABELS } from '../web/settings-model.mjs';",
      "assert.deepEqual(SECTIONS, ['general', 'privacy', 'advanced'], 'section order mismatch');",
      "assert.equal(LABELS.general, 'General');",
      "assert.equal(LABELS.privacy, 'Privacy');",
      "assert.equal(LABELS.advanced, 'Advanced');",
      '',
    ].join('\n'));
    commitAll(dir, 'feat: add synthetic settings model and probe');
    const baselineContractSha = hashContractsDir(dir).contractSha256;

    // Baseline WITHOUT contracts/coverage.json: swapping two sections passes legacy release gate!
    wf(dir, 'web/settings-model.mjs', `export const SECTIONS = ['privacy', 'general', 'advanced'];\nexport const LABELS = { general: 'General', privacy: 'Privacy', advanced: 'Advanced' };\n`);
    commitAll(dir, 'test: deliberately swap two sections (baseline)');
    assert.equal(hashContractsDir(dir).contractSha256, baselineContractSha, 'contract hash must remain unchanged');
    const baselineGate = JSON.parse(runCli(['gate', 'run', '--mode', 'release', '--dir', dir, '--json']).stdout);
    assert.equal(baselineGate.ok, true, 'baseline legacy gate shows false-green gap');
    assert.equal(baselineGate.receipt.coverage, undefined, 'legacy receipt must omit coverage');

    // Enable strict executable coverage mapping with shared target covering two capability IDs.
    wf(dir, 'spina.toml', fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8') + `
[evidence]
strict = true

[evidence_targets.settings-semantic-probe]
command = "node probes/check-settings.mjs"
platform = "web"
scope = "native"
artifacts = ["web/settings-model.mjs"]
`);
    wf(dir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [
        {
          id: 'settings.sections.order',
          surface: 'settings.sections',
          required: true,
          implemented: true,
          evidence_level: 'native',
          scopes: [{ platform: 'web', supported: true, targets: ['settings-semantic-probe'] }],
        },
        {
          id: 'settings.sections.labels',
          surface: 'settings.sections',
          required: true,
          implemented: true,
          evidence_level: 'native',
          scopes: [{ platform: 'web', supported: true, targets: ['settings-semantic-probe'] }],
        },
      ],
    }, null, 2) + '\n');
    // Restore correct order.
    wf(dir, 'web/settings-model.mjs', `export const SECTIONS = ['general', 'privacy', 'advanced'];\nexport const LABELS = { general: 'General', privacy: 'Privacy', advanced: 'Advanced' };\n`);
    genAndCommit(dir, 'feat: adopt strict coverage mapping with restored section order');
    const strictContractSha = hashContractsDir(dir).contractSha256;

    const validReceipt = path.join(root, 'at1-valid.json');
    const passRes = runCli(['gate', 'run', '--mode', 'release', '--receipt', validReceipt, '--dir', dir, '--json']);
    assert.equal(passRes.status, 0, passRes.stdout + passRes.stderr);
    const passJson = JSON.parse(passRes.stdout);
    assert.equal(passJson.verdict, 'PASS');
    assert.equal(passJson.coverage.mode, 'strict');
    assert.equal(passJson.coverage.strict_coverage, true);
    assert.equal(passJson.coverage.counts.native_verified, 2);

    // Swap two sections again — ALL contract hashes remain 100% identical!
    wf(dir, 'web/settings-model.mjs', `export const SECTIONS = ['privacy', 'general', 'advanced'];\nexport const LABELS = { general: 'General', privacy: 'Privacy', advanced: 'Advanced' };\n`);
    commitAll(dir, 'test: swap sections under strict coverage gate');
    assert.equal(hashContractsDir(dir).contractSha256, strictContractSha, 'contract hash unchanged after section swap');

    const failRes = runCli(['gate', 'run', '--mode', 'release', '--dir', dir, '--json']);
    assert.equal(failRes.status, 1, 'strict release gate must fail when sections are swapped');
    const failJson = JSON.parse(failRes.stdout);
    assert.equal(failJson.verdict, 'FAIL');
    assert.equal(failJson.coverage.strict_coverage, false);
    assert.match(failJson.errors.join('\n'), /section order mismatch/);

    // Earlier receipt from the correctly ordered commit must also be refused!
    const staleRes = runCli(['gate', 'run', '--mode', 'release', '--evidence-receipts', validReceipt, '--dir', dir, '--json']);
    assert.equal(staleRes.status, 1);
    assert.match(JSON.parse(staleRes.stdout).errors.join('\n'), /receipt rejected/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('AT2: missing, unexecuted, skipped, unavailable, inconclusive, failing, and doc-only targets cannot satisfy release gate', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'neg-targets-app', ['--archetype', 'daemon', '--platforms', 'web']);
    const baseToml = fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8');
    const markerFile = path.join(root, 'doc-should-not-run.marker');
    const escapedMarker = markerFile.replaceAll('\\', '\\\\').replaceAll("'", "\\'");
    const docCmd = `node -e "require('node:fs').writeFileSync('${escapedMarker}', 'ran')"`;
    // Prove the sentinel command itself parses cleanly and writes the marker if executed in /bin/sh.
    const probeSentinel = spawnSync('/bin/sh', ['-c', docCmd], { encoding: 'utf8' });
    assert.equal(probeSentinel.status, 0, probeSentinel.stderr);
    assert.equal(fs.existsSync(markerFile), true, 'sentinel command must actually work if executed');
    fs.rmSync(markerFile, { force: true });
    wf(dir, 'docs/settings-test.md', `# Manual Test\nRun:\n${docCmd}\n`);
    wf(dir, 'README.md', `# App\nAcceptance check: ${docCmd}\n`);

    // Helper to write config + coverage + commit and verify release fails closed
    const expectFail = (label, tomlSuffix, coverageObj, re, { expectInvalidConfig = false } = {}) => {
      wf(dir, 'spina.toml', `${baseToml}\n${tomlSuffix}\n`);
      wf(dir, 'contracts/coverage.json', JSON.stringify(coverageObj, null, 2) + '\n');
      if (expectInvalidConfig) commitAll(dir, `test: ${label}`);
      else genAndCommit(dir, `test: ${label}`);
      const out = runGate(dir, { mode: 'release' });
      assert.equal(out.ok, false, `${label} must fail release gate; got: ${JSON.stringify(out)}`);
      assert.equal(out.verdict, 'FAIL', `${label} verdict must be FAIL`);
      assert.match([...(out.errors ?? []), ...(out.coverage?.gaps ?? [])].join('\n'), re, `${label} error mismatch`);
    };

    const baseCap = (targets) => ({
      schema_version: 1,
      strict: true,
      capabilities: [{
        id: 'app.core.check',
        required: true,
        implemented: true,
        evidence_level: 'native',
        scopes: [{ platform: 'web', supported: true, targets }],
      }],
    });

    // 1. Unmapped required capability
    expectFail('unmapped', '[evidence]\nstrict = true', baseCap([]), /unmapped/i);
    // 2. Missing target reference
    expectFail('missing ref', '[evidence]\nstrict = true', baseCap(['missing-target']), /unknown target/i);
    // 3. Doc-only path in coverage.json (and README command never executed)
    expectFail('doc target id', '[evidence]\nstrict = true', baseCap(['docs/settings-test.md']), /doc paths are not executable|invalid target id/i);
    assert.equal(fs.existsSync(markerFile), false, 'command in docs/README must never be executed');
    // 4. Bare doc command in spina.toml (rejected by config validation before execution)
    expectFail('bare doc command', '[evidence_targets.doc-only]\ncommand = "docs/settings-test.md"\nplatform = "web"\nscope = "native"', baseCap(['doc-only']), /bare documentation file/i, { expectInvalidConfig: true });
    // 5. Skipped (result_mode=json)
    expectFail('skipped', `[evidence_targets.t-skip]\ncommand = "node -e \\"console.log(JSON.stringify({status:'skipped',reason:'not wired'}))\\""\nplatform = "web"\nscope = "native"\nresult_mode = "json"`, baseCap(['t-skip']), /status=skipped/i);
    // 6. Unavailable (result_mode=json)
    expectFail('unavailable', `[evidence_targets.t-unavail]\ncommand = "node -e \\"console.log(JSON.stringify({status:'unavailable',reason:'device offline'}))\\""\nplatform = "web"\nscope = "native"\nresult_mode = "json"`, baseCap(['t-unavail']), /status=unavailable/i);
    // 7. Inconclusive (result_mode=json) + malformed JSON
    expectFail('inconclusive', `[evidence_targets.t-inc]\ncommand = "node -e \\"console.log(JSON.stringify({status:'inconclusive',reason:'flaky'}))\\""\nplatform = "web"\nscope = "native"\nresult_mode = "json"`, baseCap(['t-inc']), /status=inconclusive/i);
    expectFail('malformed json', `[evidence_targets.t-badjson]\ncommand = "node -e \\"console.log('not-json')\\""\nplatform = "web"\nscope = "native"\nresult_mode = "json"`, baseCap(['t-badjson']), /status=inconclusive/i);
    // 8. Host OS mismatch -> unavailable
    const otherOs = process.platform === 'win32' ? 'linux' : 'win32';
    expectFail('wrong host os', `[evidence_targets.t-os]\ncommand = "node -e \\"process.exit(0)\\""\nplatform = "web"\nscope = "native"\nos = ["${otherOs}"]`, baseCap(['t-os']), /status=unavailable/i);
    // 9. Deliberately failing exit code
    expectFail('failing', `[evidence_targets.t-fail]\ncommand = "node -e \\"process.exit(3)\\""\nplatform = "web"\nscope = "native"`, baseCap(['t-fail']), /exit 3/i);
    // 10. Not executed: spina check --mode release (read-only, no receipts) + spina gate run --mode dev (skipped, not PASS)
    wf(dir, 'spina.toml', `${baseToml}\n[evidence_targets.t-ok]\ncommand = "node -e \\"process.exit(0)\\""\nplatform = "web"\nscope = "native"\n`);
    wf(dir, 'contracts/coverage.json', JSON.stringify(baseCap(['t-ok']), null, 2) + '\n');
    genAndCommit(dir, 'test: unexecuted target');
    const chkRel = runCli(['check', '--mode', 'release', '--dir', dir, '--json']);
    assert.equal(chkRel.status, 1);
    assert.equal(JSON.parse(chkRel.stdout).invariants.INV_EVIDENCE_COVERAGE.strict_coverage, false);
    const gateDev = JSON.parse(runCli(['gate', 'run', '--mode', 'dev', '--dir', dir, '--json']).stdout);
    assert.equal(gateDev.verdict, 'PASS_WITH_UNPROVISIONED');
    assert.equal(gateDev.coverage.strict_coverage, false);
    assert.equal(gateDev.receipt.evidence_targets[0].status, 'skipped');
    // 11. Refusing to write receipt inside contracts/ (non-circularity)
    const circ = runCli(['gate', 'run', '--mode', 'release', '--receipt', path.join(dir, 'contracts/receipt.json'), '--dir', dir, '--json']);
    assert.equal(circ.status, 1);
    assert.match(JSON.parse(circ.stdout).errors.join('\n'), /inside contracts\//i);
    // 12. Missing command executable -> fails closed (non-zero exit 127 or unavailable)
    expectFail('missing binary', `[evidence_targets.t-nobin]\ncommand = "nonexistent-spina-binary-99999"\nplatform = "web"\nscope = "native"`, baseCap(['t-nobin']), /status=(?:fail|unavailable)/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('AT3: exact-input ABI/test receipt passes; stale source/contract/ABI, wrong platform, tampered bytes, self-attested booleans, and absent receipts are refused', { skip: !hasLocalAbiToolchain() }, () => {
  const root = mkTmp();
  try {
    const plat = process.platform === 'darwin' ? 'macos' : 'linux';
    const dir = initGitApp(root, 'abi-ev-app', ['--archetype', 'inproc', '--platforms', plat]);
    const markerFile = path.join(root, 'verify-only-ran.marker');
    wf(dir, '.gitignore', 'ignored-artifact.bin\n');
    wf(dir, 'ignored-artifact.bin', 'v1-artifact-bytes\n');
    wf(dir, 'probes/check-abi.mjs', `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(markerFile)}, 'ran'); process.exit(0);\n`);
    wf(dir, 'spina.toml', fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8') + `
[evidence]
strict = true

[evidence_targets.native-abi-probe]
command = "node probes/check-abi.mjs"
platform = "${plat}"
scope = "native"
artifacts = ["ignored-artifact.bin"]
tool_probes = ["node"]
require_abi = true
`);
    wf(dir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [{
        id: 'kernel.cabi.smoke',
        required: true,
        implemented: true,
        evidence_level: 'native',
        require_abi: true,
        scopes: [{ platform: plat, supported: true, targets: ['native-abi-probe'] }],
      }],
    }, null, 2) + '\n');
    genAndCommit(dir, 'feat: add abi evidence target');

    // Absent ABI manifest fails closed!
    const noAbi = runCli(['gate', 'run', '--mode', 'release', '--dir', dir, '--json']);
    assert.equal(noAbi.status, 1);
    assert.match(JSON.parse(noAbi.stdout).errors.join('\n'), /abi-verified\.json is missing/i);

    // Build real compiled cabi-bytes artifact via `spina abi build` and commit cleanly (generated/ is tracked or ignored? check git status).
    const abiBuild = runCli(['abi', 'build', '--platforms', plat, '--dir', dir, '--json']);
    assert.equal(abiBuild.status, 0, abiBuild.stdout + abiBuild.stderr);
    const ext = plat === 'macos' ? 'dylib' : 'so';
    const artAbs = path.join(dir, `generated/artifacts/${plat}.${ext}`);
    const manifestAbs = path.join(dir, 'generated/abi-verified.json');
    const origManifest = fs.readFileSync(manifestAbs, 'utf8');
    const origArt = fs.readFileSync(artAbs);
    if (git(dir, ['status', '--porcelain'])) {
      commitAll(dir, 'chore: commit verified abi artifacts');
    }

    // Valid exact-input release run creates signed receipt.
    const validReceipt = path.join(root, 'at3-valid.json');
    const passRes = runCli(['gate', 'run', '--mode', 'release', '--receipt', validReceipt, '--dir', dir, '--json']);
    assert.equal(passRes.status, 0, passRes.stdout + passRes.stderr);
    const passJson = JSON.parse(passRes.stdout);
    assert.equal(passJson.verdict, 'PASS');
    assert.equal(passJson.coverage.strict_coverage, true);
    assert.match(passJson.receipt.evidence_targets[0].abi_digest_sha256, /^[0-9a-f]{64}$/);
    fs.rmSync(markerFile, { force: true });

    // Reusing exact receipt PASSES without re-executing target command!
    const reuseGate = runCli(['gate', 'run', '--mode', 'release', '--evidence-receipts', validReceipt, '--dir', dir, '--json']);
    assert.equal(reuseGate.status, 0, reuseGate.stdout + reuseGate.stderr);
    assert.equal(fs.existsSync(markerFile), false, 'exact matching receipt should be reused without re-executing');
    const reuseCheck = runCli(['check', '--mode', 'release', '--evidence-receipts', validReceipt, '--dir', dir, '--json']);
    assert.equal(reuseCheck.status, 0, reuseCheck.stdout + reuseCheck.stderr);
    const reuseStatus = runCli(['evidence', 'status', '--evidence-receipts', validReceipt, '--dir', dir, '--json']);
    assert.equal(reuseStatus.status, 0, reuseStatus.stdout + reuseStatus.stderr);
    assert.equal(JSON.parse(reuseStatus.stdout).strict_coverage, true);

    const baseReceipt = JSON.parse(fs.readFileSync(validReceipt, 'utf8'));
    const baseEntry = baseReceipt.evidence_targets[0];
    const expectRejected = (label, filePath, re) => {
      fs.rmSync(markerFile, { force: true });
      const r = runGate(dir, { mode: 'release', evidenceReceiptsPath: filePath });
      assert.equal(r.ok, false, `${label} must be refused; got ${JSON.stringify(r)}`);
      assert.match(r.errors.join('\n'), re, `${label} error mismatch`);
      assert.equal(fs.existsSync(markerFile), false, `${label}: verify-only mode must not execute command`);
    };

    // Absent receipt file & symlink receipt file & corrupt JSON
    expectRejected('absent file', path.join(root, 'absent.json'), /Cannot read --evidence-receipts/i);
    const corruptPath = path.join(root, 'corrupt.json');
    fs.writeFileSync(corruptPath, '{bad json');
    expectRejected('corrupt json', corruptPath, /Invalid JSON/i);
    const symPath = path.join(root, 'sym.json');
    fs.symlinkSync(validReceipt, symPath);
    expectRejected('symlink', symPath, /symlinks rejected/i);

    // Tampered receipt envelope & tampered entry digest
    const tamperedEnvPath = path.join(root, 'tampered-env.json');
    fs.writeFileSync(tamperedEnvPath, JSON.stringify({ ...baseReceipt, verdict: 'PASS', dirty: true }));
    expectRejected('tampered envelope', tamperedEnvPath, /tampered receipt envelope/i);

    const writeArr = (name, entry) => {
      const p = path.join(root, name);
      fs.writeFileSync(p, JSON.stringify([entry]));
      return p;
    };
    const { digest_sha256: _origD, ...entryBody } = baseEntry;
    expectRejected('tampered entry digest', writeArr('tampered-entry.json', { ...baseEntry, digest_sha256: '0'.repeat(64) }), /digest_sha256 mismatch/i);
    expectRejected('wrong platform', writeArr('wrong-plat.json', sign({ ...entryBody, platform: 'web' })), /wrong platform/i);
    expectRejected('wrong os env', writeArr('wrong-os.json', sign({ ...entryBody, target_env: { ...entryBody.target_env, os: 'win32' } })), /target_env/i);
    expectRejected('self-attested skipped', writeArr('self-skip.json', sign({ ...entryBody, status: 'skipped', ok: true, executed: false })), /self-attested|skipped/i);
    expectRejected('self-attested unexecuted', writeArr('self-unexec.json', sign({ ...entryBody, executed: false, ok: true })), /self-attested/i);
    expectRejected('stale repo_sha', writeArr('stale-sha.json', sign({ ...entryBody, repo_sha: 'a'.repeat(40) })), /repo_sha/i);
    expectRejected('stale tree_sha', writeArr('stale-tree.json', sign({ ...entryBody, tree_sha: 'b'.repeat(40) })), /tree_sha/i);
    expectRejected('stale contract_sha', writeArr('stale-contract.json', sign({ ...entryBody, contract_sha256: 'c'.repeat(64) })), /contract_sha256/i);
    expectRejected('stale generated_sha', writeArr('stale-gen.json', sign({ ...entryBody, generated_sha256: 'd'.repeat(64) })), /generated_sha256/i);
    expectRejected('stale abi_digest', writeArr('stale-abi.json', sign({ ...entryBody, abi_digest_sha256: 'e'.repeat(64) })), /abi_digest_sha256/i);
    expectRejected('altered artifact hash in receipt', writeArr('bad-art-hash.json', sign({ ...entryBody, artifact_hashes: { 'ignored-artifact.bin': 'f'.repeat(64) } })), /artifact_hashes mismatch/i);

    // Altered declared (gitignored) artifact bytes on disk with a CLEAN git tree -> strictly artifact_hashes mismatch!
    fs.writeFileSync(artAbs, origArt);
    fs.writeFileSync(manifestAbs, origManifest);
    fs.appendFileSync(path.join(dir, 'ignored-artifact.bin'), 'X');
    assert.equal(git(dir, ['status', '--porcelain']), '', 'git tree must remain clean when mutating gitignored artifact');
    const dirtyArtRes = runCli(['check', '--mode', 'release', '--evidence-receipts', validReceipt, '--dir', dir, '--json']);
    assert.equal(dirtyArtRes.status, 1);
    const dirtyArtErrs = JSON.parse(dirtyArtRes.stdout).errors.join('\n');
    assert.match(dirtyArtErrs, /artifact_hashes mismatch/i);
    assert.doesNotMatch(dirtyArtErrs, /working tree is dirty/i);
    fs.writeFileSync(path.join(dir, 'ignored-artifact.bin'), 'v1-artifact-bytes\n');

    // Empty/incomplete ABI cache (platforms={}) -> fails closed even when require_abi=false!
    const emptyAbi = JSON.parse(origManifest);
    emptyAbi.platforms = {};
    fs.writeFileSync(manifestAbs, JSON.stringify(emptyAbi, null, 2) + '\n');
    const emptyAbiRes = runCli(['check', '--mode', 'release', '--evidence-receipts', validReceipt, '--dir', dir, '--json']);
    assert.equal(emptyAbiRes.status, 1);
    assert.match(JSON.parse(emptyAbiRes.stdout).errors.join('\n'), /incomplete ABI cache/i);

    // Stale ABI cache (v2 abi_sha256 / schema_sha256 / abi_surface_sha256 mismatch) -> fails closed even when require_abi=false!
    for (const staleField of ['abi_sha256', 'schema_sha256', 'abi_surface_sha256']) {
      const staleAbi = JSON.parse(origManifest);
      assert.equal(staleAbi.manifest_version, 2, 'spina v0.5.0 abi build must emit manifest_version=2');
      staleAbi[staleField] = '1'.repeat(64);
      fs.writeFileSync(manifestAbs, JSON.stringify(staleAbi, null, 2) + '\n');
      const staleAbiRes = runCli(['check', '--mode', 'release', '--evidence-receipts', validReceipt, '--dir', dir, '--json']);
      assert.equal(staleAbiRes.status, 1);
      assert.match(JSON.parse(staleAbiRes.stdout).errors.join('\n'), /unverified ABI cache/i, `expected ${staleField} rejection`);
    }
    const staleAbi = JSON.parse(origManifest);
    staleAbi.abi_sha256 = '1'.repeat(64);
    fs.writeFileSync(manifestAbs, JSON.stringify(staleAbi, null, 2) + '\n');
    const origToml = fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8');
    const origCov = fs.readFileSync(path.join(dir, 'contracts/coverage.json'), 'utf8');
    wf(dir, 'spina.toml', origToml.replace('require_abi = true', 'require_abi = false'));
    wf(dir, 'contracts/coverage.json', origCov.replace('"require_abi": true,', '"require_abi": false,'));
    const staleAbiOptRes = runCli(['check', '--mode', 'dev', '--dir', dir, '--json']);
    assert.equal(staleAbiOptRes.status, 1);
    assert.match(JSON.parse(staleAbiOptRes.stdout).errors.join('\n'), /unverified ABI cache/i);
    wf(dir, 'spina.toml', origToml);
    wf(dir, 'contracts/coverage.json', origCov);

    // Tampered compiled ABI binary bytes -> fails closed!
    fs.writeFileSync(manifestAbs, origManifest);
    fs.appendFileSync(artAbs, Buffer.from([0xee]));
    const badBinRes = runCli(['check', '--mode', 'release', '--evidence-receipts', validReceipt, '--dir', dir, '--json']);
    assert.equal(badBinRes.status, 1);
    assert.match(JSON.parse(badBinRes.stdout).errors.join('\n'), /unverified ABI cache/i);
    fs.writeFileSync(artAbs, origArt);

    // Stale source commit (README.md changed, contracts & ABI identical!) -> old receipt refused!
    fs.appendFileSync(path.join(dir, 'README.md'), '\nsource drift\n');
    commitAll(dir, 'docs: bump source commit');
    expectRejected('source commit drift', validReceipt, /stale or missing repo_sha/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('AT4: fixture-qualified behavior is never promoted to native-verified; unsupported platforms stay explicit', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'tier-app', ['--archetype', 'daemon', '--platforms', 'web']);
    wf(dir, 'spina.toml', fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8') + `
[evidence]
strict = true

[evidence_targets.fix-probe]
command = "node -e \\"process.exit(0)\\""
platform = "web"
scope = "fixture"

[evidence_targets.nat-probe]
command = "node -e \\"console.log(JSON.stringify({status:'skipped',reason:'device pool offline'}))\\""
platform = "web"
scope = "native"
result_mode = "json"
`);
    wf(dir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      unsupported_platforms: [{ platform: 'windows', reason: 'Windows native target not supported in v1' }],
      capabilities: [
        {
          id: 'cap.fixture.only',
          required: true,
          implemented: true,
          evidence_level: 'fixture',
          scopes: [
            { platform: 'web', supported: true, targets: ['fix-probe'] },
            { platform: 'windows', supported: false, reason: 'Windows native target not supported in v1' },
          ],
        },
        {
          id: 'cap.needs.native',
          required: true,
          implemented: true,
          evidence_level: 'native',
          scopes: [{ platform: 'web', supported: true, targets: ['fix-probe', 'nat-probe'] }],
        },
      ],
    }, null, 2) + '\n');
    genAndCommit(dir, 'feat: add fixture and native capability tiers');

    const failRun = JSON.parse(runCli(['gate', 'run', '--mode', 'release', '--dir', dir, '--json']).stdout);
    assert.equal(failRun.ok, false);
    assert.equal(failRun.coverage.strict_coverage, false);
    const fixCap1 = failRun.coverage.capabilities.find((c) => c.id === 'cap.fixture.only');
    const natCap1 = failRun.coverage.capabilities.find((c) => c.id === 'cap.needs.native');
    assert.equal(fixCap1.verification_level, 'fixture-verified', 'fixture-only must stay fixture-verified');
    assert.equal(natCap1.verification_level, 'fixture-verified', 'fixture pass without native pass must NOT promote to native-verified');
    assert.match(natCap1.gaps.join('\n'), /nat-probe.*skipped/i);
    assert.equal(fixCap1.scopes.find((s) => s.platform === 'windows').status, 'unsupported');
    assert.equal(failRun.coverage.unsupported_platforms[0].platform, 'windows');

    // Now wire native target to actually pass -> cap.fixture.only STAYS fixture-verified, cap.needs.native promotes to native-verified!
    wf(dir, 'spina.toml', fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8').replace(
      "command = \"node -e \\\"console.log(JSON.stringify({status:'skipped',reason:'device pool offline'}))\\\"\"\nplatform = \"web\"\nscope = \"native\"\nresult_mode = \"json\"",
      'command = "node -e \\"process.exit(0)\\""\nplatform = "web"\nscope = "native"',
    ));
    commitAll(dir, 'feat: enable native probe');
    const recPath = path.join(root, 'at4-pass.json');
    const passRun = JSON.parse(runCli(['gate', 'run', '--mode', 'release', '--receipt', recPath, '--dir', dir, '--json']).stdout);
    assert.equal(passRun.ok, true, JSON.stringify(passRun.errors));
    assert.equal(passRun.coverage.strict_coverage, true);
    assert.equal(passRun.coverage.capabilities.find((c) => c.id === 'cap.fixture.only').verification_level, 'fixture-verified');
    assert.equal(passRun.coverage.capabilities.find((c) => c.id === 'cap.needs.native').verification_level, 'native-verified');
    assert.equal(passRun.coverage.counts.fixture_verified, 1);
    assert.equal(passRun.coverage.counts.native_verified, 1);
    assert.equal(passRun.coverage.counts.unsupported, 1);

    const statusOut = JSON.parse(runCli(['evidence', 'status', '--evidence-receipts', recPath, '--dir', dir, '--json']).stdout);
    assert.equal(statusOut.strict_coverage, true);
    assert.equal(statusOut.unsupported_platforms[0].platform, 'windows');

    // Per-capability unsupported scope on a supported platform must NOT poison another capability on that platform.
    wf(dir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [
        {
          id: 'cap.web.unsupported',
          required: false,
          implemented: false,
          evidence_level: 'fixture',
          scopes: [{ platform: 'web', supported: false, reason: 'Optional sub-feature omitted on web target' }],
        },
        {
          id: 'cap.web.supported',
          required: true,
          implemented: true,
          evidence_level: 'fixture',
          scopes: [{ platform: 'web', supported: true, targets: ['fix-probe'] }],
        },
      ],
    }, null, 2) + '\n');
    genAndCommit(dir, 'test: capability-scoped unsupported does not poison shared platform');
    const scopedPass = runGate(dir, { mode: 'release' });
    assert.equal(scopedPass.ok, true, JSON.stringify(scopedPass.errors));
    assert.equal(scopedPass.coverage.strict_coverage, true);
    assert.equal(scopedPass.coverage.unsupported_platforms.length, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('AT5: clean strict release succeeds; legacy repos stay unbroken without claiming strict coverage; ratchet mode reports gaps honestly', () => {
  const root = mkTmp();
  try {
    // 1. Legacy project (no coverage.json, no [evidence])
    const legDir = initGitApp(root, 'legacy-app', ['--archetype', 'daemon', '--platforms', 'web']);
    const legCheck = JSON.parse(runCli(['check', '--mode', 'release', '--dir', legDir, '--json']).stdout);
    assert.equal(legCheck.ok, true, JSON.stringify(legCheck.errors));
    assert.equal(legCheck.invariants.INV_EVIDENCE_COVERAGE.verdict, 'NOT_APPLICABLE');
    assert.equal(legCheck.coverage.mode, 'legacy');
    assert.equal(legCheck.coverage.strict_coverage, false);
    const legGate = JSON.parse(runCli(['gate', 'run', '--mode', 'release', '--dir', legDir, '--json']).stdout);
    assert.equal(legGate.ok, true);
    assert.equal(legGate.receipt.coverage, undefined);
    const legStatus = JSON.parse(runCli(['status', '--dir', legDir, '--json']).stdout);
    assert.equal(legStatus.coverage.mode, 'legacy');
    assert.equal(legStatus.coverage.strict_coverage, false);

    // 2. formatSpinaToml round-trip preserves absence for legacy and presence for opted-in
    const legCfg = loadSpinaConfig(legDir).config;
    assert.doesNotMatch(formatSpinaToml(legCfg), /\[evidence/);

    // 3. Ratchet migration mode (strict: false) validates refs, reports gaps, never blocks, never claims strict_coverage
    wf(legDir, 'spina.toml', fs.readFileSync(path.join(legDir, 'spina.toml'), 'utf8') + `
[evidence]
strict = false

[evidence_targets.mig-probe]
command = "node -e \\"console.log(JSON.stringify({status:'skipped',reason:'migrating'}))\\""
platform = "web"
scope = "fixture"
result_mode = "json"
`);
    wf(legDir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: false,
      capabilities: [{
        id: 'mig.surface.a',
        required: true,
        implemented: false,
        evidence_level: 'fixture',
        scopes: [{ platform: 'web', supported: true, targets: ['mig-probe'] }],
      }],
    }, null, 2) + '\n');
    genAndCommit(legDir, 'chore: opt into ratchet migration mode');
    const rtToml = formatSpinaToml(validateAndExpandConfig(parseToml(fs.readFileSync(path.join(legDir, 'spina.toml'), 'utf8'))).config);
    assert.match(rtToml, /\[evidence\]/);
    assert.match(rtToml, /\[evidence_targets\.mig-probe\]/);
    const ratGate = JSON.parse(runCli(['gate', 'run', '--mode', 'release', '--dir', legDir, '--json']).stdout);
    assert.equal(ratGate.ok, true, JSON.stringify(ratGate.errors));
    assert.equal(ratGate.coverage.mode, 'ratchet');
    assert.equal(ratGate.coverage.strict_coverage, false);
    assert.equal(ratGate.coverage.capabilities[0].verification_level, 'declared');
    assert.ok(ratGate.coverage.gaps.length >= 2, 'ratchet mode must report implemented=false and skipped gaps');

    // Ledger includes a coverage-only commit (no spina.lock edit!)
    wf(legDir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: false,
      capabilities: [{
        id: 'mig.surface.a',
        description: 'coverage-only ledger commit',
        required: true,
        implemented: false,
        evidence_level: 'fixture',
        scopes: [{ platform: 'web', supported: true, targets: ['mig-probe'] }],
      }],
    }, null, 2) + '\n');
    commitAll(legDir, 'chore: coverage-only ledger test');
    const covOnlySha = git(legDir, ['rev-parse', 'HEAD']);
    assert.deepEqual(git(legDir, ['show', '--name-only', '--pretty=format:', covOnlySha]).split('\n').filter(Boolean), ['contracts/coverage.json']);
    const ledger = JSON.parse(runCli(['ledger', '--dir', legDir, '--json']).stdout);
    assert.equal(ledger.ok, true);
    assert.ok(ledger.events.some((e) => e.sha === covOnlySha && e.subject.includes('coverage-only ledger test')));

    // 4. [evidence] strict = true without contracts/coverage.json fails closed
    fs.rmSync(path.join(legDir, 'contracts/coverage.json'));
    wf(legDir, 'spina.toml', fs.readFileSync(path.join(legDir, 'spina.toml'), 'utf8').replace('strict = false', 'strict = true'));
    genAndCommit(legDir, 'test: strict without coverage.json');
    const missingCov = runCli(['check', '--mode', 'release', '--dir', legDir, '--json']);
    assert.equal(missingCov.status, 1);
    assert.match(JSON.parse(missingCov.stdout).errors.join('\n'), /coverage\.json.*is required/i);

    // 5. Conflicting strict flag between spina.toml and contracts/coverage.json fails closed
    wf(legDir, 'contracts/coverage.json', JSON.stringify({ schema_version: 1, strict: false, capabilities: [] }, null, 2) + '\n');
    genAndCommit(legDir, 'test: conflicting strict');
    const conflict = runCli(['check', '--mode', 'dev', '--dir', legDir, '--json']);
    assert.equal(conflict.status, 1);
    assert.match(JSON.parse(conflict.stdout).errors.join('\n'), /conflicting strict/i);

    // 6. Clean strict release succeeds with full metadata
    wf(legDir, 'spina.toml', fs.readFileSync(path.join(legDir, 'spina.toml'), 'utf8').replace(
      "command = \"node -e \\\"console.log(JSON.stringify({status:'skipped',reason:'migrating'}))\\\"\"\nplatform = \"web\"\nscope = \"fixture\"\nresult_mode = \"json\"",
      'command = "node -e \\"process.exit(0)\\""\nplatform = "web"\nscope = "native"',
    ));
    wf(legDir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [{
        id: 'mig.surface.a',
        required: true,
        implemented: true,
        evidence_level: 'native',
        scopes: [{ platform: 'web', supported: true, targets: ['mig-probe'] }],
      }],
    }, null, 2) + '\n');
    genAndCommit(legDir, 'feat: complete strict migration');
    const cleanRec = path.join(root, 'at5-strict.json');
    const strictGate = JSON.parse(runCli(['gate', 'run', '--mode', 'release', '--receipt', cleanRec, '--dir', legDir, '--json']).stdout);
    assert.equal(strictGate.ok, true, JSON.stringify(strictGate.errors));
    assert.equal(strictGate.verdict, 'PASS');
    assert.equal(strictGate.coverage.mode, 'strict');
    assert.equal(strictGate.coverage.strict_coverage, true);
    assert.equal(strictGate.coverage.counts.gaps, 0);

    // 7. v0.5.0 integration: editing contracts/coverage.json updates contract_sha256 without churning
    // domain hashes, maps to coverage/INV_EVIDENCE_COVERAGE in `spina impact`, and scopes `check --changed-only`.
    const cfgStrict = loadSpinaConfig(legDir).config;
    const beforeHash = hashContractsDir(legDir, cfgStrict);
    const baseHead = git(legDir, ['rev-parse', 'HEAD']);
    wf(legDir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [{
        id: 'mig.surface.a',
        description: 'v0.5.0 domain isolation check',
        required: true,
        implemented: true,
        evidence_level: 'native',
        scopes: [{ platform: 'web', supported: true, targets: ['mig-probe'] }],
      }],
    }, null, 2) + '\n');
    const afterHash = hashContractsDir(legDir, cfgStrict);
    assert.notEqual(afterHash.contractSha256, beforeHash.contractSha256, 'coverage.json must bind into contractSha256');
    assert.deepEqual(afterHash.domains, beforeHash.domains, 'coverage.json must not churn domain-scoped hashes');
    genAndCommit(legDir, 'chore: update coverage description');
    const impCov = JSON.parse(runCli(['impact', '--base', baseHead, '--dir', legDir, '--json']).stdout);
    assert.deepEqual(impCov.changed_domains, ['coverage', 'lock']);
    assert.ok(impCov.required_invariants.includes('INV_EVIDENCE_COVERAGE'));
    assert.ok(impCov.required_invariants.includes('INV_SPINA_CLEAN_GEN'));
    const scopedCov = JSON.parse(runCli(['check', '--mode', 'dev', '--changed-only', '--base', baseHead, '--dir', legDir, '--json']).stdout);
    assert.equal(scopedCov.invariants.INV_EVIDENCE_COVERAGE.verdict, 'UNPROVISIONED');
    const docBase = git(legDir, ['rev-parse', 'HEAD']);
    fs.appendFileSync(path.join(legDir, 'README.md'), '\ndoc-only change\n');
    commitAll(legDir, 'docs: unrelated readme change');
    const scopedDoc = JSON.parse(runCli(['check', '--mode', 'dev', '--changed-only', '--base', docBase, '--dir', legDir, '--json']).stdout);
    assert.equal(scopedDoc.invariants.INV_EVIDENCE_COVERAGE.skipped_reason, 'outside changed-only impact scope');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('R1 audit regressions: cross-target/renderer artifact drift, partial fixture, optional reuse, missing-artifact ratchet integrity, check --receipt, symlink guard, and blade ratchet', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'r1-audit-app', ['--archetype', 'daemon', '--platforms', 'web']);
    const baseToml = fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8');
    wf(dir, '.gitignore', 'dist/\n');
    wf(dir, 'dist/app.js', 'v1\n');
    wf(dir, 'probes/mutate-dist.mjs', "import fs from 'node:fs'; fs.writeFileSync('dist/app.js', 'mutated-by-later-step\\n');\n");
    commitAll(dir, 'chore: gitignore dist and add mutator');

    // 1. Target B mutating Target A's gitignored artifact fails closed (P0 #2)
    wf(dir, 'spina.toml', `${baseToml}
[evidence]
strict = true

[evidence_targets.a-probe]
command = "node -e \\"process.exit(0)\\""
platform = "web"
scope = "native"
artifacts = ["dist/app.js"]

[evidence_targets.b-mutator]
command = "node probes/mutate-dist.mjs"
platform = "web"
scope = "native"
`);
    wf(dir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [{
        id: 'app.artifact.safe',
        required: true,
        implemented: true,
        evidence_level: 'native',
        scopes: [{ platform: 'web', supported: true, targets: ['a-probe', 'b-mutator'] }],
      }],
    }, null, 2) + '\n');
    genAndCommit(dir, 'test: cross-target artifact mutation');
    const crossMut = runGate(dir, { mode: 'release' });
    assert.equal(crossMut.ok, false);
    assert.match(crossMut.errors.join('\n'), /mutated after target "a-probe" passed/i);

    // 2. Renderer mutating gitignored declared artifact after evidence passes fails closed (P0 #3)
    wf(dir, 'dist/app.js', 'v1\n');
    wf(dir, 'spina.toml', `${baseToml}
[evidence]
strict = true

[renderers.web]
test_cmd = "node probes/mutate-dist.mjs"

[evidence_targets.a-probe]
command = "node -e \\"process.exit(0)\\""
platform = "web"
scope = "native"
artifacts = ["dist/app.js"]
`);
    wf(dir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [{
        id: 'app.artifact.safe',
        required: true,
        implemented: true,
        evidence_level: 'native',
        scopes: [{ platform: 'web', supported: true, targets: ['a-probe'] }],
      }],
    }, null, 2) + '\n');
    genAndCommit(dir, 'test: renderer artifact mutation');
    const rendMut = runGate(dir, { mode: 'release' });
    assert.equal(rendMut.ok, false);
    assert.equal(rendMut.verdict, 'FAIL');
    assert.match(rendMut.errors.join('\n'), /mutated after target "a-probe" passed/i);

    // 3. Symlinked parent directory pointing into contracts/ refused (P1 #6)
    const linkDir = path.join(dir, 'contracts-link');
    fs.symlinkSync(path.join(dir, 'contracts'), linkDir);
    const symWrite = runCli(['gate', 'run', '--mode', 'dev', '--receipt', path.join(linkDir, 'escape.json'), '--dir', dir, '--json']);
    assert.equal(symWrite.status, 1);
    assert.match(JSON.parse(symWrite.stdout).errors.join('\n'), /inside contracts\//i);
    fs.rmSync(linkDir);

    // 4. Partial fixture success (1 pass + 1 fail) stays implemented, NOT fixture-verified (P1 #1)
    wf(dir, 'dist/app.js', 'v1\n');
    wf(dir, 'spina.toml', `${baseToml}
[evidence]
strict = true

[evidence_targets.fix-ok]
command = "node -e \\"process.exit(0)\\""
platform = "web"
scope = "fixture"

[evidence_targets.fix-fail]
command = "node -e \\"process.exit(1)\\""
platform = "web"
scope = "fixture"
`);
    wf(dir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [{
        id: 'app.fix.partial',
        required: true,
        implemented: true,
        evidence_level: 'fixture',
        scopes: [{ platform: 'web', supported: true, targets: ['fix-ok', 'fix-fail'] }],
      }],
    }, null, 2) + '\n');
    genAndCommit(dir, 'test: partial fixture');
    const partFix = runGate(dir, { mode: 'release' });
    assert.equal(partFix.ok, false);
    assert.equal(partFix.coverage.capabilities[0].verification_level, 'implemented');
    assert.equal(partFix.coverage.counts.fixture_verified, 0);

    // 5. Optional target failure remains PASS on both execute and receipt reuse (P1 #2)
    //    AND `spina check --receipt` preserves evidence_targets/coverage without clobbering input (P1 #4)
    wf(dir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [
        {
          id: 'app.req.ok',
          required: true,
          implemented: true,
          evidence_level: 'fixture',
          scopes: [{ platform: 'web', supported: true, targets: ['fix-ok'] }],
        },
        {
          id: 'app.opt.fail',
          required: false,
          implemented: true,
          evidence_level: 'fixture',
          scopes: [{ platform: 'web', supported: true, targets: ['fix-fail'] }],
        },
      ],
    }, null, 2) + '\n');
    genAndCommit(dir, 'test: optional failing target');
    const optRec = path.join(root, 'opt-rec.json');
    const optExec = runGate(dir, { mode: 'release', receiptPath: optRec });
    assert.equal(optExec.ok, true, JSON.stringify(optExec.errors));
    assert.equal(optExec.coverage.strict_coverage, true);
    const optReuse = runGate(dir, { mode: 'release', evidenceReceiptsPath: optRec });
    assert.equal(optReuse.ok, true, JSON.stringify(optReuse.errors));
    assert.equal(optReuse.coverage.strict_coverage, true);

    const checkRec = path.join(root, 'check-rec.json');
    const chkPreserve = runCli(['check', '--mode', 'release', '--evidence-receipts', optRec, '--receipt', checkRec, '--dir', dir, '--json']);
    assert.equal(chkPreserve.status, 0, chkPreserve.stdout + chkPreserve.stderr);
    const preserved = JSON.parse(fs.readFileSync(checkRec, 'utf8'));
    assert.equal(Array.isArray(preserved.evidence_targets), true);
    assert.equal(preserved.coverage.strict_coverage, true);
    const chkClobber = runCli(['check', '--mode', 'release', '--evidence-receipts', optRec, '--receipt', optRec, '--dir', dir, '--json']);
    assert.equal(chkClobber.status, 1);
    assert.match(JSON.parse(chkClobber.stdout).errors.join('\n'), /Refusing to overwrite --evidence-receipts/i);
    const rootLink = path.join(root, 'root-alias');
    fs.symlinkSync(root, rootLink);
    const chkAliasClobber = runCli(['check', '--mode', 'release', '--evidence-receipts', optRec, '--receipt', path.join(rootLink, 'opt-rec.json'), '--dir', dir, '--json']);
    assert.equal(chkAliasClobber.status, 1);
    assert.match(JSON.parse(chkAliasClobber.stdout).errors.join('\n'), /Refusing to overwrite --evidence-receipts/i);
    fs.rmSync(rootLink);
    // APFS case-alias / hard-link overwrite guard (dev, ino)
    const hardLinkRec = path.join(root, 'opt-rec-hardlink.json');
    fs.linkSync(optRec, hardLinkRec);
    const chkHardLinkClobber = runCli(['check', '--mode', 'release', '--evidence-receipts', optRec, '--receipt', hardLinkRec, '--dir', dir, '--json']);
    assert.equal(chkHardLinkClobber.status, 1);
    assert.match(JSON.parse(chkHardLinkClobber.stdout).errors.join('\n'), /Refusing to overwrite --evidence-receipts/i);
    fs.rmSync(hardLinkRec);
    const caseAliasRec = path.join(root, 'OPT-REC.json');
    try {
      const s1 = fs.statSync(optRec);
      const s2 = fs.statSync(caseAliasRec);
      if (s1.dev === s2.dev && s1.ino === s2.ino) {
        const chkCaseClobber = runCli(['check', '--mode', 'release', '--evidence-receipts', optRec, '--receipt', caseAliasRec, '--dir', dir, '--json']);
        assert.equal(chkCaseClobber.status, 1);
        assert.match(JSON.parse(chkCaseClobber.stdout).errors.join('\n'), /Refusing to overwrite --evidence-receipts/i);
      }
    } catch {}

    // 6. Ratchet mode: missing artifact + malformed imported receipt fails closed (P1 #3),
    //    AND Faber blade accepts legitimate ratchet PASS receipt with failing target (P1 #5)
    wf(dir, 'spina.toml', `${baseToml}
[evidence]
strict = false

[evidence_targets.rat-fail]
command = "node -e \\"process.exit(1)\\""
platform = "web"
scope = "fixture"
artifacts = ["dist/missing-now.js"]
`);
    wf(dir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: false,
      capabilities: [{
        id: 'app.rat.miss',
        required: true,
        implemented: true,
        evidence_level: 'fixture',
        scopes: [{ platform: 'web', supported: true, targets: ['rat-fail'] }],
      }],
    }, null, 2) + '\n');
    genAndCommit(dir, 'test: ratchet missing artifact and blade compat');
    const badImpPath = path.join(root, 'bad-rat-imp.json');
    fs.writeFileSync(badImpPath, JSON.stringify([{ target_id: 'rat-fail', status: 'pass', ok: true }]));
    const ratBadImp = runGate(dir, { mode: 'release', evidenceReceiptsPath: badImpPath });
    assert.equal(ratBadImp.ok, false);
    assert.match(ratBadImp.errors.join('\n'), /incomplete evidence receipt entry|receipt rejected/i);

    wf(dir, 'dist/missing-now.js', 'present\n');
    const ratPassPath = path.join(root, 'rat-pass-receipt.json');
    const ratPass = runGate(dir, { mode: 'release', receiptPath: ratPassPath });
    assert.equal(ratPass.ok, true, JSON.stringify(ratPass.errors));
    assert.equal(ratPass.receipt.evidence_targets[0].status, 'fail');
    const bladePath = path.resolve(__dirname, '../integrations/faber-blade/blade.mjs');
    const bladeProc = spawnSync(process.execPath, [bladePath], {
      input: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'inspect', params: { sourcePath: ratPassPath } }) + '\n',
      encoding: 'utf8',
      timeout: 15000,
    });
    assert.equal(bladeProc.status, 0, bladeProc.stderr);
    const bladeRes = JSON.parse(bladeProc.stdout.trim()).result;
    assert.equal(bladeRes.status, 'PASS', JSON.stringify(bladeRes.findings));

    // 7. R2 regression: stale correctly-digested ratchet failing receipt stays rejected even when artifact is absent
    const staleRatEntry = { ...ratPass.receipt.evidence_targets[0] };
    const { digest_sha256: _srD, ...staleRatBody } = staleRatEntry;
    const staleRatPath = path.join(root, 'stale-rat-old-commit.json');
    fs.writeFileSync(staleRatPath, JSON.stringify([sign({ ...staleRatBody, repo_sha: 'a'.repeat(40), tree_sha: 'b'.repeat(40) })]));
    fs.rmSync(path.join(dir, 'dist/missing-now.js'));
    const ratStaleMiss = runGate(dir, { mode: 'release', evidenceReceiptsPath: staleRatPath });
    assert.equal(ratStaleMiss.ok, false);
    assert.match(ratStaleMiss.errors.join('\n'), /stale or missing repo_sha/i);

    // 8. Missing-artifact ratchet replay with tool_probes preserves live targetEnv (no false tool mismatch)
    wf(dir, 'spina.toml', `${baseToml}
[evidence]
strict = false

[evidence_targets.rat-miss-probe]
command = "node -e \\"process.exit(1)\\""
platform = "web"
scope = "fixture"
artifacts = ["dist/still-missing.js"]
tool_probes = ["node"]
`);
    wf(dir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: false,
      capabilities: [{
        id: 'app.rat.miss.probe',
        required: true,
        implemented: true,
        evidence_level: 'fixture',
        scopes: [{ platform: 'web', supported: true, targets: ['rat-miss-probe'] }],
      }],
    }, null, 2) + '\n');
    genAndCommit(dir, 'test: missing-artifact ratchet replay with tool_probes');
    const missRecPath = path.join(root, 'rat-miss-probe.json');
    const missExec = runGate(dir, { mode: 'release', receiptPath: missRecPath });
    assert.equal(missExec.ok, true, JSON.stringify(missExec.errors));
    assert.ok(missExec.receipt.evidence_targets[0].target_env.tools.node, 'expected live node tool_probe version in recorded entry');
    const missReplay = runGate(dir, { mode: 'release', evidenceReceiptsPath: missRecPath });
    assert.equal(missReplay.ok, true, JSON.stringify(missReplay.errors));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('R2 ABI regressions: nonempty wrong-platform ABI cache and ABI cache created post-target fail closed', { skip: !hasLocalAbiToolchain() }, () => {
  const root = mkTmp();
  try {
    const plat = process.platform === 'darwin' ? 'macos' : 'linux';
    const dir = initGitApp(root, 'r2-abi-app', ['--archetype', 'inproc', '--platforms', `${plat},web`]);
    const baseToml = fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8');
    wf(dir, '.gitignore', 'generated/abi-verified.json\ngenerated/artifacts/\n');
    wf(dir, 'probes/create-empty-abi.mjs', [
      "import fs from 'node:fs';",
      "import path from 'node:path';",
      "fs.mkdirSync('generated', { recursive: true });",
      "fs.writeFileSync(path.join('generated', 'abi-verified.json'), JSON.stringify({ manifest_version: 2, abi_version: 1, platforms: {} }));",
      '',
    ].join('\n'));
    wf(dir, 'spina.toml', `${baseToml}
[evidence]
strict = true

[evidence_targets.a-probe]
command = "node -e \\"process.exit(0)\\""
platform = "${plat}"
scope = "native"
require_abi = false

[evidence_targets.b-abi-writer]
command = "node probes/create-empty-abi.mjs"
platform = "${plat}"
scope = "native"
require_abi = false
`);
    wf(dir, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [{
        id: 'app.r2.abi',
        required: true,
        implemented: true,
        evidence_level: 'native',
        scopes: [{ platform: plat, supported: true, targets: ['a-probe', 'b-abi-writer'] }],
      }],
    }, null, 2) + '\n');
    genAndCommit(dir, 'test: post-target invalid abi cache creation');

    // Target B creates an invalid/empty gitignored ABI cache after Target A passed with abi_digest=null.
    const postAbiFail = runGate(dir, { mode: 'release' });
    assert.equal(postAbiFail.ok, false);
    assert.match(postAbiFail.errors.join('\n'), /ABI cache invalidated after target "a-probe" passed/i);

    // Non-empty valid web-only ABI cache (when web target exists) must fail closed for host platform even with require_abi=false.
    fs.rmSync(path.join(dir, 'generated/abi-verified.json'), { force: true });
    const webBuild = runCli(['abi', 'build', '--platforms', 'web', '--dir', dir, '--json']);
    let webBuilt = false;
    if (webBuild.status === 0) {
      try { webBuilt = Boolean(JSON.parse(webBuild.stdout).built?.includes('web')); } catch {}
    }
    if (webBuilt) {
      wf(dir, 'spina.toml', `${baseToml}
[evidence]
strict = true

[evidence_targets.a-probe]
command = "node -e \\"process.exit(0)\\""
platform = "${plat}"
scope = "native"
require_abi = false
`);
      wf(dir, 'contracts/coverage.json', JSON.stringify({
        schema_version: 1,
        strict: true,
        capabilities: [{
          id: 'app.r2.abi',
          required: true,
          implemented: true,
          evidence_level: 'native',
          scopes: [{ platform: plat, supported: true, targets: ['a-probe'] }],
        }],
      }, null, 2) + '\n');
      genAndCommit(dir, 'test: web-only abi cache for non-web target');
      const wrongPlatAbi = runGate(dir, { mode: 'release' });
      assert.equal(wrongPlatAbi.ok, false);
      assert.match(wrongPlatAbi.errors.join('\n'), /incomplete ABI cache.*missing verified ABI artifact/i);
      // require_abi=true with strict=false must still hard-fail on an existing wrong-platform ABI cache.
      wf(dir, 'spina.toml', `${baseToml}
[evidence]
strict = false

[evidence_targets.a-probe]
command = "node -e \\"process.exit(0)\\""
platform = "${plat}"
scope = "native"
require_abi = true
`);
      wf(dir, 'contracts/coverage.json', JSON.stringify({
        schema_version: 1,
        strict: false,
        capabilities: [{
          id: 'app.r2.abi',
          required: true,
          implemented: true,
          evidence_level: 'native',
          require_abi: true,
          scopes: [{ platform: plat, supported: true, targets: ['a-probe'] }],
        }],
      }, null, 2) + '\n');
      genAndCommit(dir, 'test: web-only abi cache with strict=false require_abi=true');
      const ratWrongAbi = runGate(dir, { mode: 'release' });
      assert.equal(ratWrongAbi.ok, false);
      assert.equal(ratWrongAbi.receipt.evidence_targets[0].status, 'fail');
      assert.match(ratWrongAbi.errors.join('\n'), /incomplete ABI cache.*missing verified ABI artifact/i);
    } else {
      // Fallback if wasm32 target is unavailable on host: clear partial manifest, build host-only, target web.
      fs.rmSync(path.join(dir, 'generated/abi-verified.json'), { force: true });
      const hostBuild = runCli(['abi', 'build', '--platforms', plat, '--dir', dir, '--json']);
      assert.equal(hostBuild.status, 0, hostBuild.stdout + hostBuild.stderr);
      wf(dir, 'spina.toml', `${baseToml}
[evidence]
strict = true

[evidence_targets.web-probe]
command = "node -e \\"process.exit(0)\\""
platform = "web"
scope = "native"
require_abi = false
`);
      wf(dir, 'contracts/coverage.json', JSON.stringify({
        schema_version: 1,
        strict: true,
        capabilities: [{
          id: 'app.r2.abi',
          required: true,
          implemented: true,
          evidence_level: 'native',
          scopes: [{ platform: 'web', supported: true, targets: ['web-probe'] }],
        }],
      }, null, 2) + '\n');
      genAndCommit(dir, 'test: host-only abi cache for web target');
      const wrongPlatAbi = runGate(dir, { mode: 'release' });
      assert.equal(wrongPlatAbi.ok, false);
      assert.match(wrongPlatAbi.errors.join('\n'), /incomplete ABI cache.*missing verified ABI artifact/i);
      // require_abi=true with strict=false must still hard-fail on an existing wrong-platform ABI cache.
      wf(dir, 'spina.toml', `${baseToml}
[evidence]
strict = false

[evidence_targets.web-probe]
command = "node -e \\"process.exit(0)\\""
platform = "web"
scope = "native"
require_abi = true
`);
      wf(dir, 'contracts/coverage.json', JSON.stringify({
        schema_version: 1,
        strict: false,
        capabilities: [{
          id: 'app.r2.abi',
          required: true,
          implemented: true,
          evidence_level: 'native',
          require_abi: true,
          scopes: [{ platform: 'web', supported: true, targets: ['web-probe'] }],
        }],
      }, null, 2) + '\n');
      genAndCommit(dir, 'test: host-only abi cache with strict=false require_abi=true');
      const ratWrongAbi = runGate(dir, { mode: 'release' });
      assert.equal(ratWrongAbi.ok, false);
      assert.equal(ratWrongAbi.receipt.evidence_targets[0].status, 'fail');
      assert.match(ratWrongAbi.errors.join('\n'), /incomplete ABI cache.*missing verified ABI artifact/i);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
