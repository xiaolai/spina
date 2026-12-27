import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { CABI_BYTES_ABI_VERSION, CABI_BYTES_SYMBOLS, LOCK_SCHEMA_VERSION, SPINA_VERSION } from '../src/constants.mjs';
import { hashAbiSurface, hashContractsDir, hashCoreSources, sha256File } from '../src/hash.mjs';
import { runGen } from '../src/gen.mjs';
import { runCheck } from '../src/check.mjs';
import { runDiff, runDoctor, runUpgrade } from '../src/ops.mjs';
import { verifyAbi } from '../src/abi.mjs';
import { runImpact } from '../src/impact.mjs';
import { runGateDiff } from '../src/contract-guard.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = path.join(REPO_ROOT, 'bin', 'spina.mjs');

function mkTmp(prefix = 'spina-v050-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function wf(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function cleanGitEnv(extra = {}) {
  const env = { ...process.env, ...extra };
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR']) {
    delete env[k];
  }
  return env;
}

function runCli(args, { cwd = REPO_ROOT, env = {} } = {}) {
  try {
    const stdout = execFileSync('node', [BIN, ...args], {
      cwd,
      encoding: 'utf8',
      env: cleanGitEnv(env),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return { status: err.status ?? 1, stdout: err.stdout ?? '', stderr: err.stderr ?? '' };
  }
}

function git(dir, args) {
  return execFileSync('git', ['-C', dir, ...args], {
    env: cleanGitEnv(),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function initGitApp(root, name, extraArgs = []) {
  const dir = path.join(root, name);
  const res = runCli(['init', name, '--dir', dir, ...extraArgs]);
  assert.equal(res.status, 0, res.stderr || res.stdout);
  git(dir, ['init', '-q']);
  git(dir, ['config', 'user.email', 'test@spina.local']);
  git(dir, ['config', 'user.name', 'Spina Test']);
  git(dir, ['add', '-A']);
  git(dir, ['commit', '-q', '--no-verify', '-m', 'init']);
  return dir;
}

function writeWasmAbiArtifact(dir, rel = 'generated/artifacts/web.wasm') {
  const uleb = (n) => {
    const out = [];
    do {
      let b = n & 0x7f;
      n >>>= 7;
      if (n !== 0) b |= 0x80;
      out.push(b);
    } while (n !== 0);
    return out;
  };
  const sec = (id, body) => [id, ...uleb(body.length), ...body];
  const types = [
    [0x60, 0x00, 0x01, 0x7f],
    [0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f],
    [0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f],
    [0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f],
    [0x60, 0x01, 0x7f, 0x00],
  ];
  const fnTypeIdx = [0, 1, 1, 2, 3, 4, 4];
  const bodies = fnTypeIdx.map((ti) => (ti === 4 ? [0x02, 0x00, 0x0b] : [0x04, 0x00, 0x41, 0x00, 0x0b]));
  const exports = CABI_BYTES_SYMBOLS.flatMap((s, i) => {
    const bytes = [...Buffer.from(s, 'utf8')];
    return [...uleb(bytes.length), ...bytes, 0x00, ...uleb(i)];
  });
  const wasm = Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [...uleb(types.length), ...types.flat()]),
    ...sec(3, [...uleb(fnTypeIdx.length), ...fnTypeIdx]),
    ...sec(7, [...uleb(CABI_BYTES_SYMBOLS.length), ...exports]),
    ...sec(10, [...uleb(bodies.length), ...bodies.flat()]),
  ]);
  wf(dir, rel, wasm);
  return { target: 'wasm32-unknown-unknown', artifact_path: rel, artifact_sha256: sha256File(path.join(dir, rel)), symbols: [...CABI_BYTES_SYMBOLS] };
}

test('domain-scoped contracts/ ignores proof PNGs/ledgers/unowned files; [contracts].include opts files back in', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'proof-app', ['--platforms', 'macos,web']);
    const before = hashContractsDir(dir);
    const lockBefore = fs.readFileSync(path.join(dir, 'spina.lock'), 'utf8');

    // Add binary PNG proof screenshot, ledger JSON, and unrelated JSON under contracts/
    wf(dir, 'contracts/proofs/screen.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]));
    wf(dir, 'contracts/proofs/ledger.json', '{"pass":true}\n');
    wf(dir, 'contracts/custom_other.json', '{"unrelated":1}\n');

    const after = hashContractsDir(dir);
    assert.equal(after.contractSha256, before.contractSha256);
    assert.deepEqual(after.domains, before.domains);
    assert.equal(after.files['contracts/proofs/screen.png'], undefined);
    assert.equal(after.files['contracts/custom_other.json'], undefined);

    // gen --check stays clean and lockfile stays byte-identical
    assert.equal(runGen(dir, { check: true }).ok, true);
    assert.equal(fs.readFileSync(path.join(dir, 'spina.lock'), 'utf8'), lockBefore);

    // Explicit [contracts].include pulls contracts/custom_other.json into contract_sha256 without touching domains
    wf(dir, 'contracts/extra.json', '{"optIn":1}\n');
    const tomlPath = path.join(dir, 'spina.toml');
    fs.writeFileSync(tomlPath, fs.readFileSync(tomlPath, 'utf8').replace('schema = "json-lossless"', 'schema = "json-lossless"\ninclude = ["contracts/extra.json"]'));
    const gInc1 = runGen(dir);
    assert.equal(gInc1.ok, true, JSON.stringify(gInc1.errors));
    assert.notEqual(gInc1.lock.contract_sha256, before.contractSha256);
    assert.deepEqual(gInc1.lock.domains, before.domains);

    wf(dir, 'contracts/extra.json', '{"optIn":2}\n');
    const gInc2 = runGen(dir);
    assert.equal(gInc2.ok, true);
    assert.notEqual(gInc2.lock.contract_sha256, gInc1.lock.contract_sha256);
    assert.deepEqual(gInc2.lock.domains, before.domains);

    // Reject traversal/unscoped [contracts].include paths
    fs.writeFileSync(tomlPath, fs.readFileSync(tomlPath, 'utf8').replace('include = ["contracts/extra.json"]', 'include = ["../escape.json"]'));
    assert.equal(runGen(dir).ok, false);
    fs.writeFileSync(tomlPath, fs.readFileSync(tomlPath, 'utf8').replace('include = ["../escape.json"]', 'include = ["outside/file.json"]'));
    assert.equal(runGen(dir).ok, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('ABI manifest v2 binds to abi_sha256 + schema_sha256 + abi_surface_sha256 (ignores proofs, tokens, i18n, core/tests, *.md)', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'abi-v2-app', ['--platforms', 'web']);
    const webRec = writeWasmAbiArtifact(dir);
    const cfg = { adaptive: { enabled: false, contract: 'contracts/adaptive.json' } };
    const { domains } = hashContractsDir(dir, cfg);
    const abiSurfaceSha = hashAbiSurface(dir, cfg);
    const manifestV2 = {
      manifest_version: 2,
      abi_version: CABI_BYTES_ABI_VERSION,
      abi_sha256: domains.abi_sha256,
      schema_sha256: domains.schema_sha256,
      abi_surface_sha256: abiSurfaceSha,
      platforms: { web: webRec },
    };
    wf(dir, 'generated/abi-verified.json', JSON.stringify(manifestV2, null, 2) + '\n');

    assert.equal(verifyAbi(dir).ok, true);
    assert.equal(verifyAbi(dir).manifest_version, 2);

    // Non-ABI edits must NOT trigger fake ABI staleness
    wf(dir, 'contracts/proofs/shot.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x01]));
    wf(dir, 'contracts/README.md', '# notes\n');
    wf(dir, 'core/tests/integration_test.rs', '#[test] fn smoke() {}\n');
    wf(dir, 'core/README.md', '# core readme\n');
    wf(dir, 'core/generated/helper.rs', '// gen\n');
    const tokPath = path.join(dir, 'contracts/tokens.json');
    const tok = JSON.parse(fs.readFileSync(tokPath, 'utf8'));
    tok.space.md = { $type: 'dimension', $value: '20px' };
    wf(dir, 'contracts/tokens.json', JSON.stringify(tok, null, 2) + '\n');
    const enI18n = JSON.parse(fs.readFileSync(path.join(dir, 'contracts/i18n/en.json'), 'utf8'));
    const zhI18n = JSON.parse(fs.readFileSync(path.join(dir, 'contracts/i18n/zh-Hans.json'), 'utf8'));
    wf(dir, 'contracts/i18n/en.json', JSON.stringify({ ...enI18n, extraKey: 'Hello' }, null, 2) + '\n');
    wf(dir, 'contracts/i18n/zh-Hans.json', JSON.stringify({ ...zhI18n, extraKey: '你好' }, null, 2) + '\n');
    assert.equal(runGen(dir).ok, true);

    const vAfterNoise = verifyAbi(dir);
    assert.equal(vAfterNoise.ok, true, JSON.stringify(vAfterNoise.errors));
    assert.equal(runDoctor(dir).abi.status, 'PASS');

    // Legacy v1 manifest stays readable when matching contract_sha256 + core_sha256
    const manifestV1 = {
      abi_version: CABI_BYTES_ABI_VERSION,
      contract_sha256: hashContractsDir(dir, cfg).contractSha256,
      core_sha256: hashCoreSources(dir, cfg),
      platforms: { web: webRec },
    };
    wf(dir, 'generated/abi-verified.json', JSON.stringify(manifestV1, null, 2) + '\n');
    assert.equal(verifyAbi(dir).ok, true);
    assert.equal(verifyAbi(dir).manifest_version, 1);

    // Restore v2 and prove real ABI changes DO fail closed
    const domains2 = hashContractsDir(dir, cfg).domains;
    wf(dir, 'generated/abi-verified.json', JSON.stringify({ ...manifestV2, abi_sha256: domains2.abi_sha256, schema_sha256: domains2.schema_sha256, abi_surface_sha256: hashAbiSurface(dir, cfg) }, null, 2) + '\n');
    assert.equal(verifyAbi(dir).ok, true);

    wf(dir, 'contracts/abi.json', '{"version":2}\n');
    const vAbi = verifyAbi(dir);
    assert.equal(vAbi.ok, false);
    assert.match(vAbi.errors.join('\n'), /abi_sha256 mismatch/);

    fs.rmSync(path.join(dir, 'contracts/abi.json'));
    assert.equal(verifyAbi(dir).ok, true);

    fs.appendFileSync(path.join(dir, 'core/src/lib.rs'), '\npub fn changed() {}\n');
    const vSrc = verifyAbi(dir);
    assert.equal(vSrc.ok, false);
    assert.match(vSrc.errors.join('\n'), /abi_surface_sha256 mismatch/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('spina impact --json and spina check --changed-only scope checks accurately and fail closed in release mode', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'impact-app', ['--platforms', 'macos,web']);
    const base = git(dir, ['rev-parse', 'HEAD']);

    // 1. Only proof PNG + README + core/tests changed -> empty domains/platforms/invariants, ABI_UNCHANGED
    wf(dir, 'contracts/proofs/ui.png', Buffer.from([1, 2, 3, 4]));
    wf(dir, 'contracts/README.md', '# doc\n');
    wf(dir, 'core/tests/unit.rs', '#[test] fn ok() {}\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-q', '--no-verify', '-m', 'docs and proofs']);

    const impCli = runCli(['impact', '--base', base, '--dir', dir, '--json']);
    assert.equal(impCli.status, 0, impCli.stderr);
    const imp = JSON.parse(impCli.stdout);
    assert.equal(imp.abi_classification, 'ABI_UNCHANGED');
    assert.deepEqual(imp.changed_domains, []);
    assert.deepEqual(imp.required_invariants, []);
    assert.deepEqual(imp.affected_platforms, []);
    assert.ok(imp.managed_generated_paths.includes('generated/manifest.json'));

    const chkScoped = runCli(['check', '--mode', 'dev', '--changed-only', '--base', base, '--dir', dir, '--json']);
    assert.equal(chkScoped.status, 0, chkScoped.stdout + chkScoped.stderr);
    const chkJson = JSON.parse(chkScoped.stdout);
    assert.equal(chkJson.changed_only, true);
    assert.equal(chkJson.cell_matrix.counts.total, 0);

    // 2. Release mode forbids --changed-only; missing --base fails usage (exit 2)
    assert.equal(runCli(['check', '--mode', 'release', '--changed-only', '--base', base, '--dir', dir]).status, 2);
    assert.equal(runCli(['check', '--mode', 'dev', '--changed-only', '--dir', dir]).status, 2);
    assert.equal(runCheck(dir, { mode: 'release', changedOnly: true, base }).ok, false);

    // 3. Uncommitted working-tree edit is caught by check --changed-only
    wf(dir, 'web/src/app.ts', 'export const url = "http://127.0.0.1:9999/raw";\n');
    const impCleanHead = runImpact(dir, { base, head: 'HEAD' });
    assert.equal(impCleanHead.affected_platforms.length, 0);
    const impDirty = runImpact(dir, { base, head: 'HEAD', includeWorkingTree: true });
    assert.deepEqual(impDirty.affected_platforms, ['web']);
    fs.rmSync(path.join(dir, 'web/src/app.ts'));

    // 4. ABI_OUTPUT_CHANGED when only abi-verified.json changes
    const head1 = git(dir, ['rev-parse', 'HEAD']);
    wf(dir, 'generated/abi-verified.json', '{"abi_version":1}\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-q', '--no-verify', '-m', 'abi output']);
    assert.equal(runImpact(dir, { base: head1, head: 'HEAD' }).abi_classification, 'ABI_OUTPUT_CHANGED');

    // 5. ABI_SOURCE_CHANGED when core/src/lib.rs changes
    const head2 = git(dir, ['rev-parse', 'HEAD']);
    fs.appendFileSync(path.join(dir, 'core/src/lib.rs'), '\npub fn x() {}\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-q', '--no-verify', '-m', 'core src']);
    assert.equal(runImpact(dir, { base: head2, head: 'HEAD' }).abi_classification, 'ABI_SOURCE_CHANGED');

    // 6. ABI_CONTRACT_CHANGED when contracts/abi.json changes
    const head3 = git(dir, ['rev-parse', 'HEAD']);
    wf(dir, 'contracts/abi.json', '{"version":1}\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-q', '--no-verify', '-m', 'abi contract']);
    assert.equal(runImpact(dir, { base: head3, head: 'HEAD' }).abi_classification, 'ABI_CONTRACT_CHANGED');

    // 7. gate diff ignores unowned contracts/proofs/ledger.json as a semantic contract exemption
    const gdDir = initGitApp(root, 'gd-unowned', ['--archetype', 'daemon', '--platforms', 'web']);
    fs.appendFileSync(path.join(gdDir, 'spina.toml'), '\n[ui_surfaces]\nweb = ["web/src/**/*.ts"]\n');
    wf(gdDir, 'web/src/view.ts', 'export const v = 1;\n');
    git(gdDir, ['add', '-A']);
    git(gdDir, ['commit', '-q', '--no-verify', '-m', 'setup']);
    const gdBase = git(gdDir, ['rev-parse', 'HEAD']);
    wf(gdDir, 'web/src/view.ts', 'export const v = 2;\n');
    wf(gdDir, 'contracts/proofs/ledger.json', '{"fake":"bypass"}\n');
    assert.equal(runGen(gdDir).ok, true);
    git(gdDir, ['add', '-A']);
    git(gdDir, ['commit', '-q', '--no-verify', '-m', 'try unowned ledger bypass']);
    const gdRes = runGateDiff(gdDir, { base: gdBase, head: 'HEAD', mode: 'dev' });
    assert.equal(gdRes.ok, false);
    assert.equal(gdRes.semantic_contract_changed, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('[targets].linux = rust|ts|none controls Linux code emission and updates generated/manifest.json cleanly', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'linux-app', ['--platforms', 'linux', '--adaptive']);
    const readManifest = () => JSON.parse(fs.readFileSync(path.join(dir, 'generated/manifest.json'), 'utf8'));
    const lock0 = JSON.parse(fs.readFileSync(path.join(dir, 'spina.lock'), 'utf8'));
    const m0 = readManifest();

    // Default is rust
    assert.ok(fs.existsSync(path.join(dir, 'linux/generated/spina_defaults.rs')));
    assert.ok(fs.existsSync(path.join(dir, 'linux/generated/spina_adaptive.rs')));
    assert.equal(m0.schema_version, 1);
    assert.deepEqual(m0.outputs.map((o) => o.path), Object.keys(lock0.generated));
    assert.equal(m0.outputs.find((o) => o.path === 'generated/manifest.json')?.domain, 'manifest');
    assert.equal(m0.outputs.find((o) => o.path === 'linux/generated/spina_defaults.rs')?.domain, 'schema');

    // Switch to ts -> removes .rs, emits .ts
    const tomlPath = path.join(dir, 'spina.toml');
    const baseToml = fs.readFileSync(tomlPath, 'utf8');
    fs.writeFileSync(tomlPath, `${baseToml}\n[targets]\nlinux = "ts"\n`);
    const gTs = runGen(dir);
    assert.equal(gTs.ok, true, JSON.stringify(gTs.errors));
    assert.equal(fs.existsSync(path.join(dir, 'linux/generated/spina_defaults.rs')), false);
    assert.equal(fs.existsSync(path.join(dir, 'linux/generated/spina_adaptive.rs')), false);
    assert.ok(fs.existsSync(path.join(dir, 'linux/generated/spina-defaults.generated.ts')));
    assert.ok(fs.existsSync(path.join(dir, 'linux/generated/spina-adaptive.generated.ts')));
    assert.equal(runGen(dir, { check: true }).ok, true);
    assert.equal(readManifest().outputs.some((o) => o.path === 'linux/generated/spina-defaults.generated.ts'), true);

    // Switch to none -> emits neither .rs nor .ts, keeps CSS & PO
    fs.writeFileSync(tomlPath, `${baseToml}\n[targets]\nlinux = "none"\n`);
    const gNone = runGen(dir);
    assert.equal(gNone.ok, true, JSON.stringify(gNone.errors));
    assert.equal(fs.existsSync(path.join(dir, 'linux/generated/spina-defaults.generated.ts')), false);
    assert.equal(fs.existsSync(path.join(dir, 'linux/generated/spina-adaptive.generated.ts')), false);
    assert.equal(fs.existsSync(path.join(dir, 'linux/generated/spina_defaults.rs')), false);
    assert.ok(fs.existsSync(path.join(dir, 'linux/generated/spina-tokens.generated.css')));
    assert.ok(fs.existsSync(path.join(dir, 'linux/generated/po/en.po')));
    assert.equal(runGen(dir, { check: true }).ok, true);

    // Invalid targets.linux fails validation
    fs.writeFileSync(tomlPath, `${baseToml}\n[targets]\nlinux = "python"\n`);
    assert.equal(runGen(dir).ok, false);
    fs.writeFileSync(tomlPath, `${baseToml.replace('platforms = ["linux"]', 'platforms = ["web"]')}\n[targets]\nlinux = "ts"\n`);
    assert.equal(runGen(dir).ok, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('patch-stable lock_schema_version skips lockfile rewrites when outputs are byte-identical', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'lock-app', ['--platforms', 'macos,web']);
    const lockPath = path.join(dir, 'spina.lock');
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    assert.equal(lock.lock_schema_version, LOCK_SCHEMA_VERSION);
    assert.equal(lock.spina_version, SPINA_VERSION);

    // Simulate lock written by a sibling patch release with identical lock_schema_version and outputs
    const patchLock = { ...lock, spina_version: '0.4.99' };
    const patchLockText = JSON.stringify(patchLock, null, 2) + '\n';
    fs.writeFileSync(lockPath, patchLockText);

    assert.equal(runGen(dir, { check: true }).ok, true);
    const diffRes = runDiff(dir);
    assert.equal(diffRes.lock_status, 'CLEAN');
    assert.equal(diffRes.lock_update_needed, false);
    assert.equal(runUpgrade(dir, { check: true }).ok, true);

    // spina gen must NOT rewrite spina.lock when only patch version differs
    const genRes = runGen(dir);
    assert.equal(genRes.ok, true);
    assert.equal(genRes.written.length, 0);
    assert.equal(fs.readFileSync(lockPath, 'utf8'), patchLockText);

    // Incompatible lock_schema_version fails cleanly
    fs.writeFileSync(lockPath, JSON.stringify({ ...patchLock, lock_schema_version: 1 }, null, 2) + '\n');
    assert.equal(runGen(dir, { check: true }).ok, false);
    assert.equal(runDiff(dir).lock_status, 'UPDATE');
    assert.equal(runUpgrade(dir, { check: true }).ok, false);

    // Explicit spina.toml spina_version pin mismatch still fails upgrade --check
    fs.writeFileSync(lockPath, patchLockText);
    const tomlPath = path.join(dir, 'spina.toml');
    fs.writeFileSync(tomlPath, fs.readFileSync(tomlPath, 'utf8').replace('schema_version = 1', 'schema_version = 1\nspina_version = "0.4.99"'));
    assert.equal(runUpgrade(dir, { check: true }).ok, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
