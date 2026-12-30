import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { CABI_BYTES_ABI_VERSION, CABI_BYTES_SYMBOLS, LOCK_SCHEMA_VERSION, SPINA_VERSION } from '../src/constants.mjs';
import { hashAbiSurface, hashContractsDir, hashCoreSources, isAbiSurfaceIgnored, sha256File, sha256String } from '../src/hash.mjs';
import { runGen } from '../src/gen.mjs';
import { runCheck } from '../src/check.mjs';
import { runDiff, runDoctor, runUpgrade } from '../src/ops.mjs';
import { verifyAbi } from '../src/abi.mjs';
import { runImpact } from '../src/impact.mjs';
import { runGateDiff } from '../src/contract-guard.mjs';
import { isLockPatchCompatible, isPatchBannerEquivalent, isSamePatchLineage } from '../src/lifecycle.mjs';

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

    // Legacy v1 manifest stays readable using v0.4.1 all-non-.md contract_sha256 (incl. brand.json / surfaces.json)
    const allNonMdFiles = ['contracts/brand.json', 'contracts/i18n/en.json', 'contracts/i18n/zh-Hans.json', 'contracts/proofs/shot.png', 'contracts/schema_v1.json', 'contracts/surfaces.json', 'contracts/tokens.json'].sort();
    const legacyHashStr = allNonMdFiles.map((r) => `${r}\0${sha256File(path.join(dir, r))}\n`).join('');
    const legacyAllNonMdSha = sha256String(legacyHashStr);
    const manifestV1 = {
      abi_version: CABI_BYTES_ABI_VERSION,
      contract_sha256: legacyAllNonMdSha,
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

    // Restore lib.rs, verify nested core/src/generated/mod.rs IS hashed (fail-closed!)
    const libPath = path.join(dir, 'core/src/lib.rs');
    fs.writeFileSync(libPath, fs.readFileSync(libPath, 'utf8').replace('\npub fn changed() {}\n', ''));
    assert.equal(verifyAbi(dir).ok, true);
    wf(dir, 'core/src/generated/mod.rs', 'pub fn kernel_ext() -> i32 { 42 }\n');
    const vNestedGen = verifyAbi(dir);
    assert.equal(vNestedGen.ok, false);
    assert.match(vNestedGen.errors.join('\n'), /abi_surface_sha256 mismatch/);
    fs.rmSync(path.join(dir, 'core/src/generated'), { recursive: true, force: true });
    assert.equal(verifyAbi(dir).ok, true);

    // Changing contracts/schema_v1.json MUST invalidate schema_sha256
    const schemaPath = path.join(dir, 'contracts/schema_v1.json');
    const origSchema = fs.readFileSync(schemaPath, 'utf8');
    const nextSchema = JSON.parse(origSchema);
    nextSchema.settings.abiExtra = { owner: 'core', type: 'bool', default: false };
    wf(dir, 'contracts/schema_v1.json', JSON.stringify(nextSchema, null, 2) + '\n');
    const vSch = verifyAbi(dir);
    assert.equal(vSch.ok, false);
    assert.match(vSch.errors.join('\n'), /schema_sha256 mismatch/);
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

    // 2. Release mode forbids --changed-only; missing --base fails usage (exit 2); --receipt refused with --changed-only
    assert.equal(runCli(['check', '--mode', 'release', '--changed-only', '--base', base, '--dir', dir]).status, 2);
    assert.equal(runCli(['check', '--mode', 'dev', '--changed-only', '--dir', dir]).status, 2);
    assert.equal(runCli(['check', '--mode', 'dev', '--changed-only', '--base', base, '--receipt', path.join(root, 'r.json'), '--dir', dir]).status, 2);
    assert.equal(runCheck(dir, { mode: 'release', changedOnly: true, base }).ok, false);

    // 3. Uncommitted working-tree edit is caught by actual check --changed-only (daemon raw-url guard)
    const dmDir = initGitApp(root, 'impact-daemon', ['--archetype', 'daemon', '--platforms', 'macos,web']);
    const dmBase = git(dmDir, ['rev-parse', 'HEAD']);
    wf(dmDir, 'web/src/app.ts', 'export const url = "http://127.0.0.1:9999/raw";\n');
    const dmChk = runCheck(dmDir, { mode: 'dev', changedOnly: true, base: dmBase });
    assert.equal(dmChk.ok, false);
    assert.match(dmChk.errors.join('\n'), /raw-url/i);
    assert.deepEqual(dmChk.impact.affected_platforms, ['web']);

    // 3b. Isolate each repaired selector independently so no unrelated file masks a regression
    fs.rmSync(path.join(dmDir, 'web/src/app.ts'));
    wf(dmDir, 'clients/ios/Bad.swift', '// packaging/macos-tcc/libx.dylib\n');
    const iosImp = runImpact(dmDir, { base: dmBase, head: 'HEAD', includeWorkingTree: true });
    assert.ok(iosImp.required_invariants.includes('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP'));
    fs.rmSync(path.join(dmDir, 'clients'), { recursive: true, force: true });

    wf(dmDir, 'linux/src/AppStore.rs', 'let a = 1;\n');
    const rsImp = runImpact(dmDir, { base: dmBase, head: 'HEAD', includeWorkingTree: true });
    assert.ok(rsImp.required_invariants.includes('INV_ONE_OWNER_RATCHET'));
    fs.rmSync(path.join(dmDir, 'linux'), { recursive: true, force: true });

    wf(dmDir, 'web/generated/stray.ts', '// stray\n');
    const strayImp = runImpact(dmDir, { base: dmBase, head: 'HEAD', includeWorkingTree: true });
    assert.ok(strayImp.required_invariants.includes('INV_SPINA_CLEAN_GEN'));
    fs.rmSync(path.join(dmDir, 'web/generated/stray.ts'));

    // Repo-wide store ceiling (build/HugeStore.swift) and prebuilt_artifacts deletion
    wf(dmDir, 'build/HugeStore.swift', 'let x = 1;\n');
    const buildStoreImp = runImpact(dmDir, { base: dmBase, head: 'HEAD', includeWorkingTree: true });
    assert.ok(buildStoreImp.required_invariants.includes('INV_ONE_OWNER_RATCHET'));
    fs.rmSync(path.join(dmDir, 'build'), { recursive: true, force: true });

    const dmLockPath = path.join(dmDir, 'spina.lock');
    const origDmLock = fs.readFileSync(dmLockPath, 'utf8');
    const pbLock = JSON.parse(origDmLock);
    pbLock.prebuilt_artifacts = { 'prebuilt/kernel.zip': '0'.repeat(64) };
    wf(dmDir, 'spina.lock', JSON.stringify(pbLock, null, 2) + '\n');
    git(dmDir, ['add', 'spina.lock']);
    git(dmDir, ['commit', '-q', '--no-verify', '-m', 'pin prebuilt']);
    const pbBase = git(dmDir, ['rev-parse', 'HEAD']);
    wf(dmDir, 'prebuilt/kernel.zip', 'tampered\n');
    const pbImp = runImpact(dmDir, { base: pbBase, head: 'HEAD', includeWorkingTree: true });
    assert.ok(pbImp.required_invariants.includes('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP'));
    fs.rmSync(path.join(dmDir, 'prebuilt'), { recursive: true, force: true });
    wf(dmDir, 'spina.lock', origDmLock);
    git(dmDir, ['add', 'spina.lock']);
    git(dmDir, ['commit', '-q', '--no-verify', '-m', 'restore lock']);

    // .mjs adaptive source edit triggers INV_ADAPTIVE_NO_DEVICE_HARDCODE
    const adpDir = initGitApp(root, 'impact-adp', ['--archetype', 'daemon', '--platforms', 'web', '--adaptive']);
    const adpBase = git(adpDir, ['rev-parse', 'HEAD']);
    wf(adpDir, 'web/src/core.mjs', 'export const ua = navigator.userAgent;\n');
    const adpImp = runImpact(adpDir, { base: adpBase, head: 'HEAD', includeWorkingTree: true });
    assert.ok(adpImp.required_invariants.includes('INV_ADAPTIVE_NO_DEVICE_HARDCODE'));

    // Committed impact with literal HEAD must ignore uncommitted spina.toml changes
    wf(adpDir, 'web/src/committed.ts', 'export const ok = 1;\n');
    git(adpDir, ['add', 'web/src/committed.ts']);
    git(adpDir, ['commit', '-q', '--no-verify', '-m', 'committed web edit']);
    const adpPrevToml = fs.readFileSync(path.join(adpDir, 'spina.toml'), 'utf8');
    fs.writeFileSync(path.join(adpDir, 'spina.toml'), adpPrevToml + '\n[paths]\nweb = "apps/web"\n');
    const impLiteralHead = runImpact(adpDir, { base: adpBase, head: 'HEAD' });
    assert.deepEqual(impLiteralHead.affected_platforms, ['web']);
    fs.writeFileSync(path.join(adpDir, 'spina.toml'), adpPrevToml);

    // 4. ABI_OUTPUT_CHANGED when only abi-verified.json changes MUST run real ABI cells (never 0-cell PASS!)
    const head1 = git(dir, ['rev-parse', 'HEAD']);
    wf(dir, 'generated/abi-verified.json', '{"abi_version":1}\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-q', '--no-verify', '-m', 'abi output']);
    const impAbiOut = runImpact(dir, { base: head1, head: 'HEAD' });
    assert.equal(impAbiOut.abi_classification, 'ABI_OUTPUT_CHANGED');
    assert.deepEqual(impAbiOut.affected_platforms, ['macos', 'web']);
    const chkAbiOut = runCheck(dir, { mode: 'dev', changedOnly: true, base: head1, toolchains: { macos: true, web: true } });
    assert.ok(chkAbiOut.cell_matrix.cells.some((c) => c.axis === 'cabi_x_platform' && c.status === 'UNPROVISIONED'));
    assert.equal(chkAbiOut.invariants.INV_NO_SILENT_SKIP.verdict, 'UNPROVISIONED');

    // 4b. Deleting a file referenced by contracts/variances.json MUST trigger INV_VARIANCE_HONESTY
    wf(dmDir, 'apple/Sources/Sidebar.swift', 'struct Sidebar {}\n');
    wf(dmDir, 'contracts/variances.json', JSON.stringify({
      schema_version: 1,
      variances: [{ id: 'v-sidebar-01', platform: 'macos', files: ['apple/Sources/Sidebar.swift'], contract_key: 'tokens.space.md', reason: 'Sidebar width variance.', permanent: true }],
    }) + '\n');
    assert.equal(runGen(dmDir).ok, true);
    git(dmDir, ['add', '-A']);
    git(dmDir, ['commit', '-q', '--no-verify', '-m', 'add variance']);
    const varBase = git(dmDir, ['rev-parse', 'HEAD']);
    fs.rmSync(path.join(dmDir, 'apple/Sources/Sidebar.swift'));
    const varChk = runCheck(dmDir, { mode: 'dev', changedOnly: true, base: varBase });
    assert.equal(varChk.ok, false);
    assert.equal(varChk.invariants.INV_VARIANCE_HONESTY.ok, false);

    // 4c. contracts/surfaces.json inside [contracts].include schedules INV_SPINA_CLEAN_GEN
    const incToml = path.join(dmDir, 'spina.toml');
    fs.writeFileSync(incToml, fs.readFileSync(incToml, 'utf8').replace('schema = "json-lossless"', 'schema = "json-lossless"\ninclude = ["contracts/surfaces.json"]'));
    wf(dmDir, 'contracts/surfaces.json', '{"commands":[]}\n');
    assert.equal(runGen(dmDir).ok, true);
    git(dmDir, ['add', '-A']);
    git(dmDir, ['commit', '-q', '--no-verify', '-m', 'include surfaces']);
    const surfBase = git(dmDir, ['rev-parse', 'HEAD']);
    wf(dmDir, 'contracts/surfaces.json', '{"commands":["spina.ping"]}\n');
    const surfImp = runImpact(dmDir, { base: surfBase, head: 'HEAD', includeWorkingTree: true });
    assert.ok(surfImp.required_invariants.includes('INV_SPINA_CLEAN_GEN'));

    // 4d. Historical --head reads spina.toml from requested commit, not checkout
    const histDir = initGitApp(root, 'hist-impact', ['--archetype', 'daemon', '--platforms', 'web']);
    const hBase = git(histDir, ['rev-parse', 'HEAD']);
    const hToml = path.join(histDir, 'spina.toml');
    fs.writeFileSync(hToml, fs.readFileSync(hToml, 'utf8') + '\n[paths]\nweb = "apps/web"\n');
    fs.mkdirSync(path.join(histDir, 'apps'), { recursive: true });
    fs.renameSync(path.join(histDir, 'web'), path.join(histDir, 'apps/web'));
    assert.equal(runGen(histDir).ok, true);
    wf(histDir, 'apps/web/src/main.ts', 'export const x = 1;\n');
    git(histDir, ['add', '-A']);
    git(histDir, ['commit', '-q', '--no-verify', '-m', 'move web']);
    const hMoved = git(histDir, ['rev-parse', 'HEAD']);
    wf(histDir, 'apps/web/src/main.ts', 'export const x = 2;\n');
    git(histDir, ['add', '-A']);
    git(histDir, ['commit', '-q', '--no-verify', '-m', 'edit apps/web']);
    const hEdit = git(histDir, ['rev-parse', 'HEAD']);
    git(histDir, ['checkout', '-q', hBase]);
    const hImp = runImpact(histDir, { base: hMoved, head: hEdit });
    assert.deepEqual(hImp.affected_platforms, ['web']);
    assert.ok(hImp.managed_generated_paths.includes('apps/web/generated/spina-tokens.generated.css'));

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
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'generated/ffi-coverage.json'), 'utf8')).platforms.includes('linux'), false);
    const noneDomains = hashContractsDir(dir, { adaptive: { enabled: true, contract: 'contracts/adaptive.json' } }).domains;
    wf(dir, 'generated/abi-verified.json', JSON.stringify({ manifest_version: 2, abi_version: CABI_BYTES_ABI_VERSION, abi_sha256: noneDomains.abi_sha256, schema_sha256: noneDomains.schema_sha256, abi_surface_sha256: hashAbiSurface(dir), platforms: {} }) + '\n');
    assert.equal(verifyAbi(dir).unprovisioned.some((u) => u.platform === 'linux'), false);
    fs.rmSync(path.join(dir, 'generated/abi-verified.json'));
    assert.equal(runGen(dir, { check: true }).ok, true);

    // Invalid targets.linux fails validation
    fs.writeFileSync(tomlPath, `${baseToml}\n[targets]\nlinux = "python"\n`);
    assert.equal(runGen(dir).ok, false);
    fs.writeFileSync(tomlPath, `${baseToml.replace('platforms = ["linux"]', 'platforms = ["web"]')}\n[targets]\nlinux = "ts"\n`);
    assert.equal(runGen(dir).ok, false);

    // targets.linux = "ts" emits linux TS bridge stub and evaluates Linux C-ABI cells honestly (not gtk4-rs N/A)
    const tsDir = initGitApp(root, 'linux-ts-abi', ['--platforms', 'linux,web']);
    fs.appendFileSync(path.join(tsDir, 'spina.toml'), '\n[targets]\nlinux = "ts"\n');
    assert.equal(runGen(tsDir).ok, true);
    assert.ok(fs.existsSync(path.join(tsDir, 'linux/generated/spina-kernel-bridge.generated.ts')));
    const tsChk = runCheck(tsDir, { mode: 'dev', toolchains: { linux: true, web: true } });
    assert.ok(tsChk.cell_matrix.cells.some((c) => c.axis === 'cabi_x_platform' && c.col === 'linux' && c.status === 'UNPROVISIONED'));
    // Removing linux cleanly strips targets.linux instead of failing config validation
    const rmRes = runCli(['platform', 'remove', 'linux', '--dir', tsDir, '--json']);
    assert.equal(rmRes.status, 0, rmRes.stdout + rmRes.stderr);
    assert.doesNotMatch(fs.readFileSync(path.join(tsDir, 'spina.toml'), 'utf8'), /\[targets\]/);

    // Real toolchain detection (no injected toolchains): Linux-only daemon with targets.linux = "ts" passes with node even without cargo/gtk4
    const tsDaemon = initGitApp(root, 'linux-ts-daemon', ['--archetype', 'daemon', '--platforms', 'linux']);
    fs.appendFileSync(path.join(tsDaemon, 'spina.toml'), '\n[targets]\nlinux = "ts"\n');
    assert.equal(runGen(tsDaemon).ok, true);
    const tsDaemonChk = runCheck(tsDaemon, { mode: 'dev' });
    assert.equal(tsDaemonChk.cell_matrix.cells.some((c) => c.axis === 'platform_x_verifier' && c.row === 'linux' && c.status === 'UNPROVISIONED'), false);

    // targets.linux = "go" migrates cleanly from rust -> go (removes stale spina_defaults.rs), emits spina_defaults.go + spina_kernel_bridge.go, compiles cleanly in pure Go, and evaluates Linux C-ABI cells honestly
    const goDir = initGitApp(root, 'linux-go-abi', ['--platforms', 'linux,web']);
    const schemaPath = path.join(goDir, 'contracts/schema_v1.json');
    const schemaDoc = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
    schemaDoc.settings.nullable_note = { type: 'string', nullable: true, owner: 'shell', default: null };
    fs.writeFileSync(schemaPath, JSON.stringify(schemaDoc, null, 2) + '\n');
    assert.equal(runGen(goDir).ok, true);
    assert.ok(fs.existsSync(path.join(goDir, 'linux/generated/spina_defaults.rs')));
    fs.appendFileSync(path.join(goDir, 'spina.toml'), '\n[targets]\nlinux = "go"\n');
    const gGo = runGen(goDir);
    assert.equal(gGo.ok, true, JSON.stringify(gGo.errors));
    assert.equal(fs.existsSync(path.join(goDir, 'linux/generated/spina_defaults.rs')), false);
    const goDefsPath = path.join(goDir, 'linux/generated/spina_defaults.go');
    const goBridgePath = path.join(goDir, 'linux/generated/spina_kernel_bridge.go');
    assert.ok(fs.existsSync(goDefsPath));
    assert.ok(fs.existsSync(goBridgePath));
    const goDefsText = fs.readFileSync(goDefsPath, 'utf8');
    const goBridgeText = fs.readFileSync(goBridgePath, 'utf8');
    assert.match(goDefsText, /^package generated$/m);
    assert.match(goDefsText, /var DefaultNullableNote \*string = nil/);
    assert.match(goBridgeText, /^package generated$/m);
    assert.doesNotMatch(goBridgeText, /import\s+"C"/);
    for (const sym of CABI_BYTES_SYMBOLS) assert.ok(goBridgeText.includes(`"${sym}"`), `missing ${sym} in spina_kernel_bridge.go`);
    const goManifest = JSON.parse(fs.readFileSync(path.join(goDir, 'generated/manifest.json'), 'utf8'));
    assert.equal(goManifest.outputs.find((o) => o.path === 'linux/generated/spina_defaults.go')?.domain, 'schema');
    assert.equal(goManifest.outputs.find((o) => o.path === 'linux/generated/spina_kernel_bridge.go')?.domain, 'abi');
    assert.equal(JSON.parse(fs.readFileSync(path.join(goDir, 'generated/ffi-coverage.json'), 'utf8')).platforms.includes('linux'), true);
    assert.equal(runGen(goDir, { check: true }).ok, true);

    // Verify generated Go package compiles with `go build` / `go vet` when Go is installed
    try {
      execFileSync('which', ['go'], { stdio: 'ignore' });
      wf(goDir, 'linux/go.mod', 'module example.com/linuxgoabi\n\ngo 1.22\n');
      execFileSync('go', ['build', './generated'], { cwd: path.join(goDir, 'linux'), stdio: 'pipe' });
      execFileSync('go', ['vet', './generated'], { cwd: path.join(goDir, 'linux'), stdio: 'pipe' });
    } catch (err) {
      if (err?.status !== undefined && err.cmd && String(err.cmd).includes('go ')) throw err;
    }

    // cell-matrix evaluates Linux C-ABI cells honestly as UNPROVISIONED (DECLARED) until compiled manifest is present, and FAIL if stub is deleted
    const goChk = runCheck(goDir, { mode: 'dev', toolchains: { linux: true, web: true } });
    const goLinuxCabiCells = goChk.cell_matrix.cells.filter((c) => c.axis === 'cabi_x_platform' && c.col === 'linux');
    assert.equal(goLinuxCabiCells.length, CABI_BYTES_SYMBOLS.length);
    assert.ok(goLinuxCabiCells.every((c) => c.status === 'UNPROVISIONED' && c.declaration_status === 'DECLARED'));

    fs.rmSync(goBridgePath);
    const goMissingChk = runCheck(goDir, { mode: 'dev', toolchains: { linux: true, web: true } });
    assert.ok(goMissingChk.cell_matrix.cells.some((c) => c.axis === 'cabi_x_platform' && c.col === 'linux' && c.status === 'FAIL' && c.declaration_status === 'MISSING'));

    // Real toolchain detection for Go Linux daemon
    const goDaemon = initGitApp(root, 'linux-go-daemon', ['--archetype', 'daemon', '--platforms', 'linux']);
    fs.appendFileSync(path.join(goDaemon, 'spina.toml'), '\n[targets]\nlinux = "go"\n');
    assert.equal(runGen(goDaemon).ok, true);
    const goDaemonChk = runCheck(goDaemon, { mode: 'dev' });
    assert.equal(goDaemonChk.cell_matrix.cells.some((c) => c.axis === 'platform_x_verifier' && c.row === 'linux' && c.status === 'UNPROVISIONED'), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('patch-stable lock_schema_version skips lockfile rewrites only for same stable major.minor patch lineage', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'lock-app', ['--platforms', 'macos,web']);
    const lockPath = path.join(dir, 'spina.lock');
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    assert.equal(lock.lock_schema_version, LOCK_SCHEMA_VERSION);
    assert.equal(lock.spina_version, SPINA_VERSION);

    const isPrerelease = SPINA_VERSION.includes('-');
    const patchVer = isPrerelease ? '0.6.99' : `${SPINA_VERSION.split('.').slice(0, 2).join('.')}.99`;
    const patchGen = { ...lock.generated };
    for (const rel of Object.keys(patchGen)) {
      const abs = path.join(dir, rel);
      const orig = fs.readFileSync(abs, 'utf8');
      const patched = orig.replace(/@generated by (?:spina \S+|spina-gen\/\d+) /, `@generated by spina ${patchVer} `);
      if (patched !== orig) {
        fs.writeFileSync(abs, patched);
        patchGen[rel] = sha256File(abs);
      }
    }
    const patchLock = { ...lock, spina_version: patchVer, generated: patchGen };
    const patchLockText = JSON.stringify(patchLock, null, 2) + '\n';
    fs.writeFileSync(lockPath, patchLockText);

    if (isPrerelease) {
      // Prerelease CLI (e.g. 0.6.0-alpha.1) MUST NOT treat stable 0.6.99 as patch-compatible.
      assert.equal(isSamePatchLineage(SPINA_VERSION, patchVer), false);
      assert.equal(runGen(dir, { check: true }).ok, false);
      assert.equal(runUpgrade(dir, { check: true }).ok, false);
      // Verify stable patch-lineage helpers still accept 0.6.0 <-> 0.6.99 banner-only differences.
      const cssRel = 'web/generated/spina-tokens.generated.css';
      const cssAbs = path.join(dir, cssRel);
      const diskCss = fs.readFileSync(cssAbs, 'utf8');
      const peerCss = diskCss.replace(`@generated by spina ${patchVer} `, '@generated by spina 0.6.0 ');
      assert.equal(isSamePatchLineage('0.6.0', patchVer), true);
      assert.equal(isPatchBannerEquivalent(cssRel, diskCss, peerCss, patchVer, '0.6.0'), true);
      assert.equal(isPatchBannerEquivalent(cssRel, `${diskCss}/* drift */\n`, peerCss, patchVer, '0.6.0'), false);
      const peerLock = {
        ...patchLock,
        spina_version: '0.6.0',
        generated: { ...patchGen, [cssRel]: sha256String(peerCss) },
      };
      assert.equal(isLockPatchCompatible(patchLock, peerLock, (rel, lockedSha, dv, bv) => {
        if (rel !== cssRel) return false;
        return sha256String(diskCss) === lockedSha && isPatchBannerEquivalent(rel, diskCss, peerCss, dv, bv);
      }), true);
      return;
    }

    assert.equal(runGen(dir, { check: true }).ok, true);
    const diffRes = runDiff(dir);
    assert.equal(diffRes.lock_status, 'CLEAN');
    assert.equal(diffRes.lock_update_needed, false);
    assert.equal(diffRes.summary.BANNER_ONLY, 0);
    assert.equal(runUpgrade(dir, { check: true }).ok, true);

    // spina gen must NOT rewrite spina.lock or generated files when only patch version differs
    const genRes = runGen(dir);
    assert.equal(genRes.ok, true);
    assert.equal(genRes.written.length, 0);
    assert.equal(fs.readFileSync(lockPath, 'utf8'), patchLockText);

    // Semantic body edit MUST still fail closed even within same patch lineage
    const cssAbs = path.join(dir, 'web/generated/spina-tokens.generated.css');
    const origCss = fs.readFileSync(cssAbs, 'utf8');
    fs.writeFileSync(cssAbs, origCss + '/* drift */\n');
    assert.equal(runGen(dir, { check: true }).ok, false);
    fs.writeFileSync(cssAbs, origCss);

    // Minor version mismatch fails patch lineage check on patched banners too
    fs.writeFileSync(lockPath, JSON.stringify({ ...patchLock, spina_version: '0.4.99' }, null, 2) + '\n');
    assert.equal(runGen(dir, { check: true }).ok, false);
    assert.equal(runUpgrade(dir, { check: true }).ok, false);

    // Minor version mismatch fails even when generated output hashes are IDENTICAL to current CLI
    for (const rel of Object.keys(lock.generated)) {
      const abs = path.join(dir, rel);
      fs.writeFileSync(abs, fs.readFileSync(abs, 'utf8').replace(/@generated by (?:spina \S+|spina-gen\/\d+) /, `@generated by spina-gen/1 `));
    }
    fs.writeFileSync(lockPath, JSON.stringify({ ...lock, spina_version: '0.4.99' }, null, 2) + '\n');
    assert.equal(runGen(dir, { check: true }).ok, false);
    assert.equal(runDiff(dir).lock_status, 'UPDATE');
    assert.equal(runUpgrade(dir, { check: true }).ok, false);

    // Incompatible lock_schema_version fails cleanly
    fs.writeFileSync(lockPath, JSON.stringify({ ...patchLock, lock_schema_version: 1 }, null, 2) + '\n');
    assert.equal(runGen(dir, { check: true }).ok, false);
    assert.equal(runDiff(dir).lock_status, 'UPDATE');
    assert.equal(runUpgrade(dir, { check: true }).ok, false);

    // Explicit incompatible spina.toml spina_version pin mismatch still fails upgrade --check
    fs.writeFileSync(lockPath, patchLockText);
    const tomlPath = path.join(dir, 'spina.toml');
    fs.writeFileSync(tomlPath, fs.readFileSync(tomlPath, 'utf8').replace('schema_version = 1', 'schema_version = 1\nspina_version = "0.4.99"'));
    assert.equal(runUpgrade(dir, { check: true }).ok, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('isAbiSurfaceIgnored excludes only proved #[cfg(test)] ABI-safe src test modules (#3456)', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'abi-test-hygiene', ['--platforms', 'web']);
    const cfg = { adaptive: { enabled: false, contract: 'contracts/adaptive.json' } };

    // (a) Valid #[cfg(test)] modules are excluded (editing them leaves abi_surface_sha256 unchanged).
    wf(dir, 'core/src/rooms/mod.rs', 'pub fn room_ok() {}\n\n#[cfg(test)]\nmod tests;\n');
    wf(dir, 'core/src/rooms/tests.rs', '#[test]\nfn t1() { let _q = \'\\\'\'; }\n');
    wf(dir, 'core/src/session/task.rs', 'pub fn task_ok() {}\n\n#[cfg(test)]\n#[path = "task_tests.rs"]\nmod tests;\n');
    wf(dir, 'core/src/session/task_tests.rs', '#[test]\nfn t2() {}\n\n#[cfg(test)]\nmod helpers { pub fn mk() -> i32 { 1 } }\n');
    wf(dir, 'core/src/wire.rs', 'pub fn wire_ok() {}\n\n#[cfg(test)]\nmod wire_test;\n');
    wf(dir, 'core/src/wire/wire_test.rs', '#[test]\nfn t3() {}\n');
    wf(dir, 'core/src/lib.rs', 'pub mod rooms;\npub mod session { pub mod task; }\npub mod wire;\n');

    const baseSha = hashAbiSurface(dir, cfg);
    wf(dir, 'core/src/rooms/tests.rs', '#[test]\nfn t1() { let _q = \'\\\'\'; assert_eq!(1 + 1, 2); }\n');
    wf(dir, 'core/src/session/task_tests.rs', '#[test]\nfn t2() { assert_eq!(helpers::mk(), 1); }\n');
    wf(dir, 'core/src/wire/wire_test.rs', '#[test]\nfn t3() { assert!(true); }\n');
    assert.equal(hashAbiSurface(dir, cfg), baseSha);

    // Without repoRoot, isAbiSurfaceIgnored fails closed.
    assert.equal(isAbiSurfaceIgnored('core/src/rooms/tests.rs', cfg), false);
    assert.equal(isAbiSurfaceIgnored('core/src/rooms/tests.rs', cfg, dir), true);
    assert.equal(isAbiSurfaceIgnored('core/src/session/task_tests.rs', cfg, dir), true);
    assert.equal(isAbiSurfaceIgnored('core/src/wire/wire_test.rs', cfg, dir), true);

    // (b) Unsafe test-file contents MUST stay included (hash changes!).
    const unsafeBodies = [
      ['pub fn outside cfg(test)', '#[test]\nfn t1() {}\npub fn leaked() {}\n'],
      ['pub mod + pub fn outside cfg(test)', 'mod helper { pub fn leaked() {} }\n'],
      ['#[no_mangle]', '#[no_mangle]\nfn leaked() {}\n'],
      ['#[unsafe(no_mangle)]', '#[unsafe(no_mangle)]\nfn leaked() {}\n'],
      ['#[cfg_attr(all(), no_mangle)]', '#[cfg_attr(all(), no_mangle)]\nfn leaked() {}\n'],
      ['extern "C"', 'extern "C" fn leaked() {}\n'],
      ['#[cfg(not(test))]', '#[cfg(not(test))]\nfn leaked() {}\n'],
      ['#[cfg_attr(not(test), ...)]', '#[cfg_attr(not(test), allow(dead_code))]\nfn leaked() {}\n'],
    ];
    for (const [label, body] of unsafeBodies) {
      wf(dir, 'core/src/rooms/tests.rs', body);
      assert.equal(isAbiSurfaceIgnored('core/src/rooms/tests.rs', cfg, dir), false, label);
      assert.notEqual(hashAbiSurface(dir, cfg), baseSha, label);
    }
    // Restore safe body.
    wf(dir, 'core/src/rooms/tests.rs', '#[test]\nfn t1() {}\n');
    assert.equal(hashAbiSurface(dir, cfg), baseSha);

    // Missing / weakened #[cfg(test)], pub mod, commented #[cfg(test)], dual ref, or include! stays included.
    const unsafeModDecls = [
      ['missing #[cfg(test)]', 'pub fn room_ok() {}\nmod tests;\n'],
      ['commented #[cfg(test)]', 'pub fn room_ok() {}\n// #[cfg(test)]\nmod tests;\n'],
      ['cfg(any(test, ...))', 'pub fn room_ok() {}\n#[cfg(any(test, feature = "x"))]\nmod tests;\n'],
      ['pub mod tests', 'pub fn room_ok() {}\n#[cfg(test)]\npub mod tests;\n'],
      ['cfg(test) on unrelated fn', 'pub fn room_ok() {}\n#[cfg(test)]\nfn helper() {}\nmod tests;\n'],
      ['include!("tests.rs")', 'pub fn room_ok() {}\n#[cfg(test)]\nmod tests;\ninclude!("tests.rs");\n'],
    ];
    for (const [label, decl] of unsafeModDecls) {
      wf(dir, 'core/src/rooms/mod.rs', decl);
      assert.equal(isAbiSurfaceIgnored('core/src/rooms/tests.rs', cfg, dir), false, label);
    }
    wf(dir, 'core/src/rooms/mod.rs', 'pub fn room_ok() {}\n\n#[cfg(test)]\nmod tests;\n');
    assert.equal(hashAbiSurface(dir, cfg), baseSha);

    // Dual declaration from another file in src/ without #[cfg(test)] fails closed.
    wf(dir, 'core/src/lib.rs', 'pub mod rooms;\npub mod session { pub mod task; }\npub mod wire;\n#[path = "rooms/tests.rs"]\nmod dup;\n');
    assert.equal(isAbiSurfaceIgnored('core/src/rooms/tests.rs', cfg, dir), false);
    wf(dir, 'core/src/lib.rs', 'pub mod rooms;\npub mod session { pub mod task; }\npub mod wire;\n');
    assert.equal(hashAbiSurface(dir, cfg), baseSha);

    // Unreferenced file stays included (hash changes when edited).
    wf(dir, 'core/src/orphan_tests.rs', '// v1\n');
    const orphanSha1 = hashAbiSurface(dir, cfg);
    assert.notEqual(orphanSha1, baseSha);
    assert.equal(isAbiSurfaceIgnored('core/src/orphan_tests.rs', cfg, dir), false);
    wf(dir, 'core/src/orphan_tests.rs', '// v2\n');
    assert.notEqual(hashAbiSurface(dir, cfg), orphanSha1);

    // src/**/generated/** is NEVER ignored, even if named tests.rs under #[cfg(test)].
    wf(dir, 'core/src/generated/mod.rs', '#[cfg(test)]\nmod tests;\n');
    wf(dir, 'core/src/generated/tests.rs', '#[test]\nfn g() {}\n');
    assert.equal(isAbiSurfaceIgnored('core/src/generated/tests.rs', cfg, dir), false);
    assert.equal(isAbiSurfaceIgnored('core/src/generated/mod.rs', cfg, dir), false);

    // Version parity check between constants.mjs and package.json.
    assert.equal(SPINA_VERSION, JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
