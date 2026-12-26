import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { parseToml } from '../src/toml.mjs';
import { validateAndExpandConfig } from '../src/config.mjs';
import { formatSpinaToml, hashContractsDir, sha256String } from '../src/hash.mjs';
import { checkConsumption, checkVariances, runGateDiff } from '../src/contract-guard.mjs';
import { runGen } from '../src/gen.mjs';
import { runCheck } from '../src/check.mjs';
import { runDiff, runUpgrade } from '../src/ops.mjs';
import { runGate } from '../src/gate.mjs';
import { canonicalJsonDigest, cleanGitEnv } from '../src/lifecycle.mjs';
import { SPINA_VERSION } from '../src/constants.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(HERE, '..', 'bin', 'spina.mjs');

function mkTmp(prefix = 'spina-cg-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runCli(args, { cwd = process.cwd(), env = {} } = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd,
    env: { ...process.env, ...env },
    encoding: 'utf8',
    timeout: 30000,
  });
}

function git(repo, args) {
  return execFileSync('git', ['-C', repo, ...args], {
    env: cleanGitEnv({
      GIT_AUTHOR_NAME: 'Test User',
      GIT_AUTHOR_EMAIL: 'test@example.com',
      GIT_COMMITTER_NAME: 'Test User',
      GIT_COMMITTER_EMAIL: 'test@example.com',
    }),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function initGitApp(root, name, extraArgs = []) {
  const dir = path.join(root, name);
  const res = runCli(['init', name, '--dir', dir, '--adaptive', ...extraArgs]);
  assert.equal(res.status, 0, res.stderr + res.stdout);
  git(dir, ['init', '-b', 'main']);
  git(dir, ['add', '-A']);
  git(dir, ['commit', '-m', 'chore: initial spina scaffold']);
  return dir;
}

function wf(dir, rel, content) {
  const abs = path.join(dir, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

test('spina.toml dotted [renderers.<platform>] and [ui_surfaces] parse, validate, reject hazards, and round-trip', () => {
  const validToml = `
schema_version = 1
app_name = "cg-demo"
archetype = "daemon"
platforms = ["macos", "ios", "web"]

[core]
transport = "loopback-http"
macos_unified_tcc = true
timeline_diff = "none"

[contracts]
tokens = "dtcg"
i18n = "json"
schema = "json-lossless"

[guards]
leak_patterns_ref = "$LEGION13_ROOT/scripts/secret_patterns.json"

[ui_surfaces]
macos = ["apple/Sources/**/*.swift"]
web = ["web/src/**/*.ts", "web/src/**/*.css"]

[renderers.macos]
consumption_check = "enforce"
test_cmd = "echo ok"

[renderers.web]
consumption_check = "unprovisioned"
`;
  const parsed = parseToml(validToml);
  const res = validateAndExpandConfig(parsed);
  assert.equal(res.ok, true, JSON.stringify(res.errors));
  assert.deepEqual(res.config.ui_surfaces.macos, ['apple/Sources/**/*.swift']);
  assert.equal(res.config.renderers.macos.consumption_check, 'enforce');
  assert.equal(res.config.renderers.macos.test_cmd, 'echo ok');
  assert.equal(res.config.renderers.web.consumption_check, 'unprovisioned');

  const rtText = formatSpinaToml(res.config);
  const rt = validateAndExpandConfig(parseToml(rtText));
  assert.equal(rt.ok, true, JSON.stringify(rt.errors));
  assert.deepEqual(rt.config, res.config);

  // Parser rejections: 3-segment header, unknown dotted parent, duplicate dotted header, scalar collision, __proto__
  assert.throws(() => parseToml('[a.b.c]\nx = 1\n'), /Invalid TOML section header/);
  assert.throws(() => parseToml('[other.macos]\nx = 1\n'), /Invalid TOML section header/);
  assert.throws(() => parseToml('[renderers.macos]\nconsumption_check = "warn"\n[renderers.macos]\nconsumption_check = "enforce"\n'), /Duplicate or colliding/);
  assert.throws(() => parseToml('renderers = "x"\n[renderers.macos]\nconsumption_check = "warn"\n'), /Duplicate or colliding/);
  assert.throws(() => parseToml('[renderers.__proto__]\nx = 1\n'), /Invalid TOML section header/);

  // Config rejections: bad policy, empty test_cmd, disabled platform, unsafe glob
  const badCfg = validateAndExpandConfig(parseToml(`
schema_version = 1
app_name = "cg-bad"
archetype = "daemon"
platforms = ["web"]
[ui_surfaces]
macos = ["apple/**/*.swift"]
web = ["../escape/**/*.ts"]
[renderers.web]
consumption_check = "maybe"
test_cmd = "   "
`));
  assert.equal(badCfg.ok, false);
  const joined = badCfg.errors.join('\n');
  assert.match(joined, /ui_surfaces\.macos.*not enabled/i);
  assert.match(joined, /Invalid glob.*web/i);
  assert.match(joined, /Invalid renderers\.web\.consumption_check/i);
  assert.match(joined, /renderers\.web\.test_cmd/i);
});

test('INV_VARIANCE_HONESTY validates permanent/temp entries and fails closed on every hazard', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'var-app', ['--platforms', 'macos,android,web']);
    const cfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8'))).config;
    wf(dir, 'apple/Sources/Sidebar.swift', 'struct Sidebar {}\n');
    wf(dir, 'android/app/FoldHost.kt', 'class FoldHost {}\n');
    wf(dir, 'macos/Legacy.swift', 'struct Legacy {}\n');

    // Absent variances.json -> NOT_APPLICABLE
    const absent = checkVariances(dir, cfg, { today: '2026-12-26' });
    assert.equal(absent.ok, true);
    assert.equal(absent.verdict, 'NOT_APPLICABLE');

    // Valid permanent + valid temp + brownfield macos/ root
    wf(dir, 'contracts/variances.json', JSON.stringify({
      schema_version: 1,
      variances: [
        {
          id: 'apple-sidebar-glass-001',
          platform: 'macos',
          files: ['apple/Sources/Sidebar.swift', 'macos/Legacy.swift'],
          contract_key: 'tokens.color.surface',
          reason: 'Native macOS Liquid Glass sidebar material override.',
          permanent: true,
        },
        {
          id: 'android-fold-temp-002',
          platform: 'android',
          files: ['android/app/FoldHost.kt'],
          contract_key: 'adaptive.tiers.medium_fold',
          reason: 'Temporary workaround pending Compose adaptive update.',
          permanent: false,
          review_by: '2027-03-31',
        },
      ],
    }, null, 2));
    const good = checkVariances(dir, cfg, { today: '2026-12-26' });
    assert.equal(good.ok, true, JSON.stringify(good.errors));
    assert.equal(good.verdict, 'PASS');
    assert.equal(good.covered_files.length, 3);

    const expectFail = (doc, pattern, label) => {
      wf(dir, 'contracts/variances.json', JSON.stringify(doc, null, 2));
      const r = checkVariances(dir, cfg, { today: '2026-12-26' });
      assert.equal(r.ok, false, `${label} should fail`);
      assert.match(r.errors.join('\n'), pattern, `${label}: ${r.errors.join('; ')}`);
    };

    const basePerm = {
      id: 'apple-sidebar-glass-001',
      platform: 'macos',
      files: ['apple/Sources/Sidebar.swift'],
      contract_key: 'tokens.color.surface',
      reason: 'Native macOS Liquid Glass sidebar material override.',
      permanent: true,
    };

    // Duplicate ID
    expectFail({ schema_version: 1, variances: [basePerm, { ...basePerm }] }, /duplicate variance id/i, 'dup id');
    // Unknown key
    expectFail({ schema_version: 1, variances: [{ ...basePerm, extra: 1 }] }, /unknown key/i, 'unknown key');
    // Wildcard * and **
    expectFail({ schema_version: 1, variances: [{ ...basePerm, files: ['apple/Sources/*.swift'] }] }, /ERR_PATH_UNSCOPED/, 'wildcard *');
    expectFail({ schema_version: 1, variances: [{ ...basePerm, files: ['apple/**/*.swift'] }] }, /ERR_PATH_UNSCOPED/, 'wildcard **');
    // Directory path
    expectFail({ schema_version: 1, variances: [{ ...basePerm, files: ['apple/Sources'] }] }, /ERR_FILE_MISSING/, 'directory path');
    // Traversal ../
    expectFail({ schema_version: 1, variances: [{ ...basePerm, files: ['apple/../apple/Sources/Sidebar.swift'] }] }, /ERR_PATH_UNSCOPED/, 'traversal');
    // Missing file
    expectFail({ schema_version: 1, variances: [{ ...basePerm, files: ['apple/Sources/Missing.swift'] }] }, /ERR_FILE_MISSING/, 'missing file');
    // Wrong platform root
    expectFail({ schema_version: 1, variances: [{ ...basePerm, platform: 'android', files: ['apple/Sources/Sidebar.swift'] }] }, /ERR_PATH_UNSCOPED/, 'wrong root');
    // Bad calendar date (2027-02-30)
    expectFail({ schema_version: 1, variances: [{ ...basePerm, permanent: false, review_by: '2027-02-30' }] }, /ERR_DATE_INVALID/, 'bad calendar date');
    // Expired date
    expectFail({ schema_version: 1, variances: [{ ...basePerm, permanent: false, review_by: '2026-12-25' }] }, /ERR_EXPIRED/, 'expired');
    // Short reason
    expectFail({ schema_version: 1, variances: [{ ...basePerm, reason: 'too short' }] }, /reason must be at least 12/i, 'short reason');
    // Contradictory permanent: true + review_by
    expectFail({ schema_version: 1, variances: [{ ...basePerm, permanent: true, review_by: '2027-12-31' }] }, /review_by must be omitted/i, 'contradictory metadata');
    // Symlink escape
    fs.symlinkSync('/etc/hosts', path.join(dir, 'apple/Sources/Escape.swift'));
    expectFail({ schema_version: 1, variances: [{ ...basePerm, files: ['apple/Sources/Escape.swift'] }] }, /Symlink rejected|ERR_PATH_UNSCOPED/i, 'symlink escape');
    fs.rmSync(path.join(dir, 'apple/Sources/Escape.swift'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('*.md exclusion & domain-scoped hashes eliminate cross-domain codegen churn', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'dom-app', ['--all']);
    const snapshotAll = () => {
      const lock = JSON.parse(fs.readFileSync(path.join(dir, 'spina.lock'), 'utf8'));
      const contents = {};
      for (const rel of Object.keys(lock.generated)) {
        contents[rel] = fs.readFileSync(path.join(dir, rel), 'utf8');
      }
      return { lock, contents };
    };

    const s0 = snapshotAll();
    assert.equal(s0.lock.docs_sha256, undefined);
    assert.ok(s0.lock.domains && typeof s0.lock.domains.tokens_sha256 === 'string');

    // Verify Abi-verified.json stays unaffected by *.md edits (hashContractsDir excludes *.md)
    const abiHashBefore = hashContractsDir(dir).contractSha256;

    // 1. Editing contracts/README.md leaves contract_sha256, domains, and ALL generated files byte-identical
    wf(dir, 'contracts/README.md', '# Contract Notes\n\nProse documentation only.\n');
    const gDoc = runGen(dir);
    assert.equal(gDoc.ok, true, JSON.stringify(gDoc.errors));
    const sDoc = snapshotAll();
    assert.equal(sDoc.lock.contract_sha256, s0.lock.contract_sha256);
    assert.equal(hashContractsDir(dir).contractSha256, abiHashBefore);
    assert.deepEqual(sDoc.lock.domains, s0.lock.domains);
    assert.ok(typeof sDoc.lock.docs_sha256 === 'string' && sDoc.lock.docs_sha256.length === 64);
    assert.deepEqual(sDoc.contents, s0.contents);

    // 2. Editing contracts/variances.json changes variances_sha256 & contract_sha256 ONLY (zero generated source byte diffs)
    wf(dir, 'contracts/variances.json', JSON.stringify({ schema_version: 1, variances: [] }, null, 2) + '\n');
    assert.equal(runGen(dir).ok, true);
    const sVar = snapshotAll();
    assert.notEqual(sVar.lock.contract_sha256, s0.lock.contract_sha256);
    assert.notEqual(sVar.lock.domains.variances_sha256, s0.lock.domains.variances_sha256);
    for (const k of ['tokens_sha256', 'i18n_sha256', 'adaptive_sha256', 'abi_sha256', 'schema_sha256']) {
      assert.equal(sVar.lock.domains[k], s0.lock.domains[k], `${k} must not change on variances.json edit`);
    }
    assert.deepEqual(sVar.contents, s0.contents);

    // 3. Editing contracts/presentation.schema.json (other) changes contract_sha256 ONLY (zero domain hash or generated diffs)
    wf(dir, 'contracts/presentation.schema.json', '{"title":"presentation"}\n');
    assert.equal(runGen(dir).ok, true);
    const sOther = snapshotAll();
    assert.notEqual(sOther.lock.contract_sha256, sVar.lock.contract_sha256);
    assert.deepEqual(sOther.lock.domains, sVar.lock.domains);
    assert.deepEqual(sOther.contents, sVar.contents);

    // 4. Editing contracts/tokens.json changes ONLY tokens generated files and tokens_sha256
    const tokPath = path.join(dir, 'contracts/tokens.json');
    const tokDoc = JSON.parse(fs.readFileSync(tokPath, 'utf8'));
    tokDoc.space.md = { $type: 'dimension', $value: '20px' };
    tokDoc.color.light.primary = { $type: 'color', $value: '#0A4AB0' };
    wf(dir, 'contracts/tokens.json', JSON.stringify(tokDoc, null, 2) + '\n');
    assert.equal(runGen(dir).ok, true);
    const sTok = snapshotAll();
    assert.notEqual(sTok.lock.domains.tokens_sha256, sOther.lock.domains.tokens_sha256);
    for (const k of ['i18n_sha256', 'adaptive_sha256', 'abi_sha256', 'schema_sha256', 'variances_sha256']) {
      assert.equal(sTok.lock.domains[k], sOther.lock.domains[k], `${k} must not change on tokens.json edit`);
    }
    for (const rel of Object.keys(sTok.contents)) {
      const isTokenFile = /Tokens\.generated\.|spina-tokens\.generated\.|base\/element\/color\.json$/.test(rel);
      const isDarkColor = /dark\/element\/color\.json$/.test(rel);
      if (isTokenFile) assert.notEqual(sTok.contents[rel], sOther.contents[rel], `token file ${rel} should update`);
      else if (isDarkColor) assert.equal(sTok.contents[rel], sOther.contents[rel], `unchanged dark color.json ${rel} should stay identical`);
      else assert.equal(sTok.contents[rel], sOther.contents[rel], `non-token file ${rel} must stay byte-identical`);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('0.3.0 -> 0.3.1 backward compatibility: legacy contract_sha256 banners classify as BANNER_ONLY', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'legacy-app', ['--platforms', 'macos,web']);
    // Simulate a 0.3.0 lock + legacy contract_sha256 banner on a generated file whose body matches 0.3.1
    const lockPath = path.join(dir, 'spina.lock');
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    const swiftRel = 'apple/Generated/SpinaTokens.generated.swift';
    const swiftAbs = path.join(dir, swiftRel);
    const curSwift = fs.readFileSync(swiftAbs, 'utf8');
    const legacySwift = curSwift.replace(
      /^\/\/ @generated by spina 0\.3\.1 tokens_sha256:[0-9a-f]{64} — DO NOT EDIT/,
      `// @generated by spina 0.3.0 contract_sha256:${lock.contract_sha256} — DO NOT EDIT`,
    );
    fs.writeFileSync(swiftAbs, legacySwift, 'utf8');
    lock.spina_version = '0.3.0';
    delete lock.domains;
    lock.generated[swiftRel] = sha256String(legacySwift);
    fs.writeFileSync(lockPath, JSON.stringify(lock, null, 2) + '\n', 'utf8');

    const diff = runDiff(dir);
    assert.equal(diff.ok, true, JSON.stringify(diff.errors));
    const entry = diff.entries.find((e) => e.path === swiftRel);
    assert.equal(entry?.status, 'BANNER_ONLY');
    assert.equal(diff.summary.LOCAL_EDIT_CONFLICT, 0);

    const upg = runUpgrade(dir);
    assert.equal(upg.ok, true, JSON.stringify(upg.errors));
    assert.equal(upg.lock_spina_version_after, SPINA_VERSION);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('spina gate diff enforces contract-first UI changes across all exemptions & evasion attempts', () => {
  const root = mkTmp();
  try {
    // 1. No [ui_surfaces] declared -> passes cleanly with explicit note
    const noUiDir = initGitApp(root, 'noui-app', ['--archetype', 'daemon', '--platforms', 'macos,web']);
    const noUiBase = git(noUiDir, ['rev-parse', 'HEAD']);
    wf(noUiDir, 'apple/Sources/View.swift', 'struct View {}\n');
    git(noUiDir, ['add', '-A']);
    git(noUiDir, ['commit', '-m', 'ui tweak without ui_surfaces']);
    const noUiRes = runGateDiff(noUiDir, { base: noUiBase, head: 'HEAD', mode: 'dev' });
    assert.equal(noUiRes.ok, true);
    assert.match(noUiRes.note, /no \[ui_surfaces\] declared/i);

    // 2. Full [ui_surfaces] repo
    const dir = initGitApp(root, 'gate-diff-app', ['--archetype', 'daemon', '--platforms', 'macos,web']);
    fs.appendFileSync(path.join(dir, 'spina.toml'), '\n[ui_surfaces]\nmacos = ["apple/Sources/**/*.swift"]\nweb = ["web/src/**/*.ts"]\n');
    wf(dir, 'apple/Sources/Sidebar.swift', 'struct Sidebar { let v = 1 }\n');
    wf(dir, 'apple/Sources/Moved.swift', 'struct Moved { let v = 1 }\n');
    wf(dir, 'web/src/app.ts', 'export const v = 1;\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'chore: add ui_surfaces and initial views']);
    const base = git(dir, ['rev-parse', 'HEAD']);

    // 2a. Non-UI diff -> ALLOW_NO_UI_TOUCHED
    wf(dir, 'docs/notes.txt', 'hello\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'docs: update notes']);
    assert.equal(runGateDiff(dir, { base, head: 'HEAD' }).verdict, 'ALLOW_NO_UI_TOUCHED');

    // 2b. Uncontracted UI diff -> FAIL_UNCONTRACTED_UI_DIFF
    git(dir, ['reset', '--hard', base]);
    wf(dir, 'apple/Sources/Sidebar.swift', 'struct Sidebar { let v = 2 }\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'ui: tweak sidebar']);
    const uncontracted = runGateDiff(dir, { base, head: 'HEAD' });
    assert.equal(uncontracted.ok, false);
    assert.equal(uncontracted.verdict, 'FAIL_UNCONTRACTED_UI_DIFF');

    // 2c. Whitespace-only JSON edit + updated lock -> FAIL
    const tokOrig = fs.readFileSync(path.join(dir, 'contracts/tokens.json'), 'utf8');
    wf(dir, 'contracts/tokens.json', tokOrig + '\n\n   \n');
    assert.equal(runGen(dir).ok, true);
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'attempt whitespace json bypass']);
    assert.equal(runGateDiff(dir, { base, head: 'HEAD' }).ok, false);

    // 2d. Key-reordering-only JSON edit + updated lock -> FAIL
    git(dir, ['reset', '--hard', base]);
    wf(dir, 'apple/Sources/Sidebar.swift', 'struct Sidebar { let v = 3 }\n');
    const tokObj = JSON.parse(tokOrig);
    const reordered = Object.fromEntries(Object.keys(tokObj).reverse().map((k) => [k, tokObj[k]]));
    wf(dir, 'contracts/tokens.json', JSON.stringify(reordered, null, 2) + '\n');
    assert.equal(runGen(dir).ok, true);
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'attempt key-reorder json bypass']);
    assert.equal(runGateDiff(dir, { base, head: 'HEAD' }).ok, false);

    // 2e. Semantic contract change WITHOUT spina.lock update -> FAIL
    git(dir, ['reset', '--hard', base]);
    wf(dir, 'apple/Sources/Sidebar.swift', 'struct Sidebar { let v = 4 }\n');
    const tokChanged = JSON.parse(tokOrig);
    tokChanged.space.md = { $type: 'dimension', $value: '24px' };
    wf(dir, 'contracts/tokens.json', JSON.stringify(tokChanged, null, 2) + '\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'semantic json without lock update']);
    assert.equal(runGateDiff(dir, { base, head: 'HEAD' }).ok, false);

    // 2f. Semantic contract change WITH matching spina.lock update -> ALLOW_SEMANTIC_CONTRACT_AND_LOCK
    assert.equal(runGen(dir).ok, true);
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'regenerate spina.lock']);
    const semOk = runGateDiff(dir, { base, head: 'HEAD' });
    assert.equal(semOk.ok, true, JSON.stringify(semOk.errors));
    assert.equal(semOk.verdict, 'ALLOW_SEMANTIC_CONTRACT_AND_LOCK');

    // 2g. Partial variance coverage -> FAIL
    git(dir, ['reset', '--hard', base]);
    wf(dir, 'apple/Sources/Sidebar.swift', 'struct Sidebar { let v = 5 }\n');
    wf(dir, 'web/src/app.ts', 'export const v = 5;\n');
    wf(dir, 'contracts/variances.json', JSON.stringify({
      schema_version: 1,
      variances: [{
        id: 'sidebar-only-001',
        platform: 'macos',
        files: ['apple/Sources/Sidebar.swift'],
        contract_key: 'tokens.color.surface',
        reason: 'Covers sidebar only, omits web/src/app.ts.',
        permanent: true,
      }],
    }, null, 2) + '\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'partial variance']);
    assert.equal(runGateDiff(dir, { base, head: 'HEAD', today: '2026-12-26' }).ok, false);

    // 2h. Expired variance even WITH spina.lock update -> FAIL
    git(dir, ['reset', '--hard', base]);
    wf(dir, 'apple/Sources/Sidebar.swift', 'struct Sidebar { let v = 6 }\n');
    wf(dir, 'contracts/variances.json', JSON.stringify({
      schema_version: 1,
      variances: [{
        id: 'sidebar-expired-001',
        platform: 'macos',
        files: ['apple/Sources/Sidebar.swift'],
        contract_key: 'tokens.color.surface',
        reason: 'Expired temporary override attempting bypass.',
        permanent: false,
        review_by: '2026-12-01',
      }],
    }, null, 2) + '\n');
    assert.equal(runGen(dir).ok, true);
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'expired variance with lock update']);
    assert.equal(runGateDiff(dir, { base, head: 'HEAD', today: '2026-12-26' }).ok, false);

    // 2i. Valid full variance coverage -> ALLOW_VALID_VARIANCE
    git(dir, ['reset', '--hard', base]);
    wf(dir, 'apple/Sources/Sidebar.swift', 'struct Sidebar { let v = 7 }\n');
    wf(dir, 'contracts/variances.json', JSON.stringify({
      schema_version: 1,
      variances: [{
        id: 'sidebar-valid-001',
        platform: 'macos',
        files: ['apple/Sources/Sidebar.swift'],
        contract_key: 'tokens.color.surface',
        reason: 'Valid native macOS glass material variance.',
        permanent: false,
        review_by: '2027-06-30',
      }],
    }, null, 2) + '\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'valid variance']);
    const varOk = runGateDiff(dir, { base, head: 'HEAD', today: '2026-12-26' });
    assert.equal(varOk.ok, true, JSON.stringify(varOk.errors));
    assert.equal(varOk.verdict, 'ALLOW_VALID_VARIANCE');

    // 2j. Short/filler Spina-Scope trailer -> FAIL
    git(dir, ['reset', '--hard', base]);
    wf(dir, 'apple/Sources/Sidebar.swift', 'struct Sidebar { let v = 8 }\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'refactor\n\nSpina-Scope: non-ui-refactor (------------)']);
    assert.equal(runGateDiff(dir, { base, head: 'HEAD' }).ok, false);

    // 2k. Valid Spina-Scope trailer -> ALLOW_AUDIT_TRAILER + logged warning & audit_trailers[]
    git(dir, ['reset', '--hard', base]);
    wf(dir, 'apple/Sources/Sidebar.swift', 'struct Sidebar { let v = 9 }\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'refactor\n\nSpina-Scope: non-ui-refactor (Extract helper symbol without UI change)']);
    const trOk = runGateDiff(dir, { base, head: 'HEAD' });
    assert.equal(trOk.ok, true, JSON.stringify(trOk.errors));
    assert.equal(trOk.verdict, 'ALLOW_AUDIT_TRAILER');
    assert.equal(trOk.audit_trailers.length, 1);
    assert.ok(trOk.warnings.some((w) => w.startsWith('AUDIT:')));

    // 2l. Rename-evasion move out of ui_surfaces is still caught
    git(dir, ['reset', '--hard', base]);
    fs.mkdirSync(path.join(dir, 'misc'), { recursive: true });
    git(dir, ['mv', 'apple/Sources/Moved.swift', 'misc/Moved.swift']);
    git(dir, ['commit', '-m', 'move ui file out of ui_surfaces']);
    const renFail = runGateDiff(dir, { base, head: 'HEAD' });
    assert.equal(renFail.ok, false);
    assert.ok(renFail.touched_ui_files.includes('apple/Sources/Moved.swift'));

    // 2m. --mode release rejects dirty working tree
    wf(dir, 'apple/Sources/Dirty.swift', 'struct Dirty {}\n');
    const dirtyRel = runGateDiff(dir, { base, head: 'HEAD', mode: 'release' });
    assert.equal(dirtyRel.ok, false);
    assert.match(dirtyRel.errors.join('\n'), /dirty/i);

    // 2n. CLI wiring check
    fs.rmSync(path.join(dir, 'apple/Sources/Dirty.swift'));
    const cli = runCli(['gate', 'diff', '--base', base, '--head', 'HEAD', '--dir', dir, '--json']);
    assert.equal(cli.status, 1);
    assert.equal(JSON.parse(cli.stdout).verdict, 'FAIL_UNCONTRACTED_UI_DIFF');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('INV_CONTRACT_CONSUMPTION enforces policy matrix and ignores comment-only mentions', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'cons-app', ['--archetype', 'daemon', '--platforms', 'web']);
    const loadCfg = () => validateAndExpandConfig(parseToml(fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8'))).config;

    // 1. Absent [renderers] -> NOT_APPLICABLE
    const na = checkConsumption(dir, loadCfg(), { mode: 'release' });
    assert.equal(na.ok, true);
    assert.equal(na.verdict, 'NOT_APPLICABLE');

    // 2. unprovisioned -> UNPROVISIONED in dev, FAIL in release
    const baseToml = fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8');
    wf(dir, 'spina.toml', `${baseToml}\n[renderers.web]\nconsumption_check = "unprovisioned"\n`);
    const uDev = checkConsumption(dir, loadCfg(), { mode: 'dev' });
    assert.equal(uDev.ok, true);
    assert.equal(uDev.verdict, 'UNPROVISIONED');
    assert.ok(uDev.unprovisioned_checks.length > 0);
    const uRel = checkConsumption(dir, loadCfg(), { mode: 'release' });
    assert.equal(uRel.ok, false);
    assert.equal(uRel.verdict, 'FAIL');

    // 3. warn w/ 0 refs -> WARN in dev, FAIL in release
    wf(dir, 'spina.toml', `${baseToml}\n[renderers.web]\nconsumption_check = "warn"\n`);
    const wDev = checkConsumption(dir, loadCfg(), { mode: 'dev' });
    assert.equal(wDev.ok, true);
    assert.equal(wDev.verdict, 'WARN');
    const wRel = checkConsumption(dir, loadCfg(), { mode: 'release' });
    assert.equal(wRel.ok, false);
    assert.equal(wRel.verdict, 'FAIL');

    // 4. enforce w/ 0 refs -> FAIL in both; comment-only mention does NOT count
    wf(dir, 'spina.toml', `${baseToml}\n[renderers.web]\nconsumption_check = "enforce"\n`);
    wf(dir, 'web/src/app.ts', '// spina-tokens.generated.css SPINA_DEFAULTS classifyAdaptive i18n.generated.json\n/* spina-adaptive.generated.css */\nexport const x = 1;\n');
    const eDev0 = checkConsumption(dir, loadCfg(), { mode: 'dev' });
    assert.equal(eDev0.ok, false);
    assert.equal(eDev0.verdict, 'FAIL');
    const eRel0 = checkConsumption(dir, loadCfg(), { mode: 'release' });
    assert.equal(eRel0.ok, false);
    assert.equal(eRel0.verdict, 'FAIL');

    // 5. Real runtime refs across all generated web artifacts -> PASS in both dev and release
    wf(dir, 'web/src/app.ts', [
      "import { SPINA_DEFAULTS } from '../generated/spina-defaults.generated';",
      "import { classifyAdaptive } from '../generated/spina-adaptive.generated';",
      "import i18n from '../generated/i18n.generated.json';",
      'export const layout = classifyAdaptive(1024, 768);',
      'export const cfg = { SPINA_DEFAULTS, i18n };',
    ].join('\n'));
    wf(dir, 'web/src/index.html', '<link rel="stylesheet" href="../generated/spina-tokens.generated.css"><link rel="stylesheet" href="../generated/spina-adaptive.generated.css">\n');
    const eDev1 = checkConsumption(dir, loadCfg(), { mode: 'dev' });
    assert.equal(eDev1.ok, true, JSON.stringify(eDev1.errors));
    assert.equal(eDev1.verdict, 'PASS');
    const eRel1 = checkConsumption(dir, loadCfg(), { mode: 'release' });
    assert.equal(eRel1.ok, true, JSON.stringify(eRel1.errors));
    assert.equal(eRel1.verdict, 'PASS');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('[renderers.<platform>] test_cmd executes in spina gate run, verifies SHA-bound receipts, and leaves repo clean', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'rend-app', ['--archetype', 'daemon', '--platforms', 'web']);
    const cmdOk = 'node -e "process.exit(0)"';
    fs.appendFileSync(path.join(dir, 'spina.toml'), `\n[renderers.web]\ntest_cmd = ${JSON.stringify(cmdOk)}\n`);
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'chore: add web renderer test_cmd']);

    const headSha = git(dir, ['rev-parse', 'HEAD']);
    const contractSha = hashContractsDir(dir).contractSha256;
    const extReceipt = path.join(root, 'gate-receipt.json');

    // Dev without --run-renderers -> UNPROVISIONED
    const devUnprov = runGate(dir, { mode: 'dev' });
    assert.equal(devUnprov.ok, true, JSON.stringify(devUnprov.errors));
    assert.equal(devUnprov.verdict, 'PASS_WITH_UNPROVISIONED');
    assert.equal(devUnprov.receipt.renderer_tests[0].status, 'UNPROVISIONED');

    // Execute passing test_cmd & write receipt outside repo (leaves repo clean)
    const relPass = runGate(dir, { mode: 'release', receiptPath: extReceipt });
    assert.equal(relPass.ok, true, JSON.stringify(relPass.errors));
    assert.equal(relPass.verdict, 'PASS');
    assert.equal(relPass.receipt.renderer_tests.length, 1);
    assert.equal(relPass.receipt.renderer_tests[0].ok, true);
    assert.equal(git(dir, ['status', '--porcelain']), '');

    // Reuse matching --renderer-receipts (even with failing test_cmd? No, command_sha256 mismatch rejects it!)
    const reused = runGate(dir, { mode: 'release', rendererReceiptsPath: extReceipt });
    assert.equal(reused.ok, true, JSON.stringify(reused.errors));
    assert.equal(reused.receipt.renderer_tests[0].digest_sha256, relPass.receipt.renderer_tests[0].digest_sha256);

    // Tampered / stale SHA / mismatched command_sha256 receipt is ignored and falls back to live exec (fail on rc!=0)
    const badCmd = 'node -e "process.exit(7)"';
    fs.writeFileSync(path.join(dir, 'spina.toml'), fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8').replace(JSON.stringify(cmdOk), JSON.stringify(badCmd)));
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'chore: failing renderer test_cmd']);
    const failRun = runGate(dir, { mode: 'release', rendererReceiptsPath: extReceipt });
    assert.equal(failRun.ok, false);
    assert.equal(failRun.verdict, 'FAIL');
    assert.match(failRun.errors.join('\n'), /exit 7/);

    // Verify stale repo_sha receipt explicitly fails when command matches but SHA differs
    const staleEntryBody = {
      platform: 'web',
      command_sha256: sha256String(badCmd),
      repo_sha: headSha, // old commit SHA
      contract_sha256: contractSha,
      exit_code: 0,
      ok: true,
      ran_at: '2026-12-26T00:00:00.000Z',
    };
    const stalePath = path.join(root, 'stale-receipt.json');
    fs.writeFileSync(stalePath, JSON.stringify([{ ...staleEntryBody, digest_sha256: canonicalJsonDigest(staleEntryBody) }]));
    const staleCli = runCli(['gate', 'run', '--mode', 'release', '--renderer-receipts', stalePath, '--dir', dir, '--json']);
    assert.equal(staleCli.status, 1);
    assert.equal(JSON.parse(staleCli.stdout).verdict, 'FAIL');

    // Verify runCheck stays clean on existing unconfigured repos
    const cleanChk = runCheck(dir, { mode: 'dev' });
    assert.equal(cleanChk.invariants.INV_VARIANCE_HONESTY.verdict, 'NOT_APPLICABLE');
    assert.equal(cleanChk.invariants.INV_CONTRACT_CONSUMPTION.verdict, 'NOT_APPLICABLE');

    // Regression [P1]: corrupt/missing/symlink --renderer-receipts must FAIL verdict & skip executing test_cmd
    const markerFile = path.join(root, 'should-not-run.marker');
    const markerCmd = `node -e "require('node:fs').writeFileSync(${JSON.stringify(markerFile)}, 'ran')"`;
    fs.writeFileSync(path.join(dir, 'spina.toml'), fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8').replace(JSON.stringify(badCmd), JSON.stringify(markerCmd)));
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'chore: marker renderer test_cmd']);

    const corruptPath = path.join(root, 'corrupt.json');
    fs.writeFileSync(corruptPath, '{not json');
    const missingPath = path.join(root, 'does-not-exist.json');
    const symPath = path.join(root, 'sym-receipt.json');
    fs.symlinkSync(extReceipt, symPath);

    for (const badPath of [corruptPath, missingPath, symPath]) {
      const r = runGate(dir, { mode: 'release', rendererReceiptsPath: badPath });
      assert.equal(r.ok, false, `bad receipt ${badPath} must return ok=false`);
      assert.equal(r.verdict, 'FAIL', `bad receipt ${badPath} must set verdict=FAIL`);
      assert.equal(r.receipt.verdict, 'FAIL');
      assert.equal(r.receipt.renderer_tests.length, 0);
      assert.equal(fs.existsSync(markerFile), false, `test_cmd must NOT execute when --renderer-receipts fails (${badPath})`);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Regression [P1/P2]: Rust consumption requires spina_defaults/spina_adaptive and ignores *_test.rs', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'rust-cons-app', ['--archetype', 'daemon', '--platforms', 'linux']);
    const baseToml = fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8');
    wf(dir, 'spina.toml', `${baseToml}\n[renderers.linux]\nconsumption_check = "enforce"\n`);
    const cfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8'))).config;

    // Bare DEFAULT_FOO + classify() must NOT satisfy consumption
    wf(dir, 'linux/src/main.rs', 'const DEFAULT_FOO: i32 = 1; fn classify(x: i32) -> i32 { x } fn main() { let _ = (DEFAULT_FOO, classify(1)); }\n');
    wf(dir, 'linux/src/style.css', 'window { /* spina-tokens.generated.css */ background: url("generated/spina-tokens.generated.css"); }\n');
    wf(dir, 'linux/src/app.c', 'void f() { gettext("hi"); }\n');
    wf(dir, 'linux/src/adp.css', 'window.spina-size-compact { color: red; }\n');
    const bareFail = checkConsumption(dir, cfg, { mode: 'release' });
    assert.equal(bareFail.ok, false);
    assert.ok(bareFail.errors.some((e) => e.includes('spina_defaults.rs')));
    assert.ok(bareFail.errors.some((e) => e.includes('spina_adaptive.rs')));

    // *_test.rs outside tests/ must be ignored as a test fixture
    wf(dir, 'linux/src/wiring_test.rs', 'fn t() { let _ = (spina_defaults::DEFAULT_TIMEOUT_MS, spina_adaptive::classify(0.0, 0.0)); }\n');
    const testIgnored = checkConsumption(dir, cfg, { mode: 'release' });
    assert.equal(testIgnored.ok, false);
    assert.ok(testIgnored.errors.some((e) => e.includes('spina_defaults.rs')));
    assert.ok(testIgnored.errors.some((e) => e.includes('spina_adaptive.rs')));

    // Real non-test runtime references to spina_defaults:: and spina_adaptive:: PASS
    wf(dir, 'linux/src/main.rs', 'fn main() { let _ = spina_defaults::DEFAULT_TIMEOUT_MS; let _ = spina_adaptive::classify(800.0, 600.0); }\n');
    const okRes = checkConsumption(dir, cfg, { mode: 'release' });
    assert.equal(okRes.ok, true, JSON.stringify(okRes.errors));
    assert.equal(okRes.verdict, 'PASS');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Regression [WEB-COLOR-SCHEME]: web CSS emits color-scheme: light dark and dark media query; GTK4 CSS stays clean', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'css-scheme-app', ['--archetype', 'daemon', '--platforms', 'linux,web']);
    const webTok = fs.readFileSync(path.join(dir, 'web/generated/spina-tokens.generated.css'), 'utf8');
    const webAdp = fs.readFileSync(path.join(dir, 'web/generated/spina-adaptive.generated.css'), 'utf8');
    const gtkTok = fs.readFileSync(path.join(dir, 'linux/generated/spina-tokens.generated.css'), 'utf8');
    const gtkAdp = fs.readFileSync(path.join(dir, 'linux/generated/spina-adaptive.generated.css'), 'utf8');

    assert.match(webTok, /:root\s*\{[^}]*color-scheme:\s*light dark;/);
    assert.match(webTok, /@media\s*\(prefers-color-scheme:\s*dark\)/);
    assert.match(webAdp, /:root\s*\{[^}]*color-scheme:\s*light dark;/);
    assert.match(webAdp, /@media\s*\(prefers-color-scheme:\s*dark\)\s*\{\s*:root\s*\{\s*color-scheme:\s*dark;\s*\}\s*\}/);
    assert.doesNotMatch(gtkTok, /color-scheme|@media/);
    assert.doesNotMatch(gtkAdp, /color-scheme|@media/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
