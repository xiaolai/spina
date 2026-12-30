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

    // Verify hashContractsDir excludes *.md so contract_sha256 stays stable across prose edits.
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

    // 3. Editing contracts/presentation.schema.json (unowned other) leaves contract_sha256, domains, and generated files unchanged
    wf(dir, 'contracts/presentation.schema.json', '{"title":"presentation"}\n');
    assert.equal(runGen(dir).ok, true);
    const sOther = snapshotAll();
    assert.equal(sOther.lock.contract_sha256, sVar.lock.contract_sha256);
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
      const isTokenFile = /Tokens\.generated\.|spina-tokens\.generated\.|spina_tokens\.go$|base\/element\/color\.json$/.test(rel);
      const isDarkColor = /dark\/element\/color\.json$/.test(rel);
      if (isTokenFile) assert.notEqual(sTok.contents[rel], sOther.contents[rel], `token file ${rel} should update`);
      else if (isDarkColor) assert.equal(sTok.contents[rel], sOther.contents[rel], `unchanged dark color.json ${rel} should stay identical`);
      else assert.equal(sTok.contents[rel], sOther.contents[rel], `non-token file ${rel} must stay byte-identical`);
    }

    // 5. Lock-only updates (variances.json or *.md) surface separately in gen --dry-run
    wf(dir, 'contracts/NOTES.md', '# Updated doc\n');
    const dryMd = JSON.parse(runCli(['gen', '--dry-run', '--dir', dir, '--json']).stdout);
    assert.equal(dryMd.update.length, 0);
    assert.equal(dryMd.lock_status, 'UPDATE');
    assert.equal(dryMd.lock_update_needed, true);
    assert.equal(runGen(dir).ok, true);
    const dryClean = JSON.parse(runCli(['gen', '--dry-run', '--dir', dir, '--json']).stdout);
    assert.equal(dryClean.lock_status, 'CLEAN');
    assert.equal(dryClean.lock_update_needed, false);

    // 6. Custom adaptive.contract under contracts/tokens/ stays strictly in adaptive_sha256
    const customAdpRel = 'contracts/tokens/layout.json';
    const origAdp = fs.readFileSync(path.join(dir, 'contracts/adaptive.json'), 'utf8');
    wf(dir, customAdpRel, origAdp);
    const tomlPath = path.join(dir, 'spina.toml');
    fs.writeFileSync(tomlPath, fs.readFileSync(tomlPath, 'utf8').replace('contract = "contracts/adaptive.json"', `contract = "${customAdpRel}"`));
    assert.equal(runGen(dir).ok, true);
    const sCust0 = snapshotAll();
    const adpObj = JSON.parse(origAdp);
    adpObj.tiers[0].gutter = adpObj.tiers[0].gutter + 4;
    wf(dir, customAdpRel, JSON.stringify(adpObj, null, 2) + '\n');
    assert.equal(runGen(dir).ok, true);
    const sCust1 = snapshotAll();
    assert.notEqual(sCust1.lock.domains.adaptive_sha256, sCust0.lock.domains.adaptive_sha256);
    assert.equal(sCust1.lock.domains.tokens_sha256, sCust0.lock.domains.tokens_sha256);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('0.3.0 -> 0.3.1 backward compatibility: legacy lock WITH Markdown classifies unchanged contracts as BANNER_ONLY', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'legacy-app', ['--platforms', 'macos,web']);
    wf(dir, 'contracts/README.md', '# Legacy prose doc\n');
    assert.equal(runGen(dir).ok, true);
    // Simulate a true 0.3.0 lock whose contracts map & aggregate contract_sha256 include contracts/README.md
    const lockPath = path.join(dir, 'spina.lock');
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    const swiftRel = 'apple/Generated/SpinaTokens.generated.swift';
    const swiftAbs = path.join(dir, swiftRel);
    const curSwift = fs.readFileSync(swiftAbs, 'utf8');
    const legacyContracts = { ...lock.contracts, ...lock.docs };
    const legacyRows = Object.entries(legacyContracts).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    const legacyAggSha = sha256String(legacyRows.map(([k, v]) => `${k}\0${v}\n`).join(''));
    const legacySwift = curSwift.replace(
      /^\/\/ @generated by (?:spina [^\s]+|spina-gen\/\d+) tokens_sha256:[0-9a-f]{64} — DO NOT EDIT/,
      `// @generated by spina 0.3.0 contract_sha256:${legacyAggSha} — DO NOT EDIT`,
    );
    fs.writeFileSync(swiftAbs, legacySwift, 'utf8');
    lock.spina_version = '0.3.0';
    lock.contract_sha256 = legacyAggSha;
    lock.contracts = legacyContracts;
    delete lock.docs;
    delete lock.docs_sha256;
    delete lock.domains;
    lock.generated[swiftRel] = sha256String(legacySwift);
    fs.writeFileSync(lockPath, JSON.stringify(lock, null, 2) + '\n', 'utf8');

    const diff = runDiff(dir);
    assert.equal(diff.ok, true, JSON.stringify(diff.errors));
    const entry = diff.entries.find((e) => e.path === swiftRel);
    assert.equal(entry?.status, 'BANNER_ONLY');
    assert.equal(diff.summary.CONTRACT_DRIFT, 0);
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

    // 2e-bis. Semantic contract change WITH modified lock containing wrong contract_sha256 -> FAIL
    const badLockObj = JSON.parse(fs.readFileSync(path.join(dir, 'spina.lock'), 'utf8'));
    badLockObj.contract_sha256 = '0'.repeat(64);
    wf(dir, 'spina.lock', JSON.stringify(badLockObj, null, 2) + '\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'semantic json with mismatched lock hash']);
    const mismatchLockRes = runGateDiff(dir, { base, head: 'HEAD' });
    assert.equal(mismatchLockRes.ok, false);
    assert.equal(mismatchLockRes.lock_updated, false);
    assert.equal(mismatchLockRes.verdict, 'FAIL_UNCONTRACTED_UI_DIFF');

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

    // 4. enforce w/ 0 refs -> FAIL in both; comment-only mentions & inert strings do NOT count (check every artifact!)
    wf(dir, 'spina.toml', `${baseToml}\n[renderers.web]\nconsumption_check = "enforce"\n`);
    wf(dir, 'web/src/app.ts', [
      '// spina-tokens.generated.css SPINA_DEFAULTS classifyAdaptive i18n.generated.json',
      '/* spina-adaptive.generated.css */',
      'export const inert = "spina-tokens.generated.css spina-adaptive.generated.css SPINA_DEFAULTS classifyAdaptive i18n.generated.json";',
      'export const x = 1;',
    ].join('\n'));
    wf(dir, 'web/src/notes.toml', '# spina-tokens.generated.css spina-adaptive.generated.css SPINA_DEFAULTS classifyAdaptive i18n.generated.json\nname = "demo"\n');
    const eDev0 = checkConsumption(dir, loadCfg(), { mode: 'dev' });
    assert.equal(eDev0.ok, false);
    assert.equal(eDev0.verdict, 'FAIL');
    const eRel0 = checkConsumption(dir, loadCfg(), { mode: 'release' });
    assert.equal(eRel0.ok, false);
    assert.equal(eRel0.verdict, 'FAIL');
    for (const art of [
      'web/generated/spina-tokens.generated.css',
      'web/generated/spina-adaptive.generated.css',
      'web/generated/spina-defaults.generated.ts',
      'web/generated/spina-adaptive.generated.ts',
      'web/generated/i18n.generated.json',
    ]) {
      assert.ok(eRel0.errors.some((e) => e.includes(art)), `expected missing-reference error for ${art}: ${eRel0.errors.join('; ')}`);
    }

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

    // 6. Unreadable source file must fail closed (lazy readErrors must not be dropped)
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      const unreadable = wf(dir, 'web/src/unreadable.ts', 'export const y = 2;\n');
      fs.chmodSync(unreadable, 0o000);
      try {
        const readErrRes = checkConsumption(dir, loadCfg(), { mode: 'release' });
        assert.equal(readErrRes.ok, false, 'unreadable source file must fail consumption');
        assert.match(readErrRes.errors.join('\n'), /failed reading web\/src\/unreadable\.ts/i);
      } finally {
        fs.chmodSync(unreadable, 0o644);
        fs.rmSync(unreadable);
      }
    }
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
    const badHeadSha = git(dir, ['rev-parse', 'HEAD']);
    const staleEntryBody = {
      platform: 'web',
      command_sha256: sha256String(badCmd),
      repo_sha: headSha, // old commit SHA
      contract_sha256: contractSha,
      dirty: false,
      exit_code: 0,
      ok: true,
      ran_at: '2026-12-26T00:00:00.000Z',
    };
    const stalePath = path.join(root, 'stale-receipt.json');
    fs.writeFileSync(stalePath, JSON.stringify([{ ...staleEntryBody, digest_sha256: canonicalJsonDigest(staleEntryBody) }]));
    const staleCli = runCli(['gate', 'run', '--mode', 'release', '--renderer-receipts', stalePath, '--dir', dir, '--json']);
    assert.equal(staleCli.status, 1);
    assert.equal(JSON.parse(staleCli.stdout).verdict, 'FAIL');

    // Isolated checks on same HEAD/badCmd: wrong command_sha256, wrong contract_sha256, tampered digest, dirty entry, dirty envelope
    const validBaseEntry = {
      platform: 'web',
      project_root: '.',
      command_sha256: sha256String(badCmd),
      repo_sha: badHeadSha,
      contract_sha256: contractSha,
      dirty: false,
      exit_code: 0,
      ok: true,
      ran_at: '2026-12-26T00:00:00.000Z',
    };
    const signEntry = (body) => ({ ...body, digest_sha256: canonicalJsonDigest(body) });
    for (const [label, arr] of [
      ['wrong command_sha256', [signEntry({ ...validBaseEntry, command_sha256: '1'.repeat(64) })]],
      ['wrong contract_sha256', [signEntry({ ...validBaseEntry, contract_sha256: '2'.repeat(64) })]],
      ['wrong project_root', [signEntry({ ...validBaseEntry, project_root: 'apps/sibling' })]],
      ['missing project_root', [signEntry((() => { const { project_root: _p, ...rest } = validBaseEntry; return rest; })())]],
      ['tampered digest_sha256', [{ ...signEntry(validBaseEntry), digest_sha256: '3'.repeat(64) }]],
      ['dirty entry', [signEntry({ ...validBaseEntry, dirty: true })]],
      ['missing dirty field', [(() => { const { dirty: _d, ...rest } = validBaseEntry; return signEntry(rest); })()]],
    ]) {
      const p = path.join(root, `iso-${label.replace(/[^a-z0-9]/gi, '_')}.json`);
      fs.writeFileSync(p, JSON.stringify(arr));
      const r = runGate(dir, { mode: 'release', rendererReceiptsPath: p });
      assert.equal(r.ok, false, `${label} must NOT satisfy clean release gate`);
      assert.match(r.errors.join('\n'), /exit 7/, `${label} should fall back to executing failing test_cmd`);
    }
    const dirtyEnvBody = {
      schema_version: 1,
      repo_sha: badHeadSha,
      dirty: true,
      spina_version: SPINA_VERSION,
      contract_sha256: contractSha,
      mode: 'dev',
      verdict: 'PASS',
      invariant_fail: false,
      cell_counts: { total: 0, pass: 0, fail: 0, not_applicable: 0, unprovisioned: 0 },
      unprovisioned_cells: [],
      renderer_tests: [signEntry(validBaseEntry)],
    };
    const dirtyEnvPath = path.join(root, 'dirty-envelope.json');
    fs.writeFileSync(dirtyEnvPath, JSON.stringify({ ...dirtyEnvBody, digest_sha256: canonicalJsonDigest(dirtyEnvBody) }));
    const dirtyEnvRes = runGate(dir, { mode: 'release', rendererReceiptsPath: dirtyEnvPath });
    assert.equal(dirtyEnvRes.ok, false);
    assert.match(dirtyEnvRes.errors.join('\n'), /dirty/i);

    // Verify runCheck stays clean on existing unconfigured repos
    const cleanChk = runCheck(dir, { mode: 'dev' });
    assert.equal(cleanChk.invariants.INV_VARIANCE_HONESTY.verdict, 'NOT_APPLICABLE');
    assert.equal(cleanChk.invariants.INV_CONTRACT_CONSUMPTION.verdict, 'NOT_APPLICABLE');

    // Regression [P1]: corrupt/missing/symlink --renderer-receipts must FAIL verdict & skip executing test_cmd
    // Use hex-encoded path so shell quoting never corrupts the marker command; run a positive control first!
    const markerFile = path.join(root, 'should-not-run.marker');
    const markerHex = Buffer.from(markerFile, 'utf8').toString('hex');
    const markerCmd = `node -e "require('node:fs').writeFileSync(Buffer.from('${markerHex}','hex').toString('utf8'),'ran')"`;
    fs.writeFileSync(path.join(dir, 'spina.toml'), fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8').replace(JSON.stringify(badCmd), JSON.stringify(markerCmd)));
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'chore: marker renderer test_cmd']);

    const posCtrl = runGate(dir, { mode: 'release' });
    assert.equal(posCtrl.ok, true, JSON.stringify(posCtrl.errors));
    assert.equal(fs.existsSync(markerFile), true, 'positive control: marker command must actually create markerFile');
    fs.rmSync(markerFile);

    const corruptPath = path.join(root, 'corrupt.json');
    fs.writeFileSync(corruptPath, '{not json');
    const missingPath = path.join(root, 'does-not-exist.json');
    const symPath = path.join(root, 'sym-receipt.json');
    fs.symlinkSync(extReceipt, symPath);

    for (const badPath of [corruptPath, missingPath, symPath, dirtyEnvPath]) {
      const r = runGate(dir, { mode: 'release', rendererReceiptsPath: badPath });
      assert.equal(r.ok, false, `bad receipt ${badPath} must return ok=false`);
      assert.equal(r.verdict, 'FAIL', `bad receipt ${badPath} must set verdict=FAIL`);
      assert.equal(r.receipt.verdict, 'FAIL');
      assert.equal(r.receipt.renderer_tests.length, 0);
      assert.equal(fs.existsSync(markerFile), false, `test_cmd must NOT execute when --renderer-receipts fails (${badPath})`);
    }

    // Regression [P1]: renderer command changing HEAD must fail closed
    const headMoveCmd = 'git commit --allow-empty -m moved-head';
    fs.writeFileSync(path.join(dir, 'spina.toml'), fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8').replace(JSON.stringify(markerCmd), JSON.stringify(headMoveCmd)));
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'chore: head-moving renderer cmd']);
    const headMoveRes = runGate(dir, { mode: 'release' });
    assert.equal(headMoveRes.ok, false);
    assert.equal(headMoveRes.verdict, 'FAIL');
    assert.equal(headMoveRes.receipt.renderer_tests[0].ok, false);
    assert.match(headMoveRes.errors.join('\n'), /changed HEAD/i);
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
    assert.match(webTok, /:root\[data-theme="light"\]\s*\{\s*color-scheme:\s*light;\s*\}/);
    assert.match(webTok, /:root\[data-theme="dark"\]\s*\{[^}]*color-scheme:\s*dark;/);
    assert.match(webTok, /@media\s*\(prefers-color-scheme:\s*dark\)\s*\{\s*:root:not\(\[data-theme="light"\]\)\s*\{\s*color-scheme:\s*dark;/);
    assert.match(webAdp, /:root\s*\{[^}]*color-scheme:\s*light dark;/);
    assert.match(webAdp, /:root\[data-theme="light"\]\s*\{\s*color-scheme:\s*light;\s*\}/);
    assert.match(webAdp, /:root\[data-theme="dark"\]\s*\{\s*color-scheme:\s*dark;\s*\}/);
    assert.match(webAdp, /@media\s*\(prefers-color-scheme:\s*dark\)\s*\{\s*:root:not\(\[data-theme="light"\]\)\s*\{\s*color-scheme:\s*dark;\s*\}\s*\}/);
    assert.doesNotMatch(gtkTok, /color-scheme|@media|:root|--/);
    assert.match(gtkTok, /@define-color\s+css_scheme_app_/);
    assert.doesNotMatch(gtkAdp, /color-scheme|@media/);

    // Verify dtcg-extended GTK 4 CSS also emits pure @define-color with zero :root / -- custom properties, while Web CSS retains :root + -- + color-scheme.
    const extDir = initGitApp(root, 'css-ext-app', ['--archetype', 'daemon', '--platforms', 'linux,web']);
    fs.writeFileSync(path.join(extDir, 'spina.toml'), fs.readFileSync(path.join(extDir, 'spina.toml'), 'utf8').replace('tokens = "dtcg"', 'tokens = "dtcg-extended"'));
    assert.equal(runGen(extDir).ok, true);
    const extGtkTok = fs.readFileSync(path.join(extDir, 'linux/generated/spina-tokens.generated.css'), 'utf8');
    const extWebTok = fs.readFileSync(path.join(extDir, 'web/generated/spina-tokens.generated.css'), 'utf8');
    assert.match(extGtkTok, /^\/\* @generated /);
    assert.match(extGtkTok, /@define-color\s+css_ext_app_/);
    assert.doesNotMatch(extGtkTok, /:root|--|color-scheme|@media/);
    assert.match(extWebTok, /:root\s*\{[^}]*color-scheme:\s*light dark;/);
    assert.match(extWebTok, /--css-ext-app-/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Regression [STAGE0A-GO-CONSUMPTION]: Go consumption checks spina_defaults.go, spina_kernel_bridge.go, GTK CSS, and embedded .po / embed.go', () => {
  const root = mkTmp();
  try {
    const dir = initGitApp(root, 'go-cons-app', ['--archetype', 'inproc', '--platforms', 'linux']);
    const baseToml = fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8');
    wf(dir, 'spina.toml', `${baseToml}\n[targets]\nlinux = "go"\n\n[i18n]\ngo_embed = true\n\n[renderers.linux]\nconsumption_check = "enforce"\n`);
    assert.equal(runGen(dir).ok, true);
    const cfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8'))).config;

    // 1. Bare locals, blank imports, comments, block-commented //go:embed, unrelated globs (including package-relative "*.css" / "*.po" in subdirs), and raw-string imports must NOT satisfy consumption
    wf(dir, 'linux/main.go', [
      'package main',
      'import _ "example.com/go-cons-app/linux/generated"',
      'import _ "example.com/go-cons-app/linux/generated/po"',
      '// generated.DefaultAutoSyncEnabled spina-tokens.generated.css en.po embed.go SpinaKernelABIVersion',
      '/*',
      '//go:embed generated/spina-tokens.generated.css',
      '//go:embed generated/po/*.po',
      '*/',
      '//go:embed assets/*.css',
      '//go:embed vendor/*.po',
      'const DefaultAutoSyncEnabled = false',
      'const inertCSS = "generated/spina-tokens.generated.css"',
      'const inertPO = "generated/po/en.po"',
      'const fakeDoc = `',
      'import gen "example.com/go-cons-app/linux/generated"',
      'import "example.com/go-cons-app/linux/generated/po"',
      '`',
      // Executable selectors referencing gen/po would falsely pass if fakeDoc were parsed as imports.
      'var gen = struct{ DefaultAutoSyncEnabled bool }{}',
      'var po = struct{ En []byte }{}',
      'func main() { _ = DefaultAutoSyncEnabled; _ = inertCSS; _ = inertPO; _ = fakeDoc; _ = gen.DefaultAutoSyncEnabled; _ = po.En }',
    ].join('\n'));
    wf(dir, 'linux/internal/ui/tokens.go', [
      'package ui',
      'import _ "embed"',
      '//go:embed "*.css"',
      'var appCSS string',
      '//go:embed "*.po"',
      'var localPO string',
      'func Use() (string, string) { return appCSS, localPO }',
    ].join('\n'));
    const failRes = checkConsumption(dir, cfg, { mode: 'release' });
    assert.equal(failRes.ok, false);
    for (const art of [
      'linux/generated/spina_defaults.go',
      'linux/generated/spina_kernel_bridge.go',
      'linux/generated/spina-tokens.generated.css',
      'linux/generated/po/en.po',
      'linux/generated/po/embed.go',
    ]) {
      assert.ok(failRes.errors.some((e) => e.includes(art)), `expected missing-ref error for ${art}: ${failRes.errors.join('; ')}`);
    }

    // 2. Consuming only spina_defaults.go + quoted //go:embed does NOT falsely satisfy spina_kernel_bridge.go (and missing zh-Hans.po / adaptive CSS is caught)
    wf(dir, 'linux/main.go', [
      'package main',
      'import (',
      '  _ "embed"',
      '  "os"',
      '  gen "example.com/go-cons-app/linux/generated"',
      '  "example.com/go-cons-app/linux/generated/po"',
      ')',
      '//go:embed "generated/spina-tokens.generated.css"',
      'var tokensCSS string',
      'func main() {',
      '  _ = gen.DefaultAutoSyncEnabled',
      '  _ = po.En',
      '  _ = tokensCSS',
      '  _, _ = os.ReadFile("generated/spina-tokens.generated.css")',
      '}',
    ].join('\n'));
    const partialRes = checkConsumption(dir, cfg, { mode: 'release' });
    assert.equal(partialRes.ok, false);
    assert.equal(partialRes.errors.some((e) => e.includes('spina_defaults.go')), false);
    assert.equal(partialRes.errors.some((e) => e.includes('spina-tokens.generated.css')), false);
    assert.equal(partialRes.errors.some((e) => e.includes('po/en.po')), false);
    assert.equal(partialRes.errors.some((e) => e.includes('po/embed.go')), false);
    assert.ok(partialRes.errors.some((e) => e.includes('po/zh-Hans.po')));
    assert.ok(partialRes.errors.some((e) => e.includes('spina-adaptive.generated.css')));
    assert.ok(partialRes.errors.some((e) => e.includes('spina_kernel_bridge.go')));

    // 2b. Quoted //go:embed alone (without os.ReadFile) satisfies spina-tokens.generated.css
    wf(dir, 'linux/main.go', [
      'package main',
      'import (',
      '  _ "embed"',
      '  gen "example.com/go-cons-app/linux/generated"',
      '  "example.com/go-cons-app/linux/generated/po"',
      ')',
      '//go:embed "generated/spina-tokens.generated.css"',
      'var tokensCSS string',
      'func main() {',
      '  _ = gen.DefaultAutoSyncEnabled',
      '  _ = po.En',
      '  _ = tokensCSS',
      '}',
    ].join('\n'));
    const quotedEmbedRes = checkConsumption(dir, cfg, { mode: 'release' });
    assert.equal(quotedEmbedRes.errors.some((e) => e.includes('spina-tokens.generated.css')), false, quotedEmbedRes.errors.join('; '));

    // 3. Full real Go consumption passes in release mode (while _test.go is ignored)
    wf(dir, 'linux/app_bridge.go', [
      'package main',
      'import (',
      '  "os"',
      '  "example.com/go-cons-app/linux/generated"',
      '  "example.com/go-cons-app/linux/generated/po"',
      ')',
      'func abiOK(v uint32) bool { _, _ = os.ReadFile("generated/spina-adaptive.generated.css"); _ = po.ZhHans; _ = generated.SpacePx["md"]; _ = generated.ClassifyAdaptive(840, 900, generated.SpinaPostureFlat); return generated.VerifyABIVersion(v) }',
    ].join('\n'));
    const passRes = checkConsumption(dir, cfg, { mode: 'release' });
    assert.equal(passRes.ok, true, JSON.stringify(passRes.errors));
    assert.equal(passRes.verdict, 'PASS');
    // Confirm the positive Go fixture compiles cleanly when Go is installed
    try {
      execFileSync('which', ['go'], { stdio: 'ignore' });
      wf(dir, 'linux/go.mod', 'module example.com/go-cons-app/linux\n\ngo 1.22\n');
      execFileSync('go', ['build', '.'], { cwd: path.join(dir, 'linux'), stdio: 'pipe' });
    } catch (err) {
      if (err?.status !== undefined && err.cmd && String(err.cmd).includes('go ')) throw err;
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Regression [R1-AUDIT]: Apple variance/consumption isolation, real git trailers, [ui_surfaces] union, nested project & platform remove', () => {
  const root = mkTmp();
  try {
    // 1. Apple variance scoping & shared macOS/iOS ui_surfaces protection
    const dir = initGitApp(root, 'r1-apple', ['--archetype', 'daemon', '--platforms', 'macos,ios,android']);
    fs.appendFileSync(path.join(dir, 'spina.toml'), '\n[ui_surfaces]\nmacos = ["apple/Sources/**/*.swift"]\nios = ["apple/Sources/**/*.swift"]\n');
    wf(dir, 'apple/Sources/Shared.swift', 'struct Shared { let v = 1 }\n');
    wf(dir, 'ios/OnlyIos.swift', 'struct OnlyIos {}\n');
    wf(dir, 'macos/OnlyMac.swift', 'struct OnlyMac {}\n');
    wf(dir, 'apple/ios/NestedIos.swift', 'struct NestedIos {}\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'chore: initial apple fixtures']);
    const base = git(dir, ['rev-parse', 'HEAD']);

    const cfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8'))).config;
    for (const [pl, badFile] of [
      ['macos', 'ios/OnlyIos.swift'],
      ['macos', 'apple/ios/NestedIos.swift'],
      ['ios', 'macos/OnlyMac.swift'],
    ]) {
      wf(dir, 'contracts/variances.json', JSON.stringify({
        schema_version: 1,
        variances: [{ id: `cross-${pl}`, platform: pl, files: [badFile], contract_key: 'tokens.color.surface', reason: 'Cross-platform attempt must be rejected.', permanent: true }],
      }));
      const vr = checkVariances(dir, cfg, { today: '2026-12-26' });
      assert.equal(vr.ok, false, `${pl} variance must reject ${badFile}`);
      assert.match(vr.errors.join('\n'), /ERR_PATH_UNSCOPED/);
    }

    // Shared file covered by macos variance only must FAIL when ios ui_surfaces also matches
    wf(dir, 'apple/Sources/Shared.swift', 'struct Shared { let v = 2 }\n');
    wf(dir, 'contracts/variances.json', JSON.stringify({
      schema_version: 1,
      variances: [{ id: 'shared-mac-only', platform: 'macos', files: ['apple/Sources/Shared.swift'], contract_key: 'tokens.color.surface', reason: 'Covers macos only, not ios ui surface.', permanent: true }],
    }));
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'ui: shared with macos-only variance']);
    assert.equal(runGateDiff(dir, { base, head: 'HEAD', today: '2026-12-26' }).ok, false);

    // platform remove must refuse removing macos while variances.json references macos
    const remMac = runCli(['platform', 'remove', 'macos', '--dir', dir, '--json']);
    assert.equal(remMac.status, 1);
    assert.match(remMac.stdout + remMac.stderr, /variances\.json/i);

    // 2. Removing [ui_surfaces] in the same diff cannot bypass enforcement
    git(dir, ['reset', '--hard', base]);
    const strippedToml = fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8').replace(/\n\[ui_surfaces\][\s\S]*$/, '\n');
    wf(dir, 'spina.toml', strippedToml);
    wf(dir, 'apple/Sources/Shared.swift', 'struct Shared { let v = 3 }\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'attempt removing ui_surfaces to bypass gate']);
    const rmSurfRes = runGateDiff(dir, { base, head: 'HEAD' });
    assert.equal(rmSurfRes.ok, false);
    assert.equal(rmSurfRes.verdict, 'FAIL_UNCONTRACTED_UI_DIFF');

    // 3. Real Git trailer checks: reject subject, middle body, quoted text, and unrelated docs-only commit
    for (const [label, msg] of [
      ['subject line', 'Spina-Scope: non-ui-refactor (Subject line spoof attempt)'],
      ['middle body', 'ui change\n\nSpina-Scope: non-ui-refactor (Middle paragraph spoof)\n\nMore explanation text.'],
      ['quoted line', 'ui change\n\n> Spina-Scope: non-ui-refactor (Quoted example spoof attempt)'],
    ]) {
      git(dir, ['reset', '--hard', base]);
      wf(dir, 'apple/Sources/Shared.swift', `struct Shared { let v = "${label}" }\n`);
      git(dir, ['add', '-A']);
      git(dir, ['commit', '-m', msg]);
      assert.equal(runGateDiff(dir, { base, head: 'HEAD' }).ok, false, `${label} must NOT grant ALLOW_AUDIT_TRAILER`);
    }
    git(dir, ['reset', '--hard', base]);
    wf(dir, 'apple/Sources/Shared.swift', 'struct Shared { let v = 99 }\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'ui: uncontracted UI commit without trailer']);
    wf(dir, 'docs/note.txt', 'hello\n');
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-m', 'docs: unrelated note\n\nSpina-Scope: non-ui-refactor (Docs commit trailer must not exempt UI)']);
    assert.equal(runGateDiff(dir, { base, head: 'HEAD' }).ok, false, 'docs-only commit trailer must NOT exempt separate UI commit');

    // 4. Apple consumption isolation (#if os(macOS) satisfies macos only) + Android R.string key enforcement
    git(dir, ['reset', '--hard', base]);
    fs.appendFileSync(path.join(dir, 'spina.toml'), '\n[renderers.macos]\nconsumption_check = "enforce"\n\n[renderers.ios]\nconsumption_check = "enforce"\n\n[renderers.android]\nconsumption_check = "enforce"\n');
    const cCfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8'))).config;
    const typeName = 'R1Apple';
    wf(dir, 'apple/Sources/Shared.swift', [
      '#if os(macOS)',
      `let _t = ${typeName}Tokens.Space.md`,
      'let _d = SpinaDefaults.autoSyncEnabled',
      'let _a = SpinaAdaptive.classify(widthPt: 800, heightPt: 600)',
      'let _s = String(localized: "app.title")',
      '#endif',
      'let _bad = NSLocalizedString("not.a.generated.key", comment: "")',
      'let _inert = "NSLocalizedString(\\"app.title\\", comment: \\"\\")"',
    ].join('\n'));
    wf(dir, 'android/src/Main.kt', 'fun f(c: android.database.Cursor) { c.getString(0); }\n');
    wf(dir, 'android/build.gradle.kts', `// ${typeName}Tokens.Space.md\n`);
    const isoCons = checkConsumption(dir, cCfg, { mode: 'release' });
    assert.equal(isoCons.ok, false);
    assert.ok(isoCons.errors.some((e) => e.includes('[ios/enforce]') && e.includes('SpinaTokens.generated.swift')));
    assert.ok(isoCons.errors.some((e) => e.includes('[ios/enforce]') && e.includes('Localizable.xcstrings')));
    assert.ok(!isoCons.errors.some((e) => e.includes('[macos/enforce]')), `macos should pass: ${isoCons.errors.join('; ')}`);
    assert.ok(isoCons.errors.some((e) => e.includes('[android/enforce]') && e.includes('strings.xml')));
    assert.ok(isoCons.errors.some((e) => e.includes('[android/enforce]') && e.includes('SpinaTokens.generated.kt')));

    // 5. Duplicate consumption warning check in runGate (dev mode warn emits 1 warning per artifact, never doubled)
    const warnDir = initGitApp(root, 'warn-dup', ['--archetype', 'daemon', '--platforms', 'web']);
    fs.appendFileSync(path.join(warnDir, 'spina.toml'), '\n[renderers.web]\nconsumption_check = "warn"\n');
    const gateWarn = runGate(warnDir, { mode: 'dev' });
    const consWarnings = gateWarn.warnings.filter((w) => w.startsWith('INV_CONTRACT_CONSUMPTION [web/warn]:'));
    assert.equal(consWarnings.length, new Set(consWarnings).size, 'consumption warnings must not be duplicated');

    // 6. Nested Spina project inside parent git repo (including diff.relative=true & sibling receipt isolation)
    const mono = path.join(root, 'mono');
    const nested = path.join(mono, 'apps', 'demo');
    fs.mkdirSync(path.dirname(nested), { recursive: true });
    git(mono, ['init', '-b', 'main']);
    const initNested = runCli(['init', 'demo', '--dir', nested, '--archetype', 'daemon', '--platforms', 'web']);
    assert.equal(initNested.status, 0, initNested.stderr + initNested.stdout);
    fs.appendFileSync(path.join(nested, 'spina.toml'), '\n[ui_surfaces]\nweb = ["web/src/**/*.{ts,tsx}", "web/src/[co]*.mjs"]\n');
    wf(nested, 'web/src/app.ts', 'export const v = 1;\n');
    wf(nested, 'web/src/core.mjs', 'export const c = 1;\n');
    git(mono, ['add', '-A']);
    git(mono, ['commit', '-m', 'chore: nested demo baseline']);
    const monoBase = git(mono, ['rev-parse', 'HEAD']);
    wf(nested, 'web/src/app.ts', 'export const v = 2;\n');
    wf(nested, 'web/src/core.mjs', 'export const c = 2;\n');
    git(mono, ['add', '-A']);
    git(mono, ['commit', '-m', 'ui: nested uncontracted edit']);
    git(mono, ['config', 'diff.relative', 'true']);
    const nestedRes = runGateDiff(nested, { base: monoBase, head: 'HEAD' });
    assert.equal(nestedRes.ok, false);
    assert.equal(nestedRes.verdict, 'FAIL_UNCONTRACTED_UI_DIFF');
    assert.deepEqual(nestedRes.touched_ui_files, ['web/src/app.ts', 'web/src/core.mjs']);

    // 7. R2 regressions: type-only TS imports, inert CSS strings, androidTest/Cypress exclusions, HarmonyOS bridge exports
    const r2Web = initGitApp(root, 'r2-web', ['--archetype', 'daemon', '--platforms', 'web']);
    const r2BaseToml = fs.readFileSync(path.join(r2Web, 'spina.toml'), 'utf8');
    wf(r2Web, 'spina.toml', `${r2BaseToml}\n[renderers.web]\nconsumption_check = "enforce"\n`);
    const r2WebCfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(r2Web, 'spina.toml'), 'utf8'))).config;
    wf(r2Web, 'web/src/app.ts', [
      "import type { SPINA_DEFAULTS } from '../generated/spina-defaults.generated';",
      "import { type classifyAdaptive } from '../generated/spina-adaptive.generated';",
      "import type i18n from '../generated/i18n.generated.json';",
      'export type T = typeof SPINA_DEFAULTS | typeof classifyAdaptive | typeof i18n;',
    ].join('\n'));
    wf(r2Web, 'web/src/style.css', 'a::before { content: "var(--r2-web-color-primary) var(--r2-web-active-gutter)"; }\n');
    wf(r2Web, 'web/cypress/e2e/app.cy.ts', [
      "import { SPINA_DEFAULTS } from '../../generated/spina-defaults.generated';",
      "import { classifyAdaptive } from '../../generated/spina-adaptive.generated';",
      "import i18n from '../../generated/i18n.generated.json';",
      "import '../../generated/spina-tokens.generated.css';",
      "import '../../generated/spina-adaptive.generated.css';",
      'console.log(SPINA_DEFAULTS, classifyAdaptive, i18n);',
    ].join('\n'));
    const r2WebRes = checkConsumption(r2Web, r2WebCfg, { mode: 'release' });
    assert.equal(r2WebRes.ok, false);
    for (const art of [
      'web/generated/spina-tokens.generated.css',
      'web/generated/spina-adaptive.generated.css',
      'web/generated/spina-defaults.generated.ts',
      'web/generated/spina-adaptive.generated.ts',
      'web/generated/i18n.generated.json',
    ]) {
      assert.ok(r2WebRes.errors.some((e) => e.includes(art)), `R2 web must reject erased/CSS-string/cypress ref for ${art}: ${r2WebRes.errors.join('; ')}`);
    }

    const r2Mob = initGitApp(root, 'r2-mob', ['--archetype', 'inproc', '--platforms', 'android,harmony']);
    fs.appendFileSync(path.join(r2Mob, 'spina.toml'), '\n[renderers.android]\nconsumption_check = "enforce"\n\n[renderers.harmony]\nconsumption_check = "enforce"\n');
    const r2MobCfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(r2Mob, 'spina.toml'), 'utf8'))).config;
    wf(r2Mob, 'android/app/src/androidTest/java/com/demo/Smoke.kt', 'fun s() { val x = R2MobTokens.Space.md }\n');
    wf(r2Mob, 'harmony/entry/src/main/ets/pages/Index.ets', "import { SPINA_KERNEL_ABI_VERSION, SPINA_KERNEL_SYMBOLS } from '../../../../generated/SpinaKernelBridge.generated';\nconst v = SPINA_KERNEL_ABI_VERSION + SPINA_KERNEL_SYMBOLS.length;\n");
    const r2MobRes = checkConsumption(r2Mob, r2MobCfg, { mode: 'release' });
    assert.equal(r2MobRes.ok, false);
    assert.ok(r2MobRes.errors.some((e) => e.includes('[android/enforce]') && e.includes('SpinaTokens.generated.kt')), 'androidTest must not count as production consumption');
    assert.ok(!r2MobRes.errors.some((e) => e.includes('SpinaKernelBridge.generated.ets')), `HarmonyOS named bridge exports must pass: ${r2MobRes.errors.join('; ')}`);

    // Config rejects unbalanced [ / { / [] / reversed ranges in ui_surfaces
    for (const badGlob of ['web/src/[abc.ts', 'web/src/{ts,tsx', 'web/src/[].ts', 'web/src/[!].ts', 'web/src/[z-a].ts']) {
      const badR = validateAndExpandConfig(parseToml(`schema_version = 1\napp_name = "g"\narchetype = "daemon"\nplatforms = ["web"]\n[ui_surfaces]\nweb = [${JSON.stringify(badGlob)}]\n`));
      assert.equal(badR.ok, false, `unbalanced glob ${badGlob} must be rejected`);
    }

    // 8. R2/2 & R3 regressions: literal [id] paths, [!a-] / [!#-] classes (distinct .fig.mjs),
    //    multiline import type + standalone type typeof, import('...').Type, tuple [from: number],
    //    uppercase @IMPORT, url("var(...)"), named import/from newline, .mjs typeof import(), and non-Git dev renderer.
    const r3Web = initGitApp(root, 'r3-web', ['--archetype', 'daemon', '--platforms', 'web']);
    fs.appendFileSync(path.join(r3Web, 'spina.toml'), '\n[ui_surfaces]\nweb = ["web/app/[id]/page.tsx", "web/src/[!a-]bar.mjs", "web/src/[!#-]fig.mjs"]\n');
    wf(r3Web, 'web/app/[id]/page.tsx', 'export const p = 1;\n');
    wf(r3Web, 'web/src/cbar.mjs', 'export const cfg = 1;\n');
    wf(r3Web, 'web/src/.fig.mjs', 'export const df = 1;\n');
    git(r3Web, ['add', '-A']);
    git(r3Web, ['commit', '-m', 'chore: r3 glob baseline']);
    const r3Base = git(r3Web, ['rev-parse', 'HEAD']);
    wf(r3Web, 'web/app/[id]/page.tsx', 'export const p = 2;\n');
    wf(r3Web, 'web/src/cbar.mjs', 'export const cfg = 2;\n');
    wf(r3Web, 'web/src/.fig.mjs', 'export const df = 2;\n');
    git(r3Web, ['add', '-A']);
    git(r3Web, ['commit', '-m', 'ui: edit literal bracket and negated class files']);
    const r3GlobRes = runGateDiff(r3Web, { base: r3Base, head: 'HEAD' });
    assert.equal(r3GlobRes.ok, false);
    assert.deepEqual(r3GlobRes.touched_ui_files, ['web/app/[id]/page.tsx', 'web/src/.fig.mjs', 'web/src/cbar.mjs']);

    const r3BaseToml = fs.readFileSync(path.join(r3Web, 'spina.toml'), 'utf8');
    wf(r3Web, 'spina.toml', `${r3BaseToml}\n[renderers.web]\nconsumption_check = "enforce"\n`);
    const r3Cfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(r3Web, 'spina.toml'), 'utf8'))).config;
    wf(r3Web, 'web/src/app.ts', [
      'import type {',
      '  SPINA_DEFAULTS,',
      "} from '../generated/spina-defaults.generated';",
      'import type {',
      '  classifyAdaptive,',
      "} from '../generated/spina-adaptive.generated';",
      'type Defaults<T = typeof SPINA_DEFAULTS> = T;',
      'type Classifier<T = typeof classifyAdaptive> = T;',
      "import { SpinaAdaptiveLayout } from '../generated/spina-adaptive.generated';",
      'export type LayoutAlias = SpinaAdaptiveLayout;',
      "type Layout = import('../generated/spina-adaptive.generated').SpinaAdaptiveLayout;",
      "type Messages = typeof import('../generated/i18n.generated.json');",
      'export type { Defaults, Classifier, Layout, Messages };',
    ].join('\n'));
    wf(r3Web, 'web/src/style.css', 'div { background: url("var(--r3-web-color-primary) var(--r3-web-active-gutter)"); }\n');
    const r3BadCons = checkConsumption(r3Web, r3Cfg, { mode: 'release' });
    assert.equal(r3BadCons.ok, false);
    for (const art of [
      'web/generated/spina-tokens.generated.css',
      'web/generated/spina-adaptive.generated.css',
      'web/generated/spina-defaults.generated.ts',
      'web/generated/spina-adaptive.generated.ts',
      'web/generated/i18n.generated.json',
    ]) {
      assert.ok(r3BadCons.errors.some((e) => e.includes(art)), `R3 must reject ${art}: ${r3BadCons.errors.join('; ')}`);
    }

    // Valid uppercase @IMPORT, tuple [from: number], Object.is, require().messages, named import/from newline, and .mjs typeof import() must PASS
    wf(r3Web, 'web/src/app.ts', [
      'export type Range = [from: number, to: number]',
      "import '../generated/spina-tokens.generated.css';",
      'type Is = typeof Object.is',
      "import '../generated/spina-adaptive.generated.css';",
      "const messages = require('../generated/i18n.generated.json').messages;",
      "const msg = 'import type';",
      "import { SPINA_DEFAULTS } from '../generated/spina-defaults.generated';",
      "import { SPINA_ADAPTIVE_BREAKPOINTS_PX } from '../generated/spina-adaptive.generated';",
      'console.log(msg, messages, SPINA_DEFAULTS, SPINA_ADAPTIVE_BREAKPOINTS_PX);',
    ].join('\n'));
    wf(r3Web, 'web/src/style.css', '@IMPORT "../generated/spina-adaptive.generated.css";\n');
    const r3GoodCons = checkConsumption(r3Web, r3Cfg, { mode: 'release' });
    assert.equal(r3GoodCons.ok, true, JSON.stringify(r3GoodCons.errors));

    // Runtime .mjs typeof import(...) counts as real runtime consumption
    const r3Mjs = initGitApp(root, 'r3-mjs', ['--archetype', 'daemon', '--platforms', 'web']);
    fs.appendFileSync(path.join(r3Mjs, 'spina.toml'), '\n[renderers.web]\nconsumption_check = "enforce"\n');
    const r3MjsCfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(r3Mjs, 'spina.toml'), 'utf8'))).config;
    wf(r3Mjs, 'web/src/rt.mjs', "export const t = typeof import('../generated/i18n.generated.json', { with: { type: 'json' } });\n");
    const r3MjsCons = checkConsumption(r3Mjs, r3MjsCfg, { mode: 'release' });
    assert.ok(!r3MjsCons.errors.some((e) => e.includes('i18n.generated.json')), `.mjs typeof import() must count as runtime consumption: ${r3MjsCons.errors.join('; ')}`);

    // Non-Git directory dev run with --run-renderers & exit 0 stays PASS
    const nonGit = path.join(root, 'non-git-dev');
    assert.equal(runCli(['init', 'ng', '--dir', nonGit, '--archetype', 'daemon', '--platforms', 'web']).status, 0);
    fs.appendFileSync(path.join(nonGit, 'spina.toml'), '\n[renderers.web]\ntest_cmd = "node -e \\"process.exit(0)\\""\n');
    const ngGate = runGate(nonGit, { mode: 'dev', runRenderers: true });
    assert.equal(ngGate.ok, true, JSON.stringify(ngGate.errors));
    assert.equal(ngGate.receipt.renderer_tests[0].ok, true);
    assert.equal(ngGate.receipt.renderer_tests[0].dirty, true);

    // Multiline import type on HarmonyOS .ets must FAIL
    const r3Har = initGitApp(root, 'r3-har', ['--archetype', 'inproc', '--platforms', 'harmony']);
    fs.appendFileSync(path.join(r3Har, 'spina.toml'), '\n[renderers.harmony]\nconsumption_check = "enforce"\n');
    const r3HarCfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(r3Har, 'spina.toml'), 'utf8'))).config;
    wf(r3Har, 'harmony/entry/src/main/ets/pages/Index.ets', "import type {\n  SPINA_KERNEL_SYMBOLS\n} from '../../../../generated/SpinaKernelBridge.generated';\nexport type S = typeof SPINA_KERNEL_SYMBOLS;\n");
    const r3HarRes = checkConsumption(r3Har, r3HarCfg, { mode: 'release' });
    assert.equal(r3HarRes.ok, false);
    assert.ok(r3HarRes.errors.some((e) => e.includes('SpinaKernelBridge.generated.ets')), `multiline import type must fail HarmonyOS bridge: ${r3HarRes.errors.join('; ')}`);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('v0.4.0 AST regression matrix: R4 P0/P1, DEC-435, import/require, ambient/props, ArkTS .ets, .mts/.cts', () => {
  const root = mkTmp();
  const webCheck = (name, files) => {
    const dir = initGitApp(root, name, ['--archetype', 'daemon', '--platforms', 'web']);
    fs.appendFileSync(path.join(dir, 'spina.toml'), '\n[renderers.web]\nconsumption_check = "enforce"\n');
    const cfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8'))).config;
    for (const [rel, body] of Object.entries(files)) wf(dir, rel, body);
    const res = checkConsumption(dir, cfg, { mode: 'release' });
    const failed = new Set(res.checks.filter((c) => c.verdict !== 'PASS').map((c) => path.posix.basename(c.artifact)));
    return { res, failed };
  };
  const harmonyCheck = (name, files, extraArgs = []) => {
    const dir = initGitApp(root, name, ['--archetype', 'inproc', '--platforms', 'harmony', ...extraArgs]);
    fs.appendFileSync(path.join(dir, 'spina.toml'), '\n[renderers.harmony]\nconsumption_check = "enforce"\n');
    const cfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(dir, 'spina.toml'), 'utf8'))).config;
    for (const [rel, body] of Object.entries(files)) wf(dir, rel, body);
    const res = checkConsumption(dir, cfg, { mode: 'release' });
    const failed = new Set(res.checks.filter((c) => c.verdict !== 'PASS').map((c) => path.posix.basename(c.artifact)));
    return { res, failed };
  };
  try {
    // 1. R4 P0: defaulted generic type alias -> FAIL
    const r1 = webCheck('ast-r4-p0', {
      'web/src/app.ts': 'type Defaults<T = typeof SPINA_DEFAULTS> = T;\nexport type { Defaults };\n',
    });
    assert.ok(r1.failed.has('spina-defaults.generated.ts'));

    // 2. R4 P1s: quoted named import PASS; empty {} in .ts value module FAIL; empty {} CSS/JSON PASS; TSX generic arrow PASS; interface extends / type alias FAIL
    const r2Fail = webCheck('ast-r4-p1-fail', {
      'web/src/empty.ts': "import {} from '../generated/spina-defaults.generated';\n",
      'web/src/iface.ts': 'interface Foo extends SpinaAdaptiveLayout {}\nexport type L = SpinaAdaptiveLayout;\nexport type { Foo };\n',
    });
    assert.ok(r2Fail.failed.has('spina-defaults.generated.ts'));
    assert.ok(r2Fail.failed.has('spina-adaptive.generated.ts'));

    const r2Pass = webCheck('ast-r4-p1-pass', {
      'web/src/quoted.ts': "import { \"SPINA_DEFAULTS\" as d } from '../generated/spina-defaults.generated';\nexport const x = d;\n",
      'web/src/css.ts': "import {} from '../generated/spina-tokens.generated.css';\n",
      'web/src/json.mjs': "import {} from '../generated/i18n.generated.json';\n",
      'web/src/view.tsx': 'export const View = () => <Table<() => void> data={classifyAdaptive(1024, 768)} />;\n',
    });
    assert.ok(!r2Pass.failed.has('spina-defaults.generated.ts'), JSON.stringify(r2Pass.res.errors));
    assert.ok(!r2Pass.failed.has('spina-tokens.generated.css'), JSON.stringify(r2Pass.res.errors));
    assert.ok(!r2Pass.failed.has('i18n.generated.json'), JSON.stringify(r2Pass.res.errors));
    assert.ok(!r2Pass.failed.has('spina-adaptive.generated.ts'), JSON.stringify(r2Pass.res.errors));

    // 3. DEC-435 P0-1: .d.ts / .d.cts / .d.mts ignored completely
    const r3 = webCheck('ast-decl', {
      'web/src/a.d.ts': "import '../generated/spina-defaults.generated';\nexport const x: typeof SPINA_DEFAULTS;\n",
      'web/src/b.d.cts': "import '../generated/i18n.generated.json';\nexport const y: typeof SPINA_DEFAULTS;\n",
      'web/src/c.d.mts': "import '../generated/spina-tokens.generated.css';\nexport const z: typeof classifyAdaptive;\n",
    });
    assert.ok(r3.failed.has('spina-defaults.generated.ts'));
    assert.ok(r3.failed.has('i18n.generated.json'));
    assert.ok(r3.failed.has('spina-tokens.generated.css'));
    assert.ok(r3.failed.has('spina-adaptive.generated.ts'));

    // 4. DEC-435 P0-2: valid regex/division -> FAIL
    const r4 = webCheck('ast-regex-div', {
      'web/src/app.ts': "export const a = 10 / /typeof import('\\.\\.\\/generated\\/i18n\\.generated\\.json')/;\nexport const b = /a/ / 2;\n",
    });
    assert.ok(r4.failed.has('i18n.generated.json'));

    // 5. DEC-435 P0-3: nested template literal text FAIL vs interpolation PASS
    const r5Fail = webCheck('ast-tpl-fail', {
      'web/src/app.ts': 'export const s = `outer ${`inner`} SPINA_DEFAULTS`;\n',
    });
    assert.ok(r5Fail.failed.has('spina-defaults.generated.ts'));
    const r5Pass = webCheck('ast-tpl-pass', {
      'web/src/app.ts': 'export const s = `outer ${`${SPINA_DEFAULTS}`}`;\n',
    });
    assert.ok(!r5Pass.failed.has('spina-defaults.generated.ts'));

    // 6. DEC-435 P1-6: Unicode enum & constructor parameter properties -> PASS
    const r6 = webCheck('ast-unicode', {
      'web/src/app.ts': 'enum Café { A }\nexport class C { constructor(public naïve = SPINA_DEFAULTS) {} }\nexport { Café };\n',
    });
    assert.ok(!r6.failed.has('spina-defaults.generated.ts'));

    // 7. Import/require precision
    const r7Fail = webCheck('ast-imp-fail', {
      'web/src/app.ts': [
        "type M = typeof import('../generated/i18n.generated.json');",
        "type L = import('../generated/spina-adaptive.generated').SpinaAdaptiveLayout;",
        "export const q = obj.require('../generated/i18n.generated.json');",
        'export type { M, L };',
      ].join('\n'),
    });
    assert.ok(r7Fail.failed.has('i18n.generated.json'));
    assert.ok(r7Fail.failed.has('spina-adaptive.generated.ts'));

    const r7Pass = webCheck('ast-imp-pass', {
      'web/src/rt.mjs': "export const t = typeof import('../generated/i18n.generated.json', { with: { type: 'json' } });\n",
      'web/src/dyn.ts': "export const p = import('../generated/spina-adaptive.generated').then((m) => m);\n",
      'web/src/req.cjs': "export const messages = require('../generated/i18n.generated.json').messages;\n",
    });
    assert.ok(!r7Pass.failed.has('i18n.generated.json'));
    assert.ok(!r7Pass.failed.has('spina-adaptive.generated.ts'));

    // 8. Ambient declare & object property key FAIL; shorthand property PASS
    const r8Fail = webCheck('ast-ambient-fail', {
      'web/src/app.ts': 'declare const SPINA_DEFAULTS: unknown;\nexport const o = { SPINA_DEFAULTS: 1 };\n',
    });
    assert.ok(r8Fail.failed.has('spina-defaults.generated.ts'));
    const r8Pass = webCheck('ast-shorthand-pass', {
      'web/src/app.ts': 'export const o = { SPINA_DEFAULTS };\n',
    });
    assert.ok(!r8Pass.failed.has('spina-defaults.generated.ts'));

    // 9. ArkTS .ets: struct variants, trailing closure $r, fake template/comment, multiline import type FAIL vs runtime PASS
    const r9Fail = harmonyCheck('ast-ets-fail', {
      'harmony/entry/src/main/ets/pages/Fake.ets': [
        'import type {',
        '  SPINA_KERNEL_SYMBOLS,',
        "} from '../../../../generated/SpinaKernelBridge.generated';",
        'export type S = typeof SPINA_KERNEL_SYMBOLS;',
        'const tpl = `',
        'struct Fake {',
        "  build() { Text($r('app.string.app_title')); Text($r('app.color.spina_primary')); }",
        '}',
        '`;',
        "// $r('app.string.app_title') $r('app.color.spina_primary')",
      ].join('\n'),
    });
    assert.ok(r9Fail.failed.has('SpinaKernelBridge.generated.ets'));
    assert.ok(r9Fail.failed.has('string.json'));
    assert.ok(r9Fail.failed.has('color.json'));

    const r9Pass = harmonyCheck('ast-ets-pass', {
      'harmony/entry/src/main/ets/pages/Home.ets': [
        '@Entry @Component',
        'struct Home {',
        '  private a: number = 0;',
        '  private b(): void {',
        "    Text($r('app.color.spina_primary'));",
        '  }',
        '  build() {',
        '    Column({ space: 8 }) {',
        "      Text($r('app.string.app_title'))",
        '    }',
        '  }',
        '}',
        'export struct Named { build() {} }',
        'export default struct Def implements IPage { build() { const k = SpinaKernelBridge; } }',
      ].join('\n'),
    });
    assert.ok(!r9Pass.failed.has('string.json'), JSON.stringify(r9Pass.res.errors));
    assert.ok(!r9Pass.failed.has('color.json'), JSON.stringify(r9Pass.res.errors));
    assert.ok(!r9Pass.failed.has('SpinaKernelBridge.generated.ets'), JSON.stringify(r9Pass.res.errors));

    // Audit R1 P1 regressions: aliased Harmony runtime imports, class extends value expr, nested destructuring default
    const r11Harmony = harmonyCheck('ast-ets-alias', {
      'harmony/entry/src/main/ets/pages/Alias.ets': [
        "import { SpinaDefaults as Defaults } from '../../../../generated/SpinaDefaults.generated';",
        "import { AstEtsAliasColorTokens as Colors } from '../../../../generated/SpinaTokens.generated';",
        "import { classifyAdaptive as ca } from '../../../../generated/SpinaAdaptive.generated';",
        'export const out = { d: Defaults.autoSyncEnabled, c: Colors, a: ca(800, 600) };',
      ].join('\n'),
    }, ['--adaptive']);
    assert.ok(r11Harmony.res.checks.some((c) => path.posix.basename(c.artifact) === 'SpinaAdaptive.generated.ets'));
    assert.ok(!r11Harmony.failed.has('SpinaDefaults.generated.ets'), JSON.stringify(r11Harmony.res.errors));
    assert.ok(!r11Harmony.failed.has('SpinaTokens.generated.ets'), JSON.stringify(r11Harmony.res.errors));
    assert.ok(!r11Harmony.failed.has('SpinaAdaptive.generated.ets'), JSON.stringify(r11Harmony.res.errors));

    const r11HarmonyTypeOnly = harmonyCheck('ast-ets-alias-fail', {
      'harmony/entry/src/main/ets/pages/AliasType.ets': "import type { SpinaDefaults as Defaults } from '../../../../generated/SpinaDefaults.generated';\nexport type D = typeof Defaults;\n",
    });
    assert.ok(r11HarmonyTypeOnly.failed.has('SpinaDefaults.generated.ets'));

    const r11Extends = webCheck('ast-extends-expr', {
      'web/src/ext.js': "class LocalView extends withMessages(require('../generated/i18n.generated.json')) {}\nexport { LocalView };\n",
    });
    assert.ok(!r11Extends.failed.has('i18n.generated.json'), JSON.stringify(r11Extends.res.errors));

    const r11Destruct = webCheck('ast-nested-destruct', {
      'web/src/dest.cjs': "module.exports = function ({ locale: { messages = require('../generated/i18n.generated.json') } }) { return messages; };\n",
    });
    assert.ok(!r11Destruct.failed.has('i18n.generated.json'), JSON.stringify(r11Destruct.res.errors));

    // 10. .mts & .cts: type-only FAIL vs runtime PASS
    const r10Fail = webCheck('ast-mts-cts-fail', {
      'web/src/a.mts': "import type { SPINA_DEFAULTS } from '../generated/spina-defaults.generated';\nexport type D = typeof SPINA_DEFAULTS;\n",
      'web/src/b.cts': "import type i18n from '../generated/i18n.generated.json';\nexport type I = typeof i18n;\n",
    });
    assert.ok(r10Fail.failed.has('spina-defaults.generated.ts'));
    assert.ok(r10Fail.failed.has('i18n.generated.json'));

    const r10Pass = webCheck('ast-mts-cts-pass', {
      'web/src/a.mts': "import { SPINA_DEFAULTS } from '../generated/spina-defaults.generated';\nexport const d = SPINA_DEFAULTS;\n",
      'web/src/b.cts': "const i18n = require('../generated/i18n.generated.json');\nexport const m = i18n;\n",
    });
    assert.ok(!r10Pass.failed.has('spina-defaults.generated.ts'));
    assert.ok(!r10Pass.failed.has('i18n.generated.json'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('renderers.<plat>.i18n_helpers validates, round-trips, and supports custom helpers + localizedString(forKey:)', () => {
  // 1. Config validation: accepts valid dotted identifiers (with dedupe) and round-trips deterministically
  const baseToml = `
schema_version = 1
app_name = "i18n-helper-demo"
archetype = "daemon"
platforms = ["macos", "ios", "windows"]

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
`;
  const validToml = `${baseToml}
[renderers.macos]
consumption_check = "enforce"
i18n_helpers = ["ScenaLocalized.string", "ScenaLocalized.string"]

[renderers.windows]
consumption_check = "enforce"
i18n_helpers = ["LocalizedStrings.Get", "LocalizedStrings.Format"]
`;
  const validRes = validateAndExpandConfig(parseToml(validToml));
  assert.equal(validRes.ok, true, JSON.stringify(validRes.errors));
  assert.deepEqual(validRes.config.renderers.macos.i18n_helpers, ['ScenaLocalized.string']);
  assert.deepEqual(validRes.config.renderers.windows.i18n_helpers, ['LocalizedStrings.Get', 'LocalizedStrings.Format']);

  const rtToml = formatSpinaToml(validRes.config);
  const rtRes = validateAndExpandConfig(parseToml(rtToml));
  assert.equal(rtRes.ok, true, JSON.stringify(rtRes.errors));
  assert.deepEqual(rtRes.config, validRes.config);

  const alteredRes = validateAndExpandConfig(parseToml(validToml.replace('ScenaLocalized.string', 'AppL10n.text')));
  assert.equal(alteredRes.ok, true);
  assert.notEqual(sha256String(formatSpinaToml(alteredRes.config)), sha256String(rtToml));

  // Reject invalid i18n_helpers shapes & entries
  for (const [label, snippet] of [
    ['empty string', 'i18n_helpers = [""]'],
    ['whitespace in entry', 'i18n_helpers = ["foo bar"]'],
    ['double dot', 'i18n_helpers = ["a..b"]'],
    ['wildcard', 'i18n_helpers = ["ScenaLocalized.*"]'],
    ['empty array', 'i18n_helpers = []'],
    ['non-array', 'i18n_helpers = "ScenaLocalized.string"'],
    ['non-string item', 'i18n_helpers = [123]'],
  ]) {
    const bad = validateAndExpandConfig(parseToml(`${baseToml}\n[renderers.macos]\n${snippet}\n`));
    assert.equal(bad.ok, false, `${label} should fail validation`);
    assert.match(bad.errors.join('\n'), /renderers\.macos\.i18n_helpers/i);
  }

  const root = mkTmp();
  try {
    // 2. Apple Localizable.xcstrings: Bundle.main.localizedString(forKey:), bare localizedString(forKey:), and configured i18n_helpers
    const appleDir = initGitApp(root, 'apple-i18n-app', ['--archetype', 'daemon', '--platforms', 'macos,ios']);
    const appleBaseToml = fs.readFileSync(path.join(appleDir, 'spina.toml'), 'utf8');

    const xcstrings = JSON.parse(fs.readFileSync(path.join(appleDir, 'apple/Generated/Localizable.xcstrings'), 'utf8'));
    const appleRealKey = Object.keys(xcstrings.strings)[0];
    assert.ok(appleRealKey, 'expected generated Localizable.xcstrings key');

    const writeAppleCheck = (tomlExtra, swiftBody) => {
      wf(appleDir, 'spina.toml', `${appleBaseToml}\n${tomlExtra}`);
      wf(appleDir, 'apple/Sources/App.swift', swiftBody);
      const cfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(appleDir, 'spina.toml'), 'utf8'))).config;
      return checkConsumption(appleDir, cfg, { mode: 'release' });
    };
    const xcRefCount = (res, plat) => res.checks.find((c) => c.platform === plat && c.artifact === 'apple/Generated/Localizable.xcstrings')?.ref_count ?? -1;

    // 2a. Bundle.main.localizedString(forKey: "real.key") and bare localizedString(forKey: "real.key") count; fake key returns 0
    const resFoundationPass = writeAppleCheck(
      '[renderers.macos]\nconsumption_check = "enforce"\n',
      [
        `let a = Bundle.main.localizedString(forKey: ${JSON.stringify(appleRealKey)}, value: nil, table: nil)`,
        `let b = localizedString(forKey: ${JSON.stringify(appleRealKey)}, value: "", table: nil)`,
      ].join('\n'),
    );
    assert.equal(xcRefCount(resFoundationPass, 'macos'), 2);
    assert.ok(!resFoundationPass.errors.some((e) => e.includes('Localizable.xcstrings')));

    const resFoundationFake = writeAppleCheck(
      '[renderers.macos]\nconsumption_check = "enforce"\n',
      [
        'let a = Bundle.main.localizedString(forKey: "fake.key", value: nil, table: nil)',
        'let b = localizedString(forKey: "fake.key", value: "", table: nil)',
        `let c = my_localizedString(forKey: ${JSON.stringify(appleRealKey)}, value: nil, table: nil)`,
        `let inert = "Bundle.main.localizedString(forKey: \\"${appleRealKey}\\", value: nil, table: nil)"`,
      ].join('\n'),
    );
    assert.equal(xcRefCount(resFoundationFake, 'macos'), 0);
    assert.ok(resFoundationFake.errors.some((e) => e.includes('Localizable.xcstrings')));

    // 2b. Configured ScenaLocalized.string("real.key") counts on macos (not on ios unless configured), rejects fake.key & unconfigured wrappers
    const resHelperPass = writeAppleCheck(
      '[renderers.macos]\nconsumption_check = "enforce"\ni18n_helpers = ["ScenaLocalized.string"]\n\n[renderers.ios]\nconsumption_check = "enforce"\n',
      [
        `let a = ScenaLocalized.string(${JSON.stringify(appleRealKey)})`,
        `let b = ScenaLocalized . string ( ${JSON.stringify(appleRealKey)}, table: nil )`,
      ].join('\n'),
    );
    assert.equal(xcRefCount(resHelperPass, 'macos'), 2);
    assert.equal(xcRefCount(resHelperPass, 'ios'), 0);
    assert.ok(!resHelperPass.errors.some((e) => e.includes('[macos/enforce]') && e.includes('Localizable.xcstrings')));
    assert.ok(resHelperPass.errors.some((e) => e.includes('[ios/enforce]') && e.includes('Localizable.xcstrings')));

    const resHelperReject = writeAppleCheck(
      '[renderers.macos]\nconsumption_check = "enforce"\ni18n_helpers = ["ScenaLocalized.string"]\n',
      [
        'let a = ScenaLocalized.string("fake.key")',
        `let b = UnconfiguredWrapper.string(${JSON.stringify(appleRealKey)})`,
        `let c = FakeScenaLocalized.string(${JSON.stringify(appleRealKey)})`,
        `// ScenaLocalized.string(${JSON.stringify(appleRealKey)})`,
        `let inert = "ScenaLocalized.string(\\"${appleRealKey}\\")"`,
      ].join('\n'),
    );
    assert.equal(xcRefCount(resHelperReject, 'macos'), 0);
    assert.ok(resHelperReject.errors.some((e) => e.includes('Localizable.xcstrings')));

    // 3. Windows Resources.resw: configured LocalizedStrings.Get & LocalizedStrings.Format alongside GetString/x:Uid
    const winDir = initGitApp(root, 'win-i18n-app', ['--archetype', 'daemon', '--platforms', 'windows']);
    const winBaseToml = fs.readFileSync(path.join(winDir, 'spina.toml'), 'utf8');
    const reswXml = fs.readFileSync(path.join(winDir, 'windows/Generated/Strings/en-US/Resources.resw'), 'utf8');
    const winKeyMatch = /<data\b[^>]*\bname="([^"]+)"/.exec(reswXml);
    assert.ok(winKeyMatch, 'expected generated Resources.resw key');
    const winRealKey = winKeyMatch[1];

    const writeWinCheck = (tomlExtra, csBody) => {
      wf(winDir, 'spina.toml', `${winBaseToml}\n${tomlExtra}`);
      wf(winDir, 'windows/MainPage.cs', csBody);
      const cfg = validateAndExpandConfig(parseToml(fs.readFileSync(path.join(winDir, 'spina.toml'), 'utf8'))).config;
      return checkConsumption(winDir, cfg, { mode: 'release' });
    };
    const reswRefCount = (res) => res.checks.find((c) => c.platform === 'windows' && c.artifact === 'windows/Generated/Strings/en-US/Resources.resw')?.ref_count ?? -1;

    const winPass = writeWinCheck(
      '[renderers.windows]\nconsumption_check = "enforce"\ni18n_helpers = ["LocalizedStrings.Get", "LocalizedStrings.Format"]\n',
      [
        `var a = LocalizedStrings.Get(${JSON.stringify(winRealKey)});`,
        `var b = LocalizedStrings . Format ( ${JSON.stringify(winRealKey)}, "arg" );`,
      ].join('\n'),
    );
    assert.equal(reswRefCount(winPass), 2);
    assert.ok(!winPass.errors.some((e) => e.includes('Resources.resw')));

    const winReject = writeWinCheck(
      '[renderers.windows]\nconsumption_check = "enforce"\ni18n_helpers = ["LocalizedStrings.Get", "LocalizedStrings.Format"]\n',
      [
        'var a = LocalizedStrings.Get("fake_key");',
        'var b = LocalizedStrings.Format("fake_key", "arg");',
        `var c = UnconfiguredStrings.Get(${JSON.stringify(winRealKey)});`,
        `// LocalizedStrings.Get(${JSON.stringify(winRealKey)})`,
        `var inert = "LocalizedStrings.Get(\\"${winRealKey}\\")";`,
      ].join('\n'),
    );
    assert.equal(reswRefCount(winReject), 0);
    assert.ok(winReject.errors.some((e) => e.includes('Resources.resw')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
