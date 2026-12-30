import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { SPINA_GENERATOR_ABI_REV } from '../src/kernel/constants.mjs';
import { runCommand } from '../src/cli/main.mjs';
import { loadSpinaConfig, resolveConfigPath, validateAndExpandConfig } from '../src/kernel/config.mjs';
import { formatSpinaToml, isAllowedBenignRepoSymlink } from '../src/kernel/hash.mjs';
import { parseToml } from '../src/kernel/toml.mjs';
import { runGen } from '../src/emitters/gen.mjs';
import { runCheck } from '../src/invariants/check.mjs';
import { runDiff, runDoctor, runStatus, runUpgrade } from '../src/cli/ops.mjs';
import { runImpact } from '../src/proofs/impact.mjs';
import { runGateDiff } from '../src/invariants/gate-diff.mjs';
import { checkPlatformBoundary } from '../src/invariants/check-boundary.mjs';
import { compactLiteralPolicy, formatCompactLiteralPolicy, pruneLiteralPolicy, runLiteralPolicy, validateLiteralPolicy } from '../src/invariants/literal-policy.mjs';


function mkTmp(prefix = 'spina-w2-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function wf(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
}

function runCli(args, envExtra = {}) {
  return runCommand(args, { env: envExtra });
}

function seedDotSpinaRepo(root, { contractsDir = 'core/contracts', lockFile = '.spina/spina.lock', configRel = '.spina/spina.toml' } = {}) {
  wf(root, configRel, [
    'schema_version = 1',
    'app_name = "codices"',
    'archetype = "inproc"',
    'platforms = ["macos"]',
    '',
    '[core]',
    'bridge = "cabi-bytes"',
    'audio_rt = false',
    '',
    '[contracts]',
    'tokens = "dtcg"',
    'i18n = "json"',
    'schema = "json-lossless"',
    '',
    '[paths]',
    'apple = "apps/Apple"',
    'core = "core/kernel"',
    `contracts = "${contractsDir}"`,
    `lock_file = "${lockFile}"`,
    '',
  ].join('\n'));
  wf(root, `${contractsDir}/tokens.json`, JSON.stringify({
    $schema: 'https://tr.designtokens.org/format/2025.10',
    space: { sm: { $value: '8px', $type: 'dimension' } },
    radius: { sm: { $value: '6px', $type: 'dimension' } },
    shadow: { sm: { $value: '2px', $type: 'dimension' } },
    fontSize: { body: { $value: '14px', $type: 'dimension' } },
    motion: { fast: { $value: '150ms', $type: 'duration' } },
    color: {
      light: { primary: { $value: '#175DDC', $type: 'color' } },
      dark: { primary: { $value: '#3B82F6', $type: 'color' } },
    },
  }, null, 2) + '\n');
  wf(root, `${contractsDir}/schema_v1.json`, JSON.stringify({
    schema_version: 1,
    settings: { compactMode: { owner: 'core', type: 'bool', default: false } },
  }, null, 2) + '\n');
  wf(root, `${contractsDir}/i18n/en.json`, JSON.stringify({ 'app.title': 'Codices' }, null, 2) + '\n');
  wf(root, `${contractsDir}/i18n/zh-Hans.json`, JSON.stringify({ 'app.title': 'Codices' }, null, 2) + '\n');
  wf(root, `${contractsDir}/surfaces.json`, JSON.stringify({ commands: ['codices.ping'] }, null, 2) + '\n');
  wf(root, `${contractsDir}/brand.json`, JSON.stringify({ forbidden_terms: ['OldLegacyBrand'], allow_masks: [], allow_paths: [] }, null, 2) + '\n');
  wf(root, 'core/kernel/src/lib.rs', 'pub fn ping() -> &\'static str { "codices.ping" }\n');
  wf(root, 'apps/Apple/App.swift', 'let cmd = "codices.ping"\nlet _ = (SpinaTokens.spaceSm, SpinaDefaults.compactMode)\n');
}

function initGitRepo(root) {
  execFileSync('git', ['init', '-b', 'main', root], { stdio: 'ignore' });
  execFileSync('git', ['-C', root, 'config', 'core.hooksPath', '.git/hooks'], { stdio: 'ignore' });
  execFileSync('git', ['-C', root, 'config', 'user.email', 'test@spina.local'], { stdio: 'ignore' });
  execFileSync('git', ['-C', root, 'config', 'user.name', 'Spina Test'], { stdio: 'ignore' });
  execFileSync('git', ['-C', root, 'add', '.'], { stdio: 'ignore' });
  execFileSync('git', ['-C', root, 'commit', '-m', 'init'], { stdio: 'ignore' });
}

test('W2 (1): SPINA_GENERATOR_ABI_REV remains "1" and 0.5.x/0.6.x root configs remain unchanged', () => {
  assert.equal(SPINA_GENERATOR_ABI_REV, '1');
  const def = validateAndExpandConfig({
    schema_version: 1,
    app_name: 'legacy',
    archetype: 'inproc',
    platforms: ['macos', 'web'],
  });
  assert.equal(def.ok, true, def.errors.join('\n'));
  assert.equal(Object.hasOwn(def.config.paths, 'contracts'), false);
  assert.equal(Object.hasOwn(def.config.paths, 'lock_file'), false);
  assert.doesNotMatch(formatSpinaToml(def.config), /\[paths\]/);
  assert.equal(def.config._contractsDir, 'contracts');
  assert.equal(def.config._lockFile, 'spina.lock');
});

test('W2 (2): .spina/spina.toml auto-discovery, root priority, --config override, and non-root [paths] contracts/lock_file', () => {
  const hub = mkTmp('spina-w2-hub-');
  const repo = path.join(hub, 'main');
  try {
    seedDotSpinaRepo(repo);

    // Auto-discovery finds .spina/spina.toml when root spina.toml is absent.
    const discovered = resolveConfigPath(repo);
    assert.equal(discovered.ok, true);
    assert.equal(discovered.found, true);
    assert.equal(discovered.rel, '.spina/spina.toml');

    const cfgRes = loadSpinaConfig(repo);
    assert.equal(cfgRes.ok, true, cfgRes.errors.join('\n'));
    assert.equal(cfgRes.config._configPath, '.spina/spina.toml');
    assert.equal(cfgRes.config._contractsDir, 'core/contracts');
    assert.equal(cfgRes.config._lockFile, '.spina/spina.lock');

    // Round-trip formatSpinaToml preserves paths.contracts and paths.lock_file.
    const reparsed = validateAndExpandConfig(parseToml(formatSpinaToml(cfgRes.config)));
    assert.equal(reparsed.ok, true, reparsed.errors.join('\n'));
    assert.deepEqual(reparsed.config.paths, cfgRes.config.paths);

    // End-to-end gen, gen --check, check, diff, doctor, status, upgrade --check with zero root spina.toml/spina.lock/contracts/.
    const gen = runGen(repo);
    assert.equal(gen.ok, true, gen.errors.join('\n'));
    assert.equal(fs.existsSync(path.join(repo, 'spina.lock')), false);
    assert.equal(fs.existsSync(path.join(repo, 'contracts')), false);
    assert.equal(fs.existsSync(path.join(repo, '.spina/spina.lock')), true);
    assert.equal(runGen(repo, { check: true }).ok, true);

    const chk = runCheck(repo, { mode: 'dev', toolchains: { macos: true } });
    assert.equal(chk.ok, true, chk.errors.join('\n'));
    assert.equal(chk.invariants.INV_SPINA_CLEAN_GEN.ok, true);
    assert.equal(chk.invariants.INV_RT_AND_WIRING_ISOLATION.ok, true);
    assert.equal(chk.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.ok, true);

    // Brand guard reads core/contracts/brand.json.
    wf(repo, 'apps/Apple/Leak.swift', 'let bad = "OldLegacyBrand"\n');
    const brandFail = runCheck(repo, { mode: 'dev', only: ['INV_PLATFORM_BOUNDARY_AND_FAST_LOOP'], skipEvidence: true });
    assert.equal(brandFail.ok, false);
    assert.match(brandFail.errors.join('\n'), /OldLegacyBrand/);
    fs.unlinkSync(path.join(repo, 'apps/Apple/Leak.swift'));

    assert.equal(runDiff(repo).ok, true);
    assert.equal(runDoctor(repo).ok, true);
    assert.equal(runStatus(repo).ok, true);
    assert.equal(runUpgrade(repo, { check: true }).ok, true);

    // CLI auto-discovery + --json.
    const cliCheck = runCli(['check', '--mode', 'dev', '--dir', repo, '--json']);
    assert.equal(cliCheck.status, 0, cliCheck.stdout + cliCheck.stderr);
    assert.equal(JSON.parse(cliCheck.stdout).ok, true);

    // git-backed impact & gate diff recognize .spina/spina.toml, .spina/spina.lock, core/contracts/ (+ coverage.json & UI surface gate).
    wf(repo, '.spina/spina.toml', fs.readFileSync(path.join(repo, '.spina/spina.toml'), 'utf8') + '\n[ui_surfaces]\nmacos = ["apps/Apple/**/*.swift"]\n');
    wf(repo, 'core/contracts/coverage.json', JSON.stringify({ schema_version: 1, strict: false, capabilities: [], unsupported_platforms: [] }, null, 2) + '\n');
    assert.equal(runGen(repo).ok, true);
    initGitRepo(repo);
    const baseSha = execFileSync('git', ['-C', repo, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    wf(repo, 'apps/Apple/App.swift', 'let cmd = "codices.ping"\nlet _ = (SpinaTokens.spaceSm, SpinaDefaults.compactMode, 1)\n');
    wf(repo, 'core/contracts/i18n/en.json', JSON.stringify({ 'app.title': 'Codices Next' }, null, 2) + '\n');
    // Stale lock negative control MUST fail gate diff.
    execFileSync('git', ['-C', repo, 'add', '.'], { stdio: 'ignore' });
    execFileSync('git', ['-C', repo, 'commit', '-m', 'update ui + i18n stale lock'], { stdio: 'ignore' });
    const gdStale = runGateDiff(repo, { base: baseSha, head: 'HEAD', mode: 'dev' });
    assert.equal(gdStale.ok, false);
    assert.equal(gdStale.verdict, 'FAIL_UNCONTRACTED_UI_DIFF');

    // Regenerate lock -> gate diff MUST pass with ALLOW_SEMANTIC_CONTRACT_AND_LOCK (incl. normalized ./ and abs configPath!).
    assert.equal(runGen(repo).ok, true);
    execFileSync('git', ['-C', repo, 'add', '.'], { stdio: 'ignore' });
    execFileSync('git', ['-C', repo, 'commit', '-m', 'regen relocated lock'], { stdio: 'ignore' });
    const imp = runImpact(repo, { base: baseSha, head: 'HEAD', configPath: './.spina/spina.toml' });
    assert.equal(imp.ok, true, imp.errors.join('\n'));
    assert.ok(imp.changed_domains.includes('i18n'), `expected i18n domain, got ${imp.changed_domains.join(',')}`);
    assert.ok(imp.changed_domains.includes('lock'), `expected lock domain, got ${imp.changed_domains.join(',')}`);
    const gd = runGateDiff(repo, { base: baseSha, head: 'HEAD', mode: 'dev', configPath: path.join(repo, '.spina/spina.toml') });
    assert.equal(gd.ok, true, gd.errors.join('\n'));
    assert.equal(gd.verdict, 'ALLOW_SEMANTIC_CONTRACT_AND_LOCK');
    assert.equal(gd.lock_updated, true);
    assert.ok(gd.semantic_contract_files.includes('core/contracts/i18n/en.json'));

    // Removing higher-priority root config triggers config domain in runImpact even when auto-discovery switches to .spina/spina.toml.
    wf(repo, 'spina.toml', 'schema_version = 1\napp_name = "rootwins"\narchetype = "inproc"\nplatforms = ["macos"]\n');
    execFileSync('git', ['-C', repo, 'add', 'spina.toml'], { stdio: 'ignore' });
    execFileSync('git', ['-C', repo, 'commit', '-m', 'add root config'], { stdio: 'ignore' });
    const rootBase = execFileSync('git', ['-C', repo, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    fs.unlinkSync(path.join(repo, 'spina.toml'));
    execFileSync('git', ['-C', repo, 'add', '-A'], { stdio: 'ignore' });
    execFileSync('git', ['-C', repo, 'commit', '-m', 'remove root config'], { stdio: 'ignore' });
    const impDropRoot = runImpact(repo, { base: rootBase, head: 'HEAD' });
    assert.ok(impDropRoot.changed_domains.includes('config'), `expected config domain when dropping root spina.toml, got ${impDropRoot.changed_domains.join(',')}`);

    // CLI ledger fails closed on missing explicit --config; gate run refuses --receipt inside core/contracts/.
    const badLedger = runCli(['ledger', '--dir', repo, '--config', '.spina/nope.toml', '--json']);
    assert.equal(badLedger.status, 1);
    const badReceipt = runCli(['gate', 'run', '--dir', repo, '--receipt', path.join(repo, 'core/contracts/receipt.json'), '--json']);
    assert.equal(badReceipt.status, 1, badReceipt.stdout + badReceipt.stderr);
    assert.equal(fs.existsSync(path.join(repo, 'core/contracts/receipt.json')), false);

    // install-hooks & init-ci propagate explicit --config (and produce valid YAML!).
    const hooksRes = runCli(['gate', 'install-hooks', '--pre-commit', '--dir', repo, '--config', '.spina/spina.toml', '--json']);
    assert.equal(hooksRes.status, 0, hooksRes.stdout + hooksRes.stderr);
    const preCommitText = fs.readFileSync(path.join(repo, '.git/hooks/pre-commit'), 'utf8');
    assert.match(preCommitText, /--config '\.spina\/spina\.toml'/);
    const ciRes = runCli(['gate', 'init-ci', '--provider', 'legion', '--dir', repo, '--config', '.spina/spina.toml', '--json']);
    assert.equal(ciRes.status, 0, ciRes.stdout + ciRes.stderr);
    const yamlText = fs.readFileSync(path.join(repo, '.legion/verification.yaml'), 'utf8');
    const rubyParse = spawnSync('ruby', ['-ryaml', '-e', 'YAML.safe_load(STDIN.read)'], { input: yamlText, encoding: 'utf8' });
    assert.equal(rubyParse.status, 0, `invalid generated verification.yaml: ${rubyParse.stderr}\n${yamlText}`);

    // Root spina.toml takes priority over .spina/spina.toml when both exist.
    wf(repo, 'spina.toml', 'schema_version = 1\napp_name = "rootwins"\narchetype = "inproc"\nplatforms = ["macos"]\n');
    assert.equal(loadSpinaConfig(repo).config.app_name, 'rootwins');

    // Explicit --config overrides root spina.toml (incl. addPlatforms + review-snapshot + variances).
    wf(repo, 'core/contracts/variances.json', JSON.stringify({ schema_version: 1, variances: [] }, null, 2) + '\n');
    assert.equal(runGen(repo, { configPath: '.spina/spina.toml' }).ok, true);
    assert.equal(loadSpinaConfig(repo, { configPath: '.spina/spina.toml' }).config.app_name, 'codices');
    const cliOverride = runCli(['status', '--dir', repo, '--config', '.spina/spina.toml', '--json']);
    assert.equal(cliOverride.status, 0, cliOverride.stdout + cliOverride.stderr);
    assert.equal(JSON.parse(cliOverride.stdout).app_name, 'codices');
    const cliSnap = runCli(['review-snapshot', '--dir', repo, '--config', '.spina/spina.toml', '--json']);
    const snapJson = JSON.parse(cliSnap.stdout);
    assert.equal(snapJson.app_name, 'codices');
    assert.ok(snapJson.variances && !snapJson.variances._error, 'expected core/contracts/variances.json in review-snapshot');
    const cliAdd = runCli(['platform', 'add', 'web', '--dir', repo, '--config', '.spina/spina.toml', '--json']);
    assert.equal(cliAdd.status, 0, cliAdd.stdout + cliAdd.stderr);
    assert.ok(fs.existsSync(path.join(repo, 'web/generated/spina-tokens.generated.css')));
    assert.equal(loadSpinaConfig(repo).config.app_name, 'rootwins');

    // Missing explicit --config fails closed without falling back to root spina.toml.
    assert.equal(loadSpinaConfig(repo, { configPath: '.spina/missing.toml' }).ok, false);
    assert.equal(loadSpinaConfig(repo, { configPath: '../outside.toml' }).ok, false);
    assert.equal(loadSpinaConfig(repo, { configPath: '/etc/hosts' }).ok, false);

    // Symlink at root spina.toml fails closed rather than silently falling through to .spina/spina.toml.
    fs.unlinkSync(path.join(repo, 'spina.toml'));
    fs.symlinkSync(path.join(repo, '.spina/spina.toml'), path.join(repo, 'spina.toml'));
    const symCfg = loadSpinaConfig(repo);
    assert.equal(symCfg.ok, false);
    assert.match(symCfg.errors.join('\n'), /symlink/i);
    fs.unlinkSync(path.join(repo, 'spina.toml'));

    // Negative controls for overlapping/unsafe paths.contracts and paths.lock_file (incl. managed output dirs & existing foreign JSON).
    const badCfg = (paths) => validateAndExpandConfig({
      schema_version: 1, app_name: 'bad', archetype: 'inproc', platforms: ['macos', 'web'], paths,
    });
    assert.equal(badCfg({ core: 'core', contracts: 'core/contracts' }).ok, false);
    assert.equal(badCfg({ contracts: 'core/contracts' }).ok, false);
    assert.equal(badCfg({ contracts: 'generated/contracts' }).ok, false);
    assert.equal(badCfg({ contracts: '../contracts' }).ok, false);
    assert.equal(badCfg({ contracts: 'core/contracts', lock_file: 'core/contracts/spina.lock' }).ok, false);
    assert.equal(badCfg({ lock_file: 'web/generated/i18n.generated.json' }).ok, false);
    assert.equal(badCfg({ lock_file: 'apple/Generated/spina.lock' }).ok, false);
    assert.equal(badCfg({ lock_file: 'generated/spina.lock' }).ok, false);
    assert.equal(badCfg({ lock_file: '.spina/spina.txt' }).ok, false);
    assert.equal(badCfg({ lock_file: '../spina.lock' }).ok, false);

    // Unowned existing JSON file at paths.lock_file (e.g. package.json) MUST NOT be overwritten.
    const pkgRepo = path.join(hub, 'pkg-repo');
    seedDotSpinaRepo(pkgRepo, { lockFile: 'package.json' });
    wf(pkgRepo, 'package.json', '{"name":"precious","private":true}\n');
    const pkgGen = runGen(pkgRepo);
    assert.equal(pkgGen.ok, false);
    assert.match(pkgGen.errors.join('\n'), /not a Spina lockfile/i);
    assert.equal(JSON.parse(fs.readFileSync(path.join(pkgRepo, 'package.json'), 'utf8')).name, 'precious');

    // Working-tree runImpact rejects symlink at core/contracts/variances.json.
    const symImpRepo = path.join(hub, 'sym-imp-repo');
    seedDotSpinaRepo(symImpRepo);
    assert.equal(runGen(symImpRepo).ok, true);
    initGitRepo(symImpRepo);
    fs.symlinkSync('/etc/hosts', path.join(symImpRepo, 'core/contracts/variances.json'));
    const symImp = runImpact(symImpRepo, { base: 'HEAD', head: 'HEAD', includeWorkingTree: true });
    assert.ok(symImp.required_invariants.includes('INV_VARIANCE_HONESTY'));

    // Pure contract relocation (contracts/ -> core/contracts/) AND staged copy (retaining old contracts/) with unchanged JSON must NOT authorize an uncontracted UI edit!
    const relocRepo = path.join(hub, 'reloc-repo');
    wf(relocRepo, 'spina.toml', 'schema_version = 1\napp_name = "reloc"\narchetype = "inproc"\nplatforms = ["macos"]\n[paths]\ncore = "core/kernel"\n[ui_surfaces]\nmacos = ["apple/**/*.swift"]\n');
    wf(relocRepo, 'contracts/tokens.json', JSON.stringify({ space: { sm: { $value: '8px', $type: 'dimension' } }, radius: { sm: { $value: '4px', $type: 'dimension' } }, shadow: { sm: { $value: '1px', $type: 'dimension' } }, fontSize: { body: { $value: '14px', $type: 'dimension' } }, motion: { fast: { $value: '100ms', $type: 'duration' } }, color: { light: { primary: { $value: '#111111', $type: 'color' } }, dark: { primary: { $value: '#eeeeee', $type: 'color' } } } }, null, 2) + '\n');
    wf(relocRepo, 'contracts/schema_v1.json', JSON.stringify({ schema_version: 1, settings: { flag: { owner: 'core', type: 'bool', default: false } } }, null, 2) + '\n');
    wf(relocRepo, 'contracts/i18n/en.json', '{"app.title":"Reloc"}\n');
    wf(relocRepo, 'apple/App.swift', 'let v = 1\n');
    assert.equal(runGen(relocRepo).ok, true);
    initGitRepo(relocRepo);
    const relocBase = execFileSync('git', ['-C', relocRepo, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    // Staged copy retaining original contracts/ while moving config to .spina/spina.toml & dropping [ui_surfaces]:
    fs.cpSync(path.join(relocRepo, 'contracts'), path.join(relocRepo, 'core/contracts'), { recursive: true });
    wf(relocRepo, '.spina/spina.toml', 'schema_version = 1\napp_name = "reloc"\narchetype = "inproc"\nplatforms = ["macos"]\n[paths]\ncore = "core/kernel"\ncontracts = "core/contracts"\n');
    fs.unlinkSync(path.join(relocRepo, 'spina.toml'));
    wf(relocRepo, 'apple/App.swift', 'let v = 2\n');
    assert.equal(runGen(relocRepo, { configPath: '.spina/spina.toml' }).ok, true);
    execFileSync('git', ['-C', relocRepo, 'add', '-A'], { stdio: 'ignore' });
    execFileSync('git', ['-C', relocRepo, 'commit', '-m', 'staged copy contracts + move config + drop ui_surfaces + ui edit'], { stdio: 'ignore' });
    const gdReloc = runGateDiff(relocRepo, { base: relocBase, head: 'HEAD', mode: 'dev', configPath: '.spina/spina.toml' });
    assert.equal(gdReloc.ok, false, 'unchanged copied contracts + config relocation must not bypass UI contract gate');
    assert.equal(gdReloc.semantic_contract_changed, false);

    // Contract sub-paths must live under configured paths.contracts (and formatSpinaToml round-trips cleanly).
    const badSub = validateAndExpandConfig({
      schema_version: 1, app_name: 'bad', archetype: 'inproc', platforms: ['macos'],
      paths: { core: 'core/kernel', contracts: 'core/contracts' },
      adaptive: { enabled: true, contract: 'contracts/adaptive.json' },
    });
    assert.equal(badSub.ok, false);
    const okSub = validateAndExpandConfig({
      schema_version: 1, app_name: 'ok', archetype: 'inproc', platforms: ['macos'],
      paths: { core: 'core/kernel', contracts: 'core/contracts' },
      adaptive: { enabled: true },
      ownership: { enabled: true },
      ui_spec: {},
    });
    assert.equal(okSub.ok, true, okSub.errors.join('\n'));
    assert.equal(okSub.config.adaptive.contract, 'core/contracts/adaptive.json');
    assert.equal(okSub.config.ownership.capabilities_dir, 'core/contracts/capabilities');
    assert.equal(okSub.config.ownership.routes_file, 'core/contracts/routes.json');
    assert.equal(okSub.config.ui_spec.dir, 'core/contracts/ui-spec');
    assert.equal(validateAndExpandConfig(parseToml(formatSpinaToml(okSub.config))).ok, true);
  } finally {
    fs.rmSync(hub, { recursive: true, force: true });
  }
});

test('W2 (3): scoped symlink policy allows worktree-hub root doc symlinks and blocks escapes & protected dirs', () => {
  const hub = mkTmp('spina-w2-sym-');
  const wtParent = path.join(hub, 'worktrees');
  const repo = path.join(wtParent, 'wt1');
  try {
    wf(hub, 'AGENTS.md', '# Shared hub instructions\n');
    wf(hub, 'CLAUDE.md', '# Shared claude instructions\n');
    seedDotSpinaRepo(repo);
    assert.equal(runGen(repo).ok, true);

    // 2-hop worktree-hub root AGENTS.md symlink is allowed.
    fs.symlinkSync('../../AGENTS.md', path.join(repo, 'AGENTS.md'));
    assert.equal(isAllowedBenignRepoSymlink(repo, path.join(repo, 'AGENTS.md')), true);
    const okRes = runCheck(repo, { mode: 'dev', only: ['INV_SPINA_CLEAN_GEN'], skipEvidence: true });
    assert.equal(okRes.ok, true, okRes.errors.join('\n'));

    // Also allow 1-hop main/AGENTS.md -> ../AGENTS.md.
    const mainRepo = path.join(hub, 'main');
    seedDotSpinaRepo(mainRepo);
    assert.equal(runGen(mainRepo).ok, true);
    fs.symlinkSync('../AGENTS.md', path.join(mainRepo, 'AGENTS.md'));
    assert.equal(runCheck(mainRepo, { mode: 'dev', only: ['INV_SPINA_CLEAN_GEN'], skipEvidence: true }).ok, true);

    // Sibling GEMINI.md -> AGENTS.md (0 hops, regular file) allowed.
    fs.symlinkSync('AGENTS.md', path.join(mainRepo, 'GEMINI.md'));
    assert.equal(isAllowedBenignRepoSymlink(mainRepo, path.join(mainRepo, 'GEMINI.md')), true);

    // Negative controls: every unsafe symlink MUST be rejected!
    fs.unlinkSync(path.join(repo, 'AGENTS.md'));

    // (a) Absolute path or non-doc basename.
    fs.symlinkSync(path.join(hub, 'AGENTS.md'), path.join(repo, 'AGENTS.md'));
    assert.equal(isAllowedBenignRepoSymlink(repo, path.join(repo, 'AGENTS.md')), false);
    assert.equal(runCheck(repo, { mode: 'dev', only: ['INV_SPINA_CLEAN_GEN'], skipEvidence: true }).ok, false);
    fs.unlinkSync(path.join(repo, 'AGENTS.md'));

    // (b) Secret/non-doc target with wrong basename.
    wf(hub, 'secret-note.txt', 'nope\n');
    fs.symlinkSync('../../secret-note.txt', path.join(repo, 'AGENTS.md'));
    assert.equal(isAllowedBenignRepoSymlink(repo, path.join(repo, 'AGENTS.md')), false);
    fs.unlinkSync(path.join(repo, 'AGENTS.md'));

    // (c) >2 parent hops escaping hub boundary.
    fs.symlinkSync('../../../AGENTS.md', path.join(repo, 'AGENTS.md'));
    assert.equal(isAllowedBenignRepoSymlink(repo, path.join(repo, 'AGENTS.md')), false);
    fs.unlinkSync(path.join(repo, 'AGENTS.md'));

    // (d) Dangling AGENTS.md symlink.
    fs.symlinkSync('../../GEMINI.md', path.join(repo, 'AGENTS.md'));
    assert.equal(isAllowedBenignRepoSymlink(repo, path.join(repo, 'AGENTS.md')), false);
    fs.unlinkSync(path.join(repo, 'AGENTS.md'));

    // (e) Directory symlink named AGENTS.md.
    const dirTarget = path.join(hub, 'dir-agents');
    fs.mkdirSync(dirTarget);
    fs.symlinkSync('../../dir-agents', path.join(repo, 'AGENTS.md'));
    assert.equal(isAllowedBenignRepoSymlink(repo, path.join(repo, 'AGENTS.md')), false);
    fs.unlinkSync(path.join(repo, 'AGENTS.md'));

    // (f) Symlinks inside contracts/, generated/, core/, and arbitrary source dirs are strictly rejected (even using valid relative targets pointing to an EXISTING regular repo/AGENTS.md!).
    wf(repo, 'AGENTS.md', '# Local regular file target\n');
    for (const [badRel, relLink] of [
      ['docs/AGENTS.md', '../AGENTS.md'],
      ['generated/AGENTS.md', '../AGENTS.md'],
      ['core/contracts/AGENTS.md', '../../AGENTS.md'],
      ['core/kernel/AGENTS.md', '../../AGENTS.md'],
      ['apps/Apple/AGENTS.md', '../../AGENTS.md'],
    ]) {
      const full = path.join(repo, badRel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.symlinkSync(relLink, full);
      assert.equal(fs.statSync(full).isFile(), true, `${badRel} must resolve to existing file so location policy is isolated`);
      assert.equal(isAllowedBenignRepoSymlink(repo, full), false, `expected relative nested symlink rejection for ${badRel}`);
      const r = runCheck(repo, { mode: 'dev', only: ['INV_SPINA_CLEAN_GEN'], skipEvidence: true });
      assert.equal(r.ok, false, `expected symlink rejection for ${badRel}`);
      fs.unlinkSync(full);
    }
    fs.unlinkSync(path.join(repo, 'AGENTS.md'));
  } finally {
    fs.rmSync(hub, { recursive: true, force: true });
  }
});

test('W2 (4): externalized secret metadata drives v2 catalogs and companion .meta.json without hardcoded rule names', () => {
  const root = mkTmp('spina-w2-sec-');
  const fakeLegion = mkTmp('spina-w2-legion-');
  const prev = process.env.LEGION13_ROOT;
  try {
    process.env.LEGION13_ROOT = fakeLegion;
    const cfg = {
      app_name: 'sec',
      archetype: 'inproc',
      platforms: ['web'],
      guards: { leak_patterns_ref: '$LEGION13_ROOT/scripts/secret_patterns.json' },
      core: { bridge: 'cabi-bytes' },
    };
    const tokPrefix = ['zx', 'tok', '_'].join('');
    const customFlag = '--' + ['my', 'tok'].join('');
    const customHdr = ['My', 'Auth'].join('');
    const shortVal = 'a'.repeat(8);
    const longVal = 'b'.repeat(24);
    const fakeSecret = ['Real', 'Sec', 'Val98765'].join('');

    // v2 catalog with completely custom rule names + account_id WITHOUT display_only.
    wf(fakeLegion, 'scripts/secret_patterns.json', JSON.stringify({
      version: 2,
      patterns: [
        { name: 'custom_disp', regex: '\\bcustomDisplayId\\b\\s*[:=]\\s*\\S+', display_only: true },
        { name: 'custom_tok', regex: `${tokPrefix}[A-Za-z0-9]{6,}`, source_min_len: 20 },
        { name: 'custom_flag', regex: `(?<![\\w-])(-?${customFlag}(?:=|\\s+))\\S+`, flags: 'i', rhs_filter: 'cli_flag', doc_prose_exempt: true, anchor_trailing_token: true },
        { name: 'custom_hdr', regex: `\\b${customHdr}\\s+[A-Za-z0-9._-]{6,}`, flags: 'i', rhs_filter: 'bearer', source_min_len: 12 },
        { name: 'account_id', regex: '\\baccountId\\b\\s*[:=]\\s*\\S+' },
      ],
    }, null, 2));

    // Clean sample passes: custom_disp skipped, short custom_tok ignored, placeholder custom_hdr ignored, markdown prose custom_flag ignored.
    wf(root, 'web/app.js', `export const x = { customDisplayId: user.id };\nexport const p = "${tokPrefix}${shortVal}";\nexport const h = "${customHdr} replace-with-your-token";\n`);
    wf(root, 'docs/note.md', `Using ${customFlag} value in prose.\n`);
    const okRes = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(okRes.ok, true, okRes.errors.join('\n'));

    // Negative control 1: v2 ignores v1 compat map — account_id without display_only MUST fire!
    wf(root, 'web/acc.js', 'export const a = { accountId: bundle.id };\n');
    const v2NoCompat = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(v2NoCompat.ok, false);
    assert.match(v2NoCompat.errors.join('\n'), /pattern "account_id"/);
    fs.unlinkSync(path.join(root, 'web/acc.js'));

    // Negative control 2: long custom_tok fires.
    wf(root, 'web/tok.js', `export const t = "${tokPrefix}${longVal}";\n`);
    assert.equal(checkPlatformBoundary(root, cfg, { mode: 'dev' }).ok, false);
    fs.unlinkSync(path.join(root, 'web/tok.js'));

    // Negative control 3: real custom_flag secret fires.
    wf(root, 'scripts/run.sh', `tool ${customFlag} ${fakeSecret}\n`);
    assert.equal(checkPlatformBoundary(root, cfg, { mode: 'dev' }).ok, false);
    fs.unlinkSync(path.join(root, 'scripts/run.sh'));

    // Companion secret_patterns.meta.json suppresses account_id cleanly when declared externally.
    wf(fakeLegion, 'scripts/secret_patterns.meta.json', JSON.stringify({
      version: 1,
      rules: {
        account_id: { display_only: true },
      },
    }));
    wf(root, 'web/acc.js', 'export const a = { accountId: bundle.id };\n');
    assert.equal(checkPlatformBoundary(root, cfg, { mode: 'dev' }).ok, true);

    // Invalid metadata type fails closed.
    wf(fakeLegion, 'scripts/secret_patterns.meta.json', JSON.stringify({
      version: 1,
      rules: {
        account_id: { source_min_len: -5 },
      },
    }));
    const badMeta = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(badMeta.ok, false);
    assert.match(badMeta.errors.join('\n'), /source_min_len must be a positive integer/);

    // Symlinked companion meta escaping into repoRoot fails closed.
    fs.unlinkSync(path.join(fakeLegion, 'scripts/secret_patterns.meta.json'));
    wf(root, 'evil-meta.json', '{"version":1,"rules":{}}\n');
    fs.symlinkSync(path.join(root, 'evil-meta.json'), path.join(fakeLegion, 'scripts/secret_patterns.meta.json'));
    const symMeta = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(symMeta.ok, false);
    assert.match(symMeta.errors.join('\n'), /inside repository root/);
  } finally {
    if (prev === undefined) delete process.env.LEGION13_ROOT;
    else process.env.LEGION13_ROOT = prev;
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(fakeLegion, { recursive: true, force: true });
  }
});

test('W2 (5): compact literal-policy validates v1/v2, compacts bloated v1 (>3x on tiny fixture, 9.5x on dot-codices-im), prunes dead entries, and integrates with spina check', () => {
  const repo = mkTmp('spina-w2-lp-');
  try {
    seedDotSpinaRepo(repo);
    assert.equal(runGen(repo).ok, true);

    wf(repo, 'apps/Apple/BoundedMailbox.swift', [
      'struct BoundedEventMailbox {',
      '  let initial = 0',
      '  let step = 1',
      '  let capacity = 512',
      '}',
    ].join('\n') + '\n');
    wf(repo, 'apps/Apple/Models+Helpers.swift', 'let pad = "12px"\n');

    // Bloated v1 dot-codices-im shape (8 lines per tuple + duplicate row).
    const v1Doc = {
      reasons: {
        identity: 'Empty or initial state, index origin, unit step.',
        boundary: 'Data validation, transport, storage, cache or resource bound.',
        staleReason: 'No remaining rules or sites reference this reason.',
      },
      sites: {
        'apps/Apple/BoundedMailbox.swift': [
          ['BoundedEventMailbox', 'number', '0', '1047864762b8d073a912647e', 1, 'identity'],
          ['BoundedEventMailbox', 'number', '1', '0e1da1da15a101854250a175', 1, 'identity'],
          ['BoundedEventMailbox', 'number', '1', '0e1da1da15a101854250a175', 2, 'identity'],
          ['BoundedEventMailbox', 'number', '512', 'b8d3e828b96d8ee465acb857', 1, 'boundary'],
          ['RemovedSymbol', 'number', '999', 'deadbeefdeadbeefdeadbeef', 1, 'boundary'],
        ],
        'apps/Apple/Models+Helpers.swift': [
          ['', 'css', '12px', '11223344556677889900aabb', 1, 'boundary'],
        ],
        'apps/Apple/DeletedFile.swift': [
          ['Gone', 'number', '7', 'abcdef0123456789abcdef01', 1, 'boundary'],
        ],
      },
    };
    const v1Pretty = JSON.stringify(v1Doc, null, 2) + '\n';
    wf(repo, '.spina/ui-literal-policy.json', v1Pretty);

    const comp = compactLiteralPolicy(v1Doc, { repoRoot: repo, pruneUnusedReasons: true });
    assert.equal(comp.ok, true, comp.errors.join('\n'));
    assert.equal(comp.policy.schema_version, 2);
    assert.equal(Object.hasOwn(comp.policy.reasons, 'staleReason'), false);
    const v2Text = formatCompactLiteralPolicy(comp.policy);
    assert.ok(v2Text.split('\n').length * 3 < v1Pretty.split('\n').length, `expected >3x compaction on tiny fixture: v1=${v1Pretty.split('\n').length} v2=${v2Text.split('\n').length}`);
    // Duplicate (BoundedEventMailbox, number, 1, identity) merged count 1 + 2 = 3.
    assert.deepEqual(comp.policy.sites['apps/Apple/BoundedMailbox.swift'].find((r) => r[2] === '1'), ['BoundedEventMailbox', 'number', '1', 'identity', 3]);

    // Dead-entry pruner removes DeletedFile.swift, RemovedSymbol, stale rule, and staleReason.
    const withRules = {
      ...comp.policy,
      reasons: { ...comp.policy.reasons, staleReason: v1Doc.reasons.staleReason },
      rules: [
        { id: 'live-swift-rule', kind: 'number', values: ['0', '1'], reason: 'identity', scope: 'apps/Apple/**/*.swift' },
        { id: 'dead-win-rule', kind: 'number', values: ['42'], reason: 'boundary', scope: 'apps/Windows/**/*.cs' },
      ],
    };
    const pruned = pruneLiteralPolicy(repo, withRules);
    assert.equal(pruned.ok, true, pruned.errors.join('\n'));
    assert.deepEqual(pruned.pruned.files, ['apps/Apple/DeletedFile.swift']);
    assert.deepEqual(pruned.pruned.rules, ['dead-win-rule']);
    assert.deepEqual(pruned.pruned.reasons, ['staleReason']);
    assert.equal(pruned.pruned.sites.length, 1);
    assert.equal(pruned.pruned.sites[0].symbol, 'RemovedSymbol');

    // pruneLiteralPolicy with keepHashes=true preserves distinct occurrence hashes, and rejects numeric substring false-keep ("12" inside "512").
    const hashedDoc = {
      reasons: { boundary: 'Data validation, transport, storage, cache or resource bound.' },
      sites: {
        'apps/Apple/BoundedMailbox.swift': [
          ['BoundedEventMailbox', 'number', '512', 'aaaabbbbccccddddeeee1111', 1, 'boundary'],
          ['BoundedEventMailbox', 'number', '512', 'aaaabbbbccccddddeeee2222', 1, 'boundary'],
          ['BoundedEventMailbox', 'number', '12', 'aaaabbbbccccddddeeee3333', 1, 'boundary'],
        ],
      },
    };
    const hashedPruned = pruneLiteralPolicy(repo, hashedDoc, { keepHashes: true });
    assert.equal(hashedPruned.ok, true, hashedPruned.errors.join('\n'));
    const keptRows = hashedPruned.policy.sites['apps/Apple/BoundedMailbox.swift'];
    assert.equal(keptRows.length, 2, 'distinct occurrence hashes for 512 must be preserved; stale 12 inside 512 must be pruned');
    assert.deepEqual(keptRows.map((r) => r[5]).sort(), ['aaaabbbbccccddddeeee1111', 'aaaabbbbccccddddeeee2222']);
    assert.equal(hashedPruned.pruned.sites[0].value, '12');

    // Swift range endpoints (0x39...0x46, 0..<10240) remain alive while stale substring "12" in "512" is pruned!
    wf(repo, 'apps/Apple/Ranges.swift', 'let r1 = 0x39...0x46\nlet r2 = 0..<10240\nlet cap = 512\n');
    const rangePruned = pruneLiteralPolicy(repo, {
      reasons: { grammar: 'Unicode, byte, index, delimiter or structural parser rule.' },
      sites: {
        'apps/Apple/Ranges.swift': [
          ['', 'number', '0x39', '1111222233334444', 1, 'grammar'],
          ['', 'number', '0x46', '2222333344445555', 1, 'grammar'],
          ['', 'number', '10240', '3333444455556666', 1, 'grammar'],
          ['', 'number', '12', '4444555566667777', 1, 'grammar'],
        ],
      },
    }, { keepHashes: true });
    assert.equal(rangePruned.ok, true, rangePruned.errors.join('\n'));
    assert.deepEqual(rangePruned.policy.sites['apps/Apple/Ranges.swift'].map((r) => r[2]).sort(), ['0x39', '0x46', '10240']);
    assert.equal(rangePruned.pruned.sites.length, 1);
    assert.equal(rangePruned.pruned.sites[0].value, '12');

    // Invalid rule symbol: null returns structured error (never throws TypeError).
    const nullSym = validateLiteralPolicy({
      schema_version: 2,
      reasons: { ok: 'Valid reason desc.' },
      rules: [{ id: 'bad-sym', kind: 'number', values: ['1'], reason: 'ok', scope: 'apps/Apple/**', symbol: null }],
      sites: {},
    });
    assert.equal(nullSym.ok, false);
    assert.match(nullSym.errors.join('\n'), /symbol must be a non-empty string/i);

    // Negative controls on validateLiteralPolicy with exact error assertions.
    const nc1 = validateLiteralPolicy({ schema_version: 2, reasons: { ok: 'Valid reason desc.' }, rules: [{ id: 'bad', kind: 'number', values: ['1'], reason: 'ok', scope: '**' }], sites: {} });
    assert.equal(nc1.ok, false); assert.match(nc1.errors.join('\n'), /scope invalid/i);
    const nc2 = validateLiteralPolicy({ schema_version: 2, reasons: { ok: 'Valid reason desc.' }, rules: [{ id: 'bad', kind: 'number', values: ['1'], reason: 'ok' }], sites: {} });
    assert.equal(nc2.ok, false); assert.match(nc2.errors.join('\n'), /explicit "scope" glob or "files" list/i);
    const nc3 = validateLiteralPolicy({ schema_version: 2, reasons: { ok: 'Valid reason desc.' }, sites: { '../escape.swift': [['S', 'number', '1', 'ok']] } });
    assert.equal(nc3.ok, false); assert.match(nc3.errors.join('\n'), /safe repo-relative file path/i);
    const nc4 = validateLiteralPolicy({ schema_version: 2, reasons: { ok: 'Valid reason desc.' }, sites: { 'apps/Apple/BoundedMailbox.swift': [['S', 'number', '1', 'unknownReason']] } });
    assert.equal(nc4.ok, false); assert.match(nc4.errors.join('\n'), /unknownReason.*not declared in reasons/i);

    // CLI check/compact/prune end-to-end + --out escape rejection (verifying nothing written!) + spina check integration.
    const cliCheck = runCli(['literal-policy', 'check', '--dir', repo, '--json']);
    assert.equal(cliCheck.status, 0, cliCheck.stdout + cliCheck.stderr);
    assert.equal(JSON.parse(cliCheck.stdout).schema_version, 1);

    const cliPrune = runCli(['literal-policy', 'prune', '--dir', repo, '--out', '.spina/literal-policy.json', '--write', '--json']);
    assert.equal(cliPrune.status, 0, cliPrune.stdout + cliPrune.stderr);
    assert.equal(fs.existsSync(path.join(repo, '.spina/literal-policy.json')), true);

    const escapeAbs = path.resolve(repo, '../escape.json');
    const cliEsc = runCli(['literal-policy', 'compact', '--dir', repo, '--out', '../escape.json', '--write', '--json']);
    assert.equal(cliEsc.status, 1);
    assert.equal(fs.existsSync(escapeAbs), false);

    // Opt-in spina check validates .spina/literal-policy.json cleanly when valid, fails closed when corrupted.
    assert.equal(runCheck(repo, { mode: 'dev', only: ['INV_SINGLE_TOKEN_SOT'], skipEvidence: true }).ok, true);
    wf(repo, '.spina/literal-policy.json', '{"schema_version":2,"reasons":{"r":"valid desc"},"sites":{"../bad.swift":[["S","number","1","r"]]}}\n');
    const badCheck = runCheck(repo, { mode: 'dev', only: ['INV_SINGLE_TOKEN_SOT'], skipEvidence: true });
    assert.equal(badCheck.ok, false);
    assert.match(badCheck.errors.join('\n'), /literal-policy/i);

    // runLiteralPolicy direct error when --dry-run and --write are both passed via CLI.
    const bothFlags = runCli(['literal-policy', 'prune', '--dir', repo, '--dry-run', '--write', '--json']);
    assert.equal(bothFlags.status, 2);

    // Symlinked literal-policy.json fails closed.
    fs.unlinkSync(path.join(repo, '.spina/literal-policy.json'));
    fs.symlinkSync(path.join(repo, '.spina/ui-literal-policy.json'), path.join(repo, '.spina/literal-policy.json'));
    const symCheck = runCheck(repo, { mode: 'dev', only: ['INV_SINGLE_TOKEN_SOT'], skipEvidence: true });
    assert.equal(symCheck.ok, false);
    assert.match(symCheck.errors.join('\n'), /symlink/i);
    assert.equal(runLiteralPolicy(repo, loadSpinaConfig(repo).config, { action: 'check', policyPath: '../outside.json' }).ok, false);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
