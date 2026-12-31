import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { FORBIDDEN_LOCAL_GENERATORS, SPINA_GENERATOR_ABI_REV } from '../src/kernel/constants.mjs';
import { runCommand } from '../src/cli/main.mjs';
import { loadSpinaConfig } from '../src/kernel/config.mjs';
import { initProject } from '../src/emitters/scaffold.mjs';
import { runGen } from '../src/emitters/gen.mjs';
import { runCheck } from '../src/invariants/check.mjs';
import { runUpgrade } from '../src/cli/ops.mjs';
import { checkSingleTokenSot } from '../src/invariants/token-sot.mjs';
import { checkPlatformBoundary } from '../src/invariants/check-boundary.mjs';
import { buildOwnershipGraph } from '../src/invariants/ownership.mjs';
import { recordJournalEvent, runDrift } from '../src/proofs/journal-ops.mjs';
import { evaluateCellMatrix } from '../src/invariants/cell-matrix.mjs';
import { isPatchBannerEquivalent } from '../src/kernel/lifecycle.mjs';
import { sha256String } from '../src/kernel/hash.mjs';


function mkTmp(prefix = 'spina-3645-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function wf(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function runCli(args, cwd) {
  return runCommand(args, { cwd });
}

test('Stage 0 (1): INV_SINGLE_TOKEN_SOT is strictly NOT_APPLICABLE when tokens="none" without [ui_spec], buckets named palettes/themes, allows summary metadata, and excludes verify-harmonyos.mjs', () => {
  assert.equal(FORBIDDEN_LOCAL_GENERATORS.includes('verify-harmonyos.mjs'), false);
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'optout', platforms: ['macos', 'web'] }).ok, true);
    const tomlPath = path.join(root, 'spina.toml');
    fs.writeFileSync(tomlPath, fs.readFileSync(tomlPath, 'utf8').replace('tokens = "dtcg"', 'tokens = "none"'));
    // Competing legacy token files & forks must NOT trigger INV_SINGLE_TOKEN_SOT when tokens="none" and [ui_spec] is absent.
    wf(root, 'native/tokens/palettes/alabaster-cobalt.json', JSON.stringify({ color: { accent: '#123456' } }));
    wf(root, 'native/tokens/palettes/limestone-terracotta.json', JSON.stringify({ color: { accent: '#654321' } }));
    wf(root, 'contracts/ui-spec/themes/classic/imperium.json', JSON.stringify({ summary: 'Classic dark theme', color: { accent: '#AA0000' } }));
    wf(root, 'contracts/ui-spec/themes/classic/laurel.json', JSON.stringify({ summary: 'Classic green theme', color: { accent: '#00AA00' } }));
    wf(root, 'harmony/scripts/verify-harmonyos.mjs', '// test runner, not generator fork\n');

    const cfgNone = loadSpinaConfig(root).config;
    const sotNone = checkSingleTokenSot(root, cfgNone);
    assert.equal(sotNone.ok, true);
    assert.equal(sotNone.verdict, 'NOT_APPLICABLE');
    assert.equal(sotNone.errors.length, 0);

    // Even when opted into [ui_spec], distinct palettes/themes and `summary` metadata must NOT collide!
    fs.appendFileSync(tomlPath, '\n[ui_spec]\ndir = "contracts/ui-spec"\n');
    const cfgOptIn = loadSpinaConfig(root).config;
    const sotOptIn = checkSingleTokenSot(root, cfgOptIn);
    assert.equal(sotOptIn.ok, true, sotOptIn.errors.join('\n'));
    assert.equal(sotOptIn.duplicates.length, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Stage 0 (2): dynamic cell_matrix covers all invariants including INV_SINGLE_TOKEN_SOT failures (zero silent skips)', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'dynmat', platforms: ['web'] }).ok, true);
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[ui_spec]\ndir = "contracts/ui-spec"\n');
    assert.equal(runGen(root).ok, true);
    // Inject a rogue fork so INV_SINGLE_TOKEN_SOT fails!
    wf(root, 'scripts/gen-ui-spec.mjs', '// rogue fork\n');
    const res = runCheck(root, { mode: 'dev', toolchains: { web: true }, skipEvidence: true });
    assert.equal(res.invariants.INV_SINGLE_TOKEN_SOT.ok, false);
    const cols = new Set(res.cell_matrix.cells.filter((c) => c.axis === 'platform_x_verifier').map((c) => c.col));
    for (const inv of [
      'INV_SPINA_CLEAN_GEN',
      'INV_SINGLE_TOKEN_SOT',
      'INV_ONE_OWNER_RATCHET',
      'INV_RT_AND_WIRING_ISOLATION',
      'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
      'INV_ADAPTIVE_NO_DEVICE_HARDCODE',
      'INV_VARIANCE_HONESTY',
      'INV_CONTRACT_CONSUMPTION',
      'INV_I18N_PARITY',
      'INV_UI_OWNERSHIP_COMPLETE',
      'INV_JOURNAL_APPEND_ONLY',
      'INV_UI_CHANGE_ACCOUNTED',
      'INV_NO_FAKE_WAIVER',
      'INV_PROOF_DIFF_BOUNDED',
      'INV_HERMETIC_GATE',
      'INV_HIG_CONFORMANCE',
      'INV_UX_PARITY',
    ]) {
      assert.ok(cols.has(inv), `missing invariant column ${inv} in cell_matrix`);
    }
    const sotCell = res.cell_matrix.cells.find((c) => c.axis === 'platform_x_verifier' && c.row === 'web' && c.col === 'INV_SINGLE_TOKEN_SOT');
    assert.equal(sotCell.status, 'FAIL');

    // Replaying INV_EVIDENCE_COVERAGE { ok: true, verdict: 'UNPROVISIONED' } must stay UNPROVISIONED (never false PASS).
    const cfgWeb = loadSpinaConfig(root).config;
    const cmEv = evaluateCellMatrix(root, cfgWeb, {
      mode: 'dev',
      toolchains: { web: true },
      runCabi: false,
      invariantResults: {
        ...res.invariants,
        INV_EVIDENCE_COVERAGE: { invariant: 'INV_EVIDENCE_COVERAGE', ok: true, verdict: 'UNPROVISIONED', errors: [] },
      },
    });
    const evCell = cmEv.cells.find((c) => c.axis === 'platform_x_verifier' && c.row === 'web' && c.col === 'INV_EVIDENCE_COVERAGE');
    assert.ok(evCell, 'INV_EVIDENCE_COVERAGE column missing from dynamic cell_matrix');
    assert.equal(evCell.status, 'UNPROVISIONED');
    const evCols = new Set(cmEv.cells.filter((c) => c.axis === 'platform_x_verifier').map((c) => c.col));
    assert.equal(evCols.size, 21);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Stage 0 (3): [i18n] go_embed = true emits deterministic Go embed.go while default false leaves Rust Linux repos untouched', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'goemb', platforms: ['linux'] }).ok, true);
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify({ app: { greeting: '你好，{user}！', title: 'goemb' }, status: { ready: '就绪' } }) + '\n');
    assert.equal(runGen(root).ok, true);
    // Default go_embed = false must NOT emit embed.go (protects tonus/main).
    assert.equal(fs.existsSync(path.join(root, 'linux/generated/po/embed.go')), false);

    // Enable [i18n] go_embed = true -> emits deterministic embed.go passing gen --check!
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[i18n]\ngo_embed = true\n');
    assert.equal(runGen(root).ok, true);
    const embedAbs = path.join(root, 'linux/generated/po/embed.go');
    assert.ok(fs.existsSync(embedAbs));
    const embedText = fs.readFileSync(embedAbs, 'utf8');
    assert.match(embedText, new RegExp(`^// @generated by spina-gen/${SPINA_GENERATOR_ABI_REV} i18n_sha256:[0-9a-f]{64} — DO NOT EDIT`));
    assert.match(embedText, /package po/);
    assert.match(embedText, /import _ "embed"/);
    assert.match(embedText, /\/\/go:embed en\.po\nvar En \[\]byte/);
    assert.match(embedText, /\/\/go:embed zh-Hans\.po\nvar ZhHans \[\]byte/);
    assert.equal(runGen(root, { check: true }).ok, true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Stage 0 (4): cli_secret_flag ignores markdown inline-code compounds and lowercase prose while catching real secrets', () => {
  const root = mkTmp();
  const fakeLegion = mkTmp('spina-legion-');
  const prev = process.env.LEGION13_ROOT;
  try {
    wf(fakeLegion, 'scripts/secret_patterns.json', JSON.stringify({
      patterns: [
        { name: 'cli_secret_flag', regex: '(?<![\\w-])(--?(?:api[-_]?key|token|secret|password)(?:=|\\s+))(?!\\[REDACTED\\])\\S+', flags: 'i' },
      ],
    }));
    process.env.LEGION13_ROOT = fakeLegion;
    const cfg = { app_name: 'sc', archetype: 'inproc', platforms: ['web'], guards: { leak_patterns_ref: '$LEGION13_ROOT/scripts/secret_patterns.json' }, core: { bridge: 'cabi-bytes' } };

    const inlineCompound = `\`0\`-${'token'} streaming`;
    const proseFlag = `--${'token'} value`;
    wf(root, 'docs/audit.md', `Capture empty topic, active ${inlineCompound} turn, and ${proseFlag} prose.\n`);
    const clean = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(clean.ok, true, clean.errors.join('\n'));

    // Real leaks MUST still fail closed (both markdown `=` form and shell mixed-case password)!
    const fakeTok = ['Super', 'Secret', 'Tok9988'].join('');
    const fakePwd = ['hardcoded', 'SecretValue', '123'].join('');
    wf(root, 'docs/leak.md', `Run \`cmd --${'token'}=${fakeTok}\`\n`);
    const leakMd = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(leakMd.ok, false);
    assert.ok(leakMd.errors.some((e) => e.includes('leak.md')));

    fs.unlinkSync(path.join(root, 'docs/leak.md'));
    wf(root, 'scripts/run.sh', `cmd --${'password'} ${fakePwd}\n`);
    const leakSh = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(leakSh.ok, false);
    assert.ok(leakSh.errors.some((e) => e.includes('run.sh')));

    // Backtick single-dash exclusion is scoped strictly to Markdown — source files still fail closed.
    fs.unlinkSync(path.join(root, 'scripts/run.sh'));
    wf(root, 'web/src/snippet.js', `const s = \`0\` + \`-${'token'} ${fakeTok}\`;\n`);
    const leakJs = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(leakJs.ok, false);
    assert.ok(leakJs.errors.some((e) => e.includes('snippet.js')));
  } finally {
    if (prev === undefined) delete process.env.LEGION13_ROOT;
    else process.env.LEGION13_ROOT = prev;
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(fakeLegion, { recursive: true, force: true });
  }
});

test('Stage 0 (5): spina ownership fails closed with ERR_EMPTY_SURFACE_ROOT on non-root/vacuous layouts', () => {
  const root = mkTmp();
  try {
    wf(root, '.spina/spina.toml', 'schema_version = 1\napp_name = "dc"\narchetype = "inproc"\nplatforms = ["macos"]\n[core]\nbridge = "cabi-bytes"\n[paths]\napple = "apps/Apple"\n');
    const cfg = loadSpinaConfig(path.join(root, '.spina')).config;
    const g = buildOwnershipGraph(path.join(root, '.spina'), cfg, { mode: 'dev' });
    assert.equal(g.ok, false);
    assert.ok(g.errors.some((e) => e.includes('ERR_EMPTY_SURFACE_ROOT')), g.errors.join('; '));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Stage 0 (6) & (7): aligned upgrade --check status, deterministic drift worklist (no generated_at), and version-decoupled spina-gen/<rev> banners', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'decoupled', platforms: ['macos', 'web'] }).ok, true);
    const cssRel = 'web/generated/spina-tokens.generated.css';
    const cssText = fs.readFileSync(path.join(root, cssRel), 'utf8');
    assert.match(cssText, new RegExp(`^/\\* @generated by spina-gen/${SPINA_GENERATOR_ABI_REV} tokens_sha256:[0-9a-f]{64} — DO NOT EDIT \\*/`));

    // Legacy 0.5.0 banner matches spina-gen/1 when allowLegacy05x=true and body matches, fails on false or gen rev mismatch!
    const old050 = cssText.replace(`spina-gen/${SPINA_GENERATOR_ABI_REV}`, 'spina 0.5.0');
    const genRev2 = cssText.replace(`spina-gen/${SPINA_GENERATOR_ABI_REV}`, 'spina-gen/2');
    assert.equal(isPatchBannerEquivalent(cssRel, old050, cssText, '0.5.0', '0.6.0', { allowLegacy05x: true }), true);
    assert.equal(isPatchBannerEquivalent(cssRel, old050, cssText, '0.5.0', '0.6.0', { allowLegacy05x: false }), false);
    assert.equal(isPatchBannerEquivalent(cssRel, cssText, genRev2, '0.6.0', '0.6.1', { allowLegacy05x: true }), false);
    assert.equal(isPatchBannerEquivalent(cssRel, `${old050}/* drift */\n`, cssText, '0.5.0', '0.6.0', { allowLegacy05x: true }), false);

    // upgrade --check returns COMPAT_UPGRADE_AVAILABLE on 0.5.x -> 0.6.x (non-opted-in) and BREAKING_UPGRADE_REQUIRED on 0.4.x.
    const lockPath = path.join(root, 'spina.lock');
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    fs.writeFileSync(lockPath, JSON.stringify({ ...lock, spina_version: '0.5.1' }, null, 2) + '\n');
    const compat = runUpgrade(root, { check: true, _cliVersion: '0.6.0' });
    assert.equal(compat.ok, true, compat.errors.join('; '));
    assert.equal(compat.status, 'COMPAT_UPGRADE_AVAILABLE');

    // Opted-in Phase 0 repo with 0.5.1 lock MUST still fail upgrade --check.
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[governance]\nmax_permanent_variances = 5\n');
    const optedFail = runUpgrade(root, { check: true, _cliVersion: '0.6.0' });
    assert.equal(optedFail.ok, false);
    assert.equal(optedFail.status, 'BREAKING_UPGRADE_REQUIRED');

    // Deterministic drift worklist on a POPULATED open-obligation journal omits generated_at and age_hours.
    const popRoot = mkTmp('spina-3645-pop-');
    try {
      wf(popRoot, 'spina.toml', `schema_version = 1\napp_name = "popdrift"\narchetype = "inproc"\nplatforms = ["macos", "web"]\n\n[contracts]\ntokens = "dtcg-extended"\ni18n = "json"\nschema = "json-lossless"\n\n[ownership]\nenabled = true\nsurface_roots = ["apple", "web"]\n\n[journal]\nenabled = true\n`);
      wf(popRoot, 'contracts/tokens.json', JSON.stringify({ space: { $type: 'dimension', sm: { $value: '8px' } } }, null, 2) + '\n');
      wf(popRoot, 'contracts/i18n/en.json', JSON.stringify({ composer: { send: 'Send' } }, null, 2) + '\n');
      wf(popRoot, 'contracts/routes.json', JSON.stringify({ routes: [{ id: 'chat' }] }, null, 2) + '\n');
      wf(popRoot, 'contracts/capabilities/COMP.json', JSON.stringify({
        schema_version: 1,
        id: 'COMP',
        scope: 'cross_platform',
        branch: 'COMPOSER',
        tier: 'P1-Consumer',
        title: 'Composer',
        applicable_platforms: ['macos', 'web'],
        token_groups: ['space'],
        i18n_prefixes: ['composer.'],
        routes: ['chat'],
        files: { macos: ['apple/Sources/ComposerView.swift'], web: ['web/Composer.ts'] },
      }) + '\n');
      wf(popRoot, 'apple/Sources/ComposerView.swift', 'struct ComposerView { let t = "v0" }\n');
      wf(popRoot, 'web/Composer.ts', 'export const t = "v0";\n');
      spawnSync('git', ['init', '-q'], { cwd: popRoot });
      spawnSync('git', ['config', 'user.email', 'test@example.com'], { cwd: popRoot });
      spawnSync('git', ['config', 'user.name', 'Test'], { cwd: popRoot });
      spawnSync('git', ['add', '-A'], { cwd: popRoot });
      spawnSync('git', ['commit', '-qm', 'base'], { cwd: popRoot });
      const baseSha = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: popRoot, encoding: 'utf8' }).stdout.trim();
      wf(popRoot, 'apple/Sources/ComposerView.swift', 'struct ComposerView { let t = "v1" }\n');
      const pcfg = loadSpinaConfig(popRoot).config;
      const rec = recordJournalEvent(popRoot, pcfg, { base: baseSha, includeWorkingTree: true, summary: 'macOS composer v1', now: new Date('2026-12-01T00:00:00Z') });
      assert.equal(rec.ok, true, (rec.errors || []).join('; '));
      const d1 = runDrift(popRoot, pcfg, { now: new Date('2026-12-02T00:00:00Z') });
      const d2 = runDrift(popRoot, pcfg, { now: new Date('2026-12-05T12:34:56Z') });
      assert.ok(d1.worklist.counts.open_obligations > 0);
      assert.equal('generated_at' in d1.worklist, false);
      assert.equal('age_hours' in d1.worklist.by_platform.web.open_obligations[0], false);
      assert.equal(JSON.stringify(d1.worklist), JSON.stringify(d2.worklist));
      assert.equal(sha256String(JSON.stringify(d1.worklist)), sha256String(JSON.stringify(d2.worklist)));
    } finally {
      fs.rmSync(popRoot, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Stage 0 (8): spina check --max-errors caps JSON output errors while --full returns all and invalid values exit 2', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'maxerr', platforms: ['web'] }).ok, true);
    // Create 5 unmapped files in web/ with [ownership] enabled to produce >=5 errors.
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[ownership]\nenabled = true\nsurface_roots = ["web"]\n');
    for (let i = 0; i < 6; i++) wf(root, `web/Unmapped${i}.tsx`, `export const U${i} = () => null;\n`);
    assert.equal(runGen(root).ok, true);

    assert.equal(runCli(['check', '--max-errors', '0', '--dir', root, '--json'], root).status, 2);

    const capped = runCli(['check', '--max-errors', '2', '--dir', root, '--json'], root);
    assert.equal(capped.status, 1);
    const cj = JSON.parse(capped.stdout);
    assert.equal(cj.errors.length, 2);
    assert.equal(cj.errors_truncated, true);
    assert.ok(cj.total_errors >= 6, `expected >=6 total_errors, got ${cj.total_errors}`);
    assert.equal(cj.invariants.INV_UI_OWNERSHIP_COMPLETE.errors.length, 2);
    assert.equal(cj.invariants.INV_UI_OWNERSHIP_COMPLETE.errors_truncated, true);

    const full = runCli(['check', '--full', '--dir', root, '--json'], root);
    assert.equal(full.status, 1);
    const fj = JSON.parse(full.stdout);
    assert.equal(fj.errors.length, cj.total_errors);
    assert.ok(!fj.errors_truncated);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Stage 0A (1): .resw converts printf specifiers (%%, %%d, %@, %d, positional, multi-arg, XML-special) to .NET placeholders while preserving %@ in xcstrings and enforcing %@ parity', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'reswfmt', platforms: ['macos', 'windows'] }).ok, true);
    const enCatalog = {
      app: {
        title: 'ReswFmt',
        pct_only: '100%% ready',
        pct_literal_d: 'literal %%d stays escaped',
        obj_and_int: 'User %@ has %d items',
        positional: '%2$d of %1$@ (%1$lld, %2$.2f)',
        multi_len: '%ld %lld %lu %llu %.2f %s',
        xml_special: '<%@> & %d',
        scena_loaded: 'Loaded %d videos from %@%@',
        scena_vol: 'Vol %d%%',
        scena_reorder: '%2$@ before %1$d',
        scena_skipped: 'No MP4/MOV/M4V videos in %@ (%d other video files like MKV/WEBM skipped — Video Wall uses native AVPlayer tiles)%@',
        mixed_braces: 'Set {x} = %@',
        named_only: 'User channels live in {path}/Channels/.',
      },
    };
    const zhCatalog = {
      app: {
        title: 'ReswFmt',
        pct_only: '100%% 就绪',
        pct_literal_d: '字面量 %%d',
        obj_and_int: '用户 %@ 拥有 %d 项',
        positional: '%1$@ 共 %2$d (%1$lld, %2$.2f)',
        multi_len: '%ld %lld %lu %llu %.2f %s',
        xml_special: '<%@> & %d',
        scena_loaded: '已从 %@%@ 加载 %d 个视频',
        scena_vol: '音量 %d%%',
        scena_reorder: '%1$d 之前为 %2$@',
        scena_skipped: '%@ 中没有 MP4/MOV/M4V 视频（已跳过 %d 个其他视频文件）%@',
        mixed_braces: '设置 {x} = %@',
        named_only: '用户频道保存在 {path}/Channels/。',
      },
    };
    wf(root, 'contracts/i18n/en.json', JSON.stringify(enCatalog, null, 2) + '\n');
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify(zhCatalog, null, 2) + '\n');
    const g = runGen(root);
    assert.equal(g.ok, true, g.errors.join('\n'));

    const reswEn = fs.readFileSync(path.join(root, 'windows/Generated/Strings/en-US/Resources.resw'), 'utf8');
    const reswZh = fs.readFileSync(path.join(root, 'windows/Generated/Strings/zh-Hans/Resources.resw'), 'utf8');
    assert.match(reswEn, /<data name="app_pct_only" xml:space="preserve">\s*<value>100% ready<\/value>/);
    assert.match(reswEn, /<data name="app_pct_literal_d" xml:space="preserve">\s*<value>literal %d stays escaped<\/value>/);
    assert.match(reswEn, /<data name="app_obj_and_int" xml:space="preserve">\s*<value>User \{0\} has \{1\} items<\/value>/);
    assert.match(reswEn, /<data name="app_positional" xml:space="preserve">\s*<value>\{1\} of \{0\} \(\{0\}, \{1\}\)<\/value>/);
    assert.match(reswZh, /<data name="app_positional" xml:space="preserve">\s*<value>\{0\} 共 \{1\} \(\{0\}, \{1\}\)<\/value>/);
    assert.match(reswEn, /<data name="app_multi_len" xml:space="preserve">\s*<value>\{0\} \{1\} \{2\} \{3\} \{4\} \{5\}<\/value>/);
    assert.match(reswEn, /<data name="app_xml_special" xml:space="preserve">\s*<value>&lt;\{0\}&gt; &amp; \{1\}<\/value>/);
    assert.match(reswEn, /<data name="app_scena_loaded" xml:space="preserve">\s*<value>Loaded \{0\} videos from \{1\}\{2\}<\/value>/);
    assert.match(reswEn, /<data name="app_scena_vol" xml:space="preserve">\s*<value>Vol \{0\}%<\/value>/);
    assert.match(reswEn, /<data name="app_scena_reorder" xml:space="preserve">\s*<value>\{1\} before \{0\}<\/value>/);
    assert.match(reswEn, /<data name="app_scena_skipped" xml:space="preserve">\s*<value>No MP4\/MOV\/M4V videos in \{0\} \(\{1\} other video files like MKV\/WEBM skipped — Video Wall uses native AVPlayer tiles\)\{2\}<\/value>/);
    assert.match(reswEn, /<data name="app_mixed_braces" xml:space="preserve">\s*<value>Set \{\{x\}\} = \{0\}<\/value>/);
    assert.match(reswEn, /<data name="app_named_only" xml:space="preserve">\s*<value>User channels live in \{path\}\/Channels\/\.<\/value>/);
    assert.equal(reswEn.includes('%@'), false);
    assert.equal(reswZh.includes('%@'), false);

    // Swift .xcstrings MUST continue preserving %@ and printf specifiers verbatim.
    const xcs = JSON.parse(fs.readFileSync(path.join(root, 'apple/Generated/Localizable.xcstrings'), 'utf8'));
    assert.equal(xcs.strings['app.obj_and_int'].localizations.en.stringUnit.value, 'User %@ has %d items');
    assert.equal(xcs.strings['app.positional'].localizations.en.stringUnit.value, '%2$d of %1$@ (%1$lld, %2$.2f)');

    // %@ parity mismatch across locales MUST fail closed!
    const badZh = structuredClone(zhCatalog);
    badZh.app.obj_and_int = '用户 %s 拥有 %d 项';
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify(badZh, null, 2) + '\n');
    const badGen = runGen(root);
    assert.equal(badGen.ok, false);
    assert.match(badGen.errors.join('\n'), /printf specifier mismatch.*%@/);

    badZh.app.obj_and_int = '用户 拥有 %d 项';
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify(badZh, null, 2) + '\n');
    const missingAtGen = runGen(root);
    assert.equal(missingAtGen.ok, false);
    assert.match(missingAtGen.errors.join('\n'), /printf specifier mismatch.*%@/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
