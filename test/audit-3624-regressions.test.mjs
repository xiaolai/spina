import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { SPINA_VERSION } from '../src/constants.mjs';
import { initProject } from '../src/scaffold.mjs';
import { runGen } from '../src/gen.mjs';
import { runCheck } from '../src/check.mjs';
import { runUpgrade } from '../src/ops.mjs';
import { initCi, readLedger } from '../src/gate.mjs';
import { runImpact } from '../src/impact.mjs';
import { verifyAbi } from '../src/abi.mjs';
import { gitCatFileBatch } from '../src/git.mjs';
import { inventoryRepo, sha256File, sha256String } from '../src/hash.mjs';
import { isCompatLegacy05xBanner, isLockPatchCompatible } from '../src/lifecycle.mjs';
import { foldStrConcat, maskStrings } from '../src/lexer.mjs';
import { collapseWhitespacePreservingStrings, normalizeJsTs } from '../src/classify.mjs';
import { checkPlatformBoundary } from '../src/check-boundary.mjs';
import { checkOneOwnerRatchet } from '../src/check-ratchet.mjs';
import { buildReverseImportGraph } from '../src/ownership.mjs';
import { CHECK_EXPLAIN } from '../src/review-snapshot.mjs';
import {
  checkJournalAppendOnly,
  checkUiChangeAccounted,
  computeIdempotencyKey,
  projectJournal,
  recordJournalEvent,
  runDrift,
} from '../src/journal.mjs';
import { runMigrate } from '../src/migrate.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(HERE, '..', 'bin', 'spina.mjs');

function mkTmp(prefix = 'spina-3624-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function wf(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

function git(root, ...args) {
  return execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();
}

function initGit(root) {
  git(root, 'init', '-b', 'main');
  git(root, 'config', 'user.email', 'test@example.com');
  git(root, 'config', 'user.name', 'Test User');
}

function commitAll(root, msg) {
  git(root, 'add', '-A');
  git(root, 'commit', '-m', msg);
  return git(root, 'rev-parse', 'HEAD');
}

function runCli(args, cwd) {
  return spawnSync(process.execPath, [BIN, ...args], { cwd, encoding: 'utf8' });
}

test('P0-1: isCompatLegacy05xBanner supports 0.5.x -> stable 0.6.0/0.6.x and prereleases while rejecting 0.7.0 / 0.4.x', () => {
  assert.equal(isCompatLegacy05xBanner('0.5.0', '0.6.0'), true);
  assert.equal(isCompatLegacy05xBanner('0.5.1', '0.6.0'), true);
  assert.equal(isCompatLegacy05xBanner('0.5.1', '0.6.4'), true);
  assert.equal(isCompatLegacy05xBanner('0.5.0', '0.6.0-alpha.1'), true);
  assert.equal(isCompatLegacy05xBanner('0.5.0', '0.6.0-rc.1'), true);
  assert.equal(isCompatLegacy05xBanner('0.5.0', '0.7.0'), false);
  assert.equal(isCompatLegacy05xBanner('0.4.9', '0.6.0'), false);
  assert.equal(isCompatLegacy05xBanner('0.5.0', '0.6.0-dev.1'), false);

  const lock050 = {
    lock_schema_version: 2,
    spina_version: '0.5.1',
    contract_sha256: 'a'.repeat(64),
    generated: { 'web/generated/spina-tokens.generated.css': sha256String('old') },
  };
  const lock060 = {
    ...lock050,
    spina_version: '0.6.0',
    generated: { 'web/generated/spina-tokens.generated.css': sha256String('new') },
  };
  assert.equal(isLockPatchCompatible(lock050, lock060, () => true, { allowLegacy05x: true }), true);
  assert.equal(isLockPatchCompatible(lock050, lock060, () => false, { allowLegacy05x: true }), false);
  assert.equal(isLockPatchCompatible(lock050, lock060, () => true, { allowLegacy05x: false }), false);
});

test('P0-2: runMigrate computes matching idempotency_key, stays idempotent on re-run, and skips all-inapplicable caps', () => {
  const root = mkTmp();
  try {
    const ledger = {
      capabilities: [
        {
          id: 'AUTH-01',
          title: 'Sign in flow',
          surfaces: {
            macos: { status: 'shipped' },
            android: { status: 'pending' },
          },
        },
        {
          id: 'LEGACY-NA',
          title: 'Removed surface',
          surfaces: {
            macos: { status: 'not_applicable' },
            android: { status: 'unsupported' },
          },
        },
      ],
    };
    const lp = path.join(root, 'ledger.json');
    wf(root, 'ledger.json', JSON.stringify(ledger, null, 2));

    const first = runMigrate(root, { fromMochieLedger: lp, write: true, now: new Date('2026-12-29T00:00:00Z') });
    assert.equal(first.ok, true, first.errors.join('; '));
    assert.equal(first.reconciled, true);
    assert.equal(first.source_caps, 2);
    assert.equal(first.emitted_caps, 1);
    assert.equal(first.skipped_inapplicable.length, 1);
    assert.equal(first.skipped_inapplicable[0].id, 'LEGACY-NA');
    assert.equal(fs.existsSync(path.join(root, 'contracts/capabilities/LEGACY-NA.json')), false);
    assert.equal(first.baseline_events_count, 1);

    const jDir = path.join(root, '.spina/journal/2026-12');
    const files1 = fs.readdirSync(jDir).filter((f) => f.endsWith('.json'));
    assert.equal(files1.length, 1);
    const ev = JSON.parse(fs.readFileSync(path.join(jDir, files1[0]), 'utf8'));
    const recomputedKey = computeIdempotencyKey({
      kind: ev.kind,
      capability_ids: ev.capability_ids,
      origin_platforms: ev.origin_platforms,
      taxonomy: ev.taxonomy,
      input_blobs: ev.input_blobs,
    });
    assert.equal(ev.idempotency_key, recomputedKey);
    assert.deepEqual(ev.origin_platforms, ['android']);
    assert.deepEqual(ev.input_blobs, { 'migration:source': 'mochie-ledger' });

    // Second run MUST be idempotent (zero duplicate journal events, INV_JOURNAL_APPEND_ONLY passes).
    const second = runMigrate(root, { fromMochieLedger: lp, write: true, now: new Date('2026-12-29T01:00:00Z') });
    assert.equal(second.ok, true);
    assert.equal(second.baseline_events_count, 0);
    assert.equal(second.skipped_existing_events, 1);
    assert.equal(second.written_count, 0);
    assert.equal(fs.readdirSync(jDir).filter((f) => f.endsWith('.json')).length, 1);

    const chk = checkJournalAppendOnly(root, { journal: { enabled: true, dir: '.spina/journal' } });
    assert.equal(chk.ok, true, chk.errors.join('; '));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P0-3: [journal] fails closed without --base in release/strict mode and initCi emits --base + prerelease-safe ref', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'jrel', platforms: ['macos', 'web'] }).ok, true);
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[journal]\nenabled = true\n');
    assert.equal(runGen(root).ok, true);
    initGit(root);
    commitAll(root, 'init');

    const relNoBase = runCheck(root, { mode: 'release', skipEvidence: true });
    assert.equal(relNoBase.invariants.INV_JOURNAL_APPEND_ONLY.ok, false);
    assert.equal(relNoBase.invariants.INV_UI_CHANGE_ACCOUNTED.ok, false);
    assert.equal(relNoBase.invariants.INV_NO_FAKE_WAIVER.ok, false);

    fs.appendFileSync(path.join(root, 'spina.toml'), 'strict = true\n');
    assert.equal(runGen(root).ok, true);
    const strictDevNoBase = runCheck(root, { mode: 'dev', skipEvidence: true });
    assert.equal(strictDevNoBase.invariants.INV_JOURNAL_APPEND_ONLY.ok, false);
    assert.equal(strictDevNoBase.invariants.INV_UI_CHANGE_ACCOUNTED.ok, false);
    assert.equal(strictDevNoBase.invariants.INV_NO_FAKE_WAIVER.ok, false);

    assert.equal(initCi(root, { provider: 'github' }).ok, true);
    const gh = fs.readFileSync(path.join(root, '.github/workflows/spina.yml'), 'utf8');
    assert.match(gh, /--base "\$BASE"/);
    if (SPINA_VERSION.includes('-')) {
      assert.match(gh, /spina\.git#main"/);
      assert.doesNotMatch(gh, /#v0\.6\.0-alpha/);
    }
    assert.equal(initCi(root, { provider: 'legion' }).ok, true);
    const lg = fs.readFileSync(path.join(root, '.legion/verification.yaml'), 'utf8');
    assert.match(lg, /--base/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-1: runCheck({ changedOnly: true, head }) honors head instead of hardcoded HEAD', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'chg', platforms: ['macos', 'web'] }).ok, true);
    initGit(root);
    const c1 = commitAll(root, 'init');
    wf(root, 'README.md', '# doc only\n');
    const c2 = commitAll(root, 'doc');
    // Touch contracts/ in HEAD (c3) — checking c1..c2 MUST NOT see c3!
    const tokPath = path.join(root, 'contracts/tokens.json');
    const tokObj = JSON.parse(fs.readFileSync(tokPath, 'utf8'));
    tokObj.color.accent = { $value: '#112233', $type: 'color' };
    fs.writeFileSync(tokPath, JSON.stringify(tokObj, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);
    commitAll(root, 'tokens change');

    const res = runCheck(root, { mode: 'dev', changedOnly: true, base: c1, head: c2, skipEvidence: true });
    assert.equal(res.impact.head, c2);
    assert.deepEqual(res.impact.changed_files, ['README.md']);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-3: journal eventsStatus, required_by_capability, strict refactor proofs, strictest tier, per-tier WIP breaches, no dead missing_view_evidence', () => {
  const cfg = { platforms: ['macos', 'android'], journal: { enabled: true, strict: true } };
  const evId = '20261228T010000Z-0000000000000001';
  const uiEv = {
    schema_version: 1,
    event_id: evId,
    idempotency_key: `sha256:${'a'.repeat(64)}`,
    kind: 'ui_change',
    created_at: '2026-12-28T01:00:00Z',
    origin_platforms: ['macos'],
    capability_ids: ['CAP-A', 'CAP-B'],
    required_platforms: [],
    required_by_capability: { 'CAP-A': ['android'] },
    taxonomy: ['flow_interaction'],
    summary: 'Capability-scoped obligation check',
    sla_tier: 'P0-MVP',
  };
  const proj = projectJournal('.', cfg, { events: [uiEv], now: new Date('2026-12-28T02:00:00Z') });
  assert.equal(proj.events_status[evId].status, 'OPEN');
  assert.deepEqual(proj.events_status[evId].open_platforms, ['android']);
  assert.equal('missing_view_evidence' in proj.counts, false);
  assert.equal('missing_view_evidence' in proj, false);

  // Strict journal rejects refactor_verified without external receipts.
  const rfEv = {
    schema_version: 1,
    event_id: '20261228T020000Z-0000000000000002',
    idempotency_key: `sha256:${'b'.repeat(64)}`,
    kind: 'refactor_verified',
    created_at: '2026-12-28T02:00:00Z',
    origin_platforms: ['macos'],
    capability_ids: ['CAP-A'],
    evidence_refs: { compiled_artifact_sha256: 'c'.repeat(64) },
    summary: 'Refactor without external receipt',
  };
  const strictProj = projectJournal('.', cfg, { events: [rfEv], now: new Date('2026-12-28T03:00:00Z') });
  assert.equal(strictProj.ok, false);
  assert.ok(strictProj.errors.some((e) => e.includes('ERR_REFACTOR_MISSING_PROOF')));

  // checkUiChangeAccounted respects required_by_capability rather than flat required_platforms.
  const accounted = checkUiChangeAccounted('.', cfg, {
    base: 'HEAD~1',
    classification: {
      ok: true,
      has_ui_change: true,
      errors: [],
      diff_facts: { changed_files: [] },
      obligations: [{ capability_id: 'CAP-A', scope: 'cross_platform', required_platforms: ['android'] }],
    },
    addedJournalPaths: ['.spina/journal/2026-12/ev1.json'],
    journalEvents: [{
      _path: '.spina/journal/2026-12/ev1.json',
      kind: 'ui_change',
      capability_ids: ['CAP-A', 'CAP-B'],
      required_platforms: ['macos', 'android'],
      required_by_capability: { 'CAP-A': ['macos'], 'CAP-B': ['android'] },
    }],
  });
  assert.equal(accounted.ok, false);
  assert.equal(accounted.unaccounted.length, 1);

  // Per-tier WIP breach fails release drift!
  const root = mkTmp();
  try {
    const jDir = path.join(root, '.spina/journal/2026-12');
    fs.mkdirSync(jDir, { recursive: true });
    for (let i = 0; i < 11; i++) {
      const id = `20261228T0100${String(i).padStart(2, '0')}Z-${String(i).padStart(16, '0')}`;
      wf(root, `.spina/journal/2026-12/${id}.json`, JSON.stringify({
        schema_version: 1,
        event_id: id,
        idempotency_key: `sha256:${i.toString(16).padStart(64, '0')}`,
        kind: 'ui_change',
        created_at: '2026-12-28T01:00:00Z',
        origin_platforms: ['macos'],
        capability_ids: ['CAP-P0'],
        required_platforms: ['android'],
        taxonomy: ['flow_interaction'],
        summary: `P0 obligation item ${i}`,
        sla_tier: 'P0-MVP',
      }, null, 2));
    }
    const drift = runDrift(root, { platforms: ['macos', 'android'], journal: { enabled: true, dir: '.spina/journal' } }, {
      mode: 'release',
      now: new Date('2026-12-29T00:00:00Z'),
    });
    assert.equal(drift.ok, false);
    assert.equal(drift.worklist.wip_breaches.length, 1);
    assert.equal(drift.worklist.wip_breaches[0].sla_tier, 'P0-MVP');
    assert.equal(drift.worklist.wip_breaches[0].max_open, 10);
    assert.equal('missing_view_evidence' in drift.worklist, false);
    assert.ok(drift.errors.some((e) => e.includes('INV_WIP_BREACH')));

    // recordJournalEvent selects strictest tier (P0-MVP) and unions taxonomy across obligations.
    initGit(root);
    wf(root, 'spina.toml', 'schema_version = 1\napp_name = "rec"\narchetype = "inproc"\nplatforms = ["macos", "android"]\n[core]\nbridge = "cabi-bytes"\n[ownership]\nenabled = true\nsurface_roots = ["apple", "android"]\n[journal]\nenabled = true\n');
    wf(root, 'contracts/capabilities/AAA-POLISH.json', JSON.stringify({
      schema_version: 1, id: 'AAA-POLISH', scope: 'cross_platform', tier: 'P2-Polish', title: 'Polish capability',
      applicable_platforms: ['macos', 'android'], files: { macos: ['apple/Shared.swift'] },
    }));
    wf(root, 'contracts/capabilities/ZZZ-MVP.json', JSON.stringify({
      schema_version: 1, id: 'ZZZ-MVP', scope: 'cross_platform', tier: 'P0-MVP', title: 'Critical MVP capability',
      applicable_platforms: ['macos', 'android'], files: { macos: ['apple/Shared.swift'] },
    }));
    wf(root, 'apple/Shared.swift', 'let label = "before"\n');
    const baseSha = commitAll(root, 'base');
    wf(root, 'apple/Shared.swift', 'let label = "after"\n');
    const rec = recordJournalEvent(root, {
      platforms: ['macos', 'android'],
      ownership: { enabled: true, surface_roots: ['apple', 'android'], capabilities_dir: 'contracts/capabilities', fanout_cap: 5 },
      journal: { enabled: true, dir: '.spina/journal' },
    }, { base: baseSha, includeWorkingTree: true, summary: 'Shared multi-cap macOS edit', dryRun: true, now: new Date('2026-12-29T00:00:00Z') });
    assert.equal(rec.ok, true, rec.errors.join('; '));
    assert.equal(rec.event.sla_tier, 'P0-MVP');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-5: impact wires Phase 1 invariants and --only skips unrequested Phase 1 execution', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'imp1', platforms: ['macos', 'web'] }).ok, true);
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[ownership]\nenabled = true\nsurface_roots = ["web"]\n[journal]\nenabled = true\n');
    assert.equal(runGen(root).ok, true);
    initGit(root);
    const c1 = commitAll(root, 'init');

    wf(root, '.spina/journal/2026-12/bad.json', '{not valid json');
    const c2 = commitAll(root, 'touch journal');
    const imp = runImpact(root, { base: c1, head: c2 });
    assert.equal(imp.ok, true);
    assert.ok(imp.required_invariants.includes('INV_JOURNAL_APPEND_ONLY'));
    assert.ok(imp.required_invariants.includes('INV_UI_CHANGE_ACCOUNTED'));
    assert.ok(imp.required_invariants.includes('INV_NO_FAKE_WAIVER'));

    // With --only INV_SPINA_CLEAN_GEN, broken journal MUST NOT execute or fail the scoped check.
    const scoped = runCheck(root, { mode: 'dev', only: ['INV_SPINA_CLEAN_GEN'], skipEvidence: true });
    assert.equal(scoped.ok, true, scoped.errors.join('; '));
    assert.equal(scoped.invariants.INV_JOURNAL_APPEND_ONLY.verdict, 'NOT_APPLICABLE');
    assert.equal(scoped.invariants.INV_NO_SILENT_SKIP.verdict, 'NOT_APPLICABLE');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-6: spina abi verify --require <csv> fails closed when a required platform is unprovisioned', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'abireq', platforms: ['macos', 'ios', 'web'] }).ok, true);
    const res = runCli(['abi', 'verify', '--require', 'macos,web', '--dir', root, '--json'], root);
    assert.equal(res.status, 1);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.ok, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-7: gitCatFileBatch handles UTF-8 multibyte text, subdir inventoryRepo respects .gitignore, and readLedger batches', () => {
  const root = mkTmp();
  try {
    initGit(root);
    wf(root, '.gitignore', 'harmony/oh_modules/\n');
    const cjk = '{"title":"你好世界🚀","n":1}\n';
    wf(root, 'spina.lock', cjk);
    wf(root, 'spina.ratchet.json', JSON.stringify({ schema_version: 1, store_files: { 'apple/AStore.swift': 600 } }));
    wf(root, 'harmony/App.ets', 'export class App {}\n');
    wf(root, 'harmony/oh_modules/ignored/Huge.ets', 'export class Ignored {}\n');
    const c1 = commitAll(root, 'c1');

    wf(root, 'spina.ratchet.json', JSON.stringify({ schema_version: 1, store_files: { 'apple/AStore.swift': 550 } }));
    commitAll(root, 'c2');

    const batch = gitCatFileBatch(root, [`${c1}:./spina.lock`, `${c1}:./missing.json`]);
    assert.equal(batch.get(`${c1}:./spina.lock`).text, cjk);
    assert.equal(batch.get(`${c1}:./missing.json`).exists, false);

    const hInv = inventoryRepo(path.join(root, 'harmony'));
    const hRels = hInv.files.map((f) => path.relative(root, f).split(path.sep).join('/'));
    assert.deepEqual(hRels, ['harmony/App.ets']);

    const led = readLedger(root, { limit: 10 });
    assert.equal(led.ok, true, led.errors.join('; '));
    assert.equal(led.events.length, 2);
    assert.equal(led.events[1].ratchet_deltas['store_files.apple/AStore.swift'].delta, -50);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-8: lexer scanInterp/foldStrConcat, ratchet test exclusions, tsconfig paths alias, destructured exports, and CSS/JS fallback regex', () => {
  // JS regex literal containing `}` inside template interpolation must not break delimiter tracking.
  const jsMasked = maskStrings('const s = `${/}/.test(x)}`; const secret = 1;', { lang: 'js' });
  assert.ok(jsMasked.includes('const secret = 1;'));
  assert.ok(jsMasked.includes('/}/.test(x)'));

  // Swift raw string containing `)` inside interpolation must not close early.
  const swiftMasked = maskStrings('let s = "\\(#"a)b"#)" ; let after = 1', { lang: 'swift' });
  assert.ok(swiftMasked.includes('let after = 1'));

  // foldStrConcat handles even backslashes before quote properly.
  const folded = foldStrConcat('"a" + "b\\\\" + \'c"d\'', { lang: 'js' });
  assert.equal(folded, '"ab\\\\c\\"d"');

  // Destructured exports tracked in normalizeJsTs.
  const norm = normalizeJsTs('src/x.ts', 'export const { alpha, beta: gamma } = obj; export const [first] = arr;');
  assert.ok(norm.runtimeExports.has('alpha'));
  assert.ok(norm.runtimeExports.has('gamma'));
  assert.ok(norm.runtimeExports.has('first'));

  // JS regex literal with quote inside fallback whitespace normalizer.
  const cw = collapseWhitespacePreservingStrings("const r = /'/g; const x = 1;", { lang: 'js' });
  assert.ok(cw.includes("x\x1f=\x1f1"));

  // Ratchet ignores expanded test suffixes (Tests.cs, Tests.ets, _tests.rs, .test.mjs).
  const root = mkTmp();
  try {
    wf(root, 'spina.toml', 'schema_version = 1\napp_name = "rt"\narchetype = "inproc"\nplatforms = ["windows", "harmony", "web"]\n[core]\nbridge = "cabi-bytes"\n');
    wf(root, 'contracts/schema_v1.json', '{"schema_version":1,"settings":{}}\n');
    const big = `${'let x = 1;\n'.repeat(550)}`;
    wf(root, 'windows/AppStoreTests.cs', big);
    wf(root, 'harmony/AppStoreTests.ets', big);
    wf(root, 'web/AppStore.test.mjs', big);
    wf(root, 'core/foo_store_tests.rs', big);
    const rt = checkOneOwnerRatchet(root, {
      app_name: 'rt', archetype: 'inproc', platforms: ['windows', 'harmony', 'web'],
      guards: {},
    });
    assert.equal(rt.ok, true, rt.errors.join('; '));

    // tsconfig.json `paths` alias + root package.json resolution.
    wf(root, 'package.json', JSON.stringify({ name: '@app/root', exports: { '.': './web/src/index.ts' } }));
    wf(root, 'tsconfig.json', JSON.stringify({ compilerOptions: { baseUrl: '.', paths: { '@/*': ['web/src/*'] } } }));
    wf(root, 'web/src/components/Btn.tsx', 'export const Btn = () => null;\n');
    wf(root, 'web/src/pages/Home.tsx', 'import { Btn } from "@/components/Btn";\nexport const Home = () => Btn();\n');
    const { reverseDeps } = buildReverseImportGraph(root, ['web/src/components/Btn.tsx', 'web/src/pages/Home.tsx'], {
      allRepoFiles: ['package.json', 'tsconfig.json', 'web/src/components/Btn.tsx', 'web/src/pages/Home.tsx'],
    });
    assert.ok(reverseDeps.get('web/src/components/Btn.tsx')?.has('web/src/pages/Home.tsx'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-9 & P2: secret scanner catches UTF-16 BOM secrets, anchors quantifier rewrite, skips large PNG binaries, and exposes CHECK_EXPLAIN hints', () => {
  const root = mkTmp();
  const fakeLegion = mkTmp('spina-legion-');
  const prevLegion = process.env.LEGION13_ROOT;
  try {
    wf(fakeLegion, 'scripts/secret_patterns.json', JSON.stringify({
      patterns: [
        { name: 'github_token', pattern: 'ghp_[A-Za-z0-9]{6,}|github_pat_[A-Za-z0-9_]{6,}' },
        { name: 'prefixed_rule', pattern: 'pfx_[a-z]{2,}_[A-Za-z0-9]{6,}' },
      ],
    }));
    process.env.LEGION13_ROOT = fakeLegion;

    const fakeTok = `ghp_${'A1b2C3d4E5'.repeat(3)}`;
    // UTF-16 LE BOM text file
    const leBody = Buffer.from(`secret = "${fakeTok}"\n`, 'utf16le');
    wf(root, 'windows/Strings.resw', Buffer.concat([Buffer.from([0xff, 0xfe]), leBody]));
    // Large PNG binary should be skipped cleanly via header probe
    const pngHead = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
    wf(root, 'assets/hero.png', Buffer.concat([pngHead, Buffer.alloc(128 * 1024, 0)]));

    const cfg = { app_name: 'sec', archetype: 'inproc', platforms: ['windows'], guards: { leak_patterns_ref: '$LEGION13_ROOT/scripts/secret_patterns.json' }, core: { bridge: 'cabi-bytes' } };
    const resLe = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(resLe.ok, false);
    assert.ok(resLe.errors.some((e) => e.includes('Strings.resw') && e.includes('github_token')));

    // UTF-16 BE BOM text file
    const beBody = Buffer.from(`secret = "${fakeTok}"\n`, 'utf16le').swap16();
    fs.unlinkSync(path.join(root, 'windows/Strings.resw'));
    wf(root, 'windows/StringsBE.resw', Buffer.concat([Buffer.from([0xfe, 0xff]), beBody]));
    const resBe = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(resBe.ok, false);
    assert.ok(resBe.errors.some((e) => e.includes('StringsBE.resw') && e.includes('github_token')));

    // CHECK_EXPLAIN covers all Phase 0/1 invariants.
    for (const inv of ['INV_SINGLE_TOKEN_SOT', 'INV_UI_OWNERSHIP_COMPLETE', 'INV_JOURNAL_APPEND_ONLY', 'INV_UI_CHANGE_ACCOUNTED', 'INV_NO_FAKE_WAIVER']) {
      assert.equal(typeof CHECK_EXPLAIN[inv], 'string');
      assert.ok(CHECK_EXPLAIN[inv].length > 10);
    }
  } finally {
    if (prevLegion === undefined) delete process.env.LEGION13_ROOT;
    else process.env.LEGION13_ROOT = prevLegion;
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(fakeLegion, { recursive: true, force: true });
  }
});

test('P1-2: runUpgrade --check rejects minor/non-lineage pin mismatch and matches exact pin', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'upgp', platforms: ['macos', 'web'] }).ok, true);
    const tomlPath = path.join(root, 'spina.toml');
    const orig = fs.readFileSync(tomlPath, 'utf8');
    fs.writeFileSync(tomlPath, orig.replace('schema_version = 1', `schema_version = 1\nspina_version = "${SPINA_VERSION}"`));
    const ok = runUpgrade(root, { check: true });
    assert.equal(ok.ok, true, ok.errors.join('; '));

    fs.writeFileSync(tomlPath, orig.replace('schema_version = 1', 'schema_version = 1\nspina_version = "0.4.9"'));
    const bad = runUpgrade(root, { check: true });
    assert.equal(bad.ok, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
