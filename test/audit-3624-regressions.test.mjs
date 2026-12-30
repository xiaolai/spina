import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { SPINA_VERSION } from '../src/kernel/constants.mjs';
import { runCommand } from '../src/cli/main.mjs';
import { initProject } from '../src/emitters/scaffold.mjs';
import { runGen } from '../src/emitters/gen.mjs';
import { runCheck } from '../src/invariants/check.mjs';
import { runUpgrade } from '../src/cli/ops.mjs';
import { initCi, readLedger } from '../src/proofs/gate.mjs';
import { runImpact } from '../src/proofs/impact.mjs';
import { verifyAbi } from '../src/invariants/abi.mjs';
import { gitCatFileBatch } from '../src/kernel/git.mjs';
import { inventoryRepo, sha256File, sha256String } from '../src/kernel/hash.mjs';
import { isCompatLegacy05xBanner, isLockPatchCompatible } from '../src/kernel/lifecycle.mjs';
import { foldStrConcat, maskStrings } from '../src/kernel/lexer.mjs';
import { collapseWhitespacePreservingStrings, normalizeJsTs } from '../src/invariants/classify.mjs';
import { checkPlatformBoundary } from '../src/invariants/check-boundary.mjs';
import { checkOneOwnerRatchet } from '../src/invariants/check-ratchet.mjs';
import { buildReverseImportGraph } from '../src/invariants/ownership.mjs';
import { CHECK_EXPLAIN } from '../src/proofs/review-snapshot.mjs';
import { checkJournalAppendOnly, computeIdempotencyKey } from '../src/proofs/journal.mjs';
import { checkUiChangeAccounted, projectJournal, recordJournalEvent, runDrift } from '../src/proofs/journal-ops.mjs';
import { runMigrate } from '../src/proofs/migrate.mjs';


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
  return runCommand(args, { cwd });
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
    assert.deepEqual(ev.input_blobs, { 'migration:source': 'mochie-ledger', 'migration:required_platforms': 'android' });

    // Second run MUST be idempotent (zero duplicate journal events, INV_JOURNAL_APPEND_ONLY passes).
    const second = runMigrate(root, { fromMochieLedger: lp, write: true, now: new Date('2026-12-29T01:00:00Z') });
    assert.equal(second.ok, true);
    assert.equal(second.baseline_events_count, 0);
    assert.equal(second.skipped_existing_events, 1);
    assert.equal(second.written_count, 0);
    assert.equal(fs.readdirSync(jDir).filter((f) => f.endsWith('.json')).length, 1);

    // Changed ledger rerun: adding `ios` to AUTH-01 must emit a delta event covering `ios` (never silently drop!).
    ledger.capabilities[0].surfaces.ios = { status: 'pending' };
    wf(root, 'ledger.json', JSON.stringify(ledger, null, 2));
    const third = runMigrate(root, { fromMochieLedger: lp, write: true, now: new Date('2026-12-29T02:00:00Z') });
    assert.equal(third.ok, true, third.errors.join('; '));
    assert.equal(third.baseline_events_count, 1);
    assert.equal(third.skipped_existing_events, 0);
    const proj = projectJournal(root, { platforms: ['macos', 'android', 'ios'], journal: { enabled: true, dir: '.spina/journal' } }, { now: new Date('2026-12-29T03:00:00Z') });
    assert.equal(proj.ok, true, proj.errors.join('; '));
    assert.deepEqual(
      proj.open_obligations.filter((o) => o.capability_id === 'AUTH-01').map((o) => o.platform).sort(),
      ['android', 'ios'],
    );

    // 4th run with the updated ledger skips idempotently.
    const fourth = runMigrate(root, { fromMochieLedger: lp, write: true, now: new Date('2026-12-29T04:00:00Z') });
    assert.equal(fourth.ok, true);
    assert.equal(fourth.baseline_events_count, 0);
    assert.equal(fourth.skipped_existing_events, 1);

    // Close `ios` on AUTH-01, then reopen via ledger rerun -> MUST emit a fresh obligation for `ios`!
    const authOpenIos = proj.open_obligations.find((o) => o.capability_id === 'AUTH-01' && o.platform === 'ios');
    wf(root, '.spina/journal/2026-12/20261229T050000Z-00000000000000CL.json', JSON.stringify({
      schema_version: 1,
      event_id: '20261229T050000Z-00000000000000CL',
      idempotency_key: `sha256:${'f'.repeat(64)}`,
      kind: 'platform_closure',
      created_at: '2026-12-29T05:00:00Z',
      origin_platforms: ['ios'],
      capability_ids: ['AUTH-01'],
      closes_events: [authOpenIos.event_id],
      view_blobs: { 'apple/Auth.swift': 'd'.repeat(64) },
      summary: 'Close AUTH-01 on iOS',
    }, null, 2));
    const reopened = runMigrate(root, { fromMochieLedger: lp, write: true, now: new Date('2026-12-29T06:00:00Z') });
    assert.equal(reopened.ok, true, reopened.errors.join('; '));
    assert.equal(reopened.baseline_events_count, 1);
    const projReopen = projectJournal(root, { platforms: ['macos', 'android', 'ios'], journal: { enabled: true, dir: '.spina/journal' } }, { now: new Date('2026-12-29T07:00:00Z') });
    assert.equal(projReopen.ok, true, projReopen.errors.join('; '));
    assert.deepEqual(
      projReopen.open_obligations.filter((o) => o.capability_id === 'AUTH-01').map((o) => o.platform).sort(),
      ['android', 'ios'],
    );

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
    const gateCmdLine = lg.split('\n').find((l) => l.trim().startsWith('command:') && l.includes('spina gate run'));
    assert.ok(gateCmdLine && gateCmdLine.includes('--base'), `expected executable spina gate run command with --base, got: ${gateCmdLine}`);
    assert.match(gh, /rev-parse --verify --quiet HEAD~1/);
    assert.match(lg, /rev-parse --verify --quiet HEAD~1/);
    // Validate generated Legion policy parses as strict standard YAML.
    execFileSync('ruby', ['-ryaml', '-e', 'YAML.safe_load(STDIN.read)'], { input: lg, stdio: ['pipe', 'pipe', 'pipe'] });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-1: runCheck({ changedOnly: true, head }) honors historical head without leaking working-tree contents', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'chg', platforms: ['macos', 'web'] }).ok, true);
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[ownership]\nenabled = true\nsurface_roots = ["web"]\n[journal]\nenabled = true\n');
    wf(root, 'contracts/capabilities/UI-HOME.json', JSON.stringify({
      schema_version: 1, id: 'UI-HOME', scope: 'cross_platform', title: 'Home screen UI',
      applicable_platforms: ['macos', 'web'], files: { web: ['web/src/App.tsx'] },
    }));
    wf(root, 'web/src/App.tsx', 'export const App = () => "v1";\n');
    assert.equal(runGen(root).ok, true);
    initGit(root);
    const c1 = commitAll(root, 'init');

    // c2 modifies web/src/App.tsx without a journal event.
    wf(root, 'web/src/App.tsx', 'export const App = () => "v2";\n');
    const c2 = commitAll(root, 'ui change without event');

    // c3 (HEAD + working tree) reverts web/src/App.tsx back to v1!
    wf(root, 'web/src/App.tsx', 'export const App = () => "v1";\n');
    commitAll(root, 'revert ui');

    // Verify historical journal validation reads commit B's malformed JSON, NOT HEAD's repaired copy!
    const badEvRel = '.spina/journal/2026-12/20261229T010000Z-0000000000000BAD.json';
    wf(root, badEvRel, '{broken json');
    const cBadJ = commitAll(root, 'bad journal');
    wf(root, badEvRel, JSON.stringify({
      schema_version: 1, event_id: '20261229T010000Z-0000000000000BAD', idempotency_key: `sha256:${'e'.repeat(64)}`,
      kind: 'ui_change', created_at: '2026-12-29T01:00:00Z', origin_platforms: ['web'], capability_ids: ['UI-HOME'],
      taxonomy: ['flow_interaction'], required_platforms: ['macos'], summary: 'Repaired in HEAD only',
    }));
    commitAll(root, 'repair journal in HEAD');
    const histJ = checkJournalAppendOnly(root, { journal: { enabled: true, dir: '.spina/journal' } }, { base: c1, head: cBadJ, includeWorkingTree: false });
    assert.equal(histJ.ok, false);
    assert.ok(histJ.errors.some((e) => e.includes('invalid JSON')));

    const res = runCheck(root, { mode: 'dev', changedOnly: true, base: c1, head: c2, skipEvidence: true });
    assert.equal(res.impact.head, c2);
    assert.deepEqual(res.impact.changed_files, ['web/src/App.tsx']);
    // Must classify c1..c2 blobs (v1 -> v2), NOT working tree (v1 -> v1)!
    assert.equal(res.invariants.INV_UI_CHANGE_ACCOUNTED.ok, false);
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
      applicable_platforms: ['macos', 'android'], files: { macos: ['apple/polish.css'] },
    }));
    wf(root, 'contracts/capabilities/ZZZ-MVP.json', JSON.stringify({
      schema_version: 1, id: 'ZZZ-MVP', scope: 'cross_platform', tier: 'P0-MVP', title: 'Critical MVP capability',
      applicable_platforms: ['macos', 'android'], files: { macos: ['apple/Flow.swift'] },
    }));
    wf(root, 'apple/polish.css', '.btn { color: red; }\n');
    wf(root, 'apple/Flow.swift', 'func nextStep() { navigate() }\n');
    const baseSha = commitAll(root, 'base');
    wf(root, 'apple/polish.css', '.btn { color: blue; }\n');
    wf(root, 'apple/Flow.swift', 'func nextStep() { submit() }\n');
    const rec = recordJournalEvent(root, {
      platforms: ['macos', 'android'],
      ownership: { enabled: true, surface_roots: ['apple', 'android'], capabilities_dir: 'contracts/capabilities', fanout_cap: 5 },
      journal: { enabled: true, dir: '.spina/journal' },
    }, { base: baseSha, includeWorkingTree: true, summary: 'Shared multi-cap macOS edit', dryRun: true, now: new Date('2026-12-29T00:00:00Z') });
    assert.equal(rec.ok, true, rec.errors.join('; '));
    assert.equal(rec.event.sla_tier, 'P0-MVP');
    assert.ok(rec.event.taxonomy.includes('visual_tokens'), `expected visual_tokens in ${rec.event.taxonomy}`);
    assert.ok(rec.event.taxonomy.includes('flow_interaction'), `expected flow_interaction in ${rec.event.taxonomy}`);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-5: impact wires Phase 1/custom infra/shared roots/included contracts; --only validates names & blocks receipts; gate rejects mismatched --head', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'imp1', platforms: ['macos', 'web'] }).ok, true);
    const tomlPath = path.join(root, 'spina.toml');
    const baseToml = fs.readFileSync(tomlPath, 'utf8').replace('[contracts]\n', '[contracts]\ninclude = ["contracts/routes.json"]\n');
    fs.writeFileSync(tomlPath, baseToml + '\n[evidence]\nstrict = true\n[evidence_targets.web_smoke]\ncommand = "true"\nplatform = "web"\nscope = "native"\n[ownership]\nenabled = true\ninfra_file = "contracts/custom-infra.json"\nshared_ui_roots = ["packages/shared-ui"]\n[journal]\nenabled = true\n');
    wf(root, 'contracts/routes.json', '{"routes":[]}\n');
    wf(root, 'contracts/coverage.json', JSON.stringify({
      schema_version: 1,
      strict: true,
      capabilities: [
        {
          id: 'web.home.smoke',
          surface: 'web.home',
          required: true,
          implemented: true,
          evidence_level: 'native',
          scopes: [{ platform: 'web', supported: true, targets: ['web_smoke'] }],
        },
      ],
    }) + '\n');
    wf(root, 'contracts/custom-infra.json', '{"entries":[]}\n');
    wf(root, 'packages/shared-ui/Card.tsx', 'export const Card = () => null;\n');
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

    // Custom infra_file schedules INV_UI_OWNERSHIP_COMPLETE.
    wf(root, 'contracts/custom-infra.json', '{"entries":[{"path":"x"}]}\n');
    const c3 = commitAll(root, 'touch infra');
    assert.ok(runImpact(root, { base: c2, head: c3 }).required_invariants.includes('INV_UI_OWNERSHIP_COMPLETE'));

    // shared_ui_roots triggers ownership + UI accounting even when surface_roots is omitted.
    wf(root, 'packages/shared-ui/Card.tsx', 'export const Card = () => "v2";\n');
    const c4 = commitAll(root, 'touch shared ui');
    const impShared = runImpact(root, { base: c3, head: c4 });
    assert.ok(impShared.required_invariants.includes('INV_UI_OWNERSHIP_COMPLETE'));
    assert.ok(impShared.required_invariants.includes('INV_UI_CHANGE_ACCOUNTED'));

    // Included contracts/routes.json still triggers INV_SPINA_CLEAN_GEN!
    wf(root, 'contracts/routes.json', '{"routes":["/home"]}\n');
    const c5 = commitAll(root, 'touch routes');
    assert.ok(runImpact(root, { base: c4, head: c5 }).required_invariants.includes('INV_SPINA_CLEAN_GEN'));

    // With --only INV_SPINA_CLEAN_GEN, broken journal MUST NOT execute or fail the scoped check.
    const scoped = runCheck(root, { mode: 'dev', only: ['INV_SPINA_CLEAN_GEN'], skipEvidence: true });
    assert.equal(scoped.invariants.INV_JOURNAL_APPEND_ONLY.verdict, 'NOT_APPLICABLE');
    assert.equal(scoped.invariants.INV_NO_SILENT_SKIP.verdict, 'NOT_APPLICABLE');

    // Unknown --only name fails closed (CLI exit 2 & runCheck ok=false).
    const badOnlyCli = runCli(['check', '--only', 'INV_CLEAN_GEN', '--dir', root, '--json'], root);
    assert.equal(badOnlyCli.status, 2);
    assert.equal(runCheck(root, { mode: 'dev', only: ['INV_CLEAN_GEN'], skipEvidence: true }).ok, false);

    // --only + --receipt is forbidden (exit 2).
    const onlyRecCli = runCli(['check', '--only', 'INV_SPINA_CLEAN_GEN', '--receipt', path.join(root, 'r.json'), '--dir', root, '--json'], root);
    assert.equal(onlyRecCli.status, 2);

    // Explicit --evidence-receipts MUST still fail closed reading the supplied path even when changed-only scope has 0 invariants.
    const evMiss = runCheck(root, { mode: 'dev', changedOnly: true, base: c5, head: c5, evidenceReceiptsPath: path.join(root, 'missing-receipts.json') });
    assert.equal(evMiss.ok, false);
    assert.equal(evMiss.invariants.INV_EVIDENCE_COVERAGE.ok, false);
    assert.ok(evMiss.invariants.INV_EVIDENCE_COVERAGE.errors.some((e) => /missing-receipts\.json/.test(e)), evMiss.invariants.INV_EVIDENCE_COVERAGE.errors.join('; '));

    // gate run --head <older commit> while HEAD is newer MUST fail closed.
    const badGate = runCli(['gate', 'run', '--mode', 'release', '--base', c1, '--head', c2, '--dir', root, '--json'], root);
    assert.equal(badGate.status, 1);
    assert.match(badGate.stdout, /must match checked-out HEAD/);

    // check --receipt --head <older commit> while HEAD is newer MUST fail closed.
    const badChkRec = runCli(['check', '--mode', 'dev', '--base', c1, '--head', c2, '--receipt', path.join(root, 'bad.json'), '--dir', root, '--json'], root);
    assert.equal(badChkRec.status, 1);
    assert.match(badChkRec.stdout, /must match checked-out HEAD/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-6: spina abi verify --require <csv> passes on verified partial manifest and fails specifically on missing required platform', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'abireq', platforms: ['macos', 'web'] }).ok, true);
    const built = runCli(['abi', 'build', '--platforms', 'web', '--dir', root, '--json'], root);
    assert.equal(built.status, 0, built.stdout + built.stderr);

    // Ordinary verify passes with macos unprovisioned.
    const base = runCli(['abi', 'verify', '--dir', root, '--json'], root);
    assert.equal(base.status, 0, base.stdout);
    assert.deepEqual(JSON.parse(base.stdout).verified, ['web']);

    // --require web passes; --require web,macos fails with exit code 3 (unprovisioned) citing macos.
    assert.equal(runCli(['abi', 'verify', '--require', 'web', '--dir', root, '--json'], root).status, 0);
    const fail = runCli(['abi', 'verify', '--require', 'web,macos', '--dir', root, '--json'], root);
    assert.equal(fail.status, 3);
    const parsed = JSON.parse(fail.stdout);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.exit_code, 3);
    assert.ok(parsed.errors.some((e) => e.includes('Required platform "macos" is not ABI-verified')));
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

    const hInv = inventoryRepo(path.join(root, 'harmony'), { respectParentGit: true });
    const hRels = hInv.files.map((f) => path.relative(root, f).split(path.sep).join('/'));
    assert.deepEqual(hRels, ['harmony/App.ets']);

    const led = readLedger(root, { limit: 10 });
    assert.equal(led.ok, true, led.errors.join('; '));
    assert.equal(led.events.length, 2);
    assert.equal(led.events[1].ratchet_deltas['store_files.apple/AStore.swift'].delta, -50);

    // Failed git blob batch read inside runClassify must FAIL CLOSED (never classify UI change as noise).
    wf(root, 'spina.toml', 'schema_version = 1\napp_name = "cf"\narchetype = "inproc"\nplatforms = ["web", "macos"]\n[core]\nbridge = "cabi-bytes"\n[ownership]\nenabled = true\nsurface_roots = ["web"]\n[journal]\nenabled = true\n');
    wf(root, 'contracts/capabilities/UI-01.json', JSON.stringify({
      schema_version: 1, id: 'UI-01', scope: 'cross_platform', title: 'UI capability',
      applicable_platforms: ['web', 'macos'], files: { web: ['web/App.tsx'] },
    }));
    wf(root, 'web/App.tsx', 'export const App = () => "v1";\n');
    const cb1 = commitAll(root, 'ui v1');
    wf(root, 'web/App.tsx', 'export const App = () => "v2";\n');
    const cb2 = commitAll(root, 'ui v2');
    // Corrupt one object so `git cat-file --batch` fails deterministically.
    const blobOid = git(root, 'rev-parse', `${cb1}:web/App.tsx`);
    const objPath = path.join(root, '.git/objects', blobOid.slice(0, 2), blobOid.slice(2));
    fs.chmodSync(objPath, 0o644);
    fs.writeFileSync(objPath, Buffer.from('corrupt'));
    const clsFail = runCheck(root, { mode: 'dev', only: ['INV_UI_CHANGE_ACCOUNTED'], base: cb1, head: cb2, skipEvidence: true });
    assert.equal(clsFail.invariants.INV_UI_CHANGE_ACCOUNTED.ok, false);
    assert.ok(clsFail.invariants.INV_UI_CHANGE_ACCOUNTED.errors.some((e) => /git blob|cat-file/i.test(e)), clsFail.invariants.INV_UI_CHANGE_ACCOUNTED.errors.join('; '));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-8: lexer scanInterp/foldStrConcat, ratchet test exclusions, tsconfig paths alias, destructured exports, and CSS/JS fallback regex', () => {
  // JS regex literal containing `}` inside template interpolation must not break delimiter tracking.
  const jsMasked = maskStrings('const s = `${/}/.test(x)}`; const secret = 1;', { lang: 'js' });
  assert.ok(jsMasked.includes('const secret = 1;'));
  assert.ok(jsMasked.includes('/}/.test(x)'));

  // Swift raw string containing unmatched quote + `)` inside interpolation must not close early.
  const swiftMasked = maskStrings('let s = "a \\(#"x")y"#)" ; let after = 1', { lang: 'swift' });
  assert.ok(swiftMasked.includes('let after = 1'));

  // foldStrConcat handles two backslashes immediately before `"` inside next.val (even count -> must escape `"`).
  const folded = foldStrConcat('"a" + \'b\\\\"c\'', { lang: 'js' });
  assert.equal(folded, '"ab\\\\\\"c"');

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

    // tsconfig.json `paths` alias + root package.json resolution (both exercised!).
    wf(root, 'package.json', JSON.stringify({ name: '@app/root', exports: { '.': './web/src/index.ts' } }));
    wf(root, 'tsconfig.json', JSON.stringify({ compilerOptions: { baseUrl: '.', paths: { '@/*': ['web/src/*'] } } }));
    wf(root, 'web/src/index.ts', 'export const rootVal = 1;\n');
    wf(root, 'web/src/components/Btn.tsx', 'export const Btn = () => null;\n');
    wf(root, 'web/src/pages/Home.tsx', 'import { Btn } from "@/components/Btn";\nimport { rootVal } from "@app/root";\nexport const Home = () => [Btn(), rootVal];\n');
    const { reverseDeps } = buildReverseImportGraph(root, ['web/src/index.ts', 'web/src/components/Btn.tsx', 'web/src/pages/Home.tsx'], {
      allRepoFiles: ['package.json', 'tsconfig.json', 'web/src/index.ts', 'web/src/components/Btn.tsx', 'web/src/pages/Home.tsx'],
    });
    assert.ok(reverseDeps.get('web/src/components/Btn.tsx')?.has('web/src/pages/Home.tsx'));
    assert.ok(reverseDeps.get('web/src/index.ts')?.has('web/src/pages/Home.tsx'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('P1-9 & P2: secret scanner catches UTF-16 BOM secrets, anchors quantifier rewrite, scans >32MB text, skips binaries, and exposes CHECK_EXPLAIN hints', () => {
  const root = mkTmp();
  const fakeLegion = mkTmp('spina-legion-');
  const prevLegion = process.env.LEGION13_ROOT;
  try {
    // Use rule name in SOURCE_MIN_LEN_BY_RULE (`github_token`, minLen=20) with prefix `{2,}` and branch-end `{6,}`!
    wf(fakeLegion, 'scripts/secret_patterns.json', JSON.stringify({
      patterns: [
        { name: 'github_token', pattern: 'pfx_[a-z]{2,}_[A-Za-z0-9]{6,}|ghp_[A-Za-z0-9]{6,}' },
      ],
    }));
    process.env.LEGION13_ROOT = fakeLegion;

    const shortTok = 'pfx_ab_1234567890'; // 10 chars < 20 -> must NOT match after trailing {6,} -> {20,}
    const fullTok = 'pfx_ab_12345678901234567890'; // 20 chars, prefix `{2,}` NOT bumped -> MUST match!
    const fakeTok = `ghp_${'A1b2C3d4E5'.repeat(3)}`;
    const cfg = { app_name: 'sec', archetype: 'inproc', platforms: ['windows'], guards: { leak_patterns_ref: '$LEGION13_ROOT/scripts/secret_patterns.json' }, core: { bridge: 'cabi-bytes' } };

    wf(root, 'windows/short.txt', `x = "${shortTok}"\n`);
    assert.equal(checkPlatformBoundary(root, cfg, { mode: 'dev' }).ok, true);
    wf(root, 'windows/short.txt', `x = "${fullTok}"\n`);
    const pfxHit = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(pfxHit.ok, false);
    assert.ok(pfxHit.errors.some((e) => e.includes('short.txt') && e.includes('github_token')));
    fs.unlinkSync(path.join(root, 'windows/short.txt'));

    // UTF-16 LE BOM text file
    const leBody = Buffer.from(`secret = "${fakeTok}"\n`, 'utf16le');
    wf(root, 'windows/Strings.resw', Buffer.concat([Buffer.from([0xff, 0xfe]), leBody]));
    // Large PNG binary containing a synthetic token MUST be skipped cleanly via header probe.
    const pngHead = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
    const pngPayload = Buffer.concat([pngHead, Buffer.alloc(128 * 1024, 0)]);
    pngPayload.write(fakeTok, 4096, 'utf8');
    wf(root, 'assets/hero.png', pngPayload);

    const resLe = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(resLe.ok, false);
    assert.ok(resLe.errors.some((e) => e.includes('Strings.resw') && e.includes('github_token')));
    assert.equal(resLe.errors.some((e) => e.includes('hero.png')), false, 'binary PNG containing fakeTok must be skipped');

    // UTF-16 BE BOM text file
    const beBody = Buffer.from(`secret = "${fakeTok}"\n`, 'utf16le').swap16();
    fs.unlinkSync(path.join(root, 'windows/Strings.resw'));
    wf(root, 'windows/StringsBE.resw', Buffer.concat([Buffer.from([0xfe, 0xff]), beBody]));
    const resBe = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(resBe.ok, false);
    assert.ok(resBe.errors.some((e) => e.includes('StringsBE.resw') && e.includes('github_token')));
    fs.unlinkSync(path.join(root, 'windows/StringsBE.resw'));

    // >32 MB text file with secret past chunk boundary (offset 32.5 MB)
    const bigTxt = Buffer.alloc(33 * 1024 * 1024, 0x20);
    bigTxt.write(fakeTok, 32 * 1024 * 1024 + 512 * 1024, 'utf8');
    wf(root, 'windows/huge.log', bigTxt);
    const resHuge = checkPlatformBoundary(root, cfg, { mode: 'dev' });
    assert.equal(resHuge.ok, false);
    assert.ok(resHuge.errors.some((e) => e.includes('huge.log') && e.includes('github_token')));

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

test('P1-2: runUpgrade --check allows same-major.minor patch skew with warning and rejects minor drift', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'upgp', platforms: ['macos', 'web'] }).ok, true);
    const tomlPath = path.join(root, 'spina.toml');
    const lockPath = path.join(root, 'spina.lock');
    const orig = fs.readFileSync(tomlPath, 'utf8');
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));

    // Tonus-shape: spina.toml pin 0.5.0 + spina.lock 0.5.1 under CLI 0.5.1 -> PASS with warning!
    fs.writeFileSync(tomlPath, orig.replace('schema_version = 1', 'schema_version = 1\nspina_version = "0.5.0"'));
    fs.writeFileSync(lockPath, JSON.stringify({ ...lock, spina_version: '0.5.1' }, null, 2) + '\n');
    const patchOk = runUpgrade(root, { check: true, _cliVersion: '0.5.1' });
    assert.equal(patchOk.ok, true, patchOk.errors.join('; '));
    assert.ok(patchOk.warnings.some((w) => w.includes('0.5.0') && w.includes('0.5.1')));

    // Compatible 0.5.x -> 0.6.0 (no Phase 0 opt-in) returns ok=true with COMPAT_UPGRADE_AVAILABLE!
    const compatOk = runUpgrade(root, { check: true, _cliVersion: '0.6.0' });
    assert.equal(compatOk.ok, true, compatOk.errors.join('; '));
    assert.equal(compatOk.status, 'COMPAT_UPGRADE_AVAILABLE');

    // Incompatible 0.4.x -> 0.6.0 returns ok=false with BREAKING_UPGRADE_REQUIRED!
    fs.writeFileSync(tomlPath, orig.replace('schema_version = 1', 'schema_version = 1\nspina_version = "0.4.9"'));
    fs.writeFileSync(lockPath, JSON.stringify({ ...lock, spina_version: '0.4.9' }, null, 2) + '\n');
    const badMinor = runUpgrade(root, { check: true, _cliVersion: '0.6.0' });
    assert.equal(badMinor.ok, false);
    assert.equal(badMinor.status, 'BREAKING_UPGRADE_REQUIRED');

    // Exact match passes with zero warnings.
    fs.writeFileSync(tomlPath, orig.replace('schema_version = 1', `schema_version = 1\nspina_version = "${SPINA_VERSION}"`));
    fs.writeFileSync(lockPath, JSON.stringify(lock, null, 2) + '\n');
    const exactOk = runUpgrade(root, { check: true });
    assert.equal(exactOk.ok, true, exactOk.errors.join('; '));
    assert.equal(exactOk.warnings.length, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
