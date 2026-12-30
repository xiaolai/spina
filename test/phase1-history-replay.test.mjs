import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { checkNoFakeWaiver } from '../src/journal.mjs';
import { rejectBannedCommitTrailers } from '../src/ui-bookkeeping.mjs';
import { runMigrate } from '../src/migrate.mjs';
import { buildReverseImportGraph, resolveSharedPrimitiveOwners } from '../src/ownership.mjs';
import { inventoryRepo } from '../src/hash.mjs';
import { runCheck } from '../src/check.mjs';
import { loadSpinaConfig } from '../src/config.mjs';
import { SPINA_VERSION } from '../src/constants.mjs';
import { buildAllArtifacts } from '../src/gen.mjs';
import { isPatchBannerEquivalent } from '../src/lifecycle.mjs';

const CORPUS_BASE = process.env.SPINA_CORPUS_ROOT || path.join(os.homedir(), 'github/xiaolai/myprojects');
const MC_ROOT = path.join(CORPUS_BASE, 'mochie/clients');
const CL_ROOT = path.join(CORPUS_BASE, 'claviger/main');
const TON_ROOT = path.join(CORPUS_BASE, 'tonus/main');

test('history replay: real mochie-clients os_hig_only GTK4 removal commit is rejected by INV_NO_FAKE_WAIVER', { skip: !fs.existsSync(MC_ROOT) }, () => {
  const raw = execFileSync('git', ['-C', MC_ROOT, 'log', '-n', '300', '--grep=os_hig_only', '--format=%B%x00'], { encoding: 'utf8' });
  const msgs = raw.split('\0').map((s) => s.trim()).filter(Boolean);
  const gtkCommit = msgs.find((m) => /New Topic UI controls/i.test(m));
  assert.ok(gtkCommit, 'expected historical GTK4 New Topic os_hig_only commit in mochie-clients');
  const nw = checkNoFakeWaiver(MC_ROOT, { journal: { enabled: true }, governance: { allow_commit_trailers: false } }, {
    journalEvents: [],
    commitMessages: [gtkCommit],
  });
  assert.equal(nw.ok, false);
  assert.ok(nw.errors.some((e) => e.includes('ERR_BANNED_WAIVER_TRAILER')));
  assert.equal(rejectBannedCommitTrailers([gtkCommit]).ok, false);
});

test('history replay: real mochie-clients & claviger ledgers migrate with zero dropped cells, exact applicability, and preserved drifts', { skip: !fs.existsSync(MC_ROOT) || !fs.existsSync(CL_ROOT) }, () => {
  const mc = runMigrate(MC_ROOT, { fromMochieLedger: path.join(MC_ROOT, 'contracts/feature-parity-ledger.json'), write: false });
  assert.equal(mc.ok, true);
  assert.equal(mc.reconciled, true);
  assert.equal(mc.source_caps, 227);
  assert.equal(mc.emitted_caps, 227);
  assert.equal(mc.source_cells, 2043); // 227 * 9 (8 client surfaces + backend auxiliary surface)
  assert.equal(mc.emitted_cells, 2043);
  assert.ok(mc.open_drifts_count > 0);
  const mcLedger = JSON.parse(fs.readFileSync(path.join(MC_ROOT, 'contracts/feature-parity-ledger.json'), 'utf8'));
  const mcInapp = new Set(['na', 'not_applicable', 'n/a', 'unsupported', 'inapplicable', 'excluded', 'none']);
  const expectedMcDrifts = new Set();
  for (const cap of mcLedger.capabilities) {
    for (const [pk, cell] of Object.entries(cap.surfaces || {})) {
      const st = String(cell?.status ?? cell?.state ?? '').toLowerCase();
      if (st && !['shipped', 'verified', 'pass', 'done', 'complete'].includes(st) && !mcInapp.has(st)) {
        expectedMcDrifts.add(`${cap.id}:${pk}`);
      }
    }
  }
  const actualMcDrifts = new Set(mc.open_drifts.map((d) => `${d.capability_id}:${d.platform}`));
  assert.deepEqual(actualMcDrifts, expectedMcDrifts);

  const cl = runMigrate(CL_ROOT, { fromCapabilityLedger: path.join(CL_ROOT, 'contracts/capability-ledger.json'), write: false });
  assert.equal(cl.ok, true);
  assert.equal(cl.reconciled, true);
  assert.equal(cl.source_caps, 29);
  assert.equal(cl.emitted_caps, 29);
  assert.equal(cl.source_cells, 290);
  assert.equal(cl.emitted_cells, 290);
  const vaultOffline = cl.all_manifests.find((m) => m.id === 'VAULT-OFFLINE-CACHE');
  assert.ok(vaultOffline, 'expected VAULT-OFFLINE-CACHE in claviger ledger');
  assert.equal(vaultOffline.applicable_platforms.includes('web'), false, 'web marked not_applicable must not be in applicable_platforms');
  assert.ok(vaultOffline.inapplicable_platforms?.web, 'web must be retained under inapplicable_platforms');
});

test('history replay: real mochie-ui Card.tsx and tailwind.css resolve transitively via reverse import graph', { skip: !fs.existsSync(MC_ROOT) }, () => {
  const inv = inventoryRepo(MC_ROOT);
  const allRels = inv.files.map((f) => path.relative(MC_ROOT, f).split(path.sep).join('/'));
  const rels = allRels.filter((r) => r.startsWith('packages/mochie-ui/src/') || r.startsWith('web/src/') || r.startsWith('linux/nsh/src/'));
  const ledger = JSON.parse(fs.readFileSync(path.join(MC_ROOT, 'contracts/feature-parity-ledger.json'), 'utf8'));
  const direct = new Map();
  for (const cap of ledger.capabilities) {
    for (const cell of Object.values(cap.surfaces || {})) {
      for (const k of ['view_evidence', 'evidence']) {
        for (const item of cell[k] || []) {
          const f = typeof item === 'string' ? item : item?.file;
          if (typeof f === 'string') {
            if (!direct.has(f)) direct.set(f, new Set());
            direct.get(f).add(cap.id);
          }
        }
      }
    }
  }
  const { reverseDeps } = buildReverseImportGraph(MC_ROOT, rels, {
    sharedRoots: ['packages/mochie-ui/src'],
    directCapMap: direct,
    allRepoFiles: allRels,
  });
  const card = resolveSharedPrimitiveOwners('packages/mochie-ui/src/components/Card.tsx', reverseDeps, direct, 5);
  assert.equal(card.status, 'design_system');
  assert.deepEqual(card.capabilities, ['DESIGN_SYSTEM']);
  assert.equal(card.fanout_capped, true);
  assert.ok(card.reached_capabilities.length > 5);

  const tailwindImporters = reverseDeps.get('packages/mochie-ui/src/styles/tailwind.css');
  assert.ok(tailwindImporters && tailwindImporters.has('web/src/styles/app.css'), 'expected CSS @import reverse edge app.css -> tailwind.css');
});

test('history replay: unmodified tonus stays backward-compatible under Phase 1', { skip: !fs.existsSync(TON_ROOT) }, () => {
  const res = runCheck(TON_ROOT, { mode: 'dev', skipEvidence: true });
  for (const inv of ['INV_UI_OWNERSHIP_COMPLETE', 'INV_JOURNAL_APPEND_ONLY', 'INV_UI_CHANGE_ACCOUNTED', 'INV_NO_FAKE_WAIVER']) {
    assert.equal(res.invariants[inv].verdict, 'NOT_APPLICABLE');
  }
  for (const [name, inv] of Object.entries(res.invariants)) {
    if (name === 'INV_SPINA_CLEAN_GEN' || name === 'INV_NO_SILENT_SKIP') continue;
    assert.notEqual(inv.verdict, 'FAIL', `${name} failed: ${(inv.errors || []).join('; ')}`);
    assert.equal(inv.ok, true, `${name} not ok: ${(inv.errors || []).join('; ')}`);
  }
  const failCells = res.cell_matrix.cells.filter((c) => c.status === 'FAIL');
  assert.ok(failCells.every((c) => c.col === 'INV_SPINA_CLEAN_GEN'), `unexpected FAIL cells: ${JSON.stringify(failCells)}`);

  const cleanGen = res.invariants.INV_SPINA_CLEAN_GEN;
  if (!cleanGen.ok) {
    assert.ok(
      cleanGen.errors.every((e) => /^Byte-diff drift in generated artifact: /.test(e) || e === 'spina.lock is out of sync with contracts/ or lock_schema_version'),
      `unexpected INV_SPINA_CLEAN_GEN errors: ${cleanGen.errors.join('; ')}`,
    );
    const cfg = loadSpinaConfig(TON_ROOT).config;
    const bundle = buildAllArtifacts(TON_ROOT, cfg);
    const outByPath = new Map(bundle.outputs.map((o) => [o.relPath, o.content]));
    const lockVersion = JSON.parse(fs.readFileSync(path.join(TON_ROOT, 'spina.lock'), 'utf8')).spina_version;
    for (const rel of cleanGen.drifted) {
      if (rel === 'spina.lock' || rel === 'linux/generated/spina-tokens.generated.css' || /^windows\/Generated\/Strings\/[^/]+\/Resources\.resw$/.test(rel)) continue;
      let diskText = fs.readFileSync(path.join(TON_ROOT, rel), 'utf8');
      const genText = outByPath.get(rel);
      assert.ok(genText !== undefined, `unexpected drifted artifact not in buildAllArtifacts: ${rel}`);
      if (rel === 'apple/Generated/Localizable.xcstrings') {
        // W1A intentionally omits per-key fallback "spina i18n_sha256:<hex>" comments.
        diskText = diskText.replace(/^\s*"comment": "spina i18n_sha256:[0-9a-f]{64}",\r?\n/gm, '');
        assert.equal(diskText, genText, `unexpected non-comment body drift on ${rel}`);
        continue;
      }
      if (/^android\/generated\/res\/values[^/]*\/strings\.xml$/.test(rel)) {
        // W1A fixes hasUnformattedPercent so escaped %% strings no longer emit bogus formatted="false".
        diskText = diskText.replace(/(<string name="[^"]+") formatted="false"(>[^<]*%%[^<]*<\/string>)/g, '$1$2');
      }
      if (/^linux\/generated\/po\/(?:he|fa|ur)\.po$/.test(rel)) {
        // W1A registers CLDR Plural-Forms headers for he/fa/ur RTL locales.
        diskText = diskText.replace(/"Content-Transfer-Encoding: 8bit\\n"\r?\n\r?\n/, '"Content-Transfer-Encoding: 8bit\\n"\n"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n');
      }
      assert.equal(
        isPatchBannerEquivalent(rel, diskText, genText, lockVersion, SPINA_VERSION, { allowLegacy05x: true }),
        true,
        `unexpected non-banner body drift on ${rel}`,
      );
    }
  }
});
