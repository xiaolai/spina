import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { initProject } from '../src/emitters/scaffold.mjs';
import { loadSpinaConfig, validateAndExpandConfig } from '../src/kernel/config.mjs';
import { parseToml } from '../src/kernel/toml.mjs';
import { formatSpinaToml } from '../src/kernel/hash.mjs';
import { runGen } from '../src/emitters/gen.mjs';
import { runCheck } from '../src/invariants/check.mjs';
import { checkFaberHig, splitCommandArgs } from '../src/invariants/faber-hig.mjs';
import { checkUxParity } from '../src/invariants/ux-parity.mjs';

function mkTmp(prefix = 'spina-book3-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function wf(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
}

test('Book 3 S1: [faber] config defaults, validation, and TOML round-trip', () => {
  const baseToml = [
    'schema_version = 1',
    'app_name = "book3-cfg"',
    'archetype = "inproc"',
    'platforms = ["macos", "web"]',
    '',
  ].join('\n');

  const def = validateAndExpandConfig(parseToml(baseToml));
  assert.equal(def.ok, true, def.errors.join('\n'));
  assert.deepEqual(def.config.faber, {
    enabled: false,
    audit_cmd: 'faber audit --static --json',
    require_full: false,
  });
  assert.equal(Object.hasOwn(def.config.faber, 'max_suppressions'), false);
  assert.equal(formatSpinaToml(def.config).includes('[faber]'), false);

  const fullToml = baseToml + [
    '[faber]',
    'enabled = true',
    'audit_cmd = "faber check --json"',
    'max_suppressions = 0',
    'require_full = true',
    '',
  ].join('\n');
  const full = validateAndExpandConfig(parseToml(fullToml));
  assert.equal(full.ok, true, full.errors.join('\n'));
  assert.deepEqual(full.config.faber, {
    enabled: true,
    audit_cmd: 'faber check --json',
    max_suppressions: 0,
    require_full: true,
  });
  const rt = validateAndExpandConfig(parseToml(formatSpinaToml(full.config)));
  assert.equal(rt.ok, true, rt.errors.join('\n'));
  assert.deepEqual(rt.config.faber, full.config.faber);

  // Present [faber] table without enabled defaults enabled=false (opt-in safe).
  const tableOnly = validateAndExpandConfig(parseToml(baseToml + '[faber]\nmax_suppressions = 2\n'));
  assert.equal(tableOnly.ok, true, tableOnly.errors.join('\n'));
  assert.equal(tableOnly.config.faber.enabled, false);
  assert.equal(tableOnly.config.faber.max_suppressions, 2);

  // Reject bad types and negative max_suppressions / unknown keys.
  assert.equal(validateAndExpandConfig(parseToml(baseToml + '[faber]\nenabled = "yes"\n')).ok, false);
  assert.equal(validateAndExpandConfig(parseToml(baseToml + '[faber]\nmax_suppressions = -1\n')).ok, false);
  assert.throws(() => parseToml(baseToml + '[faber]\nmax_suppressions = 1.5\n'), /Invalid TOML value/);
  assert.equal(validateAndExpandConfig({ ...parseToml(baseToml), faber: { max_suppressions: 1.5 } }).ok, false);
  assert.equal(validateAndExpandConfig(parseToml(baseToml + '[faber]\nrequire_full = 1\n')).ok, false);
  assert.equal(validateAndExpandConfig(parseToml(baseToml + '[faber]\naudit_cmd = ""\n')).ok, false);
  assert.equal(validateAndExpandConfig(parseToml(baseToml + '[faber]\nextra = true\n')).ok, false);
});

test('Book 3 S1: splitCommandArgs parses quotes safely without shell interpolation', () => {
  assert.deepEqual(splitCommandArgs('faber audit --static --json'), {
    ok: true,
    bin: 'faber',
    args: ['audit', '--static', '--json'],
  });
  assert.deepEqual(splitCommandArgs('faber audit "my dir" \'--platform\' web'), {
    ok: true,
    bin: 'faber',
    args: ['audit', 'my dir', '--platform', 'web'],
  });
  assert.equal(splitCommandArgs('faber "unterminated').ok, false);
  assert.equal(splitCommandArgs('   ').ok, false);
});

test('Book 3 S1: INV_HIG_CONFORMANCE verdicts across disabled, ENOENT, HIG error, suppression overflow, partial coverage, and clean full report', () => {
  const root = mkTmp('spina-b3-hig-');
  try {
    assert.equal(initProject(root, { name: 'b3-hig', platforms: ['macos', 'web'] }).ok, true);
    assert.equal(runGen(root).ok, true);

    // 1. Disabled by default -> NOT_APPLICABLE
    const cfgOff = loadSpinaConfig(root).config;
    const offRes = checkFaberHig(root, cfgOff);
    assert.equal(offRes.ok, true);
    assert.equal(offRes.verdict, 'NOT_APPLICABLE');

    const runOff = runCheck(root, { mode: 'dev' });
    assert.equal(runOff.invariants.INV_HIG_CONFORMANCE.verdict, 'NOT_APPLICABLE');

    // Enable [faber]
    wf(root, 'spina.toml', fs.readFileSync(path.join(root, 'spina.toml'), 'utf8') + '\n[faber]\nenabled = true\nmax_suppressions = 1\nrequire_full = true\n');
    const cfgOn = loadSpinaConfig(root).config;

    // 2. Binary missing (ENOENT) -> honest UNPROVISIONED (never fake PASS)
    const missingRes = checkFaberHig(root, cfgOn, {
      runner: () => ({ status: null, stdout: '', stderr: '', error: Object.assign(new Error('ENOENT'), { code: 'ENOENT' }) }),
    });
    assert.equal(missingRes.verdict, 'UNPROVISIONED');
    assert.equal(missingRes.missing_toolchain, 'faber');
    assert.equal(missingRes.skipped_reason, undefined);

    // Verify cell_matrix surfaces UNPROVISIONED honestly in dev and fails closed in release.
    const devMissing = runCheck(root, {
      mode: 'dev',
      toolchains: { macos: true, web: true },
      faberRunner: () => ({ status: null, stdout: '', stderr: '', error: Object.assign(new Error('ENOENT'), { code: 'ENOENT' }) }),
    });
    assert.equal(devMissing.invariants.INV_HIG_CONFORMANCE.verdict, 'UNPROVISIONED');
    assert.equal(devMissing.cell_matrix.verdict, 'UNPROVISIONED');
    assert.ok(devMissing.cell_matrix.counts.unprovisioned >= 2);
    const higDevCell = devMissing.cell_matrix.cells.find((c) => c.axis === 'platform_x_verifier' && c.col === 'INV_HIG_CONFORMANCE');
    assert.equal(higDevCell?.status, 'UNPROVISIONED');

    const relMissing = runCheck(root, {
      mode: 'release',
      toolchains: { macos: true, web: true },
      faberRunner: () => ({ status: null, stdout: '', stderr: '', error: Object.assign(new Error('ENOENT'), { code: 'ENOENT' }) }),
    });
    assert.equal(relMissing.cell_matrix.verdict, 'FAIL');
    const higRelCell = relMissing.cell_matrix.cells.find((c) => c.axis === 'platform_x_verifier' && c.col === 'INV_HIG_CONFORMANCE');
    assert.equal(higRelCell?.status, 'UNPROVISIONED');

    // 3. Error-level HIG finding -> FAIL (even when runner exits 1 with valid JSON stdout)
    const errReport = {
      status: 'FAIL',
      exitCode: 1,
      coverageStatus: 'FULL',
      findings: [{ ruleId: 'web.a11y.img-no-alt', severity: 'error', path: 'index.html', line: 4, message: 'img missing alt' }],
      suppressionBudget: { totalSuppressed: 0, exceeded: false },
    };
    const errRes = checkFaberHig(root, cfgOn, {
      runner: () => ({ status: 1, stdout: JSON.stringify(errReport), stderr: '' }),
    });
    assert.equal(errRes.ok, false);
    assert.equal(errRes.verdict, 'FAIL');
    assert.match(errRes.errors.join('\n'), /web\.a11y\.img-no-alt/);

    // 4. Suppression overflow via max_suppressions -> FAIL (suppressionBudget and suppressionSummary forms)
    const supRes = checkFaberHig(root, cfgOn, {
      report: {
        status: 'PASS',
        coverageStatus: 'FULL',
        findings: [],
        suppressionBudget: { totalSuppressed: 2, exceeded: false },
      },
    });
    assert.equal(supRes.ok, false);
    assert.equal(supRes.verdict, 'FAIL');
    assert.match(supRes.errors.join('\n'), /max_suppressions \(1\)/);

    const supSummaryRes = checkFaberHig(root, cfgOn, {
      report: {
        status: 'PASS',
        coverageStatus: 'FULL',
        findings: [],
        suppressionSummary: { total: 3, exceeded: true },
      },
    });
    assert.equal(supSummaryRes.ok, false);
    assert.equal(supSummaryRes.verdict, 'FAIL');
    assert.match(supSummaryRes.errors.join('\n'), /budget exceeded/);

    // 5. require_full = true with partial coverage -> FAIL
    const partialRes = checkFaberHig(root, cfgOn, {
      report: {
        status: 'PASS',
        coverageStatus: 'STATIC_ONLY_PARTIAL',
        findings: [],
        suppressionBudget: { totalSuppressed: 0, exceeded: false },
      },
    });
    assert.equal(partialRes.ok, false);
    assert.equal(partialRes.verdict, 'FAIL');
    assert.match(partialRes.errors.join('\n'), /STATIC_ONLY_PARTIAL.*FULL/);

    // 6. Clean FULL report within suppression budget -> PASS
    const passRes = checkFaberHig(root, cfgOn, {
      report: {
        status: 'PASS',
        coverageStatus: 'FULL',
        findings: [{ ruleId: 'web.style.hint', severity: 'warning', path: 'app.css', line: 2, message: 'advisory' }],
        suppressionBudget: { totalSuppressed: 1, exceeded: false },
      },
    });
    assert.equal(passRes.ok, true);
    assert.equal(passRes.verdict, 'PASS');
    assert.equal(passRes.coverage_status, 'FULL');
    assert.equal(passRes.suppressed_count, 1);

    // 7. Invalid JSON stdout -> FAIL (never fake PASS)
    const badJsonRes = checkFaberHig(root, cfgOn, {
      runner: () => ({ status: 0, stdout: 'not-json', stderr: '' }),
    });
    assert.equal(badJsonRes.ok, false);
    assert.equal(badJsonRes.verdict, 'FAIL');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Book 3 S2: INV_UX_PARITY across absent, valid, missing shortcut binding, unknown variance_id, and duplicate action ID', () => {
  const root = mkTmp('spina-b3-ux-');
  try {
    assert.equal(initProject(root, { name: 'b3-ux', platforms: ['macos', 'windows', 'linux'] }).ok, true);
    assert.equal(runGen(root).ok, true);
    const cfg = loadSpinaConfig(root).config;

    // 1. Absent capabilities dir -> NOT_APPLICABLE
    const absentRes = checkUxParity(root, cfg);
    assert.equal(absentRes.ok, true);
    assert.equal(absentRes.verdict, 'NOT_APPLICABLE');

    // Existing capability without actions/states/shortcuts -> still NOT_APPLICABLE
    wf(root, 'contracts/capabilities/LEGACY.json', JSON.stringify({
      schema_version: 1,
      id: 'LEGACY',
      title: 'Legacy capability',
      applicable_platforms: ['macos', 'windows', 'linux'],
    }, null, 2));
    assert.equal(checkUxParity(root, cfg).verdict, 'NOT_APPLICABLE');

    // Valid variances.json for waivers
    wf(root, 'contracts/variances.json', JSON.stringify({
      schema_version: 1,
      variances: [{
        id: 'linux-no-shortcut-save',
        platform: 'linux',
        files: ['linux/src/main.rs'],
        contract_key: 'shortcut.save',
        reason: 'Linux CLI variant defers global hotkey binding until GTK shell lands',
        permanent: false,
        review_by: '2099-01-01',
      }],
    }, null, 2));

    // 2. Valid actions, states, shortcuts (including valid variance waiver) -> PASS
    wf(root, 'contracts/capabilities/EDITOR.json', JSON.stringify({
      schema_version: 1,
      id: 'EDITOR',
      title: 'Editor surface',
      applicable_platforms: ['macos', 'windows', 'linux'],
      actions: [
        'save',
        { id: 'export', platforms: ['macos', 'windows'], waived: { linux: 'linux-no-shortcut-save' } },
      ],
      states: ['empty', 'loading', 'populated', 'active_hud', 'error'],
      shortcuts: [
        {
          id: 'save',
          bindings: { macos: 'Cmd+S', windows: 'Ctrl+S' },
          waived: { linux: 'linux-no-shortcut-save' },
        },
      ],
    }, null, 2));
    const passRes = checkUxParity(root, cfg);
    assert.equal(passRes.ok, true, passRes.errors.join('\n'));
    assert.equal(passRes.verdict, 'PASS');
    assert.deepEqual(passRes.counts, { actions: 2, states: 5, shortcuts: 1 });

    // 3. Missing shortcut binding without variance -> FAIL
    wf(root, 'contracts/capabilities/EDITOR.json', JSON.stringify({
      schema_version: 1,
      id: 'EDITOR',
      title: 'Editor surface',
      applicable_platforms: ['macos', 'windows', 'linux'],
      shortcuts: [{ id: 'save', bindings: { macos: 'Cmd+S', windows: 'Ctrl+S' } }],
    }, null, 2));
    const missBind = checkUxParity(root, cfg);
    assert.equal(missBind.ok, false);
    assert.equal(missBind.verdict, 'FAIL');
    assert.match(missBind.errors.join('\n'), /missing binding for applicable platform "linux"/);

    // 4. Unknown variance_id waiver (action & shortcut) -> FAIL
    wf(root, 'contracts/capabilities/EDITOR.json', JSON.stringify({
      schema_version: 1,
      id: 'EDITOR',
      title: 'Editor surface',
      applicable_platforms: ['macos', 'windows', 'linux'],
      actions: [{ id: 'export', waived: { linux: 'does-not-exist' } }],
      shortcuts: [{ id: 'save', bindings: { macos: 'Cmd+S', windows: 'Ctrl+S' }, waived: { linux: 'missing-var' } }],
    }, null, 2));
    const badVar = checkUxParity(root, cfg);
    assert.equal(badVar.ok, false);
    assert.equal(badVar.verdict, 'FAIL');
    assert.match(badVar.errors.join('\n'), /does-not-exist/);
    assert.match(badVar.errors.join('\n'), /missing-var/);

    // 5. Duplicate action ID -> FAIL
    wf(root, 'contracts/capabilities/EDITOR.json', JSON.stringify({
      schema_version: 1,
      id: 'EDITOR',
      title: 'Editor surface',
      applicable_platforms: ['macos', 'windows', 'linux'],
      actions: ['save', { id: 'save', platforms: ['macos'] }],
    }, null, 2));
    const dupAct = checkUxParity(root, cfg);
    assert.equal(dupAct.ok, false);
    assert.equal(dupAct.verdict, 'FAIL');
    assert.match(dupAct.errors.join('\n'), /duplicate action id "save"/);

    // 6. Full runCheck integration reports INV_UX_PARITY and INV_HIG_CONFORMANCE
    const chk = runCheck(root, { mode: 'dev' });
    assert.equal(chk.invariants.INV_UX_PARITY.verdict, 'FAIL');
    assert.equal(chk.invariants.INV_HIG_CONFORMANCE.verdict, 'NOT_APPLICABLE');
    assert.equal(chk.ok, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
