import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { runGen } from '../src/emitters/gen.mjs';
import { runCheck } from '../src/invariants/check.mjs';
import { loadSpinaConfig } from '../src/kernel/config.mjs';
import { stripComments, maskStrings, foldStrConcat } from '../src/kernel/lexer.mjs';
import { buildOwnershipGraph, checkOwnership, resolveSharedPrimitiveOwners } from '../src/invariants/ownership.mjs';
import {
  normalizeCss,
  normalizeJsTs,
  normalizePo,
  normalizeSourceForDiff,
  normalizeXml,
  runClassify,
} from '../src/invariants/classify.mjs';
import { checkJournalAppendOnly, checkNoFakeWaiver, computeIdempotencyKey } from '../src/proofs/journal.mjs';
import { checkUiChangeAccounted, projectJournal, recordJournalEvent, runDrift } from '../src/proofs/journal-ops.mjs';
import { runMigrate } from '../src/proofs/migrate.mjs';

function mkTmp(prefix = 'spina-p1-') {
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
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'config', 'user.email', 'test@spina.local');
  git(root, 'config', 'user.name', 'Spina Test');
}

function commitAll(root, msg) {
  git(root, 'add', '-A');
  git(root, 'commit', '-q', '-m', msg);
  return git(root, 'rev-parse', 'HEAD');
}

function sha256(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function minimalPhase1Repo({ withTui = true, strict = false, fanoutCap = 5 } = {}) {
  const root = mkTmp();
  initGit(root);
  const plats = withTui
    ? '["macos", "ios", "android", "web", "tui"]'
    : '["macos", "ios", "android", "web"]';
  wf(root, 'spina.toml', `
schema_version = 1
app_name = "demo-app"
archetype = "inproc"
platforms = ${plats}

[contracts]
tokens = "dtcg-extended"
i18n = "json"
schema = "json-lossless"

[ownership]
enabled = true
surface_roots = ["apple", "android", "web"${withTui ? ', "tui"' : ''}]
shared_ui_roots = ["packages/shared-ui/src"]
fanout_cap = ${fanoutCap}

[journal]
enabled = true
strict = ${strict}
`);
  wf(root, 'contracts/tokens.json', JSON.stringify({
    space: { $type: 'dimension', sm: { $value: '8px' } },
    radius: { $type: 'dimension', card: { $value: '14px' } },
    shadow: { $type: 'dimension', sm: { $value: '2px' } },
    fontSize: { $type: 'dimension', body: { $value: '14px' } },
    color: {
      light: { bg: { $type: 'color', $value: '#FFFFFF' } },
      dark: { bg: { $type: 'color', $value: '#111111' } },
    },
  }, null, 2) + '\n');
  wf(root, 'contracts/i18n/en.json', JSON.stringify({
    composer: { send: 'Send' },
  }, null, 2) + '\n');
  wf(root, 'contracts/schema_v1.json', JSON.stringify({ schema_version: 1, settings: { retries: { type: 'int', owner: 'core', default: 3 } } }, null, 2) + '\n');
  wf(root, 'contracts/routes.json', JSON.stringify({ routes: [{ id: 'chat' }] }, null, 2) + '\n');
  wf(root, 'contracts/capabilities/UI-CMP-01.json', JSON.stringify({
    schema_version: 1,
    id: 'UI-CMP-01',
    scope: 'cross_platform',
    branch: 'COMPOSER',
    tier: 'P1-Consumer',
    title: 'Composer card surface and layout',
    applicable_platforms: withTui ? ['macos', 'ios', 'android', 'web', 'tui'] : ['macos', 'ios', 'android', 'web'],
    token_groups: ['space', 'radius', 'shadow', 'fontSize', 'color'],
    i18n_prefixes: ['composer.'],
    routes: ['chat'],
    files: {
      macos: ['apple/Sources/ComposerView.swift'],
      ios: ['apple/Sources/ComposerView.swift'],
      android: ['android/src/ComposerBar.kt'],
      web: ['web/src/ComposerShell.tsx'],
      ...(withTui ? { tui: ['tui/composer.go'] } : {}),
    },
  }, null, 2) + '\n');
  wf(root, 'contracts/capabilities/DESIGN_SYSTEM.json', JSON.stringify({
    schema_version: 1,
    id: 'DESIGN_SYSTEM',
    scope: 'shared_design_system',
    branch: 'DS',
    tier: 'P1-Consumer',
    title: 'Shared design system primitives',
    applicable_platforms: withTui ? ['macos', 'ios', 'android', 'web', 'tui'] : ['macos', 'ios', 'android', 'web'],
    token_groups: [],
    i18n_prefixes: [],
    routes: [],
    files: {},
  }, null, 2) + '\n');
  wf(root, 'packages/shared-ui/package.json', JSON.stringify({
    name: '@demo/shared-ui',
    exports: { './*': './src/*' },
  }, null, 2) + '\n');
  wf(root, 'packages/shared-ui/src/Card.tsx', 'export function Card({ children }: { children: any }) { return <div>{children}</div>; }\n');
  wf(root, 'apple/Sources/ComposerView.swift', 'struct ComposerView { let title = "Send" }\n');
  wf(root, 'android/src/ComposerBar.kt', 'fun ComposerBar() = "Send"\n');
  wf(root, 'web/src/ComposerShell.tsx', 'import { Card } from "@demo/shared-ui/Card";\nexport function ComposerShell() { return <Card>Send</Card>; }\n');
  if (withTui) {
    wf(root, 'tui/composer.go', 'package tui\nconst BindSend = "ctrl+s"\n');
  }
  const gen = runGen(root);
  assert.equal(gen.ok, true, `runGen failed: ${gen.errors?.join('; ')}`);
  commitAll(root, 'chore: initial phase1 fixture');
  return root;
}

// ---------------------------------------------------------------------------
// Fold-in #1: gen-tokens EXTENDED_GROUP_EXPECTED_TYPES blocks duration aliases
// ---------------------------------------------------------------------------

test('fold-in: gen-tokens rejects duration aliases into lineHeight, fontWeight, density, and zIndex', () => {
  for (const [group, field, badVal] of [
    ['typography', 'lineHeight', { body: { $value: '{motion.fast}' } }],
    ['typography', 'fontWeight', { bold: { $value: '{motion.fast}' } }],
    ['density', null, { compact: { $value: '{motion.fast}' } }],
    ['zIndex', null, { modal: { $value: '{motion.fast}' } }],
  ]) {
    const root = mkTmp('spina-tok-neg-');
    try {
      wf(root, 'spina.toml', 'schema_version = 1\napp_name = "tok-neg"\narchetype = "inproc"\nplatforms = ["web"]\n[contracts]\ntokens = "dtcg-extended"\ni18n = "none"\nschema = "json-lossless"\n');
      const doc = {
        space: { $type: 'dimension', sm: { $value: '8px' } },
        radius: { $type: 'dimension', sm: { $value: '4px' } },
        color: { light: { bg: { $type: 'color', $value: '#FFFFFF' } }, dark: { bg: { $type: 'color', $value: '#000000' } } },
        motion: { fast: { $type: 'duration', $value: '120ms' } },
      };
      if (field) doc[group] = { [field]: badVal };
      else doc[group] = badVal;
      wf(root, 'contracts/tokens.json', JSON.stringify(doc, null, 2));
      wf(root, 'contracts/schema_v1.json', '{"schema_version":1,"settings":{}}');
      const res = runGen(root);
      assert.equal(res.ok, false, `expected duration alias into ${field ? `${group}.${field}` : group} to fail`);
      assert.match(res.errors.join('\n'), /duration|incompatible/i);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  }
});

// ---------------------------------------------------------------------------
// Fold-in #3: lexer slice-buffer parity & multi-MB speed check
// ---------------------------------------------------------------------------

test('fold-in: lexer slice-buffer handles comments, strings, templates, regexes, and large input quickly', () => {
  const sample = [
    '// leading comment',
    'const re = /foo\\/bar/g;',
    'const s = "keep // not a comment /* either */";',
    '/* multi\nline */ const t = `hello ${a /* inline */} world`;',
    'export function x() { return re.test(s + "a" + "b"); }',
  ].join('\n');
  const stripped = stripComments(sample, { lang: 'js' });
  assert.ok(!stripped.includes('leading comment'));
  assert.ok(stripped.includes('keep // not a comment /* either */'));
  assert.ok(!stripped.includes('inline'));
  assert.ok(stripped.includes('/foo\\/bar/g'));
  const masked = maskStrings(stripped, { lang: 'js' });
  assert.ok(!masked.includes('keep //'));
  assert.ok(masked.includes('a'));
  const folded = foldStrConcat('const x = "foo" + "bar";', { lang: 'js' });
  assert.equal(folded, 'const x = "foobar";');

  // 2 MB synthetic minified JS must strip in < 500ms with slice buffers.
  const big = 'var a=1,b="hello/*keep*/";'.repeat(80000);
  const t0 = performance.now();
  const out = stripComments(big, { lang: 'js' });
  const dt = performance.now() - t0;
  assert.equal(out, big);
  assert.ok(dt < 1000, `expected <1000ms for 2MB stripComments, got ${dt.toFixed(1)}ms`);
});

// ---------------------------------------------------------------------------
// Ownership Graph & TS Reverse Import Graph (fanout_cap=5 -> DESIGN_SYSTEM)
// ---------------------------------------------------------------------------

test('ownership: unmapped UI file fails closed with ERR_UNMAPPED_SURFACE_FILE', () => {
  const root = minimalPhase1Repo();
  try {
    wf(root, 'web/src/Mystery.tsx', 'export const Mystery = () => <div/>;\n');
    const cfg = loadSpinaConfig(root).config;
    const res = checkOwnership(root, cfg, { mode: 'dev' });
    assert.equal(res.ok, false);
    assert.ok(res.unmapped_files.includes('web/src/Mystery.tsx'));
    assert.ok(res.errors.some((e) => e.includes('ERR_UNMAPPED_SURFACE_FILE') && e.includes('Mystery.tsx')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('ownership: shared primitive resolves transitively, caps fanout > 5 to DESIGN_SYSTEM, and flags orphan_ui_file', () => {
  const root = minimalPhase1Repo({ fanoutCap: 5 });
  try {
    const cfg = loadSpinaConfig(root).config;
    // 1. Direct Card.tsx -> UI-CMP-01 (fanout=1)
    let g = buildOwnershipGraph(root, cfg, { mode: 'dev' });
    assert.deepEqual(g.shared_resolutions['packages/shared-ui/src/Card.tsx'].capabilities, ['UI-CMP-01']);

    // 2. Orphan primitive -> orphan_ui_file (warn in dev, fail in release)
    wf(root, 'packages/shared-ui/src/UnusedAtom.tsx', 'export const UnusedAtom = () => null;\n');
    g = buildOwnershipGraph(root, cfg, { mode: 'dev' });
    assert.equal(g.ok, true);
    assert.ok(g.orphan_ui_files.includes('packages/shared-ui/src/UnusedAtom.tsx'));
    const gRel = buildOwnershipGraph(root, cfg, { mode: 'release' });
    assert.equal(gRel.ok, false);
    assert.ok(gRel.errors.some((e) => e.includes('orphan_ui_file')));

    // 3. Shared primitive imported by 6 capabilities -> collapses to DESIGN_SYSTEM
    wf(root, 'packages/shared-ui/src/BaseButton.tsx', 'export const BaseButton = () => null;\n');
    for (let i = 1; i <= 6; i++) {
      const id = `CAP-0${i}`;
      wf(root, `web/src/View${i}.tsx`, 'import { BaseButton } from "@demo/shared-ui/BaseButton";\nexport const V = () => <BaseButton/>;\n');
      wf(root, `contracts/capabilities/${id}.json`, JSON.stringify({
        schema_version: 1,
        id,
        scope: 'cross_platform',
        title: `Feature ${i}`,
        applicable_platforms: ['web', 'macos'],
        files: { web: [`web/src/View${i}.tsx`] },
      }, null, 2));
    }
    g = buildOwnershipGraph(root, cfg, { mode: 'dev' });
    const btn = g.shared_resolutions['packages/shared-ui/src/BaseButton.tsx'];
    assert.equal(btn.status, 'design_system');
    assert.deepEqual(btn.capabilities, ['DESIGN_SYSTEM']);
    assert.equal(btn.reached_capabilities.length, 6);
    assert.equal(btn.fanout_capped, true);

    // 4. Monorepo dist/*.js export fallback resolves gitignored dist -> src cleanly
    wf(root, 'packages/shared-ui/package.json', JSON.stringify({
      name: '@demo/shared-ui',
      exports: { '.': { import: './dist/index.js' } },
    }, null, 2) + '\n');
    wf(root, 'packages/shared-ui/src/index.ts', 'export { Card } from "./Card";\n');
    wf(root, 'web/src/ComposerShell.tsx', 'import { Card } from "@demo/shared-ui";\nexport function ComposerShell() { return <Card>Send</Card>; }\n');
    g = buildOwnershipGraph(root, cfg, { mode: 'dev' });
    assert.deepEqual(g.shared_resolutions['packages/shared-ui/src/Card.tsx'].capabilities, ['UI-CMP-01']);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4-Stage Classifier: noise suppression, CSS/XML/PO/JSON, TUI modality, fail-closed
// ---------------------------------------------------------------------------

test('classify: comment/whitespace & TS type-only/import-reorder edits are NOISE_FORMATTING_OR_COMMENTS (0 obligations)', () => {
  const root = minimalPhase1Repo();
  try {
    const base = git(root, 'rev-parse', 'HEAD');
    // Swift comment + whitespace only
    wf(root, 'apple/Sources/ComposerView.swift', '// header\nstruct ComposerView {\n    let title = "Send" /* ok */\n}\n');
    // TSX type-only import + comment + formatting
    wf(root, 'web/src/ComposerShell.tsx', 'import type { Foo } from "bar";\n// note\nimport { Card } from "@demo/shared-ui/Card";\nexport function ComposerShell() {\n  return <Card>Send</Card>;\n}\n');
    commitAll(root, 'chore: comments and types only');
    const cfg = loadSpinaConfig(root).config;
    const cls = runClassify(root, cfg, { base, head: 'HEAD' });
    assert.equal(cls.ok, true);
    assert.equal(cls.has_ui_change, false);
    assert.equal(cls.obligations.length, 0);
    for (const f of cls.files) {
      assert.equal(f.classification, 'NOISE_FORMATTING_OR_COMMENTS', f.path);
    }

    // String whitespace inside quotes MUST still count as a UI change!
    wf(root, 'apple/Sources/ComposerView.swift', 'struct ComposerView { let title = "Send  Now" }\n');
    const base2 = git(root, 'rev-parse', 'HEAD');
    commitAll(root, 'feat: copy change');
    const cls2 = runClassify(root, cfg, { base: base2, head: 'HEAD' });
    assert.equal(cls2.has_ui_change, true);
    assert.equal(cls2.obligations[0].capability_id, 'UI-CMP-01');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('classify: CSS, XML, PO normalizers ignore comments/formatting but catch value changes', () => {
  assert.equal(normalizeCss('/* c */\n.a { color: #fff; }'), normalizeCss('.a{color:#fff;}'));
  assert.notEqual(normalizeCss('.a { color: #fff; }'), normalizeCss('.a { color: #000; }'));
  assert.equal(normalizeXml('<!-- c -->\n<Text b="2" a="1">Hi</Text>'), normalizeXml('<Text a="1" b="2">Hi</Text>'));
  assert.notEqual(normalizeXml('<Text>Hi</Text>'), normalizeXml('<Text>Bye</Text>'));
  assert.equal(
    normalizePo('#: line:1\nmsgid "Hi"\nmsgstr "Hello"\n'),
    normalizePo('#: line:99\nmsgid "Hi"\nmsgstr "Hello"\n'),
  );
  assert.notEqual(
    normalizePo('msgid "Hi"\nmsgstr "Hello"\n'),
    normalizePo('msgid "Hi"\nmsgstr "Hey"\n'),
  );
  // Import reorder in TS/JS is normalized away.
  const a = normalizeJsTs('a.ts', 'import { a } from "./a";\nimport { b } from "./b";\nexport const x = a + b;\n');
  const b = normalizeJsTs('a.ts', 'import { b } from "./b";\nimport { a } from "./a";\nexport const x = a + b;\n');
  assert.equal(a.normalized, b.normalized);
  assert.equal(normalizeSourceForDiff('a.swift', 'let a = 1').tier, 'lexer_norm');
});

test('classify: TUI auto-exempts pixel-only radius/shadow edits, but opens obligation on keybinding change', () => {
  const root = minimalPhase1Repo({ withTui: true });
  try {
    const base = git(root, 'rev-parse', 'HEAD');
    // Pixel-only radius change -> tui auto-exempt
    const tokPath = path.join(root, 'contracts/tokens.json');
    const tok = JSON.parse(fs.readFileSync(tokPath, 'utf8'));
    tok.radius.card.$value = '22px';
    wf(root, 'contracts/tokens.json', JSON.stringify(tok, null, 2) + '\n');
    runGen(root);
    const radiusCommit = commitAll(root, 'style: adjust card radius');
    const cfg = loadSpinaConfig(root).config;
    const clsR = runClassify(root, cfg, { base, head: radiusCommit });
    assert.equal(clsR.has_ui_change, true);
    const oblR = clsR.obligations.find((o) => o.capability_id === 'UI-CMP-01');
    assert.ok(!oblR.required_platforms.includes('tui'));
    assert.match(oblR.auto_exempt_platforms.tui, /modality_tui_no_pixel/);

    // Deleting a TUI keybinding -> opens obligation (non-pixel!)
    wf(root, 'tui/composer.go', 'package tui\n// removed keybinding\n');
    const kbCommit = commitAll(root, 'feat: remove send shortcut');
    const clsK = runClassify(root, cfg, { base: radiusCommit, head: kbCommit });
    assert.equal(clsK.has_ui_change, true);
    const oblK = clsK.obligations.find((o) => o.capability_id === 'UI-CMP-01');
    assert.ok(oblK.origin_platforms.includes('tui'));
    assert.ok(oblK.required_platforms.includes('macos'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Append-Only Causal Journal: concurrent E1/E2 merge, 1-byte tamper, idempotency
// ---------------------------------------------------------------------------

test('journal: concurrent branches (E1 + E2 vs closure closing only E1) merge with 0 conflicts and keep E2 OPEN', () => {
  const root = minimalPhase1Repo();
  try {
    const cfg = loadSpinaConfig(root).config;
    const base = git(root, 'rev-parse', 'HEAD');

    // macOS commits E1 on main.
    wf(root, 'apple/Sources/ComposerView.swift', 'struct ComposerView { let title = "Send v1" }\n');
    const r1 = recordJournalEvent(root, cfg, {
      base,
      includeWorkingTree: true,
      summary: 'macOS updates composer label to v1',
      now: new Date('2026-12-28T08:00:00Z'),
    });
    assert.equal(r1.ok, true, r1.errors.join('; '));
    const e1Id = r1.event.event_id;
    const afterE1 = commitAll(root, 'feat(macos): composer v1');

    // Branch A (Android): closes ONLY E1.
    git(root, 'checkout', '-q', '-b', 'android-close-e1', afterE1);
    wf(root, 'android/src/ComposerBar.kt', 'fun ComposerBar() = "Send v1"\n');
    const cl = recordJournalEvent(root, cfg, {
      base: afterE1,
      includeWorkingTree: true,
      kind: 'platform_closure',
      originPlatforms: ['android'],
      capabilityIds: ['UI-CMP-01'],
      closesEvents: [e1Id],
      summary: 'Android catches up with composer v1',
      now: new Date('2026-12-28T09:00:00Z'),
    });
    assert.equal(cl.ok, true, cl.errors.join('; '));
    commitAll(root, 'feat(android): close E1');

    // Branch B (macOS): concurrently commits E2.
    git(root, 'checkout', '-q', 'main');
    wf(root, 'apple/Sources/ComposerView.swift', 'struct ComposerView { let title = "Send v2" }\n');
    const r2 = recordJournalEvent(root, cfg, {
      base: afterE1,
      includeWorkingTree: true,
      summary: 'macOS updates composer label to v2',
      now: new Date('2026-12-28T09:30:00Z'),
    });
    assert.equal(r2.ok, true, r2.errors.join('; '));
    const e2Id = r2.event.event_id;
    const afterE2 = commitAll(root, 'feat(macos): composer v2');

    // Merge Branch A into main -> MUST succeed with 0 conflicts!
    git(root, 'merge', '--no-edit', '-q', 'android-close-e1');

    const proj = projectJournal(root, cfg, { now: new Date('2026-12-28T10:00:00Z') });
    assert.equal(proj.ok, true);
    assert.equal(proj.open_obligations.some((o) => o.event_id === e1Id && o.platform === 'android'), false, 'E1 must be CLOSED on android');
    assert.equal(proj.open_obligations.some((o) => o.event_id === e2Id && o.platform === 'android'), true, 'E2 must remain OPEN on android');
    assert.equal(proj.events_status[e2Id].status, 'OPEN');

    // Idempotency check: re-recording identical diff against afterE2 skips cleanly.
    const dup = recordJournalEvent(root, cfg, {
      base: afterE1,
      head: afterE2,
      includeWorkingTree: false,
      summary: 'macOS updates composer label to v2',
      now: new Date('2026-12-28T09:31:00Z'),
    });
    assert.equal(dup.ok, true);
    assert.equal(dup.idempotent_skip, true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('journal: modifying 1 byte of a historical event fails INV_JOURNAL_APPEND_ONLY', () => {
  const root = minimalPhase1Repo();
  try {
    const cfg = loadSpinaConfig(root).config;
    const base = git(root, 'rev-parse', 'HEAD');
    wf(root, 'apple/Sources/ComposerView.swift', 'struct ComposerView { let title = "Send v1" }\n');
    const r1 = recordJournalEvent(root, cfg, {
      base,
      includeWorkingTree: true,
      summary: 'macOS updates composer label to v1',
      now: new Date('2026-12-28T08:00:00Z'),
    });
    assert.equal(r1.ok, true);
    const committed = commitAll(root, 'feat(macos): composer v1');

    // Tamper 1 character in the committed journal event.
    const evAbs = path.join(root, r1.path);
    fs.writeFileSync(evAbs, fs.readFileSync(evAbs, 'utf8').replace('v1', 'vX'));
    commitAll(root, 'oops: tamper historical event');

    const res = checkJournalAppendOnly(root, cfg, { base: committed, head: 'HEAD' });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('historical journal event modified')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('journal & anti-waiver: fake os_hig_only trailer fails INV_NO_FAKE_WAIVER; refactor_verified mismatched/missing hash fails', () => {
  const root = minimalPhase1Repo();
  try {
    const cfg = loadSpinaConfig(root).config;
    const base = git(root, 'rev-parse', 'HEAD');
    wf(root, 'web/src/ComposerShell.tsx', 'import { Card } from "@demo/shared-ui/Card";\nexport function ComposerShell() { return <Card>New</Card>; }\n');
    commitAll(root, 'feat: drop manual UI\n\nos_hig_only: Linux GTK4 desktop removes manual New Topic UI controls');

    const nw = checkNoFakeWaiver(root, cfg, { base, head: 'HEAD' });
    assert.equal(nw.ok, false);
    assert.ok(nw.errors.some((e) => e.includes('ERR_BANNED_WAIVER_TRAILER')));

    // Unaccounted change fails INV_UI_CHANGE_ACCOUNTED
    const ua = checkUiChangeAccounted(root, cfg, { base, head: 'HEAD' });
    assert.equal(ua.ok, false);
    assert.ok(ua.errors.some((e) => e.includes('INV_UI_CHANGE_ACCOUNTED')));

    // refactor_verified with missing hash fails
    const rfBad = recordJournalEvent(root, cfg, {
      base,
      includeWorkingTree: true,
      kind: 'refactor_verified',
      evidenceRefs: {},
      summary: 'Claim refactor without proof hash',
    });
    assert.equal(rfBad.ok, false);
    assert.ok(rfBad.errors.some((e) => e.includes('ERR_REFACTOR_MISSING_PROOF')));

    // refactor_verified with mismatched faber_render_sha256 fails when --faber-evidence is supplied
    const claimedHash = sha256('fake-render');
    const actualHash = sha256('real-render');
    const rfOk = recordJournalEvent(root, cfg, {
      base,
      includeWorkingTree: false,
      kind: 'refactor_verified',
      evidenceRefs: { faber_render_sha256: claimedHash },
      summary: 'Claim refactor with wrong faber hash',
    });
    assert.equal(rfOk.ok, true);
    const faberFile = path.join(root, 'faber-evidence.json');
    fs.writeFileSync(faberFile, JSON.stringify({ renders: [{ faber_render_sha256: actualHash }] }));
    const proj = projectJournal(root, cfg, { faberEvidencePath: faberFile });
    assert.equal(proj.ok, false);
    assert.ok(proj.errors.some((e) => e.includes('ERR_REFACTOR_HASH_MISMATCH')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('drift: emits per-platform worklist and fails release mode on overdue P1 obligation', () => {
  const root = minimalPhase1Repo();
  try {
    const cfg = loadSpinaConfig(root).config;
    const base = git(root, 'rev-parse', 'HEAD');
    wf(root, 'apple/Sources/ComposerView.swift', 'struct ComposerView { let title = "Send v1" }\n');
    const r = recordJournalEvent(root, cfg, {
      base,
      includeWorkingTree: true,
      summary: 'macOS updates composer text',
      now: new Date('2026-12-01T00:00:00Z'),
    });
    assert.equal(r.ok, true);
    const dDev = runDrift(root, cfg, { emitWorklist: true, now: new Date('2026-12-28T00:00:00Z'), mode: 'dev' });
    assert.equal(dDev.ok, true);
    assert.ok(fs.existsSync(dDev.out_path));
    assert.ok(dDev.worklist.counts.overdue_obligations > 0);
    const dRel = runDrift(root, cfg, { now: new Date('2026-12-28T00:00:00Z'), mode: 'release' });
    assert.equal(dRel.ok, false);
    assert.ok(dRel.errors.some((e) => e.includes('INV_SLA_OVERDUE')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('migrate: reconciles counts & cells exactly and writes sharded capability manifests', () => {
  const root = mkTmp('spina-mig-');
  try {
    const ledger = {
      capabilities: [
        {
          id: 'AUTH-001',
          title: 'Sign in flow',
          branch: 'AUTH',
          tier: 'P0-MVP',
          platforms: {
            macos: { status: 'shipped', evidence: [{ file: 'apple/Auth.swift' }] },
            android: { status: 'pending' },
          },
        },
        {
          id: 'CHAT-002',
          title: 'Message composer',
          branch: 'CHAT',
          tier: 'P1-Consumer',
          platforms: {
            macos: { status: 'shipped' },
            web: { status: 'shipped' },
          },
        },
      ],
    };
    const lp = path.join(root, 'ledger.json');
    fs.writeFileSync(lp, JSON.stringify(ledger, null, 2));
    const dry = runMigrate(root, { fromMochieLedger: lp, write: false });
    assert.equal(dry.ok, true);
    assert.equal(dry.reconciled, true);
    assert.equal(dry.source_caps, 2);
    assert.equal(dry.emitted_caps, 2);
    assert.equal(dry.source_cells, 4);
    assert.equal(dry.emitted_cells, 4);
    assert.equal(dry.open_drifts_count, 1);
    const wr = runMigrate(root, { fromMochieLedger: lp, write: true });
    assert.equal(wr.ok, true);
    assert.equal(wr.open_drifts.length, 1);
    assert.equal(wr.open_drifts[0].capability_id, 'AUTH-001');
    assert.equal(wr.open_drifts[0].platform, 'android');
    assert.ok(fs.existsSync(path.join(root, 'contracts/capabilities/AUTH-001.json')));
    assert.ok(fs.existsSync(path.join(root, 'contracts/capabilities/CHAT-002.json')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('audit regressions: CSS BOM + descendant combinator, TS extends, route-array delete, multi-cap closure, sibling locale, DESIGN_SYSTEM token leak, deleted file owner, staged rename/add, unreadable contract', () => {
  // 1. CSS UTF-8 BOM must not hang & descendant combinator after ) must survive
  const bomCss = '\uFEFF.stage:not([data-mode="light"]) .glow { color: red; }';
  const joinedCss = '.stage:not([data-mode="light"]).glow { color: red; }';
  assert.notEqual(normalizeCss(bomCss), normalizeCss(joinedCss));

  // 2. TS class extends superclass change must survive ts_ast normalization
  const c1 = normalizeJsTs('ErrorBoundary.tsx', 'export class ErrorBoundary extends React.Component { render() { return null; } }');
  const c2 = normalizeJsTs('ErrorBoundary.tsx', 'export class ErrorBoundary extends React.PureComponent { render() { return null; } }');
  assert.notEqual(c1.normalized, c2.normalized);

  // 3. Multi-capability closure isolates capabilities (closing AUTH-001 keeps CHAT-002 OPEN)
  const root = minimalPhase1Repo();
  try {
    const cfg = loadSpinaConfig(root).config;
    const proj = projectJournal(root, cfg, {
      events: [
        {
          schema_version: 1,
          event_id: '20261228T010000Z-0000000000000001',
          idempotency_key: `sha256:${'a'.repeat(64)}`,
          kind: 'ui_change',
          created_at: '2026-12-28T01:00:00Z',
          origin_platforms: ['macos'],
          capability_ids: ['AUTH-001', 'CHAT-002'],
          required_platforms: ['android'],
          taxonomy: ['flow_interaction'],
          summary: 'Multi-cap change',
        },
        {
          schema_version: 1,
          event_id: '20261228T020000Z-0000000000000002',
          idempotency_key: `sha256:${'b'.repeat(64)}`,
          kind: 'platform_closure',
          created_at: '2026-12-28T02:00:00Z',
          origin_platforms: ['android'],
          capability_ids: ['AUTH-001'],
          closes_events: ['20261228T010000Z-0000000000000001'],
          view_blobs: { 'android/Auth.kt': 'c'.repeat(64) },
          summary: 'Android closes AUTH-001 only',
        },
      ],
      now: new Date('2026-12-28T03:00:00Z'),
    });
    assert.equal(proj.open_obligations.some((o) => o.capability_id === 'AUTH-001'), false);
    assert.equal(proj.open_obligations.some((o) => o.capability_id === 'CHAT-002'), true);

    // 4. DESIGN_SYSTEM manifest must NOT silence unowned tokens; sibling locale unowned key MUST fail
    wf(root, 'contracts/i18n/ja.json', JSON.stringify({ settings: { title: '設定' } }, null, 2));
    wf(root, 'contracts/tokens.json', JSON.stringify({
      ...JSON.parse(fs.readFileSync(path.join(root, 'contracts/tokens.json'), 'utf8')),
      motion: { fast: { $type: 'duration', $value: '120ms' } },
    }, null, 2));
    const og = buildOwnershipGraph(root, cfg, { mode: 'dev' });
    assert.equal(og.ok, false);
    assert.ok(og.unmapped_tokens.some((t) => t.startsWith('motion.')));
    assert.ok(og.unmapped_i18n_keys.includes('settings.title'));

    // 5. E2E directory auto-classifies as test_only
    wf(root, 'web/e2e/capture.mjs', 'export default true;\n');
    const ogE2e = buildOwnershipGraph(root, cfg, { mode: 'dev' });
    assert.equal(ogE2e.file_dispositions.get('web/e2e/capture.mjs').disposition, 'test_only');

    // 6. Malformed tokens.json fails closed instead of returning 0 tokens
    wf(root, 'contracts/tokens.json', '{ broken json');
    const ogBad = buildOwnershipGraph(root, cfg, { mode: 'dev' });
    assert.equal(ogBad.ok, false);
    assert.ok(ogBad.errors.some((e) => e.includes('invalid JSON')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }

  // 7. Route-array deletion increments deleted_routes, deleted UI file keeps capability owner, staged add sets added_files
  const r2 = minimalPhase1Repo();
  try {
    const cfg = loadSpinaConfig(r2).config;
    const base = git(r2, 'rev-parse', 'HEAD');
    wf(r2, 'contracts/routes.json', JSON.stringify({ routes: [] }, null, 2) + '\n');
    fs.unlinkSync(path.join(r2, 'web/src/ComposerShell.tsx'));
    wf(r2, 'web/src/NewStyle.css', '.a { color: red; }\n');
    git(r2, 'add', 'web/src/NewStyle.css');
    // Unowned nested i18n removal
    wf(r2, 'contracts/i18n/en.json', JSON.stringify({}, null, 2) + '\n');
    const cls = runClassify(r2, cfg, { base, head: 'HEAD', includeWorkingTree: true });
    assert.equal(cls.diff_facts.deleted_routes, 1);
    assert.equal(cls.diff_facts.deleted_i18n_keys, 1);
    const delEntry = cls.files.find((f) => f.path === 'web/src/ComposerShell.tsx');
    assert.deepEqual(delEntry.capabilities, ['UI-CMP-01']);
    const stagedAdd = cls.files.find((f) => f.path === 'web/src/NewStyle.css');
    assert.equal(stagedAdd.status, 'A');
  } finally {
    fs.rmSync(r2, { recursive: true, force: true });
  }

  // 8. Shared CSS reverse-import graph resolves @import chains
  const r3 = minimalPhase1Repo();
  try {
    const cfg = loadSpinaConfig(r3).config;
    wf(r3, 'packages/shared-ui/package.json', JSON.stringify({
      name: '@demo/shared-ui',
      exports: { './theme.css': './src/theme.css' },
    }, null, 2));
    wf(r3, 'packages/shared-ui/src/theme.css', ':root { --x: 1; }\n');
    wf(r3, 'web/src/app.css', '@import "@demo/shared-ui/theme.css";\n');
    const capPath = path.join(r3, 'contracts/capabilities/UI-CMP-01.json');
    const cap = JSON.parse(fs.readFileSync(capPath, 'utf8'));
    cap.files.web.push('web/src/app.css');
    wf(r3, 'contracts/capabilities/UI-CMP-01.json', JSON.stringify(cap, null, 2));
    const g = buildOwnershipGraph(r3, cfg, { mode: 'dev' });
    assert.deepEqual(g.shared_resolutions['packages/shared-ui/src/theme.css'].capabilities, ['UI-CMP-01']);
  } finally {
    fs.rmSync(r3, { recursive: true, force: true });
  }

  // 9. Round 2 regressions: CSS descendant before pseudo-class, deleted file + manifest removal, porcelain AD,
  //    cross_platform chrome waiver rejection, empty view_blobs rejection, multi-cap non-Cartesian projection,
  //    historical variance stability, wrong refactor proof kind, staged journal rename, malformed event projection.
  assert.notEqual(normalizeCss('a]):not([data-theme="dark"])'), normalizeCss('a]) :not([data-theme="dark"])'));
  assert.notEqual(normalizeCss('.root :is(strong, em)'), normalizeCss('.root:is(strong, em)'));

  const r4 = minimalPhase1Repo();
  try {
    const cfg = loadSpinaConfig(r4).config;
    const base = git(r4, 'rev-parse', 'HEAD');
    // Delete ComposerShell.tsx AND remove its manifest entry in the same change -> still owned by UI-CMP-01 via base!
    const capPath = path.join(r4, 'contracts/capabilities/UI-CMP-01.json');
    const capObj = JSON.parse(fs.readFileSync(capPath, 'utf8'));
    capObj.files.web = [];
    wf(r4, 'contracts/capabilities/UI-CMP-01.json', JSON.stringify(capObj, null, 2) + '\n');
    fs.unlinkSync(path.join(r4, 'web/src/ComposerShell.tsx'));
    // Stage a new CSS file then delete it from disk (porcelain AD) -> must NOT report unmapped!
    wf(r4, 'web/src/Ephemeral.css', '.x { color: blue; }\n');
    git(r4, 'add', 'web/src/Ephemeral.css');
    fs.unlinkSync(path.join(r4, 'web/src/Ephemeral.css'));
    const cls = runClassify(r4, cfg, { base, head: 'HEAD', includeWorkingTree: true });
    const delWeb = cls.files.find((f) => f.path === 'web/src/ComposerShell.tsx');
    assert.deepEqual(delWeb.capabilities, ['UI-CMP-01']);
    assert.equal(cls.files.some((f) => f.path === 'web/src/Ephemeral.css'), false);
  } finally {
    fs.rmSync(r4, { recursive: true, force: true });
  }

  const r5 = minimalPhase1Repo();
  try {
    const cfg = loadSpinaConfig(r5).config;
    const base = git(r5, 'rev-parse', 'HEAD');
    // Cross-platform flow_interaction cannot receive os_chrome_material waiver
    wf(r5, 'apple/Sources/ComposerView.swift', 'struct ComposerView { let title = "Send v9" }\n');
    const badVar = recordJournalEvent(r5, cfg, {
      base,
      includeWorkingTree: true,
      kind: 'platform_variance',
      osBoundary: 'os_chrome_material',
      reviewBy: '2027-01-15',
      summary: 'Attempt invalid chrome waiver on cross-platform flow',
      now: new Date('2026-12-28T08:00:00Z'),
    });
    assert.equal(badVar.ok, false);
    assert.ok(badVar.errors.some((e) => e.includes('ERR_VARIANCE_CHROME_CROSS_PLATFORM')));

    // Empty view_blobs closure rejected by schema & projection
    const emptyProj = projectJournal(r5, cfg, {
      events: [
        {
          schema_version: 1,
          event_id: '20261228T010000Z-0000000000000010',
          idempotency_key: `sha256:${'1'.repeat(64)}`,
          kind: 'ui_change',
          created_at: '2026-12-28T01:00:00Z',
          origin_platforms: ['macos'],
          capability_ids: ['UI-CMP-01'],
          required_platforms: ['android'],
          taxonomy: ['flow_interaction'],
          summary: 'Change needing android closure',
        },
        {
          schema_version: 1,
          event_id: '20261228T020000Z-0000000000000020',
          idempotency_key: `sha256:${'2'.repeat(64)}`,
          kind: 'platform_closure',
          created_at: '2026-12-28T02:00:00Z',
          origin_platforms: ['android'],
          capability_ids: ['UI-CMP-01'],
          closes_events: ['20261228T010000Z-0000000000000010'],
          view_blobs: {},
          summary: 'Empty closure must not close',
        },
      ],
      now: new Date('2026-12-28T03:00:00Z'),
    });
    assert.equal(emptyProj.open_obligations.length, 1);

    // Multi-capability required_by_capability avoids Cartesian product (2 obligations, not 4)
    const noCartProj = projectJournal(r5, cfg, {
      events: [
        {
          schema_version: 1,
          event_id: '20261228T010000Z-0000000000000030',
          idempotency_key: `sha256:${'3'.repeat(64)}`,
          kind: 'ui_change',
          created_at: '2026-12-28T01:00:00Z',
          origin_platforms: ['macos'],
          capability_ids: ['AUTH-001', 'CHAT-002'],
          required_platforms: ['android', 'web'],
          required_by_capability: { 'AUTH-001': ['android'], 'CHAT-002': ['web'] },
          taxonomy: ['flow_interaction'],
          summary: 'Per-capability platform matrix',
        },
      ],
      now: new Date('2026-12-28T03:00:00Z'),
    });
    assert.equal(noCartProj.open_obligations.length, 2);

    // Strict refactor proof refuses mismatched proof kind (runner_receipt digest claimed as faber_render_sha256)
    const receiptSha = sha256('runner-only');
    const receiptFile = path.join(r5, 'runner-receipt.json');
    wf(r5, 'runner-receipt.json', JSON.stringify({ runner_receipt_sha256: receiptSha }));
    const wrongKind = recordJournalEvent(r5, cfg, {
      base,
      includeWorkingTree: false,
      kind: 'refactor_verified',
      evidenceRefs: { faber_render_sha256: receiptSha },
      summary: 'Claim wrong proof kind',
    });
    assert.equal(wrongKind.ok, true);
    const wkProj = projectJournal(r5, cfg, { receiptsPath: receiptFile });
    assert.equal(wkProj.ok, false);
    assert.ok(wkProj.errors.some((e) => e.includes('ERR_REFACTOR_HASH_MISMATCH')));

    // Staged journal rename from .json to .bak fails INV_JOURNAL_APPEND_ONLY
    const cWithEv = commitAll(r5, 'add refactor event');
    const bakPath = wrongKind.path.replace(/\.json$/, '.bak');
    git(r5, 'mv', wrongKind.path, bakPath);
    const renChk = checkJournalAppendOnly(r5, cfg, { base: cWithEv, head: 'HEAD', includeWorkingTree: true });
    assert.equal(renChk.ok, false);
    assert.ok(renChk.deleted.includes(wrongKind.path));

    // Malformed journal event causes projectJournal to fail closed (never cache incomplete state)
    wf(r5, '.spina/journal/2026-12/bad.json', '{ broken');
    const badProj = projectJournal(r5, cfg, { writeCache: true });
    assert.equal(badProj.ok, false);
    assert.equal(badProj.cache_path, undefined);
  } finally {
    fs.rmSync(r5, { recursive: true, force: true });
  }

  // 10. Migrate --write emits baseline journal events reconstructing exact open drifts
  const r6 = mkTmp('spina-mig-j-');
  try {
    const ledger = {
      capabilities: [
        {
          id: 'VAULT-01',
          title: 'Vault offline cache',
          surfaces: {
            macos: { status: 'verified' },
            android: { status: 'pending' },
            web: { status: 'not_applicable' },
          },
        },
      ],
    };
    const lp = path.join(r6, 'ledger.json');
    wf(r6, 'ledger.json', JSON.stringify(ledger, null, 2));
    const mr = runMigrate(r6, { fromCapabilityLedger: lp, write: true, now: new Date('2026-12-28T05:00:00Z') });
    assert.equal(mr.ok, true);
    assert.equal(mr.baseline_events_count, 1);
    const manifest = JSON.parse(fs.readFileSync(path.join(r6, 'contracts/capabilities/VAULT-01.json'), 'utf8'));
    assert.deepEqual(manifest.applicable_platforms, ['android', 'macos']);
    assert.equal(manifest.inapplicable_platforms.web, 'not_applicable');
    const proj = projectJournal(r6, { platforms: ['macos', 'android', 'web'] }, { now: new Date('2026-12-28T06:00:00Z') });
    assert.equal(proj.ok, true);
    assert.equal(proj.open_obligations.length, 1);
    assert.equal(proj.open_obligations[0].capability_id, 'VAULT-01');
    assert.equal(proj.open_obligations[0].platform, 'android');
  } finally {
    fs.rmSync(r6, { recursive: true, force: true });
  }
});

test('check: non-opted-in repo stays backward-compatible (Phase 1 invariants report NOT_APPLICABLE)', () => {
  const root = mkTmp('spina-compat-');
  try {
    initGit(root);
    wf(root, 'spina.toml', 'schema_version = 1\napp_name = "legacy"\narchetype = "inproc"\nplatforms = ["web"]\n[contracts]\ntokens = "dtcg"\ni18n = "none"\nschema = "json-lossless"\n');
    wf(root, 'contracts/tokens.json', JSON.stringify({
      space: { $type: 'dimension', sm: { $value: '8px' } },
      radius: { $type: 'dimension', sm: { $value: '4px' } },
      color: { light: { bg: { $type: 'color', $value: '#FFFFFF' } }, dark: { bg: { $type: 'color', $value: '#000000' } } },
    }));
    wf(root, 'contracts/schema_v1.json', '{"schema_version":1,"settings":{}}');
    runGen(root);
    commitAll(root, 'init legacy');
    const res = runCheck(root, { mode: 'dev' });
    for (const inv of ['INV_UI_OWNERSHIP_COMPLETE', 'INV_JOURNAL_APPEND_ONLY', 'INV_UI_CHANGE_ACCOUNTED', 'INV_NO_FAKE_WAIVER']) {
      assert.equal(res.invariants[inv].verdict, 'NOT_APPLICABLE', `${inv} must be NOT_APPLICABLE`);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('ownership: excludes contrast-pairs.json, palettes/, and non-token contrast metadata from counts.tokens', () => {
  const root = minimalPhase1Repo();
  try {
    const cfg = loadSpinaConfig(root).config;
    const baseGraph = buildOwnershipGraph(root, cfg, { mode: 'dev' });
    assert.equal(baseGraph.ok, true, baseGraph.errors.join('\n'));
    const baseTokenCount = baseGraph.counts.tokens;
    assert.equal(baseTokenCount, 6);

    wf(root, 'contracts/tokens/contrast-pairs.json', JSON.stringify({
      $meta: { standard: 'WCAG-2.1' },
      summary: 'Contrast verification pairs',
      schema_version: 1,
      pairs: [
        { id: 'bg-contrast', fg: 'bg', bg: 'bg', kind: 'text', level: 'AA' },
      ],
    }, null, 2) + '\n');
    wf(root, 'contracts/tokens/contrast.json', JSON.stringify({
      schema: 'contrast-v1',
      pairs: [{ id: 'p1', fg: 'bg', bg: 'bg' }],
    }, null, 2) + '\n');
    wf(root, 'contracts/tokens/tokens.schema.json', JSON.stringify({
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      title: 'Tokens',
      type: 'object',
    }, null, 2) + '\n');
    wf(root, 'contracts/tokens/palettes/alabaster.json', JSON.stringify({
      summary: 'Alabaster palette override',
      color: { bg: { $value: '#FAF6F0' } },
    }, null, 2) + '\n');

    const res = checkOwnership(root, cfg, { mode: 'dev' });
    assert.equal(res.ok, true, res.errors.join('\n'));
    assert.equal(res.counts.tokens, baseTokenCount);
    assert.deepEqual(res.unmapped_tokens, []);

    // Real sharded token files under contracts/tokens/ must still be counted & checked.
    wf(root, 'contracts/tokens/extra.json', JSON.stringify({
      space: { $type: 'dimension', lg: { $value: '24px' } },
    }, null, 2) + '\n');
    const withShard = checkOwnership(root, cfg, { mode: 'dev' });
    assert.equal(withShard.ok, true, withShard.errors.join('\n'));
    assert.equal(withShard.counts.tokens, baseTokenCount + 1);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
