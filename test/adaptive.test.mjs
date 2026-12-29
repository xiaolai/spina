import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { CABI_BYTES_ABI_VERSION, CABI_BYTES_SYMBOLS } from '../src/constants.mjs';
import { adaptiveEffectivePanes, defaultAdaptiveDoc, validateAdaptiveContract } from '../src/adaptive.mjs';
import { hashContractsDir, hashCoreSources, sha256File } from '../src/hash.mjs';
import { runCheck } from '../src/check.mjs';
import { runGen } from '../src/gen.mjs';
import { detectLocalRustTargets, wasmExportsMatch } from '../src/cell-matrix.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN = path.join(REPO_ROOT, 'bin', 'spina.mjs');

function mkTmp(prefix = 'spina-adaptive-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runCli(args, env = {}) {
  const cleanEnv = { ...process.env, ...env };
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR']) delete cleanEnv[k];
  try {
    return { status: 0, stdout: execFileSync('node', [BIN, ...args], { encoding: 'utf8', env: cleanEnv, stdio: ['ignore', 'pipe', 'pipe'] }), stderr: '' };
  } catch (err) {
    return { status: err.status ?? 1, stdout: err.stdout ?? '', stderr: err.stderr ?? '' };
  }
}

test('CLI --help and --version document adaptive & flags accurately', () => {
  const h = runCli(['--help']);
  assert.equal(h.status, 0);
  assert.match(h.stdout, /--adaptive/);
  assert.match(h.stdout, /--version \| -v/);
  assert.match(h.stdout, /--help \| -h/);
  const v = runCli(['--version']);
  assert.equal(v.status, 0);
  assert.match(v.stdout.trim(), /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/);
});

test('Tonus-shape backwards compatibility: no [adaptive] emits 0 adaptive files and NOT_APPLICABLE cells', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'tonus-compat');
  try {
    assert.equal(runCli(['init', 'tonus-compat', '--dir', appDir, '--all']).status, 0);
    const toml = fs.readFileSync(path.join(appDir, 'spina.toml'), 'utf8');
    assert.doesNotMatch(toml, /\[adaptive\]/);
    assert.doesNotMatch(toml, /\[viewports\]/);
    assert.equal(fs.existsSync(path.join(appDir, 'contracts/adaptive.json')), false);
    assert.equal(fs.existsSync(path.join(appDir, 'apple/Generated/SpinaAdaptive.generated.swift')), false);
    assert.equal(fs.existsSync(path.join(appDir, 'linux/generated/spina-adaptive.generated.css')), false);

    const chk = runCheck(appDir, { mode: 'dev', toolchains: { macos: true, ios: true, android: true, harmony: true, windows: true, linux: true, web: true, tui: true } });
    const adpCells = chk.cell_matrix.cells.filter((c) => c.col === 'INV_ADAPTIVE_NO_DEVICE_HARDCODE');
    assert.equal(adpCells.length, 8);
    assert.ok(adpCells.every((c) => c.status === 'NOT_APPLICABLE' && c.reason === 'adaptive contract not enabled'));
    assert.equal(chk.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.ok, true);
    assert.equal(chk.invariants.INV_SPINA_CLEAN_GEN.ok, true);

    // Orphan contracts/adaptive.json fails closed cleanly when [adaptive] is disabled.
    fs.writeFileSync(path.join(appDir, 'contracts/adaptive.json'), JSON.stringify(defaultAdaptiveDoc(['macos']), null, 2) + '\n');
    const orphan = runCheck(appDir, { mode: 'dev', toolchains: { macos: true, ios: true, android: true, harmony: true, windows: true, linux: true, web: true, tui: true } });
    assert.equal(orphan.invariants.INV_SPINA_CLEAN_GEN.ok, false);
    assert.match(orphan.invariants.INV_SPINA_CLEAN_GEN.errors.join('\n'), /contracts\/adaptive\.json exists but \[adaptive\] is not enabled/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('spina init --adaptive scaffolds 8 pure-native outputs (48 on Android/HarmonyOS, 44 otherwise)', () => {
  const root = mkTmp();
  const fullDir = path.join(root, 'full-adp');
  const appleDir = path.join(root, 'apple-adp');
  try {
    assert.equal(runCli(['init', 'full-adp', '--dir', fullDir, '--all', '--adaptive']).status, 0);
    const fullDoc = JSON.parse(fs.readFileSync(path.join(fullDir, 'contracts/adaptive.json'), 'utf8'));
    assert.ok(fullDoc.tiers.every((t) => t.min_touch_target === 48));

    const expected = [
      'apple/Generated/SpinaAdaptive.generated.swift',
      'android/generated/SpinaAdaptive.generated.kt',
      'harmony/generated/SpinaAdaptive.generated.ets',
      'windows/Generated/SpinaAdaptive.generated.cs',
      'linux/generated/spina-adaptive.generated.css',
      'linux/generated/spina_adaptive.rs',
      'web/generated/spina-adaptive.generated.ts',
      'web/generated/spina-adaptive.generated.css',
    ];
    for (const rel of expected) {
      const abs = path.join(fullDir, rel);
      assert.ok(fs.existsSync(abs), `missing ${rel}`);
      assert.match(fs.readFileSync(abs, 'utf8'), /@generated by (?:spina \S+|spina-gen\/\d+) adaptive_sha256:[a-f0-9]{64} — DO NOT EDIT/);
    }
    // GTK4 CSS must never contain @media queries.
    const gtkCss = fs.readFileSync(path.join(fullDir, 'linux/generated/spina-adaptive.generated.css'), 'utf8');
    assert.doesNotMatch(gtkCss, /@media\b/);
    assert.match(gtkCss, /window\.spina-size-medium-fold/);

    const genChk = runGen(fullDir, { check: true });
    assert.equal(genChk.ok, true, JSON.stringify(genChk.errors));

    assert.equal(runCli(['init', 'apple-adp', '--dir', appleDir, '--platforms', 'macos,ios,web', '--adaptive']).status, 0);
    const appleDoc = JSON.parse(fs.readFileSync(path.join(appleDir, 'contracts/adaptive.json'), 'utf8'));
    assert.ok(appleDoc.tiers.every((t) => t.min_touch_target === 44));
    assert.equal(fs.existsSync(path.join(appleDir, 'android/generated/SpinaAdaptive.generated.kt')), false);

    // Android-only and HarmonyOS-only each enforce >= 48 independently.
    const andDir = path.join(root, 'and-adp');
    const harmDir = path.join(root, 'harm-adp');
    assert.equal(runCli(['init', 'and-adp', '--dir', andDir, '--platforms', 'android', '--adaptive']).status, 0);
    assert.ok(JSON.parse(fs.readFileSync(path.join(andDir, 'contracts/adaptive.json'), 'utf8')).tiers.every((t) => t.min_touch_target === 48));
    assert.equal(runCli(['init', 'harm-adp', '--dir', harmDir, '--platforms', 'harmony', '--adaptive']).status, 0);
    assert.ok(JSON.parse(fs.readFileSync(path.join(harmDir, 'contracts/adaptive.json'), 'utf8')).tiers.every((t) => t.min_touch_target === 48));
    assert.throws(() => { const d = defaultAdaptiveDoc(['harmony']); d.tiers[1].min_touch_target = 44; validateAdaptiveContract(d, { platforms: ['harmony'] }); }, />=48/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Adaptive schema validation rejects bad breakpoints, gaps/overlaps, cover panes, touch floors, duplicates, and bad viewports', () => {
  const base = () => defaultAdaptiveDoc(['macos', 'web']);
  assert.throws(() => { const d = base(); d.tiers[0].min_width = 1; validateAdaptiveContract(d, { platforms: ['macos'] }); }, /cover\.min_width must be 0/);
  assert.throws(() => { const d = base(); d.tiers[2].min_width = 375; validateAdaptiveContract(d, { platforms: ['macos'] }); }, /strictly monotonic/);
  assert.throws(() => { const d = base(); d.tiers[4].min_width = 5000; validateAdaptiveContract(d, { platforms: ['macos'] }); }, /0, 4096|<= 4096/);
  assert.throws(() => { const d = base(); d.tiers[1].min_touch_target = 1025; validateAdaptiveContract(d, { platforms: ['macos'] }); }, /<= 1024/);
  assert.throws(() => { const d = base(); d.tiers[1].max_width = 599; validateAdaptiveContract(d, { platforms: ['macos'] }); }, /gap\/overlap/);
  assert.throws(() => { const d = base(); d.tiers[2].max_width = 841; validateAdaptiveContract(d, { platforms: ['macos'] }); }, /gap\/overlap/);
  assert.throws(() => { const d = base(); d.tiers[0].pane_count = 2; validateAdaptiveContract(d, { platforms: ['macos'] }); }, /pane_count/);
  assert.throws(() => { const d = base(); d.tiers[1].min_touch_target = 43; validateAdaptiveContract(d, { platforms: ['macos'] }); }, />=44/);
  assert.throws(() => { const d = base(); d.tiers[1].min_touch_target = 44; validateAdaptiveContract(d, { platforms: ['android'] }); }, />=48/);
  assert.throws(() => validateAdaptiveContract(base(), { platforms: ['macos'], adaptive: { compact_height_max: 400, compact_height_max_explicit: true } }), /contradicts/);

  const root = mkTmp();
  const appDir = path.join(root, 'bad-adp');
  try {
    assert.equal(runCli(['init', 'bad-adp', '--dir', appDir, '--platforms', 'macos,web', '--adaptive']).status, 0);
    // Duplicate JSON key smuggling rejected
    const dupRaw = JSON.stringify(base()).replace('"schema_version":1', '"schema_version":1,"schema_version":1');
    fs.writeFileSync(path.join(appDir, 'contracts/adaptive.json'), dupRaw);
    assert.equal(runGen(appDir).ok, false);

    // Invalid viewports target disabled platform
    const tomlPath = path.join(appDir, 'spina.toml');
    const orig = fs.readFileSync(tomlPath, 'utf8');
    fs.writeFileSync(tomlPath, orig + 'android = ["phone"]\n');
    const rVp = runCli(['check', '--json', '--dir', appDir]);
    assert.equal(rVp.status, 1);
    assert.match(rVp.stdout, /not enabled in platforms/i);

    // adaptive.contract raw traversal rejected (both ../ and internal /../)
    fs.writeFileSync(tomlPath, orig.replace('contract = "contracts/adaptive.json"', 'contract = "../outside.json"'));
    const rTrav = runCli(['check', '--json', '--dir', appDir]);
    assert.equal(rTrav.status, 1);
    assert.match(rTrav.stdout, /adaptive\.contract/i);
    fs.writeFileSync(tomlPath, orig.replace('contract = "contracts/adaptive.json"', 'contract = "contracts/../contracts/adaptive.json"'));
    const rTrav2 = runCli(['check', '--json', '--dir', appDir]);
    assert.equal(rTrav2.status, 1);
    assert.match(rTrav2.stdout, /adaptive\.contract/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('INV_ADAPTIVE_NO_DEVICE_HARDCODE catches all 6 surfaces (incl. obfuscated & same-line adaptive) with 0 FP', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'guard-adp');
  try {
    assert.equal(runCli(['init', 'guard-adp', '--dir', appDir, '--all', '--adaptive']).status, 0);
    const wf = (rel, text) => { const f = path.join(appDir, rel); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, text); };
    // Clean FP controls across all 6 surfaces
    wf('apple/Sources/Clean.swift', '// UIDevice.current.userInterfaceIdiom\nlet msg = "UIScreen.main.bounds"\nfunc ok(horizontalSizeClass: Int) -> Int { SpinaAdaptive.classify(widthPt: 400, heightPt: 800).effectivePaneCount }\n');
    wf('android/src/Clean.kt', 'fun ok() { /* Build.MODEL */ val x = WindowSizeClass; val y = FoldingFeature }\n');
    wf('harmony/entry/src/main/ets/Clean.ets', 'export function ok() { return classifyAdaptive(840, 1100, 3); }\n');
    wf('windows/Clean.cs', 'public class Clean { double ok = 0; /* AnalyticsInfo.VersionInfo.DeviceFamily */ }\n');
    wf('linux/src/clean.rs', 'pub fn ok() { let _ = "gdk_monitor_get_geometry"; }\n');
    wf('web/src/clean.ts', 'export const screenReaderActive = true;\nexport const userAgentHeader = "custom";\nexport const isMobile = typeof matchMedia === "function" && matchMedia("(max-width: 600px)").matches;\n');
    const cleanRes = runCheck(appDir, { mode: 'dev', toolchains: { macos: true, ios: true, android: true, harmony: true, windows: true, linux: true, web: true } });
    assert.equal(cleanRes.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.ok, true, JSON.stringify(cleanRes.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.errors));

    // Inject device hardcode on all 6 surfaces (executable same-line adaptive API + hardcode, Rust lifetime, JS regex apostrophe, mixed-quote concat, native interpolations!)
    wf('apple/Sources/Bad.swift', 'let x = horizontalSizeClass == .compact ? UIDevice.current.userInterfaceIdiom : .unspecified\n');
    wf('android/src/Bad.kt', 'if (Build.MODEL.contains("Fold")) showTwoPanes()\n');
    wf('harmony/entry/src/main/ets/Bad.ets', 'const d = deviceInfo.deviceType;\n');
    wf('windows/Bad.cs', 'var f = AnalyticsInfo.VersionInfo.DeviceFamily;\n');
    wf('linux/src/bad.rs', 'fn b(monitor: &\'static Monitor) { monitor.geometry(); }\n');
    wf('web/src/bad.ts', 'const re = /\'/g; export const ua = navigator?.userAgent;\n');
    wf('web/src/bad_concat.ts', 'export const ua = navigator["user" + \'Agent\'];\n');
    wf('apple/Sources/Interp.swift', 'let s = "\\(UIDevice.current.model)"\n');
    wf('android/src/Interp.kt', 'val s = "${resources.displayMetrics.widthPixels}"\n');
    wf('windows/Interp.cs', 'var s = $"{AnalyticsInfo.VersionInfo.DeviceFamily}";\n');
    wf('web/src/clean_str.ts', 'export const example = \'navigator["user" + "Agent"]\';\n');
    wf('linux/src/clean_str.rs', 'pub const HELP: &str = "Run hostnamectl for details";\n');
    wf('apple/Sources/Latest.swift', 'let badProd = UIScreen.main.bounds.width\n');
    wf('android/src/test/java/LayoutFixture.kt', 'val m = Build.MODEL\n');
    wf('web/src/bad_second.ts', 'const doc = \'navigator["userAgent"]\'; export const ua = navigator["userAgent"];\n');
    wf('web/src/bad_opt_bracket.ts', 'export const ua = navigator?.["userAgent"];\n');
    wf('web/src/bad_js_str.ts', 'const t = "hello ${"; export const ua = navigator.userAgent;\n');
    wf('web/src/bad_tpl.ts', 'export const text = `${navigator["userAgent"]}`;\n');
    wf('web/src/bad_re_concat.ts', 'const re = /\'/g; export const ua = navigator[\'user\' + \'Agent\'];\n');
    wf('web/src/bad_re.jsx', 'const re = /\'/g; export const ua = navigator.userAgent;\n');
    wf('windows/Verbatim.cs', 'var s = $@"{AnalyticsInfo.VersionInfo.DeviceFamily}";\n');
    wf('apple/Sources/RawInterp.swift', 'let s = #"\\#(UIDevice.current.model)"#\n');
    wf('apple/Sources/RawLiteral.swift', 'let s = #"\\(UIDevice.current.model)"#\n');
    wf('web/src/bad_tpl_apos.ts', 'const msg = `it\'s ok`; export const ua = navigator[\'user\' + \'Agent\'];\n');
    wf('web/src/bad_tpl_expr.ts', 'export const ua = `${navigator[\'user\' + \'Agent\']}`;\n');
    wf('apple/Sources/RawMulti.swift', 'let s = #"""\ncontains "# safely\n"""#\nlet x = UIDevice.current.model\n');
    const badRes = runCheck(appDir, { mode: 'dev', toolchains: { macos: true, ios: true, android: true, harmony: true, windows: true, linux: true, web: true } });
    assert.equal(badRes.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.ok, false);
    const badFiles = new Set(badRes.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.findings.map((f) => f.file));
    for (const f of ['apple/Sources/Bad.swift', 'android/src/Bad.kt', 'harmony/entry/src/main/ets/Bad.ets', 'windows/Bad.cs', 'linux/src/bad.rs', 'web/src/bad.ts', 'web/src/bad_concat.ts', 'apple/Sources/Interp.swift', 'android/src/Interp.kt', 'windows/Interp.cs', 'apple/Sources/Latest.swift', 'web/src/bad_second.ts', 'web/src/bad_opt_bracket.ts', 'web/src/bad_js_str.ts', 'web/src/bad_tpl.ts', 'web/src/bad_re_concat.ts', 'web/src/bad_re.jsx', 'windows/Verbatim.cs', 'apple/Sources/RawInterp.swift', 'web/src/bad_tpl_apos.ts', 'web/src/bad_tpl_expr.ts', 'apple/Sources/RawMulti.swift']) {
      assert.ok(badFiles.has(f), `expected finding in ${f}, got ${[...badFiles].join(', ')}`);
    }
    assert.ok(!badFiles.has('web/src/clean_str.ts'), 'string literal must not false-positive');
    assert.ok(!badFiles.has('linux/src/clean_str.rs'), 'help string must not false-positive');
    assert.ok(!badFiles.has('android/src/test/java/LayoutFixture.kt'), 'lowercase test/ dir must stay excluded');
    assert.ok(!badFiles.has('apple/Sources/RawLiteral.swift'), 'Swift raw literal \\( must not false-positive');
    const surfaces = new Set(badRes.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.findings.map((f) => f.surface));
    assert.deepEqual([...surfaces].sort(), ['android', 'apple', 'harmony', 'linux', 'web', 'windows']);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('BookDual (#3214 / Decision #410 Option A): exact 2-pane for tabletop|book && sizeClass >= compact (runtime JS + Web TS + structural codegen checks)', async () => {
  // Runtime JS model assertions (0=cover, 1=compact, 2=medium_fold, 3=expanded, 4=wide; 0=flat, 1=tabletop, 2=book)
  assert.equal(adaptiveEffectivePanes(0, 2, 1), 1, 'cover (<375) stays 1-pane in book posture');
  assert.equal(adaptiveEffectivePanes(0, 2, 2), 1, 'cover (<375) clamps to 1-pane even with base=2');
  assert.equal(adaptiveEffectivePanes(1, 2, 1), 2, 'compact (375+) + book -> exact 2-pane BookDual');
  assert.equal(adaptiveEffectivePanes(1, 2, 0), 2, 'compact + book with base=0 -> 2-pane BookDual');
  assert.equal(adaptiveEffectivePanes(1, 2, 2), 2, 'compact + book with base=2 -> 2');
  assert.equal(adaptiveEffectivePanes(1, 2, 3), 2, 'compact + book with base=3 -> exact 2-pane BookDual');
  assert.equal(adaptiveEffectivePanes(2, 2, 1), 2, 'medium_fold + book with base=1 -> 2-pane');
  assert.equal(adaptiveEffectivePanes(3, 2, 2), 2, 'expanded + book -> 2-pane');
  assert.equal(adaptiveEffectivePanes(4, 2, 3), 2, 'wide (>=1200) + book -> exact 2-pane BookDual');
  assert.equal(adaptiveEffectivePanes(4, 1, 3), 2, 'wide (>=1200) + tabletop -> exact 2-pane');
  assert.equal(adaptiveEffectivePanes(4, 0, 3), 3, 'wide (>=1200) + flat preserves 3-pane');
  assert.equal(adaptiveEffectivePanes(1, 0, 1), 1, 'compact + flat stays 1-pane');

  const root = mkTmp();
  const appDir = path.join(root, 'bookdual-adp');
  try {
    assert.equal(runCli(['init', 'bookdual-adp', '--dir', appDir, '--all', '--adaptive']).status, 0);
    const rf = (rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

    // Runtime execution of generated Web TS resolver against boundary vectors (Node 24 native strip-types)
    const webTsPath = path.join(appDir, 'web/generated/spina-adaptive.generated.ts');
    const webMod = await import(pathToFileURL(webTsPath).href);
    assert.equal(webMod.classifyAdaptive(374, 800, 'book').effectivePaneCount, 1);
    assert.equal(webMod.classifyAdaptive(375, 800, 'book').effectivePaneCount, 2);
    assert.equal(webMod.classifyAdaptive(600, 800, 'book').effectivePaneCount, 2);
    assert.equal(webMod.classifyAdaptive(840, 1100, 'book').effectivePaneCount, 2);
    assert.equal(webMod.classifyAdaptive(1200, 900, 'book').effectivePaneCount, 2);
    assert.equal(webMod.classifyAdaptive(1200, 900, 'tabletop').effectivePaneCount, 2);
    assert.equal(webMod.classifyAdaptive(1200, 900, 'flat').effectivePaneCount, 3);
    assert.equal(webMod.classifyAdaptive(375, 800, 'flat').effectivePaneCount, 1);

    // Structural codegen assertions for native surfaces & CSS (compiler/GTK4 verification runs in L1 harness)
    assert.match(rf('apple/Generated/SpinaAdaptive.generated.swift'), /if sizeClass == \.cover \{ panes = 1 \}\n\s+else if posture == \.tabletop \|\| posture == \.book \{ panes = 2 \}\n\s+else \{ panes = spec\.paneCount \}/);
    assert.match(rf('android/generated/SpinaAdaptive.generated.kt'), /sizeClass == SpinaSizeClass\.COVER -> 1\n\s+posture == SpinaPosture\.TABLETOP \|\| posture == SpinaPosture\.BOOK -> 2\n\s+else -> spec\.paneCount/);
    assert.match(rf('harmony/generated/SpinaAdaptive.generated.ets'), /if \(sizeClass === SpinaSizeClass\.COVER\) \{ panes = 1; \}\n\s+else if \(posture === SpinaPosture\.TABLETOP \|\| posture === SpinaPosture\.BOOK\) \{ panes = 2; \}/);
    assert.match(rf('windows/Generated/SpinaAdaptive.generated.cs'), /int panes = sizeClass == SpinaSizeClass\.Cover \? 1 : \(posture == SpinaPosture\.Tabletop \|\| posture == SpinaPosture\.Book\) \? 2 : tier\.PaneCount;/);
    assert.match(rf('linux/generated/spina_adaptive.rs'), /let effective_pane_count = if size_class == SpinaSizeClass::Cover \{ 1 \} else if matches!\(posture, SpinaPosture::Tabletop \| SpinaPosture::Book\) \{ 2 \} else \{ spec\.pane_count \};/);

    const gtkCss = rf('linux/generated/spina-adaptive.generated.css');
    assert.doesNotMatch(gtkCss, /@media\b/);
    assert.match(gtkCss, /window\.spina-posture-book:not\(\.spina-size-cover\) \{ --[^}]+-active-panes: 2; \}/);

    const webCss = rf('web/generated/spina-adaptive.generated.css');
    for (const tier of ['compact', 'medium_fold', 'expanded', 'wide']) {
      assert.match(webCss, new RegExp(`\\[data-spina-posture="book"\\]\\[data-spina-size-class="${tier}"\\] \\{ --[^}]+-active-panes: 2; \\}`));
    }
    assert.match(webCss, /@media \(min-width: 375px\) \{ \[data-spina-posture="book"\]:not\(\[data-spina-size-class\]\) \{ --[^}]+-active-panes: 2; \} \}/);
    assert.doesNotMatch(webCss, /\[data-spina-posture="book"\]\[data-spina-size-class="cover"\]/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

const HAS_WASM32_TARGET = detectLocalRustTargets().includes('wasm32-unknown-unknown');

test('WASM32 Section 1/3 cabi-bytes signature check (real rustc cdylib positive + wrong i64 negative)', { skip: HAS_WASM32_TARGET ? false : 'wasm32-unknown-unknown rust target not installed' }, () => {
  const root = mkTmp();
  const appDir = path.join(root, 'wasm-sig');
  try {
    assert.equal(runCli(['init', 'wasm-sig', '--dir', appDir, '--platforms', 'web']).status, 0);
    const compileWasm = (abiRet, outFile) => {
      const rs = [
        `#[no_mangle] pub extern "C" fn spina_kernel_abi_version() -> ${abiRet} { 1 }`,
        '#[no_mangle] pub extern "C" fn spina_kernel_open(_a: i32, _b: i32, _c: i32, _d: i32) -> i32 { 0 }',
        '#[no_mangle] pub extern "C" fn spina_kernel_dispatch(_a: i32, _b: i32, _c: i32, _d: i32) -> i32 { 0 }',
        '#[no_mangle] pub extern "C" fn spina_kernel_snapshot(_a: i32, _b: i32) -> i32 { 0 }',
        '#[no_mangle] pub extern "C" fn spina_kernel_poll_effects(_a: i32, _b: i32, _c: i32) -> i32 { 0 }',
        '#[no_mangle] pub extern "C" fn spina_kernel_close(_a: i32) {}',
        '#[repr(C)] pub struct SpinaBuf { ptr: *mut u8, len: usize, cap: usize }',
        '#[no_mangle] pub extern "C" fn spina_buf_free(_buf: SpinaBuf) {}',
      ].join('\n');
      const crateName = path.basename(outFile, '.wasm').replace(/[^a-zA-Z0-9_]/g, '_');
      const rsPath = path.join(root, `${crateName}.rs`);
      fs.writeFileSync(rsPath, rs);
      execFileSync('rustc', ['--crate-type=cdylib', '--edition=2021', '--crate-name', crateName, '--target=wasm32-unknown-unknown', '-o', outFile, rsPath], { stdio: ['ignore', 'ignore', 'pipe'] });
    };
    fs.mkdirSync(path.join(appDir, 'generated/artifacts'), { recursive: true });
    const goodWasm = path.join(appDir, 'generated/artifacts/good.wasm');
    compileWasm('u32', goodWasm);
    const writeManifest = (rel) => {
      const m = {
        abi_version: CABI_BYTES_ABI_VERSION,
        contract_sha256: hashContractsDir(appDir).contractSha256,
        core_sha256: hashCoreSources(appDir),
        platforms: { web: { artifact_path: rel, artifact_sha256: sha256File(path.join(appDir, rel)), symbols: [...CABI_BYTES_SYMBOLS] } },
      };
      fs.writeFileSync(path.join(appDir, 'generated/abi-verified.json'), JSON.stringify(m) + '\n');
    };
    writeManifest('generated/artifacts/good.wasm');
    const goodChk = runCheck(appDir, { mode: 'dev', toolchains: { web: true } });
    assert.equal(goodChk.cell_matrix.cells.filter((c) => c.axis === 'cabi_x_platform' && c.status === 'PASS').length, 7, JSON.stringify(goodChk.cell_matrix.cells));

    // Wrong return signature (i64 instead of i32) must fail wasmExportsMatch directly & keep all 7 web ABI cells UNPROVISIONED.
    const badWasm = path.join(appDir, 'generated/artifacts/bad.wasm');
    compileWasm('u64', badWasm);
    assert.equal(wasmExportsMatch(fs.readFileSync(goodWasm), [...CABI_BYTES_SYMBOLS]), true);
    assert.equal(wasmExportsMatch(fs.readFileSync(badWasm), [...CABI_BYTES_SYMBOLS]), false);
    writeManifest('generated/artifacts/bad.wasm');
    const badChk = runCheck(appDir, { mode: 'dev', toolchains: { web: true } });
    const badAbi = badChk.cell_matrix.cells.filter((c) => c.axis === 'cabi_x_platform' && c.col === 'web');
    assert.deepEqual(badAbi.map((c) => c.row).sort(), [...CABI_BYTES_SYMBOLS].sort());
    assert.ok(badAbi.every((c) => c.status === 'UNPROVISIONED' && c.compiled_verified === false && /compiled-abi-manifest/.test(c.missing_toolchain ?? '')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('WASM32 Section 1/3 cabi-bytes signature check (always-on valid WASM module positive + wrong i64 negative)', () => {
  const encodeUleb = (n) => {
    const out = [];
    do {
      let b = n & 0x7f;
      n >>>= 7;
      if (n !== 0) b |= 0x80;
      out.push(b);
    } while (n !== 0);
    return out;
  };
  const section = (id, payload) => [id, ...encodeUleb(payload.length), ...payload];
  const buildMinimalWasm = (abiRetValType) => {
    const sigs = [
      { params: [], results: [abiRetValType] },
      { params: [0x7f, 0x7f, 0x7f, 0x7f], results: [0x7f] },
      { params: [0x7f, 0x7f, 0x7f, 0x7f], results: [0x7f] },
      { params: [0x7f, 0x7f], results: [0x7f] },
      { params: [0x7f, 0x7f, 0x7f], results: [0x7f] },
      { params: [0x7f], results: [] },
      { params: [0x7f], results: [] },
    ];
    const typePayload = [sigs.length, ...sigs.flatMap((s) => [0x60, s.params.length, ...s.params, s.results.length, ...s.results])];
    const funcPayload = [sigs.length, 0, 1, 2, 3, 4, 5, 6];
    const exportPayload = [
      CABI_BYTES_SYMBOLS.length,
      ...CABI_BYTES_SYMBOLS.flatMap((sym, idx) => {
        const nameBytes = [...Buffer.from(sym, 'utf8')];
        return [nameBytes.length, ...nameBytes, 0x00, idx];
      }),
    ];
    const codeBodies = sigs.map((s) => {
      const body = s.results.length === 0 ? [0x00, 0x0b] : [0x00, s.results[0] === 0x7e ? 0x42 : 0x41, 0x01, 0x0b];
      return [...encodeUleb(body.length), ...body];
    });
    const codePayload = [sigs.length, ...codeBodies.flat()];
    return Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, typePayload),
      ...section(3, funcPayload),
      ...section(7, exportPayload),
      ...section(10, codePayload),
    ]);
  };

  const root = mkTmp();
  const appDir = path.join(root, 'wasm-sig-bin');
  try {
    assert.equal(runCli(['init', 'wasm-sig-bin', '--dir', appDir, '--platforms', 'web']).status, 0);
    fs.mkdirSync(path.join(appDir, 'generated/artifacts'), { recursive: true });
    const goodWasm = path.join(appDir, 'generated/artifacts/good.wasm');
    const badWasm = path.join(appDir, 'generated/artifacts/bad.wasm');
    fs.writeFileSync(goodWasm, buildMinimalWasm(0x7f));
    fs.writeFileSync(badWasm, buildMinimalWasm(0x7e));
    assert.equal(WebAssembly.validate(fs.readFileSync(goodWasm)), true);
    assert.equal(WebAssembly.validate(fs.readFileSync(badWasm)), true);
    assert.equal(wasmExportsMatch(fs.readFileSync(goodWasm), [...CABI_BYTES_SYMBOLS]), true);
    assert.equal(wasmExportsMatch(fs.readFileSync(badWasm), [...CABI_BYTES_SYMBOLS]), false);

    const writeManifest = (rel) => {
      const m = {
        abi_version: CABI_BYTES_ABI_VERSION,
        contract_sha256: hashContractsDir(appDir).contractSha256,
        core_sha256: hashCoreSources(appDir),
        platforms: { web: { artifact_path: rel, artifact_sha256: sha256File(path.join(appDir, rel)), symbols: [...CABI_BYTES_SYMBOLS] } },
      };
      fs.writeFileSync(path.join(appDir, 'generated/abi-verified.json'), JSON.stringify(m) + '\n');
    };
    writeManifest('generated/artifacts/good.wasm');
    const goodChk = runCheck(appDir, { mode: 'dev', toolchains: { web: true } });
    assert.equal(goodChk.cell_matrix.cells.filter((c) => c.axis === 'cabi_x_platform' && c.status === 'PASS').length, 7);

    writeManifest('generated/artifacts/bad.wasm');
    const badChk = runCheck(appDir, { mode: 'dev', toolchains: { web: true } });
    const badAbi = badChk.cell_matrix.cells.filter((c) => c.axis === 'cabi_x_platform' && c.col === 'web');
    assert.deepEqual(badAbi.map((c) => c.row).sort(), [...CABI_BYTES_SYMBOLS].sort());
    assert.ok(badAbi.every((c) => c.status === 'UNPROVISIONED' && c.compiled_verified === false && /compiled-abi-manifest/.test(c.missing_toolchain ?? '')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
