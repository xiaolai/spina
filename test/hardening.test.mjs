import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { stripComments, extractGoImports } from '../src/lexer.mjs';
import { validateAndExpandConfig } from '../src/config.mjs';
import { ERROR_CODES } from '../src/constants.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN = path.join(REPO_ROOT, 'bin', 'spina.mjs');

const mkTmp = (p = 'spina-h-') => fs.mkdtempSync(path.join(os.tmpdir(), p));

function runCli(args, env = {}) {
  const cleanEnv = { ...process.env, ...env };
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR']) {
    delete cleanEnv[k];
  }
  try {
    return { status: 0, stdout: execFileSync('node', [BIN, ...args], { encoding: 'utf8', env: cleanEnv, stdio: ['ignore', 'pipe', 'pipe'] }), stderr: '' };
  } catch (err) {
    return { status: err.status ?? 1, stdout: err.stdout ?? '', stderr: err.stderr ?? '' };
  }
}

test('Task #3095 P0 — ownership preflight, obsolete edit conflict, and release SPINA_TOOLCHAINS_OVERRIDE ban', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'own');
  try {
    assert.equal(runCli(['init', 'own', '--dir', appDir, '--all']).status, 0);

    // Release rejects SPINA_TOOLCHAINS_OVERRIDE fail-closed
    const relOv = runCli(['check', '--mode', 'release', '--json', '--dir', appDir], { SPINA_TOOLCHAINS_OVERRIDE: 'macos,ios,android,harmony,windows,linux,web' });
    assert.equal(relOv.status, 1);
    assert.match(relOv.stdout, /SPINA_TOOLCHAINS_OVERRIDE.*forbidden in release/i);

    // Obsolete edited managed artifact triggers hard conflict instead of silent delete
    const tomlPath = path.join(appDir, 'spina.toml');
    const hdr = path.join(appDir, 'core/include/spina_kernel.h');
    fs.appendFileSync(hdr, '// user edit\n');
    const hdrBytes = fs.readFileSync(hdr, 'utf8');
    fs.writeFileSync(tomlPath, fs.readFileSync(tomlPath, 'utf8').replace('bridge = "cabi-bytes"', 'bridge = "uniffi"'));
    const genConflict = runCli(['gen', '--dir', appDir]);
    assert.equal(genConflict.status, 1);
    assert.match(genConflict.stderr, /Conflict: obsolete managed artifact/i);
    assert.equal(fs.readFileSync(hdr, 'utf8'), hdrBytes);

    // Ownership preflight refuses overwriting unowned handwritten file
    const app2 = path.join(root, 'unowned');
    fs.mkdirSync(path.join(app2, 'web/generated'), { recursive: true });
    fs.writeFileSync(path.join(app2, 'web/generated/spina-tokens.generated.css'), '/* handwritten */\n');
    const rInit = runCli(['init', 'unowned', '--dir', app2]);
    assert.equal(rInit.status, 1);
    assert.match(rInit.stderr, /unowned existing file/i);
    assert.equal(fs.readFileSync(path.join(app2, 'web/generated/spina-tokens.generated.css'), 'utf8'), '/* handwritten */\n');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Task #3095 P0 — CJK brand leak, empty_secret_patterns.json decoy, lexer edge cases, nested build/, cross-dir store, ratchet containment', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'sec');
  try {
    // Shared lexer preserves string "/*", Go raw backtick, Rust rune '"', and extracts imports safely
    assert.match(stripComments('const s = "/*"; realCode();', { lang: 'c' }), /realCode\(\)/);
    assert.deepEqual(extractGoImports('package p\nconst s = "/*"\nimport (\n  `example.com/a/b`\n)\nvar r = \'"\'\n/* */'), ['example.com/a/b']);
    assert.match(stripComments('let q = \'"\'; let _ = std::panic::catch_unwind(|| {});', { lang: 'rust' }), /catch_unwind/);

    assert.equal(runCli(['init', 'sec', '--dir', appDir, '--archetype', 'daemon']).status, 0);
    // ERR_VALIDATION returned for invalid app_name
    assert.equal(validateAndExpandConfig({ schema_version: 1, app_name: 'Bad!' }).errorCode, ERROR_CODES.ERR_VALIDATION);

    // CJK brand leak ("旧品牌") caught without \b word-boundary blindspot
    fs.writeFileSync(path.join(appDir, 'contracts/brand.json'), JSON.stringify({ forbidden_terms: ['旧品牌'], allow_masks: [], allow_paths: [] }) + '\n');
    fs.writeFileSync(path.join(appDir, 'web/src/zh.ts'), 'export const msg = "欢迎使用旧品牌桌面版";\n');

    // Nested apple/Sources/build/HugeStore.swift NOT skipped + cross-dir macos/ + ios/ split caught + .rs store
    fs.mkdirSync(path.join(appDir, 'apple/Sources/build'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'apple/Sources/build/HugeStore.swift'), Array.from({ length: 501 }, (_, i) => `let x${i}=0`).join('\n') + '\n');
    fs.mkdirSync(path.join(appDir, 'macos'), { recursive: true });
    fs.mkdirSync(path.join(appDir, 'ios'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'macos/SplitStore.swift'), Array.from({ length: 650 - 200 }, (_, i) => `let m${i}=0`).join('\n') + '\n');
    fs.writeFileSync(path.join(appDir, 'ios/SplitStore+Ext.swift'), Array.from({ length: 650 - 200 }, (_, i) => `let i${i}=0`).join('\n') + '\n');
    fs.writeFileSync(path.join(appDir, 'macos/SplitStoreHelper.swift'), Array.from({ length: 400 }, (_, i) => `let h${i}=0`).join('\n') + '\n');

    // EISDIR prebuilt artifact + extra file in web/generated/
    const lockPath = path.join(appDir, 'spina.lock');
    fs.mkdirSync(path.join(appDir, 'prebuilt.dir'), { recursive: true });
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    lock.prebuilt_artifacts = { 'prebuilt.dir': '0'.repeat(64) };
    fs.writeFileSync(lockPath, JSON.stringify(lock, null, 2) + '\n');
    fs.writeFileSync(path.join(appDir, 'web/generated/stray.ts'), 'export const stray = 1;\n');

    // clients/ios TCC ref caught
    fs.mkdirSync(path.join(appDir, 'clients/ios'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'clients/ios/Bad.swift'), '// packaging/macos-tcc/libsecd.dylib\n');

    const chk = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir]);
    assert.equal(chk.status, 1);
    const out = JSON.parse(chk.stdout);
    assert.match(out.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors.join('\n'), /旧品牌/);
    assert.match(out.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors.join('\n'), /regular file/i);
    assert.match(out.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors.join('\n'), /clients\/ios\/Bad\.swift/);
    assert.match(out.invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /HugeStore\.swift/);
    assert.match(out.invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /apple:SplitStore/);
    assert.match(out.invariants.INV_SPINA_CLEAN_GEN.errors.join('\n'), /unexpected extra file in managed output dir: web\/generated\/stray\.ts/i);

    // Standalone ../ traversal + drive-relative C:../ + fixtures/secret_patterns.json decoy rejected
    const tomlPath = path.join(appDir, 'spina.toml');
    const orig = fs.readFileSync(tomlPath, 'utf8');
    fs.writeFileSync(tomlPath, orig + 'ratchet_file = "../outside_ratchet.json"\n');
    assert.match(runCli(['check', '--json', '--dir', appDir]).stdout, /safe repo-relative path/i);
    fs.writeFileSync(tomlPath, orig.replace('leak_patterns_ref = "$LEGION13_ROOT/scripts/secret_patterns.json"', 'leak_patterns_ref = "fixtures/secret_patterns.json"\nratchet_file = "C:../outside_ratchet.json"'));
    const badCfg = runCli(['check', '--json', '--dir', appDir]);
    assert.equal(badCfg.status, 1);
    assert.match(badCfg.stdout, /must equal/i);
    assert.match(badCfg.stdout, /safe repo-relative path/i);
    // JSON Unicode brand escape (\u65e7\u54c1\u724c == 旧品牌) caught
    fs.writeFileSync(tomlPath, orig);
    fs.writeFileSync(path.join(appDir, 'contracts/brand.json'), JSON.stringify({ forbidden_terms: ['旧品牌'], allow_masks: [], allow_paths: [] }) + '\n');
    fs.writeFileSync(path.join(appDir, 'web/src/leak.json'), '{"name":"\\u65e7\\u54c1\\u724c"}\n');
    assert.match(runCli(['check', '--json', '--dir', appDir]).stdout, /unallowlisted term \\"旧品牌\\".*leak\.json/i);
    // Nested TOML array rejected before recursion
    fs.writeFileSync(tomlPath, orig.replace(/platforms = \[[^\]]+\]/, 'platforms = [["web"]]'));
    assert.match(runCli(['check', '--json', '--dir', appDir]).stdout, /Nested arrays are not supported/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Task #3095 P1 — Tonus genres.-1/1, nested {value,description} namespace, plural emit, DTCG {value,unit}, dup JSON keys, window:number[]', () => {
  const root = mkTmp();
  const appDir = path.join(root, 'p1');
  try {
    assert.equal(runCli(['init', 'p1', '--dir', appDir, '--archetype', 'inproc', '--audio-rt', '--all']).status, 0);

    // 1. Nested { value, description } namespace stays nested; genres.-1 and genres.1 do not collide; plural emitted
    fs.writeFileSync(path.join(appDir, 'contracts/i18n/en.json'), JSON.stringify({
      appName: 'Tonus',
      genres: { '-1': 'Unknown', '1': 'Rock' },
      items: { $leaf: true, plural: { one: '{n} item', other: '{n} items' }, value: '{n} items' },
      meta: { $group: true, description: 'Desc text', value: 'Val text' },
    }, null, 2) + '\n');
    fs.writeFileSync(path.join(appDir, 'contracts/i18n/zh-Hans.json'), JSON.stringify({
      appName: 'Tonus',
      genres: { '-1': '未知', '1': '摇滚' },
      items: { $leaf: true, plural: { one: '{n} 项', other: '{n} 项' }, value: '{n} 项' },
      meta: { $group: true, description: '描述', value: '数值' },
    }, null, 2) + '\n');

    // 2. DTCG 2025.10 { value, unit } dimension & duration
    const tPath = path.join(appDir, 'contracts/tokens.json');
    const tok = JSON.parse(fs.readFileSync(tPath, 'utf8'));
    tok.space.md = { $value: { value: 16, unit: 'px' }, $type: 'dimension' };
    tok.motion.fast = { $value: { value: 150, unit: 'ms' }, $type: 'duration' };
    fs.writeFileSync(tPath, JSON.stringify(tok, null, 2) + '\n');

    // 3. `window: number[]` parameter annotation in AudioWorklet is NOT flagged as DOM access
    fs.writeFileSync(path.join(appDir, 'web/src/spina-audio-worklet.ts'), 'export function proc(window: number[]): number { return window ? 1 : 0; }\nregisterProcessor("spina-rt", proc as never);\n');

    // Actually test gen succeeds & emits non-colliding Android keys + plurals + nested meta.value/meta.description
    const g = runCli(['gen', '--dir', appDir]);
    assert.equal(g.status, 0, g.stderr);
    const androidXml = fs.readFileSync(path.join(appDir, 'android/generated/res/values/strings.xml'), 'utf8');
    assert.match(androidXml, /name="genres_neg_1"/);
    assert.match(androidXml, /name="genres_1"/);
    assert.match(androidXml, /<plurals name="items_plural">/);
    assert.match(androidXml, /name="meta_description"/);
    assert.match(androidXml, /name="meta_value"/);
    const webI18n = JSON.parse(fs.readFileSync(path.join(appDir, 'web/generated/i18n.generated.json'), 'utf8'));
    assert.equal(webI18n.messages.en['meta.description'], 'Desc text');
    assert.equal(webI18n.plurals.en.items.one, '{n} item');
    const webCss = fs.readFileSync(path.join(appDir, 'web/generated/spina-tokens.generated.css'), 'utf8');
    assert.match(webCss, /--p1-space-md:\s*16px;/);
    assert.match(webCss, /--p1-motion-fast:\s*150ms;/);
    assert.equal(runCli(['check', '--mode', 'dev', '--dir', appDir]).status, 0);

    // 4. Duplicate JSON key in schema_v1.json rejected
    fs.writeFileSync(path.join(appDir, 'contracts/schema_v1.json'), '{"settings":{"a":{"owner":"core","type":"bool","default":true},"a":{"owner":"shell","type":"bool","default":false}}}');
    assert.match(runCli(['gen', '--dir', appDir]).stderr, /duplicate JSON key/i);

    // 5. Draft 2020-12 minimum/maximum constraint check + non-nullable default: null rejected
    fs.writeFileSync(path.join(appDir, 'contracts/schema_v1.json'), JSON.stringify({
      properties: { bad: { type: 'integer', default: 5, minimum: 10, 'x-spina-owner': 'core' } },
    }) + '\n');
    assert.match(runCli(['gen', '--dir', appDir]).stderr, /< minimum 10/i);
    fs.writeFileSync(path.join(appDir, 'contracts/schema_v1.json'), JSON.stringify({
      properties: { bad: { type: 'string', default: null, 'x-spina-owner': 'core' } },
    }) + '\n');
    assert.match(runCli(['gen', '--dir', appDir]).stderr, /cannot be null/i);
    // 6. Delta P1 regressions: plural without "other", files.plural collision, multi-hop token alias $type mismatch
    const i18nEn = path.join(appDir, 'contracts/i18n/en.json');
    const i18nZh = path.join(appDir, 'contracts/i18n/zh-Hans.json');
    fs.writeFileSync(i18nEn, JSON.stringify({ items: { $leaf: true, plural: { one: '{n}' }, value: '{n}' } }) + '\n');
    fs.writeFileSync(i18nZh, JSON.stringify({ items: { $leaf: true, plural: { one: '{n}' }, value: '{n}' } }) + '\n');
    assert.match(runCli(['gen', '--dir', appDir]).stderr, /CLDR "other"/i);
    fs.writeFileSync(i18nEn, JSON.stringify({ files: { $leaf: true, plural: { other: '{n}' }, value: '{n}' }, 'files.plural': 'P' }) + '\n');
    fs.writeFileSync(i18nZh, JSON.stringify({ files: { $leaf: true, plural: { other: '{n}' }, value: '{n}' }, 'files.plural': 'P' }) + '\n');
    assert.match(runCli(['gen', '--dir', appDir]).stderr, /synthetic key collision/i);
    const badTok = JSON.parse(fs.readFileSync(tPath, 'utf8'));
    badTok.aliases = { mid: { $value: '{color.light.primary}' } };
    badTok.space.badAlias = { $type: 'dimension', $value: '{aliases.mid}' };
    fs.writeFileSync(tPath, JSON.stringify(badTok, null, 2) + '\n');
    assert.match(runCli(['gen', '--dir', appDir]).stderr, /Incompatible token alias \$type "color" \(expected "dimension"\)/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Tonus #3090 rulings — git-aware inventory, NUL secret-scan sniff, onboarding ratchet, unsorted i18n input', () => {
  const root = mkTmp('spina-tonus-');
  const appDir = path.join(root, 'tonus-r');
  try {
    // 1. Non-git dir skips .build and Cargo.toml-sibling target/, still catches build/HugeStore.swift & non-Cargo target/
    assert.equal(runCli(['init', 'tonus-r', '--dir', appDir, '--platforms', 'macos,web']).status, 0);
    fs.writeFileSync(path.join(appDir, 'core/Cargo.toml'), '[package]\nname = "core"\nversion = "0.1.0"\n');
    fs.mkdirSync(path.join(appDir, 'core/target/debug'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'core/target/debug/GenStore.swift'), Array.from({ length: 505 }, (_, i) => `let t${i}=0`).join('\n') + '\n');
    fs.mkdirSync(path.join(appDir, 'bindings/swift/.build/debug'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'bindings/swift/.build/debug/BuildStore.swift'), Array.from({ length: 505 }, (_, i) => `let b${i}=0`).join('\n') + '\n');
    assert.equal(runCli(['check', '--mode', 'dev', '--dir', appDir]).status, 0);

    // Non-Cargo top-level target/ is NOT ignored in non-git dir
    fs.mkdirSync(path.join(appDir, 'target'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'target/NonCargoStore.swift'), Array.from({ length: 501 }, (_, i) => `let n${i}=0`).join('\n') + '\n');
    const nonCargo = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir]);
    assert.equal(nonCargo.status, 1);
    assert.match(JSON.parse(nonCargo.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /target\/NonCargoStore\.swift/);
    fs.rmSync(path.join(appDir, 'target'), { recursive: true, force: true });

    fs.mkdirSync(path.join(appDir, 'build'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'build/HugeStore.swift'), Array.from({ length: 501 }, (_, i) => `let h${i}=0`).join('\n') + '\n');
    const nonGitBuild = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir]);
    assert.equal(nonGitBuild.status, 1);
    assert.match(JSON.parse(nonGitBuild.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /build\/HugeStore\.swift/);
    fs.rmSync(path.join(appDir, 'build'), { recursive: true, force: true });

    // 2. Unsorted human-authored i18n input accepted, emits canonically sorted identical outputs, dup keys rejected
    const enSorted = path.join(appDir, 'contracts/i18n/en.json');
    const zhSorted = path.join(appDir, 'contracts/i18n/zh-Hans.json');
    fs.writeFileSync(enSorted, JSON.stringify({ zKey: 'Last', aKey: 'First', nav: { tuner: 'Tuner', alpha: 'Alpha' } }, null, 2) + '\n');
    fs.writeFileSync(zhSorted, JSON.stringify({ zKey: '末', aKey: '首', nav: { tuner: '调音', alpha: '甲' } }, null, 2) + '\n');
    assert.equal(runCli(['gen', '--dir', appDir]).status, 0);
    const i18nA = JSON.parse(fs.readFileSync(path.join(appDir, 'web/generated/i18n.generated.json'), 'utf8'));
    fs.writeFileSync(enSorted, JSON.stringify({ nav: { alpha: 'Alpha', tuner: 'Tuner' }, aKey: 'First', zKey: 'Last' }, null, 2) + '\n');
    assert.equal(runCli(['gen', '--dir', appDir]).status, 0);
    const i18nB = JSON.parse(fs.readFileSync(path.join(appDir, 'web/generated/i18n.generated.json'), 'utf8'));
    delete i18nA._generated;
    delete i18nB._generated;
    assert.deepEqual(i18nB, i18nA);
    assert.deepEqual(Object.keys(i18nB.messages.en), ['aKey', 'nav.alpha', 'nav.tuner', 'zKey']);
    fs.writeFileSync(enSorted, '{"dup":"a","dup":"b"}\n');
    assert.match(runCli(['gen', '--dir', appDir]).stderr, /duplicate JSON key/i);
    fs.writeFileSync(enSorted, JSON.stringify({ aKey: 'First', nav: { alpha: 'Alpha', tuner: 'Tuner' }, zKey: 'Last' }, null, 2) + '\n');
    assert.equal(runCli(['gen', '--dir', appDir]).status, 0);

    // 3. Git-aware inventory excludes gitignored ordinary dir while catching force-tracked file in .build/ + secret-scan positive/negative control
    const gitEnv = { ...process.env };
    for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR']) delete gitEnv[k];
    fs.writeFileSync(path.join(appDir, '.gitignore'), 'core/target/\nbindings/swift/.build/\nignored_ordinary/\n');
    fs.mkdirSync(path.join(appDir, 'ignored_ordinary'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'ignored_ordinary/IgnoredStore.swift'), Array.from({ length: 505 }, (_, i) => `let z${i}=0`).join('\n') + '\n');
    execFileSync('git', ['-C', appDir, 'init', '-q'], { env: gitEnv });
    execFileSync('git', ['-C', appDir, 'config', 'user.email', 't@spina.local'], { env: gitEnv });
    execFileSync('git', ['-C', appDir, 'config', 'user.name', 'Test'], { env: gitEnv });
    const secCatDir = path.join(root, 'legion-sec', 'scripts');
    fs.mkdirSync(secCatDir, { recursive: true });
    fs.writeFileSync(path.join(secCatDir, 'secret_patterns.json'), JSON.stringify([{ name: 'tok', pattern: 'SECRET_TOKEN_XYZ' }]));
    // Positive control: plaintext + single planted NUL must STILL trigger secret scan
    fs.writeFileSync(path.join(appDir, 'blob.dat'), Buffer.concat([Buffer.from([0x00]), Buffer.from('SECRET_TOKEN_XYZ')]));
    execFileSync('git', ['-C', appDir, 'add', '-A'], { env: gitEnv });
    execFileSync('git', ['-C', appDir, 'commit', '--no-verify', '-q', '-m', 'base'], { env: gitEnv });
    const secPos = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], { LEGION13_ROOT: path.join(root, 'legion-sec') });
    assert.equal(secPos.status, 1);
    assert.match(JSON.parse(secPos.stdout).invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors.join('\n'), /pattern "tok" matched in blob\.dat/);
    // Negative control: real ELF binary magic is skipped cleanly
    fs.writeFileSync(path.join(appDir, 'blob.dat'), Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x00, 0x00, 0x00, 0x00]), Buffer.from('SECRET_TOKEN_XYZ')]));
    assert.equal(runCli(['check', '--mode', 'dev', '--dir', appDir], { LEGION13_ROOT: path.join(root, 'legion-sec') }).status, 0);
    // Plaintext GIF89a=example (no NULs) must STILL trigger secret scan
    fs.writeFileSync(path.join(appDir, 'gif_note.txt'), 'GIF89a=example SECRET_TOKEN_XYZ\n');
    const gifPos = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], { LEGION13_ROOT: path.join(root, 'legion-sec') });
    assert.equal(gifPos.status, 1);
    assert.match(JSON.parse(gifPos.stdout).invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors.join('\n'), /gif_note\.txt/);
    fs.rmSync(path.join(appDir, 'gif_note.txt'));
    // Swift/Kotlin interpolated loopback URLs caught
    const dmUrl = path.join(root, 'dm-url');
    assert.equal(runCli(['init', 'dm-url', '--dir', dmUrl, '--archetype', 'daemon']).status, 0);
    fs.mkdirSync(path.join(dmUrl, 'apple/Sources'), { recursive: true });
    fs.writeFileSync(path.join(dmUrl, 'apple/Sources/Net.swift'), 'let u = "http://127.0.0.1:\\(port)/ping"\n');
    fs.writeFileSync(path.join(dmUrl, 'android/Net.kt'), 'val u = "http://localhost:$port/"\n');
    fs.writeFileSync(path.join(dmUrl, 'web/src/net.ts'), 'export const u = "http://localhost:" + port;\n');
    const dmChk = runCli(['check', '--mode', 'dev', '--json', '--dir', dmUrl], { LEGION13_ROOT: path.join(root, 'legion-sec') });
    assert.equal(dmChk.status, 1);
    const rtErrs = JSON.parse(dmChk.stdout).invariants.INV_RT_AND_WIRING_ISOLATION.errors.join('\n');
    assert.match(rtErrs, /Net\.swift/);
    assert.match(rtErrs, /Net\.kt/);
    assert.match(rtErrs, /net\.ts/);
    // Force-tracked file inside .build/ IS caught inside git repo
    fs.writeFileSync(path.join(appDir, 'bindings/swift/.build/debug/TrackedBuildStore.swift'), Array.from({ length: 501 }, (_, i) => `let k${i}=0`).join('\n') + '\n');
    execFileSync('git', ['-C', appDir, 'add', '-f', 'bindings/swift/.build/debug/TrackedBuildStore.swift'], { env: gitEnv });
    const trackedDotBuild = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], { LEGION13_ROOT: path.join(root, 'legion-sec') });
    assert.equal(trackedDotBuild.status, 1);
    assert.match(JSON.parse(trackedDotBuild.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /TrackedBuildStore\.swift/);
    execFileSync('git', ['-C', appDir, 'rm', '-f', '--quiet', 'bindings/swift/.build/debug/TrackedBuildStore.swift'], { env: gitEnv });

    // 4. First-time onboarding ratchet (4-part rule): dev WARN ok when <= measured LOC, release fails, inflated fails, renamed fails
    fs.mkdirSync(path.join(appDir, 'apple/Sources'), { recursive: true });
    fs.writeFileSync(path.join(appDir, 'apple/Sources/LegacyStore.swift'), Array.from({ length: 520 }, (_, i) => `let l${i}=0`).join('\n') + '\n');
    const tomlPath = path.join(appDir, 'spina.toml');
    const origToml = fs.readFileSync(tomlPath, 'utf8');
    fs.writeFileSync(tomlPath, origToml.replace('[guards]\n', '[guards]\nratchet_file = "spina.ratchet.json"\n'));
    fs.writeFileSync(path.join(appDir, 'spina.ratchet.json'), JSON.stringify({ store_files: { './apple/Sources/LegacyStore.swift': 520 }, store_aggregates: {}, go_files: {} }));
    const onbDev = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], { LEGION13_ROOT: path.join(root, 'legion-sec') });
    assert.equal(onbDev.status, 0, onbDev.stdout + onbDev.stderr);
    assert.match(JSON.parse(onbDev.stdout).invariants.INV_ONE_OWNER_RATCHET.warnings.join('\n'), /first-time onboarding ratchet accepted/i);
    const onbRel = runCli(['check', '--mode', 'release', '--json', '--dir', appDir], { LEGION13_ROOT: path.join(root, 'legion-sec') });
    assert.equal(onbRel.status, 1);
    assert.match(JSON.parse(onbRel.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /no git baseline found/i);

    // Pre-inflated cap rejected on day 1
    fs.writeFileSync(path.join(appDir, 'spina.ratchet.json'), JSON.stringify({ store_files: { 'apple/Sources/LegacyStore.swift': 550 }, store_aggregates: {}, go_files: {} }));
    const onbInfl = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], { LEGION13_ROOT: path.join(root, 'legion-sec') });
    assert.equal(onbInfl.status, 1);
    assert.match(JSON.parse(onbInfl.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /exceeds current measured LOC/i);

    // Missing file cap rejected on day 1
    fs.writeFileSync(path.join(appDir, 'spina.ratchet.json'), JSON.stringify({ store_files: { 'apple/Sources/GhostStore.swift': 10 }, store_aggregates: {}, go_files: {} }));
    const onbGhost = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], { LEGION13_ROOT: path.join(root, 'legion-sec') });
    assert.equal(onbGhost.status, 1);
    assert.match(JSON.parse(onbGhost.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /does not match an existing store file/i);

    // Renaming ratchet_file blocked when base commit's spina.toml already declared guards.ratchet_file
    fs.writeFileSync(tomlPath, origToml.replace('[guards]\n', '[guards]\nratchet_file = "old.ratchet.json"\n'));
    fs.writeFileSync(path.join(appDir, 'old.ratchet.json'), JSON.stringify({ store_files: { 'apple/Sources/LegacyStore.swift': 520 }, store_aggregates: {}, go_files: {} }));
    fs.rmSync(path.join(appDir, 'spina.ratchet.json'));
    execFileSync('git', ['-C', appDir, 'add', '-A'], { env: gitEnv });
    execFileSync('git', ['-C', appDir, 'commit', '--no-verify', '-q', '-m', 'with old ratchet'], { env: gitEnv });
    fs.writeFileSync(tomlPath, origToml.replace('[guards]\n', '[guards]\nratchet_file = "spina.ratchet.json"\n'));
    fs.writeFileSync(path.join(appDir, 'spina.ratchet.json'), JSON.stringify({ store_files: { 'apple/Sources/LegacyStore.swift': 520 }, store_aggregates: {}, go_files: {} }));
    const onbRen = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], { LEGION13_ROOT: path.join(root, 'legion-sec') });
    assert.equal(onbRen.status, 1);
    assert.match(JSON.parse(onbRen.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /renaming ratchet file is forbidden/i);

    // Tracked build/HugeStore.swift caught even inside git repo when .gitignore ignores build/
    fs.writeFileSync(tomlPath, origToml);
    fs.mkdirSync(path.join(appDir, 'build'), { recursive: true });
    fs.appendFileSync(path.join(appDir, '.gitignore'), 'build/\n');
    fs.writeFileSync(path.join(appDir, 'build/HugeStore.swift'), Array.from({ length: 501 }, (_, i) => `let g${i}=0`).join('\n') + '\n');
    execFileSync('git', ['-C', appDir, 'add', '-f', 'build/HugeStore.swift'], { env: gitEnv });
    const trackedBuild = runCli(['check', '--mode', 'dev', '--json', '--dir', appDir], { LEGION13_ROOT: path.join(root, 'legion-sec') });
    assert.equal(trackedBuild.status, 1);
    assert.match(JSON.parse(trackedBuild.stdout).invariants.INV_ONE_OWNER_RATCHET.errors.join('\n'), /build\/HugeStore\.swift/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Task #3341 — secret-scan decouples display redaction from source scanning (Claviger 0 FP + real secrets caught)', () => {
  const root = mkTmp('spina-3341-');
  try {
    const legionRoot = path.join(root, 'legion-sec');
    const scriptsDir = path.join(legionRoot, 'scripts');
    fs.mkdirSync(scriptsDir, { recursive: true });
    // Mirror Legion-13 display-redaction catalog (using split prefixes so diff scan never flags test source).
    const cat = {
      version: 1,
      patterns: [
        { name: 'anthropic_key', regex: `(?<![A-Za-z0-9_-])${'sk'}-ant-[A-Za-z0-9_-]{6,}`, flags: '', replace: '[REDACTED]' },
        { name: 'openai_key', regex: `(?<![A-Za-z0-9_-])${'sk'}-[A-Za-z0-9_-]{6,}`, flags: '', replace: '[REDACTED]' },
        { name: 'xai_key', regex: `(?<![A-Za-z0-9_-])${'xai'}-[A-Za-z0-9_-]{6,}`, flags: '', replace: '[REDACTED]' },
        { name: 'github_token', regex: `\\b(?:${'gh'}[opsu]_[A-Za-z0-9_]{6,}|${'github'}_pat_[A-Za-z0-9_]{6,})`, flags: '', replace: '[REDACTED]' },
        { name: 'google_api_key', regex: `\\b${'AI'}za[A-Za-z0-9_-]{6,}`, flags: '', replace: '[REDACTED]' },
        { name: 'private_key', regex: `${'BEG'}IN (?:[A-Z0-9 ]+ )?${'PRI'}VATE KEY`, flags: '', replace: '[REDACTED]' },
        { name: 'bearer_token', regex: `\\b${'Bear'}er\\s+[A-Za-z0-9._-]{6,}`, flags: 'i', replace: 'Bearer [REDACTED]' },
        { name: 'proxy_port_8787', regex: ':8787(?:/[A-Za-z0-9._-]+)*', flags: '', replace: '[REDACTED]' },
        { name: 'tailscale_url', regex: 'https?://(?:[^/\\s"\']{0,256}:8787|100\\.64\\.0\\.1)[^\\s"\']{0,2048}', flags: 'i', replace: '[REDACTED]' },
        { name: 'account_id', regex: '\\baccountId\\b\\s*[:=]\\s*(?!\\[REDACTED\\])[^\\s,}"\']+', flags: 'i', replace: 'accountId=[REDACTED]' },
        { name: 'provider_env_assign', regex: `\\b(?:GEMINI|DEEPSEEK|${'OPEN'}AI|${'ANTH'}ROPIC|GROK|XAI|CLAUDE_CODE)_[A-Z0-9_]*=(?!\\[REDACTED\\])\\S+`, flags: '', replace: '[REDACTED]' },
        { name: 'generic_secret_env', regex: `\\b[A-Z0-9_]*(?:${'API_' + 'KEY'}|${'SEC' + 'RET'}|${'PASS' + 'WORD'}|${'PASS' + 'WD'}|${'ACCESS_' + 'TOKEN'}|${'AUTH_' + 'TOKEN'})\\b=(?!\\[REDACTED\\])\\S+`, flags: '', replace: '[REDACTED]' },
        { name: 'cli_secret_flag', regex: `(?<![\\w-])(--?(?:${'api[-_]?' + 'key'}|${'tok' + 'en'}|${'sec' + 'ret'}|${'pass' + 'word'}|${'auth[-_]?' + 'token'})(?:=|\\s+))(?!\\[REDACTED\\])\\S+`, flags: 'i', replace: '$1[REDACTED]' },
      ],
    };
    fs.writeFileSync(path.join(scriptsDir, 'secret_patterns.json'), JSON.stringify(cat, null, 2));

    // Split keyword/prefix helpers so merge-gate diff scanner does not flag test literals.
    const PW = 'PASS' + 'WORD';
    const AK = 'API_' + 'KEY';
    const OAI = 'OPEN' + 'AI_' + AK;
    const BR = 'Bear' + 'er';
    const FL_PW = '--pass' + 'word';
    const FL_TOK = '--tok' + 'en';
    const FL_AK = '--api-' + 'key';
    const PS_PW = '-Pass' + 'word';

    // 1. Positive control (must pass with 0 FP): all Claviger false-positive shapes + POSIX required-var guards.
    const cleanDir = path.join(root, 'clean-claviger-shape');
    assert.equal(runCli(['init', 'cleanapp', '--dir', cleanDir, '--all']).status, 0);
    fs.writeFileSync(path.join(cleanDir, '.env.example'), `VAULTWARDEN_${PW}=replace-with-master-password\n`);
    fs.writeFileSync(path.join(cleanDir, 'README.md'), [
      `Set \`CLAVIGER_EDIT_LOGIN_${PW}=1\` or \`CLAVIGER_EDIT_NO_LOGIN_${PW}=true\` for fixture mode.`,
      `The metadata request carries the ${BR.toLowerCase()} token. The gateway validates it.`,
      `Authorization: ${BR} replace-with-bearer-token`,
    ].join('\n') + '\n');
    fs.mkdirSync(path.join(cleanDir, 'apple/Sources'), { recursive: true });
    fs.writeFileSync(path.join(cleanDir, 'apple/Sources/Vault.swift'), [
      'import Foundation',
      'func f(accountID: UUID) -> Bool {',
      '  let accountId = UUID()',
      '  return accountId == accountID',
      '}',
      `let h1 = ["Authorization": "${BR} fixture"]`,
      `let h2 = ["authorization": "${BR} synthetic"]`,
      `let pref = "sk-" + "ant-oat"`,
    ].join('\n') + '\n');
    fs.mkdirSync(path.join(cleanDir, 'web/src'), { recursive: true });
    fs.writeFileSync(path.join(cleanDir, 'web/src/vault.js'), [
      'export const mk = (bundle) => ({ accountId: bundle.accountId });',
      `export const check = (t) => t.startsWith('${'sk'}-ant-oat');`,
      'export const health = "http://127.0.0.1:8787/health";',
    ].join('\n') + '\n');
    fs.mkdirSync(path.join(cleanDir, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(cleanDir, 'scripts/rehearse.py'), [
      'import os',
      `env = dict(os.environ, CLAVIGER_FIXTURE_${PW}=config["password"])`,
      `env2 = dict(os.environ, ${OAI}=os.environ.get("OPENAI_API_KEY"))`,
    ].join('\n') + '\n');
    fs.writeFileSync(path.join(cleanDir, 'scripts/env-guards.sh'), [
      `export MY_${AK}=\${REQUIRED_${AK}:?missing}`,
      `export MY_${PW}="\${REQUIRED_${PW}:?missing or empty password}"`,
      `export ALT_${PW}='\${ALT_PW?must provide password}'`,
      `export EMPTY_${PW}=""`,
      `export REDACTED_${PW}=[REDACTED]`,
      `export VAR_OAI=${OAI}=os.environ.get("K")`,
      `export VAR_PROC=${OAI}=process.env.OPENAI_API_KEY`,
      `const ${OAI}=process.env.OPENAI_API_KEY || process.env.BACKUP_KEY;`,
      `cmd ${FL_TOK} "$API_TOKEN" ${FL_PW} "\${PW:?missing password}" ${FL_AK} <your-key>`,
      `cmd ${FL_PW} "$PW" || exit 1`,
    ].join('\n') + '\n');
    fs.writeFileSync(path.join(cleanDir, 'scripts/win.ps1'), `$user = New-LocalUser -Name $name ${PS_PW} $password -Description 'Fixture'\n`);

    const cleanRes = runCli(['check', '--mode', 'dev', '--json', '--dir', cleanDir], { LEGION13_ROOT: legionRoot });
    assert.equal(cleanRes.status, 0, cleanRes.stdout + cleanRes.stderr);
    const cleanJson = JSON.parse(cleanRes.stdout);
    assert.deepEqual(cleanJson.invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors, []);

    // 2. Negative controls (must fail closed): real secrets, benign+secret same-file, :-default, and multi-arg/spaced/multiline fallbacks.
    const negCases = [
      ['anthropic_key', 'k.txt', `${'sk'}-ant-${'a'.repeat(24)}\n`],
      ['openai_key', 'k.txt', `${'sk'}-proj-${'b'.repeat(24)}\n`],
      ['xai_key', 'k.txt', `${'xai'}-${'c'.repeat(24)}\n`],
      ['github_token', 'k.txt', `${'ghp'}_${'d'.repeat(24)}\n`],
      ['google_api_key', 'k.txt', `${'AI'}za${'e'.repeat(35)}\n`],
      ['private_key', 'k.pem', `-----${'BEG'}IN RSA ${'PRI'}VATE KEY-----\n`],
      ['bearer_token', 'hdr.txt', `${BR} ${'jwtRealTokenValue' + '12345'}\n`],
      ['generic_secret_env', 'mixed.env', `SAFE_${PW}=replace-with-master-password\nREAL_${PW}=hunter2RealSecretValue\n`],
      ['generic_secret_env', 'def_dash.sh', `DB_${PW}=\${DB_PW:-hardcodedFallback123}\n`],
      ['generic_secret_env', 'def_dash_sp.sh', `DB_${PW}="\${DB_PW:-hardcoded fallback spaced}"\n`],
      ['generic_secret_env', 'def_eq.sh', `DB_${PW}=\${DB_PW:=hardcodedAssign123}\n`],
      ['provider_env_assign', 'py_fb.py', `${OAI}=os.environ.get("K","real_secret_fallback")\n`],
      ['provider_env_assign', 'py_or_sp.py', `dict(os.environ, ${OAI}=os.getenv("OPENAI_API_KEY") or "real_secret_fallback")\n`],
      ['provider_env_assign', 'py_or_ml.py', `dict(os.environ, ${OAI}=os.getenv("OPENAI_API_KEY")\n  or "real_secret_fallback")\n`],
      ['provider_env_assign', 'js_or.js', `${OAI}=process.env.K||"real_secret_fallback"\n`],
      ['provider_env_assign', 'js_or_sp.js', `const ${OAI}=process.env.OPENAI_API_KEY || "real_secret_fallback";\n`],
      ['provider_env_assign', 'js_or_ml.js', `const ${OAI}=process.env.OPENAI_API_KEY\n  || "real_secret_fallback";\n`],
      ['provider_env_assign', 'js_chain_fb.js', `const ${OAI}=process.env.OPENAI_API_KEY || process.env.BACKUP_KEY || "real_secret_fallback";\n`],
      ['provider_env_assign', 'js_null.js', `${OAI}=process.env.K??"real_secret_fallback"\n`],
      ['provider_env_assign', 'js_null_sp.js', `const ${OAI}=process.env.OPENAI_API_KEY ?? "real_secret_fallback";\n`],
      ['generic_secret_env', 'sh_or_sp.sh', `DB_${PW}=$DB_PW || "real_secret_fallback"\n`],
      ['generic_secret_env', 'guard_or_sp.sh', `DB_${PW}="\${DB_PW:?missing msg}" || "real_secret_fallback"\n`],
      ['cli_secret_flag', 'cli_lit.sh', `cmd ${FL_PW} hardcodedSecretValue123\n`],
      ['cli_secret_flag', 'cli_def.sh', `cmd ${FL_PW} "\${PW:-fallbackSecret123}"\n`],
      ['cli_secret_flag', 'cli_or_sp.sh', `cmd ${FL_PW} $PW || "fallbackSecret123"\n`],
    ];
    for (const [expectedRule, fname, content] of negCases) {
      const negDir = path.join(root, `neg-${expectedRule}-${fname.replace(/[^a-z0-9]/gi, '_')}`);
      assert.equal(runCli(['init', 'negapp', '--dir', negDir, '--all']).status, 0);
      fs.writeFileSync(path.join(negDir, fname), content);
      const r = runCli(['check', '--mode', 'dev', '--json', '--dir', negDir], { LEGION13_ROOT: legionRoot });
      assert.equal(r.status, 1, `expected failure for ${expectedRule} (${fname})`);
      const errs = JSON.parse(r.stdout).invariants.INV_PLATFORM_BOUNDARY_AND_FAST_LOOP.errors.join('\n');
      assert.match(errs, new RegExp(`pattern "${expectedRule}" matched in ${fname.replace('.', '\\.')}`));
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
