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
    assert.match(out.invariants.INV_SPINA_CLEAN_GEN.errors.join('\n'), /unexpected extra file in web\/generated/i);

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
