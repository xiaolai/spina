/**
 * Wave W1A (#3788) tests:
 *  1. Stable Localizable.xcstrings writer (no per-key spina i18n_sha256 fallback comment churn).
 *  2. Opt-in [i18n] placeholder_style = "named" neutral IR across Swift, Android XML, .resw, .po (0 %@), Harmony, Web.
 *  3. Opt-in [i18n] win_helper = true emitting windows/Generated/LocalizedStrings.g.cs (cached ResourceLoader + safe Format()).
 *  4. INV_I18N_PARITY wired into check.mjs / cell-matrix.mjs / impact.mjs (placeholder multisets, CLDR plurals,
 *     RTL bidi safety, untranslated-EN leak guard + allowlist, Android/Windows folders, bundle_check, Darwin plutil -lint).
 *  5. Strict backward compatibility with default 0.5.x / 0.6.x settings.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { initProject } from '../src/emitters/scaffold.mjs';
import { runGen } from '../src/emitters/gen.mjs';
import { runCheck } from '../src/invariants/check.mjs';
import { loadSpinaConfig, validateAndExpandConfig } from '../src/kernel/config.mjs';
import { formatSpinaToml } from '../src/kernel/hash.mjs';
import { parseToml } from '../src/kernel/toml.mjs';
import { checkConsumption } from '../src/invariants/consumption.mjs';
import { runImpact } from '../src/proofs/impact.mjs';
import { SPINA_GENERATOR_ABI_REV, SPINA_VERSION, isManagedOutputPath, artifactDomainKey } from '../src/kernel/constants.mjs';

const mkTmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'spina-w1a-'));
const wf = (root, rel, content) => {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
};

function lineDiffCount(a, b) {
  const la = a.split('\n');
  const lb = b.split('\n');
  let i = 0;
  while (i < la.length && i < lb.length && la[i] === lb[i]) i++;
  let ea = la.length - 1;
  let eb = lb.length - 1;
  while (ea >= i && eb >= i && la[ea] === lb[eb]) { ea--; eb--; }
  return Math.max(ea - i + 1, eb - i + 1);
}

test('W1A (1): stable xcstrings drops fallback i18n_sha256 comment (1-key edit in 200-key catalog <= 15 diff lines, keeps explicit description)', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'stablexc', platforms: ['macos'] }).ok, true);
    const en = {};
    const zh = {};
    for (let i = 0; i < 200; i++) {
      const k = `item.k${String(i).padStart(3, '0')}`;
      en[k] = i === 0 ? { $leaf: true, description: 'Explicit translator note', value: `Item ${i}` } : `Item ${i}`;
      zh[k] = i === 0 ? { $leaf: true, description: 'Explicit translator note', value: `条目 ${i}` } : `条目 ${i}`;
    }
    wf(root, 'contracts/i18n/en.json', JSON.stringify(en, null, 2) + '\n');
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify(zh, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);

    const xcsPath = path.join(root, 'apple/Generated/Localizable.xcstrings');
    const before = fs.readFileSync(xcsPath, 'utf8');
    assert.equal(before.includes('i18n_sha256'), false, 'fallback i18n_sha256 comment must be omitted');
    const beforeDoc = JSON.parse(before);
    assert.equal(beforeDoc.strings['item.k000'].comment, 'Explicit translator note');
    assert.equal(Object.hasOwn(beforeDoc.strings['item.k001'], 'comment'), false);

    // Add 1 key (k200) and verify minimal diff (only the new key's stanza changes).
    en['item.k200'] = 'New Entry';
    zh['item.k200'] = '新条目';
    wf(root, 'contracts/i18n/en.json', JSON.stringify(en, null, 2) + '\n');
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify(zh, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);

    const after = fs.readFileSync(xcsPath, 'utf8');
    const afterDoc = JSON.parse(after);
    const diffKeys = [...new Set([...Object.keys(beforeDoc.strings), ...Object.keys(afterDoc.strings)])]
      .filter((k) => JSON.stringify(beforeDoc.strings[k]) !== JSON.stringify(afterDoc.strings[k]));
    assert.deepEqual(diffKeys, ['item.k200'], 'only the newly added key stanza may change');
    const changed = lineDiffCount(before, after);
    assert.ok(changed > 0 && changed <= 17, `expected 1..17 diff lines for 2-locale added key stanza, got ${changed}`);
    assert.equal(after.includes('i18n_sha256'), false);
    assert.equal(SPINA_GENERATOR_ABI_REV, '1');
    assert.equal(SPINA_VERSION, '0.6.0');

    // Single-locale (en.json only) 200-key catalog adding 1 key must be <= 15 diff lines.
    fs.rmSync(path.join(root, 'contracts/i18n/zh-Hans.json'), { force: true });
    assert.equal(runGen(root).ok, true);
    const beforeSingle = fs.readFileSync(xcsPath, 'utf8');
    en['item.k201'] = 'Another Entry';
    wf(root, 'contracts/i18n/en.json', JSON.stringify(en, null, 2) + '\n');
    assert.equal(runGen(root).ok, true);
    const afterSingle = fs.readFileSync(xcsPath, 'utf8');
    const changedSingle = lineDiffCount(beforeSingle, afterSingle);
    assert.ok(changedSingle > 0 && changedSingle <= 15, `expected <= 15 diff lines for 1-locale added key, got ${changedSingle}`);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W1A (2): opt-in placeholder_style="named" compiles neutral IR cleanly across all platforms (0 %@ in .po, Go & POSIX reordered, rejects raw %@)', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, {
      name: 'namedir',
      platforms: ['macos', 'android', 'windows', 'linux', 'harmony', 'web'],
    }).ok, true);
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[targets]\nlinux = "go"\n\n[i18n]\nplaceholder_style = "named"\n');
    const en = {
      app: { title: 'NamedIR' },
      greet: 'Hello {name}, {count} files ready ({ratio:float})',
      pct: 'Up {pct:int}% in {{zone}}',
      single: 'Open {path}',
      repeat: '{name} meets {name}',
      files: {
        $leaf: true,
        plural: {
          one: '{count} video in {folder}',
          other: '{count} videos in {folder}',
        },
        value: '{count} videos in {folder}',
      },
    };
    const zh = {
      app: { title: 'NamedIR' },
      greet: '{ratio:float} 比率下 {count} 个文件已为 {name} 准备就绪',
      pct: '在 {{zone}} 提升 {pct:int}%',
      single: '打开 {path}',
      repeat: '{name} 遇见 {name}',
      files: {
        $leaf: true,
        plural: {
          other: '{folder} 中有 {count} 个视频',
        },
        value: '{folder} 中有 {count} 个视频',
      },
    };
    wf(root, 'contracts/i18n/en.json', JSON.stringify(en, null, 2) + '\n');
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify(zh, null, 2) + '\n');
    const g = runGen(root);
    assert.equal(g.ok, true, g.errors.join('\n'));

    // Swift xcstrings
    const xcs = JSON.parse(fs.readFileSync(path.join(root, 'apple/Generated/Localizable.xcstrings'), 'utf8'));
    assert.equal(xcs.strings['greet'].localizations.en.stringUnit.value, 'Hello %1$@, %2$lld files ready (%3$f)');
    assert.equal(xcs.strings['greet'].localizations['zh-Hans'].stringUnit.value, '%3$f 比率下 %2$lld 个文件已为 %1$@ 准备就绪');
    assert.equal(xcs.strings['pct'].localizations.en.stringUnit.value, 'Up %lld%% in {zone}');
    assert.equal(xcs.strings['single'].localizations.en.stringUnit.value, 'Open %@');
    assert.equal(xcs.strings['repeat'].localizations.en.stringUnit.value, '%1$@ meets %1$@');
    assert.equal(xcs.strings['files.plural'].localizations['zh-Hans'].variations.plural.other.stringUnit.value, '%2$@ 中有 %1$lld 个视频');

    // Android strings.xml
    const xmlEn = fs.readFileSync(path.join(root, 'android/generated/res/values/strings.xml'), 'utf8');
    const xmlZh = fs.readFileSync(path.join(root, 'android/generated/res/values-b+zh+Hans/strings.xml'), 'utf8');
    assert.match(xmlEn, /<string name="greet">Hello %1\$s, %2\$d files ready \(%3\$f\)<\/string>/);
    assert.match(xmlZh, /<string name="greet">%3\$f 比率下 %2\$d 个文件已为 %1\$s 准备就绪<\/string>/);
    assert.match(xmlEn, /<string name="pct">Up %1\$d%% in \{zone\}<\/string>/);
    assert.match(xmlEn, /<string name="single">Open %1\$s<\/string>/);

    // Windows .resw
    const reswEn = fs.readFileSync(path.join(root, 'windows/Generated/Strings/en-US/Resources.resw'), 'utf8');
    const reswZh = fs.readFileSync(path.join(root, 'windows/Generated/Strings/zh-Hans/Resources.resw'), 'utf8');
    assert.match(reswEn, /<value>Hello \{0\}, \{1\} files ready \(\{2\}\)<\/value>/);
    assert.match(reswZh, /<value>\{2\} 比率下 \{1\} 个文件已为 \{0\} 准备就绪<\/value>/);
    assert.match(reswEn, /<value>Up \{0\}% in \{\{zone\}\}<\/value>/);
    assert.equal(reswEn.includes('%@'), false);

    // Linux .po (targets.linux = "go" -> Go %[N]s on reordered keys, 0 %@ everywhere)
    const poEn = fs.readFileSync(path.join(root, 'linux/generated/po/en.po'), 'utf8');
    const poZh = fs.readFileSync(path.join(root, 'linux/generated/po/zh-Hans.po'), 'utf8');
    assert.equal(poEn.includes('%@'), false);
    assert.equal(poZh.includes('%@'), false);
    assert.match(poEn, /msgstr "Hello %\[1\]s, %\[2\]d files ready \(%\[3\]f\)"/);
    assert.match(poZh, /msgstr "%\[3\]f 比率下 %\[2\]d 个文件已为 %\[1\]s 准备就绪"/);
    assert.match(poEn, /msgstr "Up %d%% in \{zone\}"/);
    assert.match(poEn, /msgstr "Open %s"/);
    assert.match(poZh, /msgstr\[0\] "%\[2\]s 中有 %\[1\]d 个视频"/);

    // Harmony & Web strip :type annotations & unescape braces
    const harmonyEn = JSON.parse(fs.readFileSync(path.join(root, 'harmony/entry/src/main/resources/base/element/string.json'), 'utf8'));
    assert.equal(harmonyEn.string.find((s) => s.name === 'pct').value, 'Up {pct}% in {zone}');
    const webJson = JSON.parse(fs.readFileSync(path.join(root, 'web/generated/i18n.generated.json'), 'utf8'));
    assert.equal(webJson.messages.en.greet, 'Hello {name}, {count} files ready ({ratio})');

    // POSIX positional check when targets.linux = "rust"
    const tomlRust = fs.readFileSync(path.join(root, 'spina.toml'), 'utf8').replace('linux = "go"', 'linux = "rust"');
    wf(root, 'spina.toml', tomlRust);
    assert.equal(runGen(root).ok, true);
    const poZhPosix = fs.readFileSync(path.join(root, 'linux/generated/po/zh-Hans.po'), 'utf8');
    assert.equal(poZhPosix.includes('%@'), false);
    assert.match(poZhPosix, /msgstr "%3\$f 比率下 %2\$d 个文件已为 %1\$s 准备就绪"/);

    // Mismatched source plural placeholder signatures (`gapPl`, `extraOne`) MUST fail closed under placeholder_style="named"
    // so neither GNU msgfmt --check-format argument gaps nor Go fmt.Sprintf %!(EXTRA ...) can ever ship.
    const enGap = { ...en, gapPl: { $leaf: true, plural: { one: '{count} file: {name}', other: '{count} files in {folder}' }, value: '{count} files in {folder}' } };
    const zhGap = { ...zh, gapPl: { $leaf: true, plural: { other: '{count} 个文件在 {folder}' }, value: '{count} 个文件在 {folder}' } };
    wf(root, 'contracts/i18n/en.json', JSON.stringify(enGap, null, 2) + '\n');
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify(zhGap, null, 2) + '\n');
    const gapReject = runGen(root);
    assert.equal(gapReject.ok, false);
    assert.match(gapReject.errors.join('\n'), /gapPl\.plural\.one.*must match.*gapPl\.plural\.other/);

    const enExtraOne = { ...en, extraOne: { $leaf: true, plural: { one: '{count} file: {name}', other: '{count} files' }, value: '{count} files' } };
    const zhExtraOne = { ...zh, extraOne: { $leaf: true, plural: { other: '{count} 个文件' }, value: '{count} 个文件' } };
    wf(root, 'contracts/i18n/en.json', JSON.stringify(enExtraOne, null, 2) + '\n');
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify(zhExtraOne, null, 2) + '\n');
    const extraReject = runGen(root);
    assert.equal(extraReject.ok, false);
    assert.match(extraReject.errors.join('\n'), /extraOne\.plural\.one.*must match.*extraOne\.plural\.other/);

    // Same-signature reordered plural + unformatted literal percentage + percentage prose inside named plural!
    const enValidEdge = {
      ...en,
      flatPct: '100% ready',
      offPlural: { $leaf: true, plural: { one: '{count} item 20% off', other: '{count} items 20% off' }, value: '{count} items 20% off' },
      reordPl: { $leaf: true, plural: { one: '{count} file in {folder}', other: '{folder}: {count} files' }, value: '{folder}: {count} files' },
    };
    const zhValidEdge = {
      ...zh,
      flatPct: '100% 就绪',
      offPlural: { $leaf: true, plural: { other: '{count} 件 8 折（20% off）' }, value: '{count} 件 8 折（20% off）' },
      reordPl: { $leaf: true, plural: { other: '{count} 个文件在 {folder}' }, value: '{count} 个文件在 {folder}' },
    };
    wf(root, 'contracts/i18n/en.json', JSON.stringify(enValidEdge, null, 2) + '\n');
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify(zhValidEdge, null, 2) + '\n');
    wf(root, 'spina.toml', fs.readFileSync(path.join(root, 'spina.toml'), 'utf8').replace('linux = "go"', 'linux = "rust"'));
    const edgeGen = runGen(root);
    assert.equal(edgeGen.ok, true, edgeGen.errors.join('\n'));
    const edgeXml = fs.readFileSync(path.join(root, 'android/generated/res/values/strings.xml'), 'utf8');
    assert.match(edgeXml, /<string name="flatpct" formatted="false">100% ready<\/string>/);
    assert.match(edgeXml, /<item quantity="one">%1\$d item 20%% off<\/item>/);
    assert.match(edgeXml, /<item quantity="one">%2\$d file in %1\$s<\/item>/);
    assert.match(edgeXml, /<item quantity="other">%1\$s: %2\$d files<\/item>/);
    const edgeXcs = JSON.parse(fs.readFileSync(path.join(root, 'apple/Generated/Localizable.xcstrings'), 'utf8'));
    assert.equal(edgeXcs.strings['flatPct'].localizations.en.stringUnit.value, '100% ready');
    const edgePo = fs.readFileSync(path.join(root, 'linux/generated/po/en.po'), 'utf8');
    assert.match(edgePo, /msgstr "100% ready"/);
    assert.match(edgePo, /msgid "%2\$d file in %1\$s"/);
    assert.match(edgePo, /msgid_plural "%1\$s: %2\$d files"/);
    if (fs.existsSync('/opt/homebrew/bin/msgfmt')) {
      const checkedPo = edgePo.replace(/(#\. key: reordPl\n)/, '$1#, c-format\n');
      const poTmp = path.join(root, 'reord-check.po');
      fs.writeFileSync(poTmp, checkedPo, 'utf8');
      execFileSync('msgfmt', ['--check-format', '-o', '/dev/null', poTmp], { stdio: 'pipe' });
    }
    wf(root, 'spina.toml', fs.readFileSync(path.join(root, 'spina.toml'), 'utf8').replace('linux = "rust"', 'linux = "go"'));
    assert.equal(runGen(root).ok, true);
    const edgePoGo = fs.readFileSync(path.join(root, 'linux/generated/po/en.po'), 'utf8');
    assert.match(edgePoGo, /msgid "%\[2\]d file in %\[1\]s"/);
    assert.match(edgePoGo, /msgid_plural "%\[1\]s: %\[2\]d files"/);
    wf(root, 'spina.toml', fs.readFileSync(path.join(root, 'spina.toml'), 'utf8').replace('linux = "go"', 'linux = "rust"'));

    // Negative control: raw %@ in named mode fails closed!
    const badEn = { ...en, bad: 'Hello %@' };
    const badZh = { ...zh, bad: '你好 %@' };
    wf(root, 'contracts/i18n/en.json', JSON.stringify(badEn, null, 2) + '\n');
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify(badZh, null, 2) + '\n');
    const badGen = runGen(root);
    assert.equal(badGen.ok, false);
    assert.match(badGen.errors.join('\n'), /forbids raw printf specifier.*%@/);

    // Negative control: type mismatch ({count:int} vs {count:string}) fails closed!
    wf(root, 'contracts/i18n/en.json', JSON.stringify({ ...en, typed: 'Total {x:int}' }, null, 2) + '\n');
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify({ ...zh, typed: '共 {x:string}' }, null, 2) + '\n');
    const typeBad = runGen(root);
    assert.equal(typeBad.ok, false);
    assert.match(typeBad.errors.join('\n'), /named placeholder mismatch/);

    // Negative control: duplicate multiset mismatch ({name} {name} vs {name}) fails closed!
    wf(root, 'contracts/i18n/en.json', JSON.stringify({ ...en, dup: '{name} and {name}' }, null, 2) + '\n');
    wf(root, 'contracts/i18n/zh-Hans.json', JSON.stringify({ ...zh, dup: '{name}' }, null, 2) + '\n');
    const dupBad = runGen(root);
    assert.equal(dupBad.ok, false);
    assert.match(dupBad.errors.join('\n'), /named placeholder mismatch/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W1A (3): opt-in win_helper=true emits LocalizedStrings.g.cs (default false emits zero helper) and integrates with consumption guard', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'winhlp', platforms: ['windows'] }).ok, true);
    const helperRel = 'windows/Generated/LocalizedStrings.g.cs';
    const helperAbs = path.join(root, helperRel);
    assert.equal(fs.existsSync(helperAbs), false, 'default win_helper=false must not emit LocalizedStrings.g.cs');
    assert.equal(isManagedOutputPath(helperRel), true);
    assert.equal(artifactDomainKey(helperRel), 'i18n');

    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[i18n]\nwin_helper = true\n\n[renderers.windows]\nconsumption_check = "enforce"\n');
    assert.equal(runGen(root).ok, true);
    assert.equal(fs.existsSync(helperAbs), true);
    const cs = fs.readFileSync(helperAbs, 'utf8');
    assert.match(cs, /Microsoft\.Windows\.ApplicationModel\.Resources\.Projection/);
    assert.match(cs, /Microsoft\.Windows\.SDK\.NET/);
    assert.match(cs, /s_loaderLock/);
    assert.equal(cs.includes('Lazy<'), false, 'must not permanently cache null resolver via Lazy<>');
    assert.match(cs, /ResourceLoader/);
    assert.match(cs, /public static string Get\(string key\)/);
    assert.match(cs, /public static string Format\(string key, params object\?\[\] args\)/);
    assert.match(cs, /catch \(FormatException\)/);

    // Round 1 P1 #4: handwritten unrelated LocalizedStrings class must NOT satisfy consumption guard.
    wf(root, 'windows/Services/LocalizedStrings.cs', [
      'namespace Scena.Windows.Services;',
      'public static class LocalizedStrings {',
      '  public static string Get(string k) => k;',
      '  public static string Format(string k, params object[] a) => k;',
      '}',
      'public class Consumer { public string X => LocalizedStrings.Get("app_title"); }',
    ].join('\n'));
    const cfgHand = loadSpinaConfig(root).config;
    const consHand = checkConsumption(root, cfgHand, { mode: 'release' });
    assert.equal(consHand.checks.find((c) => c.artifact === helperRel)?.ref_count, 0);
    assert.equal(consHand.checks.find((c) => c.artifact === 'windows/Generated/Strings/en-US/Resources.resw')?.ref_count, 0);

    // Cross-file handwritten LocalizedStrings must NOT satisfy consumption guard for separate consumer in same namespace.
    wf(root, 'windows/Services/LocalizedStrings.cs', [
      'namespace Scena.Windows.Services;',
      'public static class LocalizedStrings {',
      '  public static string Get(string k) => k;',
      '  public static string Format(string k, params object[] a) => k;',
      '}',
    ].join('\n'));
    wf(root, 'windows/Services/OtherConsumer.cs', [
      'using Spina.Generated;',
      'namespace Scena.Windows.Services;',
      'public class OtherConsumer { public string X => LocalizedStrings.Get("app_title"); }',
    ].join('\n'));
    const consCross = checkConsumption(root, cfgHand, { mode: 'release' });
    assert.equal(consCross.checks.find((c) => c.artifact === helperRel)?.ref_count, 0);
    assert.equal(consCross.checks.find((c) => c.artifact === 'windows/Generated/Strings/en-US/Resources.resw')?.ref_count, 0);
    fs.rmSync(path.join(root, 'windows/Services/OtherConsumer.cs'), { force: true });

    // Decision #583: unrelated handwritten Scena.Windows.Services.LocalizedStrings must NOT suppress
    // MainPage importing only Spina.Generated (different namespace).
    wf(root, 'windows/Services/LocalizedStrings.cs', [
      'namespace Scena.Windows.Services;',
      'public static class LocalizedStrings {',
      '  public static string Get(string k) => k;',
      '  public static string Format(string k, params object[] a) => k;',
      '}',
    ].join('\n'));
    wf(root, 'windows/MainPage.cs', [
      'using Spina.Generated;',
      'namespace Scena.Windows.Views;',
      'public class MainPage {',
      '  public string A => LocalizedStrings.Get("app_title");',
      '  public string B => LocalizedStrings.Format("app_greeting", "Caesar");',
      '  public string C => LocalizedStrings.Format("{missing", "x");',
      '}',
    ].join('\n'));
    const cfg = loadSpinaConfig(root).config;
    const cons = checkConsumption(root, cfg, { mode: 'release' });
    const hCheck = cons.checks.find((c) => c.artifact === helperRel);
    const rCheck = cons.checks.find((c) => c.artifact === 'windows/Generated/Strings/en-US/Resources.resw');
    assert.ok(hCheck && hCheck.ref_count >= 3, `expected LocalizedStrings.g.cs refs, got ${JSON.stringify(hCheck)}`);
    assert.ok(rCheck && rCheck.ref_count >= 2, `expected Resources.resw refs via LocalizedStrings, got ${JSON.stringify(rCheck)}`);
    fs.rmSync(path.join(root, 'windows/Services/LocalizedStrings.cs'), { force: true });

    // Execute generated LocalizedStrings.g.cs via dotnet when available to prove runtime fallback & FormatException safety.
    let netTfm = null;
    try {
      const rtOut = execFileSync('dotnet', ['--list-runtimes'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      const m = /Microsoft\.NETCore\.App (\d+)\./.exec(rtOut);
      if (m) netTfm = `net${m[1]}.0`;
    } catch {}
    if (netTfm) {
      const csDir = path.join(root, '_cs_rt');
      fs.mkdirSync(csDir, { recursive: true });
      fs.copyFileSync(helperAbs, path.join(csDir, 'LocalizedStrings.g.cs'));
      fs.writeFileSync(path.join(csDir, 'cs.csproj'), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>${netTfm}</TargetFramework><Nullable>enable</Nullable></PropertyGroup></Project>`);
      fs.writeFileSync(path.join(csDir, 'Program.cs'), [
        'using System;',
        'using Spina.Generated;',
        'static void Eq(string a, string b) { if (a != b) throw new Exception($"{a} != {b}"); }',
        'Eq(LocalizedStrings.Get("missing_key"), "missing_key");',
        'Eq(LocalizedStrings.Format("{unclosed", "x"), "{unclosed");',
        'Eq(LocalizedStrings.Format("missing_key", 42), "missing_key");',
        'LocalizedStrings.SetResolver(k => k == "greet" ? "Hi {0}, {1}" : k == "bad" ? "{0} {5}" : null);',
        'Eq(LocalizedStrings.Format("greet", "Caesar", 3), "Hi Caesar, 3");',
        'Eq(LocalizedStrings.Format("bad", "only"), "{0} {5}");',
        'Eq(LocalizedStrings.Format("nope", "x"), "nope");',
        'LocalizedStrings.SetResolver(null);',
        'Eq(LocalizedStrings.Get("greet"), "greet");',
      ].join('\n'));
      execFileSync('dotnet', ['run', '--nologo', '--verbosity', 'quiet'], { cwd: csDir, stdio: 'pipe' });
    }

    // Toggling win_helper back to false removes LocalizedStrings.g.cs cleanly on spina gen.
    const tomlOff = fs.readFileSync(path.join(root, 'spina.toml'), 'utf8').replace('win_helper = true', 'win_helper = false');
    wf(root, 'spina.toml', tomlOff);
    assert.equal(runGen(root).ok, true);
    assert.equal(fs.existsSync(helperAbs), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W1A (4): INV_I18N_PARITY covers CLDR plurals, RTL bidi, untranslated-EN allowlist, $VAR$ multiset, locale folders, bundle_check, plutil -lint, and NOT_APPLICABLE when i18n=none', () => {
  const root = mkTmp();
  try {
    // NOT_APPLICABLE when contracts.i18n = "none".
    const noI18n = path.join(root, 'no-i18n');
    assert.equal(initProject(noI18n, { name: 'noi18n', platforms: ['web'], i18n: 'none' }).ok, true);
    const resNa = runCheck(noI18n, { mode: 'dev', toolchains: { web: true }, skipEvidence: true });
    assert.equal(resNa.invariants.INV_I18N_PARITY.verdict, 'NOT_APPLICABLE');
    assert.equal(resNa.invariants.INV_I18N_PARITY.ok, true);

    // Multi-platform fixture with Arabic RTL, Russian plurals, Android + Windows + Apple.
    const app = path.join(root, 'full-i18n');
    assert.equal(initProject(app, { name: 'fulli18n', platforms: ['macos', 'android', 'windows', 'linux'] }).ok, true);
    const baseEn = {
      app: { title: 'FullI18N' },
      env: 'Token $API_KEY$ for $USER$',
      status: {
        ready: 'Ready to play',
        brand: 'Open Studio Pro',
      },
      items: {
        $leaf: true,
        plural: { one: '{n} item', other: '{n} items' },
        value: '{n} items',
      },
    };
    const baseZh = {
      app: { title: 'FullI18N' },
      env: '$USER$ 的令牌 $API_KEY$',
      status: {
        ready: '准备播放',
        brand: 'Open Studio Pro',
      },
      items: {
        $leaf: true,
        plural: { other: '{n} 项' },
        value: '{n} 项',
      },
    };
    const baseAr = {
      app: { title: 'FullI18N' },
      env: 'رمز $API_KEY$ للمستخدم $USER$',
      status: {
        ready: '\u2067جاهز للتشغيل\u2069',
        brand: 'Open Studio Pro',
      },
      items: {
        $leaf: true,
        plural: {
          zero: '{n} عنصر',
          one: 'عنصر واحد ({n})',
          two: 'عنصران ({n})',
          few: '{n} عناصر',
          many: '{n} عنصرًا',
          other: '{n} عنصر',
        },
        value: '{n} عنصر',
      },
    };
    const baseRu = {
      app: { title: 'FullI18N' },
      env: 'Токен $API_KEY$ для $USER$',
      status: {
        ready: 'Готово к запуску',
        brand: 'Open Studio Pro',
      },
      items: {
        $leaf: true,
        plural: {
          one: '{n} элемент',
          few: '{n} элемента',
          many: '{n} элементов',
          other: '{n} элемента',
        },
        value: '{n} элементов',
      },
    };
    wf(app, 'contracts/i18n/en.json', JSON.stringify(baseEn, null, 2) + '\n');
    wf(app, 'contracts/i18n/zh-Hans.json', JSON.stringify(baseZh, null, 2) + '\n');
    wf(app, 'contracts/i18n/ar.json', JSON.stringify(baseAr, null, 2) + '\n');
    wf(app, 'contracts/i18n/ru.json', JSON.stringify(baseRu, null, 2) + '\n');
    assert.equal(runGen(app).ok, true);

    // Legacy 0.6.0 back-compat: without [i18n] untranslated_allowlist / named mode, leaks warn without breaking check.
    const warnRes = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(warnRes.invariants.INV_I18N_PARITY.ok, true);
    assert.match(warnRes.invariants.INV_I18N_PARITY.warnings.join('\n'), /status\.brand.*untranslated from English/);

    // Opting into [i18n] untranslated_allowlist = [] enforces hard failure on status.brand.
    const baseToml = fs.readFileSync(path.join(app, 'spina.toml'), 'utf8');
    wf(app, 'spina.toml', `${baseToml}\n[i18n]\nuntranslated_allowlist = []\n`);
    const leakRes = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(leakRes.invariants.INV_I18N_PARITY.ok, false);
    assert.match(leakRes.invariants.INV_I18N_PARITY.errors.join('\n'), /status\.brand.*untranslated from English/);

    // Allowlisting status.brand passes cleanly and records rtl_locales = ['ar'].
    wf(app, 'spina.toml', `${baseToml}\n[i18n]\nuntranslated_allowlist = ["status.brand"]\n`);
    const passRes = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(passRes.invariants.INV_I18N_PARITY.ok, true, passRes.invariants.INV_I18N_PARITY.errors.join('\n'));
    assert.deepEqual(passRes.invariants.INV_I18N_PARITY.rtl_locales, ['ar']);
    if (process.platform === 'darwin') {
      assert.equal(passRes.invariants.INV_I18N_PARITY.verdict, 'PASS');
    } else {
      assert.equal(passRes.invariants.INV_I18N_PARITY.verdict, 'UNPROVISIONED');
    }

    // CLDR plural completeness failure on Arabic missing 'few'/'many'/'zero'/'two'.
    const badAr = structuredClone(baseAr);
    badAr.items.plural = { one: 'عنصر واحد ({n})', other: '{n} عنصر' };
    wf(app, 'contracts/i18n/ar.json', JSON.stringify(badAr, null, 2) + '\n');
    const cldrFail = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(cldrFail.invariants.INV_I18N_PARITY.ok, false);
    assert.match(cldrFail.invariants.INV_I18N_PARITY.errors.join('\n'), /CLDR required category "few"/);

    // Unbalanced bidi isolate fails closed.
    const bidiAr = structuredClone(baseAr);
    bidiAr.status.ready = '\u2067جاهز للتشغيل';
    wf(app, 'contracts/i18n/ar.json', JSON.stringify(bidiAr, null, 2) + '\n');
    const bidiFail = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(bidiFail.invariants.INV_I18N_PARITY.ok, false);
    assert.match(bidiFail.invariants.INV_I18N_PARITY.errors.join('\n'), /unclosed bidi isolate/);

    // Restore valid Arabic, verify $VAR$ mismatch fails closed.
    wf(app, 'contracts/i18n/ar.json', JSON.stringify(baseAr, null, 2) + '\n');
    const badDv = structuredClone(baseZh);
    badDv.env = '$USER$';
    wf(app, 'contracts/i18n/zh-Hans.json', JSON.stringify(badDv, null, 2) + '\n');
    const dvFail = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(dvFail.invariants.INV_I18N_PARITY.ok, false);
    assert.match(dvFail.invariants.INV_I18N_PARITY.errors.join('\n'), /\$VAR\$ placeholder mismatch/);
    wf(app, 'contracts/i18n/zh-Hans.json', JSON.stringify(baseZh, null, 2) + '\n');

    // Stray legacy Android / Windows locale folder fails closed.
    wf(app, 'android/generated/res/values-zh-Hans/strings.xml', '<resources/>');
    wf(app, 'windows/Generated/Strings/en/Resources.resw', '<root/>');
    const dirFail = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(dirFail.invariants.INV_I18N_PARITY.ok, false);
    assert.match(dirFail.invariants.INV_I18N_PARITY.errors.join('\n'), /unexpected Android locale folder/);
    assert.match(dirFail.invariants.INV_I18N_PARITY.errors.join('\n'), /unexpected Windows locale folder/);
    fs.rmSync(path.join(app, 'android/generated/res/values-zh-Hans'), { recursive: true, force: true });
    fs.rmSync(path.join(app, 'windows/Generated/Strings/en'), { recursive: true, force: true });

    // Round 1 P1 #9: deleting entire Android/Windows locale dirs must fail closed (never silently bypass).
    const androidResAbs = path.join(app, 'android/generated/res');
    const winStrAbs = path.join(app, 'windows/Generated/Strings');
    fs.renameSync(androidResAbs, `${androidResAbs}.bak`);
    fs.renameSync(winStrAbs, `${winStrAbs}.bak`);
    const missingDirFail = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(missingDirFail.invariants.INV_I18N_PARITY.ok, false);
    assert.match(missingDirFail.invariants.INV_I18N_PARITY.errors.join('\n'), /missing Android locale resource directory/);
    assert.match(missingDirFail.invariants.INV_I18N_PARITY.errors.join('\n'), /missing Windows locale resource directory/);
    fs.renameSync(`${androidResAbs}.bak`, androidResAbs);
    fs.renameSync(`${winStrAbs}.bak`, winStrAbs);

    // Optional bundle_check fails on missing AND comment-only build files, passes on executable declarations.
    const tomlBundle = fs.readFileSync(path.join(app, 'spina.toml'), 'utf8').replace('untranslated_allowlist = ["status.brand"]', 'untranslated_allowlist = ["status.brand"]\nbundle_check = true');
    wf(app, 'spina.toml', tomlBundle);
    const bFail = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(bFail.invariants.INV_I18N_PARITY.ok, false);
    assert.match(bFail.invariants.INV_I18N_PARITY.errors.join('\n'), /bundle_check/);

    wf(app, 'apple/Package.swift', '// resources: [.process("Generated/Localizable.xcstrings")]\n');
    wf(app, 'android/build.gradle.kts', '// resDirs += "generated/res"\n');
    wf(app, 'windows/App.csproj', '<!-- <PRIResource Include="Generated\\Strings\\**\\Resources.resw" /> -->\n');
    wf(app, 'linux/CMakeLists.txt', '# installs generated/po/*.po\n');
    const bCommentFail = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(bCommentFail.invariants.INV_I18N_PARITY.ok, false);
    assert.match(bCommentFail.invariants.INV_I18N_PARITY.errors.join('\n'), /apple build\/bundle/);
    assert.match(bCommentFail.invariants.INV_I18N_PARITY.errors.join('\n'), /android build/);
    assert.match(bCommentFail.invariants.INV_I18N_PARITY.errors.join('\n'), /windows project/);
    assert.match(bCommentFail.invariants.INV_I18N_PARITY.errors.join('\n'), /linux build/);

    wf(app, 'apple/Package.swift', 'resources: [.process("Generated/Localizable.xcstrings")]\n');
    wf(app, 'android/build.gradle.kts', 'android { sourceSets { getByName("main").res.srcDir("generated/res") } }\n');
    wf(app, 'windows/App.csproj', '<ItemGroup><PRIResource Include="Generated\\Strings\\**\\Resources.resw" /></ItemGroup>\n');
    wf(app, 'linux/CMakeLists.txt', 'install(DIRECTORY generated/po DESTINATION share/locale)\n');
    const bPass = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(bPass.invariants.INV_I18N_PARITY.ok, true, bPass.invariants.INV_I18N_PARITY.errors.join('\n'));

    // Decision #581 / Round 2 P1 #3: .xcconfig // comments and CMake #[[...]] bracket comments must NOT satisfy bundle_check.
    fs.rmSync(path.join(app, 'apple/Package.swift'), { force: true });
    wf(app, 'apple/Config.xcconfig', '// RESOURCES = Generated/Localizable.xcstrings\n');
    wf(app, 'linux/CMakeLists.txt', '#[[\ninstall(DIRECTORY generated/po DESTINATION share/locale)\n]]\n');
    const bCmtExtraFail = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(bCmtExtraFail.invariants.INV_I18N_PARITY.ok, false);
    assert.match(bCmtExtraFail.invariants.INV_I18N_PARITY.errors.join('\n'), /apple build\/bundle/);
    assert.match(bCmtExtraFail.invariants.INV_I18N_PARITY.errors.join('\n'), /linux build/);
    wf(app, 'apple/Config.xcconfig', 'RESOURCES = Generated/Localizable.xcstrings\n');
    wf(app, 'linux/CMakeLists.txt', 'install(DIRECTORY generated/po DESTINATION share/locale)\n');
    assert.equal(runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true }).invariants.INV_I18N_PARITY.ok, true);

    // Decision #581 / Round 2 P1 #1: real generated //go:embed passes bundle_check, while // //go:embed or /* //go:embed */ fail.
    const goEmbedApp = path.join(root, 'go-embed-bundle');
    assert.equal(initProject(goEmbedApp, { name: 'goeb', platforms: ['linux'] }).ok, true);
    fs.appendFileSync(path.join(goEmbedApp, 'spina.toml'), '\n[targets]\nlinux = "go"\n\n[i18n]\ngo_embed = true\nbundle_check = true\n');
    assert.equal(runGen(goEmbedApp).ok, true);
    const goPass = runCheck(goEmbedApp, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(goPass.invariants.INV_I18N_PARITY.ok, true, goPass.invariants.INV_I18N_PARITY.errors.join('\n'));
    const embedAbs = path.join(goEmbedApp, 'linux/generated/po/embed.go');
    const origEmbed = fs.readFileSync(embedAbs, 'utf8');
    wf(goEmbedApp, 'linux/generated/po/embed.go', 'package po\n// //go:embed en.po\n/*\n//go:embed zh-Hans.po\n*/\n');
    const goCmtFail = runCheck(goEmbedApp, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(goCmtFail.invariants.INV_I18N_PARITY.ok, false);
    assert.match(goCmtFail.invariants.INV_I18N_PARITY.errors.join('\n'), /linux build/);
    wf(goEmbedApp, 'linux/generated/po/embed.go', origEmbed);
    wf(app, 'apple/Package.swift', 'resources: [.process("Generated/Localizable.xcstrings")]\n');
    fs.rmSync(path.join(app, 'apple/Config.xcconfig'), { force: true });

    // Round 1 P1 #8: Hebrew CLDR plurals require one/two/other and accept valid two without gettext rejection.
    const heApp = path.join(root, 'he-i18n');
    assert.equal(initProject(heApp, { name: 'hei18n', platforms: ['linux'] }).ok, true);
    wf(heApp, 'contracts/i18n/en.json', JSON.stringify({ items: { $leaf: true, plural: { one: '{n} item', other: '{n} items' }, value: '{n} items' } }, null, 2) + '\n');
    wf(heApp, 'contracts/i18n/zh-Hans.json', JSON.stringify({ items: { $leaf: true, plural: { other: '{n} 项' }, value: '{n} 项' } }, null, 2) + '\n');
    wf(heApp, 'contracts/i18n/he.json', JSON.stringify({ items: { $leaf: true, plural: { one: 'פריט ({n})', other: '{n} פריטים' }, value: '{n} פריטים' } }, null, 2) + '\n');
    const heMissingTwo = runCheck(heApp, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(heMissingTwo.invariants.INV_I18N_PARITY.ok, false);
    assert.match(heMissingTwo.invariants.INV_I18N_PARITY.errors.join('\n'), /missing CLDR required category "two"/);
    wf(heApp, 'contracts/i18n/he.json', JSON.stringify({ items: { $leaf: true, plural: { one: 'פריט ({n})', two: 'שני פריטים ({n})', other: '{n} פריטים' }, value: '{n} פריטים' } }, null, 2) + '\n');
    assert.equal(runGen(heApp).ok, true);
    const hePo = fs.readFileSync(path.join(heApp, 'linux/generated/po/he.po'), 'utf8');
    assert.match(hePo, /"Plural-Forms: nplurals=3; plural=\(n==1 \? 0 : n==2 \? 1 : 2\);\\n"/);
    assert.match(hePo, /msgstr\[1\] "שני פריטים \(\{n\}\)"/);
    assert.equal(runCheck(heApp, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true }).invariants.INV_I18N_PARITY.ok, true);

    // Croatian (hr) CLDR plurals require one/few/other (no "many", unlike ru/uk/be/pl).
    const hrApp = path.join(root, 'hr-i18n');
    assert.equal(initProject(hrApp, { name: 'hri18n', platforms: ['web'] }).ok, true);
    wf(hrApp, 'contracts/i18n/en.json', JSON.stringify({ items: { $leaf: true, plural: { one: '{n} item', other: '{n} items' }, value: '{n} items' } }, null, 2) + '\n');
    wf(hrApp, 'contracts/i18n/zh-Hans.json', JSON.stringify({ items: { $leaf: true, plural: { other: '{n} 项' }, value: '{n} 项' } }, null, 2) + '\n');
    wf(hrApp, 'contracts/i18n/hr.json', JSON.stringify({ items: { $leaf: true, plural: { one: '{n} stavka', few: '{n} stavke', other: '{n} stavki' }, value: '{n} stavki' } }, null, 2) + '\n');
    assert.equal(runGen(hrApp).ok, true);
    assert.equal(runCheck(hrApp, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true }).invariants.INV_I18N_PARITY.ok, true);

    // Missing Apple Localizable.xcstrings fails closed (never silently PASS).
    const xcsAbs = path.join(app, 'apple/Generated/Localizable.xcstrings');
    const origXcs = fs.readFileSync(xcsAbs, 'utf8');
    fs.rmSync(xcsAbs, { force: true });
    const missXcsRes = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
    assert.equal(missXcsRes.invariants.INV_I18N_PARITY.ok, false);
    assert.match(missXcsRes.invariants.INV_I18N_PARITY.errors.join('\n'), /missing Apple string catalog/);
    wf(app, 'apple/Generated/Localizable.xcstrings', origXcs);

    // Darwin plutil catches corrupted Localizable.xcstrings.
    if (process.platform === 'darwin') {
      wf(app, 'apple/Generated/Localizable.xcstrings', '{ invalid json');
      const plFail = runCheck(app, { mode: 'dev', only: ['INV_I18N_PARITY'], skipEvidence: true });
      assert.equal(plFail.invariants.INV_I18N_PARITY.ok, false);
      assert.match(plFail.invariants.INV_I18N_PARITY.errors.join('\n'), /plutil failed/);
    }

    // impact.mjs includes INV_I18N_PARITY when contracts/i18n/ changes.
    execFileSync('git', ['-C', app, 'init', '-b', 'main'], { stdio: 'ignore' });
    execFileSync('git', ['-C', app, 'config', 'user.email', 'test@spina.local'], { stdio: 'ignore' });
    execFileSync('git', ['-C', app, 'config', 'user.name', 'Spina Test'], { stdio: 'ignore' });
    execFileSync('git', ['-C', app, 'add', '.'], { stdio: 'ignore' });
    execFileSync('git', ['-C', app, 'commit', '-m', 'init'], { stdio: 'ignore' });
    const c1 = execFileSync('git', ['-C', app, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    baseEn['status']['extra'] = 'Extra';
    baseZh['status']['extra'] = '额外';
    baseAr['status']['extra'] = 'إضافي';
    baseRu['status']['extra'] = 'Дополнительно';
    wf(app, 'contracts/i18n/en.json', JSON.stringify(baseEn, null, 2) + '\n');
    wf(app, 'contracts/i18n/zh-Hans.json', JSON.stringify(baseZh, null, 2) + '\n');
    wf(app, 'contracts/i18n/ar.json', JSON.stringify(baseAr, null, 2) + '\n');
    wf(app, 'contracts/i18n/ru.json', JSON.stringify(baseRu, null, 2) + '\n');
    execFileSync('git', ['-C', app, 'add', '.'], { stdio: 'ignore' });
    execFileSync('git', ['-C', app, 'commit', '-m', 'add key'], { stdio: 'ignore' });
    const c2 = execFileSync('git', ['-C', app, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    const imp = runImpact(app, { base: c1, head: c2 });
    assert.ok(imp.required_invariants.includes('INV_I18N_PARITY'));

    // impact.mjs includes INV_I18N_PARITY when a bundle file changes with bundle_check=true.
    wf(app, 'windows/App.csproj', '<Project Sdk="Microsoft.NET.Sdk"></Project>\n');
    execFileSync('git', ['-C', app, 'add', '.'], { stdio: 'ignore' });
    execFileSync('git', ['-C', app, 'commit', '-m', 'break bundle wiring'], { stdio: 'ignore' });
    const c3 = execFileSync('git', ['-C', app, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    const impBundle = runImpact(app, { base: c2, head: c3 });
    assert.ok(impBundle.required_invariants.includes('INV_I18N_PARITY'));

    // Decision #583: web/vite.config.ts and web/tsconfig.json trigger INV_I18N_PARITY when bundle_check=true.
    const webApp = path.join(root, 'web-bundle-impact');
    assert.equal(initProject(webApp, { name: 'wbi', platforms: ['web'] }).ok, true);
    fs.appendFileSync(path.join(webApp, 'spina.toml'), '\n[i18n]\nbundle_check = true\n');
    wf(webApp, 'web/vite.config.ts', '// initial\n');
    wf(webApp, 'web/tsconfig.json', '{}\n');
    execFileSync('git', ['-C', webApp, 'init', '-b', 'main'], { stdio: 'ignore' });
    execFileSync('git', ['-C', webApp, 'config', 'user.email', 'test@spina.local'], { stdio: 'ignore' });
    execFileSync('git', ['-C', webApp, 'config', 'user.name', 'Spina Test'], { stdio: 'ignore' });
    execFileSync('git', ['-C', webApp, 'add', '.'], { stdio: 'ignore' });
    execFileSync('git', ['-C', webApp, 'commit', '-m', 'init'], { stdio: 'ignore' });
    const w1 = execFileSync('git', ['-C', webApp, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    wf(webApp, 'web/vite.config.ts', 'export default {};\n');
    execFileSync('git', ['-C', webApp, 'add', '.'], { stdio: 'ignore' });
    execFileSync('git', ['-C', webApp, 'commit', '-m', 'edit vite'], { stdio: 'ignore' });
    const w2 = execFileSync('git', ['-C', webApp, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    assert.ok(runImpact(webApp, { base: w1, head: w2 }).required_invariants.includes('INV_I18N_PARITY'));
    wf(webApp, 'web/tsconfig.json', '{"compilerOptions":{}}\n');
    execFileSync('git', ['-C', webApp, 'add', '.'], { stdio: 'ignore' });
    execFileSync('git', ['-C', webApp, 'commit', '-m', 'edit tsconfig'], { stdio: 'ignore' });
    const w3 = execFileSync('git', ['-C', webApp, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    assert.ok(runImpact(webApp, { base: w2, head: w3 }).required_invariants.includes('INV_I18N_PARITY'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W1A (5): config validation rejects invalid [i18n] fields and preserves back-compat defaults', () => {
  const root = mkTmp();
  try {
    assert.equal(initProject(root, { name: 'cfgchk', platforms: ['macos', 'windows'] }).ok, true);
    const baseCfg = loadSpinaConfig(root).config;
    assert.equal(baseCfg.i18n.placeholder_style, 'printf');
    assert.equal(baseCfg.i18n.win_helper, false);
    assert.deepEqual(baseCfg.i18n.untranslated_allowlist, []);
    assert.equal(baseCfg.i18n.bundle_check, false);

    const baseToml = fs.readFileSync(path.join(root, 'spina.toml'), 'utf8');
    wf(root, 'spina.toml', `${baseToml}\n[i18n]\nplaceholder_style = "fluent"\n`);
    assert.equal(loadSpinaConfig(root).ok, false);

    wf(root, 'spina.toml', `${baseToml}\n[i18n]\nwin_helper = "yes"\n`);
    assert.equal(loadSpinaConfig(root).ok, false);

    wf(root, 'spina.toml', `${baseToml}\n[i18n]\nuntranslated_allowlist = [""]\n`);
    assert.equal(loadSpinaConfig(root).ok, false);

    wf(root, 'spina.toml', `${baseToml}\n[i18n]\nbundle_check = 1\n`);
    assert.equal(loadSpinaConfig(root).ok, false);

    // Round 1 P1 #5: explicit empty untranslated_allowlist = [] survives formatSpinaToml round-trip.
    wf(root, 'spina.toml', `${baseToml}\n[i18n]\nuntranslated_allowlist = []\n`);
    const loadedEmpty = loadSpinaConfig(root);
    assert.equal(loadedEmpty.ok, true);
    assert.equal(loadedEmpty.config._hasUntranslatedAllowlist, true);
    const serialized = formatSpinaToml(loadedEmpty.config);
    assert.match(serialized, /untranslated_allowlist = \[\]/);
    const reparsed = validateAndExpandConfig(parseToml(serialized));
    assert.equal(reparsed.ok, true);
    assert.equal(reparsed.config._hasUntranslatedAllowlist, true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
