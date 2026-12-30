/**
 * Invariant `INV_I18N_PARITY`: placeholder multisets, CLDR plurals, RTL bidi,
 * untranslated-EN leak guard, locale folder mapping, bundle wiring, and Darwin `plutil -lint`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { contractsDirRel, isManagedOutputPath, resolvePaths } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape, inventoryRepo } from '../kernel/hash.mjs';
import { langForPath, stripComments } from '../kernel/lexer.mjs';
import { cmpCodeUnit } from '../kernel/utils.mjs';
import {
  DOLLAR_VAR_RE,
  NON_LATIN_LANGS,
  PRINTF_TOKEN_RE,
  RAW_PRINTF_NO_ESC_RE,
  RTL_LOCALES,
  gettextPluralRule,
  SOURCE_LOCALE,
  androidLocaleFolder,
  extractNamedMultiset,
  findRawPrintfSpecs,
  loadI18nCatalogs,
  windowsLocaleFolder,
} from '../emitters/gen-i18n.mjs';

function hasUnbalancedBidi(str) {
  let embedDepth = 0;
  let isolateDepth = 0;
  for (const ch of str) {
    if (ch === '\u202A' || ch === '\u202B' || ch === '\u202D' || ch === '\u202E') embedDepth++;
    else if (ch === '\u202C') { embedDepth--; if (embedDepth < 0) return 'unexpected PDF (U+202C)'; }
    else if (ch === '\u2066' || ch === '\u2067' || ch === '\u2068') isolateDepth++;
    else if (ch === '\u2069') { isolateDepth--; if (isolateDepth < 0) return 'unexpected PDI (U+2069)'; }
  }
  if (embedDepth !== 0) return `unclosed bidi embedding (${embedDepth})`;
  if (isolateDepth !== 0) return `unclosed bidi isolate (${isolateDepth})`;
  return null;
}

function allowlistMatches(key, patterns) {
  for (const pat of patterns) {
    if (pat === key) return true;
    if (pat.includes('*') || pat.includes('?')) {
      const rx = new RegExp(`^${pat.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`);
      if (rx.test(key)) return true;
    }
  }
  return false;
}

function stripPlaceholdersForLeakCheck(str) {
  return str
    .replace(/\{\{|\}\}|%%/g, ' ')
    .replace(/\{[a-zA-Z0-9_]+(?::(?:int|float|string))?\}/g, ' ')
    .replace(/\$[A-Z][A-Z0-9_]*\$/g, ' ')
    .replace(RAW_PRINTF_NO_ESC_RE, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function isUntranslatedEnglishLeak(loc, key, baseVal, locVal, appName, allowlist) {
  if (key === 'app.title' || key === 'app.name' || key === 'appName' || allowlistMatches(key, allowlist)) return false;
  const baseLang = loc.toLowerCase().split('-')[0];
  if (baseLang === 'en') return false;
  if (appName && locVal.trim() === appName) return false;
  const normBase = stripPlaceholdersForLeakCheck(baseVal);
  const normLoc = stripPlaceholdersForLeakCheck(locVal);
  if (!normBase || normBase !== normLoc) return false;
  const words = normLoc.match(/[A-Za-z]{2,}/g) ?? [];
  if (NON_LATIN_LANGS.has(baseLang)) {
    return words.some((w) => w.length >= 3 && /[a-z]/.test(w));
  }
  return words.length >= 2 && words.some((w) => /[a-z]/.test(w));
}

function hasBinaryUtil(cmd) {
  try { execFileSync('which', [cmd], { stdio: 'ignore' }); return true; } catch { return false; }
}

function stripGoCommentsKeepEmbed(raw) {
  let out = '';
  let i = 0;
  const n = raw.length;
  let atLineStart = true;
  while (i < n) {
    const c = raw[i];
    const next = raw[i + 1];
    if (c === '\n') { out += '\n'; atLineStart = true; i++; continue; }
    if (c === ' ' || c === '\t' || c === '\r') { out += c; i++; continue; }
    if (c === '/' && next === '*') {
      i += 2;
      while (i < n && !(raw[i] === '*' && raw[i + 1] === '/')) {
        if (raw[i] === '\n') out += '\n';
        i++;
      }
      i = Math.min(n, i + 2);
      atLineStart = false;
      continue;
    }
    if (c === '/' && next === '/') {
      const end = raw.indexOf('\n', i);
      const lineEnd = end === -1 ? n : end;
      const line = raw.slice(i, lineEnd);
      if (atLineStart && /^\/\/go:embed[ \t]+\S/.test(line)) out += line;
      i = lineEnd;
      continue;
    }
    atLineStart = false;
    if (c === '"' || c === '\'') {
      const quote = c;
      out += c; i++;
      while (i < n) {
        if (raw[i] === '\\' && i + 1 < n) { out += raw[i] + raw[i + 1]; i += 2; continue; }
        out += raw[i];
        if (raw[i++] === quote) break;
      }
      continue;
    }
    if (c === '`') {
      const end = raw.indexOf('`', i + 1);
      const stop = end === -1 ? n : end + 1;
      out += raw.slice(i, stop);
      i = stop;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

function stripBundleFileComments(rel, raw) {
  if (/\.(?:xml|csproj|wapproj|props|targets|html)$/.test(rel)) {
    return raw.replace(/<!--[\s\S]*?-->/g, ' ');
  }
  if (rel.endsWith('CMakeLists.txt')) {
    const noBracket = raw.replace(/#\[(=*)\[[\s\S]*?\]\1\]/g, ' ');
    return noBracket.split(/\r?\n/).filter((l) => !/^\s*#/.test(l)).map((l) => l.replace(/\s+#.*$/, '')).join('\n');
  }
  if (/(?:Makefile|meson\.build|\.sh|project\.yml)$/.test(rel)) {
    return raw.split(/\r?\n/).filter((l) => !/^\s*#/.test(l)).map((l) => l.replace(/\s+#.*$/, '')).join('\n');
  }
  if (rel.endsWith('.go')) return stripGoCommentsKeepEmbed(raw);
  if (rel.endsWith('package.json') || rel.endsWith('.json')) return raw;
  return stripComments(raw, { lang: 'c' });
}

function checkBundleWiring(repoRoot, config, inventory) {
  const errors = [];
  const p = resolvePaths(config);
  const platforms = new Set(config.platforms);
  const inv = inventory ?? inventoryRepo(repoRoot);
  const rels = inv.files.map((abs) => ({ abs, rel: path.relative(repoRoot, abs).split(path.sep).join('/') }));
  const readMatches = (filePred, needleRe) => rels.some(({ abs, rel }) => {
    if (!filePred(rel)) return false;
    try { return needleRe.test(stripBundleFileComments(rel, fs.readFileSync(abs, 'utf8'))); } catch { return false; }
  });
  if (platforms.has('macos') || platforms.has('ios')) {
    const ok = readMatches((r) => r.startsWith(`${p.apple}/`) && (r.endsWith('Package.swift') || r.endsWith('.pbxproj') || r.endsWith('project.yml') || r.endsWith('.xcconfig') || r.endsWith('.sh')), /Localizable\.xcstrings/);
    if (!ok) errors.push(`INV_I18N_PARITY [bundle_check]: apple build/bundle files do not reference Localizable.xcstrings`);
  }
  if (platforms.has('android')) {
    const ok = readMatches((r) => r.startsWith(`${p.android}/`) && /(?:build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?|AndroidManifest\.xml)$/.test(r), /generated\/res|strings\.xml/);
    if (!ok) errors.push(`INV_I18N_PARITY [bundle_check]: android build files do not reference generated/res or strings.xml`);
  }
  if (platforms.has('windows')) {
    const winOk = readMatches((r) => r.startsWith(`${p.windows}/`) && /\.(?:csproj|wapproj|props|targets)$/.test(r), /Resources\.resw|Generated[\\/]Strings/);
    if (!winOk) errors.push(`INV_I18N_PARITY [bundle_check]: windows project files do not reference Resources.resw or Generated/Strings`);
    if (config.i18n?.win_helper === true) {
      const hOk = readMatches((r) => r.startsWith(`${p.windows}/`) && /\.(?:csproj|wapproj|props|targets)$/.test(r), /LocalizedStrings\.g\.cs/);
      if (!hOk) errors.push(`INV_I18N_PARITY [bundle_check]: windows project files do not reference LocalizedStrings.g.cs`);
    }
  }
  if (platforms.has('linux')) {
    const ok = readMatches((r) => r.startsWith(`${p.linux}/`) && /(?:go\.mod|embed\.go|CMakeLists\.txt|Makefile|meson\.build|\.sh)$/.test(r), /generated\/po|\.po\b|embed\.go/);
    if (!ok) errors.push(`INV_I18N_PARITY [bundle_check]: linux build files do not reference generated/po or .po catalogs`);
  }
  if (platforms.has('harmony')) {
    const ok = readMatches((r) => r.startsWith(`${p.harmony}/`) && /(?:build-profile\.json5|hvigorfile\.ts|module\.json5)$/.test(r), /string\.json|resources/);
    if (!ok) errors.push(`INV_I18N_PARITY [bundle_check]: harmony build files do not reference string.json or resources`);
  }
  if (platforms.has('web')) {
    const ok = readMatches((r) => r.startsWith(`${p.web}/`) && /(?:package\.json|vite\.config\.|tsconfig|index\.html)/.test(r), /i18n\.generated\.json/);
    if (!ok) errors.push(`INV_I18N_PARITY [bundle_check]: web build files do not reference i18n.generated.json`);
  }
  return errors;
}

function cldrRequiredPluralCats(loc) {
  const base = loc.toLowerCase().split('-')[0];
  // hr/sr/bs follow CLDR one/few/other (no "many", unlike ru/uk/be/pl).
  if (/^(?:hr|sr|bs)$/.test(base)) return ['one', 'few', 'other'];
  const rule = gettextPluralRule(loc);
  return rule ? rule.cats : null;
}

/**
 * Invariant INV_I18N_PARITY: placeholder multiset parity, CLDR plural completeness,
 * RTL bidi safety, untranslated-EN leak guard (+ allowlist), Android/Windows locale folders,
 * optional bundle-script wiring, and Darwin-only `plutil -lint` on Localizable.xcstrings.
 */
export function checkI18nParity(repoRoot, config, { mode = 'dev', inventory = null } = {}) {
  if (config?.contracts?.i18n === 'none') {
    return {
      invariant: 'INV_I18N_PARITY',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'contracts.i18n = "none"',
      rtl_locales: [],
      unprovisioned_checks: [],
      warnings: [],
      errors: [],
    };
  }
  const placeholderStyle = config?.i18n?.placeholder_style ?? 'printf';
  const allowlist = Array.isArray(config?.i18n?.untranslated_allowlist) ? config.i18n.untranslated_allowlist : [];
  const p = resolvePaths(config);
  const platforms = new Set(config.platforms ?? []);
  const errors = [];
  const warnings = [];
  const unprovisionedChecks = [];

  let catalog;
  try {
    catalog = loadI18nCatalogs(repoRoot, { placeholderStyle, contractsDir: contractsDirRel(config) });
  } catch (err) {
    return {
      invariant: 'INV_I18N_PARITY',
      ok: false,
      verdict: 'FAIL',
      rtl_locales: [],
      unprovisioned_checks: [],
      warnings: [],
      errors: [`INV_I18N_PARITY: ${err.message}`],
    };
  }

  const { locales, keys, dicts } = catalog;
  const rtlLocales = locales.filter((l) => RTL_LOCALES.has(l.toLowerCase().split('-')[0]));

  // 1. CLDR plural completeness per locale.
  for (const loc of locales) {
    const reqCats = cldrRequiredPluralCats(loc);
    for (const k of keys) {
      const pl = dicts[loc][k].plural;
      if (!pl) continue;
      if (!reqCats) {
        errors.push(`INV_I18N_PARITY: locale "${loc}" key "${k}" uses plurals without registered CLDR rule`);
        continue;
      }
      for (const reqCat of reqCats) {
        if (!Object.hasOwn(pl, reqCat)) {
          errors.push(`INV_I18N_PARITY: locale "${loc}" key "${k}.plural" missing CLDR required category "${reqCat}"`);
        }
      }
    }
  }

  const enforceUntranslated = Boolean(config?._hasUntranslatedAllowlist) || placeholderStyle === 'named';
  const recordLeak = (msg) => { if (enforceUntranslated) errors.push(msg); else warnings.push(msg); };
  // 2. RTL / bidi control balance + untranslated-EN leak guard (strict when opted into untranslated_allowlist or named mode; warnings on legacy 0.5.x/0.6.x).
  for (const loc of locales) {
    for (const k of keys) {
      const entry = dicts[loc][k];
      const bidiErr = hasUnbalancedBidi(entry.value);
      if (bidiErr) errors.push(`INV_I18N_PARITY: ${loc}.json key "${k}" has ${bidiErr}`);
      if (isUntranslatedEnglishLeak(loc, k, dicts[SOURCE_LOCALE][k].value, entry.value, config.app_name, allowlist)) {
        recordLeak(`INV_I18N_PARITY: ${loc}.json key "${k}" appears untranslated from English (${JSON.stringify(entry.value)})`);
      }
      if (entry.plural) {
        for (const pk of Object.keys(entry.plural).sort(cmpCodeUnit)) {
          const pBidi = hasUnbalancedBidi(entry.plural[pk]);
          if (pBidi) errors.push(`INV_I18N_PARITY: ${loc}.json key "${k}.plural.${pk}" has ${pBidi}`);
          const refEn = dicts[SOURCE_LOCALE][k].plural?.[pk] ?? dicts[SOURCE_LOCALE][k].plural?.other ?? '';
          if (refEn && isUntranslatedEnglishLeak(loc, `${k}.plural.${pk}`, refEn, entry.plural[pk], config.app_name, allowlist)
            && !allowlistMatches(k, allowlist)) {
            recordLeak(`INV_I18N_PARITY: ${loc}.json key "${k}.plural.${pk}" appears untranslated from English (${JSON.stringify(entry.plural[pk])})`);
          }
        }
      }
    }
  }

  // 3. Android & Windows locale folder mapping checks.
  if (platforms.has('android')) {
    const expectedFolders = new Set();
    for (const loc of locales) {
      const folder = androidLocaleFolder(loc);
      if (expectedFolders.has(folder)) errors.push(`INV_I18N_PARITY: Android locale folder collision on "${folder}"`);
      expectedFolders.add(folder);
    }
    const resDir = path.join(repoRoot, p.android, 'generated', 'res');
    if (!fs.existsSync(resDir)) {
      errors.push(`INV_I18N_PARITY: missing Android locale resource directory ${p.android}/generated/res`);
    } else {
      for (const folder of [...expectedFolders].sort(cmpCodeUnit)) {
        if (!fs.existsSync(path.join(resDir, folder, 'strings.xml'))) {
          errors.push(`INV_I18N_PARITY: missing Android strings.xml at ${p.android}/generated/res/${folder}/strings.xml`);
        }
      }
      for (const ent of fs.readdirSync(resDir, { withFileTypes: true }).sort((a, b) => cmpCodeUnit(a.name, b.name))) {
        if (!ent.isDirectory() || !ent.name.startsWith('values')) continue;
        if (fs.existsSync(path.join(resDir, ent.name, 'strings.xml')) && !expectedFolders.has(ent.name)) {
          errors.push(`INV_I18N_PARITY: unexpected Android locale folder "${p.android}/generated/res/${ent.name}" (expected mapped BCP 47 folder)`);
        }
      }
    }
  }
  if (platforms.has('windows')) {
    const expectedWin = new Set();
    for (const loc of locales) {
      const folder = windowsLocaleFolder(loc);
      if (expectedWin.has(folder)) errors.push(`INV_I18N_PARITY: Windows locale folder collision on "${folder}"`);
      expectedWin.add(folder);
    }
    const strDir = path.join(repoRoot, p.windows, 'Generated', 'Strings');
    if (!fs.existsSync(strDir)) {
      errors.push(`INV_I18N_PARITY: missing Windows locale resource directory ${p.windows}/Generated/Strings`);
    } else {
      for (const folder of [...expectedWin].sort(cmpCodeUnit)) {
        if (!fs.existsSync(path.join(strDir, folder, 'Resources.resw'))) {
          errors.push(`INV_I18N_PARITY: missing Windows Resources.resw at ${p.windows}/Generated/Strings/${folder}/Resources.resw`);
        }
      }
      for (const ent of fs.readdirSync(strDir, { withFileTypes: true }).sort((a, b) => cmpCodeUnit(a.name, b.name))) {
        if (!ent.isDirectory()) continue;
        if (fs.existsSync(path.join(strDir, ent.name, 'Resources.resw')) && !expectedWin.has(ent.name)) {
          errors.push(`INV_I18N_PARITY: unexpected Windows locale folder "${p.windows}/Generated/Strings/${ent.name}"`);
        }
      }
    }
  }

  // 4. Optional bundle-script wiring check.
  if (config.i18n?.bundle_check === true) {
    errors.push(...checkBundleWiring(repoRoot, config, inventory));
  }

  // 5. Darwin-only plutil validation on JSON Localizable.xcstrings (plutil -lint rejects JSON; -convert json -o /dev/null validates JSON cleanly).
  if (platforms.has('macos') || platforms.has('ios')) {
    const xcsRel = `${p.apple}/Generated/Localizable.xcstrings`;
    const xcsAbs = path.join(repoRoot, xcsRel);
    if (!fs.existsSync(xcsAbs)) {
      errors.push(`INV_I18N_PARITY: missing Apple string catalog ${xcsRel}`);
    } else if (process.platform === 'darwin' && hasBinaryUtil('plutil')) {
      try {
        execFileSync('plutil', ['-convert', 'json', '-o', '/dev/null', xcsAbs], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 10000 });
      } catch (err) {
        const detail = (err.stderr || err.stdout || err.message).toString().trim();
        errors.push(`INV_I18N_PARITY: plutil failed on ${xcsRel}: ${detail}`);
      }
    } else {
      unprovisionedChecks.push({ axis: 'i18n_tool', row: 'apple', col: 'plutil-lint', missing_toolchain: 'darwin-plutil' });
      warnings.push(`INV_I18N_PARITY: plutil unprovisioned for ${xcsRel} (non-Darwin host or plutil absent)`);
    }
  }

  const verdict = errors.length > 0 ? 'FAIL' : unprovisionedChecks.length > 0 ? 'UNPROVISIONED' : 'PASS';
  return {
    invariant: 'INV_I18N_PARITY',
    ok: errors.length === 0,
    verdict,
    placeholder_style: placeholderStyle,
    locales,
    rtl_locales: rtlLocales,
    unprovisioned_checks: unprovisionedChecks,
    warnings,
    errors,
  };
}

