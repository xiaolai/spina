/**
 * Static consumption proof (`INV_CONTRACT_CONSUMPTION`):
 * verifies generated artifacts are genuinely imported/referenced per platform policy.
 * Zero runtime dependencies in shipped apps; uses vendored TypeScript 5.9.3 AST.
 */

import fs from 'node:fs';
import path from 'node:path';
import { ALL_SURFACES, isManagedOutputPath, lockFileRel, resolvePaths } from '../kernel/constants.mjs';
import { I18N_HELPER_RE } from '../kernel/config.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit, inventoryRepo } from '../kernel/hash.mjs';
import { maskStrings } from '../kernel/lexer.mjs';
import { extractJsAstFacts, isDeclarationFile, isJsAstPath } from '../kernel/js-ast.mjs';
import { goIdentForLocale } from '../emitters/gen-i18n.mjs';
import {
  findDuplicateJsonKey,
  isPlainObject,
  readJsonSafe,
  safeAppPrefix,
  safeTypeName,
} from '../kernel/utils.mjs';
import { CONSUMPTION_VERDICT_NAMES, consumptionVerdict } from './contract-guard.mjs';
import {
  APPLE_CODE_EXT_RE,
  GENERATED_DIR_RE,
  POLICY_MAP,
  SCANNABLE_EXT_RE,
  TEST_DIR_RE,
  TEST_FILE_RE,
  XML_EXT_RE,
  filterApplePlatformDirectives,
  scanCodeStringLiterals,
  stripForConsumption,
} from './consumption-scan.mjs';

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function countRegex(text, rx) {
  const globalRx = new RegExp(rx.source, rx.flags.includes('g') ? rx.flags : `${rx.flags}g`);
  let count = 0;
  for (const _ of text.matchAll(globalRx)) count++;
  return count;
}

function extractArtifactKeys(repoRoot, rel, readErrors) {
  const base = path.posix.basename(rel);
  const abs = path.join(repoRoot, rel);
  try {
    if (base === 'strings.xml') {
      const xml = fs.readFileSync(abs, 'utf8');
      return {
        strings: [...new Set([...xml.matchAll(/<string\b[^>]*\bname="([^"]+)"/g)].map((m) => m[1]))],
        plurals: [...new Set([...xml.matchAll(/<plurals\b[^>]*\bname="([^"]+)"/g)].map((m) => m[1]))],
      };
    }
    if (base === 'Localizable.xcstrings') {
      const doc = JSON.parse(fs.readFileSync(abs, 'utf8'));
      return { keys: isPlainObject(doc?.strings) ? Object.keys(doc.strings) : [] };
    }
    if (base === 'color.json') {
      const doc = JSON.parse(fs.readFileSync(abs, 'utf8'));
      return { keys: Array.isArray(doc?.color) ? doc.color.map((c) => c?.name).filter((x) => typeof x === 'string') : [] };
    }
    if (base === 'string.json') {
      const doc = JSON.parse(fs.readFileSync(abs, 'utf8'));
      return { keys: Array.isArray(doc?.string) ? doc.string.map((s) => s?.name).filter((x) => typeof x === 'string') : [] };
    }
    if (base === 'Resources.resw') {
      const xml = fs.readFileSync(abs, 'utf8');
      return { keys: [...new Set([...xml.matchAll(/<data\b[^>]*\bname="([^"]+)"/g)].map((m) => m[1]))] };
    }
  } catch (err) {
    readErrors.push(`INV_CONTRACT_CONSUMPTION: failed reading generated artifact ${rel}: ${err.message}`);
    return { keys: [], strings: [], plurals: [] };
  }
  return null;
}

const SPINA_DEFAULTS_RT = new Set(['SPINA_DEFAULTS']);
const SPINA_HARMONY_DEFAULTS_RT = new Set(['SpinaDefaults']);
const SPINA_HARMONY_ADAPTIVE_RT = new Set(['SpinaAdaptive', 'classifyAdaptive']);
const SPINA_HARMONY_BRIDGE_RT = new Set(['SPINA_KERNEL_ABI_VERSION', 'SPINA_KERNEL_SYMBOLS', 'SpinaKernelBridge']);
const SPINA_WEB_BRIDGE_RT = new Set(['SPINA_KERNEL_ABI_VERSION', 'SPINA_KERNEL_SYMBOLS']);
const SPINA_ADAPTIVE_RT = new Set(['SPINA_ADAPTIVE_BREAKPOINTS_PX', 'SPINA_COMPACT_HEIGHT_MAX_PX', 'tierSpecFor', 'classifyAdaptive', 'SpinaAdaptive']);

function countAstModuleImports(ast, targetRe, { runtimeExports = null } = {}) {
  if (!ast) return 0;
  let count = 0;
  for (const imp of ast.runtimeImports) {
    if (!targetRe.test(imp.specifier)) continue;
    if (imp.importedNames === null) { count++; continue; }
    if (imp.importedNames.length === 0) {
      if (!ast.isTs || runtimeExports === null) count++;
      continue;
    }
    if (!runtimeExports || imp.importedNames.some((nm) => runtimeExports.has(nm))) count++;
  }
  return count;
}

function countAstIdentifiers(ast, names) {
  if (!ast) return 0;
  let total = 0;
  for (const nm of names) total += ast.runtimeIdentifiers.get(nm) ?? 0;
  return total;
}

function tokenizeGoEmbedArgs(argText) {
  const tokens = [];
  let i = 0;
  const n = argText.length;
  while (i < n) {
    while (i < n && (argText[i] === ' ' || argText[i] === '\t')) i++;
    if (i >= n) break;
    if (argText[i] === '"') {
      let j = i + 1;
      let val = '';
      while (j < n && argText[j] !== '"') {
        if (argText[j] === '\\' && j + 1 < n) { val += argText[j + 1]; j += 2; continue; }
        val += argText[j++];
      }
      if (val) tokens.push(val);
      i = j < n ? j + 1 : n;
    } else if (argText[i] === '`') {
      const end = argText.indexOf('`', i + 1);
      const val = end === -1 ? argText.slice(i + 1) : argText.slice(i + 1, end);
      if (val) tokens.push(val);
      i = end === -1 ? n : end + 1;
    } else {
      let j = i;
      while (j < n && argText[j] !== ' ' && argText[j] !== '\t') j++;
      tokens.push(argText.slice(i, j));
      i = j;
    }
  }
  return tokens;
}

function extractGoEmbeds(raw) {
  const patterns = [];
  let i = 0;
  const n = raw.length;
  let atLineStart = true;
  while (i < n) {
    const c = raw[i];
    const next = raw[i + 1];
    if (c === '\n') { atLineStart = true; i++; continue; }
    if (c === ' ' || c === '\t' || c === '\r') { i++; continue; }
    if (c === '/' && next === '*') {
      i += 2;
      while (i < n && !(raw[i] === '*' && raw[i + 1] === '/')) i++;
      i = Math.min(n, i + 2);
      atLineStart = false;
      continue;
    }
    if (c === '/' && next === '/') {
      const lineEnd = raw.indexOf('\n', i);
      const end = lineEnd === -1 ? n : lineEnd;
      if (atLineStart && /^\/\/go:embed[ \t]+/.test(raw.slice(i, end))) {
        const rest = raw.slice(i + '//go:embed'.length, end).replace(/\r$/, '');
        patterns.push(...tokenizeGoEmbedArgs(rest));
      }
      i = end;
      continue;
    }
    atLineStart = false;
    if (c === '"') {
      i++;
      while (i < n && raw[i] !== '"') { if (raw[i] === '\\' && i + 1 < n) i += 2; else i++; }
      i++;
      continue;
    }
    if (c === '`') {
      const end = raw.indexOf('`', i + 1);
      i = end === -1 ? n : end + 1;
      continue;
    }
    if (c === '\'') {
      i++;
      while (i < n && raw[i] !== '\'') { if (raw[i] === '\\' && i + 1 < n) i += 2; else i++; }
      i++;
      continue;
    }
    i++;
  }
  return patterns;
}

function extractGoImportEntries(stripped) {
  const entries = [];
  // Restrict to Go's import header (before the first top-level non-import decl)
  // so string literals inside const/var/func bodies can never mimic imports.
  const declRe = /(?:^|[;\n])[ \t]*(?:import|const|var|type|func)\b/g;
  let headerEnd = stripped.length;
  for (const m of stripped.matchAll(declRe)) {
    const kw = m[0].trimStart().replace(/^;[ \t]*/, '');
    if (!kw.startsWith('import')) { headerEnd = m.index; break; }
  }
  const header = stripped.slice(0, headerEnd);
  for (const bm of header.matchAll(/\bimport\s*\(([\s\S]*?)\)/g)) {
    for (const em of bm[1].matchAll(/(?:^|[;\n])\s*(?:([A-Za-z_][A-Za-z0-9_]*|\.)\s+)?["`]([^"`\n]+)["`]/g)) {
      const impPath = em[2];
      const alias = em[1] ?? path.posix.basename(impPath);
      if (alias !== '_') entries.push({ alias, path: impPath });
    }
  }
  for (const sm of header.matchAll(/\bimport\s+(?:([A-Za-z_][A-Za-z0-9_]*|\.)\s+)?["`]([^"`\n]+)["`]/g)) {
    const impPath = sm[2];
    const alias = sm[1] ?? path.posix.basename(impPath);
    if (alias !== '_') entries.push({ alias, path: impPath });
  }
  return entries;
}

function filterOwnGoGeneratedImports(goImports, config, ownKey) {
  const dirs = Object.entries(resolvePaths(config)).map(([key, val]) => {
    const clean = String(val).replace(/\/+$/, '');
    return { key, dir: `${clean}/generated`, base: path.posix.basename(clean) };
  });
  const otherBases = new Set(dirs.filter((d) => d.key !== ownKey).map((d) => d.base));
  return goImports.filter(({ path: impPath }) => {
    let bestKey = null;
    let bestLen = -1;
    let tied = false;
    for (const d of dirs) {
      if (impPath === d.dir || impPath.endsWith(`/${d.dir}`)) {
        if (d.dir.length > bestLen) {
          bestKey = d.key;
          bestLen = d.dir.length;
          tied = false;
        } else if (d.dir.length === bestLen && d.key !== bestKey) {
          tied = true;
        }
      }
    }
    if (bestKey !== null) return !tied && bestKey === ownKey;
    if (!/(?:^|\/)generated$/.test(impPath)) return false;
    const parts = impPath.split('/');
    const parent = parts.length >= 2 ? parts[parts.length - 2] : '';
    return !otherBases.has(parent);
  });
}

const TOKEN_ARTIFACTS = new Set([
  'SpinaTokens.generated.swift',
  'SpinaTokens.generated.kt',
  'SpinaTokens.generated.ets',
  'SpinaTokens.generated.xaml',
  'spina-tokens.generated.css',
  'spina_tokens.go',
  'spina_tokens.rs',
]);
const XAML_TOKEN_GROUPS = 'SolidColorBrush|Brush|Color|Space|Radius|ShadowsLight|ShadowsDark|Shadow|TypographyFontSize|Typography|FontSize|FontFamily|FontWeight|LineHeight|LetterSpacing|Measure|MotionMs|Border|Opacity|Thickness|Corner|Easing|Density|ZIndex|Breakpoint';
const CSS_TOKEN_GROUPS = 'space|radius|corner-radius|thickness|opacity|shadow|shadows|font-size|border|motion|easing|font|text|weight|leading|tracking|measure|density|z|bp|color';

function countAndCollectRegex(text, rx, matchedKeys = null) {
  const globalRx = new RegExp(rx.source, rx.flags.includes('g') ? rx.flags : `${rx.flags}g`);
  let count = 0;
  for (const m of text.matchAll(globalRx)) {
    count++;
    if (matchedKeys && m[1]) matchedKeys.add(m[1]);
  }
  return count;
}

function countGoPkgRefs(goImports, codeOnly, pkgPathRe, memberRe, { lits = null, matchedKeys = null } = {}) {
  if (!codeOnly || !goImports?.length) return 0;
  let total = 0;
  const subscriptedMembers = matchedKeys && lits ? new Set() : null;
  for (const { alias, path: impPath } of goImports) {
    if (!pkgPathRe.test(impPath)) continue;
    if (matchedKeys && lits) {
      const subBeforeRe = alias === '.'
        ? /(?<!\.)\b([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*$/
        : new RegExp(`\\b${escapeRe(alias)}\\.([A-Za-z_][A-Za-z0-9_]*)\\s*\\[\\s*$`);
      for (const h of lits) {
        if (!/^\s*\]/.test(h.after)) continue;
        const sm = subBeforeRe.exec(h.before);
        if (!sm || !memberRe.test(sm[1])) continue;
        if (alias === '.' && h.before.slice(0, sm.index).trimEnd().endsWith('.')) continue;
        subscriptedMembers.add(sm[1]);
        matchedKeys.add(`${sm[1]}[${JSON.stringify(h.value)}]`);
      }
    }
    if (alias === '.') {
      for (const m of codeOnly.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
        if (codeOnly.slice(0, m.index).trimEnd().endsWith('.')) continue;
        if (memberRe.test(m[1])) {
          total++;
          if (matchedKeys && !subscriptedMembers?.has(m[1])) matchedKeys.add(m[1]);
        }
      }
    } else {
      const rx = new RegExp(`\\b${escapeRe(alias)}\\.([A-Za-z_][A-Za-z0-9_]*)\\b`, 'g');
      for (const m of codeOnly.matchAll(rx)) {
        if (memberRe.test(m[1])) {
          total++;
          if (matchedKeys && !subscriptedMembers?.has(m[1])) matchedKeys.add(m[1]);
        }
      }
    }
  }
  return total;
}

function goEmbedMatchesArtifact(fileRel, pat, relArtifact) {
  if (!pat || pat.startsWith('/')) return false;
  if (pat.split('/').includes('..')) return false;
  const fileDir = path.posix.dirname(fileRel);
  const artDir = path.posix.dirname(relArtifact);
  const resolved = path.posix.normalize(path.posix.join(fileDir, pat)).replace(/\/+$/, '');
  if (resolved === relArtifact) return true;
  const resDir = path.posix.dirname(resolved);
  const resBase = path.posix.basename(resolved);
  if (resDir === artDir && resBase === `*${path.posix.extname(relArtifact)}`) return true;
  if (relArtifact.endsWith('.po') && resolved === artDir) return true;
  return false;
}

function countGoCssRefs(fileRel, goEmbeds, lits, relArtifact, cssBase) {
  const tailRe = new RegExp(`(?:^|\\/)${escapeRe(cssBase)}$`);
  const embedHits = (goEmbeds ?? []).filter((pat) => goEmbedMatchesArtifact(fileRel, pat, relArtifact)).length;
  const litHits = lits.filter((h) => (
    tailRe.test(h.value)
    && /(?:ReadFile|Open|OpenFile|LoadFromPath|LoadFromFile|LoadFromResource|LoadFromData|Join|Load\w*|Read\w*)\s*\([^)\n]*$/i.test(h.before)
  )).length;
  return embedHits + litHits;
}

function buildI18nHelperRegex(helpers) {
  if (!Array.isArray(helpers) || helpers.length === 0) return null;
  const alts = [];
  for (const h of helpers) {
    if (typeof h !== 'string' || !I18N_HELPER_RE.test(h)) continue;
    alts.push(h.split('.').map(escapeRe).join('\\s*\\.\\s*'));
  }
  if (alts.length === 0) return null;
  return new RegExp(`(?:^|[^A-Za-z0-9_$])(?:${alts.join('|')})\\s*\\(\\s*$`);
}

function extractCsharpNamespaces(codeOnly) {
  const ns = [];
  for (const m of codeOnly.matchAll(/(?:^|[\s;{}])namespace\s+([A-Za-z_][A-Za-z0-9_.]*)\s*[;{]/g)) {
    ns.push(m[1]);
  }
  return ns;
}

function collectOwnLocalizedNamespaces(records) {
  const own = new Set();
  for (const rec of records) {
    if (!rec.rel.endsWith('.cs')) continue;
    const typeRe = /\b(?:class|struct|interface|record)\s+LocalizedStrings\b/g;
    for (const tm of rec.codeOnly.matchAll(typeRe)) {
      const before = rec.codeOnly.slice(0, tm.index);
      const nsMatches = [...before.matchAll(/(?:^|[\s;{}])namespace\s+([A-Za-z_][A-Za-z0-9_.]*)\s*[;{]/g)];
      const declaredNs = nsMatches.length > 0 ? nsMatches[nsMatches.length - 1][1] : '';
      if (declaredNs !== 'Spina.Generated') own.add(declaredNs);
    }
  }
  return own;
}

function isLocalizedStringsShadowed(codeOnly, ownLocalizedNamespaces, hasUsingSpinaGen) {
  if (/\b(?:class|struct|interface|record)\s+LocalizedStrings\b/.test(codeOnly)) return true;
  if (!ownLocalizedNamespaces || ownLocalizedNamespaces.size === 0) return false;
  if (ownLocalizedNamespaces.has('') && !hasUsingSpinaGen) return true;
  const fileNsList = extractCsharpNamespaces(codeOnly);
  const fileUsings = new Set([...codeOnly.matchAll(/\b(?:global\s+)?using\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;/g)].map((m) => m[1]));
  for (const ns of ownLocalizedNamespaces) {
    if (!ns) continue;
    if (fileUsings.has(ns)) return true;
    if (fileNsList.some((fn) => fn === ns || fn.startsWith(`${ns}.`))) return true;
  }
  return false;
}

function countArtifactRefsInFile(fileRec, relArtifact, artKeys, config, platform = null, { ownLocalizedNamespaces = null, matchedKeys = null } = {}) {
  const { rel, stripped, codeOnly, lang, lits, ast = null, goEmbeds = [], goImports = [] } = fileRec;
  const base = path.posix.basename(relArtifact);
  const typeName = escapeRe(safeTypeName(config.app_name));
  const appPrefix = escapeRe(safeAppPrefix(config.app_name));
  const gtkPrefix = escapeRe(safeAppPrefix(config.app_name).replace(/-/g, '_'));
  const isCss = rel.endsWith('.css');
  const isHtml = rel.endsWith('.html');
  const isXml = XML_EXT_RE.test(rel);

  if (base === 'SpinaTokens.generated.swift' || base === 'SpinaTokens.generated.kt') {
    if (!codeOnly) return 0;
    if (matchedKeys) {
      countAndCollectRegex(codeOnly, new RegExp(`\\b(${typeName}Tokens(?:\\.[A-Za-z_][A-Za-z0-9_]*)+)\\b`), matchedKeys);
    }
    return countRegex(codeOnly, new RegExp(`\\b${typeName}Tokens\\b`));
  }
  if (base === 'SpinaTokens.generated.ets') {
    if (!ast) return 0;
    const rawType = safeTypeName(config.app_name);
    const tokenExports = [
      ...['Color', 'Space', 'Radius', 'Border', 'Shadow', 'Font', 'Motion', 'Layout', 'Opacity', 'Thickness', 'CornerRadius', 'DensityCompact', 'DensityBalanced', 'DensityComfortable'].map((s) => `${rawType}${s}Tokens`),
      `${rawType}DensityTier`,
    ];
    if (matchedKeys) {
      for (const nm of tokenExports) {
        if ((ast.runtimeIdentifiers.get(nm) ?? 0) > 0) matchedKeys.add(nm);
      }
    }
    return countAstIdentifiers(ast, tokenExports)
      + countAstModuleImports(ast, /(?:^|\/)SpinaTokens\.generated(?:\.[cm]?[jt]s|\.ets)?$/, { runtimeExports: new Set(tokenExports) });
  }
  if (base === 'SpinaTokens.generated.xaml') {
    if (isXml) {
      return countRegex(stripped, /Source\s*=\s*["'][^"']*SpinaTokens\.generated\.xaml["']/)
        + countAndCollectRegex(stripped, new RegExp(`\\{(?:StaticResource|ThemeResource)\\s+(${typeName}(?:${XAML_TOKEN_GROUPS})[A-Za-z0-9_]*)\\}`), matchedKeys);
    }
    return codeOnly ? countAndCollectRegex(codeOnly, new RegExp(`\\b(${typeName}(?:${XAML_TOKEN_GROUPS})[A-Za-z0-9_]*)\\b`), matchedKeys) : 0;
  }
  if (base === 'spina-tokens.generated.css') {
    if (isHtml) return countRegex(stripped, /<link\b[^>]*\bhref\s*=\s*["'][^"']*spina-tokens\.generated\.css["']/i);
    if (isCss) {
      return countRegex(stripped, /@import\s+(?:url\s*\(\s*)?["']?[^"')]*spina-tokens\.generated\.css["']?/i)
        + countRegex(stripped, /url\s*\(\s*["']?[^"')]*spina-tokens\.generated\.css["']?/i)
        + countAndCollectRegex(codeOnly, new RegExp(`var\\s*\\(\\s*(--${appPrefix}-(?:${CSS_TOKEN_GROUPS})-[a-zA-Z0-9_-]+)`), matchedKeys)
        + countAndCollectRegex(codeOnly, new RegExp(`(@${gtkPrefix}_[a-z0-9_]+)`), matchedKeys);
    }
    if (ast) return countAstModuleImports(ast, /(?:^|\/)spina-tokens\.generated\.css$/);
    if (rel.endsWith('.rs')) return lits.filter((h) => /include_str!\s*\(\s*$/.test(h.before) && /(?:^|\/)spina-tokens\.generated\.css$/.test(h.value)).length;
    if (rel.endsWith('.go')) return countGoCssRefs(rel, goEmbeds, lits, relArtifact, 'spina-tokens.generated.css');
    return 0;
  }
  if (base === 'spina-adaptive.generated.css') {
    if (isHtml) return countRegex(stripped, /<link\b[^>]*\bhref\s*=\s*["'][^"']*spina-adaptive\.generated\.css["']/i);
    if (isCss) {
      return countRegex(stripped, /@import\s+(?:url\s*\(\s*)?["']?[^"')]*spina-adaptive\.generated\.css["']?/i)
        + countRegex(stripped, /url\s*\(\s*["']?[^"')]*spina-adaptive\.generated\.css["']?/i)
        + countRegex(codeOnly, new RegExp(`var\\s*\\(\\s*--${appPrefix}-(?:active-gutter|active-touch-min|active-panes|compact-height|hinge-avoidance)`))
        + countRegex(codeOnly, /\.spina-size-(?:cover|compact|medium-fold|expanded|wide)\b/);
    }
    if (ast) return countAstModuleImports(ast, /(?:^|\/)spina-adaptive\.generated\.css$/);
    if (rel.endsWith('.rs')) return lits.filter((h) => /include_str!\s*\(\s*$/.test(h.before) && /(?:^|\/)spina-adaptive\.generated\.css$/.test(h.value)).length;
    if (rel.endsWith('.go')) return countGoCssRefs(rel, goEmbeds, lits, relArtifact, 'spina-adaptive.generated.css');
    return 0;
  }
  if (base === 'Localizable.xcstrings') {
    if (!APPLE_CODE_EXT_RE.test(rel) || !artKeys?.keys?.length) return 0;
    const keySet = new Set(artKeys.keys);
    const appleHelpers = platform
      ? (config?.renderers?.[platform]?.i18n_helpers ?? [])
      : [
          ...(config?.renderers?.macos?.i18n_helpers ?? []),
          ...(config?.renderers?.ios?.i18n_helpers ?? []),
        ];
    const helperRx = buildI18nHelperRegex(appleHelpers);
    return lits.filter((h) => (
      (
        /(?:^|[^A-Za-z0-9_$])(?:String\s*\(\s*localized:\s*|NSLocalizedString\s*\(\s*@?|LocalizedStringKey\s*\(\s*|LocalizedStringResource\s*\(\s*|localizedString\s*\(\s*forKey:\s*)$/.test(h.before)
        || (helperRx !== null && helperRx.test(h.before))
      )
      && /^\s*[,)]/.test(h.after)
      && keySet.has(h.value)
    )).length;
  }
  if (base === 'strings.xml') {
    const sKeys = artKeys?.strings ?? [];
    const pKeys = artKeys?.plurals ?? [];
    if (sKeys.length === 0 && pKeys.length === 0) return 0;
    let total = 0;
    if (isXml) {
      if (sKeys.length > 0) total += countRegex(stripped, new RegExp(`@string/(?:${sKeys.map(escapeRe).join('|')})(?![A-Za-z0-9_])`));
      if (pKeys.length > 0) total += countRegex(stripped, new RegExp(`@plurals/(?:${pKeys.map(escapeRe).join('|')})(?![A-Za-z0-9_])`));
      return total;
    }
    if (codeOnly && (rel.endsWith('.kt') || rel.endsWith('.java') || rel.endsWith('.kts') || rel.endsWith('.gradle'))) {
      if (sKeys.length > 0) total += countRegex(codeOnly, new RegExp(`\\bR\\.string\\.(?:${sKeys.map(escapeRe).join('|')})\\b`));
      if (pKeys.length > 0) total += countRegex(codeOnly, new RegExp(`\\bR\\.plurals\\.(?:${pKeys.map(escapeRe).join('|')})\\b`));
    }
    return total;
  }
  if (base === 'color.json' || base === 'string.json') {
    if (!artKeys?.keys?.length || !ast) return 0;
    const prefix = base === 'color.json' ? 'app.color.' : 'app.string.';
    const keySet = new Set(artKeys.keys);
    return ast.dollarRCalls.filter((v) => v.startsWith(prefix) && keySet.has(v.slice(prefix.length))).length;
  }
  if (base === 'Resources.resw') {
    if (!artKeys?.keys?.length) return 0;
    const keySet = new Set(artKeys.keys);
    if (rel.endsWith('.xaml')) {
      let c = 0;
      for (const m of stripped.matchAll(/\bx:Uid\s*=\s*["']([^"']+)["']/g)) {
        if (keySet.has(m[1])) c++;
      }
      return c;
    }
    if (rel.endsWith('.cs')) {
      const configuredHelpers = config?.renderers?.[platform ?? 'windows']?.i18n_helpers ?? [];
      const hasUsingSpinaGen = /\b(?:using\s+Spina\.Generated\s*;|namespace\s+Spina\.Generated\b)/.test(codeOnly);
      const declaresOwn = isLocalizedStringsShadowed(codeOnly, ownLocalizedNamespaces, hasUsingSpinaGen);
      const winHelpers = config?.i18n?.win_helper === true
        ? (hasUsingSpinaGen && !declaresOwn
            ? [...configuredHelpers, 'Spina.Generated.LocalizedStrings.Get', 'Spina.Generated.LocalizedStrings.Format', 'LocalizedStrings.Get', 'LocalizedStrings.Format']
            : [...configuredHelpers, 'Spina.Generated.LocalizedStrings.Get', 'Spina.Generated.LocalizedStrings.Format'])
        : configuredHelpers;
      const helperRx = buildI18nHelperRegex(winHelpers);
      return lits.filter((h) => (
        (
          /(?:^|[^A-Za-z0-9_$])GetString\s*\(\s*$/.test(h.before)
          || (helperRx !== null && helperRx.test(h.before))
        )
        && /^\s*[,)]/.test(h.after)
        && keySet.has(h.value)
      )).length;
    }
    return 0;
  }
  if (base.endsWith('.po')) {
    if (codeOnly && /\.(?:c|cpp|cc|h|hpp|rs)$/.test(rel)) {
      return countRegex(codeOnly, /\b(?:gettext|dgettext|ngettext|dngettext|bindtextdomain)\s*\(/);
    }
    if (rel.endsWith('.go')) {
      const locIdent = goIdentForLocale(base.slice(0, -3));
      const embedHit = goEmbeds.filter((pat) => goEmbedMatchesArtifact(rel, pat, relArtifact)).length;
      const litHit = lits.filter((h) => (
        /(?:^|\/)[^/]+\.po$/.test(h.value)
        && (path.posix.basename(h.value) === base || h.value.endsWith('*.po'))
        && /(?:ReadFile|Open|OpenFile|LoadFromPath|LoadFromFile|Join|Load\w*|Parse\w*)\s*\([^)\n]*$/i.test(h.before)
      )).length;
      const pkgHit = locIdent ? countGoPkgRefs(goImports, codeOnly, /(?:^|\/)generated\/po$/, new RegExp(`^${escapeRe(locIdent)}$`)) : 0;
      const fnHit = codeOnly ? countRegex(codeOnly, /\b(?:gettext|dgettext|ngettext|dngettext|bindtextdomain)\s*\(|\bgotext\.\w+\s*\(/) : 0;
      return embedHit + litHit + pkgHit + fnHit;
    }
    return 0;
  }
  if (base === 'LocalizedStrings.g.cs') {
    if (!codeOnly || !rel.endsWith('.cs')) return 0;
    const hasUsingSpinaGen = /\b(?:using\s+Spina\.Generated\s*;|namespace\s+Spina\.Generated\b)/.test(codeOnly);
    const declaresOwn = isLocalizedStringsShadowed(codeOnly, ownLocalizedNamespaces, hasUsingSpinaGen);
    const qualHits = countRegex(codeOnly, /\bSpina\.Generated\.LocalizedStrings\s*\.\s*(?:Get|Format|SetResolver)\b/);
    const unqualHits = (hasUsingSpinaGen && !declaresOwn)
      ? countRegex(codeOnly, /(?<!\.)\bLocalizedStrings\s*\.\s*(?:Get|Format|SetResolver)\b/)
      : 0;
    return qualHits + unqualHits;
  }
  if (base === 'embed.go') {
    if (!rel.endsWith('.go') || !codeOnly) return 0;
    return countGoPkgRefs(goImports, codeOnly, /(?:^|\/)generated\/po$/, /^[A-Z][a-zA-Z0-9]*$/);
  }
  if (base === 'i18n.generated.json') {
    return ast ? countAstModuleImports(ast, /(?:^|\/)i18n\.generated\.json$/) : 0;
  }
  if (base === 'SpinaDefaults.generated.ets') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_HARMONY_DEFAULTS_RT)
      + countAstModuleImports(ast, /(?:^|\/)SpinaDefaults\.generated(?:\.[cm]?[jt]s|\.ets)?$/, { runtimeExports: SPINA_HARMONY_DEFAULTS_RT });
  }
  if (base === 'SpinaDefaults.generated.swift' || base === 'SpinaDefaults.generated.kt' || base === 'SpinaDefaults.g.cs') {
    return codeOnly ? countRegex(codeOnly, /\bSpinaDefaults\b/) : 0;
  }
  if (base === 'spina_defaults.rs') return codeOnly && rel.endsWith('.rs') ? countRegex(codeOnly, /\bspina_defaults\b/) : 0;
  if (base === 'spina_defaults.go') {
    return rel.endsWith('.go')
      ? countGoPkgRefs(goImports, codeOnly, /(?:^|\/)generated$/, /^Default[A-Z][A-Za-z0-9_]*$/)
      : 0;
  }
  if (base === 'spina-defaults.generated.ts') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_DEFAULTS_RT)
      + countAstModuleImports(ast, /(?:^|\/)spina-defaults\.generated(?:\.[cm]?[jt]s)?$/, { runtimeExports: SPINA_DEFAULTS_RT });
  }
  if (base === 'SpinaKernelBridge.generated.ets') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_HARMONY_BRIDGE_RT)
      + countAstModuleImports(ast, /(?:^|\/)SpinaKernelBridge\.generated(?:\.[cm]?[jt]s|\.ets)?$/, { runtimeExports: SPINA_HARMONY_BRIDGE_RT });
  }
  if (base === 'SpinaKernelBridge.generated.swift' || base === 'SpinaKernelBridge.generated.kt' || base === 'SpinaKernelBridge.g.cs') {
    return codeOnly ? countRegex(codeOnly, /\bSpinaKernelBridge\b/) : 0;
  }
  if (base === 'SpinaKernelBridge.props') {
    return isXml ? countRegex(stripped, /<Import\b[^>]*\bProject\s*=\s*["'][^"']*SpinaKernelBridge\.props["']/i) : 0;
  }
  if (base === 'spina-kernel-bridge.generated.ts') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_WEB_BRIDGE_RT)
      + countAstModuleImports(ast, /(?:^|\/)spina-kernel-bridge\.generated(?:\.[cm]?[jt]s)?$/, { runtimeExports: SPINA_WEB_BRIDGE_RT });
  }
  if (base === 'spina_kernel_bridge.go') {
    return rel.endsWith('.go')
      ? countGoPkgRefs(goImports, codeOnly, /(?:^|\/)generated$/, /^(?:SpinaKernelABIVersion|SpinaKernelSymbols|VerifyABIVersion|SpinaBuf)$/)
      : 0;
  }
  if (base === 'SpinaAdaptive.generated.ets') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_HARMONY_ADAPTIVE_RT)
      + countAstModuleImports(ast, /(?:^|\/)SpinaAdaptive\.generated(?:\.[cm]?[jt]s|\.ets)?$/, { runtimeExports: SPINA_HARMONY_ADAPTIVE_RT });
  }
  if (base === 'SpinaAdaptive.generated.swift' || base === 'SpinaAdaptive.generated.kt' || base === 'SpinaAdaptive.generated.cs') {
    return codeOnly ? countRegex(codeOnly, /\bSpinaAdaptive\b|\bclassifyAdaptive\b/) : 0;
  }
  if (base === 'spina_tokens.rs') {
    if (!codeOnly || !rel.endsWith('.rs')) return 0;
    if (matchedKeys) {
      countAndCollectRegex(codeOnly, /\bspina_tokens::([a-z0-9_]+(?:::[A-Za-z0-9_]+)*)/, matchedKeys);
    }
    return countRegex(codeOnly, /\bspina_tokens\b/);
  }
  if (base === 'spina_tokens.go') {
    if (!rel.endsWith('.go')) return 0;
    const p = resolvePaths(config);
    const isTui = platform === 'tui' || relArtifact.startsWith(`${p.tui}/`);
    const ownImports = filterOwnGoGeneratedImports(goImports, config, isTui ? 'tui' : 'linux');
    const memberRe = isTui
      ? /^(?:LightColors|DarkColors|HighContrastColors|Theme[A-Z][A-Za-z0-9_]*Colors|SpacePx|FontWeight|Density|DensityTier|DensityCompact|DensityBalanced|DensityComfortable|DensityScale|DensitySpacePx|ZIndex|BreakpointsPx)$/
      : /^(?:SpacePx|RadiusPx|FontSizePx|MotionMs|Easing|Opacity|Thickness|CornerRadius|ZIndex|BreakpointsPx|BorderPx|ShadowPx|TypographyFontSizePx|Density|DensityTier|DensityCompact|DensityBalanced|DensityComfortable|DensityScale|DensitySpacePx|DensityRadiusPx|DensityFontSizePx)$/;
    return countGoPkgRefs(ownImports, codeOnly, /(?:^|\/)generated$/, memberRe, { lits, matchedKeys });
  }
  if (base === 'spina_adaptive.rs') return codeOnly && rel.endsWith('.rs') ? countRegex(codeOnly, /\bspina_adaptive\b/) : 0;
  if (base === 'spina_adaptive.go') {
    if (!rel.endsWith('.go')) return 0;
    const ownImports = filterOwnGoGeneratedImports(goImports, config, 'linux');
    return countGoPkgRefs(
      ownImports,
      codeOnly,
      /(?:^|\/)generated$/,
      /^(?:ClassifyAdaptive|SpinaTierSpec|SpinaAdaptiveBreakpointsPx|SpinaCompactHeightMaxPx|SpinaSizeClass(?:Cover|Compact|MediumFold|Expanded|Wide)?|SpinaPosture(?:Flat|Tabletop|Book)?|SpinaDensity(?:Compact|Regular|Comfortable)?|SpinaNavPattern(?:BottomBarSinglePane|NavigationRailTwoPane|SplitViewTwoPane|PermanentSidebarThreePane|TabletopTopStageBottomControls)?|SpinaAdaptiveTierSpec|SpinaAdaptiveLayout)$/,
    );
  }
  if (base === 'spina-adaptive.generated.ts') {
    if (!ast) return 0;
    return countAstIdentifiers(ast, SPINA_ADAPTIVE_RT)
      + countAstModuleImports(ast, /(?:^|\/)spina-adaptive\.generated(?:\.[cm]?[jt]s)?$/, { runtimeExports: SPINA_ADAPTIVE_RT });
  }
  return ast || lang === 'toml' || lang === 'data' || lang === 'po' ? 0 : countRegex(codeOnly || stripped, new RegExp(escapeRe(base)));
}

function artifactPlatforms(rel, p) {
  if (rel.startsWith('generated/') || rel.startsWith(`${p.core}/`) || rel.startsWith(`${p.daemon}/`) || rel.startsWith(`${p.core_rt}/`)) {
    return [];
  }
  if (rel.startsWith(`${p.apple}/`)) return { rootKey: 'apple', platforms: ['macos', 'ios'] };
  for (const pl of ['android', 'harmony', 'windows', 'linux', 'web', 'tui']) {
    if (rel.startsWith(`${p[pl]}/`)) return { rootKey: pl, platforms: [pl] };
  }
  return [];
}

/** Invariant INV_CONTRACT_CONSUMPTION: static runtime reference proof for configured renderers. */
export function checkConsumption(repoRoot, config, { mode = 'dev', inventory = null, lockObj = null, ctx = null } = {}) {
  const configured = ALL_SURFACES.filter((pl) => typeof config?.renderers?.[pl]?.consumption_check === 'string');
  if (configured.length === 0) {
    return {
      invariant: 'INV_CONTRACT_CONSUMPTION',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no [renderers.<platform>] consumption_check configured',
      checks: [],
      unprovisioned_checks: [],
      warnings: [],
      errors: [],
    };
  }
  const modeNum = mode === 'dev' ? 0 : 1;
  let lock = lockObj;
  if (!lock) {
    const lockRel = lockFileRel(config);
    const loaded = readJsonSafe(path.join(repoRoot, lockRel), lockRel, { allowMissing: true });
    if (!loaded.ok) {
      return {
        invariant: 'INV_CONTRACT_CONSUMPTION',
        ok: false,
        verdict: 'FAIL',
        checks: [],
        unprovisioned_checks: [],
        warnings: [],
        errors: [`INV_CONTRACT_CONSUMPTION: ${loaded.error}`],
      };
    }
    lock = loaded.value;
  }
  if (!lock || !isPlainObject(lock.generated)) {
    return {
      invariant: 'INV_CONTRACT_CONSUMPTION',
      ok: false,
      verdict: 'FAIL',
      checks: [],
      unprovisioned_checks: [],
      warnings: [],
      errors: ['INV_CONTRACT_CONSUMPTION: missing or invalid spina.lock generated map'],
    };
  }

  const p = resolvePaths(config);
  const inv = inventory ?? (ctx ? ctx.getInventory() : inventoryRepo(repoRoot));
  const genSet = new Set(Object.keys(lock.generated));
  const filesByPlatform = new Map();
  const readErrors = (inv.readErrors ?? []).map((e) => `INV_CONTRACT_CONSUMPTION: ${e}`);
  const rawCache = new Map();

  function readSourceRaw(abs, rel) {
    if (rawCache.has(rel)) return rawCache.get(rel);
    try {
      const raw = ctx ? ctx.readText(abs) : fs.readFileSync(abs, 'utf8');
      rawCache.set(rel, raw);
      return raw;
    } catch (err) {
      readErrors.push(`INV_CONTRACT_CONSUMPTION: failed reading ${rel}: ${err.message}`);
      rawCache.set(rel, null);
      return null;
    }
  }

  function getPlatformFiles(rootKey, platform) {
    const cacheKey = `${rootKey}:${platform}`;
    if (filesByPlatform.has(cacheKey)) return filesByPlatform.get(cacheKey);
    const prefix = `${p[rootKey]}/`;
    const otherAppleSeg = platform === 'macos' ? 'ios' : platform === 'ios' ? 'macos' : null;
    const records = [];
    for (const abs of inv.files) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      if (!rel.startsWith(prefix)) continue;
      if (genSet.has(rel) || isManagedOutputPath(rel, config)) continue;
      const subRel = rel.slice(prefix.length);
      if (GENERATED_DIR_RE.test(subRel) || TEST_DIR_RE.test(subRel) || TEST_FILE_RE.test(rel)) continue;
      if (isDeclarationFile(rel)) continue;
      if (!SCANNABLE_EXT_RE.test(rel)) continue;
      if (otherAppleSeg && subRel.split('/').slice(0, -1).some((s) => s.toLowerCase() === otherAppleSeg)) continue;
      const raw = readSourceRaw(abs, rel);
      if (raw === null) continue;
      if (isJsAstPath(rel)) {
        records.push({ rel, stripped: '', codeOnly: '', lang: 'js-ast', lits: [], ast: extractJsAstFacts(rel, raw) });
        continue;
      }
      let { stripped, codeOnly, lang } = stripForConsumption(rel, raw);
      if ((platform === 'macos' || platform === 'ios') && APPLE_CODE_EXT_RE.test(rel)) {
        stripped = filterApplePlatformDirectives(stripped, platform);
        codeOnly = maskStrings(stripped, { lang });
      }
      const lits = (lang !== 'toml' && lang !== 'data' && lang !== 'po' && lang !== 'xml' && lang !== 'css')
        ? scanCodeStringLiterals(stripped, lang)
        : [];
      const goEmbeds = rel.endsWith('.go') ? extractGoEmbeds(raw) : [];
      const goImports = rel.endsWith('.go') ? extractGoImportEntries(stripped) : [];
      records.push({ rel, stripped, codeOnly, lang, lits, ast: null, goEmbeds, goImports });
    }
    filesByPlatform.set(cacheKey, records);
    return records;
  }

  const configuredSet = new Set(configured);
  const checks = [];
  const warnings = [];
  const errors = [];
  const unprovisionedChecks = [];
  const coveredPlatforms = new Set();
  const platformTokenKeys = new Map();
  const platformTokenRefs = new Map();
  let sawFail = false;
  let sawUnprov = false;
  let sawWarn = false;

  for (const rel of Object.keys(lock.generated).sort(cmpCodeUnit)) {
    const target = artifactPlatforms(rel, p);
    if (Array.isArray(target)) continue;
    const active = target.platforms.filter((pl) => configuredSet.has(pl));
    if (active.length === 0) continue;
    const artKeys = extractArtifactKeys(repoRoot, rel, readErrors);

    for (const pl of active) {
      coveredPlatforms.add(pl);
      const records = getPlatformFiles(target.rootKey, pl);
      const ownLocalizedNamespaces = pl === 'windows' ? collectOwnLocalizedNamespaces(records) : null;
      const isTokenArt = TOKEN_ARTIFACTS.has(path.posix.basename(rel));
      const matchedKeys = isTokenArt ? new Set() : null;
      let refCount = 0;
      for (const rec of records) {
        refCount += countArtifactRefsInFile(rec, rel, artKeys, config, pl, { ownLocalizedNamespaces, matchedKeys });
      }
      const distinctKeys = matchedKeys ? matchedKeys.size : 0;
      if (isTokenArt) {
        if (!platformTokenKeys.has(pl)) platformTokenKeys.set(pl, new Set());
        const union = platformTokenKeys.get(pl);
        for (const k of matchedKeys) union.add(k);
        platformTokenRefs.set(pl, (platformTokenRefs.get(pl) ?? 0) + refCount);
      }
      const policyName = config.renderers[pl].consumption_check;
      const policyNum = POLICY_MAP[policyName];
      const vCode = consumptionVerdict(modeNum, policyNum, refCount);
      const vName = CONSUMPTION_VERDICT_NAMES[vCode];
      const entry = { platform: pl, artifact: rel, policy: policyName, ref_count: refCount, verdict: vName };
      if (isTokenArt) entry.distinct_keys = distinctKeys;
      checks.push(entry);
      if (vCode === 1) {
        sawFail = true;
        errors.push(`INV_CONTRACT_CONSUMPTION [${pl}/${policyName}]: "${rel}" has ${refCount} runtime reference(s) (mode=${mode})`);
      } else if (vCode === 2) {
        sawUnprov = true;
        warnings.push(`INV_CONTRACT_CONSUMPTION [${pl}/unprovisioned]: "${rel}" not yet verified for runtime consumption`);
        unprovisionedChecks.push({ axis: 'consumption', row: pl, col: rel, missing_toolchain: 'renderer-consumption-unprovisioned' });
      } else if (vCode === 3) {
        sawWarn = true;
        warnings.push(`INV_CONTRACT_CONSUMPTION [${pl}/warn]: "${rel}" has 0 runtime references (dev warning; release fails closed)`);
      }
    }
  }

  for (const pl of configured) {
    const minTokenKeys = Number.isInteger(config.renderers[pl].min_token_keys) && config.renderers[pl].min_token_keys > 0
      ? config.renderers[pl].min_token_keys
      : 0;
    const policyName = config.renderers[pl].consumption_check;
    if (!coveredPlatforms.has(pl)) {
      const policyNum = POLICY_MAP[policyName];
      const vCode = consumptionVerdict(modeNum, policyNum, 0);
      const vName = minTokenKeys > 0 ? 'FAIL' : CONSUMPTION_VERDICT_NAMES[vCode];
      const entry = { platform: pl, artifact: null, policy: policyName, ref_count: 0, verdict: vName };
      if (minTokenKeys > 0) {
        entry.distinct_keys = 0;
        entry.min_token_keys = minTokenKeys;
      }
      checks.push(entry);
      if (minTokenKeys > 0) {
        sawFail = true;
        errors.push(`INV_CONTRACT_CONSUMPTION [${pl}/${policyName}]: no generated token artifact present (distinct_keys=0, min_token_keys=${minTokenKeys}, mode=${mode})`);
      } else if (vCode === 1) {
        sawFail = true;
        errors.push(`INV_CONTRACT_CONSUMPTION [${pl}/${policyName}]: no generated artifacts present for configured renderer (mode=${mode})`);
      } else if (vCode === 2) {
        sawUnprov = true;
        warnings.push(`INV_CONTRACT_CONSUMPTION [${pl}/unprovisioned]: renderer consumption check unprovisioned`);
        unprovisionedChecks.push({ axis: 'consumption', row: pl, col: '(no-artifacts)', missing_toolchain: 'renderer-consumption-unprovisioned' });
      } else if (vCode === 3) {
        sawWarn = true;
        warnings.push(`INV_CONTRACT_CONSUMPTION [${pl}/warn]: no generated artifacts present for renderer (dev warning)`);
      }
      continue;
    }
    if (minTokenKeys > 0) {
      if (!platformTokenKeys.has(pl)) {
        sawFail = true;
        checks.push({
          platform: pl,
          artifact: null,
          policy: policyName,
          ref_count: 0,
          distinct_keys: 0,
          min_token_keys: minTokenKeys,
          verdict: 'FAIL',
        });
        errors.push(`INV_CONTRACT_CONSUMPTION [${pl}/${policyName}]: no generated token artifact present (distinct_keys=0, min_token_keys=${minTokenKeys}, mode=${mode})`);
      } else {
        const unionDistinctKeys = platformTokenKeys.get(pl).size;
        const unionRefCount = platformTokenRefs.get(pl) ?? 0;
        const failsMinKeys = unionDistinctKeys < minTokenKeys;
        checks.push({
          platform: pl,
          artifact: '<platform-union>',
          policy: policyName,
          ref_count: unionRefCount,
          distinct_keys: unionDistinctKeys,
          min_token_keys: minTokenKeys,
          verdict: failsMinKeys ? 'FAIL' : 'PASS',
        });
        if (failsMinKeys) {
          sawFail = true;
          errors.push(`INV_CONTRACT_CONSUMPTION [${pl}/${policyName}]: platform token union references ${unionDistinctKeys} distinct token key(s) below floor (distinct_keys=${unionDistinctKeys}, min_token_keys=${minTokenKeys}, mode=${mode})`);
        }
      }
    }
  }

  if (readErrors.length > 0) {
    sawFail = true;
    errors.push(...readErrors);
  }

  const verdict = sawFail ? 'FAIL' : sawUnprov ? 'UNPROVISIONED' : sawWarn ? 'WARN' : 'PASS';
  return {
    invariant: 'INV_CONTRACT_CONSUMPTION',
    ok: !sawFail,
    verdict,
    checks,
    unprovisioned_checks: unprovisionedChecks,
    warnings,
    errors,
  };
}
