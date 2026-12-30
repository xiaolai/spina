/**
 * 5-Kind Ownership Graph & Sharded Capability Manifests (RFC §4.1).
 *
 * Connects:
 *   1. files (surface_roots + shared_ui_roots)
 *   2. tokens (canonical contracts/tokens.json or contracts/tokens/)
 *   3. i18n_keys (contracts/i18n/en.json or first sorted locale)
 *   4. routes (contracts/routes.json or ownership.routes_file)
 *   5. capabilities (contracts/capabilities/<ID>.json)
 *
 * Uses vendored pure-JS TypeScript 5.9.3 AST (`src/js-ast.mjs`) to build the
 * transitive reverse import graph from `shared_primitive` files to consuming
 * capabilities, capping fan-out at `ownership.fanout_cap` (default 5) -> `DESIGN_SYSTEM`.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_PLATFORMS,
  ALL_SURFACES,
  DEFAULT_PLATFORM_MODALITY,
  contractsDirRel,
  isManagedOutputPath,
  isUnderContractsDir,
  resolvePaths,
} from '../kernel/constants.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit, inventoryRepo } from '../kernel/hash.mjs';
import { extractJsAstFacts, isDeclarationFile, isJsAstPath, loadTs } from '../kernel/js-ast.mjs';
import { extractLangImports, extractLangSymbols, symbolLangForPath } from './lang-symbols.mjs';
import { isPlainObject, readJsonSafe } from '../kernel/utils.mjs';

const CAP_ID_RE = /^[A-Z][A-Z0-9_-]{1,63}$/;
const SYMBOL_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.]*$/;
const CAP_SCOPES = new Set(['cross_platform', 'platform_specific', 'shared_design_system']);
const INFRA_KINDS = new Set([
  'tooling',
  'build_tooling',
  'debug_showcase',
  'asset_bundle',
  'bootstrap',
  'config',
  'vendor',
  'native_glue',
]);
const VIEW_EXT_RE = /\.(?:swift|kt|ets|xaml|tsx|jsx|vue)$/i;
const TEST_DIR_RE = /(?:^|\/)(?:tests?|__tests__|e2e|androidTest|uiTests?|snapshotTests?|fixtures?|__mocks__)\//i;
const TEST_FILE_RE = /(?:\.(?:test|spec|stories)\.[cm]?[jt]sx?|(?:Tests?|Test)\.(?:swift|kt|java|cs)|_test\.(?:go|rs))$/i;
const EXTERNAL_LOCKFILE_RE = /(?:^|\/)(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|Cargo\.lock|go\.sum|Package\.resolved|Podfile\.lock|oh-package-lock\.json5|spina\.lock)$/;
const PLATFORM_SCAFFOLDING_BASENAMES = new Set([
  '.gitignore',
  '.gitkeep',
  '.gitattributes',
  '.editorconfig',
  'Package.swift',
  'build.gradle',
  'build.gradle.kts',
  'settings.gradle',
  'settings.gradle.kts',
  'gradle.properties',
  'gradlew',
  'gradlew.bat',
  'proguard-rules.pro',
  'AndroidManifest.xml',
  'Info.plist',
  'PrivacyInfo.xcprivacy',
  'Contents.json',
  'go.mod',
  'Cargo.toml',
  'CMakeLists.txt',
  'Makefile',
  'meson.build',
]);
const PLATFORM_SCAFFOLDING_EXT_RE = /\.(?:entitlements|xcprivacy|appxmanifest|xcconfig|pbxproj|xcworkspacedata|csproj|vcxproj|props|targets|sln|ico|icns)$/i;
const PLATFORM_ASSET_DIR_RE = /(?:^|\/)(?:Assets|assets|icons?|mipmap(?:-[a-z0-9-]+)?|drawable(?:-[a-z0-9-]+)?|AppIcon\.appiconset|[^/]+\.icon|[^/]+\.xcassets)\//i;
const ASSET_IMAGE_EXT_RE = /\.(?:png|jpe?g|webp|bmp|gif)$/i;
const POLYGLOT_GRAPH_EXT_RE = /\.(?:swift|kts?|cs|go|rs)$/i;
const MINIFIED_SKIP_RE = /\.min\.[cm]?js$/i;
const JS_RESOLVE_EXTS = ['', '.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.ets'];
const JS_INDEX_FILES = ['index.ts', 'index.tsx', 'index.mts', 'index.js', 'index.jsx', 'index.mjs', 'index.ets'];

function normPosix(rel) {
  return path.posix.normalize(String(rel).replace(/\\/g, '/')).replace(/\/+$/, '');
}

function isUnderRoot(rel, root) {
  const r = normPosix(root);
  if (!r || r === '.') return true;
  return rel === r || rel.startsWith(`${r}/`);
}

function isSafeRepoFile(rel) {
  if (typeof rel !== 'string' || rel.trim() === '' || rel !== rel.trim()) return false;
  if (rel.includes('\\') || rel.includes('\0') || rel.startsWith('/') || rel.startsWith('-')) return false;
  if (path.isAbsolute(rel) || path.win32.isAbsolute(rel) || /^[a-zA-Z]:/.test(rel)) return false;
  return !rel.split('/').some((seg) => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === '.git');
}

function hasGlobChars(s) {
  return /[*?[\]{}]/.test(s);
}

export function isTestOnlyPath(rel) {
  const norm = normPosix(rel);
  return TEST_DIR_RE.test(norm) || TEST_FILE_RE.test(norm);
}

export function isExternalLockfile(rel) {
  return EXTERNAL_LOCKFILE_RE.test(normPosix(rel));
}

/**
 * Auto-classify non-UI platform packaging/build scaffolding files
 * (e.g. `.gitignore`, `Package.swift`, `build.gradle.kts`, `AndroidManifest.xml`,
 * `Info.plist`, `*.entitlements`, `*.xcprivacy`, `*.appxmanifest`, icon assets).
 * Explicit capability ownership always takes precedence over auto-classification.
 */
export function isPlatformScaffoldingPath(rel) {
  const norm = normPosix(rel);
  const base = path.posix.basename(norm);
  if (PLATFORM_SCAFFOLDING_BASENAMES.has(base)) return true;
  if (PLATFORM_SCAFFOLDING_EXT_RE.test(base)) return true;
  if (ASSET_IMAGE_EXT_RE.test(base) && PLATFORM_ASSET_DIR_RE.test(norm)) return true;
  return false;
}

/** Parse a repo-relative file reference with optional `#Symbol` causal anchor. */
export function parseFileSymbolRef(raw) {
  if (typeof raw !== 'string') return null;
  const hashIdx = raw.indexOf('#');
  if (hashIdx === -1) {
    if (!isSafeRepoFile(raw) || hasGlobChars(raw)) return null;
    return { file: normPosix(raw), symbol: null };
  }
  if (raw.indexOf('#', hashIdx + 1) !== -1) return null;
  const filePart = raw.slice(0, hashIdx);
  const symPart = raw.slice(hashIdx + 1);
  if (!isSafeRepoFile(filePart) || hasGlobChars(filePart)) return null;
  if (!SYMBOL_NAME_RE.test(symPart)) return null;
  return { file: normPosix(filePart), symbol: symPart };
}

/** Collect all declared `[ui_spec.compilers.<id>].outputs` normalized prefixes/files. */
function collectCompilerOutputPaths(config) {
  const out = [];
  const comps = config?.ui_spec?.compilers;
  if (!isPlainObject(comps)) return out;
  for (const c of Object.values(comps)) {
    if (!isPlainObject(c) || !Array.isArray(c.outputs)) continue;
    for (const o of c.outputs) {
      if (typeof o === 'string' && o.trim()) out.push(normPosix(o));
    }
  }
  return [...new Set(out)];
}

export function isGeneratedManagedPath(rel, config = null, compilerOutputs = null) {
  const norm = normPosix(rel);
  if (isManagedOutputPath(norm, config)) return true;
  const outs = compilerOutputs ?? collectCompilerOutputPaths(config);
  return outs.some((p) => norm === p || norm.startsWith(`${p}/`));
}

/** Compute effective surface roots (defaults to active platform roots + shared_ui_roots). */
export function resolveSurfaceRoots(config) {
  const own = config?.ownership ?? {};
  const shared = Array.isArray(own.shared_ui_roots) ? own.shared_ui_roots.map(normPosix) : [];
  if (Array.isArray(own.surface_roots) && own.surface_roots.length > 0) {
    return [...new Set([...own.surface_roots.map(normPosix), ...shared])].sort(cmpCodeUnit);
  }
  const p = resolvePaths(config);
  const roots = new Set(shared);
  for (const plat of config?.platforms ?? []) {
    if (plat === 'macos' || plat === 'ios') roots.add(normPosix(p.apple));
    else if (p[plat]) roots.add(normPosix(p[plat]));
  }
  return [...roots].sort(cmpCodeUnit);
}

/** Flatten leaf key paths from a JSON document (stopping at DTCG `$value` objects). */
function flattenTokenLeafKeys(doc, prefix = '', out = []) {
  if (!isPlainObject(doc)) return out;
  for (const k of Object.keys(doc).sort(cmpCodeUnit)) {
    if (k.startsWith('$')) continue;
    const v = doc[k];
    const next = prefix ? `${prefix}.${k}` : k;
    if (isPlainObject(v)) {
      if (Object.hasOwn(v, '$value')) out.push(next);
      else flattenTokenLeafKeys(v, next, out);
    } else if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' || Array.isArray(v)) {
      out.push(next);
    }
  }
  return out;
}

function flattenI18nLeafKeys(doc, prefix = '', out = []) {
  if (!isPlainObject(doc)) return out;
  for (const k of Object.keys(doc).sort(cmpCodeUnit)) {
    if (k.startsWith('$') || k === '_generated') continue;
    const v = doc[k];
    const next = prefix ? `${prefix}.${k}` : k;
    if (isPlainObject(v)) flattenI18nLeafKeys(v, next, out);
    else out.push(next);
  }
  return out;
}

export function validateCapabilityManifest(doc, rel, config, errors) {
  const push = (msg) => errors.push(`INV_UI_OWNERSHIP_COMPLETE (${rel}): ${msg}`);
  if (!isPlainObject(doc)) { push('manifest must be a JSON object'); return null; }
  if (doc.schema_version !== 1) push(`schema_version must be 1 (got ${JSON.stringify(doc.schema_version)})`);
  if (typeof doc.id !== 'string' || !CAP_ID_RE.test(doc.id)) {
    push(`invalid capability id: ${JSON.stringify(doc.id)}`);
    return null;
  }
  const baseId = path.posix.basename(rel, '.json');
  if (baseId !== doc.id) push(`filename "${baseId}.json" must match id "${doc.id}"`);
  const scope = doc.scope ?? 'cross_platform';
  if (!CAP_SCOPES.has(scope)) push(`invalid scope "${scope}" (allowed: ${[...CAP_SCOPES].join(', ')})`);
  if (typeof doc.title !== 'string' || doc.title.trim().length < 4) push('title must be >= 4 characters');
  if (!Array.isArray(doc.applicable_platforms) || doc.applicable_platforms.length === 0) {
    push('applicable_platforms must be a non-empty array');
  } else {
    for (const pl of doc.applicable_platforms) {
      if (!ALL_SURFACES.includes(pl)) push(`unknown platform "${pl}" in applicable_platforms`);
    }
  }

  const filesByPlatform = {};
  const fileSymbols = Object.create(null);
  const filePlatformSymbols = Object.create(null);
  if (doc.files !== undefined) {
    if (!isPlainObject(doc.files)) {
      push('files must be an object mapping platform -> string[]');
    } else {
      for (const [plat, list] of Object.entries(doc.files)) {
        if (!ALL_SURFACES.includes(plat)) { push(`unknown platform "${plat}" in files`); continue; }
        if (!Array.isArray(list)) { push(`files.${plat} must be an array of paths`); continue; }
        const clean = [];
        for (const f of list) {
          const parsed = parseFileSymbolRef(f);
          if (!parsed) {
            push(`files.${plat} entry must be an explicit safe repo-relative path (optional #Symbol, no globs): ${JSON.stringify(f)}`);
          } else {
            clean.push(parsed.file);
            if (!Object.hasOwn(filePlatformSymbols, parsed.file)) filePlatformSymbols[parsed.file] = Object.create(null);
            const symKey = parsed.symbol ?? '*';
            if (!Object.hasOwn(filePlatformSymbols[parsed.file], symKey)) filePlatformSymbols[parsed.file][symKey] = [];
            if (!filePlatformSymbols[parsed.file][symKey].includes(plat)) filePlatformSymbols[parsed.file][symKey].push(plat);
            if (parsed.symbol) {
              if (!Object.hasOwn(fileSymbols, parsed.file)) fileSymbols[parsed.file] = [];
              if (!fileSymbols[parsed.file].includes(parsed.symbol)) fileSymbols[parsed.file].push(parsed.symbol);
            } else {
              // Explicit whole-file entry overrides symbol narrowing for this capability.
              fileSymbols[parsed.file] = ['*'];
            }
          }
        }
        filesByPlatform[plat] = [...new Set(clean)];
      }
    }
  }

  const tokenGroups = Array.isArray(doc.token_groups)
    ? doc.token_groups.filter((x) => typeof x === 'string' && x.trim())
    : [];
  const i18nPrefixes = Array.isArray(doc.i18n_prefixes)
    ? doc.i18n_prefixes.filter((x) => typeof x === 'string' && x.trim())
    : [];
  const routes = Array.isArray(doc.routes)
    ? doc.routes.filter((x) => typeof x === 'string' && x.trim())
    : [];
  const modalityExemptions = isPlainObject(doc.modality_exemptions) ? doc.modality_exemptions : {};
  const tier = typeof doc.tier === 'string' && doc.tier.trim() ? doc.tier.trim() : 'P1-Consumer';
  const specRefs = Array.isArray(doc.spec_refs) ? doc.spec_refs.filter((x) => typeof x === 'string') : [];
  const evidencePolicy = isPlainObject(doc.evidence_policy) ? doc.evidence_policy : {};

  return {
    id: doc.id,
    manifest_path: rel,
    scope,
    branch: typeof doc.branch === 'string' ? doc.branch : null,
    tier,
    title: typeof doc.title === 'string' ? doc.title.trim() : doc.id,
    applicable_platforms: Array.isArray(doc.applicable_platforms)
      ? [...new Set(doc.applicable_platforms.filter((p) => ALL_SURFACES.includes(p)))]
      : [],
    modality_exemptions: modalityExemptions,
    spec_refs: specRefs,
    token_groups: tokenGroups,
    i18n_prefixes: i18nPrefixes,
    routes,
    evidence_policy: evidencePolicy,
    files: filesByPlatform,
    file_symbols: fileSymbols,
    file_platform_symbols: filePlatformSymbols,
  };
}

function loadCapabilities(repoRoot, config, errors) {
  const capDirRel = normPosix(config?.ownership?.capabilities_dir ?? `${contractsDirRel(config)}/capabilities`);
  const capDirAbs = path.join(repoRoot, capDirRel);
  const caps = new Map();
  if (!fs.existsSync(capDirAbs)) {
    return { capDirRel, caps, exists: false };
  }
  try {
    assertNoSymlinkEscape(repoRoot, capDirAbs);
  } catch (err) {
    errors.push(`INV_UI_OWNERSHIP_COMPLETE: ${err.message}`);
    return { capDirRel, caps, exists: true };
  }
  const inv = inventoryRepo(capDirAbs, { topLevelIgnore: new Set(), alwaysIgnore: new Set() });
  if (inv.symlinks.length > 0) {
    errors.push(`INV_UI_OWNERSHIP_COMPLETE: symlink rejected inside ${capDirRel}`);
    return { capDirRel, caps, exists: true };
  }
  errors.push(...inv.readErrors.map((e) => `INV_UI_OWNERSHIP_COMPLETE: ${e}`));
  for (const abs of inv.files.sort(cmpCodeUnit)) {
    if (!abs.endsWith('.json')) continue;
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    const loaded = readJsonSafe(abs, rel, { rejectDuplicateKeys: true });
    if (!loaded.ok) { errors.push(`INV_UI_OWNERSHIP_COMPLETE: ${loaded.error}`); continue; }
    const cap = validateCapabilityManifest(loaded.value, rel, config, errors);
    if (!cap) continue;
    if (caps.has(cap.id)) {
      errors.push(`INV_UI_OWNERSHIP_COMPLETE: duplicate capability id "${cap.id}" (${caps.get(cap.id).manifest_path} vs ${rel})`);
      continue;
    }
    caps.set(cap.id, cap);
  }
  return { capDirRel, caps, exists: true };
}

function loadInfraAllowlist(repoRoot, config, errors) {
  const infraRel = normPosix(config?.ownership?.infra_file ?? `${contractsDirRel(config)}/ownership-infra.json`);
  const infraAbs = path.join(repoRoot, infraRel);
  const entries = new Map();
  if (!fs.existsSync(infraAbs)) return { infraRel, entries };
  try {
    assertNoSymlinkEscape(repoRoot, infraAbs);
  } catch (err) {
    errors.push(`INV_UI_OWNERSHIP_COMPLETE: ${err.message}`);
    return { infraRel, entries };
  }
  const loaded = readJsonSafe(infraAbs, infraRel, { rejectDuplicateKeys: true });
  if (!loaded.ok) { errors.push(`INV_UI_OWNERSHIP_COMPLETE: ${loaded.error}`); return { infraRel, entries }; }
  const rawList = Array.isArray(loaded.value.entries)
    ? loaded.value.entries
    : Array.isArray(loaded.value.infra)
      ? loaded.value.infra
      : null;
  if (!rawList) {
    errors.push(`INV_UI_OWNERSHIP_COMPLETE (${infraRel}): expected "entries" array`);
    return { infraRel, entries };
  }
  for (let i = 0; i < rawList.length; i++) {
    const it = rawList[i];
    if (!isPlainObject(it)) {
      errors.push(`INV_UI_OWNERSHIP_COMPLETE (${infraRel}): entries[${i}] must be an object`);
      continue;
    }
    const p = it.path;
    if (!isSafeRepoFile(p) || hasGlobChars(p)) {
      errors.push(`INV_UI_OWNERSHIP_COMPLETE (${infraRel}): entries[${i}].path must be an explicit path (no wildcards): ${JSON.stringify(p)}`);
      continue;
    }
    const reason = typeof it.reason === 'string' ? it.reason.trim() : '';
    if (reason.length < 12) {
      errors.push(`INV_UI_OWNERSHIP_COMPLETE (${infraRel}): entries[${i}].reason must be >= 12 characters`);
      continue;
    }
    const kind = typeof it.kind === 'string' ? it.kind.trim() : '';
    if (!INFRA_KINDS.has(kind)) {
      errors.push(`INV_UI_OWNERSHIP_COMPLETE (${infraRel}): entries[${i}].kind "${kind}" invalid (allowed: ${[...INFRA_KINDS].join(', ')})`);
      continue;
    }
    if (VIEW_EXT_RE.test(p) && kind !== 'debug_showcase' && kind !== 'build_tooling') {
      errors.push(`INV_UI_OWNERSHIP_COMPLETE (${infraRel}): view file "${p}" cannot be marked explicit_infra with kind "${kind}" (use debug_showcase or build_tooling)`);
      continue;
    }
    entries.set(normPosix(p), { path: normPosix(p), reason, kind });
  }
  return { infraRel, entries };
}

function loadRouteIds(repoRoot, config, errors) {
  const routesRel = normPosix(config?.ownership?.routes_file ?? `${contractsDirRel(config)}/routes.json`);
  const routesAbs = path.join(repoRoot, routesRel);
  const ids = [];
  if (!fs.existsSync(routesAbs)) return { routesRel, ids, exists: false };
  try {
    assertNoSymlinkEscape(repoRoot, routesAbs);
  } catch (err) {
    errors.push(`INV_UI_OWNERSHIP_COMPLETE: ${err.message}`);
    return { routesRel, ids, exists: true };
  }
  const loaded = readJsonSafe(routesAbs, routesRel, { requireObject: false, rejectDuplicateKeys: true });
  if (!loaded.ok) { errors.push(`INV_UI_OWNERSHIP_COMPLETE: ${loaded.error}`); return { routesRel, ids, exists: true }; }
  const doc = loaded.value;
  const list = Array.isArray(doc) ? doc : (isPlainObject(doc) && Array.isArray(doc.routes) ? doc.routes : null);
  if (!list) {
    if (isPlainObject(doc)) {
      for (const k of Object.keys(doc).sort(cmpCodeUnit)) {
        if (!k.startsWith('$') && k !== 'schema' && k !== 'schema_version' && k !== 'version') ids.push(k);
      }
      return { routesRel, ids, exists: true };
    }
    errors.push(`INV_UI_OWNERSHIP_COMPLETE (${routesRel}): expected routes array or object`);
    return { routesRel, ids, exists: true };
  }
  for (const r of list) {
    if (typeof r === 'string' && r.trim()) ids.push(r.trim());
    else if (isPlainObject(r) && typeof r.id === 'string' && r.id.trim()) ids.push(r.id.trim());
    else if (isPlainObject(r) && typeof r.name === 'string' && r.name.trim()) ids.push(r.name.trim());
  }
  return { routesRel, ids: [...new Set(ids)].sort(cmpCodeUnit), exists: true };
}

function loadCanonicalTokenKeys(repoRoot, invFiles, errors = [], contractsDir = 'contracts') {
  const keys = new Set();
  for (const abs of invFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (rel === `${contractsDir}/tokens.json` || (rel.startsWith(`${contractsDir}/tokens/`) && !rel.startsWith(`${contractsDir}/tokens/themes/`) && rel.endsWith('.json'))) {
      const loaded = readJsonSafe(abs, rel);
      if (!loaded.ok) {
        errors.push(`INV_UI_OWNERSHIP_COMPLETE: ${loaded.error}`);
        continue;
      }
      for (const k of flattenTokenLeafKeys(loaded.value)) keys.add(k);
    }
  }
  return [...keys].sort(cmpCodeUnit);
}

function loadCanonicalI18nKeys(repoRoot, invFiles, errors = [], contractsDir = 'contracts') {
  const i18nFiles = invFiles
    .map((abs) => ({ abs, rel: path.relative(repoRoot, abs).split(path.sep).join('/') }))
    .filter(({ rel }) => rel.startsWith(`${contractsDir}/i18n/`) && rel.endsWith('.json'))
    .sort((a, b) => cmpCodeUnit(a.rel, b.rel));
  if (i18nFiles.length === 0) return [];
  const keys = new Set();
  for (const { abs, rel } of i18nFiles) {
    const loaded = readJsonSafe(abs, rel);
    if (!loaded.ok) {
      errors.push(`INV_UI_OWNERSHIP_COMPLETE: ${loaded.error}`);
      continue;
    }
    for (const k of flattenI18nLeafKeys(loaded.value)) keys.add(k);
  }
  return [...keys].sort(cmpCodeUnit);
}

export function tokenOwnedByGroup(tokenKey, groupSpec) {
  const g = String(groupSpec).trim();
  if (!g) return false;
  if (tokenKey === g || tokenKey.startsWith(`${g}.`)) return true;
  // Normalize common plural aliases (e.g. `radii.radius-card` <-> `radius.radius-card`).
  const alias = (s) => s
    .replace(/^radii(?=\.|$)/, 'radius')
    .replace(/^colors(?=\.|$)/, 'color')
    .replace(/^spacing(?=\.|$)/, 'space');
  const ak = alias(tokenKey);
  const ag = alias(g);
  return ak === ag || ak.startsWith(`${ag}.`);
}

/** Build workspace package name -> { dir, exportsMap, main, module, srcDir } from package.json files. */
function buildWorkspacePackageMap(repoRoot, relFileSet) {
  const pkgMap = new Map();
  for (const rel of relFileSet) {
    if ((rel !== 'package.json' && !rel.endsWith('/package.json')) || rel.includes('/node_modules/')) continue;
    const abs = path.join(repoRoot, rel);
    const loaded = readJsonSafe(abs, rel);
    if (!loaded.ok || typeof loaded.value.name !== 'string') continue;
    const dir = path.posix.dirname(rel);
    pkgMap.set(loaded.value.name, { dir, pkg: loaded.value });
  }
  return pkgMap;
}

/** Load `compilerOptions.paths` / `baseUrl` from tsconfig.json files (supports JSONC & single-hop relative extends). */
function buildTsconfigAliasList(repoRoot, relFileSet, ctx = null) {
  const tsconfigRels = [...relFileSet]
    .filter((rel) => (rel === 'tsconfig.json' || rel.endsWith('/tsconfig.json')) && !rel.includes('/node_modules/'))
    .sort((a, b) => b.length - a.length || cmpCodeUnit(a, b));
  if (tsconfigRels.length === 0) return [];
  const ts = loadTs();
  const readCfg = (rel, depth = 0) => {
    if (depth > 3) return null;
    try {
      const abs = path.join(repoRoot, rel);
      const raw = ctx ? ctx.readText(abs) : fs.readFileSync(abs, 'utf8');
      const parsed = ts.parseConfigFileTextToJson(rel, raw);
      if (parsed.error || !isPlainObject(parsed.config)) return null;
      const cfg = parsed.config;
      const dir = path.posix.dirname(rel);
      const co = isPlainObject(cfg.compilerOptions) ? cfg.compilerOptions : {};
      let baseUrl = typeof co.baseUrl === 'string' ? co.baseUrl : null;
      let paths = isPlainObject(co.paths) ? co.paths : null;
      if ((!paths || baseUrl === null) && typeof cfg.extends === 'string' && cfg.extends.startsWith('.')) {
        let extRel = normPosix(path.posix.join(dir, cfg.extends));
        if (!extRel.endsWith('.json') && relFileSet.has(`${extRel}.json`)) extRel = `${extRel}.json`;
        if (relFileSet.has(extRel)) {
          const parent = readCfg(extRel, depth + 1);
          if (parent) {
            if (!paths && parent.paths) paths = parent.paths;
            if (baseUrl === null && parent.baseUrl !== null) {
              const pDir = path.posix.dirname(extRel);
              baseUrl = path.posix.relative(dir === '.' ? '.' : dir, path.posix.join(pDir, parent.baseUrl)) || '.';
            }
          }
        }
      }
      return { dir, baseUrl, paths };
    } catch {
      return null;
    }
  };
  const out = [];
  for (const rel of tsconfigRels) {
    const info = readCfg(rel, 0);
    if (info && (info.paths || info.baseUrl !== null)) out.push(info);
  }
  return out;
}

function resolveTsconfigAlias(fromRel, spec, relFileSet, tsConfigs) {
  if (!tsConfigs || tsConfigs.length === 0) return null;
  for (const cfg of tsConfigs) {
    const prefix = cfg.dir === '.' ? '' : `${cfg.dir}/`;
    if (prefix && !fromRel.startsWith(prefix)) continue;
    const baseDir = cfg.baseUrl !== null ? normPosix(path.posix.join(cfg.dir, cfg.baseUrl)) : cfg.dir;
    if (cfg.paths) {
      for (const [pat, targets] of Object.entries(cfg.paths)) {
        if (!Array.isArray(targets)) continue;
        let matchedMid = null;
        if (pat === spec) {
          matchedMid = '';
        } else if (pat.includes('*')) {
          const star = pat.indexOf('*');
          const pre = pat.slice(0, star);
          const suf = pat.slice(star + 1);
          if (spec.startsWith(pre) && spec.endsWith(suf) && spec.length >= pre.length + suf.length) {
            matchedMid = spec.slice(pre.length, suf ? spec.length - suf.length : spec.length);
          }
        }
        if (matchedMid === null) continue;
        for (const t of targets) {
          if (typeof t !== 'string') continue;
          const mapped = t.includes('*') ? t.replace('*', matchedMid) : t;
          const hit = tryResolveCandidate(path.posix.join(baseDir, mapped), relFileSet);
          if (hit) return hit;
        }
      }
    }
    if (cfg.baseUrl !== null) {
      const hit = tryResolveCandidate(path.posix.join(baseDir, spec), relFileSet);
      if (hit) return hit;
    }
  }
  return null;
}

function tryResolveCandidate(baseRel, relFileSet) {
  const b = normPosix(baseRel);
  const candidates = [];
  for (const ext of JS_RESOLVE_EXTS) candidates.push(`${b}${ext}`);
  // ESM TypeScript imports often write `./foo.js` pointing to `./foo.ts` or `./foo.tsx`.
  if (/\.(?:js|jsx|mjs|cjs)$/i.test(b)) {
    const stem = b.replace(/\.(?:js|jsx|mjs|cjs)$/i, '');
    for (const ext of ['.ts', '.tsx', '.mts', '.cts', '.ets']) candidates.push(`${stem}${ext}`);
  }
  for (const idx of JS_INDEX_FILES) candidates.push(`${b}/${idx}`);
  for (const c of candidates) {
    if (relFileSet.has(c)) return c;
  }
  return null;
}

/** Fallback for monorepo packages whose `exports` point to gitignored `dist/*.js` or `build/*.js`. */
function tryResolveExportTarget(dir, targetRel, relFileSet) {
  const direct = tryResolveCandidate(`${dir}/${targetRel}`, relFileSet);
  if (direct) return direct;
  const clean = targetRel.replace(/^\.\//, '');
  if (/^(?:dist|build|lib)\//.test(clean)) {
    const srcRel = clean.replace(/^(?:dist|build|lib)\//, 'src/');
    const srcHit = tryResolveCandidate(`${dir}/${srcRel}`, relFileSet);
    if (srcHit) return srcHit;
  }
  return null;
}

function resolveImportSpecifier(fromRel, spec, relFileSet, pkgMap, tsConfigs = []) {
  if (typeof spec !== 'string' || !spec) return null;
  if (spec.startsWith('./') || spec.startsWith('../')) {
    const target = path.posix.join(path.posix.dirname(fromRel), spec);
    return tryResolveCandidate(target, relFileSet);
  }
  if (spec.startsWith('/') || spec.startsWith('node:')) return null;
  const aliasHit = resolveTsconfigAlias(fromRel, spec, relFileSet, tsConfigs);
  if (aliasHit) return aliasHit;
  // Workspace package lookup (handles `@scope/name` and `@scope/name/subpath`).
  const parts = spec.split('/');
  const pkgName = spec.startsWith('@') && parts.length >= 2 ? `${parts[0]}/${parts[1]}` : parts[0];
  const subpath = spec.startsWith('@') ? parts.slice(2).join('/') : parts.slice(1).join('/');
  const entry = pkgMap.get(pkgName);
  if (!entry) return null;
  const { dir, pkg } = entry;
  if (!subpath) {
    const exp = pkg.exports;
    if (typeof exp === 'string') return tryResolveExportTarget(dir, exp, relFileSet);
    if (isPlainObject(exp) && exp['.']) {
      const dot = exp['.'];
      const target = typeof dot === 'string'
        ? dot
        : (isPlainObject(dot) ? (dot.import ?? dot.module ?? dot.default ?? dot.types ?? dot.require) : null);
      if (typeof target === 'string') {
        const hit = tryResolveExportTarget(dir, target, relFileSet);
        if (hit) return hit;
      }
    }
    for (const field of ['module', 'main', 'source']) {
      if (typeof pkg[field] === 'string') {
        const hit = tryResolveExportTarget(dir, pkg[field], relFileSet);
        if (hit) return hit;
      }
    }
    return tryResolveCandidate(`${dir}/src/index`, relFileSet) ?? tryResolveCandidate(`${dir}/index`, relFileSet);
  }
  if (isPlainObject(pkg.exports)) {
    const key = `./${subpath}`;
    const expTarget = pkg.exports[key];
    if (typeof expTarget === 'string') {
      const hit = tryResolveExportTarget(dir, expTarget, relFileSet);
      if (hit) return hit;
    } else if (isPlainObject(expTarget)) {
      const t = expTarget.import ?? expTarget.default ?? expTarget.module ?? expTarget.require;
      if (typeof t === 'string') {
        const hit = tryResolveExportTarget(dir, t, relFileSet);
        if (hit) return hit;
      }
    }
    // Wildcard `./*` exports map (e.g. `./src/*.ts`).
    for (const [pat, val] of Object.entries(pkg.exports)) {
      if (!pat.includes('*')) continue;
      const [pre, suf] = pat.split('*');
      if (key.startsWith(pre) && key.endsWith(suf)) {
        const mid = key.slice(pre.length, suf ? key.length - suf.length : key.length);
        const tpl = typeof val === 'string'
          ? val
          : (isPlainObject(val) ? (val.import ?? val.default ?? val.module ?? val.require) : null);
        if (typeof tpl === 'string') {
          const hit = tryResolveExportTarget(dir, tpl.replace('*', mid), relFileSet);
          if (hit) return hit;
        }
      }
    }
  }
  return tryResolveCandidate(`${dir}/src/${subpath}`, relFileSet)
    ?? tryResolveCandidate(`${dir}/${subpath}`, relFileSet);
}

/** State-machine CSS `@import` extractor (zero regex AST parsing). */
function extractCssImports(raw) {
  const specs = [];
  const n = raw.length;
  let i = 0;
  while (i < n) {
    const ch = raw[i];
    if (ch === '/' && raw[i + 1] === '*') {
      i += 2;
      while (i < n && !(raw[i] === '*' && raw[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const q = ch;
      i++;
      while (i < n) {
        if (raw[i] === '\\' && i + 1 < n) { i += 2; continue; }
        if (raw[i++] === q) break;
      }
      continue;
    }
    if (ch === '@' && raw.slice(i, i + 7).toLowerCase() === '@import' && (i + 7 >= n || /[\s"'(/]/.test(raw[i + 7]))) {
      i += 7;
      while (i < n && /\s/.test(raw[i])) i++;
      if (raw.slice(i, i + 4).toLowerCase() === 'url(') {
        i += 4;
        while (i < n && /\s/.test(raw[i])) i++;
        if (raw[i] === '"' || raw[i] === "'") {
          const q = raw[i++];
          const s = i;
          while (i < n && raw[i] !== q) { if (raw[i] === '\\' && i + 1 < n) i += 2; else i++; }
          specs.push(raw.slice(s, i));
          if (i < n) i++;
        } else {
          const s = i;
          while (i < n && raw[i] !== ')' && !/\s/.test(raw[i])) i++;
          specs.push(raw.slice(s, i));
        }
      } else if (raw[i] === '"' || raw[i] === "'") {
        const q = raw[i++];
        const s = i;
        while (i < n && raw[i] !== q) { if (raw[i] === '\\' && i + 1 < n) i += 2; else i++; }
        specs.push(raw.slice(s, i));
        if (i < n) i++;
      }
      continue;
    }
    i++;
  }
  return specs;
}

/**
 * Build polyglot reverse static import graph across JS/TS/TSX/JSX/MJS/CJS/ETS/CSS
 * (vendored TS 5.9.3 AST + CSS state machine) AND Swift/Kotlin/C#/Go/Rust
 * (zero-dep `src/lang-symbols.mjs` module/namespace/package/symbol resolution).
 */
function buildPolyglotIndex(repoRoot, allFileSet, ctx = null) {
  const byDir = new Map(); // dir -> string[]
  const byNamespace = new Map(); // namespace/package -> string[]
  const byTypeName = new Map(); // top-level type/symbol name -> Set<rel>
  const byGoMod = []; // { modRoot, dir }
  for (const rel of allFileSet) {
    if (path.posix.basename(rel) === 'go.mod') {
      try {
        const abs = path.join(repoRoot, rel);
        const raw = ctx ? ctx.readText(abs) : fs.readFileSync(abs, 'utf8');
        const m = raw.match(/^\s*module\s+("(?:\\.|[^"\\])*"|\S+)/m);
        if (m) {
          const modRoot = m[1].replace(/^"|"$/g, '').replace(/\/$/, '');
          const dir = path.posix.dirname(rel);
          byGoMod.push({ modRoot, dir: dir === '.' ? '' : dir });
        }
      } catch {}
    }
    if (!POLYGLOT_GRAPH_EXT_RE.test(rel)) continue;
    const d = path.posix.dirname(rel);
    if (!byDir.has(d)) byDir.set(d, []);
    byDir.get(d).push(rel);
  }
  byGoMod.sort((a, b) => b.modRoot.length - a.modRoot.length);
  return { byDir, byNamespace, byTypeName, byGoMod };
}

function resolvePolyglotEdges(rel, facts, polyIdx, relFileSet) {
  const lang = symbolLangForPath(rel);
  const targets = new Set();
  const addTarget = (t) => { if (t && t !== rel && relFileSet.has(t)) targets.add(t); };
  if (lang === 'go') {
    for (const imp of facts.imports) {
      for (const mod of polyIdx.byGoMod) {
        if (imp === mod.modRoot || imp.startsWith(`${mod.modRoot}/`)) {
          const sub = imp === mod.modRoot ? '' : imp.slice(mod.modRoot.length + 1);
          const dir = mod.dir ? (sub ? `${mod.dir}/${sub}` : mod.dir) : sub;
          for (const f of polyIdx.byDir.get(dir || '.') ?? []) {
            if (f.endsWith('.go') && !f.endsWith('_test.go')) addTarget(f);
          }
          break;
        }
      }
    }
    return targets;
  }
  if (lang === 'rust') {
    const dir = path.posix.dirname(rel);
    for (const imp of facts.imports) {
      if (imp.startsWith('mod::')) {
        const name = imp.slice(5);
        addTarget(normPosix(`${dir}/${name}.rs`));
        addTarget(normPosix(`${dir}/${name}/mod.rs`));
        continue;
      }
      if (imp.startsWith('crate::') || imp.startsWith('super::') || imp.startsWith('self::')) {
        const segs = imp.replace(/^(?:crate|super|self)::/, '').split('::').filter((s) => s && s !== '*');
        if (segs.length === 0) continue;
        const base = imp.startsWith('super::') ? path.posix.dirname(dir)
          : imp.startsWith('self::') ? dir
            : (rel.includes('/src/') ? rel.slice(0, rel.indexOf('/src/') + 4) : dir);
        for (let k = segs.length; k >= 1; k--) {
          const p = segs.slice(0, k).join('/');
          addTarget(normPosix(`${base}/${p}.rs`));
          addTarget(normPosix(`${base}/${p}/mod.rs`));
        }
        const last = segs[segs.length - 1];
        for (const t of polyIdx.byTypeName.get(last) ?? []) {
          if (t.endsWith('.rs')) addTarget(t);
        }
      }
    }
    return targets;
  }
  if (lang === 'kotlin' || lang === 'csharp') {
    const extRe = lang === 'kotlin' ? /\.kts?$/i : /\.cs$/i;
    for (const imp of facts.imports) {
      const clean = imp.replace(/\.\*$/, '');
      for (const f of polyIdx.byNamespace.get(clean) ?? []) {
        if (extRe.test(f)) addTarget(f);
      }
      const dot = clean.lastIndexOf('.');
      if (dot > 0) {
        const ns = clean.slice(0, dot);
        const sym = clean.slice(dot + 1);
        for (const f of polyIdx.byNamespace.get(ns) ?? []) {
          if (extRe.test(f) && (f.endsWith(`/${sym}.kt`) || f.endsWith(`/${sym}.cs`) || (polyIdx.byTypeName.get(sym)?.has(f)))) {
            addTarget(f);
          }
        }
      }
    }
    return targets;
  }
  if (lang === 'swift') {
    for (const imp of facts.imports) {
      const mod = imp.split('.')[0];
      for (const [d, files] of polyIdx.byDir.entries()) {
        if (d === mod || d.endsWith(`/${mod}`) || d.includes(`/Sources/${mod}/`) || d.endsWith(`/Sources/${mod}`)) {
          for (const f of files) if (f.endsWith('.swift')) addTarget(f);
        }
      }
    }
    return targets;
  }
  return targets;
}

export function buildReverseImportGraph(repoRoot, relFiles, { sharedRoots = [], directCapMap = new Map(), allRepoFiles = null, ctx = null } = {}) {
  const relFileSet = new Set(relFiles);
  const allFileSet = allRepoFiles ? new Set(allRepoFiles) : relFileSet;
  const pkgMap = buildWorkspacePackageMap(repoRoot, allFileSet);
  const tsConfigs = buildTsconfigAliasList(repoRoot, allFileSet, ctx);
  const reverseDeps = new Map();
  const forwardDeps = new Map();
  const importedByProd = new Set();

  const polyFacts = new Map();
  const polyIdx = buildPolyglotIndex(repoRoot, allFileSet, ctx);
  const addEdge = (fromRel, toRel, isProd) => {
    if (!toRel || toRel === fromRel) return;
    let targets = forwardDeps.get(fromRel);
    if (!targets) { targets = new Set(); forwardDeps.set(fromRel, targets); }
    targets.add(toRel);
    let rev = reverseDeps.get(toRel);
    if (!rev) { rev = new Set(); reverseDeps.set(toRel, rev); }
    rev.add(fromRel);
    if (isProd) importedByProd.add(toRel);
  };

  for (const rel of relFiles) {
    const isCss = rel.toLowerCase().endsWith('.css');
    const isJs = isJsAstPath(rel) && !isDeclarationFile(rel) && !MINIFIED_SKIP_RE.test(rel);
    const isPoly = POLYGLOT_GRAPH_EXT_RE.test(rel);
    if (!isJs && !isCss && !isPoly) continue;
    if (rel.includes('/node_modules/')) continue;
    const abs = path.join(repoRoot, rel);
    const isProd = !isTestOnlyPath(rel);
    if (isJs && ctx?.useCache) {
      const extKeyPrefix = `${path.posix.extname(rel).toLowerCase()}:`;
      let cachedMeta = null;
      try { cachedMeta = ctx.getCachedStatMeta(abs); } catch {}
      if (cachedMeta && typeof cachedMeta.sha256 === 'string') {
        const cachedSpecs = ctx.getJsImports(`${extKeyPrefix}${cachedMeta.sha256}`);
        if (cachedSpecs !== undefined) {
          for (const spec of cachedSpecs) {
            const resolved = resolveImportSpecifier(rel, spec, relFileSet, pkgMap, tsConfigs);
            if (resolved) addEdge(rel, resolved, isProd);
          }
          continue;
        }
      }
    }
    let raw;
    try {
      raw = ctx ? ctx.readText(abs) : fs.readFileSync(abs, 'utf8');
    } catch {
      continue;
    }
    if (isPoly) {
      const facts = extractLangSymbols(rel, raw);
      polyFacts.set(rel, facts);
      if (facts.namespace) {
        if (!polyIdx.byNamespace.has(facts.namespace)) polyIdx.byNamespace.set(facts.namespace, []);
        polyIdx.byNamespace.get(facts.namespace).push(rel);
      }
      for (const s of facts.symbols) {
        if (!s.receiver && s.name) {
          if (!polyIdx.byTypeName.has(s.name)) polyIdx.byTypeName.set(s.name, new Set());
          polyIdx.byTypeName.get(s.name).add(rel);
        }
      }
      continue;
    }
    let specifiers;
    if (isCss) {
      specifiers = extractCssImports(raw);
    } else {
      try {
        const fileSha = ctx?.useCache ? ctx.sha256BufferCached(abs, ctx.readBuffer(abs)) : null;
        const astKey = fileSha ? `${path.posix.extname(rel).toLowerCase()}:${fileSha}` : null;
        const cachedSpecs = astKey ? ctx.getJsImports(astKey) : undefined;
        if (cachedSpecs !== undefined) {
          specifiers = cachedSpecs;
        } else {
          specifiers = extractJsAstFacts(rel, raw).runtimeImports.map((imp) => imp.specifier);
          if (astKey) {
            ctx.setJsImports(astKey, specifiers);
            try { ctx.setCachedStatMeta(abs, ctx.lstatCached(abs), { sha256: fileSha }); } catch {}
          }
        }
      } catch {
        continue;
      }
    }
    for (const spec of specifiers) {
      const resolved = resolveImportSpecifier(rel, spec, relFileSet, pkgMap, tsConfigs);
      if (resolved) addEdge(rel, resolved, isProd);
    }
  }
  for (const [rel, facts] of polyFacts.entries()) {
    const isProd = !isTestOnlyPath(rel);
    const resolvedTargets = resolvePolyglotEdges(rel, facts, polyIdx, relFileSet);
    for (const target of resolvedTargets) addEdge(rel, target, isProd);
  }
  return { reverseDeps, forwardDeps, importedByProd };
}

/** Transitively resolve a `shared_primitive` file to owning capability IDs with `fanout_cap`. */
export function resolveSharedPrimitiveOwners(startRel, reverseDeps, directCapMap, fanoutCap = 5) {
  const visited = new Set([startRel]);
  const queue = [startRel];
  const reachedCaps = new Set();
  const consumers = new Set();
  while (queue.length > 0) {
    const cur = queue.shift();
    const direct = directCapMap.get(cur);
    if (direct && direct.size > 0) {
      for (const id of direct) reachedCaps.add(id);
      if (cur !== startRel) consumers.add(cur);
    }
    const importers = reverseDeps.get(cur);
    if (!importers) continue;
    for (const imp of importers) {
      if (isTestOnlyPath(imp)) continue;
      if (!visited.has(imp)) {
        visited.add(imp);
        queue.push(imp);
      }
    }
  }
  const allCaps = [...reachedCaps].sort(cmpCodeUnit);
  if (allCaps.length === 0) {
    return {
      status: 'orphan',
      capabilities: [],
      reached_capabilities: [],
      consumers: [...consumers].sort(cmpCodeUnit),
      fanout_capped: false,
    };
  }
  if (allCaps.length > fanoutCap) {
    return {
      status: 'design_system',
      capabilities: ['DESIGN_SYSTEM'],
      reached_capabilities: allCaps,
      consumers: [...consumers].sort(cmpCodeUnit),
      fanout_capped: true,
    };
  }
  return {
    status: 'resolved',
    capabilities: allCaps,
    reached_capabilities: allCaps,
    consumers: [...consumers].sort(cmpCodeUnit),
    fanout_capped: false,
  };
}

/**
 * Build the complete 5-kind ownership graph for `repoRoot`.
 * Never throws on user manifest issues — collects structured errors and fails closed.
 */
export function buildOwnershipGraph(repoRoot, config, { mode = 'dev', inventory = null, ctx = null } = {}) {
  const errors = [];
  const warnings = [];
  const inv = inventory ?? (ctx ? ctx.getInventory() : inventoryRepo(repoRoot));
  errors.push(...inv.readErrors);

  const ownCfg = config?.ownership ?? {};
  const fanoutCap = Number.isInteger(ownCfg.fanout_cap) ? ownCfg.fanout_cap : 5;
  const sharedRoots = (Array.isArray(ownCfg.shared_ui_roots) ? ownCfg.shared_ui_roots : []).map(normPosix);
  const surfaceRoots = resolveSurfaceRoots(config);
  const compilerOutputs = collectCompilerOutputPaths(config);

  const { capDirRel, caps, exists: capsExist } = loadCapabilities(repoRoot, config, errors);
  const { infraRel, entries: infraEntries } = loadInfraAllowlist(repoRoot, config, errors);
  const { routesRel, ids: routeIds } = loadRouteIds(repoRoot, config, errors);

  const relFiles = inv.files.map((abs) => path.relative(repoRoot, abs).split(path.sep).join('/')).sort(cmpCodeUnit);
  const relFileSet = new Set(relFiles);

  // Build direct file -> capability IDs, whole-file owners, symbol-anchored owners, & platform map.
  const directFileCaps = new Map();
  const directFileWholeCaps = new Map();
  const directFileSymbolCaps = new Map();
  const directFilePlatforms = new Map();
  for (const cap of caps.values()) {
    for (const [plat, flist] of Object.entries(cap.files)) {
      for (const f of flist) {
        if (!directFileCaps.has(f)) directFileCaps.set(f, new Set());
        directFileCaps.get(f).add(cap.id);
        if (!directFilePlatforms.has(f)) directFilePlatforms.set(f, new Set());
        directFilePlatforms.get(f).add(plat);
        const syms = cap.file_symbols?.[f];
        if (!syms || syms.length === 0 || syms.includes('*')) {
          if (!directFileWholeCaps.has(f)) directFileWholeCaps.set(f, new Set());
          directFileWholeCaps.get(f).add(cap.id);
        } else {
          if (!directFileSymbolCaps.has(f)) directFileSymbolCaps.set(f, new Map());
          const sMap = directFileSymbolCaps.get(f);
          for (const sym of syms) {
            if (!sMap.has(sym)) sMap.set(sym, new Set());
            sMap.get(sym).add(cap.id);
          }
        }
        if (!relFileSet.has(f)) {
          warnings.push(`INV_UI_OWNERSHIP_COMPLETE: capability "${cap.id}" references missing file "${f}" (${plat})`);
        }
      }
    }
  }

  // Build reverse import graph across surface + shared roots for transitive shared_primitive lookup.
  const graphFiles = relFiles.filter((rel) => surfaceRoots.some((r) => isUnderRoot(rel, r)));
  const { reverseDeps, importedByProd } = buildReverseImportGraph(repoRoot, graphFiles, {
    sharedRoots,
    directCapMap: directFileCaps,
    allRepoFiles: relFiles,
    ctx,
  });

  // Classify every tracked file under surface_roots (plus contracts/).
  const fileDisposition = new Map();
  const unmappedFiles = [];
  const orphanUiFiles = [];
  const sharedResolutions = {};
  const counts = {
    capability_mapped: 0,
    shared_primitive: 0,
    contract_owned: 0,
    generated_managed: 0,
    test_only: 0,
    explicit_infra: 0,
    platform_scaffolding: 0,
    unmapped: 0,
    orphan_ui_file: 0,
  };

  let scannedSurfaceFiles = 0;
  for (const rel of relFiles) {
    if (isUnderContractsDir(rel, config)) {
      fileDisposition.set(rel, { disposition: 'contract_owned', capabilities: [], platforms: [] });
      counts.contract_owned++;
      continue;
    }
    const inSurface = surfaceRoots.some((r) => isUnderRoot(rel, r));
    if (!inSurface) continue;
    scannedSurfaceFiles++;
    const inShared = sharedRoots.some((r) => isUnderRoot(rel, r));

    if (isGeneratedManagedPath(rel, config, compilerOutputs)) {
      fileDisposition.set(rel, { disposition: 'generated_managed', capabilities: [], platforms: [] });
      counts.generated_managed++;
      continue;
    }
    if (rel.toLowerCase().endsWith('.md') || isExternalLockfile(rel)) {
      fileDisposition.set(rel, { disposition: 'explicit_infra', capabilities: [], platforms: [], auto_reason: 'non_ui_doc_or_lockfile' });
      counts.explicit_infra++;
      continue;
    }
    if (isTestOnlyPath(rel) && !importedByProd.has(rel)) {
      fileDisposition.set(rel, { disposition: 'test_only', capabilities: [], platforms: [] });
      counts.test_only++;
      continue;
    }
    if (directFileCaps.has(rel)) {
      const capIds = [...directFileCaps.get(rel)].sort(cmpCodeUnit);
      const plats = [...(directFilePlatforms.get(rel) ?? [])].sort(cmpCodeUnit);
      const symMap = directFileSymbolCaps.get(rel);
      const entry = { disposition: 'capability_mapped', capabilities: capIds, platforms: plats };
      if (symMap && symMap.size > 0) {
        entry.symbol_capabilities = Object.fromEntries(
          [...symMap.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0])).map(([sym, set]) => [sym, [...set].sort(cmpCodeUnit)]),
        );
      }
      fileDisposition.set(rel, entry);
      counts.capability_mapped++;
      continue;
    }
    if (infraEntries.has(rel)) {
      fileDisposition.set(rel, { disposition: 'explicit_infra', capabilities: [], platforms: [], infra: infraEntries.get(rel) });
      counts.explicit_infra++;
      continue;
    }
    if (isPlatformScaffoldingPath(rel)) {
      fileDisposition.set(rel, { disposition: 'explicit_infra', capabilities: [], platforms: [], auto_reason: 'platform_scaffolding' });
      counts.explicit_infra++;
      counts.platform_scaffolding++;
      continue;
    }
    if (inShared) {
      const isGraphTracked = (isJsAstPath(rel) && !isDeclarationFile(rel) && !MINIFIED_SKIP_RE.test(rel)) || rel.toLowerCase().endsWith('.css');
      const isPolyTracked = POLYGLOT_GRAPH_EXT_RE.test(rel);
      if (isGraphTracked) {
        const res = resolveSharedPrimitiveOwners(rel, reverseDeps, directFileCaps, fanoutCap);
        sharedResolutions[rel] = res;
        fileDisposition.set(rel, {
          disposition: 'shared_primitive',
          capabilities: res.capabilities,
          reached_capabilities: res.reached_capabilities,
          fanout_capped: res.fanout_capped,
          orphan: res.status === 'orphan',
          platforms: [],
        });
        counts.shared_primitive++;
        if (res.status === 'orphan') {
          orphanUiFiles.push(rel);
          counts.orphan_ui_file++;
          const msg = `INV_UI_OWNERSHIP_COMPLETE: orphan_ui_file "${rel}" (0 reachable capabilities)`;
          if (mode === 'release' || config?.journal?.strict) errors.push(msg);
          else warnings.push(msg);
        }
      } else if (isPolyTracked) {
        const res = resolveSharedPrimitiveOwners(rel, reverseDeps, directFileCaps, fanoutCap);
        if (res.status === 'resolved' || res.status === 'design_system') {
          sharedResolutions[rel] = res;
          fileDisposition.set(rel, {
            disposition: 'shared_primitive',
            capabilities: res.capabilities,
            reached_capabilities: res.reached_capabilities,
            fanout_capped: res.fanout_capped,
            orphan: false,
            platforms: [],
          });
        } else {
          sharedResolutions[rel] = { ...res, status: 'design_system', capabilities: ['DESIGN_SYSTEM'], reason: 'polyglot_unresolved' };
          fileDisposition.set(rel, {
            disposition: 'shared_primitive',
            capabilities: ['DESIGN_SYSTEM'],
            reached_capabilities: [],
            fanout_capped: false,
            orphan: false,
            platforms: [],
          });
        }
        counts.shared_primitive++;
      } else {
        // Non-graph shared design system asset maps to DESIGN_SYSTEM.
        fileDisposition.set(rel, {
          disposition: 'shared_primitive',
          capabilities: ['DESIGN_SYSTEM'],
          reached_capabilities: [],
          fanout_capped: false,
          orphan: false,
          platforms: [],
        });
        counts.shared_primitive++;
      }
      continue;
    }
    fileDisposition.set(rel, { disposition: 'unmapped', capabilities: [], platforms: [] });
    unmappedFiles.push(rel);
    counts.unmapped++;
    errors.push(`ERR_UNMAPPED_SURFACE_FILE: unmapped surface file "${rel}" — assign to ${capDirRel}/<ID>.json, shared_ui_roots, or ${infraRel}`);
  }

  // Fail closed on vacuous ownership scans (e.g., non-root `.spina/` config pointing at missing `apps/Apple`).
  if (surfaceRoots.length > 0 && scannedSurfaceFiles === 0) {
    errors.push(
      `ERR_EMPTY_SURFACE_ROOT: surface_roots [${surfaceRoots.join(', ')}] resolved to 0 files under "${repoRoot}" `
      + '(check repo root, [paths], or non-root .spina/ layout)',
    );
  }

  // Check token, i18n, and route ownership closure.
  const cDir = contractsDirRel(config);
  const allCapsList = [...caps.values()];
  const tokenKeys = loadCanonicalTokenKeys(repoRoot, inv.files, errors, cDir);
  const unmappedTokens = [];
  if (allCapsList.length > 0 || ownCfg.enabled) {
    for (const tk of tokenKeys) {
      const owned = allCapsList.some((c) => c.token_groups.some((g) => tokenOwnedByGroup(tk, g)));
      if (!owned) {
        unmappedTokens.push(tk);
      }
    }
    if (unmappedTokens.length > 0 && ownCfg.enabled) {
      errors.push(`ERR_UNMAPPED_TOKEN: ${unmappedTokens.length} unowned token(s) (first: ${unmappedTokens.slice(0, 5).join(', ')})`);
    }
  }

  const i18nKeys = loadCanonicalI18nKeys(repoRoot, inv.files, errors, cDir);
  const unmappedI18n = [];
  if (allCapsList.length > 0 || ownCfg.enabled) {
    for (const ik of i18nKeys) {
      const owned = allCapsList.some((c) => c.i18n_prefixes.some((p) => ik === p || ik.startsWith(p)));
      if (!owned) unmappedI18n.push(ik);
    }
    if (unmappedI18n.length > 0 && ownCfg.enabled) {
      errors.push(`ERR_UNMAPPED_I18N_KEY: ${unmappedI18n.length} unowned i18n key(s) (first: ${unmappedI18n.slice(0, 5).join(', ')})`);
    }
  }

  const unmappedRoutes = [];
  if (allCapsList.length > 0 || ownCfg.enabled) {
    for (const rk of routeIds) {
      const owned = allCapsList.some((c) => c.routes.includes(rk));
      if (!owned) unmappedRoutes.push(rk);
    }
    if (unmappedRoutes.length > 0 && ownCfg.enabled) {
      errors.push(`ERR_UNMAPPED_ROUTE: ${unmappedRoutes.length} unowned route(s) (first: ${unmappedRoutes.slice(0, 5).join(', ')})`);
    }
  }

  if (ownCfg.enabled && !capsExist) {
    errors.push(`INV_UI_OWNERSHIP_COMPLETE: ownership.enabled = true requires ${capDirRel}/ directory`);
  }

  return {
    ok: errors.length === 0,
    capabilities_dir: capDirRel,
    routes_file: routesRel,
    infra_file: infraRel,
    surface_roots: surfaceRoots,
    shared_ui_roots: sharedRoots,
    fanout_cap: fanoutCap,
    capabilities: caps,
    direct_file_caps: directFileCaps,
    direct_file_whole_caps: directFileWholeCaps,
    direct_file_symbol_caps: directFileSymbolCaps,
    file_dispositions: fileDisposition,
    shared_resolutions: sharedResolutions,
    reverse_deps: reverseDeps,
    counts: {
      ...counts,
      capabilities: caps.size,
      tokens: tokenKeys.length,
      i18n_keys: i18nKeys.length,
      routes: routeIds.length,
    },
    unmapped_files: unmappedFiles,
    orphan_ui_files: orphanUiFiles,
    unmapped_tokens: unmappedTokens,
    unmapped_i18n_keys: unmappedI18n,
    unmapped_routes: unmappedRoutes,
    warnings,
    errors,
  };
}

/** Public invariant check `INV_UI_OWNERSHIP_COMPLETE` (opt-in via `[ownership].enabled`). */
export function checkOwnership(repoRoot, config, { mode = 'dev', inventory = null, ctx = null } = {}) {
  if (!config?.ownership?.enabled) {
    return {
      invariant: 'INV_UI_OWNERSHIP_COMPLETE',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: '[ownership] not enabled in spina.toml',
      counts: null,
      unmapped_files: [],
      orphan_ui_files: [],
      warnings: [],
      errors: [],
    };
  }
  const graph = buildOwnershipGraph(repoRoot, config, { mode, inventory, ctx });
  return {
    invariant: 'INV_UI_OWNERSHIP_COMPLETE',
    ok: graph.ok,
    verdict: graph.ok ? 'PASS' : 'FAIL',
    surface_roots: graph.surface_roots,
    shared_ui_roots: graph.shared_ui_roots,
    fanout_cap: graph.fanout_cap,
    counts: graph.counts,
    unmapped_files: graph.unmapped_files,
    orphan_ui_files: graph.orphan_ui_files,
    unmapped_tokens: graph.unmapped_tokens,
    unmapped_i18n_keys: graph.unmapped_i18n_keys,
    unmapped_routes: graph.unmapped_routes,
    warnings: graph.warnings,
    errors: graph.errors,
  };
}

/** Serialize ownership graph cleanly for `spina ownership --json`. */
export function serializeOwnershipSummary(graph) {
  return {
    ok: graph.ok,
    capabilities_dir: graph.capabilities_dir,
    routes_file: graph.routes_file,
    infra_file: graph.infra_file,
    surface_roots: graph.surface_roots,
    shared_ui_roots: graph.shared_ui_roots,
    fanout_cap: graph.fanout_cap,
    counts: graph.counts,
    unmapped_files: graph.unmapped_files,
    orphan_ui_files: graph.orphan_ui_files,
    unmapped_tokens: graph.unmapped_tokens,
    unmapped_i18n_keys: graph.unmapped_i18n_keys,
    unmapped_routes: graph.unmapped_routes,
    shared_resolutions: graph.shared_resolutions,
    warnings: graph.warnings,
    errors: graph.errors,
  };
}

/** Determine modality for a platform from config or built-in defaults. */
export function getPlatformModality(platform, config) {
  return config?.modality?.[platform] ?? DEFAULT_PLATFORM_MODALITY[platform] ?? null;
}
