/**
 * Workspace package, tsconfig alias, CSS `@import`, and polyglot reverse-import graph helpers.
 */

import fs from 'node:fs';
import path from 'node:path';
import { assertNoSymlinkEscape } from '../kernel/hash.mjs';
import { extractJsAstFacts, isDeclarationFile, isJsAstPath, loadTs } from '../kernel/js-ast.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe } from '../kernel/utils.mjs';
import { extractLangImports, extractLangSymbols, symbolLangForPath } from './lang-symbols.mjs';
import { JS_INDEX_FILES, JS_RESOLVE_EXTS, MINIFIED_SKIP_RE, POLYGLOT_GRAPH_EXT_RE, isTestOnlyPath, normPosix } from './ownership.mjs';

export function buildWorkspacePackageMap(repoRoot, relFileSet) {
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
export function buildTsconfigAliasList(repoRoot, relFileSet, ctx = null) {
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

export function resolveImportSpecifier(fromRel, spec, relFileSet, pkgMap, tsConfigs = []) {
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
export function extractCssImports(raw) {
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
 * (zero-dep `src/invariants/lang-symbols.mjs` module/namespace/package/symbol resolution).
 */
export function buildPolyglotIndex(repoRoot, allFileSet, ctx = null) {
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

export function resolvePolyglotEdges(rel, facts, polyIdx, relFileSet) {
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
