/**
 * 4-Stage Deterministic UI/UX Change Classifier (RFC §4.2).
 *
 * Stage 1: Ownership Graph Lookup (fail closed on ERR_UNMAPPED_SURFACE_FILE)
 * Stage 2: Deterministic Non-UI Path Classification (auto-exempt test/gen/docs/journal/lockfile)
 * Stage 3: Language-Aware State-Machine Normalization (TS 5.9.3 AST, CSS/XML/PO/JSON, lexer.mjs)
 *          — ZERO regex semantic AST parsing!
 * Stage 4: Taxonomy & Fail-Closed Obligation Emission (behavior_unproven => tracked UI change)
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_PLATFORMS,
  DEFAULT_PATHS,
  TUI_EXEMPT_TOKEN_GROUPS,
  contractsDirRel,
  isUnderContractsDir,
  resolvePaths,
} from '../kernel/constants.mjs';
import { gitCatFileBatch, resolveCommit } from '../kernel/git.mjs';
import { cmpCodeUnit } from '../kernel/hash.mjs';
import { loadTs } from '../kernel/js-ast.mjs';
import { diffLangSymbols, symbolLangForPath } from './lang-symbols.mjs';
import { langForPath, stripComments } from '../kernel/lexer.mjs';
import { cleanGitEnv } from '../kernel/lifecycle.mjs';
import {
  buildOwnershipGraph,
  getPlatformModality,
  isExternalLockfile,
  isGeneratedManagedPath,
  isTestOnlyPath,
  parseFileSymbolRef,
  tokenOwnedByGroup,
} from './ownership.mjs';
import { isPixelOnlyTuiExempt } from './ui-bookkeeping.mjs';
import { isPlainObject } from '../kernel/utils.mjs';

const JS_TS_EXT_RE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
const ETS_EXT_RE = /\.ets$/i;
const CSS_EXT_RE = /\.css$/i;
const XML_EXT_RE = /\.(?:xml|xaml|resw|axaml)$/i;
const PO_EXT_RE = /\.po$/i;
const JSON_EXT_RE = /\.(?:json|xcstrings)$/i;
const CODE_NORM_EXT_RE = /\.(?:swift|kt|kts|ets|cs|rs|go|c|cc|cpp|h|hpp|m|mm|java)$/i;
const TUI_EXEMPT_SET = new Set(TUI_EXEMPT_TOKEN_GROUPS);

function normPosix(rel) {
  return path.posix.normalize(String(rel).replace(/\\/g, '/')).replace(/\/+$/, '');
}

/** Batch-read regular-file blobs from `ref` via 1 `git ls-tree` + 1 `git cat-file --batch` (fail-closed on errors). */
function batchReadGitBlobs(repoRoot, ref, relPaths, env) {
  const result = new Map();
  const unique = [...new Set(relPaths.filter(Boolean))];
  if (unique.length === 0) return { ok: true, blobs: result, error: null };
  const specsToRead = [];
  const specToRel = new Map();
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'ls-tree', '-z', ref, '--', ...unique], {
      env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
    for (const rec of out.split('\0')) {
      if (!rec) continue;
      const tabIdx = rec.indexOf('\t');
      if (tabIdx === -1) continue;
      const [mode, type] = rec.slice(0, tabIdx).split(/\s+/);
      const rel = normPosix(rec.slice(tabIdx + 1));
      if (type !== 'blob' || (mode !== '100644' && mode !== '100755')) {
        result.set(rel, { exists: true, text: null, nonRegular: true });
        continue;
      }
      const spec = `${ref}:./${rel}`;
      specsToRead.push(spec);
      specToRel.set(spec, rel);
    }
    if (specsToRead.length > 0) {
      const batch = gitCatFileBatch(repoRoot, specsToRead, { env });
      for (const [spec, entry] of batch.entries()) {
        const rel = specToRel.get(spec);
        if (!rel) continue;
        if (!entry || !entry.exists || entry.type !== 'blob') {
          return { ok: false, blobs: result, error: `git blob missing or unreadable for "${spec}"` };
        }
        result.set(rel, { exists: true, text: entry.text });
      }
      if (batch.size !== specsToRead.length) {
        return { ok: false, blobs: result, error: `git cat-file --batch returned ${batch.size}/${specsToRead.length} objects at ${String(ref).slice(0, 12)}` };
      }
    }
    return { ok: true, blobs: result, error: null };
  } catch (err) {
    return { ok: false, blobs: result, error: `git blob batch read failed at ${String(ref).slice(0, 12)}: ${err.message}` };
  }
}

function readWorkingTreeFile(repoRoot, rel, ctx = null) {
  const abs = path.join(repoRoot, rel);
  try {
    const st = fs.lstatSync(abs);
    if (!st.isFile()) return { exists: false, text: null };
    return { exists: true, text: ctx ? ctx.readText(abs) : fs.readFileSync(abs, 'utf8') };
  } catch {
    return { exists: false, text: null };
  }
}

/** Collect diff entries `{ status, path }` via `git diff --no-renames --name-status -z`. */
function collectGitDiffEntries(repoRoot, baseSha, headSha, includeWorkingTree, env) {
  const raw = execFileSync(
    'git',
    ['-C', repoRoot, '-c', 'diff.relative=false', 'diff', '--no-relative', '--no-renames', '--name-status', '-z', baseSha, headSha, '--', '.'],
    { env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  let gitPrefix = '';
  try {
    gitPrefix = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--show-prefix'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).replace(/\r?\n$/, '');
  } catch {}
  const strip = (p) => {
    if (!gitPrefix) return p;
    return p.startsWith(gitPrefix) ? p.slice(gitPrefix.length) : null;
  };
  const map = new Map();
  const parts = raw.split('\0');
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const st = parts[i];
    const rel = strip(parts[i + 1]);
    if (!st || !rel) continue;
    map.set(normPosix(rel), st[0]);
  }
  if (includeWorkingTree) {
    const stRaw = execFileSync(
      'git',
      ['-C', repoRoot, 'status', '--porcelain=v1', '-z', '--untracked-files=all', '--', '.'],
      { env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] },
    );
    const sp = stRaw.split('\0');
    for (let i = 0; i < sp.length; i++) {
      const ent = sp[i];
      if (!ent || ent.length < 4) continue;
      const code = ent.slice(0, 2);
      const x = code[0];
      const y = code[1];
      const newRel = strip(ent.slice(3));
      if (x === 'R' || x === 'C' || y === 'R' || y === 'C') {
        const oldRel = i + 1 < sp.length ? strip(sp[++i]) : null;
        if (oldRel && (x === 'R' || y === 'R')) {
          const oldNorm = normPosix(oldRel);
          if (map.get(oldNorm) === 'A') map.delete(oldNorm);
          else map.set(oldNorm, 'D');
        }
        if (newRel) map.set(normPosix(newRel), 'A');
        continue;
      }
      if (!newRel) continue;
      const nr = normPosix(newRel);
      const existsNow = fs.existsSync(path.join(repoRoot, nr));
      if (x === 'D' || y === 'D' || !existsNow) {
        if (x === 'A' && y === 'D' && !map.has(nr)) {
          // Staged addition deleted from disk before commit: absent in both base and working tree.
          continue;
        }
        if (map.get(nr) === 'A') map.delete(nr);
        else map.set(nr, 'D');
      } else if (code === '??' || x === 'A' || y === 'A') {
        map.set(nr, 'A');
      } else if (!map.has(nr)) {
        map.set(nr, 'M');
      }
    }
  }
  return [...map.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0])).map(([p, status]) => ({ path: p, status }));
}

// ---------------------------------------------------------------------------
// Stage 3 Language-Aware State-Machine Normalizers (zero regex AST parsing)
// ---------------------------------------------------------------------------

/** Canonical sorted-key JSON serializer. */
import { canonicalJsonString, collapseWhitespacePreservingStrings, normalizeCss, normalizeJsTs, normalizePo, normalizeSourceForDiff, normalizeXml } from './classify-normalize.mjs';
export { canonicalJsonString, collapseWhitespacePreservingStrings, normalizeCss, normalizeJsTs, normalizePo, normalizeSourceForDiff, normalizeXml };

function flattenLeafKeysForDiff(obj, prefix, target) {
  if (isPlainObject(obj)) {
    const keys = Object.keys(obj).sort(cmpCodeUnit);
    if (keys.length === 0) { if (prefix) target.push(prefix); return; }
    for (const k of keys) {
      const next = prefix ? `${prefix}.${k}` : k;
      flattenLeafKeysForDiff(obj[k], next, target);
    }
    return;
  }
  if (prefix) target.push(prefix);
}

function diffJsonLeafPaths(a, b, prefix = '', out = { added: [], deleted: [], changed: [] }) {
  if (a === b) return out;
  if (isPlainObject(a) && isPlainObject(b)) {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const k of [...keys].sort(cmpCodeUnit)) {
      const next = prefix ? `${prefix}.${k}` : k;
      if (!Object.hasOwn(a, k)) flattenLeafKeysForDiff(b[k], next, out.added);
      else if (!Object.hasOwn(b, k)) flattenLeafKeysForDiff(a[k], next, out.deleted);
      else diffJsonLeafPaths(a[k], b[k], next, out);
    }
    return out;
  }
  if (canonicalJsonString(a) !== canonicalJsonString(b)) {
    out.changed.push(prefix || '$');
  }
  return out;
}

function extractRouteIdSet(doc) {
  const ids = new Set();
  const list = Array.isArray(doc) ? doc : (isPlainObject(doc) && Array.isArray(doc.routes) ? doc.routes : null);
  if (list) {
    for (const r of list) {
      if (typeof r === 'string' && r.trim()) ids.add(r.trim());
      else if (isPlainObject(r) && typeof r.id === 'string' && r.id.trim()) ids.add(r.id.trim());
      else if (isPlainObject(r) && typeof r.name === 'string' && r.name.trim()) ids.add(r.name.trim());
    }
    return ids;
  }
  if (isPlainObject(doc)) {
    for (const k of Object.keys(doc)) {
      if (!k.startsWith('$') && k !== 'schema' && k !== 'schema_version' && k !== 'version') ids.add(k);
    }
  }
  return ids;
}

function extractTokenGroupFromKey(keyPath) {
  const first = String(keyPath).split('.')[0] ?? '';
  return first.toLowerCase();
}

function platformForPath(rel, config) {
  const p = resolvePaths(config);
  const hits = new Set();
  if (rel.startsWith(`${p.apple}/`)) {
    const segs = rel.slice(p.apple.length + 1).split('/').slice(0, -1).map((s) => s.toLowerCase());
    if (segs.includes('ios') && !segs.includes('macos')) hits.add('ios');
    else if (segs.includes('macos') && !segs.includes('ios')) hits.add('macos');
    else {
      for (const pl of ['macos', 'ios']) if (config.platforms.includes(pl)) hits.add(pl);
    }
    return [...hits];
  }
  for (const pl of ['android', 'harmony', 'windows', 'linux', 'web', 'tui']) {
    if (rel.startsWith(`${p[pl]}/`)) {
      hits.add(pl);
      return [...hits];
    }
  }
  if (p.apple === DEFAULT_PATHS.apple) {
    if (rel.startsWith('macos/')) return ['macos'];
    if (rel.startsWith('ios/')) return ['ios'];
  }
  return [...hits];
}

function inferTaxonomyForFile(rel, jsonDiff) {
  const tax = new Set();
  if (/^contracts\/tokens/.test(rel) || CSS_EXT_RE.test(rel) || /theme|token|color|style/i.test(path.posix.basename(rel))) {
    tax.add('visual_tokens');
  }
  if (/^contracts\/i18n\//.test(rel) || PO_EXT_RE.test(rel) || /(?:strings\.xml|Resources\.resw|Localizable\.xcstrings)$/i.test(rel)) {
    tax.add('copy_a11y_input');
  }
  if (/^contracts\/routes\.json$/.test(rel) || /^contracts\/adaptive/.test(rel) || /^contracts\/ui-spec\//.test(rel)) {
    tax.add('structure_layout');
  }
  if (tax.size === 0) {
    if (XML_EXT_RE.test(rel)) tax.add('structure_layout');
    else if (JS_TS_EXT_RE.test(rel) || CODE_NORM_EXT_RE.test(rel)) tax.add('flow_interaction');
    else tax.add('structure_layout');
  }
  if (jsonDiff && /^contracts\/tokens/.test(rel)) tax.add('visual_tokens');
  return [...tax].sort(cmpCodeUnit);
}

/** Read capability manifest file mappings directly from `baseSha` so deleted files keep original owners even if manifest entry was removed in the same diff. */
function loadBaseDirectFileCaps(repoRoot, baseSha, capDirRel, env) {
  const map = new Map();
  let out;
  try {
    out = execFileSync('git', ['-C', repoRoot, 'ls-tree', '-r', '-z', '--name-only', baseSha, '--', capDirRel], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    return { ok: false, map, error: `git ls-tree failed for ${capDirRel} at ${String(baseSha).slice(0, 12)}: ${err.message}` };
  }
  const capPaths = out.split('\0').filter((s) => s.endsWith('.json'));
  const blobRes = batchReadGitBlobs(repoRoot, baseSha, capPaths, env);
  if (!blobRes.ok) return { ok: false, map, error: blobRes.error };
  for (const rel of capPaths) {
    const blob = blobRes.blobs.get(normPosix(rel));
    if (!blob?.exists || !blob.text) continue;
    try {
      const doc = JSON.parse(blob.text);
      if (!isPlainObject(doc) || typeof doc.id !== 'string' || !isPlainObject(doc.files)) continue;
      for (const flist of Object.values(doc.files)) {
        if (!Array.isArray(flist)) continue;
        for (const f of flist) {
          const parsed = parseFileSymbolRef(f);
          if (!parsed) continue;
          if (!map.has(parsed.file)) map.set(parsed.file, new Set());
          map.get(parsed.file).add(doc.id);
        }
      }
    } catch (err) {
      return { ok: false, map, error: `Invalid base capability manifest ${rel}: ${err.message}` };
    }
  }
  return { ok: true, map, error: null };
}

/**
 * Narrow capability attribution to exact `file#Symbol` owners when a modified
 * source file isolates changes to symbol-anchored declarations. Always fails
 * closed to all file owners on top-level/import edits, parse fallback,
 * additions/deletions, or unmatched symbol changes.
 */
function resolveSymbolAttribution(rel, status, disp, beforeText, afterText, graph) {
  const fileCapIds = disp?.capabilities?.length ? disp.capabilities : [];
  if (!symbolLangForPath(rel)) {
    return { capIds: fileCapIds, changedSymbols: [], symbolAnchors: [], anchorsByCap: null, mode: null };
  }
  const symDiff = diffLangSymbols(rel, beforeText, afterText);
  const touched = symDiff.touched ?? [];
  const anchors = symDiff.anchors ?? [];
  const symMap = graph.direct_file_symbol_caps?.get(rel);
  if (!symMap || symMap.size === 0 || fileCapIds.length === 0) {
    return { capIds: fileCapIds, changedSymbols: touched, symbolAnchors: anchors, anchorsByCap: null, mode: null };
  }
  if (status === 'A' || status === 'D' || !symDiff.supported || symDiff.fallback || symDiff.topLevelChanged || touched.length === 0) {
    return { capIds: fileCapIds, changedSymbols: touched, symbolAnchors: anchors, anchorsByCap: null, mode: 'fallback_file_level' };
  }
  const wholeCaps = graph.direct_file_whole_caps?.get(rel) ?? new Set();
  const matchedCaps = new Set(wholeCaps);
  const anchorsByCap = new Map();
  const addCapAnchor = (cid, sym) => {
    let set = anchorsByCap.get(cid);
    if (!set) { set = new Set(); anchorsByCap.set(cid, set); }
    set.add(`${rel}#${sym}`);
  };
  for (const cid of wholeCaps) {
    for (const sym of touched) addCapAnchor(cid, sym);
  }
  for (const sym of touched) {
    let matchedThis = wholeCaps.size > 0;
    for (const [anchor, ownerSet] of symMap.entries()) {
      // Exact match, child of anchored container, or parent container state change affecting anchored child.
      if (sym === anchor || sym.startsWith(`${anchor}.`) || anchor.startsWith(`${sym}.`)) {
        for (const cid of ownerSet) {
          matchedCaps.add(cid);
          addCapAnchor(cid, sym);
        }
        matchedThis = true;
      }
    }
    if (!matchedThis) {
      return { capIds: fileCapIds, changedSymbols: touched, symbolAnchors: anchors, anchorsByCap: null, mode: 'fallback_unmatched_symbol' };
    }
  }
  if (matchedCaps.size === 0) {
    return { capIds: fileCapIds, changedSymbols: touched, symbolAnchors: anchors, anchorsByCap: null, mode: 'fallback_file_level' };
  }
  return {
    capIds: [...matchedCaps].sort(cmpCodeUnit),
    changedSymbols: touched,
    symbolAnchors: anchors,
    anchorsByCap,
    mode: 'exact_symbol',
  };
}

/**
 * Execute the full 4-stage `spina classify` pipeline over `base..head` (+ optional working tree).
 */
export function runClassify(repoRoot, config, { base, head = 'HEAD', includeWorkingTree = false, ownershipGraph = null, inventory = null, ctx = null } = {}) {
  const env = cleanGitEnv();
  const baseRes = resolveCommit(repoRoot, base, '--base', env);
  if (!baseRes.ok) return { ok: false, errors: [baseRes.error], files: [], obligations: [], diff_facts: null };
  const headRes = resolveCommit(repoRoot, head, '--head', env);
  if (!headRes.ok) return { ok: false, errors: [headRes.error], files: [], obligations: [], diff_facts: null };

  const graph = ownershipGraph ?? buildOwnershipGraph(repoRoot, config, { mode: 'dev', inventory, ctx });
  const cDir = contractsDirRel(config);
  const escapedCDir = cDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const tokensRelRe = new RegExp(`^${escapedCDir}/tokens`);
  const journalDir = normPosix(config?.journal?.dir ?? '.spina/journal');
  const journalCacheDir = normPosix(config?.journal?.cache_dir ?? '.spina/cache');
  const routesRel = normPosix(config?.ownership?.routes_file ?? `${cDir}/routes.json`);
  const capDirRel = normPosix(config?.ownership?.capabilities_dir ?? `${cDir}/capabilities`);

  let entries;
  try {
    entries = collectGitDiffEntries(repoRoot, baseRes.sha, headRes.sha, includeWorkingTree, env);
  } catch (err) {
    return { ok: false, errors: [`git diff failed: ${err.message}`], files: [], obligations: [], diff_facts: null };
  }
  const baseCapRes = entries.some((e) => e.status === 'D')
    ? loadBaseDirectFileCaps(repoRoot, baseRes.sha, capDirRel, env)
    : { ok: true, map: new Map(), error: null };
  if (!baseCapRes.ok) {
    return { ok: false, errors: [baseCapRes.error], files: [], obligations: [], diff_facts: null };
  }
  const baseDirectCaps = baseCapRes.map;
  // Filter to Stage-3 candidates before batching so huge exempt assets never blow the batch buffer.
  const isStage3Candidate = (rel, status) => {
    if (rel === journalDir || rel.startsWith(`${journalDir}/`) || rel === journalCacheDir || rel.startsWith(`${journalCacheDir}/`)) return false;
    if (rel.toLowerCase().endsWith('.md')) return false;
    if (isExternalLockfile(rel) || isGeneratedManagedPath(rel, config)) return false;
    const rawDisp = graph.file_dispositions.get(rel);
    if (isTestOnlyPath(rel) && (!rawDisp || rawDisp.disposition === 'test_only')) return false;
    if (rawDisp?.disposition === 'explicit_infra') return false;
    const inSurface = graph.surface_roots.some((r) => rel === r || rel.startsWith(`${r}/`));
    if (status !== 'D' && inSurface && (!rawDisp || rawDisp.disposition === 'unmapped')) return false;
    return inSurface || isUnderContractsDir(rel, config);
  };
  const stage3Entries = entries.filter((e) => isStage3Candidate(e.path, e.status));
  const baseBatchRes = batchReadGitBlobs(repoRoot, baseRes.sha, stage3Entries.filter((e) => e.status !== 'A').map((e) => e.path), env);
  if (!baseBatchRes.ok) {
    return { ok: false, errors: [baseBatchRes.error], files: [], obligations: [], diff_facts: null };
  }
  const headBatchRes = includeWorkingTree
    ? { ok: true, blobs: new Map(), error: null }
    : batchReadGitBlobs(repoRoot, headRes.sha, stage3Entries.filter((e) => e.status !== 'D').map((e) => e.path), env);
  if (!headBatchRes.ok) {
    return { ok: false, errors: [headBatchRes.error], files: [], obligations: [], diff_facts: null };
  }
  const baseBlobCache = baseBatchRes.blobs;
  const headBlobCache = headBatchRes.blobs;

  const errors = [];
  for (const ge of graph.errors ?? []) {
    if (!ge.startsWith('ERR_UNMAPPED_SURFACE_FILE:')) errors.push(ge);
  }
  const fileResults = [];
  const changedPlatforms = new Set();
  const touchedCaps = new Map(); // capId -> { taxonomy: Set, platforms: Set, files: Set, changedTokenGroups: Set, behaviorUnproven: boolean }
  const diffFacts = {
    added_files: 0,
    deleted_files: 0,
    added_routes: 0,
    deleted_routes: 0,
    added_i18n_keys: 0,
    deleted_i18n_keys: 0,
    added_exports: 0,
    deleted_exports: 0,
    deleted_capabilities: 0,
    changed_files: [],
    changed_token_groups: [],
  };
  const changedTokenGroupsSet = new Set();

  const recordCapTouch = (capId, taxList, plats, fileRel, behaviorUnproven, tokenGroups = [], symbolAnchors = []) => {
    if (!touchedCaps.has(capId)) {
      touchedCaps.set(capId, {
        taxonomy: new Set(),
        origin_platforms: new Set(),
        files: new Set(),
        symbol_anchors: new Set(),
        changed_token_groups: new Set(),
        behavior_unproven: false,
      });
    }
    const rec = touchedCaps.get(capId);
    for (const t of taxList) rec.taxonomy.add(t);
    for (const pl of plats) rec.origin_platforms.add(pl);
    rec.files.add(fileRel);
    for (const a of symbolAnchors) rec.symbol_anchors.add(a);
    for (const g of tokenGroups) rec.changed_token_groups.add(g);
    if (behaviorUnproven) rec.behavior_unproven = true;
  };

  for (const { path: rel, status } of entries) {
    // Stage 2 fast-path for journal/cache/docs/lockfiles/managed/test files (never fail unmapped on these!).
    if (rel === journalDir || rel.startsWith(`${journalDir}/`) || rel === journalCacheDir || rel.startsWith(`${journalCacheDir}/`)) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'journal_event', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }
    if (rel.toLowerCase().endsWith('.md')) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'docs_md', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }
    if (isExternalLockfile(rel)) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'external_lockfile', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }
    if (isGeneratedManagedPath(rel, config)) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'generated_managed', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }

    // Stage 1: Ownership Graph lookup (fall back to current OR base manifest direct_file_caps for deleted files!).
    const rawDisp = graph.file_dispositions.get(rel);
    const fallbackCapSet = status === 'D'
      ? (graph.direct_file_caps?.get(rel) ?? baseDirectCaps.get(rel) ?? null)
      : null;
    const deletedCaps = fallbackCapSet ? [...fallbackCapSet].sort(cmpCodeUnit) : null;
    const disp = rawDisp ?? (deletedCaps ? { disposition: 'capability_mapped', capabilities: deletedCaps, platforms: platformForPath(rel, config) } : undefined);
    const inSurface = graph.surface_roots.some((r) => rel === r || rel.startsWith(`${r}/`));
    if (isTestOnlyPath(rel) && (!disp || disp.disposition === 'test_only')) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'test_only', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }
    if (status !== 'D' && inSurface && (!disp || disp.disposition === 'unmapped')) {
      errors.push(`ERR_UNMAPPED_SURFACE_FILE: changed surface file "${rel}" has no declared owner`);
      fileResults.push({ path: rel, status, stage: 'stage1_ownership', reason: 'unmapped_surface_file', classification: 'UNMAPPED', capabilities: [] });
      continue;
    }
    if (disp && disp.disposition === 'explicit_infra') {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: disp.auto_reason ?? 'explicit_infra', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }
    if (!inSurface && !isUnderContractsDir(rel, config)) {
      fileResults.push({ path: rel, status, stage: 'stage2_auto_exempt', reason: 'outside_surface_roots', classification: 'AUTO_EXEMPT', capabilities: [] });
      continue;
    }

    // Stage 3: Language-aware state-machine normalization.
    const beforeBlob = status === 'A' ? { exists: false, text: null } : (baseBlobCache.get(rel) ?? { exists: false, text: null });
    const afterBlob = status === 'D'
      ? { exists: false, text: null }
      : includeWorkingTree
        ? readWorkingTreeFile(repoRoot, rel, ctx)
        : (headBlobCache.get(rel) ?? { exists: false, text: null });

    const beforeNorm = normalizeSourceForDiff(rel, beforeBlob.text);
    const afterNorm = normalizeSourceForDiff(rel, afterBlob.text);

    if (status !== 'A' && status !== 'D' && beforeNorm.normalized === afterNorm.normalized) {
      fileResults.push({
        path: rel,
        status,
        stage: 'stage3_normalized',
        normalizer: afterNorm.tier,
        classification: 'NOISE_FORMATTING_OR_COMMENTS',
        capabilities: disp?.capabilities ?? [],
      });
      continue;
    }

    // Track structural diff facts for INV_NO_FAKE_WAIVER.
    if (status === 'A') diffFacts.added_files++;
    if (status === 'D') diffFacts.deleted_files++;
    diffFacts.changed_files.push(rel);
    if (rel.startsWith(`${capDirRel}/`) && status === 'D') diffFacts.deleted_capabilities++;

    if (JS_TS_EXT_RE.test(rel)) {
      for (const ex of afterNorm.runtimeExports) {
        if (!beforeNorm.runtimeExports.has(ex)) diffFacts.added_exports++;
      }
      for (const ex of beforeNorm.runtimeExports) {
        if (!afterNorm.runtimeExports.has(ex)) diffFacts.deleted_exports++;
      }
    }

    let jsonDiff = null;
    const tokenGroups = [];
    if (JSON_EXT_RE.test(rel) && (beforeNorm.jsonObj !== null || afterNorm.jsonObj !== null)) {
      jsonDiff = diffJsonLeafPaths(beforeNorm.jsonObj ?? {}, afterNorm.jsonObj ?? {});
      if (rel === routesRel || /^contracts\/(?:faber\.)?routes[^/]*\.json$/.test(rel)) {
        const beforeRoutes = extractRouteIdSet(beforeNorm.jsonObj ?? {});
        const afterRoutes = extractRouteIdSet(afterNorm.jsonObj ?? {});
        for (const id of afterRoutes) if (!beforeRoutes.has(id)) diffFacts.added_routes++;
        for (const id of beforeRoutes) if (!afterRoutes.has(id)) diffFacts.deleted_routes++;
      }
      if (rel.startsWith(`${cDir}/i18n/`)) {
        diffFacts.added_i18n_keys += jsonDiff.added.length;
        diffFacts.deleted_i18n_keys += jsonDiff.deleted.length;
      }
      if (tokensRelRe.test(rel)) {
        for (const pth of [...jsonDiff.added, ...jsonDiff.deleted, ...jsonDiff.changed]) {
          const g = extractTokenGroupFromKey(pth);
          if (g && !g.startsWith('$')) {
            tokenGroups.push(g);
            changedTokenGroupsSet.add(g);
          }
        }
      }
    }

    // Stage 4: Taxonomy, `file#Symbol` causal diff attribution & fail-closed obligation emission.
    const plats = disp?.platforms?.length ? disp.platforms : platformForPath(rel, config);
    const taxonomy = inferTaxonomyForFile(rel, jsonDiff);
    const behaviorUnproven = !JSON_EXT_RE.test(rel) && !CSS_EXT_RE.test(rel) && !PO_EXT_RE.test(rel);
    const symAttr = resolveSymbolAttribution(rel, status, disp, beforeBlob.text, afterBlob.text, graph);
    let capIds = symAttr.capIds;

    // Shared contracts (tokens/i18n/routes) map to capabilities claiming them (or DESIGN_SYSTEM).
    if (capIds.length === 0 && isUnderContractsDir(rel, config)) {
      if (rel === routesRel) {
        capIds = [...graph.capabilities.values()].filter((c) => c.routes.length > 0).map((c) => c.id);
      } else if (rel.startsWith(`${cDir}/i18n/`)) {
        const changedKeys = jsonDiff ? [...jsonDiff.added, ...jsonDiff.deleted, ...jsonDiff.changed] : [];
        capIds = [...graph.capabilities.values()]
          .filter((c) => changedKeys.some((k) => c.i18n_prefixes.some((pf) => k === pf || k.startsWith(pf))))
          .map((c) => c.id);
      } else if (tokensRelRe.test(rel)) {
        const changedKeys = jsonDiff ? [...jsonDiff.added, ...jsonDiff.deleted, ...jsonDiff.changed] : [];
        capIds = [...graph.capabilities.values()]
          .filter((c) => changedKeys.some((k) => c.token_groups.some((g) => tokenOwnedByGroup(k, g))))
          .map((c) => c.id);
        if (capIds.length === 0) capIds = ['DESIGN_SYSTEM'];
      }
      if (capIds.length === 0 && graph.capabilities.size > 0) capIds = ['DESIGN_SYSTEM'];
    }
    if (capIds.length === 0 && !isUnderContractsDir(rel, config)) capIds = ['DESIGN_SYSTEM'];
    capIds = [...new Set(capIds)].sort(cmpCodeUnit);

    const emittedPlats = new Set();
    for (const cid of capIds) {
      const capAnchors = symAttr.anchorsByCap?.get(cid)
        ? [...symAttr.anchorsByCap.get(cid)].sort(cmpCodeUnit)
        : symAttr.symbolAnchors;
      let capPlats = plats;
      if (symAttr.mode === 'exact_symbol') {
        const cap = graph.capabilities.get(cid);
        const fps = cap?.file_platform_symbols && Object.hasOwn(cap.file_platform_symbols, rel)
          ? cap.file_platform_symbols[rel]
          : null;
        if (fps && typeof fps === 'object') {
          const ownPlats = new Set();
          if (Object.hasOwn(fps, '*') && Array.isArray(fps['*'])) {
            for (const pl of fps['*']) ownPlats.add(pl);
          }
          const touchedSyms = capAnchors
            .map((a) => (a.startsWith(`${rel}#`) ? a.slice(rel.length + 1) : null))
            .filter(Boolean);
          for (const [sym, pList] of Object.entries(fps)) {
            if (sym === '*' || !Array.isArray(pList)) continue;
            if (touchedSyms.some((ts) => ts === sym || ts.startsWith(`${sym}.`) || sym.startsWith(`${ts}.`))) {
              for (const pl of pList) ownPlats.add(pl);
            }
          }
          if (ownPlats.size > 0) capPlats = [...ownPlats].sort(cmpCodeUnit);
        } else if (cap && isPlainObject(cap.files)) {
          const ownPlats = Object.entries(cap.files)
            .filter(([, flist]) => Array.isArray(flist) && flist.includes(rel))
            .map(([pl]) => pl);
          if (ownPlats.length > 0) capPlats = ownPlats;
        }
      }
      for (const pl of capPlats) emittedPlats.add(pl);
      recordCapTouch(cid, taxonomy, capPlats, rel, behaviorUnproven, tokenGroups, capAnchors);
    }
    const effectiveFilePlats = symAttr.mode === 'exact_symbol' && emittedPlats.size > 0
      ? [...emittedPlats].sort(cmpCodeUnit)
      : plats;
    for (const pl of effectiveFilePlats) changedPlatforms.add(pl);

    fileResults.push({
      path: rel,
      status,
      stage: 'stage4_ui_change',
      normalizer: afterNorm.tier,
      classification: 'UI_CHANGE',
      behavior_unproven: behaviorUnproven,
      taxonomy,
      platforms: effectiveFilePlats,
      capabilities: capIds,
      ...(symAttr.changedSymbols.length ? { changed_symbols: symAttr.changedSymbols, symbol_anchors: symAttr.symbolAnchors } : {}),
      ...(symAttr.mode ? { symbol_attribution: symAttr.mode } : {}),
      ...(tokenGroups.length ? { changed_token_groups: [...new Set(tokenGroups)].sort(cmpCodeUnit) } : {}),
    });
  }

  diffFacts.changed_token_groups = [...changedTokenGroupsSet].sort(cmpCodeUnit);

  // Build per-capability required platform obligations (excluding updated platforms & tui pixel-only auto-exemptions).
  const obligations = [];
  for (const [capId, info] of [...touchedCaps.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
    const cap = graph.capabilities.get(capId);
    const applicable = cap ? cap.applicable_platforms : [...config.platforms];
    const origin = [...info.origin_platforms].sort(cmpCodeUnit);
    const taxList = [...info.taxonomy].sort(cmpCodeUnit);
    const tokGroups = [...info.changed_token_groups].sort(cmpCodeUnit);
    const required = [];
    const autoExempt = {};
    for (const plat of ALL_PLATFORMS) {
      if (!applicable.includes(plat)) continue;
      if (info.origin_platforms.has(plat)) continue;
      const mod = getPlatformModality(plat, config);
      // TUI auto-exempts ONLY when all changes are visual_tokens AND every changed token group is pixel-only.
      if (
        mod === 'tui'
        && taxList.length === 1
        && taxList[0] === 'visual_tokens'
        && tokGroups.length > 0
        && tokGroups.every((g) => TUI_EXEMPT_SET.has(g))
      ) {
        const ex = isPixelOnlyTuiExempt(plat, mod, tokGroups[0]);
        autoExempt[plat] = `${ex.os_boundary}:${tokGroups.join(',')}`;
        continue;
      }
      required.push(plat);
    }
    obligations.push({
      capability_id: capId,
      tier: cap?.tier ?? 'P1-Consumer',
      scope: cap?.scope ?? 'cross_platform',
      taxonomy: taxList,
      origin_platforms: origin,
      required_platforms: required,
      auto_exempt_platforms: autoExempt,
      files: [...info.files].sort(cmpCodeUnit),
      ...(info.symbol_anchors.size ? { symbol_anchors: [...info.symbol_anchors].sort(cmpCodeUnit) } : {}),
      behavior_unproven: info.behavior_unproven,
      changed_token_groups: tokGroups,
      spec_refs: cap?.spec_refs ?? [],
    });
  }

  return {
    ok: errors.length === 0,
    base: baseRes.sha,
    head: headRes.sha,
    files: fileResults,
    changed_platforms: [...changedPlatforms].sort(cmpCodeUnit),
    obligations,
    has_ui_change: obligations.length > 0,
    diff_facts: diffFacts,
    errors,
  };
}
