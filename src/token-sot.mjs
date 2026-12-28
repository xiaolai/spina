/**
 * INV_SINGLE_TOKEN_SOT — Single-Source-of-Truth Token & Compiler-Fork Guard (RFC §4.3).
 *
 * Scans candidate token/scale files across:
 *   - contracts/tokens.json & contracts/tokens/**\/*.json (named themes checked separately)
 *   - contracts/ui-spec/**\/*.json (only token/scale files or files with DTCG `$value` entries)
 *   - native/tokens/**\/*.json
 *   - packages/*tokens*\/**\/*.json
 * Excludes declared generated outputs (`isManagedOutputPath`) and `[ui_spec.compilers.<id>].outputs`.
 * Rejects duplicate normalized token keys (e.g. `radius-composer-card` vs `radiusComposerCard`)
 * and undeclared local generator forks outside `[ui_spec.compilers.<id>].entry`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { FORBIDDEN_LOCAL_GENERATORS, isManagedOutputPath } from './constants.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit, inventoryRepo } from './hash.mjs';
import { isPlainObject, readJsonSafe } from './utils.mjs';

const ROOT_META_KEYS = new Set(['schema', 'sources', 'version', 'name', 'description', 'license', 'private']);
const PACKAGE_SKIP_RE = /(?:^|\/)(?:package(?:-lock)?|tsconfig(?:\.[^/]*)?|jsconfig(?:\.[^/]*)?|npm-shrinkwrap)\.json$|\.schema\.json$/i;
const THEME_FILE_RE = /^contracts\/tokens\/themes\/([^/]+)\.json$/;
const TOKEN_BASENAME_RE = /token|scale|palette|theme/i;

/** Canonicalize a token key so kebab/snake/camel/Pascal forms collide identically. */
export function normalizeTokenKey(key) {
  return String(key).replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
}

function getDeclaredCompilers(config) {
  const comps = config?.ui_spec?.compilers;
  return isPlainObject(comps) ? comps : {};
}

export function getDeclaredCompilerEntries(config) {
  const out = new Set();
  for (const c of Object.values(getDeclaredCompilers(config))) {
    if (c && typeof c.entry === 'string' && c.entry.trim()) {
      out.add(path.posix.normalize(c.entry.replace(/\\/g, '/')));
    }
  }
  return out;
}

function getDeclaredCompilerOutputs(config) {
  const out = [];
  for (const c of Object.values(getDeclaredCompilers(config))) {
    if (!c || !Array.isArray(c.outputs)) continue;
    for (const o of c.outputs) {
      if (typeof o === 'string' && o.trim()) {
        out.push(path.posix.normalize(o.replace(/\\/g, '/')).replace(/\/+$/, ''));
      }
    }
  }
  return out;
}

function isDeclaredOutput(rel, declaredOutputs) {
  for (const out of declaredOutputs) {
    if (rel === out || rel.startsWith(`${out}/`)) return true;
  }
  return false;
}

function containsDtcgValue(obj) {
  if (!isPlainObject(obj)) return false;
  if (Object.hasOwn(obj, '$value')) return true;
  for (const [k, v] of Object.entries(obj)) {
    if (k.startsWith('$')) continue;
    if (isPlainObject(v) && containsDtcgValue(v)) return true;
  }
  return false;
}

function isCandidateTokenFile(rel, config, declaredOutputs) {
  if (!rel.endsWith('.json')) return false;
  if (PACKAGE_SKIP_RE.test(rel)) return false;
  if (isManagedOutputPath(rel, config)) return false;
  if (THEME_FILE_RE.test(rel)) return false; // handled separately as named themes
  // Never allow [ui_spec.compilers.*].outputs to hide canonical contracts/tokens*.
  if (rel === 'contracts/tokens.json' || rel.startsWith('contracts/tokens/')) return true;
  if (isDeclaredOutput(rel, declaredOutputs)) return false;
  const uiSpecDir = (config?.ui_spec?.dir ?? 'contracts/ui-spec').replace(/\/+$/, '');
  if (rel.startsWith(`${uiSpecDir}/`) || rel.startsWith('contracts/ui-spec/')) return 'inspect';
  if (rel.startsWith('native/tokens/')) return true;
  if (/^packages\/[^/]*tokens[^/]*\//.test(rel)) return true;
  return false;
}

function shouldInspectAsTokenDoc(rel, doc) {
  if (!isPlainObject(doc)) return false;
  if (typeof doc.$schema === 'string' && /json-schema\.org/i.test(doc.$schema)) return false;
  if (TOKEN_BASENAME_RE.test(path.posix.basename(rel))) return true;
  if (typeof doc.schema === 'string' && /token|scale/i.test(doc.schema)) return true;
  return containsDtcgValue(doc);
}

function themeBucketForPath(pathSegs) {
  const lower = pathSegs.map((s) => s.toLowerCase().replace(/[^a-z0-9]/g, ''));
  for (let i = 0; i < lower.length; i++) {
    const seg = lower[i];
    const prev = i > 0 ? lower[i - 1] : '';
    if (prev === 'color' || prev === 'colors' || prev === 'palette' || prev === 'palettes') {
      if (seg === 'light' || seg === 'dark' || seg === 'highcontrast') return seg;
    }
    if (prev === 'themes' || prev === 'theme') return `theme:${seg}`;
  }
  return 'global';
}

function collectTokenDefs(doc, relPath) {
  const defs = [];
  const walk = (node, segs, depth) => {
    for (const key of Object.keys(node).sort(cmpCodeUnit)) {
      if (key.startsWith('$')) continue;
      if (depth === 0 && ROOT_META_KEYS.has(key)) continue;
      const val = node[key];
      const nextSegs = [...segs, key];
      if (isPlainObject(val)) {
        if (Object.hasOwn(val, '$value')) {
          defs.push({
            file: relPath,
            path: nextSegs.join('.'),
            rawKey: key,
            normKey: normalizeTokenKey(key),
            themeBucket: themeBucketForPath(segs),
            value: val.$value,
          });
        } else {
          walk(val, nextSegs, depth + 1);
        }
      } else if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean' || Array.isArray(val)) {
        defs.push({
          file: relPath,
          path: nextSegs.join('.'),
          rawKey: key,
          normKey: normalizeTokenKey(key),
          themeBucket: themeBucketForPath(segs),
          value: val,
        });
      }
    }
  };
  walk(doc, [], 0);
  return defs;
}

const ALLOWED_THEME_TOP_KEYS = new Set(['color', 'colors']);

function validateThemeFiles(repoRoot, themeRels, errors) {
  const seenThemeNames = new Map();
  for (const rel of themeRels.sort(cmpCodeUnit)) {
    const m = THEME_FILE_RE.exec(rel);
    if (!m) continue;
    const rawName = m[1];
    const normTheme = normalizeTokenKey(rawName);
    if (seenThemeNames.has(normTheme)) {
      errors.push(`INV_SINGLE_TOKEN_SOT: duplicate named theme "${seenThemeNames.get(normTheme)}" and "${rel}"`);
      continue;
    }
    seenThemeNames.set(normTheme, rel);
    const abs = path.join(repoRoot, rel);
    try {
      assertNoSymlinkEscape(repoRoot, abs);
    } catch (err) {
      errors.push(`INV_SINGLE_TOKEN_SOT: ${err.message}`);
      continue;
    }
    const loaded = readJsonSafe(abs, rel, { rejectDuplicateKeys: true });
    if (!loaded.ok) {
      errors.push(`INV_SINGLE_TOKEN_SOT: ${loaded.error}`);
      continue;
    }
    for (const k of Object.keys(loaded.value)) {
      if (k.startsWith('$')) continue;
      if (!ALLOWED_THEME_TOP_KEYS.has(k)) {
        errors.push(`INV_SINGLE_TOKEN_SOT: theme file "${rel}" may only override color tokens (disallowed top-level group "${k}")`);
      }
    }
  }
}

/**
 * Evaluate INV_SINGLE_TOKEN_SOT.
 * Reports `NOT_APPLICABLE` when the repo has not opted into `dtcg-extended` or `[ui_spec]`
 * AND no competing token files or undeclared generator forks exist.
 */
export function checkSingleTokenSot(repoRoot, config, { inventory = null } = {}) {
  const errors = [];
  const duplicates = [];
  const undeclaredForks = [];
  const inv = inventory ?? inventoryRepo(repoRoot);
  const declaredEntries = getDeclaredCompilerEntries(config);
  const declaredOutputs = getDeclaredCompilerOutputs(config);
  const compilers = getDeclaredCompilers(config);

  // 1. Validate registered [ui_spec.compilers.<id>].entry files exist and are regular files.
  for (const [cid, comp] of Object.entries(compilers).sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
    if (!comp || typeof comp.entry !== 'string') continue;
    const abs = path.join(repoRoot, comp.entry);
    try {
      assertNoSymlinkEscape(repoRoot, abs);
      const st = fs.lstatSync(abs);
      if (!st.isFile()) {
        errors.push(`INV_SINGLE_TOKEN_SOT: ui_spec.compilers.${cid}.entry "${comp.entry}" is not a regular file`);
      }
    } catch (err) {
      errors.push(`INV_SINGLE_TOKEN_SOT: ui_spec.compilers.${cid}.entry "${comp.entry}" missing or invalid (${err.message})`);
    }
  }

  // 2. Detect undeclared local generator forks (honoring [ui_spec.compilers.<id>].entry).
  for (const abs of [...inv.files, ...inv.symlinks]) {
    const base = path.basename(abs);
    if (!FORBIDDEN_LOCAL_GENERATORS.includes(base)) continue;
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!declaredEntries.has(rel)) {
      undeclaredForks.push(rel);
      errors.push(`INV_SINGLE_TOKEN_SOT: undeclared local generator fork "${rel}" (register under [ui_spec.compilers.<id>] or remove)`);
    }
  }

  // 3. Collect candidate token/scale files and named theme files.
  const tokenFiles = [];
  const themeRels = [];
  for (const abs of inv.files) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (THEME_FILE_RE.test(rel)) {
      themeRels.push(rel);
      continue;
    }
    const kind = isCandidateTokenFile(rel, config, declaredOutputs);
    if (kind === false) continue;
    if (kind === true) {
      tokenFiles.push(rel);
      continue;
    }
    const loaded = readJsonSafe(abs, rel, { rejectDuplicateKeys: true });
    if (!loaded.ok) {
      if (TOKEN_BASENAME_RE.test(path.posix.basename(rel))) {
        errors.push(`INV_SINGLE_TOKEN_SOT: ${loaded.error}`);
      }
      continue;
    }
    if (shouldInspectAsTokenDoc(rel, loaded.value)) {
      tokenFiles.push(rel);
    }
  }

  validateThemeFiles(repoRoot, themeRels, errors);

  const optedIn = config?.contracts?.tokens === 'dtcg-extended' || Boolean(config?._hasUiSpecSec);
  if (!optedIn && tokenFiles.length <= 1 && themeRels.length === 0 && errors.length === 0) {
    return {
      invariant: 'INV_SINGLE_TOKEN_SOT',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'dtcg-extended/[ui_spec] not opted in and no competing token files or generator forks detected',
      token_files: tokenFiles,
      duplicates: [],
      undeclared_forks: [],
      errors: [],
    };
  }

  // 4. Parse all candidate token files and detect duplicate normalized token keys across files
  //    (and same-file colliding keys within the same group/theme bucket).
  const crossFileIndex = new Map(); // `${themeBucket}::${normKey}` -> Map<relPath, def[]>
  for (const rel of tokenFiles.sort(cmpCodeUnit)) {
    const abs = path.join(repoRoot, rel);
    try {
      assertNoSymlinkEscape(repoRoot, abs);
    } catch (err) {
      errors.push(`INV_SINGLE_TOKEN_SOT: ${err.message}`);
      continue;
    }
    const loaded = readJsonSafe(abs, rel, { rejectDuplicateKeys: true });
    if (!loaded.ok) {
      errors.push(`INV_SINGLE_TOKEN_SOT: ${loaded.error}`);
      continue;
    }
    const defs = collectTokenDefs(loaded.value, rel);
    const sameFileGroups = new Map();
    for (const def of defs) {
      if (!def.normKey) continue;
      // Same-file collision within the same parent group path (e.g. radius-composer-card vs radiusComposerCard).
      const parentGroup = def.path.includes('.') ? def.path.slice(0, def.path.lastIndexOf('.')) : '';
      const sfSlot = `${parentGroup}::${def.normKey}`;
      if (sameFileGroups.has(sfSlot)) {
        const prev = sameFileGroups.get(sfSlot);
        if (prev.rawKey !== def.rawKey) {
          duplicates.push({ scope: 'same_file', key: def.normKey, entries: [prev, def] });
          errors.push(`INV_SINGLE_TOKEN_SOT: duplicate normalized token key "${def.normKey}" in "${rel}" (${prev.path} vs ${def.path})`);
        }
      } else {
        sameFileGroups.set(sfSlot, def);
      }

      const cfSlot = `${def.themeBucket}::${def.normKey}`;
      if (!crossFileIndex.has(cfSlot)) crossFileIndex.set(cfSlot, new Map());
      const byFile = crossFileIndex.get(cfSlot);
      if (!byFile.has(rel)) byFile.set(rel, []);
      byFile.get(rel).push(def);
    }
  }

  for (const [slot, byFile] of [...crossFileIndex.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
    if (byFile.size < 2) continue;
    const entries = [];
    for (const defs of byFile.values()) entries.push(...defs);
    const [themeBucket, normKey] = slot.split('::');
    duplicates.push({ scope: 'cross_file', theme_bucket: themeBucket, key: normKey, entries });
    const summary = entries.map((d) => `${d.file}:${d.path}=${JSON.stringify(d.value)}`).join(', ');
    errors.push(`INV_SINGLE_TOKEN_SOT: duplicate token "${normKey}" (${themeBucket}) defined in multiple files: ${summary}`);
  }

  return {
    invariant: 'INV_SINGLE_TOKEN_SOT',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    token_files: tokenFiles.sort(cmpCodeUnit),
    theme_files: themeRels.sort(cmpCodeUnit),
    duplicates,
    undeclared_forks: undeclaredForks,
    errors,
  };
}
