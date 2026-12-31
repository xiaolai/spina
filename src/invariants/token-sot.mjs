/**
 * INV_SINGLE_TOKEN_SOT — Single-Source-of-Truth Token & Compiler-Fork Guard (RFC §4.3).
 *
 * Scans candidate token/scale files across:
 *   - contracts/tokens.json & contracts/tokens/**\/*.json (named themes checked separately)
 *   - contracts/ui-spec/**\/*.json (token/scale/theme docs + plain JSON token-value dicts)
 *   - native/tokens/**\/*.json
 *   - packages/*tokens*\/**\/*.json
 * Excludes Spina managed outputs (`isManagedOutputPath`) and `[ui_spec.compilers.<id>].outputs`
 * ONLY when those outputs are actually locked and hash-verified in `spina.lock` alongside
 * matching `entry_sha256` and `inputs_sha256`.
 * Rejects duplicate normalized token keys (e.g. `radius-composer-card` vs `radiusComposerCard`),
 * non-color overrides in theme files, and undeclared local generator forks outside
 * `[ui_spec.compilers.<id>].entry`.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { FORBIDDEN_LOCAL_GENERATORS, contractsDirRel, isManagedOutputPath, lockFileRel } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit, inventoryRepo, sha256File } from '../kernel/hash.mjs';
import { EXACT_BANNER_LINE_RE, EXACT_JSON_GENERATED_RE } from '../kernel/lifecycle.mjs';
import { stripComments } from '../kernel/lexer.mjs';
import { GENERATED_DIR_RE, TEST_DIR_RE, TEST_FILE_RE } from './consumption-scan.mjs';
import { checkOptionalLiteralPolicy } from './literal-policy.mjs';
import { isPlainObject, readJsonSafe } from '../kernel/utils.mjs';

const PARALLEL_SKIP_DIR_RE = /(?:^|\/)(?:bin|obj|node_modules)\//i;
const XAML_PARALLEL_FILE_RE = /tokens.*\.xaml$/i;
const XAML_PARALLEL_DEF_RE = /<(?:Color|SolidColorBrush|Thickness|CornerRadius|x:Double)\s+[^>]*\bx:Key\s*=/;
const GO_RAW_CONST_LINE_RE = /^(?:const\s+)?((?:Space|Window|Radius|FontSize)[A-Za-z0-9_]*)(?:\s+[A-Za-z0-9_.*[\]]+)?\s*=\s*-?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?(?:\s*;|\s*$)/;
const GO_SINGLE_CONST_RE = /\bconst\s+((?:Space|Window|Radius|FontSize)[A-Za-z0-9_]*)(?:\s+[A-Za-z0-9_.*[\]]+)?\s*=\s*-?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?\b/g;

function findGoRawTokenConsts(raw) {
  const stripped = stripComments(raw, { lang: 'go' });
  const hits = new Set();
  for (const m of stripped.matchAll(GO_SINGLE_CONST_RE)) {
    hits.add(m[1]);
  }
  for (const bm of stripped.matchAll(/\bconst\s*\(([\s\S]*?)\)/g)) {
    for (const line of bm[1].split(/[\r\n;]+/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const lm = GO_RAW_CONST_LINE_RE.exec(trimmed);
      if (lm) hits.add(lm[1]);
    }
  }
  return [...hits].sort(cmpCodeUnit);
}

function scanParallelTokenFiles(repoRoot, config, inv, verifiedCompilerOutputs) {
  const found = [];
  const errors = [];
  const cDir = contractsDirRel(config);
  for (const abs of [...inv.files].sort((a, b) => cmpCodeUnit(a, b))) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (isManagedOutputPath(rel, config) || verifiedCompilerOutputs.has(rel)) continue;
    if (rel === cDir || rel.startsWith(`${cDir}/`)) continue;
    if (GENERATED_DIR_RE.test(rel) || PARALLEL_SKIP_DIR_RE.test(rel) || TEST_DIR_RE.test(rel) || TEST_FILE_RE.test(rel)) continue;
    const base = path.posix.basename(rel);
    const isXamlTokens = XAML_PARALLEL_FILE_RE.test(base);
    const isGoTokens = base === 'tokens.go';
    if (!isXamlTokens && !isGoTokens) continue;
    let raw;
    try {
      assertNoSymlinkEscape(repoRoot, abs);
      raw = fs.readFileSync(abs, 'utf8');
    } catch (err) {
      errors.push(`INV_SINGLE_TOKEN_SOT: failed reading "${rel}": ${err.message}`);
      continue;
    }
    if (isXamlTokens) {
      const cleaned = raw.replace(/<!--[\s\S]*?-->/g, ' ');
      if (XAML_PARALLEL_DEF_RE.test(cleaned)) {
        found.push({ kind: 'xaml', file: rel });
        errors.push(`INV_SINGLE_TOKEN_SOT: parallel WinUI token dictionary "${rel}" is forbidden (contracts.forbid_parallel_token_files = true); move tokens to contracts/tokens.json and reference Generated/SpinaTokens.generated.xaml`);
      }
    } else if (isGoTokens) {
      const consts = findGoRawTokenConsts(raw);
      if (consts.length > 0) {
        found.push({ kind: 'go', file: rel, constants: consts });
        errors.push(`INV_SINGLE_TOKEN_SOT: parallel Go token file "${rel}" declares raw numeric constant(s) (${consts.join(', ')}) (contracts.forbid_parallel_token_files = true); move tokens to contracts/tokens.json and read from generated.*`);
      }
    }
  }
  return { found, errors };
}

const ROOT_META_KEYS = new Set(['schema', 'sources', 'version', 'name', 'summary', 'description', 'license', 'private']);
const PACKAGE_SKIP_RE = /(?:^|\/)(?:package(?:-lock)?|tsconfig(?:\.[^/]*)?|jsconfig(?:\.[^/]*)?|npm-shrinkwrap)\.json$|\.schema\.json$/i;
const THEME_FILE_RE = /^contracts\/tokens\/themes\/([^/]+)\.json$/;
const TOKEN_BASENAME_RE = /token|scale|palette|theme/i;
const TOKEN_VALUE_RE = /^(?:#[0-9A-Fa-f]{3,8}|(?:rgba?|hsla?|oklch|oklab|color)\(.*\)|cubic-bezier\(.*\)|-?\d+(?:\.\d+)?(?:px|rem|em|ch|ic|dvh|vw|ms|s))$/i;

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

function hashPathList(repoRoot, relList, label, { requireNonEmpty = false } = {}) {
  const files = Object.create(null);
  const errors = [];
  for (const raw of relList ?? []) {
    const norm = path.posix.normalize(String(raw).replace(/\\/g, '/')).replace(/\/+$/, '');
    const abs = path.join(repoRoot, norm);
    let st;
    try {
      assertNoSymlinkEscape(repoRoot, abs);
      st = fs.lstatSync(abs);
    } catch (err) {
      errors.push(`${label} "${norm}" missing or invalid (${err.message})`);
      continue;
    }
    if (st.isFile()) {
      files[norm] = sha256File(abs);
    } else if (st.isDirectory()) {
      const inv = inventoryRepo(abs, { topLevelIgnore: new Set(), alwaysIgnore: new Set(['.git', 'node_modules']) });
      if (inv.symlinks.length > 0) {
        errors.push(`${label} "${norm}" contains forbidden symlink`);
        continue;
      }
      if (inv.readErrors.length > 0) {
        errors.push(...inv.readErrors.map((e) => `${label}: ${e}`));
        continue;
      }
      if (requireNonEmpty && inv.files.length === 0) {
        errors.push(`${label} "${norm}" is empty`);
        continue;
      }
      for (const f of inv.files) {
        assertNoSymlinkEscape(repoRoot, f);
        const rel = path.relative(repoRoot, f).split(path.sep).join('/');
        files[rel] = sha256File(f);
      }
    } else {
      errors.push(`${label} "${norm}" is not a regular file or directory`);
    }
  }
  const sorted = Object.fromEntries(Object.keys(files).sort(cmpCodeUnit).map((k) => [k, files[k]]));
  const h = crypto.createHash('sha256');
  for (const [k, v] of Object.entries(sorted)) h.update(`${k}\0${v}\n`, 'utf8');
  return { files: sorted, digest: h.digest('hex'), errors };
}

const DEDICATED_GEN_OUT_RE = /^(?:generated\/|.+\/(?:generated|Generated|out)\/)/;

function pathsOverlap(a, b) {
  const na = path.posix.normalize(String(a).replace(/\\/g, '/')).replace(/\/+$/, '');
  const nb = path.posix.normalize(String(b).replace(/\\/g, '/')).replace(/\/+$/, '');
  return na === nb || na.startsWith(`${nb}/`) || nb.startsWith(`${na}/`);
}

function isDedicatedGeneratedCompilerOutput(repoRoot, rel) {
  const norm = path.posix.normalize(String(rel).replace(/\\/g, '/'));
  if (DEDICATED_GEN_OUT_RE.test(norm)) return true;
  try {
    const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, norm));
    if (!fs.lstatSync(abs).isFile()) return false;
    const text = fs.readFileSync(abs, 'utf8');
    if (norm.endsWith('.json')) {
      const obj = JSON.parse(text);
      return isPlainObject(obj) && typeof obj._generated === 'string' && EXACT_JSON_GENERATED_RE.test(obj._generated);
    }
    return text.split(/\r?\n/, 2).some((line) => EXACT_BANNER_LINE_RE.test(line.trim()));
  } catch {
    return false;
  }
}

/**
 * Compute deterministic lock records for all `[ui_spec.compilers.<id>]` entries, inputs, and outputs.
 */
export function computeUiSpecCompilersLock(repoRoot, config) {
  const comps = getDeclaredCompilers(config);
  const cids = Object.keys(comps).sort(cmpCodeUnit);
  const lockMap = Object.create(null);
  const errors = [];
  for (const cid of cids) {
    const c = comps[cid];
    if (!c || typeof c.entry !== 'string') continue;
    const entryNorm = path.posix.normalize(c.entry.replace(/\\/g, '/'));
    const entryAbs = path.join(repoRoot, entryNorm);
    let entrySha = null;
    try {
      assertNoSymlinkEscape(repoRoot, entryAbs);
      const st = fs.lstatSync(entryAbs);
      if (!st.isFile()) {
        errors.push(`ui_spec.compilers.${cid}.entry "${entryNorm}" is not a regular file`);
      } else {
        entrySha = sha256File(entryAbs);
      }
    } catch (err) {
      errors.push(`ui_spec.compilers.${cid}.entry "${entryNorm}" missing or invalid (${err.message})`);
    }
    for (const inp of c.inputs ?? []) {
      for (const out of c.outputs ?? []) {
        if (pathsOverlap(inp, out)) {
          errors.push(`ui_spec.compilers.${cid}.outputs "${out}" overlaps inputs "${inp}"`);
        }
      }
    }
    const inputsRes = hashPathList(repoRoot, c.inputs ?? [], `ui_spec.compilers.${cid}.inputs`, { requireNonEmpty: false });
    const outputsRes = hashPathList(repoRoot, c.outputs ?? [], `ui_spec.compilers.${cid}.outputs`, { requireNonEmpty: true });
    errors.push(...inputsRes.errors, ...outputsRes.errors);
    lockMap[cid] = {
      entry: entryNorm,
      entry_sha256: entrySha,
      inputs_sha256: inputsRes.digest,
      outputs: outputsRes.files,
    };
  }
  return { ok: errors.length === 0, compilers: lockMap, errors };
}

/**
 * Build the set of compiler output paths verified against `spina.lock`.
 * Unverified, stale, missing, or tampered outputs are NEVER excluded from duplicate scanning.
 */
export function verifyUiSpecCompilersAgainstLock(repoRoot, config, existingLock = null) {
  const live = computeUiSpecCompilersLock(repoRoot, config);
  const cids = Object.keys(live.compilers);
  if (cids.length === 0) return { ok: true, verifiedOutputs: new Set(), errors: [] };
  const errors = [...live.errors];
  const verifiedOutputs = new Set();
  const lockedMap = existingLock && isPlainObject(existingLock.ui_spec_compilers)
    ? existingLock.ui_spec_compilers
    : null;
  if (!lockedMap) {
    errors.push('INV_SINGLE_TOKEN_SOT: [ui_spec.compilers.*] requires matching ui_spec_compilers entries in spina.lock (run `spina gen`)');
    return { ok: false, verifiedOutputs, errors };
  }
  for (const cid of cids) {
    const cur = live.compilers[cid];
    const lck = lockedMap[cid];
    if (!isPlainObject(lck)) {
      errors.push(`INV_SINGLE_TOKEN_SOT: ui_spec.compilers.${cid} missing from spina.lock (run \`spina gen\`)`);
      continue;
    }
    let compOk = true;
    if (lck.entry !== cur.entry || lck.entry_sha256 !== cur.entry_sha256) {
      compOk = false;
      errors.push(`INV_SINGLE_TOKEN_SOT: ui_spec.compilers.${cid}.entry modified since spina.lock was written`);
    }
    if (lck.inputs_sha256 !== cur.inputs_sha256) {
      compOk = false;
      errors.push(`INV_SINGLE_TOKEN_SOT: ui_spec.compilers.${cid}.inputs modified since spina.lock was written`);
    }
    const lckOuts = isPlainObject(lck.outputs) ? lck.outputs : null;
    if (!lckOuts) {
      compOk = false;
      errors.push(`INV_SINGLE_TOKEN_SOT: ui_spec.compilers.${cid}.outputs missing in spina.lock`);
    } else {
      const curKeys = Object.keys(cur.outputs).sort(cmpCodeUnit);
      const lckKeys = Object.keys(lckOuts).sort(cmpCodeUnit);
      if (curKeys.length !== lckKeys.length || !curKeys.every((k, i) => k === lckKeys[i] && cur.outputs[k] === lckOuts[k])) {
        compOk = false;
        errors.push(`INV_SINGLE_TOKEN_SOT: ui_spec.compilers.${cid}.outputs drifted from spina.lock (run \`spina gen\`)`);
      }
    }
    if (compOk) {
      for (const rel of Object.keys(cur.outputs)) {
        if (isDedicatedGeneratedCompilerOutput(repoRoot, rel)) {
          verifiedOutputs.add(rel);
        }
      }
    }
  }
  for (const oldCid of Object.keys(lockedMap)) {
    if (!Object.hasOwn(live.compilers, oldCid)) {
      errors.push(`INV_SINGLE_TOKEN_SOT: stale ui_spec_compilers.${oldCid} entry in spina.lock`);
    }
  }
  return { ok: errors.length === 0, verifiedOutputs, errors };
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

function containsTokenLikeValue(obj, canonicalKeySet = null, depth = 0) {
  if (!isPlainObject(obj)) return false;
  for (const [k, v] of Object.entries(obj)) {
    if (k.startsWith('$')) continue;
    if (depth === 0 && ROOT_META_KEYS.has(k)) continue;
    if (typeof v === 'string' && TOKEN_VALUE_RE.test(v.trim())) return true;
    if (Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string') && canonicalKeySet?.has(normalizeTokenKey(k))) return true;
    if (isPlainObject(v) && containsTokenLikeValue(v, canonicalKeySet, depth + 1)) return true;
  }
  return false;
}

function isUiSpecThemeFile(rel, config) {
  const cDir = contractsDirRel(config);
  const uiSpecDir = (config?.ui_spec?.dir ?? `${cDir}/ui-spec`).replace(/\/+$/, '');
  const escapedUi = uiSpecDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const escapedDef = `${cDir}/ui-spec`.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`^(?:${escapedUi}|${escapedDef})/themes/([^/]+)\\.json$`).test(rel);
}

function isCandidateTokenFile(rel, config, verifiedCompilerOutputs) {
  if (!rel.endsWith('.json')) return false;
  if (PACKAGE_SKIP_RE.test(rel)) return false;
  if (isManagedOutputPath(rel, config)) return false;
  if (THEME_FILE_RE.test(rel) || isUiSpecThemeFile(rel, config)) return false;
  const cDir = contractsDirRel(config);
  const escapedC = cDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // Never allow [ui_spec.compilers.*].outputs to hide canonical contracts/tokens*.
  if (new RegExp(`^${escapedC}/tokens[^/]*\\.json$`).test(rel) || rel.startsWith(`${cDir}/tokens/`)) return true;
  if (verifiedCompilerOutputs.has(rel)) return false;
  const uiSpecDir = (config?.ui_spec?.dir ?? `${cDir}/ui-spec`).replace(/\/+$/, '');
  if (rel.startsWith(`${uiSpecDir}/`) || rel.startsWith(`${cDir}/ui-spec/`)) return 'inspect';
  if (rel.startsWith('native/tokens/')) return true;
  if (/^packages\/[^/]*tokens[^/]*\//.test(rel)) return true;
  return false;
}

const GROUP_ALIASES = Object.freeze({
  radii: 'radius',
  spacing: 'space',
  colors: 'color',
  palette: 'color',
  palettes: 'color',
  typography: 'fontsize',
  fontSize: 'fontsize',
  fontsize: 'fontsize',
  border: 'border',
  borders: 'border',
  opacity: 'opacity',
  thickness: 'thickness',
  cornerradius: 'cornerradius',
  shadow: 'shadow',
  shadows: 'shadow',
  elevation: 'shadow',
  elevations: 'shadow',
  motion: 'motion',
  density: 'density',
  zindex: 'zindex',
  breakpoint: 'breakpoints',
  breakpoints: 'breakpoints',
});

const SUBGROUP_SKIP_IN_GROUP = new Set(['light', 'dark', 'highcontrast']);

function canonicalGroupForPath(pathSegs) {
  if (!pathSegs || pathSegs.length === 0) return 'root';
  const norm = pathSegs.map((s) => s.toLowerCase().replace(/[^a-z0-9]/g, '')).filter(Boolean);
  const cleaned = [];
  for (let i = 0; i < norm.length; i++) {
    const seg = norm[i];
    const prev = i > 0 ? norm[i - 1] : '';
    if ((prev === 'color' || prev === 'colors' || prev === 'palette' || prev === 'palettes' || prev === 'shadow' || prev === 'shadows') && SUBGROUP_SKIP_IN_GROUP.has(seg)) {
      continue;
    }
    if ((prev === 'theme' || prev === 'themes') && i === norm.length - 1) continue;
    cleaned.push(GROUP_ALIASES[seg] ?? seg);
  }
  // Collapse typography.fontsize -> fontsize, typography.fontweight -> fontweight, etc.
  if (cleaned.length >= 2 && cleaned[0] === 'fontsize' && (cleaned[1] === 'fontsize' || cleaned[1] === 'fontfamily' || cleaned[1] === 'fontweight' || cleaned[1] === 'lineheight' || cleaned[1] === 'letterspacing' || cleaned[1] === 'measure')) {
    cleaned.shift();
  }
  return cleaned.length > 0 ? cleaned.join('.') : 'root';
}

function containsCanonicalNumericTokenKey(obj, canonicalKeySet, depth = 0) {
  if (!isPlainObject(obj) || !canonicalKeySet || canonicalKeySet.size === 0) return false;
  for (const [k, v] of Object.entries(obj)) {
    if (k.startsWith('$')) continue;
    if (depth === 0 && ROOT_META_KEYS.has(k)) continue;
    if (typeof v === 'number' && Number.isFinite(v) && canonicalKeySet.has(normalizeTokenKey(k))) {
      return true;
    }
    if (isPlainObject(v) && containsCanonicalNumericTokenKey(v, canonicalKeySet, depth + 1)) return true;
  }
  return false;
}

const KNOWN_CANONICAL_GROUPS = new Set([
  'space',
  'radius',
  'color',
  'fontsize',
  'fontfamily',
  'fontweight',
  'lineheight',
  'letterspacing',
  'measure',
  'border',
  'opacity',
  'thickness',
  'cornerradius',
  'shadow',
  'shadows',
  'motion',
  'easing',
  'density',
  'zindex',
  'breakpoints',
]);

function shouldInspectAsTokenDoc(rel, doc, canonicalKeySet = null) {
  if (!isPlainObject(doc)) return false;
  if (typeof doc.$schema === 'string' && /json-schema\.org/i.test(doc.$schema)) return false;
  if (TOKEN_BASENAME_RE.test(path.posix.basename(rel))) return true;
  if (typeof doc.schema === 'string' && /token|scale|theme|palette/i.test(doc.schema)) return true;
  if (containsDtcgValue(doc)) return true;
  if (containsTokenLikeValue(doc, canonicalKeySet)) return true;
  return containsCanonicalNumericTokenKey(doc, canonicalKeySet);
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

function paletteThemeBucketFromFile(relPath) {
  const m = /(?:^|\/)(?:palettes|themes)\/(.+)\.json$/i.exec(String(relPath).replace(/\\/g, '/'));
  if (!m) return null;
  const stem = m[1].toLowerCase().replace(/[^a-z0-9/_-]+/g, '');
  if (!stem || stem === 'contrast' || stem.endsWith('.schema')) return null;
  return `theme:${stem}`;
}

function collectTokenDefs(doc, relPath) {
  const fileThemeBucket = paletteThemeBucketFromFile(relPath);
  const defs = [];
  const walk = (node, segs, depth) => {
    for (const key of Object.keys(node).sort(cmpCodeUnit)) {
      if (key.startsWith('$')) continue;
      if (depth === 0 && ROOT_META_KEYS.has(key)) continue;
      const val = node[key];
      const nextSegs = [...segs, key];
      const rawBucket = themeBucketForPath(segs);
      const bucket = fileThemeBucket
        ? (rawBucket === 'global' ? fileThemeBucket : `${fileThemeBucket}:${rawBucket}`)
        : rawBucket;
      if (isPlainObject(val)) {
        if (Object.hasOwn(val, '$value')) {
          defs.push({
            file: relPath,
            path: nextSegs.join('.'),
            rawKey: key,
            normKey: normalizeTokenKey(key),
            group: canonicalGroupForPath(segs),
            themeBucket: bucket,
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
          group: canonicalGroupForPath(segs),
          themeBucket: bucket,
          value: val,
        });
      }
    }
  };
  walk(doc, [], 0);
  return defs;
}

const ALLOWED_THEME_TOP_KEYS = new Set(['color', 'colors']);

function isNonTokenThemeMetadata(rel, doc) {
  if (!isPlainObject(doc)) return false;
  if (typeof doc.$schema === 'string' && /json-schema\.org/i.test(doc.$schema)) return true;
  if (path.posix.basename(rel).toLowerCase() === 'contrast.json' && !Object.hasOwn(doc, 'color') && !Object.hasOwn(doc, 'colors')) return true;
  if (typeof doc.schema === 'string' && /contrast/i.test(doc.schema) && !Object.hasOwn(doc, 'color') && !Object.hasOwn(doc, 'colors')) return true;
  return false;
}

function validateThemeFiles(repoRoot, themeRels, errors) {
  const seenThemeNames = new Map();
  for (const rel of themeRels.sort(cmpCodeUnit)) {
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
    if (isNonTokenThemeMetadata(rel, loaded.value)) continue;
    const rawName = path.posix.basename(rel, '.json');
    const normTheme = normalizeTokenKey(rawName);
    if (seenThemeNames.has(normTheme)) {
      errors.push(`INV_SINGLE_TOKEN_SOT: duplicate named theme "${seenThemeNames.get(normTheme)}" and "${rel}"`);
      continue;
    }
    seenThemeNames.set(normTheme, rel);
    for (const k of Object.keys(loaded.value)) {
      if (k.startsWith('$') || ROOT_META_KEYS.has(k)) continue;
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
export function checkSingleTokenSot(repoRoot, config, { inventory = null, existingLock = null, precomputedCompCheck = null } = {}) {
  const litPolicyCheck = checkOptionalLiteralPolicy(repoRoot, config);
  const forbidParallel = config?.contracts?.forbid_parallel_token_files === true;
  // Strict opt-in gate: when contracts.tokens = "none" and [ui_spec] is not configured,
  // INV_SINGLE_TOKEN_SOT stays NOT_APPLICABLE unless an explicit literal-policy.json
  // or contracts.forbid_parallel_token_files = true is enabled.
  if (config?.contracts?.tokens === 'none' && !config?._hasUiSpecSec && !forbidParallel) {
    if (!litPolicyCheck.rel) {
      return {
        invariant: 'INV_SINGLE_TOKEN_SOT',
        ok: true,
        verdict: 'NOT_APPLICABLE',
        skipped_reason: 'contracts.tokens = "none" and [ui_spec] not configured',
        token_files: [],
        theme_files: [],
        duplicates: [],
        undeclared_forks: [],
        parallel_token_files: [],
        errors: [],
      };
    }
    return {
      invariant: 'INV_SINGLE_TOKEN_SOT',
      ok: litPolicyCheck.ok,
      verdict: litPolicyCheck.ok ? 'PASS' : 'FAIL',
      token_files: [],
      theme_files: [],
      duplicates: [],
      undeclared_forks: [],
      parallel_token_files: [],
      literal_policy: litPolicyCheck.rel,
      errors: litPolicyCheck.errors.map((e) => `INV_SINGLE_TOKEN_SOT: ${e}`),
    };
  }
  const errors = litPolicyCheck.errors.map((e) => `INV_SINGLE_TOKEN_SOT: ${e}`);
  const duplicates = [];
  const undeclaredForks = [];
  const inv = inventory ?? inventoryRepo(repoRoot);
  const declaredEntries = getDeclaredCompilerEntries(config);

  let compCheck = precomputedCompCheck;
  if (!compCheck) {
    let lockObj = existingLock;
    if (!lockObj && Object.keys(getDeclaredCompilers(config)).length > 0) {
      const lockRel = lockFileRel(config);
      const loaded = readJsonSafe(path.join(repoRoot, lockRel), lockRel, { allowMissing: true });
      if (!loaded.ok) errors.push(`INV_SINGLE_TOKEN_SOT: ${loaded.error}`);
      else lockObj = loaded.value;
    }
    // 1. Validate registered [ui_spec.compilers.<id>] entries, inputs, and outputs against spina.lock.
    compCheck = verifyUiSpecCompilersAgainstLock(repoRoot, config, lockObj);
  }
  errors.push(...compCheck.errors);
  const verifiedCompilerOutputs = compCheck.verifiedOutputs;
  const parallelCheck = forbidParallel
    ? scanParallelTokenFiles(repoRoot, config, inv, verifiedCompilerOutputs)
    : { found: [], errors: [] };
  errors.push(...parallelCheck.errors);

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

  // 3. Collect candidate token/scale files and named theme files (incl. ui-spec/themes/*.json).
  //    First pass loads confirmed token files so ambiguous ui-spec JSON files can match numeric
  //    keys strictly against the canonical normalized token key set (no false positives on spec_rev).
  const tokenFiles = [];
  const inspectCandidates = [];
  const themeRels = [];
  for (const abs of inv.files) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (PACKAGE_SKIP_RE.test(rel)) continue;
    if (THEME_FILE_RE.test(rel) || isUiSpecThemeFile(rel, config)) {
      themeRels.push(rel);
      continue;
    }
    const kind = isCandidateTokenFile(rel, config, verifiedCompilerOutputs);
    if (kind === false) continue;
    if (kind === true) {
      tokenFiles.push(rel);
      continue;
    }
    inspectCandidates.push({ abs, rel });
  }

  const canonicalKeySet = new Set();
  for (const rel of tokenFiles) {
    if (!/^contracts\/tokens/.test(rel)) continue;
    const loaded = readJsonSafe(path.join(repoRoot, rel), rel, { rejectDuplicateKeys: true });
    if (!loaded.ok) continue;
    for (const def of collectTokenDefs(loaded.value, rel)) {
      if (def.normKey) canonicalKeySet.add(def.normKey);
    }
  }

  for (const { abs, rel } of inspectCandidates) {
    const loaded = readJsonSafe(abs, rel, { rejectDuplicateKeys: true });
    if (!loaded.ok) {
      if (TOKEN_BASENAME_RE.test(path.posix.basename(rel))) {
        errors.push(`INV_SINGLE_TOKEN_SOT: ${loaded.error}`);
      }
      continue;
    }
    if (shouldInspectAsTokenDoc(rel, loaded.value, canonicalKeySet)) {
      tokenFiles.push(rel);
    }
  }

  validateThemeFiles(repoRoot, themeRels, errors);

  const optedIn = config?.contracts?.tokens === 'dtcg-extended' || Boolean(config?._hasUiSpecSec) || forbidParallel;
  if (!optedIn && tokenFiles.length <= 1 && themeRels.length === 0 && errors.length === 0) {
    return {
      invariant: 'INV_SINGLE_TOKEN_SOT',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'dtcg-extended/[ui_spec] not opted in and no competing token files or generator forks detected',
      token_files: tokenFiles,
      duplicates: [],
      undeclared_forks: [],
      parallel_token_files: [],
      errors: [],
    };
  }

  // 4. Parse all candidate token files and detect duplicate normalized token keys across files
  //    (keyed by themeBucket + canonicalGroup + normKey so space.md and fontSize.md never collide,
  //    while flat root-level keys in ui-spec docs still match any group carrying the same canonical key).
  const crossFileIndex = new Map();
  const byLeafIndex = new Map(); // `${themeBucket}::${normKey}` -> Map<relPath, def[]>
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

      const cfSlot = `${def.themeBucket}::${def.group}::${def.normKey}`;
      if (!crossFileIndex.has(cfSlot)) crossFileIndex.set(cfSlot, new Map());
      const byFile = crossFileIndex.get(cfSlot);
      if (!byFile.has(rel)) byFile.set(rel, []);
      byFile.get(rel).push(def);

      const leafSlot = `${def.themeBucket}::${def.normKey}`;
      if (!byLeafIndex.has(leafSlot)) byLeafIndex.set(leafSlot, new Map());
      const leafByFile = byLeafIndex.get(leafSlot);
      if (!leafByFile.has(rel)) leafByFile.set(rel, []);
      leafByFile.get(rel).push(def);
    }
  }

  const reportedLeafPairs = new Set();
  for (const [slot, byFile] of [...crossFileIndex.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
    if (byFile.size < 2) continue;
    const entries = [];
    for (const defs of byFile.values()) entries.push(...defs);
    const [themeBucket, group, normKey] = slot.split('::');
    reportedLeafPairs.add(`${themeBucket}::${normKey}`);
    duplicates.push({ scope: 'cross_file', theme_bucket: themeBucket, group, key: normKey, entries });
    const summary = entries.map((d) => `${d.file}:${d.path}=${JSON.stringify(d.value)}`).join(', ');
    errors.push(`INV_SINGLE_TOKEN_SOT: duplicate token "${normKey}" (${themeBucket}/${group}) defined in multiple files: ${summary}`);
  }
  // Catch flat root-level or non-canonical nested ui-spec keys (e.g. chrome.json:
  // {"radiusComposerCard": 22} or {"composer_card": {"radiusComposerCard": "22px"}})
  // colliding with a grouped canonical token of the same leaf key across files, without
  // false-positiving distinct canonical groups (space.md vs fontSize.md).
  for (const [leafSlot, byFile] of [...byLeafIndex.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
    if (byFile.size < 2 || reportedLeafPairs.has(leafSlot)) continue;
    const allDefs = [];
    for (const defs of byFile.values()) allDefs.push(...defs);
    const hasNonCanonicalGroup = allDefs.some((d) => d.group === 'root' || !KNOWN_CANONICAL_GROUPS.has(d.group.split('.')[0]));
    if (!hasNonCanonicalGroup) continue;
    const [themeBucket, normKey] = leafSlot.split('::');
    duplicates.push({ scope: 'cross_file', theme_bucket: themeBucket, group: 'root', key: normKey, entries: allDefs });
    const summary = allDefs.map((d) => `${d.file}:${d.path}=${JSON.stringify(d.value)}`).join(', ');
    errors.push(`INV_SINGLE_TOKEN_SOT: duplicate token "${normKey}" (${themeBucket}/unscoped) defined in multiple files: ${summary}`);
  }

  return {
    invariant: 'INV_SINGLE_TOKEN_SOT',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    token_files: tokenFiles.sort(cmpCodeUnit),
    theme_files: themeRels.sort(cmpCodeUnit),
    duplicates,
    undeclared_forks: undeclaredForks,
    parallel_token_files: parallelCheck.found,
    errors,
  };
}
