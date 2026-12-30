/**
 * W5 Runtime & Cross-Layer Architecture Guards (Pillar 4 / Scena Tier 2).
 *
 * Strictly opt-in, zero-runtime-dep, app-agnostic invariants:
 *   - INV_DISPATCH_OPS_PARITY (`contracts/dispatch_ops.json`): tracks wrapper vs
 *     production call-site utilization across Swift/C#/Go/TS/JS/Kotlin/ArkTS/Rust shells.
 *   - INV_RUNTIME_FLOORS (`contracts/runtime-floors.json` / `[runtime_floors]`):
 *     validates OS/browser/SDK minimum-version declarations against API usages.
 *   - INV_ARCH_BOUNDARIES (`authoritative_layer` + `required_registry_targets` in
 *     `contracts/routes.json`, `contracts/capabilities.json`, `contracts/capabilities/*.json`):
 *     catches shell layer bypasses, missing sibling-platform fixes, and silent route-registry drops.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_SURFACES,
  ALLOWED_AUTHORITATIVE_LAYERS,
  contractsDirRel,
  isManagedOutputPath,
  isUnderContractsDir,
  resolvePaths,
} from './constants.mjs';
import { assertNoSymlinkEscape, inventoryRepo } from './hash.mjs';
import { langForPath, stripComments } from './lexer.mjs';
import { isTestOnlyPath, parseFileSymbolRef } from './ownership.mjs';
import { parseToml } from './toml.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe } from './utils.mjs';

const DISPATCH_TOP_KEYS = new Set(['schema_version', 'strict', 'ops']);
const DISPATCH_OP_KEYS = new Set(['op', 'namespace', 'owner', 'required_platforms', 'description']);
const DISPATCH_OP_RE = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*$/;

const RF_TOP_KEYS = new Set(['schema_version', 'rules']);
const RF_RULE_KEYS = new Set([
  'id',
  'platform',
  'api_symbol',
  'api_pattern',
  'scan_paths',
  'exclude_paths',
  'manifest_file',
  'manifest_format',
  'manifest_key',
  'version_pattern',
  'min_version',
  'always_check',
  'reason',
]);
const RF_FORMATS = new Set(['json', 'webext-gecko', 'toml', 'plist', 'gradle', 'package-swift', 'text']);
const RF_ID_RE = /^[a-z0-9][a-z0-9._-]{1,79}$/;
const REGEX_MAX_LEN = 256;

const SOURCE_CODE_EXT_RE = /\.(?:swift|m|mm|cs|go|ts|tsx|mts|cts|js|jsx|mjs|cjs|ets|kt|kts|rs)$/i;
const BRIDGE_FILE_RE = /(?:bridge|service|kernel|client|abi|interop|core)\.[a-z0-9]+$/i;
const DISPATCH_CALL_RE = /\b(?:spina_kernel_dispatch|CallDispatch|Dispatch|dispatch)\s*\(/;
const CSHARP_NON_METHOD_KEYWORDS = new Set([
  'if', 'for', 'foreach', 'while', 'switch', 'return', 'new', 'catch', 'using', 'throw', 'await', 'typeof', 'nameof', 'lock', 'when', 'where',
]);
const DECL_PREV_KW_RE = /\b(?:func|fun|class|struct|interface|enum|protocol|type|new|override|virtual|static|public|private|internal|protected|async|extern|export|function)\s*$/;
const REGISTRY_TARGET_KEYS = new Set(['platform', 'file', 'symbol', 'token', 'case_token', 'forbid_default_fallback']);

function normPosix(rel) {
  return path.posix.normalize(String(rel ?? '').replace(/\\/g, '/')).replace(/^\.\//, '').replace(/\/+$/, '');
}

function isSafeRepoRel(rel) {
  if (typeof rel !== 'string' || rel.trim() === '' || rel !== rel.trim()) return false;
  if (rel.includes('\\') || rel.includes('\0') || rel.startsWith('/') || rel.startsWith('-')) return false;
  if (path.isAbsolute(rel) || path.win32.isAbsolute(rel) || /^[a-zA-Z]:/.test(rel)) return false;
  return !rel.split('/').some((seg) => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === '.git');
}

function escapeRe(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function compileSafeRegex(pat, flags = '') {
  if (typeof pat !== 'string' || pat.length === 0 || pat.length > REGEX_MAX_LEN) {
    return { ok: false, error: `pattern must be a non-empty string <= ${REGEX_MAX_LEN} chars` };
  }
  try {
    return { ok: true, rx: new RegExp(pat, flags) };
  } catch (err) {
    return { ok: false, error: `invalid regex "${pat}": ${err.message}` };
  }
}

function globMatch(rel, pattern) {
  const normP = normPosix(pattern);
  let re = '^';
  for (let i = 0; i < normP.length; i++) {
    const ch = normP[i];
    if (ch === '*' && normP[i + 1] === '*') {
      re += '.*';
      i++;
      if (normP[i + 1] === '/') i++;
    } else if (ch === '*') {
      re += '[^/]*';
    } else if (ch === '?') {
      re += '[^/]';
    } else {
      re += escapeRe(ch);
    }
  }
  re += '$';
  try { return new RegExp(re).test(rel); } catch { return false; }
}

function listRelFiles(repoRoot, inventory) {
  const inv = inventory ?? inventoryRepo(repoRoot);
  return {
    files: inv.files.map((abs) => path.relative(repoRoot, abs).split(path.sep).join('/')).sort(cmpCodeUnit),
    readErrors: inv.readErrors ?? [],
  };
}

function isPlatformSourceFile(rel, platform, config) {
  const p = resolvePaths(config);
  if (isManagedOutputPath(rel, config) || isUnderContractsDir(rel, config) || isTestOnlyPath(rel)) return false;
  if (rel.startsWith(`${p.core}/`) || rel.startsWith(`${p.core_rt}/`) || rel.startsWith(`${p.daemon}/`)) return false;
  if (!SOURCE_CODE_EXT_RE.test(rel)) return false;
  const globs = config?.ui_surfaces?.[platform];
  // Always keep platform-root discovery active so UI-only ui_surfaces globs never hide bridge/service files.
  if (Array.isArray(globs) && globs.length > 0 && globs.some((g) => globMatch(rel, g))) return true;
  if (platform === 'macos' || platform === 'ios') {
    if (!rel.startsWith(`${p.apple}/`) && !rel.startsWith(`${platform}/`)) return false;
    const segs = rel.split('/').slice(0, -1).map((s) => s.toLowerCase());
    if (platform === 'macos' && segs.includes('ios')) return false;
    if (platform === 'ios' && segs.includes('macos')) return false;
    return true;
  }
  const root = p[platform] ?? platform;
  return rel.startsWith(`${root}/`);
}

function stripFileComments(rel, raw) {
  const lang = langForPath(rel);
  return { lang, stripped: stripComments(raw, { lang }) };
}

function maskLiteralsPreserveOffsets(src, literals) {
  if (literals.length === 0) return src;
  let out = '';
  let pos = 0;
  for (const lit of literals) {
    out += src.slice(pos, lit.start);
    const raw = src.slice(lit.start, lit.end);
    out += raw[0] + raw.slice(1, -1).replace(/[^\n]/g, ' ') + (raw.length > 1 ? raw[raw.length - 1] : '');
    pos = lit.end;
  }
  out += src.slice(pos);
  return out;
}

/** Collect quoted string literal spans with exact start/end offsets from comment-stripped source. */
function findStringLiterals(src) {
  const out = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      const q = ch;
      const start = i++;
      let val = '';
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n && q !== '`') {
          const esc = src[i + 1];
          val += esc === 'n' ? '\n' : esc === 'r' ? '\r' : esc === 't' ? '\t' : esc;
          i += 2;
          continue;
        }
        if (src[i] === q) {
          i++;
          break;
        }
        if (src[i] === '\n' && q !== '`') break;
        val += src[i++];
      }
      out.push({ start, end: i, value: val });
      continue;
    }
    i++;
  }
  return out;
}

/** Find expression-bodied method signature (e.g. C# `public Task Foo() => Dispatch("op");`) enclosing `offset`. */
function findExpressionBodyMethod(src, offset, lang) {
  if (lang !== 'csharp' && lang !== 'kotlin' && lang !== 'ts' && lang !== 'js') return null;
  const stmtStart = Math.max(0, src.lastIndexOf(';', offset - 1) + 1, src.lastIndexOf('}', offset - 1) + 1, src.lastIndexOf('{', offset - 1) + 1);
  const before = src.slice(stmtStart, offset);
  const arrowIdx = before.lastIndexOf('=>');
  if (arrowIdx < 0) return null;
  const sig = before.slice(0, arrowIdx).replace(/\s+/g, ' ').trim();
  const m = /\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:where\b[^{]*)?(?::[^{=]+)?$/.exec(sig);
  if (!m || CSHARP_NON_METHOD_KEYWORDS.has(m[1])) return null;
  const localIdx = before.slice(0, arrowIdx).lastIndexOf(m[1]);
  return { name: m[1], defOffset: localIdx >= 0 ? stmtStart + localIdx : stmtStart };
}

/** True when a string literal at `lit.start` participates in a dispatch call expression (rejects inert constants). */
function literalInDispatchCall(codeOnly, lit) {
  const stmtStart = Math.max(0, codeOnly.lastIndexOf(';', lit.start - 1) + 1, codeOnly.lastIndexOf('{', lit.start - 1) + 1, codeOnly.lastIndexOf('}', lit.start - 1) + 1);
  const callPrefix = codeOnly.slice(stmtStart, lit.start);
  return DISPATCH_CALL_RE.test(callPrefix);
}

/** Find the nearest enclosing named function/method definition around `offset` using brace depth. */
function findEnclosingFunction(src, offset, lang) {
  const exprFn = findExpressionBodyMethod(src, offset, lang);
  if (exprFn) return exprFn;
  const before = src.slice(0, offset);
  let depth = 0;
  let openBraceIdx = -1;
  // Walk backward to locate the innermost unmatched '{'.
  for (let i = before.length - 1; i >= 0; i--) {
    const c = before[i];
    if (c === '}') depth++;
    else if (c === '{') {
      if (depth === 0) { openBraceIdx = i; break; }
      depth--;
    }
  }
  if (openBraceIdx < 0) return null;
  let headerStart = Math.max(0, openBraceIdx - 600);
  // Stop at the end of any prior statement/block so previous methods never bleed into this signature.
  const prevClose = Math.max(before.lastIndexOf('}', openBraceIdx - 1), before.lastIndexOf(';', openBraceIdx - 1), before.lastIndexOf('{', openBraceIdx - 1));
  if (prevClose >= headerStart) headerStart = prevClose + 1;
  const headerSlice = before.slice(headerStart, openBraceIdx);
  const headerLines = headerSlice.split('\n');
  // Inspect up to 12 lines immediately preceding '{' (handles multiline C#/Swift/Go signatures).
  const sig = headerLines.slice(-12).join(' ').replace(/\s+/g, ' ').trim();
  const tryMatchLast = (rx, groupIdx = 1) => {
    const grx = new RegExp(rx.source, rx.flags.includes('g') ? rx.flags : `${rx.flags}g`);
    let last = null;
    let m;
    while ((m = grx.exec(sig)) !== null) {
      if (m[groupIdx]) last = m[groupIdx];
    }
    return last;
  };
  let name = null;
  if (lang === 'swift') {
    name = tryMatchLast(/\bfunc\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]/);
  } else if (lang === 'go') {
    name = tryMatchLast(/\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*[(\[]/);
  } else if (lang === 'kotlin') {
    name = tryMatchLast(/\bfun\s+(?:<[^>]*>\s*)?(?:[A-Za-z0-9_.]+\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
  } else if (lang === 'rust') {
    name = tryMatchLast(/\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]/);
  } else if (lang === 'csharp' || lang === 'c') {
    const m = /\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:where\b[^{]*)?$/.exec(sig);
    if (m && !CSHARP_NON_METHOD_KEYWORDS.has(m[1])) name = m[1];
  } else {
    name = tryMatchLast(/\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]/)
      ?? tryMatchLast(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?::[^{=]+)?$/);
    if (name && CSHARP_NON_METHOD_KEYWORDS.has(name)) name = null;
  }
  if (!name) return null;
  // Locate the declaration offset of `name` inside `headerSlice` so self-definition isn't counted as a caller.
  const localIdx = headerSlice.lastIndexOf(name);
  const absIdx = localIdx >= 0 ? headerStart + localIdx : openBraceIdx;
  return { name, defOffset: absIdx };
}

function hasExternalCallToMethod(methodName, defFile, defOffset, parsedFiles) {
  const rx = new RegExp(`\\b${escapeRe(methodName)}\\s*\\(`, 'g');
  for (const pf of parsedFiles) {
    rx.lastIndex = 0;
    let m;
    while ((m = rx.exec(pf.codeOnly)) !== null) {
      if (pf.rel === defFile && Math.abs(m.index - defOffset) <= 2) continue;
      const prefix = pf.codeOnly.slice(Math.max(0, m.index - 40), m.index);
      if (DECL_PREV_KW_RE.test(prefix)) continue;
      if (pf.lang === 'csharp' && /\b(?:override|virtual|static|public|private|internal|protected|async|extern)\s+[A-Za-z0-9_<>,.?\[\]]+\s+$/.test(prefix)) continue;
      return true;
    }
  }
  return false;
}

/**
 * Invariant `INV_DISPATCH_OPS_PARITY`: evaluate `contracts/dispatch_ops.json`
 * wrapper & production call-site coverage across Swift/C#/Go/TS/JS/Kotlin/ArkTS/Rust shells.
 */
export function checkDispatchOps(repoRoot, config, { mode = 'dev', inventory = null, ctx = null } = {}) {
  const rel = `${contractsDirRel(config)}/dispatch_ops.json`;
  const abs = path.join(repoRoot, rel);
  let exists = false;
  try {
    fs.lstatSync(abs);
    exists = true;
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      return { invariant: 'INV_DISPATCH_OPS_PARITY', ok: false, verdict: 'FAIL', errors: [`INV_DISPATCH_OPS_PARITY: ${err.message}`], warnings: [], total_ops: 0, platforms: {} };
    }
  }
  if (!exists) {
    return {
      invariant: 'INV_DISPATCH_OPS_PARITY',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: `no ${rel} present`,
      total_ops: 0,
      platforms: {},
      warnings: [],
      errors: [],
    };
  }
  const errors = [];
  const warnings = [];
  try { assertNoSymlinkEscape(repoRoot, abs); } catch (err) {
    return { invariant: 'INV_DISPATCH_OPS_PARITY', ok: false, verdict: 'FAIL', total_ops: 0, platforms: {}, warnings, errors: [`INV_DISPATCH_OPS_PARITY: ${err.message}`] };
  }
  const loaded = readJsonSafe(abs, rel, { requireObject: true, rejectDuplicateKeys: true });
  if (!loaded.ok) {
    return { invariant: 'INV_DISPATCH_OPS_PARITY', ok: false, verdict: 'FAIL', total_ops: 0, platforms: {}, warnings, errors: [`INV_DISPATCH_OPS_PARITY: ${loaded.error}`] };
  }
  const doc = loaded.value;
  for (const k of Object.keys(doc)) {
    if (!DISPATCH_TOP_KEYS.has(k)) errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): unknown top-level key "${k}"`);
  }
  if (doc.schema_version !== 1) {
    errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): schema_version must be 1 (got ${JSON.stringify(doc.schema_version)})`);
  }
  if (Object.hasOwn(doc, 'strict') && typeof doc.strict !== 'boolean') {
    errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): strict must be a boolean`);
  }
  if (!Array.isArray(doc.ops) || doc.ops.length === 0) {
    errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): ops must be a non-empty array`);
    return { invariant: 'INV_DISPATCH_OPS_PARITY', ok: false, verdict: 'FAIL', total_ops: 0, platforms: {}, warnings, errors };
  }

  const ops = [];
  const seenOps = new Set();
  for (let i = 0; i < doc.ops.length; i++) {
    const it = doc.ops[i];
    if (!isPlainObject(it)) { errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): ops[${i}] must be an object`); continue; }
    for (const k of Object.keys(it)) {
      if (!DISPATCH_OP_KEYS.has(k)) errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): unknown key "${k}" in ops[${i}]`);
    }
    if (typeof it.op !== 'string' || !DISPATCH_OP_RE.test(it.op)) {
      errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): invalid op name ${JSON.stringify(it.op)} at ops[${i}]`);
      continue;
    }
    if (seenOps.has(it.op)) {
      errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): duplicate op "${it.op}"`);
      continue;
    }
    seenOps.add(it.op);
    if (typeof it.namespace !== 'string' || it.namespace.trim() === '') {
      errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): op "${it.op}" requires non-empty namespace`);
    }
    if (!ALLOWED_AUTHORITATIVE_LAYERS.includes(it.owner)) {
      errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): op "${it.op}" owner must be one of ${ALLOWED_AUTHORITATIVE_LAYERS.join(', ')}`);
    }
    if (!Array.isArray(it.required_platforms) || it.required_platforms.length === 0) {
      errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): op "${it.op}" required_platforms must be a non-empty array`);
      continue;
    }
    const reqPlats = [];
    for (const pl of it.required_platforms) {
      if (!ALL_SURFACES.includes(pl)) {
        errors.push(`INV_DISPATCH_OPS_PARITY (${rel}): op "${it.op}" has unknown platform "${pl}"`);
      } else if (!reqPlats.includes(pl)) {
        reqPlats.push(pl);
      }
    }
    ops.push({ op: it.op, namespace: it.namespace, owner: it.owner, required_platforms: reqPlats });
  }
  if (errors.length > 0) {
    return { invariant: 'INV_DISPATCH_OPS_PARITY', ok: false, verdict: 'FAIL', total_ops: ops.length, platforms: {}, warnings, errors };
  }

  const { files, readErrors } = listRelFiles(repoRoot, inventory);
  errors.push(...readErrors.map((e) => `INV_DISPATCH_OPS_PARITY: ${e}`));
  const opSet = new Set(ops.map((o) => o.op));
  const enabledPlatforms = new Set(config?.platforms ?? []);
  const referencedPlatforms = [...new Set(ops.flatMap((o) => o.required_platforms).filter((pl) => enabledPlatforms.has(pl)))].sort(cmpCodeUnit);
  const strict = doc.strict === true || mode === 'release' || mode === 'pr';
  const platformReport = {};

  for (const plat of referencedPlatforms) {
    const platFiles = files.filter((f) => isPlatformSourceFile(f, plat, config));
    const parsedFiles = [];
    for (const pfRel of platFiles) {
      try {
        const pfAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, pfRel));
        const raw = ctx ? ctx.readText(pfAbs) : fs.readFileSync(pfAbs, 'utf8');
        const { lang, stripped } = stripFileComments(pfRel, raw);
        const literals = findStringLiterals(stripped);
        const codeOnly = maskLiteralsPreserveOffsets(stripped, literals);
        const isBridge = BRIDGE_FILE_RE.test(path.posix.basename(pfRel)) || DISPATCH_CALL_RE.test(codeOnly);
        parsedFiles.push({ rel: pfRel, lang, stripped, codeOnly, literals, isBridge });
      } catch (err) {
        errors.push(`INV_DISPATCH_OPS_PARITY: failed reading "${pfRel}": ${err.message}`);
      }
    }

    const reqOps = ops.filter((o) => o.required_platforms.includes(plat)).map((o) => o.op).sort(cmpCodeUnit);
    const wrappedSet = new Set();
    const calledSet = new Set();
    for (const pf of parsedFiles) {
      for (const lit of pf.literals) {
        if (!opSet.has(lit.value)) continue;
        // Require the op literal to flow into a dispatch call (never credit inert constants/strings).
        const inDispatch = literalInDispatchCall(pf.codeOnly, lit);
        if (!inDispatch) continue;
        wrappedSet.add(lit.value);
        if (pf.isBridge) {
          const fn = findEnclosingFunction(pf.codeOnly, lit.start, pf.lang);
          // Fail closed: unrecognized bridge wrapper signatures stay wrapped_unused until callers are verified.
          if (fn && hasExternalCallToMethod(fn.name, pf.rel, fn.defOffset, parsedFiles)) {
            calledSet.add(lit.value);
          }
        } else {
          calledSet.add(lit.value);
        }
      }
    }

    const wrappedOps = reqOps.filter((op) => wrappedSet.has(op));
    const calledOps = reqOps.filter((op) => calledSet.has(op));
    const wrappedUnused = wrappedOps.filter((op) => !calledSet.has(op));
    const unwrapped = reqOps.filter((op) => !wrappedSet.has(op));
    const total = reqOps.length;
    platformReport[plat] = {
      required_count: total,
      wrapped_count: wrappedOps.length,
      called_count: calledOps.length,
      wrapped_ratio: `${wrappedOps.length}/${total}`,
      called_ratio: `${calledOps.length}/${total}`,
      wrapped_ops: wrappedOps,
      called_ops: calledOps,
      wrapped_unused: wrappedUnused,
      unwrapped,
    };

    if (unwrapped.length > 0 || wrappedUnused.length > 0) {
      const msg = `INV_DISPATCH_OPS_PARITY [${plat}]: wrapped=${wrappedOps.length}/${total}, called=${calledOps.length}/${total}`
        + (unwrapped.length > 0 ? `; unwrapped=[${unwrapped.slice(0, 8).join(', ')}${unwrapped.length > 8 ? ', ...' : ''}]` : '')
        + (wrappedUnused.length > 0 ? `; wrapped_unused=[${wrappedUnused.slice(0, 8).join(', ')}${wrappedUnused.length > 8 ? ', ...' : ''}]` : '');
      if (strict) errors.push(msg);
      else warnings.push(msg);
    }
  }

  return {
    invariant: 'INV_DISPATCH_OPS_PARITY',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    contract: rel,
    strict,
    total_ops: ops.length,
    platforms: platformReport,
    warnings,
    errors,
  };
}

function parseVersionTuple(raw) {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.trim().replace(/^(?:>=|<=|>|<|=|\^|~|v)+/i, '').trim();
  const m = /^(\d+(?:\.\d+)*)(?:-([A-Za-z0-9.]+))?$/.exec(cleaned);
  if (!m) return null;
  return {
    nums: m[1].split('.').map((s) => Number.parseInt(s, 10)),
    pre: m[2] ?? null,
  };
}

/** Compare two dotted version strings (-1 if a < b, 0 if equal, 1 if a > b, null if unparseable). */
export function compareVersions(actual, required) {
  const va = parseVersionTuple(actual);
  const vb = parseVersionTuple(required);
  if (!va || !vb) return null;
  const len = Math.max(va.nums.length, vb.nums.length);
  for (let i = 0; i < len; i++) {
    const x = va.nums[i] ?? 0;
    const y = vb.nums[i] ?? 0;
    if (x < y) return -1;
    if (x > y) return 1;
  }
  if (va.pre && !vb.pre) return -1;
  if (!va.pre && vb.pre) return 1;
  if (va.pre && vb.pre && va.pre !== vb.pre) return cmpCodeUnit(va.pre, vb.pre);
  return 0;
}

function readDotPath(obj, dotPath) {
  if (typeof dotPath !== 'string' || !dotPath) return undefined;
  let cur = obj;
  for (const seg of dotPath.split('.')) {
    if (!isPlainObject(cur) || !Object.hasOwn(cur, seg)) return undefined;
    cur = cur[seg];
  }
  return cur;
}

function extractManifestVersion(repoRoot, rule) {
  const mRel = normPosix(rule.manifest_file);
  const mAbs = path.join(repoRoot, mRel);
  try { assertNoSymlinkEscape(repoRoot, mAbs); } catch (err) {
    return { ok: false, error: `manifest "${mRel}": ${err.message}` };
  }
  if (!fs.existsSync(mAbs)) return { ok: false, error: `manifest file missing: "${mRel}"` };
  const format = rule.manifest_format ?? (mRel.endsWith('.json') ? 'json' : mRel.endsWith('.toml') ? 'toml' : mRel.endsWith('.plist') ? 'plist' : mRel.endsWith('.gradle') || mRel.endsWith('.kts') ? 'gradle' : path.posix.basename(mRel) === 'Package.swift' ? 'package-swift' : 'text');
  if (format === 'json' || format === 'webext-gecko') {
    const loaded = readJsonSafe(mAbs, mRel, { requireObject: true });
    if (!loaded.ok) return { ok: false, error: loaded.error };
    const key = rule.manifest_key ?? (format === 'webext-gecko' ? 'browser_specific_settings.gecko.strict_min_version' : '');
    const val = readDotPath(loaded.value, key);
    if (val === undefined || val === null || (typeof val !== 'string' && typeof val !== 'number')) {
      return { ok: false, error: `key "${key}" missing or non-scalar in "${mRel}"` };
    }
    return { ok: true, version: String(val), key };
  }
  const raw = fs.readFileSync(mAbs, 'utf8');
  if (format === 'toml') {
    let parsed;
    try { parsed = parseToml(raw); } catch (err) { return { ok: false, error: `failed parsing TOML "${mRel}": ${err.message}` }; }
    const val = readDotPath(parsed, rule.manifest_key);
    if (val === undefined || val === null || (typeof val !== 'string' && typeof val !== 'number')) {
      return { ok: false, error: `key "${rule.manifest_key}" missing or non-scalar in "${mRel}"` };
    }
    return { ok: true, version: String(val), key: rule.manifest_key };
  }
  if (format === 'plist') {
    const key = rule.manifest_key ?? 'LSMinimumSystemVersion';
    const rx = new RegExp(`<key>\\s*${escapeRe(key)}\\s*</key>\\s*<string>\\s*([^<]+?)\\s*</string>`);
    const m = rx.exec(raw);
    return m ? { ok: true, version: m[1].trim(), key } : { ok: false, error: `plist key "${key}" not found in "${mRel}"` };
  }
  if (format === 'gradle') {
    const key = rule.manifest_key ?? 'minSdk';
    const rx = new RegExp(`\\b${escapeRe(key)}(?:Version)?\\s*(?:=|\\s)\\s*["']?([0-9]+(?:\\.[0-9]+)*)["']?`);
    const m = rx.exec(raw);
    return m ? { ok: true, version: m[1], key } : { ok: false, error: `gradle key "${key}" not found in "${mRel}"` };
  }
  if (format === 'package-swift') {
    const key = rule.manifest_key ?? 'macOS';
    const rx = new RegExp(`\\.${escapeRe(key)}\\s*\\(\\s*\\.v([0-9]+(?:_[0-9]+)*|\\d+(?:\\.\\d+)*)\\s*\\)`);
    const m = rx.exec(raw);
    return m ? { ok: true, version: m[1].replace(/_/g, '.'), key } : { ok: false, error: `Package.swift platform ".${key}(.v...)" not found in "${mRel}"` };
  }
  if (format === 'text') {
    const rxRes = compileSafeRegex(rule.version_pattern, 'm');
    if (!rxRes.ok) return { ok: false, error: `invalid version_pattern: ${rxRes.error}` };
    const m = rxRes.rx.exec(raw);
    if (!m || !m[1]) return { ok: false, error: `version_pattern did not match in "${mRel}"` };
    return { ok: true, version: m[1].trim(), key: rule.version_pattern };
  }
  return { ok: false, error: `unsupported manifest_format "${format}"` };
}

/**
 * Invariant `INV_RUNTIME_FLOORS`: enforce OS/browser/SDK minimum-version floors
 * declared in `contracts/runtime-floors.json` (catches `claviger#11`).
 */
export function checkRuntimeFloors(repoRoot, config, { inventory = null, ctx = null } = {}) {
  const rfCfg = config?.runtime_floors ?? {};
  if (rfCfg.enabled === false) {
    return {
      invariant: 'INV_RUNTIME_FLOORS',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: '[runtime_floors] disabled in spina.toml',
      rules: [],
      warnings: [],
      errors: [],
    };
  }
  const rel = normPosix(rfCfg.contract ?? `${contractsDirRel(config)}/runtime-floors.json`);
  const abs = path.join(repoRoot, rel);
  let exists = false;
  try {
    fs.lstatSync(abs);
    exists = true;
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      return { invariant: 'INV_RUNTIME_FLOORS', ok: false, verdict: 'FAIL', rules: [], warnings: [], errors: [`INV_RUNTIME_FLOORS: ${err.message}`] };
    }
  }
  if (!exists) {
    if (rfCfg.enabled === true) {
      return {
        invariant: 'INV_RUNTIME_FLOORS',
        ok: false,
        verdict: 'FAIL',
        rules: [],
        warnings: [],
        errors: [`INV_RUNTIME_FLOORS: [runtime_floors] enabled but missing "${rel}"`],
      };
    }
    return {
      invariant: 'INV_RUNTIME_FLOORS',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: `no ${rel} present`,
      rules: [],
      warnings: [],
      errors: [],
    };
  }

  const errors = [];
  const warnings = [];
  try { assertNoSymlinkEscape(repoRoot, abs); } catch (err) {
    return { invariant: 'INV_RUNTIME_FLOORS', ok: false, verdict: 'FAIL', rules: [], warnings, errors: [`INV_RUNTIME_FLOORS: ${err.message}`] };
  }
  const loaded = readJsonSafe(abs, rel, { requireObject: true, rejectDuplicateKeys: true });
  if (!loaded.ok) {
    return { invariant: 'INV_RUNTIME_FLOORS', ok: false, verdict: 'FAIL', rules: [], warnings, errors: [`INV_RUNTIME_FLOORS: ${loaded.error}`] };
  }
  const doc = loaded.value;
  for (const k of Object.keys(doc)) {
    if (!RF_TOP_KEYS.has(k)) errors.push(`INV_RUNTIME_FLOORS (${rel}): unknown top-level key "${k}"`);
  }
  if (doc.schema_version !== 1) {
    errors.push(`INV_RUNTIME_FLOORS (${rel}): schema_version must be 1 (got ${JSON.stringify(doc.schema_version)})`);
  }
  if (!Array.isArray(doc.rules) || doc.rules.length === 0) {
    errors.push(`INV_RUNTIME_FLOORS (${rel}): rules must be a non-empty array`);
    return { invariant: 'INV_RUNTIME_FLOORS', ok: false, verdict: 'FAIL', rules: [], warnings, errors };
  }

  const { files, readErrors } = listRelFiles(repoRoot, inventory);
  errors.push(...readErrors.map((e) => `INV_RUNTIME_FLOORS: ${e}`));
  const seenIds = new Set();
  const ruleResults = [];

  for (let i = 0; i < doc.rules.length; i++) {
    const r = doc.rules[i];
    if (!isPlainObject(r)) { errors.push(`INV_RUNTIME_FLOORS (${rel}): rules[${i}] must be an object`); continue; }
    for (const k of Object.keys(r)) {
      if (!RF_RULE_KEYS.has(k)) errors.push(`INV_RUNTIME_FLOORS (${rel}): unknown key "${k}" in rules[${i}]`);
    }
    if (typeof r.id !== 'string' || !RF_ID_RE.test(r.id)) {
      errors.push(`INV_RUNTIME_FLOORS (${rel}): invalid rule id ${JSON.stringify(r.id)}`);
      continue;
    }
    if (seenIds.has(r.id)) { errors.push(`INV_RUNTIME_FLOORS (${rel}): duplicate rule id "${r.id}"`); continue; }
    seenIds.add(r.id);
    if (Object.hasOwn(r, 'platform') && !ALL_SURFACES.includes(r.platform)) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: unknown platform "${r.platform}"`);
      continue;
    }
    if (Object.hasOwn(r, 'manifest_format') && !RF_FORMATS.has(r.manifest_format)) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: invalid manifest_format "${r.manifest_format}"`);
      continue;
    }
    if (!parseVersionTuple(String(r.min_version ?? ''))) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: invalid min_version ${JSON.stringify(r.min_version)}`);
      continue;
    }
    if (!isSafeRepoRel(r.manifest_file)) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: invalid manifest_file ${JSON.stringify(r.manifest_file)}`);
      continue;
    }
    if (!r.always_check && !r.api_symbol && !r.api_pattern) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: must declare api_symbol, api_pattern, or always_check=true`);
      continue;
    }
    if (!r.always_check && (!Array.isArray(r.scan_paths) || r.scan_paths.length === 0 || !r.scan_paths.every(isSafeRepoRel))) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: scan_paths must be a non-empty array of safe repo-relative paths`);
      continue;
    }
    const apiRx = r.api_symbol
      ? { ok: true, rx: new RegExp(`\\b${escapeRe(String(r.api_symbol))}\\b`) }
      : (r.api_pattern ? compileSafeRegex(r.api_pattern) : null);
    if (apiRx && !apiRx.ok) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: invalid api_pattern: ${apiRx.error}`);
      continue;
    }

    let triggered = Boolean(r.always_check);
    const hits = [];
    if (!triggered && apiRx) {
      const excludes = Array.isArray(r.exclude_paths) ? r.exclude_paths.map(normPosix) : [];
      const scanRoots = r.scan_paths.map(normPosix);
      for (const sp of scanRoots) {
        try { assertNoSymlinkEscape(repoRoot, path.join(repoRoot, sp)); } catch (err) {
          errors.push(`INV_RUNTIME_FLOORS [${r.id}]: scan_path "${sp}": ${err.message}`);
        }
      }
      const candidates = files.filter((f) => (
        !isTestOnlyPath(f)
        && !f.toLowerCase().endsWith('.md')
        && scanRoots.some((sr) => f === sr || f.startsWith(`${sr}/`))
        && !excludes.some((ex) => f === ex || f.startsWith(`${ex}/`))
      ));
      for (const f of candidates) {
        try {
          const fAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, f));
          const raw = ctx ? ctx.readText(fAbs) : fs.readFileSync(fAbs, 'utf8');
          const { stripped } = stripFileComments(f, raw);
          if (apiRx.rx.test(stripped)) {
            triggered = true;
            const lines = stripped.split(/\r?\n/);
            const lineIdx = lines.findIndex((ln) => apiRx.rx.test(ln));
            hits.push(`${f}:${lineIdx >= 0 ? lineIdx + 1 : 1}`);
          }
        } catch (err) {
          errors.push(`INV_RUNTIME_FLOORS [${r.id}]: failed reading "${f}": ${err.message}`);
        }
      }
    }

    if (!triggered) {
      ruleResults.push({ id: r.id, triggered: false, ok: true, min_version: String(r.min_version), actual_version: null, hits: [] });
      continue;
    }
    const ver = extractManifestVersion(repoRoot, r);
    if (!ver.ok) {
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: ${ver.error} (triggered by ${hits[0] ?? 'always_check'})`);
      ruleResults.push({ id: r.id, triggered: true, ok: false, min_version: String(r.min_version), actual_version: null, hits });
      continue;
    }
    const cmp = compareVersions(ver.version, String(r.min_version));
    if (cmp === null || cmp < 0) {
      const detail = cmp === null ? 'unparseable version' : `below required floor ${r.min_version}`;
      errors.push(`INV_RUNTIME_FLOORS [${r.id}]: ${r.manifest_file} (${ver.key}) has version "${ver.version}" (${detail}; triggered by ${hits[0] ?? 'always_check'}${r.reason ? `; ${r.reason}` : ''})`);
      ruleResults.push({ id: r.id, triggered: true, ok: false, min_version: String(r.min_version), actual_version: ver.version, hits });
    } else {
      ruleResults.push({ id: r.id, triggered: true, ok: true, min_version: String(r.min_version), actual_version: ver.version, hits });
    }
  }

  return {
    invariant: 'INV_RUNTIME_FLOORS',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    contract: rel,
    rules: ruleResults,
    warnings,
    errors,
  };
}

/** Extract brace-delimited block for `symbolName` (enum/switch/class/struct/func/const/object). */
function extractSymbolBlock(stripped, symbolName) {
  const rx = new RegExp(`\\b(?:enum|switch|struct|class|interface|object|func|fun|fn|const|let|var|export)\\b[^\\n{]{0,120}\\b${escapeRe(symbolName)}\\b|\\b${escapeRe(symbolName)}\\s*(?::|=|\\{)`, 'g');
  const m = rx.exec(stripped);
  if (!m) return null;
  const openIdx = stripped.indexOf('{', m.index);
  if (openIdx < 0) return null;
  let depth = 0;
  for (let i = openIdx; i < stripped.length; i++) {
    if (stripped[i] === '{') depth++;
    else if (stripped[i] === '}') {
      depth--;
      if (depth === 0) return stripped.slice(openIdx, i + 1);
    }
  }
  return stripped.slice(openIdx);
}

function hasRouteRegistrationToken(text, token) {
  const t = escapeRe(token);
  // Strict registration contexts only — never credit arbitrary quoted args such as print("board").
  const patterns = [
    new RegExp(`\\bcase\\s+(?:[A-Za-z0-9_]+)?\\.${t}\\b`),
    new RegExp(`\\bcase\\s+["'\`]${t}["'\`]`),
    new RegExp(`\\bcase\\s+${t}\\s*:`),
    new RegExp(`["'\`]${t}["'\`]\\s*(?::|=>)`),
    new RegExp(`\\.${t}\\s*(?:=>|:|\\{|,)`),
    new RegExp(`\\b(?:register|registerRoute|registerPane|registerTab|registerScreen|addRoute|addPane|route|pane)\\s*\\(\\s*["'\`]${t}["'\`]`, 'i'),
  ];
  return patterns.some((rx) => rx.test(text));
}

function collectArchEntries(repoRoot, config, errors) {
  const cDir = contractsDirRel(config);
  const routesRel = normPosix(config?.ownership?.routes_file ?? `${cDir}/routes.json`);
  const capLedgerRel = `${cDir}/capabilities.json`;
  const capDirRel = normPosix(config?.ownership?.capabilities_dir ?? `${cDir}/capabilities`);
  const entries = [];
  let hasOptIn = false;

  const inspectFile = (rel, sourceKind) => {
    const abs = path.join(repoRoot, rel);
    if (!fs.existsSync(abs)) return;
    try { assertNoSymlinkEscape(repoRoot, abs); } catch (err) {
      errors.push(`INV_ARCH_BOUNDARIES (${rel}): ${err.message}`);
      return;
    }
    const loaded = readJsonSafe(abs, rel, { requireObject: false, rejectDuplicateKeys: true });
    if (!loaded.ok) { errors.push(`INV_ARCH_BOUNDARIES (${rel}): ${loaded.error}`); return; }
    const doc = loaded.value;
    if (sourceKind === 'routes') {
      const routeItems = Array.isArray(doc)
        ? doc.map((r) => ({ id: isPlainObject(r) ? String(r.id ?? r.name ?? '') : '', raw: r }))
        : (isPlainObject(doc) && Array.isArray(doc.routes)
            ? doc.routes.map((r) => ({ id: isPlainObject(r) ? String(r.id ?? r.name ?? '') : '', raw: r }))
            : (isPlainObject(doc)
                ? Object.entries(doc)
                    .filter(([k]) => !k.startsWith('$') && k !== 'schema' && k !== 'schema_version' && k !== 'version')
                    .map(([k, v]) => ({ id: isPlainObject(v) && typeof v.id === 'string' && v.id.trim() ? v.id.trim() : k, raw: v }))
                : []));
      for (const { id, raw: r } of routeItems) {
        if (!isPlainObject(r)) continue;
        if (!Object.hasOwn(r, 'authoritative_layer') && !Object.hasOwn(r, 'required_registry_targets')) continue;
        hasOptIn = true;
        entries.push({ kind: 'route', source: rel, id, raw: r });
      }
      return;
    }
    const list = sourceKind === 'cap_ledger'
      ? (isPlainObject(doc) && Array.isArray(doc.capabilities) ? doc.capabilities : [])
      : (isPlainObject(doc) ? [doc] : []);
    for (const c of list) {
      if (!isPlainObject(c)) continue;
      if (!Object.hasOwn(c, 'authoritative_layer') && !Object.hasOwn(c, 'required_registry_targets')) continue;
      hasOptIn = true;
      entries.push({ kind: 'capability', source: rel, id: String(c.id ?? ''), raw: c });
    }
  };

  inspectFile(routesRel, 'routes');
  inspectFile(capLedgerRel, 'cap_ledger');
  const capDirAbs = path.join(repoRoot, capDirRel);
  if (fs.existsSync(capDirAbs)) {
    try {
      assertNoSymlinkEscape(repoRoot, capDirAbs);
      const inv = inventoryRepo(capDirAbs, { topLevelIgnore: new Set(), alwaysIgnore: new Set() });
      for (const abs of inv.files.sort(cmpCodeUnit)) {
        if (!abs.endsWith('.json')) continue;
        inspectFile(path.relative(repoRoot, abs).split(path.sep).join('/'), 'cap_shard');
      }
    } catch (err) {
      errors.push(`INV_ARCH_BOUNDARIES (${capDirRel}): ${err.message}`);
    }
  }
  return { hasOptIn, entries };
}

function stripRustCfgTest(src, rel) {
  if (!rel.endsWith('.rs')) return src;
  const rx = /#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]/g;
  let out = '';
  let last = 0;
  let m;
  while ((m = rx.exec(src)) !== null) {
    out += src.slice(last, m.index);
    const braceIdx = src.indexOf('{', rx.lastIndex);
    if (braceIdx < 0) {
      const semiIdx = src.indexOf(';', rx.lastIndex);
      last = semiIdx >= 0 ? semiIdx + 1 : src.length;
      rx.lastIndex = last;
      continue;
    }
    let depth = 0;
    let endIdx = src.length;
    for (let i = braceIdx; i < src.length; i++) {
      if (src[i] === '{') depth++;
      else if (src[i] === '}') {
        depth--;
        if (depth === 0) { endIdx = i + 1; break; }
      }
    }
    last = endIdx;
    rx.lastIndex = last;
  }
  out += src.slice(last);
  return out;
}

const INERT_OP_CALL_RE = /\b(?:eprintln|println|print|dbg|log|warn|error|info|debug|trace|assert(?:_eq|_ne)?|panic|format)!?\s*\([^;{}]*$/;

function hasCoreDispatchOpImpl(stripped, rel, op) {
  const prodText = stripRustCfgTest(stripped, rel);
  const lits = findStringLiterals(prodText);
  for (const lit of lits) {
    if (lit.value !== op) continue;
    const stmtStart = Math.max(0, prodText.lastIndexOf(';', lit.start - 1) + 1, prodText.lastIndexOf('{', lit.start - 1) + 1, prodText.lastIndexOf('}', lit.start - 1) + 1);
    const prefix = prodText.slice(stmtStart, lit.start);
    if (INERT_OP_CALL_RE.test(prefix)) continue;
    const after = prodText.slice(lit.end, Math.min(prodText.length, lit.end + 16));
    // Accept match/case arms, equality dispatch comparisons, or table/map key entries.
    if (/^\s*(?:=>|:|,|\|)/.test(after) || /(?:==|===|\bcase\b|\bmatch\b)\s*$/.test(prefix)) {
      return true;
    }
  }
  return false;
}

/**
 * Invariant `INV_ARCH_BOUNDARIES`: enforces `authoritative_layer` (`core`/`kernel`/`shell`)
 * and `required_registry_targets` route-registry closure (catches `tonus#1/#2` & `MochieIOSDeckView:1068`).
 */
export function checkArchBoundaries(repoRoot, config, { inventory = null, ctx = null } = {}) {
  const errors = [];
  const warnings = [];
  const { hasOptIn, entries } = collectArchEntries(repoRoot, config, errors);
  if (!hasOptIn && errors.length === 0) {
    return {
      invariant: 'INV_ARCH_BOUNDARIES',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no authoritative_layer or required_registry_targets declared in routes/capabilities',
      checked_entries: 0,
      warnings: [],
      errors: [],
    };
  }
  const { files, readErrors } = listRelFiles(repoRoot, inventory);
  errors.push(...readErrors.map((e) => `INV_ARCH_BOUNDARIES: ${e}`));
  const p = resolvePaths(config);
  const coreRoots = config?.archetype === 'daemon' ? [p.daemon] : [p.core, p.core_rt];
  const coreFiles = files.filter((f) => !isTestOnlyPath(f) && !isManagedOutputPath(f, config) && coreRoots.some((r) => f.startsWith(`${r}/`)));
  const fileTextCache = new Map();
  const readStripped = (rel) => {
    if (fileTextCache.has(rel)) return fileTextCache.get(rel);
    const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, rel));
    const raw = ctx ? ctx.readText(abs) : fs.readFileSync(abs, 'utf8');
    const res = stripFileComments(rel, raw);
    fileTextCache.set(rel, res);
    return res;
  };

  for (const entry of entries) {
    const r = entry.raw;
    const label = `${entry.kind} "${entry.id || '(unnamed)'}" (${entry.source})`;
    if (Object.hasOwn(r, 'authoritative_layer')) {
      const layer = r.authoritative_layer;
      if (typeof layer !== 'string' || !ALLOWED_AUTHORITATIVE_LAYERS.includes(layer)) {
        errors.push(`INV_ARCH_BOUNDARIES ${label}: invalid authoritative_layer ${JSON.stringify(layer)} (allowed: ${ALLOWED_AUTHORITATIVE_LAYERS.join(', ')})`);
      } else if (layer === 'core' || layer === 'kernel') {
        const mappedCoreFiles = [];
        if (isPlainObject(r.files)) {
          for (const flist of Object.values(r.files)) {
            if (!Array.isArray(flist)) continue;
            for (const f of flist) {
              const ref = parseFileSymbolRef(f);
              if (ref && coreRoots.some((cr) => ref.file.startsWith(`${cr}/`))) mappedCoreFiles.push(ref.file);
            }
          }
        }
        if (isPlainObject(r.layer_files)) {
          for (const lk of ['core', 'kernel']) {
            for (const f of (Array.isArray(r.layer_files[lk]) ? r.layer_files[lk] : [])) {
              const ref = parseFileSymbolRef(f);
              if (ref && coreRoots.some((cr) => ref.file.startsWith(`${cr}/`))) mappedCoreFiles.push(ref.file);
            }
          }
        }
        const coreSymbols = Array.isArray(r.core_symbols) ? r.core_symbols.filter((s) => typeof s === 'string' && s.trim()) : [];
        const dispatchOps = Array.isArray(r.dispatch_ops) ? r.dispatch_ops.filter((s) => typeof s === 'string' && s.trim()) : [];
        const verifiedCoreFiles = [];
        for (const cf of mappedCoreFiles) {
          try {
            const cfAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, cf));
            if (!fs.existsSync(cfAbs) || !fs.lstatSync(cfAbs).isFile()) {
              errors.push(`INV_ARCH_BOUNDARIES ${label}: core implementation file missing: "${cf}"`);
            } else {
              verifiedCoreFiles.push(cf);
            }
          } catch (err) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: core implementation file rejected "${cf}": ${err.message}`);
          }
        }
        if (verifiedCoreFiles.length === 0 && coreSymbols.length === 0 && dispatchOps.length === 0) {
          errors.push(`INV_ARCH_BOUNDARIES ${label}: authoritative_layer="${layer}" requires at least one existing file under [${coreRoots.join(', ')}]/, core_symbols[], or dispatch_ops[]`);
        }
        for (const op of dispatchOps) {
          let foundOp = false;
          for (const cf of coreFiles) {
            try {
              const { stripped } = readStripped(cf);
              if (hasCoreDispatchOpImpl(stripped, cf, op)) { foundOp = true; break; }
            } catch {}
          }
          if (!foundOp) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: dispatch_op "${op}" not implemented under [${coreRoots.join(', ')}]/`);
          }
        }
        for (const sym of coreSymbols) {
          const symRx = new RegExp(`\\b${escapeRe(sym)}\\b`);
          let found = false;
          for (const cf of coreFiles) {
            try { if (symRx.test(readStripped(cf).stripped)) { found = true; break; } } catch {}
          }
          if (!found) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: core_symbol "${sym}" not found under [${coreRoots.join(', ')}]/ (layer bypass or missing core implementation)`);
          }
        }
        const forbiddenPats = Array.isArray(r.forbidden_shell_patterns) ? r.forbidden_shell_patterns : [];
        if (forbiddenPats.length > 0) {
          const shellCandidates = new Set();
          if (Array.isArray(r.shell_files)) {
            for (const sf of r.shell_files) if (isSafeRepoRel(sf) && fs.existsSync(path.join(repoRoot, sf))) shellCandidates.add(normPosix(sf));
          } else if (isPlainObject(r.files)) {
            for (const flist of Object.values(r.files)) {
              if (!Array.isArray(flist)) continue;
              for (const f of flist) {
                const ref = parseFileSymbolRef(f);
                if (ref && !coreRoots.some((cr) => ref.file.startsWith(`${cr}/`)) && fs.existsSync(path.join(repoRoot, ref.file))) {
                  shellCandidates.add(ref.file);
                }
              }
            }
          } else {
            for (const f of files) {
              if (SOURCE_CODE_EXT_RE.test(f) && !isTestOnlyPath(f) && !isManagedOutputPath(f, config) && !isUnderContractsDir(f, config) && !coreRoots.some((cr) => f.startsWith(`${cr}/`))) {
                shellCandidates.add(f);
              }
            }
          }
          for (const pat of forbiddenPats) {
            const rxRes = compileSafeRegex(pat);
            if (!rxRes.ok) { errors.push(`INV_ARCH_BOUNDARIES ${label}: invalid forbidden_shell_pattern: ${rxRes.error}`); continue; }
            for (const sf of shellCandidates) {
              try {
                const { stripped } = readStripped(sf);
                if (rxRes.rx.test(stripped)) {
                  errors.push(`INV_ARCH_BOUNDARIES ${label}: shell layer bypass in "${sf}" matches forbidden pattern /${pat}/ (authoritative_layer="${layer}")`);
                }
              } catch (err) {
                errors.push(`INV_ARCH_BOUNDARIES ${label}: failed scanning "${sf}": ${err.message}`);
              }
            }
          }
        }
        // Single-surface drift check (tonus#1): when applicable_platforms lists sibling platforms
        // and files map covers only a strict subset (no exemption/unsupported scope), fail closed.
        const appPlats = Array.isArray(r.applicable_platforms) ? r.applicable_platforms.filter((pl) => ALL_SURFACES.includes(pl)) : [];
        if (appPlats.length > 1 && isPlainObject(r.files) && Object.keys(r.files).length > 0) {
          const exempt = isPlainObject(r.modality_exemptions) ? r.modality_exemptions : {};
          const unsupportedScope = Array.isArray(r.scopes)
            ? new Set(r.scopes.filter((s) => isPlainObject(s) && s.supported === false).map((s) => s.platform))
            : new Set();
          const missingPlats = appPlats.filter((pl) => {
            if (Object.hasOwn(exempt, pl) || unsupportedScope.has(pl)) return false;
            const list = r.files[pl];
            return !Array.isArray(list) || list.length === 0;
          });
          if (missingPlats.length > 0) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: missing sibling platform implementation(s) [${missingPlats.join(', ')}] for authoritative_layer="${layer}"`);
          }
        }
      }
    }

    if (Object.hasOwn(r, 'required_registry_targets')) {
      const targets = r.required_registry_targets;
      if (!Array.isArray(targets) || targets.length === 0) {
        errors.push(`INV_ARCH_BOUNDARIES ${label}: required_registry_targets must be a non-empty array`);
        continue;
      }
      for (let ti = 0; ti < targets.length; ti++) {
        const rawT = targets[ti];
        let spec;
        if (typeof rawT === 'string') {
          const parsed = parseFileSymbolRef(rawT);
          if (!parsed) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: invalid required_registry_targets[${ti}] ${JSON.stringify(rawT)}`);
            continue;
          }
          spec = { file: parsed.file, symbol: parsed.symbol, token: entry.id, platform: null, forbid_default_fallback: false };
        } else if (isPlainObject(rawT)) {
          for (const k of Object.keys(rawT)) {
            if (!REGISTRY_TARGET_KEYS.has(k)) errors.push(`INV_ARCH_BOUNDARIES ${label}: unknown key "${k}" in required_registry_targets[${ti}]`);
          }
          if (!isSafeRepoRel(rawT.file)) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: invalid file in required_registry_targets[${ti}]`);
            continue;
          }
          if (Object.hasOwn(rawT, 'platform') && !ALL_SURFACES.includes(rawT.platform)) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: unknown platform "${rawT.platform}" in required_registry_targets[${ti}]`);
            continue;
          }
          spec = {
            file: normPosix(rawT.file),
            symbol: typeof rawT.symbol === 'string' && rawT.symbol.trim() ? rawT.symbol.trim() : null,
            token: typeof (rawT.token ?? rawT.case_token) === 'string' && String(rawT.token ?? rawT.case_token).trim()
              ? String(rawT.token ?? rawT.case_token).trim()
              : entry.id,
            platform: rawT.platform ?? null,
            forbid_default_fallback: rawT.forbid_default_fallback === true,
          };
        } else {
          errors.push(`INV_ARCH_BOUNDARIES ${label}: required_registry_targets[${ti}] must be a string or object`);
          continue;
        }
        if (!spec.token) {
          errors.push(`INV_ARCH_BOUNDARIES ${label}: empty route token for required_registry_targets[${ti}]`);
          continue;
        }
        const tAbs = path.join(repoRoot, spec.file);
        try {
          assertNoSymlinkEscape(repoRoot, tAbs);
          if (!fs.existsSync(tAbs) || !fs.lstatSync(tAbs).isFile()) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: missing registry target file "${spec.file}"`);
            continue;
          }
          const { stripped } = readStripped(spec.file);
          const scopeText = spec.symbol ? extractSymbolBlock(stripped, spec.symbol) : stripped;
          if (spec.symbol && scopeText === null) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: symbol "${spec.symbol}" not found in registry target "${spec.file}"`);
            continue;
          }
          if (!hasRouteRegistrationToken(scopeText, spec.token)) {
            const loc = spec.symbol ? `${spec.file}#${spec.symbol}` : spec.file;
            errors.push(`INV_ARCH_BOUNDARIES ${label}: ERR_MISSING_ROUTE_REGISTRATION — route "${spec.token}" is not registered in "${loc}"${spec.platform ? ` (${spec.platform})` : ''}`);
          }
          if (spec.forbid_default_fallback && (/\bdefault\s*:/.test(scopeText) || /\bcase\s+_\s*:/.test(scopeText))) {
            const loc = spec.symbol ? `${spec.file}#${spec.symbol}` : spec.file;
            errors.push(`INV_ARCH_BOUNDARIES ${label}: forbidden silent default fallback branch in "${loc}"`);
          }
        } catch (err) {
          errors.push(`INV_ARCH_BOUNDARIES ${label}: failed inspecting "${spec.file}": ${err.message}`);
        }
      }
    }
  }

  return {
    invariant: 'INV_ARCH_BOUNDARIES',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    checked_entries: entries.length,
    warnings,
    errors,
  };
}
