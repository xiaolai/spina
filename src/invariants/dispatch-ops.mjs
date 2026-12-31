/**
 * Invariant `INV_DISPATCH_OPS_PARITY` (`contracts/dispatch_ops.json`):
 * tracks wrapper vs production call-site utilization across native/web shells.
 */

import fs from 'node:fs';
import path from 'node:path';
import { ALL_SURFACES, ALLOWED_AUTHORITATIVE_LAYERS, contractsDirRel } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape } from '../kernel/hash.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe } from '../kernel/utils.mjs';
import {
  escapeRe,
  findStringLiterals,
  isPlatformSourceFile,
  listRelFiles,
  maskLiteralsPreserveOffsets,
  stripFileComments,
} from './guard-helpers.mjs';

const DISPATCH_TOP_KEYS = new Set(['schema_version', 'strict', 'ops']);
const DISPATCH_OP_KEYS = new Set(['op', 'namespace', 'owner', 'required_platforms', 'description']);
const DISPATCH_OP_RE = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*$/;
const BRIDGE_FILE_RE = /(?:bridge|service|kernel|client|abi|interop|core)\.[a-z0-9]+$/i;
const DISPATCH_GEN_ATOM = '[A-Za-z0-9_.,?\\[\\]()\\s*]';
const DISPATCH_GEN_TOK = `(?:${DISPATCH_GEN_ATOM}|::|\\|(?!\\|))`;
const DISPATCH_GEN_D1 = `<${DISPATCH_GEN_TOK}+>`;
const DISPATCH_GEN_D2 = `<(?:${DISPATCH_GEN_TOK}|${DISPATCH_GEN_D1})+>`;
const DISPATCH_GEN_D3 = `<(?:${DISPATCH_GEN_TOK}|${DISPATCH_GEN_D2})+>`;
const DISPATCH_GEN_D4 = `<(?:${DISPATCH_GEN_TOK}|${DISPATCH_GEN_D3})+>`;
const DISPATCH_CALL_RE = new RegExp(
  `\\b(?:spina_kernel_dispatch|CallDispatch|Dispatch(?:Data|EnvelopeJson)?|dispatch)\\s*(?:(?:::)?\\s*${DISPATCH_GEN_D4})?\\s*\\(`,
);
const UNQUALIFIED_DISPATCH_CALL_RE = new RegExp(
  `(?<![.\\w])(?:spina_kernel_dispatch|CallDispatch|Dispatch(?:Data|EnvelopeJson)?|dispatch)\\s*(?:(?:::)?\\s*${DISPATCH_GEN_D4})?\\s*\\(`,
);
const CSHARP_NON_METHOD_KEYWORDS = new Set([
  'if', 'for', 'foreach', 'while', 'switch', 'return', 'new', 'catch', 'using', 'throw', 'await', 'typeof', 'nameof', 'lock', 'when', 'where',
  'public', 'private', 'internal', 'protected', 'static', 'async', 'override', 'virtual', 'sealed', 'extern', 'partial', 'unsafe', 'readonly',
]);
const PARAM_LIST_PATTERN = '\\((?:[^;{}()]|\\([^;{}()]*\\))*\\)';
const EXPR_BODY_SIG_RE = new RegExp(`\\b([A-Za-z_][A-Za-z0-9_]*)\\s*${PARAM_LIST_PATTERN}\\s*(?:where\\b[^{]*)?(?::[^{=]+)?$`);
const CSHARP_SIG_RE = new RegExp(`\\b([A-Za-z_][A-Za-z0-9_]*)(?:\\s*<[^>()]+>)?\\s*${PARAM_LIST_PATTERN}\\s*(?:where\\b[^{]*)?$`);
const FALLBACK_SIG_RE = new RegExp(`\\b([A-Za-z_][A-Za-z0-9_]*)\\s*${PARAM_LIST_PATTERN}\\s*(?::[^{=]+)?$`);
const DECL_PREV_KW_RE = /\b(?:func|fun|class|struct|interface|enum|protocol|type|new|override|virtual|static|public|private|internal|protected|async|extern|export|function)\s*$/;

function findExpressionBodyMethod(src, offset, lang) {
  if (lang !== 'csharp' && lang !== 'c' && lang !== 'kotlin' && lang !== 'ts' && lang !== 'js') return null;
  const stmtStart = Math.max(0, src.lastIndexOf(';', offset - 1) + 1, src.lastIndexOf('}', offset - 1) + 1, src.lastIndexOf('{', offset - 1) + 1);
  const before = src.slice(stmtStart, offset);
  const arrowIdx = before.lastIndexOf('=>');
  if (arrowIdx < 0) return null;
  const sig = before.slice(0, arrowIdx).replace(/\s+/g, ' ').trim();
  const m = EXPR_BODY_SIG_RE.exec(sig);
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

function matchBraceHeader(before, openBraceIdx, lang) {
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
    const m = CSHARP_SIG_RE.exec(sig);
    if (m && !CSHARP_NON_METHOD_KEYWORDS.has(m[1])) name = m[1];
  } else {
    name = tryMatchLast(/\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]/)
      ?? tryMatchLast(FALLBACK_SIG_RE);
    if (name && CSHARP_NON_METHOD_KEYWORDS.has(name)) name = null;
  }
  if (!name) return null;
  // Locate the declaration offset of `name` inside `headerSlice` so self-definition isn't counted as a caller.
  const localIdx = headerSlice.lastIndexOf(name);
  const absIdx = localIdx >= 0 ? headerStart + localIdx : openBraceIdx;
  return { name, defOffset: absIdx };
}

/** Find the nearest enclosing named function/method definition around `offset` using brace depth. */
function findEnclosingFunction(src, offset, lang) {
  const exprFn = findExpressionBodyMethod(src, offset, lang);
  if (exprFn) return exprFn;
  const before = src.slice(0, offset);
  let depth = 0;
  // Walk outward through all unmatched enclosing '{' blocks (e.g., Swift `do`, C# `lock`, Go `if`).
  for (let i = before.length - 1; i >= 0; i--) {
    const c = before[i];
    if (c === '}') depth++;
    else if (c === '{') {
      if (depth === 0) {
        const fn = matchBraceHeader(before, i, lang);
        if (fn) return fn;
      } else {
        depth--;
      }
    }
  }
  return null;
}

function hasExternalCallToMethod(methodName, defFile, defOffset, parsedFiles) {
  const esc = escapeRe(methodName);
  const rx = new RegExp(`(?:\\b${esc}\\s*(?:<[^>()]+>)?\\s*\\(|\\.${esc}\\b)`, 'g');
  for (const pf of parsedFiles) {
    rx.lastIndex = 0;
    let m;
    while ((m = rx.exec(pf.codeOnly)) !== null) {
      if (pf.rel === defFile && Math.abs(m.index - defOffset) <= 2) continue;
      const prefix = pf.codeOnly.slice(Math.max(0, m.index - 40), m.index);
      if (DECL_PREV_KW_RE.test(prefix)) continue;
      if ((pf.lang === 'csharp' || pf.lang === 'c') && /\b(?:override|virtual|static|public|private|internal|protected|async|extern)\s+[A-Za-z0-9_<>,.?\[\]]+\s+$/.test(prefix)) continue;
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
        const { lang: rawLang, stripped } = stripFileComments(pfRel, raw);
        const lang = /\.cs$/i.test(pfRel) ? 'csharp' : rawLang;
        const literals = findStringLiterals(stripped);
        const codeOnly = maskLiteralsPreserveOffsets(stripped, literals);
        const isBridge = BRIDGE_FILE_RE.test(path.posix.basename(pfRel)) || UNQUALIFIED_DISPATCH_CALL_RE.test(codeOnly);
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
