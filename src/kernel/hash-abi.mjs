/**
 * Rust `#[cfg(test)]` ABI-surface tokenizer and core source hashing helpers.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { resolvePaths } from './constants.mjs';
import { assertNoSymlinkEscape, inventoryRepo, sha256File } from './hash.mjs';
import { cmpCodeUnit } from './utils.mjs';

const FORBIDDEN_TEST_ABI_RE = /#!?\[\s*(?:unsafe\s*\(\s*)?no_mangle\b|#!?\[\s*cfg_attr\s*\([^\]]*\bno_mangle\b|\bextern\s*"C(?:[^"]*)?"|#!?\[\s*cfg(?:_attr)?\s*\([^\]]*\bnot\s*\(\s*test\s*\)/s;
const EXACT_CFG_TEST_RE = /^cfg\s*\(\s*test\s*\)$/;
const CFG_NOT_TEST_RE = /^cfg\s*\([\s\S]*\bnot\s*\(\s*test\s*\)/;
const SIMPLE_PATH_ATTR_RE = /^path\s*=\s*(?:"([^"]*)"|r(#*)"([\s\S]*?)"\2)$/;

function tokenizeRustForAbi(src) {
  const tokens = [];
  const n = src.length;
  let i = 0;

  const skipWsAndComments = () => {
    while (i < n) {
      const c = src[i];
      if (c === ' ' || c === '\t' || c === '\r' || c === '\n') { i++; continue; }
      if (c === '/' && src[i + 1] === '/') {
        while (i < n && src[i] !== '\n') i++;
        continue;
      }
      if (c === '/' && src[i + 1] === '*') {
        i += 2;
        let depth = 1;
        while (i < n && depth > 0) {
          if (src[i] === '/' && src[i + 1] === '*') { depth++; i += 2; }
          else if (src[i] === '*' && src[i + 1] === '/') { depth--; i += 2; }
          else i++;
        }
        continue;
      }
      break;
    }
  };

  const readRawString = (start) => {
    let j = start;
    if (src[j] === 'b') j++;
    if (src[j] !== 'r') return null;
    j++;
    let hashes = 0;
    while (j < n && src[j] === '#') { hashes++; j++; }
    if (src[j] !== '"') return null;
    const contentStart = j + 1;
    const close = '"' + '#'.repeat(hashes);
    const end = src.indexOf(close, contentStart);
    if (end === -1) return { value: src.slice(contentStart), next: n, raw: src.slice(start) };
    return { value: src.slice(contentStart, end), next: end + close.length, raw: src.slice(start, end + close.length) };
  };

  const readQuotedString = (start) => {
    let j = start;
    if (src[j] === 'b') j++;
    if (src[j] !== '"') return null;
    j++;
    const contentStart = j;
    while (j < n) {
      if (src[j] === '\\' && j + 1 < n) { j += 2; continue; }
      if (src[j] === '"') return { value: src.slice(contentStart, j), next: j + 1, raw: src.slice(start, j + 1) };
      j++;
    }
    return { value: src.slice(contentStart), next: n, raw: src.slice(start) };
  };

  const trySkipCharLit = () => {
    let j = src[i] === 'b' ? i + 1 : i;
    if (src[j] !== "'") return false;
    if (src[j + 1] === '\\') {
      let k = j + 3;
      while (k < n && k < j + 10 && src[k] !== "'" && src[k] !== '\n') k++;
      if (k < n && src[k] === "'") { i = k + 1; return true; }
    } else if (j + 2 < n && src[j + 2] === "'") {
      i = j + 3;
      return true;
    }
    return false;
  };

  const readAttrBracket = () => {
    const start = i;
    i++; // consume '['
    let depth = 1;
    let out = '';
    while (i < n && depth > 0) {
      const c = src[i];
      if (c === '/' && src[i + 1] === '/') {
        while (i < n && src[i] !== '\n') i++;
        out += ' ';
        continue;
      }
      if (c === '/' && src[i + 1] === '*') {
        i += 2;
        let cd = 1;
        while (i < n && cd > 0) {
          if (src[i] === '/' && src[i + 1] === '*') { cd++; i += 2; }
          else if (src[i] === '*' && src[i + 1] === '/') { cd--; i += 2; }
          else i++;
        }
        out += ' ';
        continue;
      }
      if (c === 'r' || (c === 'b' && src[i + 1] === 'r')) {
        const rs = readRawString(i);
        if (rs) { out += rs.raw; i = rs.next; continue; }
      }
      if (c === '"' || (c === 'b' && src[i + 1] === '"')) {
        const qs = readQuotedString(i);
        if (qs) { out += qs.raw; i = qs.next; continue; }
      }
      if ((c === "'" || (c === 'b' && src[i + 1] === "'")) && trySkipCharLit()) {
        out += "''";
        continue;
      }
      if (c === '[') depth++;
      else if (c === ']') {
        depth--;
        if (depth === 0) { i++; return out; }
      }
      out += c;
      i++;
    }
    return src.slice(start + 1);
  };

  while (i < n) {
    skipWsAndComments();
    if (i >= n) break;
    const c = src[i];
    if (c === '#') {
      const save = i;
      i++;
      skipWsAndComments();
      if (src[i] === '!') {
        i++;
        skipWsAndComments();
        if (src[i] === '[') { readAttrBracket(); tokens.push({ type: 'inner_attr' }); continue; }
        i = save;
      } else if (src[i] === '[') {
        tokens.push({ type: 'attr', inner: readAttrBracket() });
        continue;
      } else {
        i = save;
      }
    }
    if (c === 'r' || (c === 'b' && src[i + 1] === 'r')) {
      const rs = readRawString(i);
      if (rs) { tokens.push({ type: 'str', value: rs.value }); i = rs.next; continue; }
    }
    if (c === 'r' && src[i + 1] === '#' && /[A-Za-z_]/.test(src[i + 2] ?? '')) {
      let j = i + 2;
      while (j < n && /[A-Za-z0-9_]/.test(src[j])) j++;
      tokens.push({ type: 'raw_ident', value: src.slice(i + 2, j) });
      i = j;
      continue;
    }
    if (c === '"' || (c === 'b' && src[i + 1] === '"')) {
      const qs = readQuotedString(i);
      if (qs) { tokens.push({ type: 'str', value: qs.value }); i = qs.next; continue; }
    }
    if ((c === "'" || (c === 'b' && src[i + 1] === "'")) && trySkipCharLit()) {
      tokens.push({ type: 'char' });
      continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(src[j])) j++;
      tokens.push({ type: 'ident', value: src.slice(i, j) });
      i = j;
      continue;
    }
    tokens.push({ type: 'punct', value: c });
    i++;
  }
  return tokens;
}

function skipBalancedParens(tokens, startIdx) {
  let depth = 1;
  let j = startIdx + 1;
  while (j < tokens.length && depth > 0) {
    if (tokens[j].type === 'punct' && tokens[j].value === '(') depth++;
    else if (tokens[j].type === 'punct' && tokens[j].value === ')') depth--;
    j++;
  }
  return j;
}

function isExactCfgTestAttr(inner) {
  return EXACT_CFG_TEST_RE.test(inner.trim());
}

function isTestFileSelfSafe(source) {
  if (FORBIDDEN_TEST_ABI_RE.test(source)) return false;
  const tokens = tokenizeRustForAbi(source);
  const braceStack = [];
  let pendingAttrs = [];
  let pendingPub = false;
  let pendingPubRestricted = false;
  let pendingBlockCfgTest = false;
  let awaitingModBlock = false;
  const reset = () => {
    pendingAttrs = [];
    pendingPub = false;
    pendingPubRestricted = false;
    awaitingModBlock = false;
  };
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type === 'attr') {
      pendingAttrs.push(t.inner);
      continue;
    }
    if (t.type === 'inner_attr') {
      reset();
      continue;
    }
    if (t.type === 'ident' && t.value === 'pub') {
      pendingPub = true;
      if (tokens[i + 1]?.type === 'punct' && tokens[i + 1].value === '(') {
        pendingPubRestricted = true;
        i = skipBalancedParens(tokens, i + 1) - 1;
      } else {
        pendingPubRestricted = false;
      }
      continue;
    }
    if (t.type === 'ident' && (t.value === 'async' || t.value === 'unsafe' || t.value === 'const' || t.value === 'default')) {
      continue;
    }
    if (t.type === 'ident' && t.value === 'extern') {
      if (tokens[i + 1]?.type === 'str') i++;
      continue;
    }
    if (t.type === 'ident' && t.value === 'fn') {
      const inCfgTest = braceStack.some(Boolean) || pendingAttrs.some(isExactCfgTestAttr);
      if (pendingPub && !pendingPubRestricted && !inCfgTest) return false;
      reset();
      pendingBlockCfgTest = false;
      continue;
    }
    if (t.type === 'ident' && t.value === 'mod') {
      pendingBlockCfgTest = pendingAttrs.some(isExactCfgTestAttr);
      awaitingModBlock = true;
      pendingAttrs = [];
      pendingPub = false;
      pendingPubRestricted = false;
      continue;
    }
    if (awaitingModBlock && (t.type === 'ident' || t.type === 'raw_ident')) {
      continue;
    }
    if (t.type === 'punct' && t.value === '{') {
      braceStack.push(awaitingModBlock ? pendingBlockCfgTest : pendingAttrs.some(isExactCfgTestAttr));
      pendingBlockCfgTest = false;
      reset();
      continue;
    }
    if (t.type === 'punct' && t.value === '}') {
      braceStack.pop();
      pendingBlockCfgTest = false;
      reset();
      continue;
    }
    pendingBlockCfgTest = false;
    reset();
  }
  return true;
}

function collectSrcModRefs(srcRootAbs, repoRoot, cache) {
  if (cache && cache.has(srcRootAbs)) return cache.get(srcRootAbs);
  const store = (val) => {
    if (cache) cache.set(srcRootAbs, val);
    return val;
  };
  let inv;
  try {
    assertNoSymlinkEscape(repoRoot, srcRootAbs);
    inv = inventoryRepo(srcRootAbs, { topLevelIgnore: new Set(), alwaysIgnore: new Set(['.git', 'node_modules']) });
  } catch {
    return store(null);
  }
  if (inv.readErrors.length > 0 || inv.symlinks.length > 0) return store(null);

  const cfgTestTargets = new Set();
  const unguardedTargets = new Set();
  const includeBasenames = new Set();
  for (const abs of inv.files) {
    if (!abs.endsWith('.rs')) continue;
    let source;
    try {
      assertNoSymlinkEscape(repoRoot, abs);
      source = fs.readFileSync(abs, 'utf8');
    } catch {
      return store(null);
    }
    const declRel = path.relative(repoRoot, abs).split(path.sep).join('/');
    const declDir = path.posix.dirname(declRel);
    const declBase = path.posix.basename(declRel, '.rs');
    const isDirRoot = declBase === 'mod' || declBase === 'lib' || declBase === 'main';
    const tokens = tokenizeRustForAbi(source);

    let pendingAttrs = [];
    let pendingPub = false;
    const reset = () => { pendingAttrs = []; pendingPub = false; };
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (t.type === 'attr') {
        pendingAttrs.push(t.inner);
        continue;
      }
      if (t.type === 'inner_attr') {
        reset();
        continue;
      }
      if (t.type === 'ident' && t.value === 'pub') {
        pendingPub = true;
        if (tokens[i + 1]?.type === 'punct' && tokens[i + 1].value === '(') {
          i = skipBalancedParens(tokens, i + 1) - 1;
        }
        continue;
      }
      if (t.type === 'ident' && (t.value === 'include' || t.value === 'include_str' || t.value === 'include_bytes')
        && tokens[i + 1]?.type === 'punct' && tokens[i + 1].value === '!') {
        reset();
        const openTok = tokens[i + 2];
        if (openTok?.type === 'punct' && (openTok.value === '(' || openTok.value === '[' || openTok.value === '{')) {
          const closeCh = openTok.value === '(' ? ')' : (openTok.value === '[' ? ']' : '}');
          let depth = 1;
          let j = i + 3;
          while (j < tokens.length && depth > 0) {
            const cur = tokens[j];
            if (cur.type === 'punct' && cur.value === openTok.value) depth++;
            else if (cur.type === 'punct' && cur.value === closeCh) depth--;
            else if (cur.type === 'str') {
              const normInc = path.posix.normalize(path.posix.join(declDir, cur.value));
              unguardedTargets.add(normInc);
              if (t.value === 'include') includeBasenames.add(path.posix.basename(cur.value));
            }
            j++;
          }
          i = j - 1;
        }
        continue;
      }
      if (t.type === 'ident' && t.value === 'mod') {
        const nameTok = tokens[i + 1];
        const termTok = tokens[i + 2];
        if ((nameTok?.type === 'ident' || nameTok?.type === 'raw_ident') && termTok?.type === 'punct' && termTok.value === ';') {
          const hasCfgTest = pendingAttrs.some(isExactCfgTestAttr);
          const hasCfgNotTest = pendingAttrs.some((a) => CFG_NOT_TEST_RE.test(a.trim()));
          const exactTargets = [];
          const conservativeTargets = [];
          let hasSuspiciousPath = false;
          let sawPathAttr = false;
          for (const attr of pendingAttrs) {
            const trimmed = attr.trim();
            if (/^path\s*=/.test(trimmed)) {
              sawPathAttr = true;
              const pm = trimmed.match(SIMPLE_PATH_ATTR_RE);
              if (!pm) {
                hasSuspiciousPath = true;
              } else {
                const pVal = (pm[1] ?? pm[3]).split(path.sep).join('/');
                const relTarget = path.posix.normalize(path.posix.join(declDir, pVal));
                exactTargets.push(relTarget);
                if (!isDirRoot) conservativeTargets.push(path.posix.normalize(path.posix.join(declDir, declBase, pVal)));
              }
            } else if (/\bpath\s*=/.test(trimmed)) {
              hasSuspiciousPath = true;
              for (const bm of trimmed.matchAll(/["']([^"']*\.rs)["']/g)) {
                includeBasenames.add(path.posix.basename(bm[1]));
              }
            }
          }
          if (!sawPathAttr) {
            const baseDir = isDirRoot ? declDir : path.posix.join(declDir, declBase);
            exactTargets.push(path.posix.normalize(path.posix.join(baseDir, `${nameTok.value}.rs`)));
          }
          if (hasCfgTest && !hasCfgNotTest && !pendingPub && !hasSuspiciousPath && nameTok.type === 'ident') {
            for (const tgt of exactTargets) cfgTestTargets.add(tgt);
            for (const tgt of conservativeTargets) unguardedTargets.add(tgt);
          } else {
            for (const tgt of exactTargets) unguardedTargets.add(tgt);
            for (const tgt of conservativeTargets) unguardedTargets.add(tgt);
          }
          i += 2;
        }
        reset();
        continue;
      }
      reset();
    }
  }
  return store({ cfgTestTargets, unguardedTargets, includeBasenames });
}

function isVerifiedCfgTestSourceFile(norm, sub, segs, repoRoot, cache) {
  if (!repoRoot) return false;
  const srcIdx = segs.indexOf('src');
  if (srcIdx < 0 || srcIdx >= segs.length - 1) return false;
  const underSrc = segs.slice(srcIdx + 1);
  // Never ignore src/**/generated/**!
  if (underSrc.includes('generated')) return false;
  const fileName = segs[segs.length - 1];
  if (fileName !== 'tests.rs' && !fileName.endsWith('_tests.rs') && !fileName.endsWith('_test.rs')) return false;

  const targetAbs = path.join(repoRoot, norm);
  let source;
  try {
    assertNoSymlinkEscape(repoRoot, targetAbs);
    source = fs.readFileSync(targetAbs, 'utf8');
  } catch {
    return false;
  }
  if (!isTestFileSelfSafe(source)) return false;

  const srcRootRel = `${sub}/${segs.slice(0, srcIdx + 1).join('/')}`;
  const srcRootAbs = path.join(repoRoot, srcRootRel);
  const refs = collectSrcModRefs(srcRootAbs, repoRoot, cache);
  if (!refs) return false;
  const targetNorm = path.posix.normalize(norm);
  if (!refs.cfgTestTargets.has(targetNorm)) return false;
  if (refs.unguardedTargets.has(targetNorm)) return false;
  if (refs.includeBasenames.has(fileName)) return false;
  return true;
}

/** True when a repo-relative path under `core/` or `core-rt/` is excluded from the ABI surface hash. */
export function isAbiSurfaceIgnored(rel, config = null, repoRoot = null, _cache = null) {
  const p = resolvePaths(config);
  const norm = String(rel).split(path.sep).join('/');
  if (norm === `${p.core}/include/spina_kernel.h` || norm === `${p.core}/generated/spina_defaults.rs`) return true;
  if (norm.toLowerCase().endsWith('.md')) return true;
  for (const sub of [p.core, p.core_rt]) {
    if (!norm.startsWith(`${sub}/`)) continue;
    const rest = norm.slice(sub.length + 1);
    const segs = rest.split('/');
    // Only exclude top-level core/tests/, core/generated/, core-rt/tests/, core-rt/generated/ — never core/src/generated/!
    if (segs.length > 1 && (segs[0] === 'tests' || segs[0] === 'generated')) return true;
    // Fail-closed: only ignore src/**/{tests,*_tests,*_test}.rs when proved #[cfg(test)]-only and ABI-safe.
    return isVerifiedCfgTestSourceFile(norm, sub, segs, repoRoot, _cache);
  }
  return false;
}

/** Deterministic SHA-256 over ALL non-ignored files in `core/` and `core-rt/` (or configured `[paths]`). */
export function hashCoreSources(repoRoot, config = null) {
  const p = resolvePaths(config);
  const exactGen = new Set([`${p.core}/include/spina_kernel.h`, `${p.core}/generated/spina_defaults.rs`]);
  const bundle = crypto.createHash('sha256');
  for (const sub of [p.core, p.core_rt]) {
    const dir = path.join(repoRoot, sub);
    const inv = inventoryRepo(dir, { topLevelIgnore: new Set(['target']), alwaysIgnore: new Set(['.git', 'node_modules']) });
    if (inv.readErrors.length > 0) throw new Error(inv.readErrors[0]);
    if (inv.symlinks.length > 0) throw new Error(`Symlink rejected in ${sub}/: ${inv.symlinks[0]}`);
    for (const abs of inv.files) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      if (exactGen.has(rel)) continue;
      bundle.update(`${rel}\0${sha256File(abs)}\n`, 'utf8');
    }
  }
  return bundle.digest('hex');
}

/** Deterministic SHA-256 over the ABI-relevant subset of `core/` and `core-rt/` (excludes `tests/**`, `generated/**`, `*.md`, and proved `#[cfg(test)]` Rust test modules). */
export function hashAbiSurface(repoRoot, config = null) {
  const p = resolvePaths(config);
  const bundle = crypto.createHash('sha256');
  const modCache = new Map();
  for (const sub of [p.core, p.core_rt]) {
    const dir = path.join(repoRoot, sub);
    const inv = inventoryRepo(dir, { topLevelIgnore: new Set(['target']), alwaysIgnore: new Set(['.git', 'node_modules']) });
    if (inv.readErrors.length > 0) throw new Error(inv.readErrors[0]);
    if (inv.symlinks.length > 0) throw new Error(`Symlink rejected in ${sub}/: ${inv.symlinks[0]}`);
    for (const abs of inv.files) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      if (isAbiSurfaceIgnored(rel, config, repoRoot, modCache)) continue;
      bundle.update(`${rel}\0${sha256File(abs)}\n`, 'utf8');
    }
  }
  return bundle.digest('hex');
}

/** True when `rel` matches an explicit `[contracts].include` entry. */
