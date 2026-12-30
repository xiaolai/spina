/**
 * Deterministic SHA-256 helpers, contract bundle hashing, symlink safety checks,
 * single-pass repository inventory, and `@generated` banners.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ALL_PLATFORMS,
  ALL_SURFACES,
  CABI_BYTES_ABI_VERSION,
  CONTRACT_DOMAINS,
  DEFAULT_ADAPTIVE_CONTRACT_PATH,
  DEFAULT_CONTRACTS_DIR,
  DEFAULT_PATHS,
  ROOT_ALLOWED_DOC_SYMLINKS,
  SPINA_GENERATOR_ABI_REV,
  contractsDirRel,
  isUnderContractsDir,
  resolvePaths,
} from './constants.mjs';
import { cmpCodeUnit, isPlainObject } from './utils.mjs';

export { cmpCodeUnit };

const TOP_LEVEL_IGNORE = new Set(['.git', 'node_modules', 'build', 'dist', '.build']);

function cleanGitEnv() {
  const env = { ...process.env };
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR']) delete env[k];
  return env;
}

export function sha256String(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

export function sha256File(absPath) {
  return crypto.createHash('sha256').update(fs.readFileSync(absPath)).digest('hex');
}

/**
 * Reject any symlink component from `repoRoot` down to `targetPath` (inclusive).
 * Prevents writes or contract reads from escaping `repoRoot` via symlinks.
 */
export function assertNoSymlinkEscape(repoRoot, targetPath) {
  const rootResolved = path.resolve(repoRoot);
  const resolved = path.resolve(targetPath);
  if (resolved !== rootResolved && !resolved.startsWith(rootResolved + path.sep)) {
    throw new Error(`Path escapes repository root: ${targetPath}`);
  }
  if (fs.lstatSync(rootResolved).isSymbolicLink()) {
    throw new Error(`Symlink rejected for repository root: ${repoRoot}`);
  }
  const rel = path.relative(rootResolved, resolved);
  if (!rel) return resolved;
  let cur = rootResolved;
  for (const part of rel.split(path.sep)) {
    cur = path.join(cur, part);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === 'ENOENT') return resolved;
      throw err;
    }
    if (st.isSymbolicLink()) {
      throw new Error(`Symlink rejected inside repository boundary: ${path.relative(rootResolved, cur).split(path.sep).join('/')}`);
    }
  }
  return resolved;
}

const BENIGN_DOC_LINK_RE = /^(?:\.\.\/){0,2}(?:AGENTS|CLAUDE|GEMINI)\.md$/;
const ALLOWED_DOC_SYMLINK_SET = new Set(ROOT_ALLOWED_DOC_SYMLINKS);

/**
 * Scoped symlink security policy:
 * Allows ONLY repo-root instruction symlinks (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`)
 * whose relative link target stays within at most 2 parent hops (`../` or `../../`,
 * matching worktree-hub layouts), resolves to an existing regular file with an allowlisted
 * instruction basename, and remains inside the 2-level hub boundary.
 * Every symlink inside `contracts/`, `generated/`, `core/`, `.spina/`, platform dirs, or
 * anywhere escaping the boundary is strictly rejected.
 */
export function isAllowedBenignRepoSymlink(repoRoot, symAbs, config = null) {
  const rootResolved = path.resolve(repoRoot);
  const absResolved = path.resolve(symAbs);
  const rel = path.relative(rootResolved, absResolved).split(path.sep).join('/');
  if (!rel || rel.includes('/') || !ALLOWED_DOC_SYMLINK_SET.has(rel)) return false;
  if (isUnderContractsDir(rel, config)) return false;
  let lst;
  try {
    lst = fs.lstatSync(absResolved);
  } catch {
    return false;
  }
  if (!lst.isSymbolicLink()) return false;
  let rawTarget;
  try {
    rawTarget = fs.readlinkSync(absResolved);
  } catch {
    return false;
  }
  if (path.isAbsolute(rawTarget) || rawTarget.includes('\\') || !BENIGN_DOC_LINK_RE.test(rawTarget)) {
    return false;
  }
  let realTarget;
  let targetStat;
  try {
    realTarget = fs.realpathSync(absResolved);
    targetStat = fs.statSync(realTarget);
  } catch {
    return false;
  }
  if (!targetStat.isFile()) return false;
  if (!ALLOWED_DOC_SYMLINK_SET.has(path.basename(realTarget))) return false;
  let hubRoot;
  try {
    hubRoot = fs.realpathSync(path.resolve(rootResolved, '..', '..'));
  } catch {
    hubRoot = path.resolve(rootResolved, '..', '..');
  }
  return realTarget.startsWith(hubRoot + path.sep);
}

/**
 * Walk `dirPath` deterministically, ignoring `build`/`dist`/`target` ONLY at `rootDir`
 * top level so nested source folders like `apple/Sources/build/HugeStore.swift` cannot
 * hide from ratchets or guards. Also records symlinks instead of silently dropping them.
 */
export function inventoryRepo(dirPath, { topLevelIgnore = TOP_LEVEL_IGNORE, alwaysIgnore = new Set(['.git', 'node_modules']), includeSymlinks = false, respectParentGit = false } = {}) {
  const files = [];
  const symlinks = [];
  const ordered = [];
  const readErrors = [];
  let rootStat;
  try {
    rootStat = fs.lstatSync(dirPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return { files, symlinks, ordered, readErrors };
    readErrors.push(`lstat failed for ${dirPath}: ${err.message}`);
    return { files, symlinks, ordered, readErrors };
  }
  if (rootStat.isSymbolicLink()) {
    symlinks.push(dirPath);
    if (includeSymlinks) ordered.push(dirPath);
    return { files, symlinks, ordered, readErrors };
  }
  if (!rootStat.isDirectory()) {
    readErrors.push(`expected directory at ${dirPath}`);
    return { files, symlinks, ordered, readErrors };
  }

  // Tonus #3090 ruling: inside git repos (at dirPath root; opt-in `respectParentGit` for subdirs so
  // hashCoreSources/hashAbiSurface preserve exact ABI manifest digests on existing consumers like Claviger)
  // use `git ls-files --cached --others --exclude-standard` so tracked build/HugeStore.swift stays visible.
  let gitRoot = null;
  if (alwaysIgnore.size > 0) {
    if (fs.existsSync(path.join(dirPath, '.git'))) {
      gitRoot = path.resolve(dirPath);
    } else if (respectParentGit) {
      let cur = path.resolve(dirPath);
      while (true) {
        if (fs.existsSync(path.join(cur, '.git'))) { gitRoot = cur; break; }
        const parent = path.dirname(cur);
        if (parent === cur) break;
        cur = parent;
      }
    }
  }
  if (gitRoot !== null) {
    const absDir = path.resolve(dirPath);
    const subRel = path.relative(gitRoot, absDir).split(path.sep).join('/');
    if (!subRel.startsWith('..')) {
      const lsArgs = ['-C', gitRoot, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'];
      if (subRel) lsArgs.push('--', subRel);
      let raw;
      try {
        raw = execFileSync('git', lsArgs, {
          env: cleanGitEnv(), encoding: 'utf8', maxBuffer: 128 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (err) {
        readErrors.push(`git ls-files failed for ${dirPath}: ${err.message}`);
        return { files, symlinks, ordered, readErrors };
      }
      const dirSymCache = new Map();
      const hasSymlinkParent = (relPosix) => {
        const parts = relPosix.split('/');
        let cur = gitRoot;
        for (let i = 0; i < parts.length - 1; i++) {
          cur = path.join(cur, parts[i]);
          let isSym = dirSymCache.get(cur);
          if (isSym === undefined) {
            try { isSym = fs.lstatSync(cur).isSymbolicLink(); } catch (err) { if (err?.code === 'ENOENT') return false; isSym = false; }
            dirSymCache.set(cur, isSym);
          }
          if (isSym) return true;
        }
        return false;
      };
      const rels = [...new Set(raw.split('\0').filter(Boolean))].sort(cmpCodeUnit);
      for (const rel of rels) {
        const full = path.join(gitRoot, rel);
        if (hasSymlinkParent(rel)) { symlinks.push(full); if (includeSymlinks) ordered.push(full); continue; }
        let st;
        try { st = fs.lstatSync(full); } catch (err) { if (err?.code === 'ENOENT') continue; readErrors.push(`lstat failed for ${full}: ${err.message}`); continue; }
        if (st.isSymbolicLink()) { symlinks.push(full); if (includeSymlinks) ordered.push(full); }
        else if (st.isFile()) { files.push(full); ordered.push(full); }
      }
      return { files, symlinks, ordered, readErrors };
    }
  }

  function walk(cur, depth) {
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true }).sort((a, b) => cmpCodeUnit(a.name, b.name));
    } catch (err) {
      readErrors.push(`readdir failed for ${cur}: ${err.message}`);
      return;
    }
    const hasCargoToml = entries.some((e) => e.name === 'Cargo.toml');
    for (const ent of entries) {
      if (alwaysIgnore.has(ent.name)) continue;
      if (ent.name === '.build' && alwaysIgnore.size > 0) continue;
      if (ent.name === 'target' && hasCargoToml && alwaysIgnore.size > 0) continue;
      // Keep top-level tracked `build/` visible (Tonus #3090: e.g. build/HugeStore.swift) during non-git fallback walk.
      if (depth === 0 && topLevelIgnore.has(ent.name) && ent.name !== 'build') continue;
      const full = path.join(cur, ent.name);
      if (ent.isSymbolicLink()) {
        symlinks.push(full);
        if (includeSymlinks) ordered.push(full);
        continue;
      }
      if (ent.isDirectory()) {
        walk(full, depth + 1);
      } else if (ent.isFile()) {
        files.push(full);
        ordered.push(full);
      }
    }
  }
  walk(dirPath, 0);
  return { files, symlinks, ordered, readErrors };
}

export function listFilesSorted(dirPath, opts = {}) {
  const inv = inventoryRepo(dirPath, {
    topLevelIgnore: opts.ignore ?? TOP_LEVEL_IGNORE,
    alwaysIgnore: new Set(['.git', 'node_modules']),
    includeSymlinks: Boolean(opts.includeSymlinks),
  });
  if (inv.readErrors.length > 0) throw new Error(inv.readErrors.join('; '));
  return opts.includeSymlinks ? inv.ordered : inv.files;
}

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
export function isContractPathIncluded(rel, config = null) {
  const includes = config?.contracts?.include;
  if (!Array.isArray(includes) || includes.length === 0) return false;
  const norm = String(rel).split(path.sep).join('/');
  for (const raw of includes) {
    if (typeof raw !== 'string' || !raw) continue;
    const inc = raw.split(path.sep).join('/').replace(/\/+$/, '');
    if (!inc) continue;
    if (raw.endsWith('/') ? norm.startsWith(`${inc}/`) : (norm === inc || norm.startsWith(`${inc}/`))) {
      return true;
    }
  }
  return false;
}

/**
 * Evaluate freshness of a `generated/abi-verified.json` manifest.
 * v2 binds strictly to `domains.abi_sha256` + `domains.schema_sha256` + `abi_surface_sha256`.
 * Legacy v1 manifests (without v2 fields) fall back to `contract_sha256` + `core_sha256`.
 */
function hashLegacyContractsNonMd(repoRoot, contractsDir = DEFAULT_CONTRACTS_DIR) {
  const contractsAbs = path.join(repoRoot, contractsDir);
  const inv = inventoryRepo(contractsAbs, { topLevelIgnore: new Set(), alwaysIgnore: new Set() });
  if (inv.symlinks.length > 0) throw new Error(`Symlink rejected inside repository boundary: ${path.relative(repoRoot, inv.symlinks[0]).split(path.sep).join('/')}`);
  if (inv.readErrors.length > 0) throw new Error(inv.readErrors[0]);
  const rows = [];
  for (const abs of inv.files) {
    assertNoSymlinkEscape(repoRoot, abs);
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (rel.toLowerCase().endsWith('.md')) continue;
    rows.push([rel, sha256File(abs)]);
  }
  rows.sort((a, b) => cmpCodeUnit(a[0], b[0]));
  const bundle = crypto.createHash('sha256');
  for (const [rel, digest] of rows) bundle.update(`${rel}\0${digest}\n`, 'utf8');
  return bundle.digest('hex');
}

export function checkAbiManifestFreshness(doc, repoRoot, config = null) {
  if (!isPlainObject(doc)) return { ok: false, version: null, errors: ['generated/abi-verified.json must be a JSON object'] };
  const errors = [];
  if (doc.abi_version !== CABI_BYTES_ABI_VERSION) {
    errors.push(`abi_version mismatch: ${doc.abi_version} !== ${CABI_BYTES_ABI_VERSION}`);
  }
  const hasV2 = doc.manifest_version === 2
    || (typeof doc.abi_sha256 === 'string' && typeof doc.schema_sha256 === 'string' && typeof doc.abi_surface_sha256 === 'string');
  if (hasV2) {
    const { domains } = hashContractsDir(repoRoot, config);
    const abiSurfaceSha = hashAbiSurface(repoRoot, config);
    if (doc.abi_sha256 !== domains.abi_sha256) errors.push('abi_sha256 mismatch (ABI contract changed since build)');
    if (doc.schema_sha256 !== domains.schema_sha256) errors.push('schema_sha256 mismatch (schema contract changed since build)');
    if (doc.abi_surface_sha256 !== abiSurfaceSha) errors.push('abi_surface_sha256 mismatch (core ABI sources modified since build)');
    return {
      ok: errors.length === 0,
      version: 2,
      abi_sha256: domains.abi_sha256,
      schema_sha256: domains.schema_sha256,
      abi_surface_sha256: abiSurfaceSha,
      errors,
    };
  }
  const contractSha = hashContractsDir(repoRoot, config).contractSha256;
  const legacyContractSha = doc.contract_sha256 === contractSha ? contractSha : hashLegacyContractsNonMd(repoRoot, contractsDirRel(config));
  const coreSha = hashCoreSources(repoRoot, config);
  if (doc.contract_sha256 !== contractSha && doc.contract_sha256 !== legacyContractSha) errors.push('contract_sha256 mismatch (manifest stale)');
  if (doc.core_sha256 !== coreSha) errors.push('core_sha256 mismatch (core sources modified since build)');
  return {
    ok: errors.length === 0,
    version: 1,
    contract_sha256: contractSha,
    core_sha256: coreSha,
    errors,
  };
}

/**
 * Classify a repo-relative path under `contracts/` (or configured `[paths].contracts`) into its domain category (matching Rattle tag 4):
 * 0=DOC_MD, 1=tokens, 2=i18n, 3=adaptive, 4=abi, 5=schema, 6=variances, 7=other.
 */
export function classifyContractDomain(rel, adaptiveContractRel = DEFAULT_ADAPTIVE_CONTRACT_PATH, contractsDir = DEFAULT_CONTRACTS_DIR) {
  let norm = String(rel).split(path.sep).join('/');
  let adp = adaptiveContractRel;
  if (contractsDir !== DEFAULT_CONTRACTS_DIR && norm.startsWith(`${contractsDir}/`)) {
    norm = `contracts/${norm.slice(contractsDir.length + 1)}`;
    if (typeof adp === 'string' && adp.startsWith(`${contractsDir}/`)) {
      adp = `contracts/${adp.slice(contractsDir.length + 1)}`;
    }
  }
  adaptiveContractRel = adp;
  if (norm.toLowerCase().endsWith('.md')) return 0;
  if (norm === adaptiveContractRel) return 3;
  if (norm === 'contracts/tokens.json' || norm.startsWith('contracts/tokens/')) return 1;
  if (norm.startsWith('contracts/i18n/')) return 2;
  if (norm.startsWith('contracts/adaptive/')) return 3;
  if (norm === 'contracts/abi.json' || norm.startsWith('contracts/abi/')) return 4;
  if (norm === 'contracts/schema_v1.json' || norm.startsWith('contracts/schema/')) return 5;
  if (norm === 'contracts/variances.json' || norm.startsWith('contracts/variances/')) return 6;
  return 7;
}

/** Compute per-file SHA-256 maps, domain-scoped hashes, docs hash, and aggregate non-`.md` digest for configured contracts dir. */
export function hashContractsDir(repoRoot, config = null) {
  const cDirRel = contractsDirRel(config);
  const contractsDir = path.join(repoRoot, cDirRel);
  let st = null;
  try {
    st = fs.lstatSync(contractsDir);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  if (st !== null) {
    assertNoSymlinkEscape(repoRoot, contractsDir);
    if (!st.isDirectory()) throw new Error(`${cDirRel} must be a directory`);
  }
  const inv = inventoryRepo(contractsDir, { topLevelIgnore: new Set(), alwaysIgnore: new Set() });
  if (inv.symlinks.length > 0) {
    const rel = path.relative(repoRoot, inv.symlinks[0]).split(path.sep).join('/');
    throw new Error(`Symlink rejected inside repository boundary: ${rel}`);
  }
  if (inv.readErrors.length > 0) {
    throw new Error(inv.readErrors[0]);
  }
  const defaultAdaptiveRel = `${cDirRel}/adaptive.json`;
  const adaptiveRel = config?.adaptive?.enabled === false
    ? defaultAdaptiveRel
    : (config?.adaptive?.contract ?? defaultAdaptiveRel);
  const fileHashes = {};
  const docHashes = {};
  const domainBuckets = Object.fromEntries(CONTRACT_DOMAINS.map((d) => [d, []]));
  const docRows = [];
  const contractRows = [];

  for (const abs of inv.files) {
    assertNoSymlinkEscape(repoRoot, abs);
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    const digest = sha256File(abs);
    const cat = classifyContractDomain(rel, adaptiveRel, cDirRel);
    if (cat === 0) {
      docHashes[rel] = digest;
      docRows.push([rel, digest]);
    } else if (cat >= 1 && cat <= 6) {
      fileHashes[rel] = digest;
      contractRows.push([rel, digest]);
      domainBuckets[CONTRACT_DOMAINS[cat - 1]].push([rel, digest]);
    } else if (rel === `${cDirRel}/coverage.json` || rel === `${cDirRel}/capabilities.json`) {
      fileHashes[rel] = digest;
      contractRows.push([rel, digest]);
    } else if (isContractPathIncluded(rel, config)) {
      fileHashes[rel] = digest;
      contractRows.push([rel, digest]);
    }
  }

  contractRows.sort((a, b) => cmpCodeUnit(a[0], b[0]));
  docRows.sort((a, b) => cmpCodeUnit(a[0], b[0]));

  const bundle = crypto.createHash('sha256');
  for (const [rel, digest] of contractRows) bundle.update(`${rel}\0${digest}\n`, 'utf8');

  let docsSha256 = null;
  if (docRows.length > 0) {
    const docHash = crypto.createHash('sha256');
    for (const [rel, digest] of docRows) docHash.update(`${rel}\0${digest}\n`, 'utf8');
    docsSha256 = docHash.digest('hex');
  }

  const domains = {};
  for (const domainName of CONTRACT_DOMAINS) {
    const rows = domainBuckets[domainName];
    rows.sort((a, b) => cmpCodeUnit(a[0], b[0]));
    const dh = crypto.createHash('sha256');
    dh.update(`spina-domain:${domainName}\0`, 'utf8');
    for (const [rel, digest] of rows) dh.update(`${rel}\0${digest}\n`, 'utf8');
    domains[`${domainName}_sha256`] = dh.digest('hex');
  }

  return {
    files: fileHashes,
    contractSha256: bundle.digest('hex'),
    docs: docHashes,
    docsSha256,
    domains,
  };
}

/** Canonical single-line generated header decoupled from CLI patch bumps (uses SPINA_GENERATOR_ABI_REV). */
export function generatedBanner(hash, style = 'slash', domain = 'contract') {
  const msg = `@generated by spina-gen/${SPINA_GENERATOR_ABI_REV} ${domain}_sha256:${hash} — DO NOT EDIT`;
  if (style === 'xml') return `<!-- ${msg} -->`;
  if (style === 'css' || style === 'block') return `/* ${msg} */`;
  if (style === 'hash') return `# ${msg}`;
  return `// ${msg}`;
}

/** Serialize deterministic `spina.toml` with sorted logical sections. */
export function formatSpinaToml(config) {
  const lines = [
    `schema_version = ${config.schema_version}`,
    ...(config.spina_version ? [`spina_version = ${JSON.stringify(config.spina_version)}`] : []),
    `app_name = ${JSON.stringify(config.app_name)}`,
    `archetype = ${JSON.stringify(config.archetype)}`,
    `platforms = [${config.platforms.map((p) => JSON.stringify(p)).join(', ')}]`,
    '',
    '[core]',
  ];
  if (config.archetype === 'inproc') {
    lines.push(`bridge = ${JSON.stringify(config.core.bridge)}`);
    lines.push(`audio_rt = ${config.core.audio_rt ? 'true' : 'false'}`);
  } else {
    lines.push(`transport = ${JSON.stringify(config.core.transport)}`);
    if (config.platforms.includes('macos') || (config._explicitTcc && !config.core.macos_unified_tcc)) {
      lines.push(`macos_unified_tcc = ${config.core.macos_unified_tcc ? 'true' : 'false'}`);
    }
  }
  lines.push(`timeline_diff = ${JSON.stringify(config.core.timeline_diff)}`);
  lines.push('');
  lines.push('[contracts]');
  lines.push(`tokens = ${JSON.stringify(config.contracts.tokens)}`);
  lines.push(`i18n = ${JSON.stringify(config.contracts.i18n)}`);
  lines.push(`schema = ${JSON.stringify(config.contracts.schema)}`);
  if (Array.isArray(config.contracts.include) && config.contracts.include.length > 0) {
    lines.push(`include = [${config.contracts.include.map((s) => JSON.stringify(s)).join(', ')}]`);
  }
  const hasAllowlist = config._hasUntranslatedAllowlist === true
    || (Array.isArray(config.i18n?.untranslated_allowlist) && config.i18n.untranslated_allowlist.length > 0);
  const hasNonDefaultI18n = config.i18n?.go_embed === true
    || (config.i18n?.placeholder_style && config.i18n.placeholder_style !== 'printf')
    || config.i18n?.win_helper === true
    || hasAllowlist
    || config.i18n?.bundle_check === true;
  if (config._hasI18nSec || hasNonDefaultI18n) {
    lines.push('');
    lines.push('[i18n]');
    lines.push(`go_embed = ${config.i18n?.go_embed === true ? 'true' : 'false'}`);
    if (config.i18n?.placeholder_style && config.i18n.placeholder_style !== 'printf') {
      lines.push(`placeholder_style = ${JSON.stringify(config.i18n.placeholder_style)}`);
    }
    if (config.i18n?.win_helper === true) {
      lines.push('win_helper = true');
    }
    if (hasAllowlist) {
      lines.push(`untranslated_allowlist = [${(config.i18n?.untranslated_allowlist ?? []).map((s) => JSON.stringify(s)).join(', ')}]`);
    }
    if (config.i18n?.bundle_check === true) {
      lines.push('bundle_check = true');
    }
  }
  lines.push('');
  lines.push('[guards]');
  if (config.guards.ratchet_file) {
    lines.push(`ratchet_file = ${JSON.stringify(config.guards.ratchet_file)}`);
  }
  if (config.guards.ratchet_mode && config.guards.ratchet_mode !== 'v1') {
    lines.push(`ratchet_mode = ${JSON.stringify(config.guards.ratchet_mode)}`);
  }
  lines.push(`leak_patterns_ref = ${JSON.stringify(config.guards.leak_patterns_ref)}`);
  if (config.adaptive?.enabled || config._hasAdaptiveSec) {
    lines.push('');
    lines.push('[adaptive]');
    lines.push(`enabled = ${config.adaptive.enabled ? 'true' : 'false'}`);
    lines.push(`contract = ${JSON.stringify(config.adaptive.contract)}`);
    lines.push(`compact_height_max = ${config.adaptive.compact_height_max}`);
  }
  const vpEntries = config.viewports ? Object.entries(config.viewports).filter(([, arr]) => Array.isArray(arr) && arr.length > 0) : [];
  if (vpEntries.length > 0) {
    lines.push('');
    lines.push('[viewports]');
    for (const [plat, arr] of vpEntries) {
      lines.push(`${plat} = [${arr.map((s) => JSON.stringify(s)).join(', ')}]`);
    }
  }
  const uiEntries = config.ui_surfaces
    ? ALL_SURFACES.filter((pl) => Array.isArray(config.ui_surfaces[pl]) && config.ui_surfaces[pl].length > 0)
    : [];
  if (uiEntries.length > 0) {
    lines.push('');
    lines.push('[ui_surfaces]');
    for (const pl of uiEntries) {
      lines.push(`${pl} = [${config.ui_surfaces[pl].map((g) => JSON.stringify(g)).join(', ')}]`);
    }
  }
  if (config.renderers && typeof config.renderers === 'object') {
    for (const pl of ALL_SURFACES) {
      const entry = config.renderers[pl];
      if (!entry || typeof entry !== 'object') continue;
      const hasCc = typeof entry.consumption_check === 'string';
      const hasTc = typeof entry.test_cmd === 'string';
      const hasIh = Array.isArray(entry.i18n_helpers) && entry.i18n_helpers.length > 0;
      if (!hasCc && !hasTc && !hasIh) continue;
      lines.push('');
      lines.push(`[renderers.${pl}]`);
      if (hasCc) lines.push(`consumption_check = ${JSON.stringify(entry.consumption_check)}`);
      if (hasTc) lines.push(`test_cmd = ${JSON.stringify(entry.test_cmd)}`);
      if (hasIh) lines.push(`i18n_helpers = [${entry.i18n_helpers.map((s) => JSON.stringify(s)).join(', ')}]`);
    }
  }
  if (config._hasEvidenceSec || (config.evidence && typeof config.evidence.strict === 'boolean')) {
    lines.push('');
    lines.push('[evidence]');
    if (typeof config.evidence?.strict === 'boolean') lines.push(`strict = ${config.evidence.strict ? 'true' : 'false'}`);
  }
  if (config._hasModalitySec && config.modality && typeof config.modality === 'object') {
    const modPlats = ALL_SURFACES.filter((pl) => Object.hasOwn(config.modality, pl));
    if (modPlats.length > 0) {
      lines.push('');
      lines.push('[modality]');
      for (const pl of modPlats) lines.push(`${pl} = ${JSON.stringify(config.modality[pl])}`);
    }
  }
  if (config._hasOwnershipSec && config.ownership && typeof config.ownership === 'object') {
    const ow = config.ownership;
    lines.push('');
    lines.push('[ownership]');
    lines.push(`enabled = ${ow.enabled ? 'true' : 'false'}`);
    if (Array.isArray(ow.surface_roots) && ow.surface_roots.length > 0) {
      lines.push(`surface_roots = [${ow.surface_roots.map((s) => JSON.stringify(s)).join(', ')}]`);
    }
    if (Array.isArray(ow.shared_ui_roots) && ow.shared_ui_roots.length > 0) {
      lines.push(`shared_ui_roots = [${ow.shared_ui_roots.map((s) => JSON.stringify(s)).join(', ')}]`);
    }
    if (ow.capabilities_dir && ow.capabilities_dir !== 'contracts/capabilities') lines.push(`capabilities_dir = ${JSON.stringify(ow.capabilities_dir)}`);
    if (ow.routes_file && ow.routes_file !== 'contracts/routes.json') lines.push(`routes_file = ${JSON.stringify(ow.routes_file)}`);
    if (ow.infra_file && ow.infra_file !== 'contracts/ownership-infra.json') lines.push(`infra_file = ${JSON.stringify(ow.infra_file)}`);
    if (typeof ow.fanout_cap === 'number' && ow.fanout_cap !== 5) lines.push(`fanout_cap = ${ow.fanout_cap}`);
  }
  if (config._hasJournalSec && config.journal && typeof config.journal === 'object') {
    const jn = config.journal;
    lines.push('');
    lines.push('[journal]');
    lines.push(`enabled = ${jn.enabled ? 'true' : 'false'}`);
    if (jn.dir && jn.dir !== '.spina/journal') lines.push(`dir = ${JSON.stringify(jn.dir)}`);
    if (jn.cache_dir && jn.cache_dir !== '.spina/cache') lines.push(`cache_dir = ${JSON.stringify(jn.cache_dir)}`);
    if (jn.strict === true) lines.push('strict = true');
  }
  if ((config._hasProofsSec || config.proofs?.enabled === true) && config.proofs && typeof config.proofs === 'object') {
    const pf = config.proofs;
    const defDir = `${contractsDirRel(config)}/proofs`;
    const defReceipts = `${config.journal?.cache_dir ?? '.spina/cache'}/receipts.jsonl`;
    lines.push('');
    lines.push('[proofs]');
    lines.push(`enabled = ${pf.enabled ? 'true' : 'false'}`);
    if (pf.dir && pf.dir !== defDir) lines.push(`dir = ${JSON.stringify(pf.dir)}`);
    if (typeof pf.max_shard_bytes === 'number' && pf.max_shard_bytes !== 4095) lines.push(`max_shard_bytes = ${pf.max_shard_bytes}`);
    if (typeof pf.max_file_bytes === 'number' && pf.max_file_bytes !== 32768) lines.push(`max_file_bytes = ${pf.max_file_bytes}`);
    if (pf.receipts_file && pf.receipts_file !== defReceipts) lines.push(`receipts_file = ${JSON.stringify(pf.receipts_file)}`);
  }
  if ((config._hasAbiSec || config.abi?.index_file || Object.keys(config.abi?.platform_modes ?? {}).length > 0) && config.abi && typeof config.abi === 'object') {
    lines.push('');
    lines.push('[abi]');
    if (config.abi.index_file) lines.push(`index_file = ${JSON.stringify(config.abi.index_file)}`);
    const pmKeys = ALL_SURFACES.filter((pl) => Object.hasOwn(config.abi.platform_modes ?? {}, pl));
    if (pmKeys.length > 0) {
      lines.push('');
      lines.push('[abi.platform_modes]');
      for (const pl of pmKeys) lines.push(`${pl} = ${JSON.stringify(config.abi.platform_modes[pl])}`);
    }
  }
  if ((config._hasRuntimeFloorsSec || typeof config.runtime_floors?.enabled === 'boolean') && config.runtime_floors && typeof config.runtime_floors === 'object') {
    const defRf = `${contractsDirRel(config)}/runtime-floors.json`;
    lines.push('');
    lines.push('[runtime_floors]');
    if (typeof config.runtime_floors.enabled === 'boolean') lines.push(`enabled = ${config.runtime_floors.enabled ? 'true' : 'false'}`);
    if (config.runtime_floors.contract && config.runtime_floors.contract !== defRf) {
      lines.push(`contract = ${JSON.stringify(config.runtime_floors.contract)}`);
    }
  }
  if ((config._hasPrSec || (Array.isArray(config.pr?.allow_unprovisioned) && config.pr.allow_unprovisioned.length > 0)) && config.pr && typeof config.pr === 'object') {
    lines.push('');
    lines.push('[pr]');
    lines.push(`allow_unprovisioned = [${(config.pr.allow_unprovisioned ?? []).map((p) => JSON.stringify(p)).join(', ')}]`);
  }
  if (config._hasUiSpecSec && config.ui_spec && typeof config.ui_spec === 'object') {
    const us = config.ui_spec;
    lines.push('');
    lines.push('[ui_spec]');
    if (us.dir) lines.push(`dir = ${JSON.stringify(us.dir)}`);
    if (us.compilers && typeof us.compilers === 'object') {
      for (const cid of Object.keys(us.compilers).sort(cmpCodeUnit)) {
        const c = us.compilers[cid];
        if (!c || typeof c !== 'object') continue;
        lines.push('');
        lines.push(`[ui_spec.compilers.${cid}]`);
        lines.push(`entry = ${JSON.stringify(c.entry)}`);
        if (c.command) lines.push(`command = ${JSON.stringify(c.command)}`);
        if (Array.isArray(c.inputs) && c.inputs.length > 0) lines.push(`inputs = [${c.inputs.map((s) => JSON.stringify(s)).join(', ')}]`);
        if (Array.isArray(c.outputs) && c.outputs.length > 0) lines.push(`outputs = [${c.outputs.map((s) => JSON.stringify(s)).join(', ')}]`);
      }
    }
  }
  if (config._hasSlaSec && config.sla && typeof config.sla === 'object') {
    const s = config.sla;
    lines.push('');
    lines.push('[sla]');
    for (const k of ['p0_days', 'p0_warn_days', 'p0_max_open', 'p1_days', 'p1_warn_days', 'p1_max_open', 'p2_days', 'p2_warn_days', 'p2_max_open']) {
      if (typeof s[k] === 'number') lines.push(`${k} = ${s[k]}`);
    }
  }
  if (config._hasGovernanceSec && config.governance && typeof config.governance === 'object') {
    const g = config.governance;
    lines.push('');
    lines.push('[governance]');
    if (typeof g.max_permanent_variances === 'number') lines.push(`max_permanent_variances = ${g.max_permanent_variances}`);
    if (g.allow_commit_trailers === true) lines.push('allow_commit_trailers = true');
  }
  if (config.evidence_targets && typeof config.evidence_targets === 'object') {
    for (const tid of Object.keys(config.evidence_targets).sort(cmpCodeUnit)) {
      const t = config.evidence_targets[tid];
      if (!t || typeof t !== 'object') continue;
      lines.push('');
      lines.push(`[evidence_targets.${tid}]`);
      lines.push(`command = ${JSON.stringify(t.command)}`);
      lines.push(`platform = ${JSON.stringify(t.platform)}`);
      if (t.variant && t.variant !== 'default') lines.push(`variant = ${JSON.stringify(t.variant)}`);
      lines.push(`scope = ${JSON.stringify(t.scope)}`);
      if (Array.isArray(t.os) && t.os.length > 0) lines.push(`os = [${t.os.map((o) => JSON.stringify(o)).join(', ')}]`);
      if (Array.isArray(t.artifacts) && t.artifacts.length > 0) lines.push(`artifacts = [${t.artifacts.map((a) => JSON.stringify(a)).join(', ')}]`);
      if (Array.isArray(t.tool_probes) && t.tool_probes.length > 0) lines.push(`tool_probes = [${t.tool_probes.map((p) => JSON.stringify(p)).join(', ')}]`);
      if (t.require_abi === true) lines.push('require_abi = true');
      if (t.result_mode && t.result_mode !== 'exit') lines.push(`result_mode = ${JSON.stringify(t.result_mode)}`);
      if (typeof t.timeout_sec === 'number' && t.timeout_sec !== 300) lines.push(`timeout_sec = ${t.timeout_sec}`);
    }
  }
  const explicitPathSet = Array.isArray(config._explicitPathKeys) ? new Set(config._explicitPathKeys) : null;
  const customPaths = config.paths
    ? Object.entries(config.paths).filter(([k, v]) => (
      k === 'contracts' ? (config._hasContractsPath || v !== DEFAULT_CONTRACTS_DIR)
        : k === 'lock_file' ? (config._hasLockFilePath || v !== 'spina.lock')
          : (explicitPathSet ? (explicitPathSet.has(k) || v !== DEFAULT_PATHS[k]) : (config._hasPathsSec || v !== DEFAULT_PATHS[k]))
    ))
    : [];
  if (customPaths.length > 0) {
    lines.push('');
    lines.push('[paths]');
    for (const [k, v] of customPaths) {
      lines.push(`${k} = ${JSON.stringify(v)}`);
    }
  }
  if (config.platforms.includes('linux') && (config._hasTargetsSec || (config.targets?.linux && config.targets.linux !== 'rust'))) {
    lines.push('');
    lines.push('[targets]');
    lines.push(`linux = ${JSON.stringify(config.targets?.linux ?? 'rust')}`);
  }
  lines.push('');
  return lines.join('\n');
}
