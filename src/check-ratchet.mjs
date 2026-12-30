/**
 * INV_ONE_OWNER_RATCHET:
 *   1. Single-owner rule on `contracts/schema_v1.json` (rejects duplicate JSON keys).
 *   2. Native shell store ceilings: <= 500 LOC/file AND <= 1,200 LOC aggregate across
 *      extensions, helpers, `.rs` stores, and cross-dir `macos/`+`ios/`+`apple/` splits.
 *   3. Go daemon file ceiling: <= 1,000 LOC/file + acyclic DAG & exact layer boundaries.
 *   4. Containment-checked, symlink-free, flag-injection-safe monotonic ratchet (`delta <= 0`).
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { ALLOWED_RATCHET_KEYS, BUDGET_CODES, LIMITS, configFileRel, contractsDirRel, resolvePaths } from './constants.mjs';
import { validateSchemaDoc } from './gen-defaults.mjs';
import { gitCatFileBatch } from './git.mjs';
import { assertNoSymlinkEscape, inventoryRepo } from './hash.mjs';
import { extractGoImports } from './lexer.mjs';
import { parseToml } from './toml.mjs';
import { findDuplicateJsonKey, isPlainObject, readJsonSafe } from './utils.mjs';

export const checkOwnerValid = (ownerCount, hasDefault) => ownerCount === 1 && hasDefault === 1;

export function checkStoreBudget(fileLoc, aggregateLoc, hasRatchet, ratchetFileCap, ratchetAggCap) {
  if (hasRatchet === 1) {
    return ratchetFileCap < fileLoc || ratchetAggCap < aggregateLoc ? BUDGET_CODES.FAIL_RATCHET_REGRESSION : BUDGET_CODES.OK;
  }
  if (LIMITS.NATIVE_STORE_FILE_LOC < fileLoc) return BUDGET_CODES.FAIL_FILE_CEILING;
  if (LIMITS.NATIVE_STORE_AGG_LOC < aggregateLoc) return BUDGET_CODES.FAIL_AGG_CEILING;
  return BUDGET_CODES.OK;
}

export function checkGoDaemonFile(fileLoc, hasRatchet, ratchetCap) {
  if (hasRatchet === 1) return ratchetCap < fileLoc ? BUDGET_CODES.FAIL_RATCHET_REGRESSION : BUDGET_CODES.OK;
  return LIMITS.GO_DAEMON_FILE_LOC < fileLoc ? BUDGET_CODES.FAIL_FILE_CEILING : BUDGET_CODES.OK;
}

export const checkRatchetMonotonic = (prevValue, nextValue) => nextValue <= prevValue;

function countLoc(absPath) {
  const text = fs.readFileSync(absPath, 'utf8');
  if (text.length === 0) return 0;
  const lines = text.split('\n');
  return text.endsWith('\n') ? lines.length - 1 : lines.length;
}

function storeBaseName(filePath) {
  const base = path.basename(filePath);
  const m = base.match(/^([\p{L}\p{N}_]*(?:Store|_store))(?:Helper|Manager|Ext|Impl|Service|Actions|Logic|ViewModel|[+._-][^/\\]*)?\.(swift|kt|ets|cs|ts|tsx|js|mjs|cjs|mts|cts|java|go|rs)$/u);
  if (!m) return null;
  if (/\.(test|spec)\.(ts|tsx|js|mjs|cjs|mts|cts|kt|swift|ets)$/.test(base) || /(?:Tests?\.swift|Tests?\.kt|Tests?\.java|Tests?\.cs|Tests?\.ets|_tests?\.rs|_test\.go)$/.test(base)) return null;
  return m[1];
}

function storePlatformBucket(rel, p = null) {
  if (p) {
    for (const k of ['apple', 'android', 'harmony', 'windows', 'linux', 'web', 'tui']) {
      if (rel.startsWith(`${p[k]}/`)) return k;
    }
  }
  const parts = path.posix.dirname(rel).toLowerCase().split('/');
  const nonApple = new Set(['android', 'harmony', 'windows', 'linux', 'web', 'tui']);
  const appleRoots = new Set(['macos', 'ios', 'apple']);
  if (appleRoots.has(parts[0]) || (parts[0] === 'clients' && appleRoots.has(parts[1]))) return 'apple';
  if (nonApple.has(parts[0]) || (parts[0] === 'clients' && nonApple.has(parts[1]))) return parts[0] === 'clients' ? parts[1] : parts[0];
  if (rel.endsWith('.swift')) return 'apple';
  return parts[0] === '.' ? 'root' : parts[0];
}

function normalizeRatchetKey(section, key) {
  if (section === 'store_aggregates') return key;
  return path.posix.normalize(key.replace(/\\/g, '/'));
}

const ALLOWED_RATCHET_SET = new Set(ALLOWED_RATCHET_KEYS);

export function validateRatchetObject(obj, label, { strictKeys = true } = {}) {
  if (!isPlainObject(obj)) return `${label} must be a plain JSON object`;
  if (strictKeys) {
    for (const k of Object.keys(obj)) {
      if (!ALLOWED_RATCHET_SET.has(k)) {
        return `unknown key "${k}" in ${label} (allowed: ${ALLOWED_RATCHET_KEYS.join(', ')})`;
      }
    }
  }
  if (Object.hasOwn(obj, 'schema_version') && obj.schema_version !== 1) {
    return `unsupported schema_version ${JSON.stringify(obj.schema_version)} in ${label} (expected 1)`;
  }
  for (const section of ['store_files', 'store_aggregates', 'go_files']) {
    const map = obj[section];
    if (map === undefined) continue;
    if (!isPlainObject(map)) return `${label}.${section} must be a JSON object`;
    const seen = new Set();
    for (const [k, v] of Object.entries(map)) {
      if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) {
        return `${label}.${section}.${k} must be a non-negative finite number`;
      }
      const norm = normalizeRatchetKey(section, k);
      if (section !== 'store_aggregates' && (norm.startsWith('../') || norm.startsWith('/'))) {
        return `${label}.${section}.${k} must be a repo-relative path`;
      }
      if (seen.has(norm)) {
        return `${label}.${section} contains duplicate normalized key "${norm}" (from "${k}")`;
      }
      seen.add(norm);
    }
  }
  return null;
}

function isTrackedInGit(repoRoot, relPosix) {
  try {
    execFileSync('git', ['-C', repoRoot, 'ls-files', '--error-unmatch', '--', relPosix], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function hasGitDir(repoRoot) {
  let cur = path.resolve(repoRoot);
  while (true) {
    if (fs.existsSync(path.join(cur, '.git'))) return true;
    const parent = path.dirname(cur);
    if (parent === cur) return false;
    cur = parent;
  }
}

function refExists(repoRoot, ref) {
  try {
    execFileSync('git', ['-C', repoRoot, 'rev-parse', '--verify', '--quiet', `${ref}^{commit}`], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function baseDeclaresRatchetFile(repoRoot, ref, configRel = 'spina.toml') {
  const cands = [...new Set([configRel, 'spina.toml', '.spina/spina.toml'])];
  for (const rel of cands) {
    try {
      execFileSync('git', ['-C', repoRoot, 'cat-file', '-e', `${ref}:./${rel}`], { stdio: 'ignore' });
    } catch (err) {
      if (err && typeof err.status === 'number' && err.status !== 0) {
        try {
          const ls = execFileSync('git', ['-C', repoRoot, 'ls-tree', '--name-only', ref, '--', rel], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
          if (ls.length > 0) return true;
          continue;
        } catch { return true; }
      }
      return true;
    }
    let text;
    try {
      text = execFileSync('git', ['-C', repoRoot, 'show', `${ref}:./${rel}`], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
    } catch {
      return true;
    }
    try {
      const parsed = parseToml(text);
      const rf = parsed?.guards?.ratchet_file ?? parsed?.ratchet_file;
      if (typeof rf === 'string' && rf.trim().length > 0) return true;
    } catch {
      return true;
    }
  }
  return false;
}

function readGitRatchetHistory(repoRoot, relPosix) {
  let out;
  try {
    out = execFileSync('git', ['-C', repoRoot, 'log', '--format=%H', '--', relPosix], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    return { history: [], error: `INV_ONE_OWNER_RATCHET: git log failed for ${relPosix}: ${err.message}` };
  }
  const shas = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  if (shas.length === 0) return { history: [], error: null };
  let batchMap;
  try {
    batchMap = gitCatFileBatch(repoRoot, shas.map((sha) => `${sha}:./${relPosix}`), { maxBuffer: 64 * 1024 * 1024 });
  } catch (err) {
    return { history: [], error: `INV_ONE_OWNER_RATCHET: git cat-file --batch failed for ${relPosix}: ${err.message}` };
  }
  const history = [];
  for (const sha of shas) {
    const entry = batchMap.get(`${sha}:./${relPosix}`);
    if (!entry || !entry.exists || entry.type !== 'blob') {
      return { history: [], error: `INV_ONE_OWNER_RATCHET: git blob missing for ${sha.slice(0, 12)}:${relPosix}` };
    }
    history.push({ ref: sha.slice(0, 12), text: entry.text });
  }
  return { history, error: null };
}

function readGitRatchetBaseline(repoRoot, ratchetFile) {
  const relPosix = ratchetFile.split(path.sep).join('/');
  const explicitRef = process.env.SPINA_RATCHET_BASE_REF?.trim() || '';
  if (explicitRef.startsWith('-')) {
    return { inGit: false, explicitRef, text: null, ref: null, refValid: false, history: [], error: `INV_ONE_OWNER_RATCHET: SPINA_RATCHET_BASE_REF must not start with "-": ${explicitRef}` };
  }
  const hasDotGit = hasGitDir(repoRoot);
  let inGit = false;
  try {
    execFileSync('git', ['-C', repoRoot, 'rev-parse', '--is-inside-work-tree'], { stdio: 'ignore' });
    inGit = true;
  } catch (err) {
    if (explicitRef) return { inGit: false, explicitRef, text: null, ref: null, refValid: false, history: [], error: `INV_ONE_OWNER_RATCHET: SPINA_RATCHET_BASE_REF="${explicitRef}" requires a git repository` };
    if (hasDotGit || err?.code === 'ENOENT') {
      return { inGit: hasDotGit, explicitRef, text: null, ref: null, refValid: false, history: [], error: `INV_ONE_OWNER_RATCHET: git unavailable or failed while verifying ratchet baseline` };
    }
    return { inGit: false, explicitRef, text: null, ref: null, refValid: false, history: [], error: null };
  }
  let targetRef = explicitRef;
  if (!targetRef) {
    for (const base of ['origin/main', 'origin/master', 'main', 'master']) {
      try {
        const mb = execFileSync('git', ['-C', repoRoot, 'merge-base', 'HEAD', base], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
        const head = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
        if (mb && mb !== head) { targetRef = mb; break; }
      } catch {}
    }
    if (!targetRef) {
      try {
        const dirty = execFileSync('git', ['-C', repoRoot, 'status', '--porcelain', '--', relPosix], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
        targetRef = dirty.length > 0 ? 'HEAD' : 'HEAD~1';
      } catch (err) {
        return { inGit, explicitRef, text: null, ref: null, refValid: false, history: [], error: `INV_ONE_OWNER_RATCHET: git status failed while selecting ratchet baseline: ${err.message}` };
      }
    }
  }
  const refValid = refExists(repoRoot, targetRef);
  const histRes = explicitRef ? { history: [], error: null } : readGitRatchetHistory(repoRoot, relPosix);
  if (histRes.error) {
    return { inGit, explicitRef, text: null, ref: targetRef, refValid, history: [], error: histRes.error };
  }
  const history = histRes.history;
  try {
    const text = execFileSync('git', ['-C', repoRoot, 'show', `${targetRef}:./${relPosix}`], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return { inGit, explicitRef, text, ref: targetRef, refValid, history, error: null };
  } catch {
    return { inGit, explicitRef, text: null, ref: targetRef, refValid, history, error: null };
  }
}

function parseGitBaseline(gitBase, ratchetFile, { strictKeys = false } = {}) {
  try {
    const dup = findDuplicateJsonKey(gitBase.text);
    if (dup !== null) return { error: `INV_ONE_OWNER_RATCHET: duplicate JSON key "${dup}" in ${gitBase.ref}:${ratchetFile}` };
    const parsed = JSON.parse(gitBase.text);
    const pErr = validateRatchetObject(parsed, `${gitBase.ref}:${ratchetFile}`, { strictKeys });
    if (pErr) return { error: `INV_ONE_OWNER_RATCHET: ${pErr}` };
    return { value: parsed };
  } catch (err) {
    return { error: `INV_ONE_OWNER_RATCHET: invalid baseline JSON in ${gitBase.ref}:${ratchetFile}: ${err.message}` };
  }
}

function loadRatchet(repoRoot, ratchetFile, mode = 'dev', configRel = 'spina.toml') {
  if (!ratchetFile) return { data: null, prev: null, history: [], onboarding: false, errors: [], warnings: [] };
  let abs;
  try {
    abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, ratchetFile));
  } catch (err) {
    return { data: null, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${err.message}`], warnings: [] };
  }
  const loaded = readJsonSafe(abs, ratchetFile, { rejectDuplicateKeys: true });
  if (!loaded.ok) return { data: null, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${loaded.error}`], warnings: [] };
  const data = loaded.value;
  const shapeErr = validateRatchetObject(data, ratchetFile);
  if (shapeErr) return { data: null, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${shapeErr}`], warnings: [] };

  const prevRel = `${ratchetFile}.prev`;
  const prevPath = path.join(repoRoot, prevRel);
  const gitBase = readGitRatchetBaseline(repoRoot, ratchetFile);
  if (gitBase.error) return { data, prev: null, history: [], onboarding: false, errors: [gitBase.error], warnings: [] };

  if (gitBase.inGit && fs.existsSync(prevPath) && isTrackedInGit(repoRoot, prevRel.split(path.sep).join('/'))) {
    return { data, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: committed baseline file "${prevRel}" is forbidden; use git base ref`], warnings: [] };
  }

  let prev = null;
  let onboarding = false;
  const history = [];
  const warnings = [];
  for (const h of gitBase.history) {
    const pb = parseGitBaseline({ ref: h.ref, text: h.text }, ratchetFile);
    if (pb.error) return { data, prev: null, history: [], onboarding: false, errors: [pb.error], warnings: [] };
    history.push({ ref: h.ref, value: pb.value });
  }
  if (gitBase.explicitRef) {
    if (gitBase.text === null) return { data, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ratchet baseline ${gitBase.explicitRef}:${ratchetFile} not found`], warnings: [] };
    const pb = parseGitBaseline(gitBase, ratchetFile);
    if (pb.error) return { data, prev: null, history: [], onboarding: false, errors: [pb.error], warnings: [] };
    prev = pb.value;
  } else if (fs.existsSync(prevPath) && !gitBase.inGit) {
    let safePrev;
    try { safePrev = assertNoSymlinkEscape(repoRoot, prevPath); } catch (err) { return { data, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${err.message}`], warnings: [] }; }
    const pLoaded = readJsonSafe(safePrev, prevRel, { rejectDuplicateKeys: true });
    if (!pLoaded.ok) return { data, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${pLoaded.error}`], warnings: [] };
    const pErr = validateRatchetObject(pLoaded.value, prevRel);
    if (pErr) return { data, prev: null, history: [], onboarding: false, errors: [`INV_ONE_OWNER_RATCHET: ${pErr}`], warnings: [] };
    prev = pLoaded.value;
  } else if (gitBase.text !== null) {
    const pb = parseGitBaseline(gitBase, ratchetFile);
    if (pb.error) return { data, prev: null, history: [], onboarding: false, errors: [pb.error], warnings: [] };
    prev = pb.value;
  } else if (gitBase.inGit && mode === 'dev' && gitBase.refValid && !baseDeclaresRatchetFile(repoRoot, gitBase.ref, configRel)) {
    // Tonus #3090 ruling #2: allow first-time onboarding ratchet in dev mode only (verified <= measured LOC below).
    onboarding = true;
    warnings.push(`INV_ONE_OWNER_RATCHET: first-time onboarding ratchet accepted in dev mode (base ${gitBase.ref} has no guards.ratchet_file; --mode release requires committed baseline)`);
  } else {
    const why = gitBase.inGit && gitBase.refValid && baseDeclaresRatchetFile(repoRoot, gitBase.ref, configRel)
      ? ` (base ${gitBase.ref}:${configRel} already declared guards.ratchet_file; renaming ratchet file is forbidden)`
      : ' (set SPINA_RATCHET_BASE_REF)';
    const msg = `INV_ONE_OWNER_RATCHET: no git baseline found at ${gitBase.ref ?? 'base'}:${ratchetFile}${why}`;
    if (mode === 'release' || gitBase.inGit) return { data, prev: null, history: [], onboarding: false, errors: [msg], warnings: [] };
    warnings.push(msg);
  }
  return { data, prev, history, onboarding, errors: [], warnings };
}

function verifyRatchetMonotonic(prev, curr, errors, label = '') {
  if (!prev || !curr) return;
  const tag = label ? ` (vs ${label})` : '';
  for (const section of ['store_files', 'store_aggregates', 'go_files']) {
    const prevMap = prev[section] ?? {};
    const currMap = curr[section] ?? {};
    for (const [k, val] of Object.entries(currMap)) {
      if (!Object.hasOwn(prevMap, k)) {
        errors.push(`INV_ONE_OWNER_RATCHET: new legacy exemption "${section}.${k}" (${val}) cannot be added to spina.ratchet.json${tag}`);
      } else if (!checkRatchetMonotonic(prevMap[k], val)) {
        errors.push(`INV_ONE_OWNER_RATCHET: ratchet regression "${section}.${k}": ${prevMap[k]} -> ${val} (delta must be <= 0)${tag}`);
      }
    }
  }
}

function verifyOnboardingCaps(curr, storeFileLocs, storeGroups, legacyGroups, goFileLocs, errors) {
  for (const [k, cap] of Object.entries(curr.store_files ?? {})) {
    const norm = normalizeRatchetKey('store_files', k);
    if (!storeFileLocs.has(norm)) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "store_files.${k}" does not match an existing store file`);
    else if (cap > storeFileLocs.get(norm)) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "store_files.${k}" (${cap}) exceeds current measured LOC (${storeFileLocs.get(norm)})`);
  }
  for (const [k, cap] of Object.entries(curr.store_aggregates ?? {})) {
    const grp = storeGroups.get(k) ?? legacyGroups.get(k);
    if (!grp) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "store_aggregates.${k}" does not match an existing store group`);
    else if (cap > grp.total) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "store_aggregates.${k}" (${cap}) exceeds current measured LOC (${grp.total})`);
  }
  for (const [k, cap] of Object.entries(curr.go_files ?? {})) {
    const norm = normalizeRatchetKey('go_files', k);
    if (!goFileLocs.has(norm)) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "go_files.${k}" does not match an existing Go file`);
    else if (cap > goFileLocs.get(norm)) errors.push(`INV_ONE_OWNER_RATCHET: onboarding cap "go_files.${k}" (${cap}) exceeds current measured LOC (${goFileLocs.get(norm)})`);
  }
}

const isPkgOrSub = (relDir, name) => relDir === name || relDir.startsWith(`${name}/`);

const GO_STDLIB_PACKAGES = new Set(
  'archive/tar archive/zip bufio bytes cmp compress/bzip2 compress/flate compress/gzip compress/lzw compress/zlib container/heap container/list container/ring context crypto crypto/aes crypto/cipher crypto/des crypto/dsa crypto/ecdh crypto/ecdsa crypto/ed25519 crypto/elliptic crypto/fips140 crypto/hkdf crypto/hmac crypto/hpke crypto/md5 crypto/mldsa crypto/mlkem crypto/mlkem/mlkemtest crypto/pbkdf2 crypto/rand crypto/rc4 crypto/rsa crypto/sha1 crypto/sha256 crypto/sha3 crypto/sha512 crypto/subtle crypto/tls crypto/x509 crypto/x509/pkix database/sql database/sql/driver debug/buildinfo debug/dwarf debug/elf debug/gosym debug/macho debug/pe debug/plan9obj embed encoding encoding/ascii85 encoding/asn1 encoding/base32 encoding/base64 encoding/binary encoding/csv encoding/gob encoding/hex encoding/json encoding/json/jsontext encoding/json/v2 encoding/pem encoding/xml errors expvar flag fmt go/ast go/build go/build/constraint go/constant go/doc go/doc/comment go/format go/importer go/parser go/printer go/scanner go/token go/types go/version hash hash/adler32 hash/crc32 hash/crc64 hash/fnv hash/maphash html html/template image image/color image/color/palette image/draw image/gif image/jpeg image/png index/suffixarray io io/fs io/ioutil iter log log/slog log/syslog maps math math/big math/bits math/cmplx math/rand math/rand/v2 mime mime/multipart mime/quotedprintable net net/http net/http/cgi net/http/cookiejar net/http/fcgi net/http/httptest net/http/httptrace net/http/httputil net/http/pprof net/mail net/netip net/rpc net/rpc/jsonrpc net/smtp net/textproto net/url os os/exec os/signal os/user path path/filepath plugin reflect regexp regexp/syntax runtime runtime/cgo runtime/coverage runtime/debug runtime/metrics runtime/pprof runtime/race runtime/trace slices sort strconv strings structs sync sync/atomic syscall testing testing/cryptotest testing/fstest testing/iotest testing/quick testing/slogtest testing/synctest text/scanner text/tabwriter text/template text/template/parse time time/tzdata unicode unicode/utf16 unicode/utf8 unique unsafe weak'.split(' '),
);
const isGoStdlib = (imp) => GO_STDLIB_PACKAGES.has(imp);
function parseGoModules(repoRoot, inv, errors) {
  const mods = [];
  const candidates = inv.files.filter((abs) => path.basename(abs) === 'go.mod').sort();
  for (const candidate of candidates) {
    const raw = fs.readFileSync(candidate, 'utf8');
    const m = raw.match(/^\s*module\s+("(?:\\.|[^"\\])*"|\S+)/m);
    if (!m) { errors.push(`Go ArchDAG: unparseable go.mod missing valid module directive (${path.relative(repoRoot, candidate)})`); continue; }
    let modName = m[1];
    if (modName === '(') { errors.push(`Go ArchDAG: grouped module directive unsupported in ${path.relative(repoRoot, candidate)}`); continue; }
    if (modName.startsWith('"')) {
      try { modName = JSON.parse(modName); } catch { errors.push(`Go ArchDAG: invalid quoted module path in ${path.relative(repoRoot, candidate)}`); continue; }
    }
    const clean = modName.replace(/\/$/, '');
    const replaced = new Set([...raw.matchAll(/^\s*replace\s+("(?:\\.|[^"\\])*"|\S+)\s+(?:\S+\s+)?=>/gm)].map((rm) => rm[1].replace(/^"|"$/g, '')));
    for (const blk of raw.matchAll(/^\s*replace\s*\(([\s\S]*?)^\s*\)/gm)) {
      for (const rm of blk[1].matchAll(/^\s*("(?:\\.|[^"\\])*"|\S+)\s+(?:\S+\s+)?=>/gm)) replaced.add(rm[1].replace(/^"|"$/g, ''));
    }
    mods.push({ modRoot: clean, mod: clean + '/', baseDir: path.dirname(candidate), replaced });
  }
  return mods;
}

function findImportCycle(graph) {
  const state = new Map();
  const stack = [];
  function dfs(node) {
    state.set(node, 1);
    stack.push(node);
    for (const dep of [...(graph[node] ?? [])].sort()) {
      const s = state.get(dep) ?? 0;
      if (s === 1) return [...stack.slice(stack.indexOf(dep)), dep];
      if (s === 0 && Object.hasOwn(graph, dep)) {
        const cycle = dfs(dep);
        if (cycle) return cycle;
      }
    }
    stack.pop();
    state.set(node, 2);
    return null;
  }
  for (const n of Object.keys(graph).sort()) {
    if ((state.get(n) ?? 0) === 0) {
      const c = dfs(n);
      if (c) return c;
    }
  }
  return null;
}

function checkGoArchDag(repoRoot, inv, errors, daemonRoot = 'daemon') {
  const modules = parseGoModules(repoRoot, inv, errors);
  const byDepth = [...modules].sort((a, b) => b.baseDir.length - a.baseDir.length);
  const byModLen = [...modules].sort((a, b) => b.modRoot.length - a.modRoot.length);
  const dPrefix = `${daemonRoot}/`;
  const normLayer = (d) => (d === daemonRoot ? '' : d.startsWith(dPrefix) ? d.slice(dPrefix.length) : d);
  const graph = {};
  let checked = 0;
  for (const abs of inv.files) {
    if (!abs.endsWith('.go') || abs.endsWith('_test.go')) continue;
    const modInfo = byDepth.find((m) => abs.startsWith(m.baseDir + path.sep));
    if (!modInfo) continue;
    const rel = path.relative(modInfo.baseDir, abs).split(path.sep).join('/');
    const relDir = normLayer(path.dirname(rel) === '.' ? '' : path.dirname(rel));
    const repoRelDir = normLayer(path.posix.dirname(path.relative(repoRoot, abs).split(path.sep).join('/')) === '.' ? '' : path.posix.dirname(path.relative(repoRoot, abs).split(path.sep).join('/')));
    const layerDirs = [...new Set([relDir, repoRelDir])];
    const pkg = path.dirname(rel) === '.' ? modInfo.modRoot : `${modInfo.mod}${path.dirname(rel)}`;
    const allImports = extractGoImports(fs.readFileSync(abs, 'utf8'));
    const knownModImports = allImports.filter((imp) => byModLen.some((m) => imp === m.modRoot || imp.startsWith(m.mod)));
    graph[pkg] = [...new Set([...(graph[pkg] ?? []), ...knownModImports])];
    checked++;

    if (layerDirs.some((d) => isPkgOrSub(d, 'pkg/brand'))) {
      for (const imp of allImports) {
        const isLocal = knownModImports.includes(imp);
        const isReplaced = [...modInfo.replaced].some((r) => imp === r || imp.startsWith(`${r}/`));
        if (!isGoStdlib(imp) || isLocal || isReplaced) {
          errors.push(`Go ArchDAG Layer 0 violation: ${rel} must be stdlib-only (imported ${imp})`);
        }
      }
    }
    for (const imp of knownModImports) {
      const impMod = byModLen.find((m) => imp === m.modRoot || imp.startsWith(m.mod));
      const impModRel = impMod ? normLayer(imp.slice(impMod.mod.length)) : '';
      const impRepoBase = impMod ? path.relative(repoRoot, impMod.baseDir).split(path.sep).join('/') : '';
      const impRepoRel = normLayer(impRepoBase && impRepoBase !== '.' ? `${impRepoBase}/${impModRel}`.replace(/\/$/, '') : impModRel);
      const impDirs = [...new Set([impModRel, impRepoRel])];
      for (const srcDir of layerDirs) {
        for (const dstDir of impDirs) {
          if ((isPkgOrSub(srcDir, 'internal/service') || isPkgOrSub(srcDir, 'internal/gateway'))
            && (isPkgOrSub(dstDir, 'internal/server') || isPkgOrSub(dstDir, 'internal/extensions'))) {
            errors.push(`Go ArchDAG layer violation: ${rel} must not import ${imp}`);
          }
          if (isPkgOrSub(srcDir, 'internal/service') && isPkgOrSub(dstDir, 'internal/gateway')) {
            errors.push(`Go ArchDAG Layer 2 violation: ${rel} must not import transport ${imp}`);
          }
          if (isPkgOrSub(srcDir, 'internal/service') && dstDir.startsWith('internal/service/') && imp !== pkg) {
            errors.push(`Go ArchDAG sibling isolation violation: ${rel} must not import sibling ${imp}`);
          }
        }
      }
    }
  }
  const cycle = findImportCycle(graph);
  if (cycle) errors.push(`Go ArchDAG cycle detected: ${cycle.join(' -> ')}`);
  return checked;
}

/** Scan store files, store aggregate groups, and non-test Go daemon files in a repo. */
export function scanStoreAndGoLocs(repoRoot, config, { inventory = null } = {}) {
  const inv = inventory ?? inventoryRepo(repoRoot);
  const p = resolvePaths(config);
  const storeGroups = new Map();
  const legacyGroups = new Map();
  const storeFileLocs = new Map();
  const goFileLocs = new Map();
  let filesScanned = 0;
  for (const abs of inv.files) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    const baseStore = storeBaseName(rel);
    if (baseStore) {
      filesScanned++;
      const loc = countLoc(abs);
      storeFileLocs.set(rel, loc);
      const groupKey = `${storePlatformBucket(rel, p)}:${baseStore}`;
      const grp = storeGroups.get(groupKey) ?? { total: 0, files: [] };
      grp.total += loc; grp.files.push(rel); storeGroups.set(groupKey, grp);
      const topDir = path.posix.dirname(rel).split('/')[0];
      const legKey = `${topDir === '.' ? 'root' : topDir}:${baseStore}`;
      const lgrp = legacyGroups.get(legKey) ?? { total: 0, files: [] };
      lgrp.total += loc; lgrp.files.push(rel); legacyGroups.set(legKey, lgrp);
    }
    if (rel.endsWith('.go') && !rel.endsWith('_test.go')) {
      filesScanned++;
      goFileLocs.set(rel, countLoc(abs));
    }
  }
  return { storeFileLocs, storeGroups, legacyGroups, goFileLocs, filesScanned, readErrors: inv.readErrors };
}

export function checkOneOwnerRatchet(repoRoot, config, { mode = 'dev', inventory = null } = {}) {
  const errors = [];
  const inv = inventory ?? inventoryRepo(repoRoot);
  errors.push(...inv.readErrors);

  const schRel = `${contractsDirRel(config)}/schema_v1.json`;
  const sch = readJsonSafe(path.join(repoRoot, schRel), schRel, { rejectDuplicateKeys: true });
  if (!sch.ok) errors.push(sch.error);
  else {
    try { validateSchemaDoc(sch.value); } catch (err) { errors.push(err.message); }
  }

  const ratchet = loadRatchet(repoRoot, config.guards.ratchet_file, mode, configFileRel(config));
  errors.push(...ratchet.errors);
  if (ratchet.data) {
    if (!ratchet.onboarding) verifyRatchetMonotonic(ratchet.prev, ratchet.data, errors);
    const seenErrs = new Set(errors);
    for (const h of ratchet.history ?? []) {
      const hErrs = [];
      verifyRatchetMonotonic(h.value, ratchet.data, hErrs, h.ref);
      for (const e of hErrs) if (!seenErrs.has(e)) { seenErrs.add(e); errors.push(e); }
    }
  }
  const normCapMap = (section, raw) => {
    const out = Object.create(null);
    for (const [k, v] of Object.entries(raw ?? {})) out[normalizeRatchetKey(section, k)] = v;
    return out;
  };
  const storeFileCaps = normCapMap('store_files', ratchet.data?.store_files);
  const storeAggCaps = ratchet.data?.store_aggregates ?? {};
  const goCaps = normCapMap('go_files', ratchet.data?.go_files);

  const p = resolvePaths(config);
  const scan = scanStoreAndGoLocs(repoRoot, config, { inventory: inv });
  const { storeGroups, legacyGroups, storeFileLocs, goFileLocs, filesScanned } = scan;
  for (const [rel, loc] of storeFileLocs.entries()) {
    const hasFileCap = Object.hasOwn(storeFileCaps, rel) ? 1 : 0;
    const code = checkStoreBudget(loc, 0, hasFileCap, storeFileCaps[rel] ?? 0, Number.MAX_SAFE_INTEGER);
    if (code === BUDGET_CODES.FAIL_FILE_CEILING) errors.push(`INV_ONE_OWNER_RATCHET: ${rel} is ${loc} LOC (exceeds native store ceiling ${LIMITS.NATIVE_STORE_FILE_LOC})`);
    else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) errors.push(`INV_ONE_OWNER_RATCHET: ${rel} is ${loc} LOC (exceeds ratchet cap ${storeFileCaps[rel]})`);
  }
  for (const [rel, loc] of goFileLocs.entries()) {
    const hasGoCap = Object.hasOwn(goCaps, rel) ? 1 : 0;
    const code = checkGoDaemonFile(loc, hasGoCap, goCaps[rel] ?? 0);
    if (code === BUDGET_CODES.FAIL_FILE_CEILING) errors.push(`INV_ONE_OWNER_RATCHET: Go daemon file ${rel} is ${loc} LOC (max ${LIMITS.GO_DAEMON_FILE_LOC})`);
    else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) errors.push(`INV_ONE_OWNER_RATCHET: Go daemon file ${rel} is ${loc} LOC (exceeds ratchet cap ${goCaps[rel]})`);
  }
  if (ratchet.data && ratchet.onboarding) {
    verifyOnboardingCaps(ratchet.data, storeFileLocs, storeGroups, legacyGroups, goFileLocs, errors);
  }
  for (const [grpKey, grp] of storeGroups.entries()) {
    const hasAggCap = Object.hasOwn(storeAggCaps, grpKey) ? 1 : 0;
    const code = checkStoreBudget(0, grp.total, hasAggCap, Number.MAX_SAFE_INTEGER, storeAggCaps[grpKey] ?? 0);
    if (code === BUDGET_CODES.FAIL_AGG_CEILING) errors.push(`INV_ONE_OWNER_RATCHET: store group "${grpKey}" is ${grp.total} aggregate LOC across [${grp.files.join(', ')}] (max ${LIMITS.NATIVE_STORE_AGG_LOC})`);
    else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) errors.push(`INV_ONE_OWNER_RATCHET: store group "${grpKey}" is ${grp.total} aggregate LOC (exceeds ratchet cap ${storeAggCaps[grpKey]})`);
  }
  for (const [legKey, lgrp] of legacyGroups.entries()) {
    if (!Object.hasOwn(storeAggCaps, legKey)) continue;
    const cap = storeAggCaps[legKey];
    if (checkStoreBudget(0, lgrp.total, 1, Number.MAX_SAFE_INTEGER, cap) === BUDGET_CODES.FAIL_RATCHET_REGRESSION) {
      errors.push(`INV_ONE_OWNER_RATCHET: legacy store group "${legKey}" is ${lgrp.total} aggregate LOC across [${lgrp.files.join(', ')}] (exceeds ratchet cap ${cap})`);
    }
  }
  const goChecked = checkGoArchDag(repoRoot, inv, errors, p.daemon);

  return {
    invariant: 'INV_ONE_OWNER_RATCHET',
    ok: errors.length === 0,
    errors,
    warnings: ratchet.warnings ?? [],
    stats: { files_scanned: filesScanned, store_groups: storeGroups.size, go_dag_files: goChecked },
  };
}
