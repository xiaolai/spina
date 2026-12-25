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
import { BUDGET_CODES, LIMITS } from './constants.mjs';
import { validateSchemaDoc } from './gen-defaults.mjs';
import { assertNoSymlinkEscape, inventoryRepo } from './hash.mjs';
import { extractGoImports } from './lexer.mjs';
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
  const m = base.match(/^([\p{L}\p{N}_]*(?:Store|_store))(?:Helper|Manager|Ext|[+._-][^/\\]*)?\.(swift|kt|ets|cs|ts|rs)$/u);
  if (!m) return null;
  if (/\.(test|spec)\.(ts|kt|swift)$/.test(base) || /(?:Tests\.swift|Test\.kt|_test\.rs)$/.test(base)) return null;
  return m[1];
}

function storePlatformBucket(rel) {
  const parts = path.posix.dirname(rel).toLowerCase().split('/');
  const nonApple = new Set(['android', 'harmony', 'windows', 'linux', 'web']);
  const appleRoots = new Set(['macos', 'ios', 'apple']);
  if (appleRoots.has(parts[0]) || (parts[0] === 'clients' && appleRoots.has(parts[1]))) return 'apple';
  if (nonApple.has(parts[0]) || (parts[0] === 'clients' && nonApple.has(parts[1]))) return parts[0] === 'clients' ? parts[1] : parts[0];
  if (rel.endsWith('.swift')) return 'apple';
  return parts[0] === '.' ? 'root' : parts[0];
}

function validateRatchetObject(obj, label) {
  if (!isPlainObject(obj)) return `${label} must be a plain JSON object`;
  for (const section of ['store_files', 'store_aggregates', 'go_files']) {
    const map = obj[section];
    if (map === undefined) continue;
    if (!isPlainObject(map)) return `${label}.${section} must be a JSON object`;
    for (const [k, v] of Object.entries(map)) {
      if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) {
        return `${label}.${section}.${k} must be a non-negative finite number`;
      }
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

function readGitRatchetBaseline(repoRoot, ratchetFile, mode) {
  const relPosix = ratchetFile.split(path.sep).join('/');
  const explicitRef = process.env.SPINA_RATCHET_BASE_REF?.trim() || '';
  if (explicitRef.startsWith('-')) {
    return { inGit: false, explicitRef, text: null, ref: null, error: `INV_ONE_OWNER_RATCHET: SPINA_RATCHET_BASE_REF must not start with "-": ${explicitRef}` };
  }
  const hasDotGit = hasGitDir(repoRoot);
  let inGit = false;
  try {
    execFileSync('git', ['-C', repoRoot, 'rev-parse', '--is-inside-work-tree'], { stdio: 'ignore' });
    inGit = true;
  } catch (err) {
    if (explicitRef) return { inGit: false, explicitRef, text: null, ref: null, error: `INV_ONE_OWNER_RATCHET: SPINA_RATCHET_BASE_REF="${explicitRef}" requires a git repository` };
    if (hasDotGit || err?.code === 'ENOENT') {
      return { inGit: hasDotGit, explicitRef, text: null, ref: null, error: `INV_ONE_OWNER_RATCHET: git unavailable or failed while verifying ratchet baseline` };
    }
    return { inGit: false, explicitRef, text: null, ref: null, error: null };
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
        return { inGit, explicitRef, text: null, ref: null, error: `INV_ONE_OWNER_RATCHET: git status failed while selecting ratchet baseline: ${err.message}` };
      }
    }
  }
  try {
    const text = execFileSync('git', ['-C', repoRoot, 'show', `${targetRef}:./${relPosix}`], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return { inGit, explicitRef, text, ref: targetRef, error: null };
  } catch {
    return { inGit, explicitRef, text: null, ref: targetRef, error: null };
  }
}

function parseGitBaseline(gitBase, ratchetFile) {
  try {
    const dup = findDuplicateJsonKey(gitBase.text);
    if (dup !== null) return { error: `INV_ONE_OWNER_RATCHET: duplicate JSON key "${dup}" in ${gitBase.ref}:${ratchetFile}` };
    const parsed = JSON.parse(gitBase.text);
    const pErr = validateRatchetObject(parsed, `${gitBase.ref}:${ratchetFile}`);
    if (pErr) return { error: `INV_ONE_OWNER_RATCHET: ${pErr}` };
    return { value: parsed };
  } catch (err) {
    return { error: `INV_ONE_OWNER_RATCHET: invalid baseline JSON in ${gitBase.ref}:${ratchetFile}: ${err.message}` };
  }
}

function loadRatchet(repoRoot, ratchetFile, mode = 'dev') {
  if (!ratchetFile) return { data: null, prev: null, errors: [], warnings: [] };
  let abs;
  try {
    abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, ratchetFile));
  } catch (err) {
    return { data: null, prev: null, errors: [`INV_ONE_OWNER_RATCHET: ${err.message}`], warnings: [] };
  }
  const loaded = readJsonSafe(abs, ratchetFile, { rejectDuplicateKeys: true });
  if (!loaded.ok) return { data: null, prev: null, errors: [`INV_ONE_OWNER_RATCHET: ${loaded.error}`], warnings: [] };
  const data = loaded.value;
  const shapeErr = validateRatchetObject(data, ratchetFile);
  if (shapeErr) return { data: null, prev: null, errors: [`INV_ONE_OWNER_RATCHET: ${shapeErr}`], warnings: [] };

  const prevRel = `${ratchetFile}.prev`;
  const prevPath = path.join(repoRoot, prevRel);
  const gitBase = readGitRatchetBaseline(repoRoot, ratchetFile, mode);
  if (gitBase.error) return { data, prev: null, errors: [gitBase.error], warnings: [] };

  if (gitBase.inGit && fs.existsSync(prevPath) && isTrackedInGit(repoRoot, prevRel.split(path.sep).join('/'))) {
    return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: committed baseline file "${prevRel}" is forbidden; use git base ref`], warnings: [] };
  }

  let prev = null;
  const warnings = [];
  if (gitBase.explicitRef) {
    if (gitBase.text === null) return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: ratchet baseline ${gitBase.explicitRef}:${ratchetFile} not found`], warnings: [] };
    const pb = parseGitBaseline(gitBase, ratchetFile);
    if (pb.error) return { data, prev: null, errors: [pb.error], warnings: [] };
    prev = pb.value;
  } else if (fs.existsSync(prevPath) && !gitBase.inGit) {
    let safePrev;
    try { safePrev = assertNoSymlinkEscape(repoRoot, prevPath); } catch (err) { return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: ${err.message}`], warnings: [] }; }
    const pLoaded = readJsonSafe(safePrev, prevRel, { rejectDuplicateKeys: true });
    if (!pLoaded.ok) return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: ${pLoaded.error}`], warnings: [] };
    const pErr = validateRatchetObject(pLoaded.value, prevRel);
    if (pErr) return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: ${pErr}`], warnings: [] };
    prev = pLoaded.value;
  } else if (gitBase.text !== null) {
    const pb = parseGitBaseline(gitBase, ratchetFile);
    if (pb.error) return { data, prev: null, errors: [pb.error], warnings: [] };
    prev = pb.value;
  } else {
    const msg = `INV_ONE_OWNER_RATCHET: no git baseline found at ${gitBase.ref ?? 'base'}:${ratchetFile} (set SPINA_RATCHET_BASE_REF)`;
    if (mode === 'release' || gitBase.inGit) return { data, prev: null, errors: [msg], warnings: [] };
    warnings.push(msg);
  }
  return { data, prev, errors: [], warnings };
}

function verifyRatchetMonotonic(prev, curr, errors) {
  if (!prev || !curr) return;
  for (const section of ['store_files', 'store_aggregates', 'go_files']) {
    const prevMap = prev[section] ?? {};
    const currMap = curr[section] ?? {};
    for (const [k, val] of Object.entries(currMap)) {
      if (!Object.hasOwn(prevMap, k)) {
        errors.push(`INV_ONE_OWNER_RATCHET: new legacy exemption "${section}.${k}" (${val}) cannot be added to spina.ratchet.json`);
      } else if (!checkRatchetMonotonic(prevMap[k], val)) {
        errors.push(`INV_ONE_OWNER_RATCHET: ratchet regression "${section}.${k}": ${prevMap[k]} -> ${val} (delta must be <= 0)`);
      }
    }
  }
}

const isPkgOrSub = (relDir, name) => relDir === name || relDir.startsWith(`${name}/`);

const GO_STDLIB_PACKAGES = new Set(
  'archive/tar archive/zip bufio bytes cmp compress/bzip2 compress/flate compress/gzip compress/lzw compress/zlib container/heap container/list container/ring context crypto crypto/aes crypto/cipher crypto/des crypto/dsa crypto/ecdh crypto/ecdsa crypto/ed25519 crypto/elliptic crypto/fips140 crypto/hkdf crypto/hmac crypto/hpke crypto/md5 crypto/mldsa crypto/mlkem crypto/mlkem/mlkemtest crypto/pbkdf2 crypto/rand crypto/rc4 crypto/rsa crypto/sha1 crypto/sha256 crypto/sha3 crypto/sha512 crypto/subtle crypto/tls crypto/x509 crypto/x509/pkix database/sql database/sql/driver debug/buildinfo debug/dwarf debug/elf debug/gosym debug/macho debug/pe debug/plan9obj embed encoding encoding/ascii85 encoding/asn1 encoding/base32 encoding/base64 encoding/binary encoding/csv encoding/gob encoding/hex encoding/json encoding/json/jsontext encoding/json/v2 encoding/pem encoding/xml errors expvar flag fmt go/ast go/build go/build/constraint go/constant go/doc go/doc/comment go/format go/importer go/parser go/printer go/scanner go/token go/types go/version hash hash/adler32 hash/crc32 hash/crc64 hash/fnv hash/maphash html html/template image image/color image/color/palette image/draw image/gif image/jpeg image/png index/suffixarray io io/fs io/ioutil iter log log/slog log/syslog maps math math/big math/bits math/cmplx math/rand math/rand/v2 mime mime/multipart mime/quotedprintable net net/http net/http/cgi net/http/cookiejar net/http/fcgi net/http/httptest net/http/httptrace net/http/httputil net/http/pprof net/mail net/netip net/rpc net/rpc/jsonrpc net/smtp net/textproto net/url os os/exec os/signal os/user path path/filepath plugin reflect regexp regexp/syntax runtime runtime/cgo runtime/coverage runtime/debug runtime/metrics runtime/pprof runtime/race runtime/trace slices sort strconv strings structs sync sync/atomic syscall testing testing/cryptotest testing/fstest testing/iotest testing/quick testing/slogtest testing/synctest text/scanner text/tabwriter text/template text/template/parse time time/tzdata unicode unicode/utf16 unicode/utf8 unique unsafe uuid weak'.split(' '),
);
const isGoStdlib = (imp) => GO_STDLIB_PACKAGES.has(imp);
function parseGoModules(repoRoot, errors) {
  const mods = [];
  for (const candidate of [path.join(repoRoot, 'go.mod'), path.join(repoRoot, 'daemon', 'go.mod')]) {
    if (!fs.existsSync(candidate)) continue;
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

function checkGoArchDag(repoRoot, errors) {
  const modules = parseGoModules(repoRoot, errors);
  const normLayer = (d) => (d === 'daemon' ? '' : d.startsWith('daemon/') ? d.slice(7) : d);
  const graph = {};
  let checked = 0;
  for (const modInfo of modules) {
    for (const abs of inventoryRepo(modInfo.baseDir).files) {
      if (!abs.endsWith('.go') || abs.endsWith('_test.go')) continue;
      const rel = path.relative(modInfo.baseDir, abs).split(path.sep).join('/');
      const relDir = normLayer(path.dirname(rel) === '.' ? '' : path.dirname(rel));
      const pkg = path.dirname(rel) === '.' ? modInfo.modRoot : `${modInfo.mod}${path.dirname(rel)}`;
      const allImports = extractGoImports(fs.readFileSync(abs, 'utf8'));
      const knownModImports = allImports.filter((imp) => modules.some((m) => imp === m.modRoot || imp.startsWith(m.mod)));
      const localImports = allImports.filter((imp) => imp === modInfo.modRoot || imp.startsWith(modInfo.mod));
      graph[pkg] = [...new Set([...(graph[pkg] ?? []), ...knownModImports])];
      checked++;

      if (isPkgOrSub(relDir, 'pkg/brand')) {
        for (const imp of allImports) {
          const isLocal = knownModImports.includes(imp);
          const isReplaced = [...modInfo.replaced].some((r) => imp === r || imp.startsWith(`${r}/`));
          if (!isGoStdlib(imp) || isLocal || isReplaced) {
            errors.push(`Go ArchDAG Layer 0 violation: ${rel} must be stdlib-only (imported ${imp})`);
          }
        }
      }
      for (const imp of localImports) {
        const impRel = normLayer(imp.slice(modInfo.mod.length));
        if ((isPkgOrSub(relDir, 'internal/service') || isPkgOrSub(relDir, 'internal/gateway'))
          && (isPkgOrSub(impRel, 'internal/server') || isPkgOrSub(impRel, 'internal/extensions'))) {
          errors.push(`Go ArchDAG layer violation: ${rel} must not import ${imp}`);
        }
        if (isPkgOrSub(relDir, 'internal/service') && isPkgOrSub(impRel, 'internal/gateway')) {
          errors.push(`Go ArchDAG Layer 2 violation: ${rel} must not import transport ${imp}`);
        }
        if (isPkgOrSub(relDir, 'internal/service') && impRel.startsWith('internal/service/') && imp !== pkg) {
          errors.push(`Go ArchDAG sibling isolation violation: ${rel} must not import sibling ${imp}`);
        }
      }
    }
  }
  const cycle = findImportCycle(graph);
  if (cycle) errors.push(`Go ArchDAG cycle detected: ${cycle.join(' -> ')}`);
  return checked;
}

export function checkOneOwnerRatchet(repoRoot, config, { mode = 'dev', inventory = null } = {}) {
  const errors = [];
  const inv = inventory ?? inventoryRepo(repoRoot);
  errors.push(...inv.readErrors);

  const sch = readJsonSafe(path.join(repoRoot, 'contracts', 'schema_v1.json'), 'contracts/schema_v1.json', { rejectDuplicateKeys: true });
  if (!sch.ok) errors.push(sch.error);
  else {
    try { validateSchemaDoc(sch.value); } catch (err) { errors.push(err.message); }
  }

  const ratchet = loadRatchet(repoRoot, config.guards.ratchet_file, mode);
  errors.push(...ratchet.errors);
  if (ratchet.data) verifyRatchetMonotonic(ratchet.prev, ratchet.data, errors);
  const storeFileCaps = ratchet.data?.store_files ?? {};
  const storeAggCaps = ratchet.data?.store_aggregates ?? {};
  const goCaps = ratchet.data?.go_files ?? {};

  const storeGroups = new Map();
  const legacyGroups = new Map();
  let filesScanned = 0;
  for (const abs of inv.files) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    const baseStore = storeBaseName(rel);
    if (baseStore) {
      filesScanned++;
      const loc = countLoc(abs);
      const hasFileCap = Object.hasOwn(storeFileCaps, rel) ? 1 : 0;
      const code = checkStoreBudget(loc, 0, hasFileCap, storeFileCaps[rel] ?? 0, Number.MAX_SAFE_INTEGER);
      if (code === BUDGET_CODES.FAIL_FILE_CEILING) errors.push(`INV_ONE_OWNER_RATCHET: ${rel} is ${loc} LOC (exceeds native store ceiling ${LIMITS.NATIVE_STORE_FILE_LOC})`);
      else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) errors.push(`INV_ONE_OWNER_RATCHET: ${rel} is ${loc} LOC (exceeds ratchet cap ${storeFileCaps[rel]})`);
      const groupKey = `${storePlatformBucket(rel)}:${baseStore}`;
      const grp = storeGroups.get(groupKey) ?? { total: 0, files: [] };
      grp.total += loc; grp.files.push(rel); storeGroups.set(groupKey, grp);
      const topDir = path.posix.dirname(rel).split('/')[0];
      const legKey = `${topDir === '.' ? 'root' : topDir}:${baseStore}`;
      const lgrp = legacyGroups.get(legKey) ?? { total: 0, files: [] };
      lgrp.total += loc; lgrp.files.push(rel); legacyGroups.set(legKey, lgrp);
    }
    if (rel.endsWith('.go') && !rel.endsWith('_test.go')) {
      filesScanned++;
      const loc = countLoc(abs);
      const hasGoCap = Object.hasOwn(goCaps, rel) ? 1 : 0;
      const code = checkGoDaemonFile(loc, hasGoCap, goCaps[rel] ?? 0);
      if (code === BUDGET_CODES.FAIL_FILE_CEILING) errors.push(`INV_ONE_OWNER_RATCHET: Go daemon file ${rel} is ${loc} LOC (max ${LIMITS.GO_DAEMON_FILE_LOC})`);
      else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) errors.push(`INV_ONE_OWNER_RATCHET: Go daemon file ${rel} is ${loc} LOC (exceeds ratchet cap ${goCaps[rel]})`);
    }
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
  const goChecked = checkGoArchDag(repoRoot, errors);

  return {
    invariant: 'INV_ONE_OWNER_RATCHET',
    ok: errors.length === 0,
    errors,
    warnings: ratchet.warnings ?? [],
    stats: { files_scanned: filesScanned, store_groups: storeGroups.size, go_dag_files: goChecked },
  };
}
