/**
 * INV_ONE_OWNER_RATCHET:
 *   1. Single-owner rule on `contracts/schema_v1.json` (`owner: "core"|"shell"` + default).
 *   2. Native shell store ceilings: <= 500 LOC/file AND <= 1,200 LOC aggregate across extensions.
 *   3. Go daemon file ceiling: <= 1,000 LOC/file + acyclic import DAG & layer isolation.
 *   4. Monotonic ratchet (`delta <= 0`) against `spina.ratchet.json` baseline.
 *
 * Pure model functions mirror proved `verification/targets/spina_invariants/rattle/src/main.rt`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { BUDGET_CODES, LIMITS } from './constants.mjs';
import { validateSchemaDoc } from './gen-defaults.mjs';
import { listFilesSorted } from './hash.mjs';

export function checkOwnerValid(ownerCount, hasDefault) {
  return ownerCount === 1 && hasDefault === 1;
}

export function checkStoreBudget(fileLoc, aggregateLoc, hasRatchet, ratchetFileCap, ratchetAggCap) {
  if (hasRatchet === 1) {
    if (ratchetFileCap < fileLoc || ratchetAggCap < aggregateLoc) {
      return BUDGET_CODES.FAIL_RATCHET_REGRESSION;
    }
    return BUDGET_CODES.OK;
  }
  if (LIMITS.NATIVE_STORE_FILE_LOC < fileLoc) return BUDGET_CODES.FAIL_FILE_CEILING;
  if (LIMITS.NATIVE_STORE_AGG_LOC < aggregateLoc) return BUDGET_CODES.FAIL_AGG_CEILING;
  return BUDGET_CODES.OK;
}

export function checkGoDaemonFile(fileLoc, hasRatchet, ratchetCap) {
  if (hasRatchet === 1) {
    return ratchetCap < fileLoc ? BUDGET_CODES.FAIL_RATCHET_REGRESSION : BUDGET_CODES.OK;
  }
  return LIMITS.GO_DAEMON_FILE_LOC < fileLoc ? BUDGET_CODES.FAIL_FILE_CEILING : BUDGET_CODES.OK;
}

export function checkRatchetMonotonic(prevValue, nextValue) {
  return nextValue <= prevValue;
}

function countLoc(absPath) {
  const text = fs.readFileSync(absPath, 'utf8');
  if (text.length === 0) return 0;
  const lines = text.split('\n');
  return text.endsWith('\n') ? lines.length - 1 : lines.length;
}

/** Map `FooStore+Connection.swift` -> `FooStore` for aggregate store budget checks. */
function storeBaseName(filePath) {
  const base = path.basename(filePath);
  const extMatch = base.match(/^([A-Za-z0-9_]*Store)(?:[+._-][A-Za-z0-9_+.-]*)?\.(swift|kt|ets|cs|ts)$/);
  if (!extMatch) return null;
  if (/\.(test|spec)\.(ts|kt|swift)$/.test(base) || base.endsWith('Tests.swift') || base.endsWith('Test.kt')) {
    return null;
  }
  return extMatch[1];
}

function isTrackedInGit(repoRoot, relPosix) {
  try {
    execFileSync('git', ['-C', repoRoot, 'ls-files', '--error-unmatch', '--', relPosix], {
      stdio: 'ignore',
    });
    return true;
  } catch {
    return false;
  }
}

function readGitRatchetBaseline(repoRoot, ratchetFile) {
  const relPosix = ratchetFile.split(path.sep).join('/');
  const explicitRef = process.env.SPINA_RATCHET_BASE_REF?.trim() || '';
  let inGit = false;
  try {
    execFileSync('git', ['-C', repoRoot, 'rev-parse', '--is-inside-work-tree'], { stdio: 'ignore' });
    inGit = true;
  } catch {
    return { inGit: false, explicitRef, text: null, ref: null, error: explicitRef ? `INV_ONE_OWNER_RATCHET: SPINA_RATCHET_BASE_REF="${explicitRef}" requires a git repository` : null };
  }

  const candidates = [];
  if (explicitRef) {
    candidates.push(explicitRef);
  } else {
    // Prefer merge-base against default remote/local branch, else HEAD (if dirty) before HEAD~1.
    for (const base of ['origin/main', 'origin/master', 'main', 'master']) {
      try {
        const mb = execFileSync('git', ['-C', repoRoot, 'merge-base', 'HEAD', base], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        }).trim();
        const head = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD'], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        }).trim();
        if (mb && mb !== head && !candidates.includes(mb)) candidates.push(mb);
      } catch {
        // Branch not present.
      }
    }
    try {
      const dirty = execFileSync('git', ['-C', repoRoot, 'status', '--porcelain', '--', relPosix], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
      if (dirty.length > 0) candidates.push('HEAD');
      else candidates.push('HEAD~1');
    } catch {
      candidates.push('HEAD~1');
    }
  }

  for (const ref of candidates) {
    try {
      const text = execFileSync('git', ['-C', repoRoot, 'show', `${ref}:./${relPosix}`], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      return { inGit, explicitRef, text, ref, error: null };
    } catch {
      // Try next candidate ref.
    }
  }
  return { inGit, explicitRef, text: null, ref: null, error: null };
}

function loadRatchet(repoRoot, ratchetFile, mode = 'dev') {
  if (!ratchetFile) return { data: null, prev: null, errors: [], warnings: [] };
  const abs = path.join(repoRoot, ratchetFile);
  let data;
  try {
    data = JSON.parse(fs.readFileSync(abs, 'utf8'));
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { data: null, prev: null, errors: [`Configured ratchet_file not found: ${ratchetFile}`], warnings: [] };
    }
    return { data: null, prev: null, errors: [`INV_ONE_OWNER_RATCHET: invalid JSON in ${ratchetFile}: ${err.message}`], warnings: [] };
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return { data: null, prev: null, errors: [`INV_ONE_OWNER_RATCHET: ${ratchetFile} must be a JSON object`], warnings: [] };
  }

  const prevRel = `${ratchetFile}.prev`;
  const prevPath = path.join(repoRoot, prevRel);
  const gitBase = readGitRatchetBaseline(repoRoot, ratchetFile);
  if (gitBase.error) {
    return { data, prev: null, errors: [gitBase.error], warnings: [] };
  }

  // Never let a committed `.prev` file override git history or explicit SPINA_RATCHET_BASE_REF.
  if (gitBase.inGit && fs.existsSync(prevPath) && isTrackedInGit(repoRoot, prevRel.split(path.sep).join('/'))) {
    return {
      data,
      prev: null,
      errors: [`INV_ONE_OWNER_RATCHET: committed baseline file "${prevRel}" is forbidden; use git base ref`],
      warnings: [],
    };
  }

  let prev = null;
  const warnings = [];
  if (gitBase.explicitRef) {
    if (gitBase.text === null) {
      return {
        data,
        prev: null,
        errors: [`INV_ONE_OWNER_RATCHET: ratchet baseline ${gitBase.explicitRef}:${ratchetFile} not found`],
        warnings: [],
      };
    }
    try {
      prev = JSON.parse(gitBase.text);
    } catch (err) {
      return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: invalid baseline JSON in git ${gitBase.ref}:${ratchetFile}: ${err.message}`], warnings: [] };
    }
  } else if (fs.existsSync(prevPath) && !gitBase.inGit) {
    try {
      prev = JSON.parse(fs.readFileSync(prevPath, 'utf8'));
    } catch (err) {
      return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: invalid JSON in ${prevRel}: ${err.message}`], warnings: [] };
    }
  } else if (gitBase.text !== null) {
    try {
      prev = JSON.parse(gitBase.text);
    } catch (err) {
      return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: invalid baseline JSON in git ${gitBase.ref}:${ratchetFile}: ${err.message}`], warnings: [] };
    }
    if (!prev || typeof prev !== 'object' || Array.isArray(prev)) {
      return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: ratchet baseline in git ${gitBase.ref}:${ratchetFile} must be a JSON object`], warnings: [] };
    }
  } else {
    const msg = `INV_ONE_OWNER_RATCHET: no git baseline found for ${ratchetFile} (set SPINA_RATCHET_BASE_REF)`;
    if (mode === 'release') {
      return { data, prev: null, errors: [msg], warnings: [] };
    }
    warnings.push(msg);
  }

  for (const section of ['store_files', 'store_aggregates', 'go_files']) {
    const map = data[section];
    if (map === undefined) continue;
    if (!map || typeof map !== 'object' || Array.isArray(map)) {
      return { data, prev, errors: [`INV_ONE_OWNER_RATCHET: ${ratchetFile}.${section} must be an object`], warnings };
    }
    for (const [k, v] of Object.entries(map)) {
      if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) {
        return { data, prev, errors: [`INV_ONE_OWNER_RATCHET: ${ratchetFile}.${section}.${k} must be a non-negative finite number`], warnings };
      }
    }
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

function parseGoModules(repoRoot) {
  const mods = [];
  for (const candidate of [path.join(repoRoot, 'go.mod'), path.join(repoRoot, 'daemon', 'go.mod')]) {
    if (fs.existsSync(candidate)) {
      const m = fs.readFileSync(candidate, 'utf8').match(/^module\s+(\S+)/m);
      if (m) mods.push({ modRoot: m[1].replace(/\/$/, ''), mod: m[1].replace(/\/$/, '') + '/', baseDir: path.dirname(candidate) });
    }
  }
  return mods;
}

function stripGoComments(src) {
  let out = '';
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1];
    if (ch === '/' && next === '/') {
      while (i < src.length && src[i] !== '\n') i++;
    } else if (ch === '/' && next === '*') {
      i += 2;
      while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) i++;
      i += 2;
    } else if (ch === '"') {
      out += src[i++];
      while (i < src.length) {
        if (src[i] === '\\' && i + 1 < src.length) {
          out += src[i] + src[i + 1];
          i += 2;
        } else {
          out += src[i];
          if (src[i++] === '"') break;
        }
      }
    } else if (ch === '`') {
      out += src[i++];
      while (i < src.length) {
        out += src[i];
        if (src[i++] === '`') break;
      }
    } else {
      out += src[i++];
    }
  }
  return out;
}

function extractGoImports(goSource) {
  const cleaned = stripGoComments(goSource);
  const imports = [];
  const blockRe = /import\s*\(([\s\S]*?)\)/g;
  let m;
  while ((m = blockRe.exec(cleaned)) !== null) {
    for (const sm of m[1].matchAll(/["`]([^"`]+)["`]/g)) {
      imports.push(sm[1]);
    }
  }
  const singleRe = /^import\s+(?:[a-zA-Z0-9_.]+\s+)?["`]([^"`]+)["`]/gm;
  while ((m = singleRe.exec(cleaned)) !== null) {
    imports.push(m[1]);
  }
  return [...new Set(imports)];
}

function findImportCycle(graph) {
  const state = new Map(); // 0=unvisited, 1=visiting, 2=done
  const stack = [];
  const nodes = Object.keys(graph).sort();

  function dfs(node) {
    state.set(node, 1);
    stack.push(node);
    for (const dep of [...(graph[node] ?? [])].sort()) {
      const s = state.get(dep) ?? 0;
      if (s === 1) {
        const idx = stack.indexOf(dep);
        return [...stack.slice(idx), dep];
      }
      if (s === 0 && Object.hasOwn(graph, dep)) {
        const cycle = dfs(dep);
        if (cycle) return cycle;
      }
    }
    stack.pop();
    state.set(node, 2);
    return null;
  }

  for (const n of nodes) {
    if ((state.get(n) ?? 0) === 0) {
      const c = dfs(n);
      if (c) return c;
    }
  }
  return null;
}

function checkGoArchDag(repoRoot, errors) {
  const modules = parseGoModules(repoRoot);
  if (modules.length === 0) return 0;
  let checked = 0;
  for (const modInfo of modules) {
    const graph = {};
    for (const abs of listFilesSorted(modInfo.baseDir)) {
      if (!abs.endsWith('.go') || abs.endsWith('_test.go')) continue;
      const rel = path.relative(modInfo.baseDir, abs).split(path.sep).join('/');
      const relDir = path.dirname(rel) === '.' ? '' : path.dirname(rel);
      const pkg = relDir ? `${modInfo.mod}${relDir}` : modInfo.modRoot;
      const src = fs.readFileSync(abs, 'utf8');
      const allImports = extractGoImports(src);
      for (const imp of allImports) {
        if (relDir.startsWith('pkg/brand') && imp.includes('.') && !imp.startsWith('internal/')) {
          errors.push(`Go ArchDAG Layer 0 violation: ${rel} must be stdlib-only (imported ${imp})`);
        }
      }
      const localImports = allImports.filter((imp) => imp === modInfo.modRoot || imp.startsWith(modInfo.mod));
      graph[pkg] = [...new Set([...(graph[pkg] ?? []), ...localImports])];
      checked++;

      for (const imp of localImports) {
        if (relDir.startsWith('pkg/brand')) {
          errors.push(`Go ArchDAG Layer 0 violation: ${rel} must be stdlib-only (imported ${imp})`);
        }
        if (
          (relDir.startsWith('internal/service') || relDir.startsWith('internal/gateway')) &&
          (imp.startsWith(`${modInfo.mod}internal/server`) || imp.startsWith(`${modInfo.mod}internal/extensions`))
        ) {
          errors.push(`Go ArchDAG layer violation: ${rel} must not import ${imp}`);
        }
        if (relDir.startsWith('internal/service') && imp.startsWith(`${modInfo.mod}internal/gateway`)) {
          errors.push(`Go ArchDAG Layer 2 violation: ${rel} must not import transport ${imp}`);
        }
        if (relDir.startsWith('internal/service') && imp.startsWith(`${modInfo.mod}internal/service/`) && imp !== pkg) {
          errors.push(`Go ArchDAG sibling isolation violation: ${rel} must not import sibling ${imp}`);
        }
      }
    }
    const cycle = findImportCycle(graph);
    if (cycle) {
      errors.push(`Go ArchDAG cycle detected: ${cycle.join(' -> ')}`);
    }
  }
  return checked;
}

export function checkOneOwnerRatchet(repoRoot, config, { mode = 'dev' } = {}) {
  const errors = [];

  // 1. Single-owner rule on contracts/schema_v1.json
  const schemaPath = path.join(repoRoot, 'contracts', 'schema_v1.json');
  if (fs.existsSync(schemaPath)) {
    try {
      const schemaDoc = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
      validateSchemaDoc(schemaDoc);
    } catch (err) {
      errors.push(err.message);
    }
  } else {
    errors.push('Missing contracts/schema_v1.json');
  }

  // 2. Ratchet baseline load + monotonic non-regression check
  const ratchet = loadRatchet(repoRoot, config.guards.ratchet_file, mode);
  errors.push(...ratchet.errors);
  if (ratchet.data) {
    verifyRatchetMonotonic(ratchet.prev, ratchet.data, errors);
  }
  const storeFileCaps = ratchet.data?.store_files ?? {};
  const storeAggCaps = ratchet.data?.store_aggregates ?? {};
  const goCaps = ratchet.data?.go_files ?? {};

  // 3. Native shell store ceilings (<= 500 LOC/file AND <= 1,200 LOC aggregate)
  const storeGroups = new Map();
  let filesScanned = 0;
  for (const abs of listFilesSorted(repoRoot)) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    const baseStore = storeBaseName(rel);
    if (baseStore) {
      filesScanned++;
      const loc = countLoc(abs);
      const hasFileCap = Object.hasOwn(storeFileCaps, rel) ? 1 : 0;
      const code = checkStoreBudget(loc, 0, hasFileCap, storeFileCaps[rel] ?? 0, Number.MAX_SAFE_INTEGER);
      if (code === BUDGET_CODES.FAIL_FILE_CEILING) {
        errors.push(`INV_ONE_OWNER_RATCHET: ${rel} is ${loc} LOC (exceeds native store ceiling ${LIMITS.NATIVE_STORE_FILE_LOC})`);
      } else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) {
        errors.push(`INV_ONE_OWNER_RATCHET: ${rel} is ${loc} LOC (exceeds ratchet cap ${storeFileCaps[rel]})`);
      }
      const topDir = path.posix.dirname(rel).split('/')[0];
      const groupKey = `${topDir === '.' ? 'root' : topDir}:${baseStore}`;
      const grp = storeGroups.get(groupKey) ?? { total: 0, files: [] };
      grp.total += loc;
      grp.files.push(rel);
      storeGroups.set(groupKey, grp);
    }

    // 4. Go daemon file ceiling (<= 1,000 LOC/file)
    if (rel.endsWith('.go') && !rel.endsWith('_test.go')) {
      filesScanned++;
      const loc = countLoc(abs);
      const hasGoCap = Object.hasOwn(goCaps, rel) ? 1 : 0;
      const code = checkGoDaemonFile(loc, hasGoCap, goCaps[rel] ?? 0);
      if (code === BUDGET_CODES.FAIL_FILE_CEILING) {
        errors.push(`INV_ONE_OWNER_RATCHET: Go daemon file ${rel} is ${loc} LOC (max ${LIMITS.GO_DAEMON_FILE_LOC})`);
      } else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) {
        errors.push(`INV_ONE_OWNER_RATCHET: Go daemon file ${rel} is ${loc} LOC (exceeds ratchet cap ${goCaps[rel]})`);
      }
    }
  }

  for (const [grpKey, grp] of storeGroups.entries()) {
    const hasAggCap = Object.hasOwn(storeAggCaps, grpKey) ? 1 : 0;
    const code = checkStoreBudget(0, grp.total, hasAggCap, Number.MAX_SAFE_INTEGER, storeAggCaps[grpKey] ?? 0);
    if (code === BUDGET_CODES.FAIL_AGG_CEILING) {
      errors.push(`INV_ONE_OWNER_RATCHET: store group "${grpKey}" is ${grp.total} aggregate LOC across [${grp.files.join(', ')}] (max ${LIMITS.NATIVE_STORE_AGG_LOC})`);
    } else if (code === BUDGET_CODES.FAIL_RATCHET_REGRESSION) {
      errors.push(`INV_ONE_OWNER_RATCHET: store group "${grpKey}" is ${grp.total} aggregate LOC (exceeds ratchet cap ${storeAggCaps[grpKey]})`);
    }
  }

  // 5. Go TestServerArchDAG acyclic & layer check
  const goChecked = checkGoArchDag(repoRoot, errors);

  return {
    invariant: 'INV_ONE_OWNER_RATCHET',
    ok: errors.length === 0,
    errors,
    warnings: ratchet.warnings ?? [],
    stats: { files_scanned: filesScanned, store_groups: storeGroups.size, go_dag_files: goChecked },
  };
}
