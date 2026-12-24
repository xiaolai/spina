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
  const extMatch = base.match(/^([A-Za-z0-9_]*Store)(?:[+._-][A-Za-z0-9_.-]*)?\.(swift|kt|ets|cs|ts)$/);
  if (!extMatch) return null;
  if (/\.(test|spec)\.(ts|kt|swift)$/.test(base) || base.endsWith('Tests.swift') || base.endsWith('Test.kt')) {
    return null;
  }
  return extMatch[1];
}

function readGitRatchetBaseline(repoRoot, ratchetFile) {
  const relPosix = ratchetFile.split(path.sep).join('/');
  const explicitRef = process.env.SPINA_RATCHET_BASE_REF?.trim();
  const candidates = explicitRef ? [explicitRef] : [];
  try {
    // Detect uncommitted edits vs HEAD first, otherwise compare against HEAD~1 when HEAD touches the file.
    const statusOut = execFileSync('git', ['-C', repoRoot, 'status', '--porcelain', '--', relPosix], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (!explicitRef) {
      if (statusOut.length > 0) {
        candidates.push('HEAD');
      } else {
        candidates.push('HEAD~1', 'HEAD');
      }
    }
  } catch {
    return { inGit: false, text: null };
  }
  for (const ref of candidates) {
    try {
      const text = execFileSync('git', ['-C', repoRoot, 'show', `${ref}:./${relPosix}`], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      return { inGit: true, text, ref };
    } catch {
      // Try next candidate ref.
    }
  }
  return { inGit: true, text: null, ref: null };
}

function loadRatchet(repoRoot, ratchetFile) {
  if (!ratchetFile) return { data: null, prev: null, errors: [] };
  const abs = path.join(repoRoot, ratchetFile);
  let data;
  try {
    data = JSON.parse(fs.readFileSync(abs, 'utf8'));
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { data: null, prev: null, errors: [`Configured ratchet_file not found: ${ratchetFile}`] };
    }
    return { data: null, prev: null, errors: [`INV_ONE_OWNER_RATCHET: invalid JSON in ${ratchetFile}: ${err.message}`] };
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return { data: null, prev: null, errors: [`INV_ONE_OWNER_RATCHET: ${ratchetFile} must be a JSON object`] };
  }

  let prev = null;
  const prevPath = path.join(repoRoot, `${ratchetFile}.prev`);
  if (fs.existsSync(prevPath)) {
    try {
      prev = JSON.parse(fs.readFileSync(prevPath, 'utf8'));
    } catch (err) {
      return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: invalid JSON in ${ratchetFile}.prev: ${err.message}`] };
    }
    if (!prev || typeof prev !== 'object' || Array.isArray(prev)) {
      return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: ${ratchetFile}.prev must be a JSON object`] };
    }
  } else {
    const gitBase = readGitRatchetBaseline(repoRoot, ratchetFile);
    if (gitBase.text !== null) {
      try {
        prev = JSON.parse(gitBase.text);
      } catch (err) {
        return { data, prev: null, errors: [`INV_ONE_OWNER_RATCHET: invalid baseline JSON in git ${gitBase.ref}:${ratchetFile}: ${err.message}`] };
      }
    } else if (gitBase.inGit && process.env.SPINA_RATCHET_BASE_REF?.trim()) {
      return {
        data,
        prev: null,
        errors: [`INV_ONE_OWNER_RATCHET: ratchet baseline ${process.env.SPINA_RATCHET_BASE_REF}:${ratchetFile} not found`],
      };
    }
  }
  return { data, prev, errors: [] };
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

function parseGoModuleName(repoRoot) {
  for (const candidate of [path.join(repoRoot, 'go.mod'), path.join(repoRoot, 'daemon', 'go.mod')]) {
    if (fs.existsSync(candidate)) {
      const m = fs.readFileSync(candidate, 'utf8').match(/^module\s+(\S+)/m);
      if (m) return { mod: m[1].replace(/\/$/, '') + '/', baseDir: path.dirname(candidate) };
    }
  }
  return null;
}

function stripGoComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
}

function extractGoImports(goSource) {
  const cleaned = stripGoComments(goSource);
  const imports = [];
  const blockRe = /import\s*\(([\s\S]*?)\)/g;
  let m;
  while ((m = blockRe.exec(cleaned)) !== null) {
    for (const line of m[1].split('\n')) {
      const sm = line.match(/"([^"]+)"/);
      if (sm) imports.push(sm[1]);
    }
  }
  const singleRe = /^import\s+(?:[a-zA-Z0-9_.]+\s+)?"([^"]+)"/gm;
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
  const modInfo = parseGoModuleName(repoRoot);
  if (!modInfo) return 0;
  const graph = {};
  let checked = 0;

  for (const abs of listFilesSorted(modInfo.baseDir)) {
    if (!abs.endsWith('.go') || abs.endsWith('_test.go')) continue;
    const rel = path.relative(modInfo.baseDir, abs).split(path.sep).join('/');
    const relDir = path.dirname(rel) === '.' ? '' : path.dirname(rel);
    const pkg = `${modInfo.mod}${relDir}`;
    const src = fs.readFileSync(abs, 'utf8');
    const localImports = extractGoImports(src).filter((imp) => imp.startsWith(modInfo.mod));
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
  return checked;
}

export function checkOneOwnerRatchet(repoRoot, config) {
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
  const ratchet = loadRatchet(repoRoot, config.guards.ratchet_file);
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
      const dirKey = path.posix.dirname(rel);
      const groupKey = `${dirKey === '.' ? 'root' : dirKey}:${baseStore}`;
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
    stats: { files_scanned: filesScanned, store_groups: storeGroups.size, go_dag_files: goChecked },
  };
}
