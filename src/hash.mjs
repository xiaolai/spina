/**
 * Deterministic SHA-256 helpers, contract bundle hashing, symlink safety checks,
 * single-pass repository inventory, and `@generated` banners.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { DEFAULT_PATHS, SPINA_VERSION, resolvePaths } from './constants.mjs';
import { cmpCodeUnit } from './utils.mjs';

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

/**
 * Walk `dirPath` deterministically, ignoring `build`/`dist`/`target` ONLY at `rootDir`
 * top level so nested source folders like `apple/Sources/build/HugeStore.swift` cannot
 * hide from ratchets or guards. Also records symlinks instead of silently dropping them.
 */
export function inventoryRepo(dirPath, { topLevelIgnore = TOP_LEVEL_IGNORE, alwaysIgnore = new Set(['.git', 'node_modules']), includeSymlinks = false } = {}) {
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

  // Tonus #3090 ruling: inside git repos use `git ls-files --cached --others --exclude-standard`
  // so tracked build/HugeStore.swift stays visible while gitignored nested target/.build/bin/ stay excluded.
  if (alwaysIgnore.size > 0 && fs.existsSync(path.join(dirPath, '.git'))) {
    let raw;
    try {
      raw = execFileSync('git', ['-C', dirPath, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], {
        env: cleanGitEnv(), encoding: 'utf8', maxBuffer: 128 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      readErrors.push(`git ls-files failed for ${dirPath}: ${err.message}`);
      return { files, symlinks, ordered, readErrors };
    }
    const dirSymCache = new Map();
    const hasSymlinkParent = (relPosix) => {
      const parts = relPosix.split('/');
      let cur = dirPath;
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
      const full = path.join(dirPath, rel);
      if (hasSymlinkParent(rel)) { symlinks.push(full); if (includeSymlinks) ordered.push(full); continue; }
      let st;
      try { st = fs.lstatSync(full); } catch (err) { if (err?.code === 'ENOENT') continue; readErrors.push(`lstat failed for ${full}: ${err.message}`); continue; }
      if (st.isSymbolicLink()) { symlinks.push(full); if (includeSymlinks) ordered.push(full); }
      else if (st.isFile()) { files.push(full); ordered.push(full); }
    }
    return { files, symlinks, ordered, readErrors };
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

/** Compute per-file SHA-256 map and combined bundle digest for `contracts/`. */
export function hashContractsDir(repoRoot) {
  const contractsDir = path.join(repoRoot, 'contracts');
  let st = null;
  try {
    st = fs.lstatSync(contractsDir);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  if (st !== null) {
    assertNoSymlinkEscape(repoRoot, contractsDir);
    if (!st.isDirectory()) throw new Error('contracts must be a directory');
  }
  const inv = inventoryRepo(contractsDir, { topLevelIgnore: new Set(), alwaysIgnore: new Set() });
  if (inv.symlinks.length > 0) {
    const rel = path.relative(repoRoot, inv.symlinks[0]).split(path.sep).join('/');
    throw new Error(`Symlink rejected inside repository boundary: ${rel}`);
  }
  if (inv.readErrors.length > 0) {
    throw new Error(inv.readErrors[0]);
  }
  const fileHashes = {};
  const bundle = crypto.createHash('sha256');
  for (const abs of inv.files) {
    assertNoSymlinkEscape(repoRoot, abs);
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    const digest = sha256File(abs);
    fileHashes[rel] = digest;
    bundle.update(`${rel}\0${digest}\n`, 'utf8');
  }
  return {
    files: fileHashes,
    contractSha256: bundle.digest('hex'),
  };
}

/** Canonical single-line generated header matching INV_SPINA_CLEAN_GEN. */
export function generatedBanner(contractSha256, style = 'slash') {
  const msg = `@generated by spina ${SPINA_VERSION} contract_sha256:${contractSha256} — DO NOT EDIT`;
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
  lines.push('');
  lines.push('[guards]');
  if (config.guards.ratchet_file) {
    lines.push(`ratchet_file = ${JSON.stringify(config.guards.ratchet_file)}`);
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
  const customPaths = config.paths
    ? Object.entries(config.paths).filter(([k, v]) => config._hasPathsSec || v !== DEFAULT_PATHS[k])
    : [];
  if (customPaths.length > 0) {
    lines.push('');
    lines.push('[paths]');
    for (const [k, v] of customPaths) {
      if (config._hasPathsSec || v !== DEFAULT_PATHS[k]) lines.push(`${k} = ${JSON.stringify(v)}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}
