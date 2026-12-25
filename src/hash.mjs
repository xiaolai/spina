/**
 * Deterministic SHA-256 helpers, contract bundle hashing, symlink safety checks,
 * single-pass repository inventory, and `@generated` banners.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { SPINA_VERSION } from './constants.mjs';
import { cmpCodeUnit } from './utils.mjs';

export { cmpCodeUnit };

const TOP_LEVEL_IGNORE = new Set(['.git', 'node_modules', 'target', 'build', 'dist']);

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

  function walk(cur, depth) {
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true }).sort((a, b) => cmpCodeUnit(a.name, b.name));
    } catch (err) {
      readErrors.push(`readdir failed for ${cur}: ${err.message}`);
      return;
    }
    for (const ent of entries) {
      if (alwaysIgnore.has(ent.name)) continue;
      if (depth === 0 && topLevelIgnore.has(ent.name)) continue;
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

/** Deterministic SHA-256 over ALL non-ignored files in `core/` and `core-rt/` (excluding only exact generated outputs). */
export function hashCoreSources(repoRoot) {
  const exactGen = new Set(['core/include/spina_kernel.h', 'core/generated/spina_defaults.rs']);
  const bundle = crypto.createHash('sha256');
  for (const sub of ['core', 'core-rt']) {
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
  lines.push('');
  return lines.join('\n');
}
