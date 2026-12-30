/**
 * `spina adopt [--dry-run | --write]` — Brownfield read-only scanner & safe starter creator.
 * Never reads `.env*`, never follows symlinks, never overwrites existing files.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_PLATFORMS,
  DEFAULT_LEAK_PATTERNS_REF,
  DEFAULT_PATHS,
  SPINA_SCHEMA_VERSION,
} from '../kernel/constants.mjs';
import { validateAndExpandConfig } from '../kernel/config.mjs';
import { scanStoreAndGoLocs } from '../invariants/check-ratchet.mjs';
import { buildRatchetDoc } from './ratchet-cli.mjs';
import { assertNoSymlinkEscape, formatSpinaToml, inventoryRepo } from '../kernel/hash.mjs';

const PLATFORM_CANDIDATES = Object.freeze({
  apple: ['apps/apple', 'apple', 'macos', 'ios'],
  android: ['apps/android', 'android'],
  harmony: ['apps/harmonyos', 'harmonyos', 'harmony'],
  windows: ['apps/desktop/windows', 'windows'],
  linux: ['apps/desktop/linux', 'linux'],
  web: ['apps/web', 'clients/web', 'web'],
});

const CORE_CANDIDATES = Object.freeze({
  core: ['core', 'crates/core', 'rust/core'],
  core_rt: ['core-rt', 'crates/core-rt'],
  daemon: ['daemon', 'server', 'cmd'],
});

const ENV_FILE_RE = /(?:^|\/)\.env(?:\.|$)/i;
const BINARY_DIRS = new Set(['node_modules', 'target', '.build', 'dist', 'build', '.git', '.next']);

function isDirNoSymlink(repoRoot, rel) {
  const abs = path.join(repoRoot, rel);
  try {
    assertNoSymlinkEscape(repoRoot, abs);
    return fs.lstatSync(abs).isDirectory();
  } catch {
    return false;
  }
}

function findDesktopVariant(repoRoot, baseRel, prefix) {
  if (isDirNoSymlink(repoRoot, baseRel)) return baseRel;
  const parentRel = path.posix.dirname(baseRel);
  const parentAbs = path.join(repoRoot, parentRel);
  if (!isDirNoSymlink(repoRoot, parentRel)) return null;
  try {
    const entries = fs.readdirSync(parentAbs).sort();
    for (const ent of entries) {
      if (BINARY_DIRS.has(ent)) continue;
      if (ent.startsWith(prefix)) {
        const cand = `${parentRel}/${ent}`;
        if (isDirNoSymlink(repoRoot, cand)) return cand;
      }
    }
  } catch {}
  return null;
}

function detectRoots(repoRoot) {
  const proposedPaths = {};
  const platformHits = new Set();

  for (const [key, cands] of Object.entries(PLATFORM_CANDIDATES)) {
    let found = null;
    for (const c of cands) {
      if (c === 'apps/desktop/windows') {
        found = findDesktopVariant(repoRoot, c, 'windows');
      } else if (c === 'apps/desktop/linux') {
        found = findDesktopVariant(repoRoot, c, 'linux');
      } else if (isDirNoSymlink(repoRoot, c)) {
        found = c;
      }
      if (found) break;
    }
    if (!found) continue;
    if (found !== DEFAULT_PATHS[key]) proposedPaths[key] = found;
    if (key === 'apple') {
      if (found === 'macos' || isDirNoSymlink(repoRoot, `${found}/macOS`) || isDirNoSymlink(repoRoot, `${found}/Sources`)) platformHits.add('macos');
      if (found === 'ios' || isDirNoSymlink(repoRoot, `${found}/iOS`)) platformHits.add('ios');
      if (!platformHits.has('macos') && !platformHits.has('ios')) { platformHits.add('macos'); platformHits.add('ios'); }
    } else {
      platformHits.add(key);
    }
  }

  let hasCoreCargo = false;
  let hasDaemonGo = false;
  for (const [key, cands] of Object.entries(CORE_CANDIDATES)) {
    for (const c of cands) {
      if (!isDirNoSymlink(repoRoot, c)) continue;
      if (key === 'core' && fs.existsSync(path.join(repoRoot, c, 'Cargo.toml'))) {
        hasCoreCargo = true;
        if (c !== DEFAULT_PATHS.core) proposedPaths.core = c;
        break;
      }
      if (key === 'core_rt' && fs.existsSync(path.join(repoRoot, c, 'Cargo.toml'))) {
        if (c !== DEFAULT_PATHS.core_rt) proposedPaths.core_rt = c;
        break;
      }
      if (key === 'daemon' && fs.existsSync(path.join(repoRoot, c, 'go.mod'))) {
        hasDaemonGo = true;
        if (c !== DEFAULT_PATHS.daemon) proposedPaths.daemon = c;
        break;
      }
    }
  }

  // Fallback for core/ without Cargo.toml if daemon absent
  if (!hasCoreCargo && !hasDaemonGo) {
    if (isDirNoSymlink(repoRoot, 'core')) hasCoreCargo = true;
    else if (fs.existsSync(path.join(repoRoot, 'Cargo.toml'))) hasCoreCargo = true;
  }

  // Deduplicate overlapping paths conservatively
  const used = Object.entries({ ...DEFAULT_PATHS, ...proposedPaths });
  for (let i = 0; i < used.length; i++) {
    for (let j = i + 1; j < used.length; j++) {
      const [k1, p1] = used[i];
      const [k2, p2] = used[j];
      if (p1 === p2 || p2.startsWith(`${p1}/`) || p1.startsWith(`${p2}/`)) {
        delete proposedPaths[k2];
      }
    }
  }

  const platforms = ALL_PLATFORMS.filter((p) => platformHits.has(p));
  const archetype = hasDaemonGo && !hasCoreCargo ? 'daemon' : 'inproc';
  return {
    archetype,
    platforms: platforms.length > 0 ? platforms : ['macos', 'web'],
    proposedPaths,
    hasCoreCargo,
    hasDaemonGo,
  };
}

function detectContracts(repoRoot) {
  const rels = [
    'contracts/tokens.json',
    'contracts/schema_v1.json',
    'contracts/surfaces.json',
    'contracts/brand.json',
    'contracts/adaptive.json',
    'contracts/i18n/en.json',
    'contracts/i18n/zh-Hans.json',
  ];
  const altRels = [
    'contracts/settings.schema.json',
    'contracts/ui-spec/tokens.json',
  ];
  const present = [];
  const missing = [];
  for (const r of rels) {
    const abs = path.join(repoRoot, r);
    try {
      assertNoSymlinkEscape(repoRoot, abs);
      if (fs.lstatSync(abs).isFile()) present.push(r);
      else missing.push(r);
    } catch { missing.push(r); }
  }
  const alternates = [];
  for (const r of altRels) {
    const abs = path.join(repoRoot, r);
    try {
      assertNoSymlinkEscape(repoRoot, abs);
      if (fs.lstatSync(abs).isFile()) alternates.push(r);
    } catch {}
  }
  return { present, missing, alternates };
}

function sanitizeSlug(name) {
  const slug = String(name).toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^[^a-z]+/, '').replace(/-+$/, '');
  return slug || 'adopted-app';
}

function starterTemplates(appName) {
  return {
    'contracts/tokens.json': JSON.stringify({
      $schema: 'https://tr.designtokens.org/format/2025.10',
      space: { sm: { $value: '8px', $type: 'dimension' }, md: { $value: '16px', $type: 'dimension' } },
      radius: { sm: { $value: '6px', $type: 'dimension' } },
      shadow: { sm: { $value: '2px', $type: 'dimension' } },
      fontSize: { body: { $value: '14px', $type: 'dimension' } },
      motion: { fast: { $value: '150ms', $type: 'duration' } },
      color: {
        light: { primary: { $value: '#0B57D0', $type: 'color' }, surface: { $value: '#F5F7FA', $type: 'color' } },
        dark: { primary: { $value: '#7CACF8', $type: 'color' }, surface: { $value: '#1B2027', $type: 'color' } },
      },
    }, null, 2) + '\n',
    'contracts/schema_v1.json': JSON.stringify({
      schema_version: 1,
      settings: { autoSyncEnabled: { owner: 'core', type: 'bool', default: true } },
    }, null, 2) + '\n',
    'contracts/surfaces.json': JSON.stringify({ commands: [] }, null, 2) + '\n',
    'contracts/brand.json': JSON.stringify({ forbidden_terms: [], allow_masks: [], allow_paths: [] }, null, 2) + '\n',
    'contracts/i18n/en.json': JSON.stringify({ 'app.title': { $leaf: true, description: 'Application title', value: appName } }, null, 2) + '\n',
    'contracts/i18n/zh-Hans.json': JSON.stringify({ 'app.title': { $leaf: true, description: '应用名称', value: appName } }, null, 2) + '\n',
  };
}

function mkdirTrackedAdopt(repoRoot, dirPath, createdDirs) {
  const missing = [];
  let cur = path.resolve(dirPath);
  const root = path.resolve(repoRoot);
  while (cur !== root && cur.startsWith(root + path.sep) && !fs.existsSync(cur)) {
    missing.push(cur);
    cur = path.dirname(cur);
  }
  for (const d of missing.reverse()) {
    try { fs.mkdirSync(d); createdDirs.push(d); } catch (err) { if (!err || err.code !== 'EEXIST') throw err; }
  }
}

function writeIfMissingStrict(repoRoot, rel, content, created, createdDirs) {
  const safe = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, rel));
  if (createdDirs) mkdirTrackedAdopt(repoRoot, path.dirname(safe), createdDirs);
  else fs.mkdirSync(path.dirname(safe), { recursive: true });
  let fd;
  try {
    fd = fs.openSync(safe, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW ?? 0), 0o644);
  } catch (err) {
    if (err && err.code === 'EEXIST') return false;
    throw err;
  }
  // Track ownership immediately after O_EXCL creation so write/close failure rolls back cleanly.
  if (created) created.push(rel);
  try { fs.writeFileSync(fd, content, 'utf8'); } finally { fs.closeSync(fd); }
  return true;
}

export function runAdopt(repoRoot, { write = false } = {}) {
  const absRoot = path.resolve(repoRoot);
  if (!fs.existsSync(absRoot) || !fs.lstatSync(absRoot).isDirectory()) {
    return { ok: false, errors: [`Directory not found: ${absRoot}`] };
  }
  const detected = detectRoots(absRoot);
  const rawName = path.basename(absRoot);
  const appName = sanitizeSlug(rawName === 'main' ? path.basename(path.dirname(absRoot)) : rawName);

  const rawCfg = {
    schema_version: SPINA_SCHEMA_VERSION,
    app_name: appName,
    archetype: detected.archetype,
    platforms: detected.platforms,
    core: {},
    contracts: { tokens: 'dtcg', i18n: 'json', schema: 'json-lossless' },
    guards: { leak_patterns_ref: DEFAULT_LEAK_PATTERNS_REF },
    ...(Object.keys(detected.proposedPaths).length > 0 ? { paths: detected.proposedPaths } : {}),
  };
  const val = validateAndExpandConfig(rawCfg);
  if (!val.ok) return { ok: false, errors: val.errors };
  const cfg = val.config;

  // Filter .env* and binary dirs cleanly from inventory before scanning LOCs
  const rawInv = inventoryRepo(absRoot);
  const safeFiles = rawInv.files.filter((f) => {
    const rel = path.relative(absRoot, f).split(path.sep).join('/');
    if (ENV_FILE_RE.test(rel)) return false;
    return !rel.split('/').some((seg) => BINARY_DIRS.has(seg));
  });
  const scan = scanStoreAndGoLocs(absRoot, cfg, { inventory: { ...rawInv, files: safeFiles } });
  const proposedRatchet = buildRatchetDoc(scan);
  const ratchetCount = Object.keys(proposedRatchet.store_files).length
    + Object.keys(proposedRatchet.store_aggregates).length
    + Object.keys(proposedRatchet.go_files).length;
  if (ratchetCount > 0) cfg.guards.ratchet_file = 'spina.ratchet.json';

  const contracts = detectContracts(absRoot);
  const templates = starterTemplates(appName);
  const plannedWrites = [];
  const skippedExisting = [];
  const addPlan = (rel, content) => {
    if (fs.existsSync(path.join(absRoot, rel))) skippedExisting.push(rel);
    else plannedWrites.push({ rel, content });
  };

  addPlan('spina.toml', formatSpinaToml(cfg));
  if (ratchetCount > 0) addPlan('spina.ratchet.json', JSON.stringify(proposedRatchet, null, 2) + '\n');
  for (const [rel, body] of Object.entries(templates)) addPlan(rel, body);

  const created = [];
  const createdDirs = [];
  if (write) {
    for (const item of plannedWrites) {
      try {
        if (writeIfMissingStrict(absRoot, item.rel, item.content, created, createdDirs)) { /* tracked on O_EXCL */ }
        else skippedExisting.push(item.rel);
      } catch (err) {
        const rbErrors = [];
        for (const rel of created.reverse()) {
          try { fs.rmSync(assertNoSymlinkEscape(absRoot, path.join(absRoot, rel)), { force: true }); }
          catch (re) { rbErrors.push(`rollback failed removing ${rel}: ${re.message}`); }
        }
        for (const d of createdDirs.reverse()) {
          try { fs.rmdirSync(assertNoSymlinkEscape(absRoot, d)); } catch {}
        }
        return { ok: false, errors: [`adopt --write failed for ${item.rel}: ${err.message}`, ...rbErrors], created: [] };
      }
    }
  }

  return {
    ok: true,
    mode: write ? 'write' : 'dry-run',
    app_name: appName,
    detected_archetype: detected.archetype,
    detected_platforms: detected.platforms,
    proposed_paths: detected.proposedPaths,
    alternate_contracts: contracts.alternates,
    contract_gaps: contracts.missing.filter((r) => r !== 'contracts/adaptive.json'),
    proposed_ratchet: proposedRatchet,
    ratchet_entry_count: ratchetCount,
    proposed_spina_toml: formatSpinaToml(cfg),
    would_create: plannedWrites.map((p) => p.rel),
    created,
    skipped_existing: [...new Set(skippedExisting)],
    errors: [],
  };
}
