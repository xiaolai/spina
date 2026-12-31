/**
 * `spina impact --base <ref> [--head <ref>] --json`
 * Maps git diff changes to Spina-owned contract domains, managed generated outputs,
 * ABI freshness classification, affected platforms, and required invariants.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ALL_PLATFORMS,
  CONTRACT_DOMAINS,
  DEFAULT_ADAPTIVE_CONTRACT_PATH,
  DEFAULT_PATHS,
  FORBIDDEN_LOCAL_GENERATORS,
  configFileRel,
  contractsDirRel,
  isManagedOutputPath,
  isUnderContractsDir,
  lockFileRel,
  managedOutputDirs,
  resolvePaths,
} from '../kernel/constants.mjs';
import { loadSpinaConfig, validateAndExpandConfig } from '../kernel/config.mjs';
import { parseVerificationYamlRefs } from './proof-hermetic.mjs';
import { buildAllArtifacts } from '../emitters/gen.mjs';
import { readGitBlob, resolveCommit } from '../kernel/git.mjs';
import { resolveSurfaceRoots } from '../invariants/ownership.mjs';
import { classifyContractDomain, cmpCodeUnit, assertNoSymlinkEscape, isContractPathIncluded } from '../kernel/hash.mjs';
import { isAbiSurfaceIgnored } from '../kernel/hash-abi.mjs';
import { cleanGitEnv } from '../kernel/lifecycle.mjs';
import { parseToml } from '../kernel/toml.mjs';
import { isPlainObject, readJsonSafe } from '../kernel/utils.mjs';

const STORE_OR_GO_FILE_RE = /(?:(?:Store|_store)(?:Helper|Manager|Ext|Impl|Service|Actions|Logic|ViewModel|[+._-][^/\\]*)?\.(?:swift|kt|ets|cs|ts|tsx|js|java|go|rs)|\.go)$/;
const CODE_EXT_RE = /\.(?:swift|kt|ets|cs|go|rs|ts|tsx|mts|cts|js|jsx|mjs|cjs|java|c|cpp|cc|h|hpp|m|mm)$/;
const UI_EXT_RE = /\.(?:swift|kt|ets|cs|xaml|xml|ts|tsx|mts|cts|js|jsx|mjs|cjs|java|c|cpp|cc|h|hpp|m|mm|css|html|rs)$/;
const I18N_BUNDLE_FILE_RE = /(?:Package\.swift|\.pbxproj|project\.yml|\.xcconfig|build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?|AndroidManifest\.xml|\.(?:csproj|wapproj|props|targets)|go\.mod|embed\.go|CMakeLists\.txt|Makefile|meson\.build|\.sh|build-profile\.json5|hvigorfile\.ts|module\.json5|package\.json|vite\.config\.[^/]+|tsconfig[^/]*\.json|index\.html)$/;

function stripGitPrefix(repoRel, gitPrefix) {
  if (!gitPrefix) return repoRel;
  if (repoRel.startsWith(gitPrefix)) return repoRel.slice(gitPrefix.length);
  return null;
}

function normalizeRepoRelConfigPath(repoRoot, configPath) {
  const rootResolved = path.resolve(repoRoot);
  const abs = path.isAbsolute(configPath) ? path.resolve(configPath) : path.resolve(rootResolved, configPath);
  const rel = path.relative(rootResolved, abs).split(path.sep).join('/');
  if (!rel || rel === '..' || rel.startsWith('../') || path.isAbsolute(rel)) {
    return { ok: false, rel: null, error: `Config path escapes repository root: ${configPath}` };
  }
  return { ok: true, rel, error: null };
}

function loadConfigForImpact(repoRoot, headSha, includeWorkingTree, env, configPath = null) {
  if (includeWorkingTree) {
    const res = loadSpinaConfig(repoRoot, { configPath });
    return { ...res, useWorkingTree: true };
  }
  let cands = ['spina.toml', '.spina/spina.toml'];
  if (configPath) {
    const norm = normalizeRepoRelConfigPath(repoRoot, configPath);
    if (!norm.ok) return { ok: false, errors: [norm.error], config: null, useWorkingTree: false };
    cands = [norm.rel];
  }
  for (const rel of cands) {
    const blob = readGitBlob(repoRoot, headSha, rel, env);
    if (!blob.exists) continue;
    if (blob.error) return { ok: false, errors: [blob.error], config: null, useWorkingTree: false };
    try {
      const parsed = parseToml(blob.text);
      const res = validateAndExpandConfig(parsed);
      if (res.ok) Object.defineProperty(res.config, '_configPath', { value: rel, configurable: true });
      return { ...res, useWorkingTree: false };
    } catch (err) {
      return { ok: false, errors: [`Failed parsing ${rel} at ${headSha.slice(0, 12)}: ${err.message}`], config: null, useWorkingTree: false };
    }
  }
  return { ok: false, errors: [`Missing spina config (${cands.join(' or ')}) at ${headSha.slice(0, 12)}`], config: null, useWorkingTree: false };
}

function collectWorkingTreeChanges(repoRoot, gitPrefix, env) {
  let raw = '';
  try {
    raw = execFileSync('git', ['-C', repoRoot, 'status', '--porcelain=v1', '-z', '--untracked-files=all', '--', '.'], {
      env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    return { ok: false, files: [], error: `git status failed while collecting working-tree changes: ${(err.stderr || err.message).toString().trim()}` };
  }
  const files = [];
  const parts = raw.split('\0');
  for (let i = 0; i < parts.length; i++) {
    const entry = parts[i];
    if (!entry || entry.length < 4) continue;
    const status = entry.slice(0, 2);
    const p1 = stripGitPrefix(entry.slice(3), gitPrefix);
    if (p1) files.push(p1);
    if ((status.includes('R') || status.includes('C')) && i + 1 < parts.length) {
      const p2 = stripGitPrefix(parts[++i], gitPrefix);
      if (p2) files.push(p2);
    }
  }
  return { ok: true, files, error: null };
}

function listManagedGeneratedPaths(repoRoot, config, headSha, useWorkingTree, env, ctx = null) {
  if (useWorkingTree) {
    try {
      const bundle = ctx?.bundle ?? buildAllArtifacts(repoRoot, config);
      if (ctx && !ctx.bundle) ctx.bundle = bundle;
      return [...new Set(bundle.outputs.map((o) => o.relPath))].sort(cmpCodeUnit);
    } catch {}
    const lockRel = lockFileRel(config);
    const lockLoaded = readJsonSafe(path.join(repoRoot, lockRel), lockRel, { allowMissing: true });
    const out = new Set(['generated/manifest.json']);
    if (lockLoaded.ok && isPlainObject(lockLoaded.value?.generated)) {
      for (const rel of Object.keys(lockLoaded.value.generated)) {
        if (isManagedOutputPath(rel, config)) out.add(rel);
      }
    }
    return [...out].sort(cmpCodeUnit);
  }
  const out = new Set(['generated/manifest.json']);
  const manifestBlob = readGitBlob(repoRoot, headSha, 'generated/manifest.json', env);
  if (manifestBlob.exists && !manifestBlob.error) {
    try {
      const doc = JSON.parse(manifestBlob.text);
      if (Array.isArray(doc?.outputs)) {
        for (const entry of doc.outputs) {
          if (typeof entry?.path === 'string') out.add(entry.path);
        }
      }
    } catch {}
  }
  const lockBlob = readGitBlob(repoRoot, headSha, lockFileRel(config), env);
  if (lockBlob.exists && !lockBlob.error) {
    try {
      const lock = JSON.parse(lockBlob.text);
      if (isPlainObject(lock?.generated)) {
        for (const rel of Object.keys(lock.generated)) {
          if (isManagedOutputPath(rel, config)) out.add(rel);
        }
      }
    } catch {}
  }
  return [...out].sort(cmpCodeUnit);
}

function loadVarianceReferencedFiles(repoRoot, headSha, useWorkingTree, env, config = null) {
  const varRel = `${contractsDirRel(config)}/variances.json`;
  let text = null;
  if (useWorkingTree) {
    const abs = path.join(repoRoot, varRel);
    try {
      assertNoSymlinkEscape(repoRoot, abs);
      if (!fs.existsSync(abs)) return { files: new Set(), invalid: false };
      text = fs.readFileSync(abs, 'utf8');
    } catch {
      return { files: new Set(), invalid: true };
    }
  } else {
    const blob = readGitBlob(repoRoot, headSha, varRel, env);
    if (!blob.exists) return { files: new Set(), invalid: false };
    if (blob.error) return { files: new Set(), invalid: true };
    text = blob.text;
  }
  try {
    const doc = JSON.parse(text);
    const files = new Set();
    if (!isPlainObject(doc) || !Array.isArray(doc.variances)) return { files, invalid: true };
    for (const v of doc.variances) {
      if (!isPlainObject(v) || !Array.isArray(v.files)) continue;
      for (const f of v.files) if (typeof f === 'string') files.add(f);
    }
    return { files, invalid: false };
  } catch {
    return { files: new Set(), invalid: true };
  }
}

function loadPrebuiltArtifactPaths(repoRoot, headSha, useWorkingTree, env, config = null) {
  const lockRel = lockFileRel(config);
  let text = null;
  if (useWorkingTree) {
    const abs = path.join(repoRoot, lockRel);
    try {
      assertNoSymlinkEscape(repoRoot, abs);
      if (!fs.existsSync(abs)) return { files: new Set(), invalid: false };
      text = fs.readFileSync(abs, 'utf8');
    } catch {
      return { files: new Set(), invalid: true };
    }
  } else {
    const blob = readGitBlob(repoRoot, headSha, lockRel, env);
    if (!blob.exists) return { files: new Set(), invalid: false };
    if (blob.error) return { files: new Set(), invalid: true };
    text = blob.text;
  }
  try {
    const doc = JSON.parse(text);
    const files = new Set();
    if (isPlainObject(doc?.prebuilt_artifacts)) {
      for (const k of Object.keys(doc.prebuilt_artifacts)) {
        const norm = path.posix.normalize(k.replace(/\\/g, '/'));
        if (norm && !norm.startsWith('..') && !path.isAbsolute(norm)) files.add(norm);
      }
    }
    return { files, invalid: false };
  } catch {
    return { files: new Set(), invalid: true };
  }
}

function isAbiOutputPath(rel, config) {
  const p = resolvePaths(config);
  if (rel === 'generated/abi-verified.json' || rel.startsWith('generated/artifacts/')) return true;
  if (rel === 'generated/ffi-coverage.json' || rel === 'generated/ffi-profile.json') return true;
  if (rel === `${p.core}/include/spina_kernel.h`) return true;
  const base = path.posix.basename(rel);
  return base.startsWith('SpinaKernelBridge') || base === 'spina-kernel-bridge.generated.ts';
}

function matchPlatformRoots(rel, config) {
  const p = resolvePaths(config);
  const hits = new Set();
  if (rel.startsWith(`${p.apple}/`)) {
    const segs = rel.slice(p.apple.length + 1).split('/').slice(0, -1).map((s) => s.toLowerCase());
    if (segs.includes('ios') && !segs.includes('macos')) hits.add('ios');
    else if (segs.includes('macos') && !segs.includes('ios')) hits.add('macos');
    else { hits.add('macos'); hits.add('ios'); }
    return hits;
  }
  for (const pl of ['android', 'harmony', 'windows', 'linux', 'web', 'tui']) {
    if (rel.startsWith(`${p[pl]}/`)) {
      hits.add(pl);
      return hits;
    }
  }
  // Also recognize supported legacy/default shell roots scanned by Spina guards.
  if (p.apple === DEFAULT_PATHS.apple) {
    if (rel.startsWith('macos/')) { hits.add('macos'); return hits; }
    if (rel.startsWith('ios/')) { hits.add('ios'); return hits; }
  }
  if (rel.startsWith('browser-mv3/')) { hits.add('browser-mv3'); return hits; }
  if (rel.startsWith('cli/')) { hits.add('cli'); return hits; }
  if (rel.startsWith('clients/')) {
    const rest = rel.slice('clients/'.length);
    const seg = rest.split('/')[0]?.toLowerCase() ?? '';
    if (ALL_PLATFORMS.includes(seg) || seg === 'browser-mv3' || seg === 'cli') hits.add(seg);
    else {
      for (const pl of config.platforms) hits.add(pl);
    }
    return hits;
  }
  return hits;
}

export function runImpact(repoRoot, { base, head = 'HEAD', includeWorkingTree = false, configPath = null, _ctx = null } = {}) {
  const env = cleanGitEnv();
  const baseRes = resolveCommit(repoRoot, base, '--base', env);
  if (!baseRes.ok) {
    return {
      ok: false,
      errors: [baseRes.error],
      managed_generated_paths: [],
      changed_files: [],
      changed_domains: [],
      abi_classification: 'ABI_UNCHANGED',
      required_invariants: [],
      affected_platforms: [],
    };
  }
  const headRes = resolveCommit(repoRoot, head, '--head', env);
  if (!headRes.ok) {
    return {
      ok: false,
      errors: [headRes.error],
      managed_generated_paths: [],
      changed_files: [],
      changed_domains: [],
      abi_classification: 'ABI_UNCHANGED',
      required_invariants: [],
      affected_platforms: [],
    };
  }

  const cfgRes = (includeWorkingTree && _ctx?.config)
    ? { ok: true, config: _ctx.config, useWorkingTree: true, errors: [] }
    : loadConfigForImpact(repoRoot, headRes.sha, includeWorkingTree, env, configPath);
  if (!cfgRes.ok) {
    return {
      ok: false,
      errors: cfgRes.errors,
      managed_generated_paths: [],
      changed_files: [],
      changed_domains: [],
      abi_classification: 'ABI_UNCHANGED',
      required_invariants: [],
      affected_platforms: [],
    };
  }
  const config = cfgRes.config;
  const useWorkingTree = cfgRes.useWorkingTree;

  let gitPrefix = '';
  try {
    gitPrefix = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--show-prefix'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).replace(/\r?\n$/, '');
  } catch (err) {
    return {
      ok: false,
      errors: [`git rev-parse --show-prefix failed: ${err.message}`],
      managed_generated_paths: listManagedGeneratedPaths(repoRoot, config, headRes.sha, useWorkingTree, env, _ctx),
      changed_files: [],
      changed_domains: [],
      abi_classification: 'ABI_UNCHANGED',
      required_invariants: [],
      affected_platforms: [],
    };
  }

  let changedRaw = '';
  try {
    changedRaw = execFileSync('git', ['-C', repoRoot, '-c', 'diff.relative=false', 'diff', '--no-relative', '--no-renames', '--name-only', '-z', baseRes.sha, headRes.sha, '--', '.'], {
      env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    return {
      ok: false,
      errors: [`git diff failed: ${err.message}`],
      managed_generated_paths: listManagedGeneratedPaths(repoRoot, config, headRes.sha, useWorkingTree, env, _ctx),
      changed_files: [],
      changed_domains: [],
      abi_classification: 'ABI_UNCHANGED',
      required_invariants: [],
      affected_platforms: [],
    };
  }

  const changedSet = new Set(
    changedRaw.split('\0').filter(Boolean).map((f) => stripGitPrefix(f, gitPrefix)).filter((f) => f !== null && f.length > 0),
  );
  if (includeWorkingTree) {
    const wt = collectWorkingTreeChanges(repoRoot, gitPrefix, env);
    if (!wt.ok) {
      return {
        ok: false,
        errors: [wt.error],
        managed_generated_paths: listManagedGeneratedPaths(repoRoot, config, headRes.sha, useWorkingTree, env, _ctx),
        changed_files: [],
        changed_domains: [],
        abi_classification: 'ABI_UNCHANGED',
        required_invariants: [],
        affected_platforms: [],
      };
    }
    for (const f of wt.files) changedSet.add(f);
  }
  const changedFiles = [...changedSet].sort(cmpCodeUnit);
  const managedGeneratedPaths = listManagedGeneratedPaths(repoRoot, config, headRes.sha, useWorkingTree, env, _ctx);
  const managedSet = new Set(managedGeneratedPaths);
  const managedDirs = managedOutputDirs(config);
  const varianceRef = loadVarianceReferencedFiles(repoRoot, headRes.sha, useWorkingTree, env, config);
  const prebuiltRef = loadPrebuiltArtifactPaths(repoRoot, headRes.sha, useWorkingTree, env, config);

  const p = resolvePaths(config);
  const adaptiveRel = config.adaptive?.enabled === false
    ? DEFAULT_ADAPTIVE_CONTRACT_PATH
    : (config.adaptive?.contract ?? DEFAULT_ADAPTIVE_CONTRACT_PATH);
  const hasConsumptionPolicies = Object.values(config.renderers ?? {}).some((r) => typeof r?.consumption_check === 'string');

  const changedDomains = new Set();
  const affectedPlatforms = new Set();
  const requiredInvariants = new Set();
  const addAllPlatforms = () => { for (const pl of config.platforms) affectedPlatforms.add(pl); };

  let abiContractChanged = false;
  let abiSourceChanged = false;
  let abiOutputChanged = false;
  const abiModCache = new Map();

  if (varianceRef.invalid) {
    requiredInvariants.add('INV_VARIANCE_HONESTY');
  }
  if (prebuiltRef.invalid) {
    requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
  }

  const cDir = contractsDirRel(config);
  const cfgRel = configFileRel(config);
  const lockRel = lockFileRel(config);
  const escapedCDir = cDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const normDir = (d, fallback) => path.posix.normalize(String(d ?? fallback).replace(/\\/g, '/')).replace(/\/+$/, '');
  const capDir = normDir(config.ownership?.capabilities_dir, `${cDir}/capabilities`);
  const infraFile = normDir(config.ownership?.infra_file, `${cDir}/ownership-infra.json`);
  const routesFile = normDir(config.ownership?.routes_file, `${cDir}/routes.json`);
  const capLedgerFile = `${cDir}/capabilities.json`;
  const abiIndexFile = normDir(config.abi?.index_file, `${cDir}/abi-index.json`);
  const dispatchOpsFile = `${cDir}/dispatch_ops.json`;
  const runtimeFloorsFile = normDir(config.runtime_floors?.contract, `${cDir}/runtime-floors.json`);
  const hasDispatchOps = fs.existsSync(path.join(repoRoot, dispatchOpsFile));
  const hasRuntimeFloors = config.runtime_floors?.enabled !== false && fs.existsSync(path.join(repoRoot, runtimeFloorsFile));
  const hasArchBoundaries = (() => {
    for (const f of [routesFile, capLedgerFile]) {
      try {
        const raw = fs.readFileSync(path.join(repoRoot, f), 'utf8');
        if (raw.includes('authoritative_layer') || raw.includes('required_registry_targets')) return true;
      } catch {}
    }
    try {
      const capDirAbs = path.join(repoRoot, capDir);
      if (fs.existsSync(capDirAbs)) {
        for (const entry of fs.readdirSync(capDirAbs)) {
          if (!entry.endsWith('.json')) continue;
          const raw = fs.readFileSync(path.join(capDirAbs, entry), 'utf8');
          if (raw.includes('authoritative_layer') || raw.includes('required_registry_targets')) return true;
        }
      }
    } catch {}
    return false;
  })();
  const journalDir = normDir(config.journal?.dir, '.spina/journal');
  const proofsDir = normDir(config.proofs?.dir, `${cDir}/proofs`);
  const surfaceRoots = resolveSurfaceRoots(config);
  const PROOF_SHARD_CAP_RE = /^[A-Z][A-Z0-9_-]{1,63}\.json$/;
  const PROOF_BASELINE_RE = /(?:^|\/)(?:[^/]*-baseline[^/]*|[^/]*\.baseline\.[^/]+|abi-verified\.json|[^/]*\.policy\.json)$/i;
  const hermeticRefSet = new Set();
  try {
    const vYamlAbs = path.join(repoRoot, '.legion/verification.yaml');
    if (fs.existsSync(vYamlAbs) && !fs.lstatSync(vYamlAbs).isSymbolicLink()) {
      for (const r of parseVerificationYamlRefs(fs.readFileSync(vYamlAbs, 'utf8'))) {
        hermeticRefSet.add(path.posix.normalize(String(r.path).replace(/\\/g, '/')).replace(/^\.\//, ''));
      }
    }
  } catch {}
  for (const tCfg of Object.values(config?.evidence_targets ?? {})) {
    for (const art of (Array.isArray(tCfg?.artifacts) ? tCfg.artifacts : [])) {
      hermeticRefSet.add(path.posix.normalize(String(art).replace(/\\/g, '/')).replace(/^\.\//, ''));
    }
  }
  const addPhase1Ownership = () => {
    if (config.ownership?.enabled) requiredInvariants.add('INV_UI_OWNERSHIP_COMPLETE');
  };
  const addPhase1Journal = () => {
    if (config.journal?.enabled) {
      requiredInvariants.add('INV_JOURNAL_APPEND_ONLY');
      requiredInvariants.add('INV_UI_CHANGE_ACCOUNTED');
      requiredInvariants.add('INV_NO_FAKE_WAIVER');
    }
  };

  for (const rel of changedFiles) {
    if (varianceRef.files.has(rel)) {
      requiredInvariants.add('INV_VARIANCE_HONESTY');
    }
    if (prebuiltRef.files.has(rel)) {
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
    }
    if (STORE_OR_GO_FILE_RE.test(path.posix.basename(rel))) {
      requiredInvariants.add('INV_ONE_OWNER_RATCHET');
    }
    if (rel === '.legion/verification.yaml' || rel === '.gitignore' || rel.startsWith('.legion/') || PROOF_BASELINE_RE.test(rel) || hermeticRefSet.has(rel)) {
      requiredInvariants.add('INV_HERMETIC_GATE');
    }
    if (rel === proofsDir || rel.startsWith(`${proofsDir}/`)) {
      const inner = rel.startsWith(`${proofsDir}/`) ? rel.slice(proofsDir.length + 1) : '';
      const segs = inner.split('/').filter(Boolean);
      if (config.proofs?.enabled || (segs.length === 2 && PROOF_SHARD_CAP_RE.test(segs[1]))) {
        changedDomains.add('proofs');
        requiredInvariants.add('INV_PROOF_DIFF_BOUNDED');
      }
    }
    if (rel === journalDir || rel.startsWith(`${journalDir}/`)) {
      changedDomains.add('journal');
      addPhase1Journal();
      continue;
    }
    if (rel === abiIndexFile) {
      changedDomains.add('abi');
      abiContractChanged = true;
      addAllPlatforms();
      requiredInvariants.add('INV_HERMETIC_GATE');
      requiredInvariants.add('INV_NO_SILENT_SKIP');
      continue;
    }
    if (rel === dispatchOpsFile) {
      changedDomains.add('abi');
      addAllPlatforms();
      requiredInvariants.add('INV_DISPATCH_OPS_PARITY');
      continue;
    }
    if (rel === runtimeFloorsFile) {
      changedDomains.add('runtime_floors');
      addAllPlatforms();
      requiredInvariants.add('INV_RUNTIME_FLOORS');
      continue;
    }
    if (rel === capLedgerFile) {
      changedDomains.add('ownership');
      addAllPlatforms();
      requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      requiredInvariants.add('INV_EVIDENCE_COVERAGE');
      requiredInvariants.add('INV_ARCH_BOUNDARIES');
      continue;
    }
    if (rel === capDir || rel.startsWith(`${capDir}/`) || rel === infraFile || rel === routesFile) {
      changedDomains.add('ownership');
      requiredInvariants.add('INV_ARCH_BOUNDARIES');
      if (rel === capDir || rel.startsWith(`${capDir}/`)) {
        requiredInvariants.add('INV_UX_PARITY');
      }
      addPhase1Ownership();
      if (config.journal?.enabled) {
        requiredInvariants.add('INV_UI_CHANGE_ACCOUNTED');
        requiredInvariants.add('INV_NO_FAKE_WAIVER');
      }
      if (isContractPathIncluded(rel, config)) {
        changedDomains.add('contracts_include');
        addAllPlatforms();
        requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      }
      continue;
    }
    if (hasRuntimeFloors && !rel.toLowerCase().endsWith('.md') && !rel.startsWith(`${journalDir}/`) && !rel.startsWith('.spina/cache/') && !isUnderContractsDir(rel, config)) {
      requiredInvariants.add('INV_RUNTIME_FLOORS');
    }
    if (surfaceRoots.some((sr) => rel === sr || rel.startsWith(`${sr}/`))) {
      addPhase1Ownership();
      if (hasDispatchOps && CODE_EXT_RE.test(rel)) requiredInvariants.add('INV_DISPATCH_OPS_PARITY');
      if (hasArchBoundaries && CODE_EXT_RE.test(rel)) requiredInvariants.add('INV_ARCH_BOUNDARIES');
      if (config.journal?.enabled) {
        requiredInvariants.add('INV_UI_CHANGE_ACCOUNTED');
        requiredInvariants.add('INV_NO_FAKE_WAIVER');
      }
    }

    if (rel === cfgRel || rel === 'spina.toml' || rel === '.spina/spina.toml') {
      changedDomains.add('config');
      addAllPlatforms();
      requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      requiredInvariants.add('INV_SINGLE_TOKEN_SOT');
      requiredInvariants.add('INV_ONE_OWNER_RATCHET');
      requiredInvariants.add('INV_RT_AND_WIRING_ISOLATION');
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
      if (config.adaptive?.enabled) requiredInvariants.add('INV_ADAPTIVE_NO_DEVICE_HARDCODE');
      if (config.faber?.enabled) requiredInvariants.add('INV_HIG_CONFORMANCE');
      requiredInvariants.add('INV_VARIANCE_HONESTY');
      if (hasConsumptionPolicies) requiredInvariants.add('INV_CONTRACT_CONSUMPTION');
      if (config.contracts?.i18n !== 'none') requiredInvariants.add('INV_I18N_PARITY');
      addPhase1Ownership();
      addPhase1Journal();
      if (config.proofs?.enabled) requiredInvariants.add('INV_PROOF_DIFF_BOUNDED');
      requiredInvariants.add('INV_HERMETIC_GATE');
      requiredInvariants.add('INV_EVIDENCE_COVERAGE');
      abiContractChanged = true;
      continue;
    }
    if (rel === lockRel) {
      changedDomains.add('lock');
      addAllPlatforms();
      requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
      if (hasConsumptionPolicies) requiredInvariants.add('INV_CONTRACT_CONSUMPTION');
      continue;
    }
    if (rel === 'spina.ratchet.json' || rel === config.guards?.ratchet_file) {
      changedDomains.add('ratchet');
      requiredInvariants.add('INV_ONE_OWNER_RATCHET');
      continue;
    }
    const baseName = path.posix.basename(rel);
    if (FORBIDDEN_LOCAL_GENERATORS.includes(baseName)) {
      requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      requiredInvariants.add('INV_SINGLE_TOKEN_SOT');
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
    }
    const compilers = config?.ui_spec?.compilers;
    if (compilers && typeof compilers === 'object') {
      const touchesCompiler = Object.values(compilers).some((comp) => {
        if (!comp || typeof comp !== 'object') return false;
        const norm = (x) => path.posix.normalize(String(x).replace(/\\/g, '/')).replace(/\/+$/, '');
        if (typeof comp.entry === 'string' && norm(comp.entry) === rel) return true;
        for (const list of [comp.inputs, comp.outputs]) {
          if (!Array.isArray(list)) continue;
          for (const item of list) {
            const np = norm(item);
            if (rel === np || rel.startsWith(`${np}/`)) return true;
          }
        }
        return false;
      });
      if (touchesCompiler) {
        requiredInvariants.add('INV_SPINA_CLEAN_GEN');
        requiredInvariants.add('INV_SINGLE_TOKEN_SOT');
        addAllPlatforms();
      }
    }
    if (rel === `${cDir}/surfaces.json`) {
      changedDomains.add('surfaces');
      addAllPlatforms();
      requiredInvariants.add('INV_RT_AND_WIRING_ISOLATION');
      if (isContractPathIncluded(rel, config)) {
        changedDomains.add('contracts_include');
        requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      }
      continue;
    }
    if (rel === `${cDir}/coverage.json`) {
      changedDomains.add('coverage');
      addAllPlatforms();
      requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      requiredInvariants.add('INV_EVIDENCE_COVERAGE');
      continue;
    }
    if (rel === `${cDir}/brand.json`) {
      changedDomains.add('brand');
      addAllPlatforms();
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
      if (isContractPathIncluded(rel, config)) {
        changedDomains.add('contracts_include');
        requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      }
      continue;
    }
    if (isUnderContractsDir(rel, config)) {
      const cat = classifyContractDomain(rel, adaptiveRel, cDir);
      const uiSpecDir = (config?.ui_spec?.dir ?? `${cDir}/ui-spec`).replace(/\/+$/, '');
      const isUiSpecPath = rel.startsWith(`${uiSpecDir}/`) || rel.startsWith(`${cDir}/ui-spec/`);
      const isTokenSibling = new RegExp(`^${escapedCDir}/tokens[^/]*\\.json$`).test(rel);
      if (cat >= 1 && cat <= 6) {
        const domain = CONTRACT_DOMAINS[cat - 1];
        changedDomains.add(domain);
        requiredInvariants.add('INV_SPINA_CLEAN_GEN');
        if (domain === 'variances') {
          requiredInvariants.add('INV_VARIANCE_HONESTY');
          requiredInvariants.add('INV_UX_PARITY');
          addAllPlatforms();
        } else {
          addAllPlatforms();
          if (domain === 'tokens') {
            requiredInvariants.add('INV_SINGLE_TOKEN_SOT');
            addPhase1Ownership();
            if (config.journal?.enabled) {
              requiredInvariants.add('INV_UI_CHANGE_ACCOUNTED');
              requiredInvariants.add('INV_NO_FAKE_WAIVER');
            }
          } else if (domain === 'i18n') {
            requiredInvariants.add('INV_I18N_PARITY');
            addPhase1Ownership();
            if (config.journal?.enabled) {
              requiredInvariants.add('INV_UI_CHANGE_ACCOUNTED');
              requiredInvariants.add('INV_NO_FAKE_WAIVER');
            }
          } else if (domain === 'schema') {
            requiredInvariants.add('INV_ONE_OWNER_RATCHET');
            abiContractChanged = true;
          } else if (domain === 'abi') {
            abiContractChanged = true;
          } else if (domain === 'adaptive' && config.adaptive?.enabled) {
            requiredInvariants.add('INV_ADAPTIVE_NO_DEVICE_HARDCODE');
          }
        }
      } else if (cat === 7 && isContractPathIncluded(rel, config)) {
        changedDomains.add('contracts_include');
        addAllPlatforms();
        requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      }
      if (isUiSpecPath || isTokenSibling) {
        addAllPlatforms();
        requiredInvariants.add('INV_SINGLE_TOKEN_SOT');
        requiredInvariants.add('INV_SPINA_CLEAN_GEN');
        addPhase1Ownership();
        if (config.journal?.enabled) {
          requiredInvariants.add('INV_UI_CHANGE_ACCOUNTED');
          requiredInvariants.add('INV_NO_FAKE_WAIVER');
        }
      }
      // cat === 0 (*.md) and unowned non-ui-spec/non-token cat === 7 (e.g., proofs PNGs, ledgers) intentionally do not add domains or invariants.
      continue;
    }

    if (isAbiOutputPath(rel, config)) {
      abiOutputChanged = true;
      addAllPlatforms();
      requiredInvariants.add('INV_NO_SILENT_SKIP');
    }
    if (managedSet.has(rel) || isManagedOutputPath(rel, config) || managedDirs.some((d) => rel.startsWith(d))) {
      changedDomains.add('generated');
      requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      if (hasConsumptionPolicies) requiredInvariants.add('INV_CONTRACT_CONSUMPTION');
      if (hasDispatchOps && CODE_EXT_RE.test(rel)) requiredInvariants.add('INV_DISPATCH_OPS_PARITY');
      if (hasArchBoundaries && CODE_EXT_RE.test(rel)) requiredInvariants.add('INV_ARCH_BOUNDARIES');
    }

    if (rel.startsWith(`${p.core}/`) || rel.startsWith(`${p.core_rt}/`)) {
      if (!isAbiSurfaceIgnored(rel, config, useWorkingTree ? repoRoot : null, abiModCache)) {
        changedDomains.add('core_source');
        addAllPlatforms();
        requiredInvariants.add('INV_RT_AND_WIRING_ISOLATION');
        requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
        if (hasArchBoundaries) requiredInvariants.add('INV_ARCH_BOUNDARIES');
        abiSourceChanged = true;
      }
      continue;
    }
    if (rel.startsWith(`${p.daemon}/`)) {
      changedDomains.add('daemon_source');
      addAllPlatforms();
      requiredInvariants.add('INV_ONE_OWNER_RATCHET');
      requiredInvariants.add('INV_RT_AND_WIRING_ISOLATION');
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
      if (hasArchBoundaries) requiredInvariants.add('INV_ARCH_BOUNDARIES');
      continue;
    }
    if (rel.startsWith('packaging/macos-tcc/')) {
      changedDomains.add('macos_tcc');
      if (config.platforms.includes('macos')) affectedPlatforms.add('macos');
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
      continue;
    }

    const platHits = matchPlatformRoots(rel, config);
    if (platHits.size > 0) {
      for (const pl of platHits) {
        if (config.platforms.includes(pl)) affectedPlatforms.add(pl);
      }
      if (STORE_OR_GO_FILE_RE.test(path.posix.basename(rel))) requiredInvariants.add('INV_ONE_OWNER_RATCHET');
      if (CODE_EXT_RE.test(rel)) requiredInvariants.add('INV_RT_AND_WIRING_ISOLATION');
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
      if (config.adaptive?.enabled && UI_EXT_RE.test(rel)) requiredInvariants.add('INV_ADAPTIVE_NO_DEVICE_HARDCODE');
      if (config.i18n?.bundle_check === true && config.contracts?.i18n !== 'none' && I18N_BUNDLE_FILE_RE.test(rel)) {
        requiredInvariants.add('INV_I18N_PARITY');
      }
      if (hasConsumptionPolicies) requiredInvariants.add('INV_CONTRACT_CONSUMPTION');
      if (hasDispatchOps && CODE_EXT_RE.test(rel)) requiredInvariants.add('INV_DISPATCH_OPS_PARITY');
      if (hasArchBoundaries && CODE_EXT_RE.test(rel)) requiredInvariants.add('INV_ARCH_BOUNDARIES');
    }

    if (/^contracts\/tokens[^/]*\.json$/.test(rel) || rel.startsWith('contracts/tokens/') || rel.startsWith('native/tokens/') || /^packages\/[^/]*tokens[^/]*\//.test(rel)) {
      requiredInvariants.add('INV_SINGLE_TOKEN_SOT');
      requiredInvariants.add('INV_SPINA_CLEAN_GEN');
    }
    if (baseName === 'secret_patterns.json') {
      requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
    }
  }

  let abiClassification = 'ABI_UNCHANGED';
  if (config.archetype === 'inproc' && config.core.bridge === 'cabi-bytes') {
    if (abiContractChanged) abiClassification = 'ABI_CONTRACT_CHANGED';
    else if (abiSourceChanged) abiClassification = 'ABI_SOURCE_CHANGED';
    else if (abiOutputChanged) abiClassification = 'ABI_OUTPUT_CHANGED';
  }
  if (requiredInvariants.size > 0 || abiClassification !== 'ABI_UNCHANGED') {
    requiredInvariants.add('INV_NO_SILENT_SKIP');
  }

  return {
    ok: true,
    base: baseRes.sha,
    head: headRes.sha,
    managed_generated_paths: managedGeneratedPaths,
    changed_files: changedFiles,
    changed_domains: [...changedDomains].sort(cmpCodeUnit),
    abi_classification: abiClassification,
    required_invariants: [...requiredInvariants].sort(cmpCodeUnit),
    affected_platforms: config.platforms.filter((pl) => affectedPlatforms.has(pl)),
    errors: [],
  };
}
