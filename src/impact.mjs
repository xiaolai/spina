/**
 * `spina impact --base <ref> [--head <ref>] --json`
 * Maps git diff changes to Spina-owned contract domains, managed generated outputs,
 * ABI freshness classification, affected platforms, and required invariants.
 */

import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  CONTRACT_DOMAINS,
  DEFAULT_ADAPTIVE_CONTRACT_PATH,
  isManagedOutputPath,
  resolvePaths,
} from './constants.mjs';
import { loadSpinaConfig } from './config.mjs';
import { buildAllArtifacts } from './gen.mjs';
import {
  classifyContractDomain,
  cmpCodeUnit,
  isAbiSurfaceIgnored,
  isContractPathIncluded,
} from './hash.mjs';
import { cleanGitEnv } from './lifecycle.mjs';
import { isPlainObject, readJsonSafe } from './utils.mjs';

const STORE_OR_GO_EXT_RE = /\.(?:swift|kt|ets|cs|go)$/;
const CODE_EXT_RE = /\.(?:swift|kt|ets|cs|go|rs|ts|tsx|mts|cts|js|jsx|mjs|cjs|c|cpp|cc|h|hpp|m|mm)$/;
const UI_EXT_RE = /\.(?:swift|kt|ets|cs|xaml|xml|ts|tsx|js|jsx|css|html|rs)$/;

function resolveCommit(repoRoot, ref, label, env) {
  if (typeof ref !== 'string' || ref.trim() === '' || ref.startsWith('-')) {
    return { ok: false, error: `Invalid ${label} ref: ${JSON.stringify(ref)}` };
  }
  try {
    const sha = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--verify', `${ref}^{commit}`], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    return { ok: Boolean(sha), sha, error: sha ? null : `Could not resolve ${label} ref: ${ref}` };
  } catch (err) {
    return { ok: false, error: `Invalid ${label} ref "${ref}": ${(err.stderr || err.message).toString().trim()}` };
  }
}

function stripGitPrefix(repoRel, gitPrefix) {
  if (!gitPrefix) return repoRel;
  if (repoRel.startsWith(gitPrefix)) return repoRel.slice(gitPrefix.length);
  return null;
}

function collectWorkingTreeChanges(repoRoot, gitPrefix, env) {
  let raw = '';
  try {
    raw = execFileSync('git', ['-C', repoRoot, 'status', '--porcelain=v1', '-z', '--untracked-files=all', '--', '.'], {
      env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return [];
  }
  const files = [];
  const parts = raw.split('\0');
  for (let i = 0; i < parts.length; i++) {
    const entry = parts[i];
    if (!entry || entry.length < 4) continue;
    const status = entry.slice(0, 2);
    const p1 = stripGitPrefix(entry.slice(3), gitPrefix);
    if (p1) files.push(p1);
    // Porcelain v1 -z emits old path after rename/copy entries.
    if ((status.includes('R') || status.includes('C')) && i + 1 < parts.length) {
      const p2 = stripGitPrefix(parts[++i], gitPrefix);
      if (p2) files.push(p2);
    }
  }
  return files;
}

function listManagedGeneratedPaths(repoRoot, config) {
  try {
    const bundle = buildAllArtifacts(repoRoot, config);
    return [...new Set(bundle.outputs.map((o) => o.relPath))].sort(cmpCodeUnit);
  } catch {
    const lockLoaded = readJsonSafe(path.join(repoRoot, 'spina.lock'), 'spina.lock', { allowMissing: true });
    const out = new Set(['generated/manifest.json']);
    if (lockLoaded.ok && isPlainObject(lockLoaded.value?.generated)) {
      for (const rel of Object.keys(lockLoaded.value.generated)) {
        if (isManagedOutputPath(rel, config)) out.add(rel);
      }
    }
    return [...out].sort(cmpCodeUnit);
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

export function runImpact(repoRoot, { base, head = 'HEAD', includeWorkingTree = false } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot);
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
  const env = cleanGitEnv();
  const baseRes = resolveCommit(repoRoot, base, '--base', env);
  if (!baseRes.ok) {
    return {
      ok: false,
      errors: [baseRes.error],
      managed_generated_paths: listManagedGeneratedPaths(repoRoot, config),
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
      managed_generated_paths: listManagedGeneratedPaths(repoRoot, config),
      changed_files: [],
      changed_domains: [],
      abi_classification: 'ABI_UNCHANGED',
      required_invariants: [],
      affected_platforms: [],
    };
  }

  let gitPrefix = '';
  try {
    gitPrefix = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--show-prefix'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).replace(/\r?\n$/, '');
  } catch (err) {
    return {
      ok: false,
      errors: [`git rev-parse --show-prefix failed: ${err.message}`],
      managed_generated_paths: listManagedGeneratedPaths(repoRoot, config),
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
      managed_generated_paths: listManagedGeneratedPaths(repoRoot, config),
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
    for (const f of collectWorkingTreeChanges(repoRoot, gitPrefix, env)) changedSet.add(f);
  }
  const changedFiles = [...changedSet].sort(cmpCodeUnit);
  const managedGeneratedPaths = listManagedGeneratedPaths(repoRoot, config);
  const managedSet = new Set(managedGeneratedPaths);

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

  for (const rel of changedFiles) {
    if (rel === 'spina.toml') {
      changedDomains.add('config');
      addAllPlatforms();
      requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      requiredInvariants.add('INV_ONE_OWNER_RATCHET');
      requiredInvariants.add('INV_RT_AND_WIRING_ISOLATION');
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
      if (config.adaptive?.enabled) requiredInvariants.add('INV_ADAPTIVE_NO_DEVICE_HARDCODE');
      requiredInvariants.add('INV_VARIANCE_HONESTY');
      if (hasConsumptionPolicies) requiredInvariants.add('INV_CONTRACT_CONSUMPTION');
      abiContractChanged = true;
      continue;
    }
    if (rel === 'spina.lock') {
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
    if (rel === 'contracts/surfaces.json') {
      changedDomains.add('surfaces');
      addAllPlatforms();
      requiredInvariants.add('INV_RT_AND_WIRING_ISOLATION');
      continue;
    }
    if (rel === 'contracts/brand.json') {
      changedDomains.add('brand');
      addAllPlatforms();
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
      continue;
    }
    if (rel.startsWith('contracts/')) {
      const cat = classifyContractDomain(rel, adaptiveRel);
      if (cat >= 1 && cat <= 6) {
        const domain = CONTRACT_DOMAINS[cat - 1];
        changedDomains.add(domain);
        requiredInvariants.add('INV_SPINA_CLEAN_GEN');
        if (domain === 'variances') {
          requiredInvariants.add('INV_VARIANCE_HONESTY');
          addAllPlatforms();
        } else {
          addAllPlatforms();
          if (domain === 'schema') {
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
      // cat === 0 (*.md) and unowned cat === 7 (e.g., proofs PNGs, ledgers) intentionally do not add domains or invariants.
      continue;
    }

    if (isAbiOutputPath(rel, config)) {
      abiOutputChanged = true;
    }
    if (managedSet.has(rel) || isManagedOutputPath(rel, config) || rel === 'generated/manifest.json') {
      changedDomains.add('generated');
      requiredInvariants.add('INV_SPINA_CLEAN_GEN');
      if (hasConsumptionPolicies) requiredInvariants.add('INV_CONTRACT_CONSUMPTION');
    }

    if (rel.startsWith(`${p.core}/`) || rel.startsWith(`${p.core_rt}/`)) {
      if (!isAbiSurfaceIgnored(rel, config)) {
        changedDomains.add('core_source');
        addAllPlatforms();
        requiredInvariants.add('INV_RT_AND_WIRING_ISOLATION');
        requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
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
      continue;
    }
    if (rel.startsWith('packaging/macos-tcc/')) {
      changedDomains.add('macos_tcc');
      if (config.platforms.includes('macos')) affectedPlatforms.add('macos');
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
      continue;
    }

    let matchedPlatform = false;
    if (rel.startsWith(`${p.apple}/`)) {
      matchedPlatform = true;
      const segs = rel.slice(p.apple.length + 1).split('/').slice(0, -1).map((s) => s.toLowerCase());
      const onlyIos = segs.includes('ios') && !segs.includes('macos');
      const onlyMac = segs.includes('macos') && !segs.includes('ios');
      if (onlyIos && config.platforms.includes('ios')) affectedPlatforms.add('ios');
      else if (onlyMac && config.platforms.includes('macos')) affectedPlatforms.add('macos');
      else {
        if (config.platforms.includes('macos')) affectedPlatforms.add('macos');
        if (config.platforms.includes('ios')) affectedPlatforms.add('ios');
      }
    } else {
      for (const pl of ['android', 'harmony', 'windows', 'linux', 'web']) {
        if (rel.startsWith(`${p[pl]}/`)) {
          matchedPlatform = true;
          if (config.platforms.includes(pl)) affectedPlatforms.add(pl);
          break;
        }
      }
    }
    if (matchedPlatform) {
      if (STORE_OR_GO_EXT_RE.test(rel)) requiredInvariants.add('INV_ONE_OWNER_RATCHET');
      if (CODE_EXT_RE.test(rel)) requiredInvariants.add('INV_RT_AND_WIRING_ISOLATION');
      requiredInvariants.add('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP');
      if (config.adaptive?.enabled && UI_EXT_RE.test(rel)) requiredInvariants.add('INV_ADAPTIVE_NO_DEVICE_HARDCODE');
      if (hasConsumptionPolicies) requiredInvariants.add('INV_CONTRACT_CONSUMPTION');
    }

    const baseName = path.posix.basename(rel);
    if (baseName === 'secret_patterns.json' || ['gen-ui-tokens.mjs', 'gen-i18n.mjs', 'compile.mjs', 'verify-harmonyos.mjs'].includes(baseName)) {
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
