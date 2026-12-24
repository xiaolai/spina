/**
 * INV_PLATFORM_BOUNDARY_AND_FAST_LOOP:
 *   1. macOS-only `packaging/macos-tcc/` (`lib<app>d.dylib`) on `daemon`; forbidden on `inproc`
 *      and forbidden from being linked/referenced by non-macOS targets.
 *   2. `spina.lock` prebuilt binary digest check + release ban on `SPINA_LOCAL_CORE=1`.
 *   3. HarmonyOS closed nominal `@Sendable` DTOs (zero `any`/`unknown`, zero raw hex / `ohos_id_*`).
 *   4. `brand` guard (lifted token-level masking pattern from `gravitas/internal/config/brand_guard_test.go`).
 *   5. External `$LEGION13_ROOT/scripts/secret_patterns.json` reference (no forked regex catalog).
 */

import fs from 'node:fs';
import path from 'node:path';
import { listFilesSorted, sha256File } from './hash.mjs';

const NON_MACOS_DIRS = ['ios/', 'android/', 'harmony/', 'windows/', 'linux/', 'web/'];
const HARMONY_ANY_RE = /(?::\s*(?:any|unknown)\b|\bas\s+(?:any|unknown)\b|<\s*(?:any|unknown)\s*>)/;
const HARMONY_HEX_RE = /['"]#[0-9A-Fa-f]{6,8}['"]/;
const HARMONY_OHOS_RE = /\bohos_id_[a-zA-Z0-9_]+\b/;

function checkMacosTccBoundary(repoRoot, config, allFiles, errors) {
  const tccDir = path.join(repoRoot, 'packaging', 'macos-tcc');
  const tccExists = fs.existsSync(tccDir);
  if (config.archetype === 'inproc' && tccExists) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: packaging/macos-tcc/ is forbidden on archetype = "inproc"');
  }
  if (config.archetype === 'daemon' && tccExists && !config.platforms.includes('macos')) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: packaging/macos-tcc/ requires "macos" in platforms');
  }
  if (config.archetype === 'daemon' && config.core.macos_unified_tcc && !tccExists) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: macos_unified_tcc = true expects packaging/macos-tcc/ directory');
  }

  const dylibRe = new RegExp(`packaging/macos-tcc|lib${config.app_name}d\\.dylib`, 'i');
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!NON_MACOS_DIRS.some((p) => rel.startsWith(p))) continue;
    const text = fs.readFileSync(abs, 'utf8');
    if (dylibRe.test(text)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: non-macOS target "${rel}" references macOS-only packaging/macos-tcc / lib${config.app_name}d.dylib`);
    }
    if (rel.startsWith('ios/') && /dlopen\s*\(/.test(text) && /daemon|tcc|d\.dylib/i.test(text)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: iOS target "${rel}" must not dlopen daemon dylib`);
    }
  }
}

function checkPrebuiltAndFastLoop(repoRoot, mode, errors) {
  if (mode === 'release' && process.env.SPINA_LOCAL_CORE === '1') {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: SPINA_LOCAL_CORE=1 is strictly forbidden in --mode release');
  }
  const lockPath = path.join(repoRoot, 'spina.lock');
  if (!fs.existsSync(lockPath)) return;
  let lock;
  try {
    lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  } catch (err) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: invalid JSON in spina.lock: ${err.message}`);
    return;
  }
  if (!lock || typeof lock !== 'object' || Array.isArray(lock)) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: spina.lock must be a JSON object');
    return;
  }
  const prebuilt = lock.prebuilt_artifacts ?? {};
  const rootResolved = path.resolve(repoRoot);
  for (const [rel, expectedSha] of Object.entries(prebuilt)) {
    const abs = path.resolve(rootResolved, rel);
    if (!abs.startsWith(rootResolved + path.sep)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: prebuilt artifact path escapes repo root: ${rel}`);
      continue;
    }
    if (!fs.existsSync(abs)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: pinned prebuilt artifact missing: ${rel}`);
      continue;
    }
    const actualSha = sha256File(abs);
    if (actualSha !== expectedSha) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: prebuilt artifact digest mismatch for ${rel}: expected ${expectedSha}, got ${actualSha}`);
    }
  }
}

function checkHarmonyDtos(repoRoot, allFiles, errors) {
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!rel.startsWith('harmony/') || !rel.endsWith('.ets')) continue;
    const text = fs.readFileSync(abs, 'utf8');
    if (HARMONY_ANY_RE.test(text)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: HarmonyOS ArkTS "${rel}" uses forbidden any/unknown type`);
    }
    if (HARMONY_HEX_RE.test(text)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: HarmonyOS ArkTS "${rel}" contains forbidden raw hex literal`);
    }
    if (HARMONY_OHOS_RE.test(text)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: HarmonyOS ArkTS "${rel}" contains legacy ohos_id_* reference`);
    }
    if (rel.includes('/dto/') || /DTO\.ets$/.test(rel)) {
      if (/(?:export\s+)?(?:class|interface)\s+/.test(text) && !/@Sendable\b/.test(text)) {
        errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: HarmonyOS DTO "${rel}" must declare @Sendable closed nominal type`);
      }
    }
  }
}

/**
 * Lifted token-level masking brand guard (`gravitas/internal/config/brand_guard_test.go`).
 */
function checkBrandGuard(repoRoot, allFiles, errors) {
  const brandPath = path.join(repoRoot, 'contracts', 'brand.json');
  if (!fs.existsSync(brandPath)) return;
  let brand;
  try {
    brand = JSON.parse(fs.readFileSync(brandPath, 'utf8'));
  } catch (err) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (brand): invalid JSON in contracts/brand.json: ${err.message}`);
    return;
  }
  if (!brand || typeof brand !== 'object' || Array.isArray(brand)) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (brand): contracts/brand.json must be a JSON object');
    return;
  }
  const forbidden = Array.isArray(brand.forbidden_terms) ? brand.forbidden_terms : [];
  if (forbidden.length === 0) return;

  const masks = (Array.isArray(brand.allow_masks) ? brand.allow_masks : []).map((p) => new RegExp(p, 'gi'));
  const allowPaths = Array.isArray(brand.allow_paths) ? brand.allow_paths : [];

  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (rel === 'contracts/brand.json' || rel.endsWith('.lock') || rel.endsWith('.png')) continue;
    if (allowPaths.some((p) => rel === p || (p.endsWith('/') && rel.startsWith(p)))) continue;
    let masked = fs.readFileSync(abs, 'utf8');
    for (const rx of masks) {
      masked = masked.replace(rx, ' ');
    }
    for (const term of forbidden) {
      const rx = new RegExp(`\\b${term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i');
      if (rx.test(masked)) {
        errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (brand): unallowlisted term "${term}" leaked in ${rel}`);
      }
    }
  }
}

function checkExternalSecretPatterns(repoRoot, config, allFiles, errors) {
  const ref = config.guards.leak_patterns_ref;
  if (!ref || !ref.includes('secret_patterns.json')) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: guards.leak_patterns_ref must reference external secret_patterns.json');
    return;
  }
  // Forbid local forked copy inside the repo itself.
  for (const abs of allFiles) {
    if (path.basename(abs) === 'secret_patterns.json') {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: forked local secret_patterns.json forbidden (${rel}); reference external $LEGION13_ROOT/scripts/secret_patterns.json`);
    }
  }
  const legionRoot = process.env.LEGION13_ROOT || path.join(process.env.HOME || '', 'Legion-13');
  const resolved = ref.replace('$LEGION13_ROOT', legionRoot);
  if (!fs.existsSync(resolved)) return;

  try {
    const catalog = JSON.parse(fs.readFileSync(resolved, 'utf8'));
    const rawPatterns = Array.isArray(catalog)
      ? catalog
      : Array.isArray(catalog.patterns)
        ? catalog.patterns
        : [];
    const compiled = [];
    for (const p of rawPatterns) {
      const pat = typeof p === 'string' ? p : p?.pattern || p?.regex;
      const name = typeof p === 'string' ? 'secret' : p?.name || p?.id || 'secret';
      if (typeof pat === 'string' && pat.length > 0) {
        try {
          compiled.push({ name, rx: new RegExp(pat) });
        } catch {
          // Ignore non-JS regex flavors safely without crashing.
        }
      }
    }
    for (const abs of allFiles) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      if (/\.(?:png|jpg|zip|aar|har|wasm)$/.test(rel)) continue;
      const text = fs.readFileSync(abs, 'utf8');
      for (const entry of compiled) {
        if (entry.rx.test(text)) {
          errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): pattern "${entry.name}" matched in ${rel}`);
          break;
        }
      }
    }
  } catch (err) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: failed reading external leak_patterns_ref: ${err.message}`);
  }
}

export function checkPlatformBoundary(repoRoot, config, { mode = 'dev' } = {}) {
  const errors = [];
  const allFiles = listFilesSorted(repoRoot);
  checkMacosTccBoundary(repoRoot, config, allFiles, errors);
  checkPrebuiltAndFastLoop(repoRoot, mode, errors);
  checkHarmonyDtos(repoRoot, allFiles, errors);
  checkBrandGuard(repoRoot, allFiles, errors);
  checkExternalSecretPatterns(repoRoot, config, allFiles, errors);

  return {
    invariant: 'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
    ok: errors.length === 0,
    errors,
  };
}
