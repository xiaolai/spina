/**
 * Executable Surface Coverage schema validation & git snapshot helpers.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { ALL_SURFACES, ALLOWED_AUTHORITATIVE_LAYERS, contractsDirRel } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape } from '../kernel/hash.mjs';
import { cleanGitEnv } from '../kernel/lifecycle.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe } from '../kernel/utils.mjs';

export const COVERAGE_CONTRACT_REL = 'contracts/coverage.json';
export const CAPABILITIES_LEDGER_REL = 'contracts/capabilities.json';
export const EVIDENCE_TARGET_STATUSES = Object.freeze(['pass', 'fail', 'skipped', 'unavailable', 'inconclusive']);
export const EVIDENCE_LEVELS = Object.freeze(['fixture', 'native']);

const COVERAGE_TOP_KEYS = new Set(['schema_version', 'strict', 'capabilities', 'unsupported_platforms']);
const CAPABILITY_KEYS = new Set([
  'id',
  'surface',
  'description',
  'required',
  'implemented',
  'evidence_level',
  'require_abi',
  'scopes',
  'authoritative_layer',
  'layer_files',
  'dispatch_ops',
  'routes',
  'required_registry_targets',
  'core_symbols',
  'forbidden_shell_patterns',
  'shell_files',
]);
const SCOPE_KEYS = new Set(['platform', 'variant', 'supported', 'reason', 'evidence_level', 'targets']);
const UNSUPPORTED_PLATFORM_KEYS = new Set(['platform', 'reason']);

const CAPABILITY_ID_RE = /^[a-z0-9][a-z0-9._-]{2,79}$/;
const TARGET_ID_RE = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const VARIANT_RE = /^[a-z0-9][a-z0-9._-]{0,39}$/;
export const HEX40_RE = /^[0-9a-f]{40}$/;
export const HEX64_RE = /^[0-9a-f]{64}$/;
export const STATUS_SET = new Set(EVIDENCE_TARGET_STATUSES);
const ISO_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

export const RECEIPT_ENVELOPE_REQ_KEYS = [
  'schema_version', 'repo_sha', 'dirty', 'spina_version', 'contract_sha256',
  'mode', 'verdict', 'invariant_fail', 'cell_counts', 'unprovisioned_cells', 'digest_sha256',
];
export const RECEIPT_ENVELOPE_ALLOWED_KEYS = new Set([...RECEIPT_ENVELOPE_REQ_KEYS, 'renderer_tests', 'evidence_targets', 'coverage']);

export const EVIDENCE_ENTRY_REQ_KEYS = [
  'target_id', 'platform', 'variant', 'scope', 'status', 'ok', 'executed', 'exit_code',
  'reason', 'project_root', 'repo_sha', 'tree_sha', 'dirty', 'contract_sha256',
  'generated_sha256', 'abi_digest_sha256', 'command_sha256', 'target_env',
  'artifact_hashes', 'ran_at', 'digest_sha256',
];
export const EVIDENCE_ENTRY_KEY_SET = new Set(EVIDENCE_ENTRY_REQ_KEYS);

export const EVIDENCE_LEVEL_RANK = Object.freeze({
  unsupported: -1,
  declared: 0,
  implemented: 1,
  'fixture-verified': 2,
  'native-verified': 3,
});

export function hasEvidenceOptIn(repoRoot, config) {
  const cDir = contractsDirRel(config);
  const coverageAbs = path.join(repoRoot, `${cDir}/coverage.json`);
  const capabilitiesAbs = path.join(repoRoot, `${cDir}/capabilities.json`);
  let hasCoverageFile = false;
  let hasCapabilitiesFile = false;
  try { fs.lstatSync(coverageAbs); hasCoverageFile = true; } catch {}
  try { fs.lstatSync(capabilitiesAbs); hasCapabilitiesFile = true; } catch {}
  const explicitStrict = config?.evidence?.strict === true;
  const hasStrictKey = Boolean(config?._hasEvidenceSec && typeof config?.evidence?.strict === 'boolean');
  const hasTargets = Boolean(config?.evidence_targets && Object.keys(config.evidence_targets).length > 0);
  return {
    hasCoverageFile,
    hasCapabilitiesFile,
    explicitStrict,
    hasStrictKey,
    hasTargets,
    optedIn: hasCoverageFile || hasCapabilitiesFile || explicitStrict || hasTargets,
  };
}

export function getGitSnapshot(repoRoot) {
  const env = cleanGitEnv();
  try {
    const inside = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--is-inside-work-tree'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (inside !== 'true') return { inGit: false, repoSha: null, treeSha: null, dirty: true, projectRoot: null };
  } catch {
    return { inGit: false, repoSha: null, treeSha: null, dirty: true, projectRoot: null };
  }
  let repoSha = null;
  let treeSha = null;
  let dirty = true;
  let projectRoot = null;
  try {
    repoSha = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim() || null;
  } catch {}
  try {
    treeSha = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD^{tree}'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim() || null;
  } catch {}
  try {
    dirty = execFileSync('git', ['-C', repoRoot, 'status', '--porcelain'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim().length > 0;
  } catch {}
  try {
    const prefix = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--show-prefix'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).replace(/\r?\n$/, '');
    projectRoot = prefix.replace(/\/+$/, '') || '.';
  } catch {}
  return { inGit: true, repoSha, treeSha, dirty, projectRoot };
}

export function normalizeIsoTimestamp(v) {
  if (typeof v !== 'string' || !ISO_TS_RE.test(v)) return false;
  return Number.isFinite(Date.parse(v));
}

export function isInsideContracts(repoRoot, absPath, config = null) {
  const contractsRoot = path.resolve(repoRoot, contractsDirRel(config));
  const resolved = path.resolve(absPath);
  return resolved === contractsRoot || resolved.startsWith(contractsRoot + path.sep);
}

/** Validate `contracts/coverage.json` (or configured `[paths].contracts`) and cross-check every reference against config. */
export function loadAndValidateCoverage(repoRoot, config) {
  const opt = hasEvidenceOptIn(repoRoot, config);
  if (!opt.optedIn) {
    return {
      ok: true,
      mode: 'legacy',
      missing: true,
      doc: null,
      capabilities: [],
      unsupportedPlatforms: [],
      referencedTargets: new Set(),
      errors: [],
    };
  }

  const cDir = contractsDirRel(config);
  const sources = [];
  if (opt.hasCoverageFile) sources.push({ rel: `${cDir}/coverage.json`, abs: path.join(repoRoot, `${cDir}/coverage.json`) });
  if (opt.hasCapabilitiesFile) sources.push({ rel: `${cDir}/capabilities.json`, abs: path.join(repoRoot, `${cDir}/capabilities.json`) });
  if (sources.length === 0) {
    const isStrict = opt.explicitStrict;
    if (isStrict) {
      return {
        ok: false,
        mode: 'strict',
        missing: true,
        doc: null,
        capabilities: [],
        unsupportedPlatforms: [],
        referencedTargets: new Set(),
        errors: [`INV_EVIDENCE_COVERAGE: ${COVERAGE_CONTRACT_REL} or ${CAPABILITIES_LEDGER_REL} is required when [evidence] strict = true`],
      };
    }
    return {
      ok: false,
      mode: 'ratchet',
      missing: true,
      doc: null,
      capabilities: [],
      unsupportedPlatforms: [],
      referencedTargets: new Set(),
      errors: [`INV_EVIDENCE_COVERAGE: [evidence_targets.*] configured without ${COVERAGE_CONTRACT_REL} or ${CAPABILITIES_LEDGER_REL} (declare coverage mapping first)`],
    };
  }

  const errors = [];
  let doc = null;
  let mergedStrict = null;
  const mergedCaps = [];
  const mergedUnsupported = [];
  for (const src of sources) {
    try {
      assertNoSymlinkEscape(repoRoot, src.abs);
    } catch (err) {
      return {
        ok: false,
        mode: 'strict',
        missing: false,
        doc: null,
        capabilities: [],
        unsupportedPlatforms: [],
        referencedTargets: new Set(),
        errors: [`INV_EVIDENCE_COVERAGE: ${src.rel}: ${err.message}`],
      };
    }
    const loaded = readJsonSafe(src.abs, src.rel, {
      requireObject: true,
      rejectDuplicateKeys: true,
      allowMissing: false,
    });
    if (!loaded.ok) {
      return {
        ok: false,
        mode: 'strict',
        missing: false,
        doc: null,
        capabilities: [],
        unsupportedPlatforms: [],
        referencedTargets: new Set(),
        errors: [`INV_EVIDENCE_COVERAGE: ${loaded.error}`],
      };
    }
    const part = loaded.value;
    for (const k of Object.keys(part)) {
      if (!COVERAGE_TOP_KEYS.has(k)) {
        errors.push(`INV_EVIDENCE_COVERAGE: unknown top-level key "${k}" in ${src.rel}`);
      }
    }
    if (part.schema_version !== 1) {
      errors.push(`INV_EVIDENCE_COVERAGE: schema_version must be 1 in ${src.rel} (got ${JSON.stringify(part.schema_version)})`);
    }
    if (Object.hasOwn(part, 'strict') && typeof part.strict !== 'boolean') {
      errors.push(`INV_EVIDENCE_COVERAGE: strict must be a boolean in ${src.rel}`);
    } else if (Object.hasOwn(part, 'strict')) {
      if (mergedStrict !== null && mergedStrict !== part.strict) {
        errors.push(`INV_EVIDENCE_COVERAGE: conflicting strict setting across ${sources.map((s) => s.rel).join(' and ')}`);
      }
      mergedStrict = part.strict;
    }
    if (Array.isArray(part.capabilities)) mergedCaps.push(...part.capabilities);
    else errors.push(`INV_EVIDENCE_COVERAGE: capabilities must be an array in ${src.rel}`);
    if (Object.hasOwn(part, 'unsupported_platforms')) {
      if (Array.isArray(part.unsupported_platforms)) mergedUnsupported.push(...part.unsupported_platforms);
      else errors.push(`INV_EVIDENCE_COVERAGE: unsupported_platforms must be an array in ${src.rel}`);
    }
    doc = part;
  }
  if (sources.length > 1) {
    doc = {
      schema_version: 1,
      ...(mergedStrict !== null ? { strict: mergedStrict } : {}),
      capabilities: mergedCaps,
      unsupported_platforms: mergedUnsupported,
    };
  }
  const fileStrict = mergedStrict !== null ? mergedStrict : true;
  if (opt.hasStrictKey && mergedStrict !== null && config.evidence.strict !== mergedStrict) {
    errors.push(`INV_EVIDENCE_COVERAGE: conflicting strict setting between spina.toml [evidence] (${config.evidence.strict}) and coverage/capabilities contract (${mergedStrict})`);
  }
  const isStrict = opt.explicitStrict || fileStrict;
  const mode = isStrict ? 'strict' : 'ratchet';

  const globalUnsupportedMap = new Map();
  const unsupportedMap = new Map();
  const unsupportedPlatforms = [];
  const supportedPlatformsSeen = new Set();
  const scopeUnsupportedCandidates = [];
  if (Object.hasOwn(doc, 'unsupported_platforms')) {
    if (!Array.isArray(doc.unsupported_platforms)) {
      errors.push(`INV_EVIDENCE_COVERAGE: unsupported_platforms must be an array`);
    } else {
      for (let i = 0; i < doc.unsupported_platforms.length; i++) {
        const up = doc.unsupported_platforms[i];
        if (!isPlainObject(up)) {
          errors.push(`INV_EVIDENCE_COVERAGE: unsupported_platforms[${i}] must be an object`);
          continue;
        }
        for (const k of Object.keys(up)) {
          if (!UNSUPPORTED_PLATFORM_KEYS.has(k)) {
            errors.push(`INV_EVIDENCE_COVERAGE: unknown key "${k}" in unsupported_platforms[${i}]`);
          }
        }
        if (!ALL_SURFACES.includes(up.platform)) {
          errors.push(`INV_EVIDENCE_COVERAGE: unsupported_platforms[${i}].platform invalid: ${JSON.stringify(up.platform)}`);
          continue;
        }
        if (typeof up.reason !== 'string' || up.reason.trim().length < 8) {
          errors.push(`INV_EVIDENCE_COVERAGE: unsupported_platforms[${i}].reason must be at least 8 characters`);
          continue;
        }
        if (globalUnsupportedMap.has(up.platform)) {
          errors.push(`INV_EVIDENCE_COVERAGE: duplicate unsupported platform "${up.platform}"`);
          continue;
        }
        globalUnsupportedMap.set(up.platform, up.reason.trim());
        unsupportedMap.set(up.platform, up.reason.trim());
        unsupportedPlatforms.push({ platform: up.platform, reason: up.reason.trim() });
      }
    }
  }

  const definedTargets = config?.evidence_targets ?? {};
  const capabilities = [];
  const referencedTargets = new Set();
  const seenCapIds = new Set();

  if (!Array.isArray(doc.capabilities)) {
    errors.push(`INV_EVIDENCE_COVERAGE: capabilities must be an array`);
  } else {
    if (isStrict && doc.capabilities.length === 0) {
      errors.push(`INV_EVIDENCE_COVERAGE: strict coverage requires at least one capability entry`);
    }
    for (let i = 0; i < doc.capabilities.length; i++) {
      const cap = doc.capabilities[i];
      const label = isPlainObject(cap) && typeof cap.id === 'string' ? `"${cap.id}"` : `[${i}]`;
      if (!isPlainObject(cap)) {
        errors.push(`INV_EVIDENCE_COVERAGE: capabilities[${i}] must be an object`);
        continue;
      }
      for (const k of Object.keys(cap)) {
        if (!CAPABILITY_KEYS.has(k)) {
          errors.push(`INV_EVIDENCE_COVERAGE: unknown key "${k}" in capability ${label}`);
        }
      }
      if (typeof cap.id !== 'string' || !CAPABILITY_ID_RE.test(cap.id)) {
        errors.push(`INV_EVIDENCE_COVERAGE: capability ${label} has invalid id (expected ${CAPABILITY_ID_RE})`);
        continue;
      }
      if (seenCapIds.has(cap.id)) {
        errors.push(`INV_EVIDENCE_COVERAGE: duplicate capability id "${cap.id}"`);
        continue;
      }
      seenCapIds.add(cap.id);

      if (Object.hasOwn(cap, 'surface') && (typeof cap.surface !== 'string' || cap.surface.trim() === '')) {
        errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" surface must be a non-empty string`);
      }
      if (Object.hasOwn(cap, 'description') && typeof cap.description !== 'string') {
        errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" description must be a string`);
      }
      if (Object.hasOwn(cap, 'required') && typeof cap.required !== 'boolean') {
        errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" required must be a boolean`);
      }
      if (Object.hasOwn(cap, 'implemented') && typeof cap.implemented !== 'boolean') {
        errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" implemented must be a boolean`);
      }
      if (Object.hasOwn(cap, 'require_abi') && typeof cap.require_abi !== 'boolean') {
        errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" require_abi must be a boolean`);
      }
      if (Object.hasOwn(cap, 'authoritative_layer') && !ALLOWED_AUTHORITATIVE_LAYERS.includes(cap.authoritative_layer)) {
        errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" authoritative_layer must be one of ${ALLOWED_AUTHORITATIVE_LAYERS.join(', ')}`);
      }
      if (!EVIDENCE_LEVELS.includes(cap.evidence_level)) {
        errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" evidence_level must be "fixture" or "native" (got ${JSON.stringify(cap.evidence_level)})`);
        continue;
      }

      const required = Object.hasOwn(cap, 'required') ? cap.required : true;
      const implemented = Object.hasOwn(cap, 'implemented') ? cap.implemented : true;
      const capRequireAbi = cap.require_abi === true;

      if (!Array.isArray(cap.scopes) || cap.scopes.length === 0) {
        errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" must declare a non-empty scopes array`);
        continue;
      }

      const normScopes = [];
      const seenScopes = new Set();
      for (let j = 0; j < cap.scopes.length; j++) {
        const sc = cap.scopes[j];
        if (!isPlainObject(sc)) {
          errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scopes[${j}] must be an object`);
          continue;
        }
        for (const k of Object.keys(sc)) {
          if (!SCOPE_KEYS.has(k)) {
            errors.push(`INV_EVIDENCE_COVERAGE: unknown key "${k}" in capability "${cap.id}" scopes[${j}]`);
          }
        }
        if (!ALL_SURFACES.includes(sc.platform)) {
          errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scopes[${j}] has invalid platform ${JSON.stringify(sc.platform)}`);
          continue;
        }
        const variant = Object.hasOwn(sc, 'variant') ? sc.variant : 'default';
        if (typeof variant !== 'string' || !VARIANT_RE.test(variant)) {
          errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scopes[${j}] has invalid variant ${JSON.stringify(variant)}`);
          continue;
        }
        const scopeKey = `${sc.platform}:${variant}`;
        if (seenScopes.has(scopeKey)) {
          errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" has duplicate scope (${scopeKey})`);
          continue;
        }
        seenScopes.add(scopeKey);

        if (Object.hasOwn(sc, 'supported') && typeof sc.supported !== 'boolean') {
          errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scope (${scopeKey}) supported must be a boolean`);
          continue;
        }
        const supported = Object.hasOwn(sc, 'supported') ? sc.supported : true;
        if (Object.hasOwn(sc, 'evidence_level') && !EVIDENCE_LEVELS.includes(sc.evidence_level)) {
          errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scope (${scopeKey}) evidence_level must be "fixture" or "native"`);
          continue;
        }
        const requiredLevel = sc.evidence_level ?? cap.evidence_level;

        if (!supported) {
          if (typeof sc.reason !== 'string' || sc.reason.trim().length < 8) {
            errors.push(`INV_EVIDENCE_COVERAGE: unsupported scope (${scopeKey}) on capability "${cap.id}" requires a reason (>= 8 chars)`);
            continue;
          }
          if (Object.hasOwn(sc, 'targets') && (!Array.isArray(sc.targets) || sc.targets.length > 0)) {
            errors.push(`INV_EVIDENCE_COVERAGE: unsupported scope (${scopeKey}) on capability "${cap.id}" must not list targets`);
            continue;
          }
          scopeUnsupportedCandidates.push({ platform: sc.platform, reason: sc.reason.trim() });
          normScopes.push({
            platform: sc.platform,
            variant,
            supported: false,
            reason: sc.reason.trim(),
            required_level: requiredLevel,
            targets: [],
          });
          continue;
        }

        // supported === true
        supportedPlatformsSeen.add(sc.platform);
        if (globalUnsupportedMap.has(sc.platform)) {
          errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" marks platform "${sc.platform}" supported while declared unsupported (${globalUnsupportedMap.get(sc.platform)})`);
        }
        if (!config.platforms.includes(sc.platform)) {
          errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scope (${scopeKey}) targets platform "${sc.platform}" not enabled in spina.toml`);
        }
        if (Object.hasOwn(sc, 'reason') && typeof sc.reason !== 'string') {
          errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scope (${scopeKey}) reason must be a string`);
        }

        const targets = Object.hasOwn(sc, 'targets') ? sc.targets : [];
        if (!Array.isArray(targets)) {
          errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scope (${scopeKey}) targets must be an array of target IDs`);
          continue;
        }
        if (required && targets.length === 0) {
          errors.push(`INV_EVIDENCE_COVERAGE: required capability "${cap.id}" scope (${scopeKey}) is unmapped (targets must be non-empty)`);
          continue;
        }

        const uniqueTargets = [...new Set(targets)];
        let hasNativeTarget = false;
        for (const tid of uniqueTargets) {
          if (typeof tid !== 'string' || !TARGET_ID_RE.test(tid)) {
            errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scope (${scopeKey}) has invalid target ID ${JSON.stringify(tid)} (doc paths are not executable targets)`);
            continue;
          }
          if (!Object.hasOwn(definedTargets, tid)) {
            errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scope (${scopeKey}) references unknown target "${tid}" (not defined in spina.toml [evidence_targets.${tid}])`);
            continue;
          }
          const tCfg = definedTargets[tid];
          if (tCfg.platform !== sc.platform) {
            errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scope (${scopeKey}) maps target "${tid}" configured for platform "${tCfg.platform}" (platform mismatch)`);
            continue;
          }
          if (tCfg.variant !== variant) {
            errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" scope (${scopeKey}) maps target "${tid}" configured for variant "${tCfg.variant}" (variant mismatch)`);
            continue;
          }
          if (tCfg.scope === 'native') hasNativeTarget = true;
          referencedTargets.add(tid);
        }

        if (required && requiredLevel === 'native' && !hasNativeTarget) {
          errors.push(`INV_EVIDENCE_COVERAGE: required capability "${cap.id}" scope (${scopeKey}) demands evidence_level="native" but maps no native-scoped target`);
        }
        normScopes.push({
          platform: sc.platform,
          variant,
          supported: true,
          reason: typeof sc.reason === 'string' && sc.reason.trim() ? sc.reason.trim() : null,
          required_level: requiredLevel,
          targets: uniqueTargets,
        });
      }

      if (capRequireAbi && (config.archetype !== 'inproc' || config.core.bridge !== 'cabi-bytes')) {
        errors.push(`INV_EVIDENCE_COVERAGE: capability "${cap.id}" sets require_abi=true but project is not archetype="inproc" with bridge="cabi-bytes"`);
      }

      capabilities.push({
        id: cap.id,
        surface: typeof cap.surface === 'string' ? cap.surface.trim() : null,
        description: typeof cap.description === 'string' ? cap.description.trim() : null,
        required,
        implemented,
        require_abi: capRequireAbi,
        evidence_level: cap.evidence_level,
        scopes: normScopes,
      });
    }
  }

  for (const cand of scopeUnsupportedCandidates) {
    if (!supportedPlatformsSeen.has(cand.platform) && !unsupportedMap.has(cand.platform)) {
      unsupportedMap.set(cand.platform, cand.reason);
      unsupportedPlatforms.push(cand);
    }
  }
  unsupportedPlatforms.sort((a, b) => cmpCodeUnit(a.platform, b.platform));
  return {
    ok: errors.length === 0,
    mode,
    missing: false,
    doc,
    capabilities,
    unsupportedPlatforms,
    referencedTargets,
    errors,
  };
}
