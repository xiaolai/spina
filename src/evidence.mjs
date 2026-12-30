/**
 * Executable Surface Coverage & Exact Artifact-Bound Evidence Gate (`xiaolai/spina#1`).
 *
 * Strictly app-agnostic, minimal extension over existing Spina facilities:
 * - Coverage mapping lives in opt-in `contracts/coverage.json` (`strict: true` default;
 *   `strict: false` for migration ratchet; absent = legacy `NOT_APPLICABLE`).
 * - Executable target commands live ONLY in `spina.toml` under `[evidence_targets.<id>]`
 *   (never inferred or executed from docs/comments/`coverage.json`).
 * - Every receipt entry binds `repo_sha`, `tree_sha`, `project_root`, `dirty`,
 *   `contract_sha256`, `generated_sha256`, `abi_digest_sha256`, `command_sha256`,
 *   `target_env`, and declared `artifact_hashes` (fail closed on any mismatch or
 *   unverified ABI cache).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { ALL_SURFACES, ALLOWED_AUTHORITATIVE_LAYERS, SPINA_VERSION, contractsDirRel, lockFileRel } from './constants.mjs';
import { loadSpinaConfig } from './config.mjs';
import { loadAndVerifyAbiIndex, resolveAbiIndexRel, verifyAbi } from './abi.mjs';
import { assertNoSymlinkEscape, hashContractsDir, sha256File, sha256String } from './hash.mjs';
import { GATE_RECEIPT_VERDICT_NAMES, canonicalJsonDigest, cleanGitEnv } from './lifecycle.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe } from './utils.mjs';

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
const HEX40_RE = /^[0-9a-f]{40}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const STATUS_SET = new Set(EVIDENCE_TARGET_STATUSES);
const ISO_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

const RECEIPT_ENVELOPE_REQ_KEYS = [
  'schema_version', 'repo_sha', 'dirty', 'spina_version', 'contract_sha256',
  'mode', 'verdict', 'invariant_fail', 'cell_counts', 'unprovisioned_cells', 'digest_sha256',
];
const RECEIPT_ENVELOPE_ALLOWED_KEYS = new Set([...RECEIPT_ENVELOPE_REQ_KEYS, 'renderer_tests', 'evidence_targets', 'coverage']);

const EVIDENCE_ENTRY_REQ_KEYS = [
  'target_id', 'platform', 'variant', 'scope', 'status', 'ok', 'executed', 'exit_code',
  'reason', 'project_root', 'repo_sha', 'tree_sha', 'dirty', 'contract_sha256',
  'generated_sha256', 'abi_digest_sha256', 'command_sha256', 'target_env',
  'artifact_hashes', 'ran_at', 'digest_sha256',
];
const EVIDENCE_ENTRY_KEY_SET = new Set(EVIDENCE_ENTRY_REQ_KEYS);

const EVIDENCE_LEVEL_RANK = Object.freeze({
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

function getGitSnapshot(repoRoot) {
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

function normalizeIsoTimestamp(v) {
  if (typeof v !== 'string' || !ISO_TS_RE.test(v)) return false;
  return Number.isFinite(Date.parse(v));
}

function isInsideContracts(repoRoot, absPath, config = null) {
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

function computeGeneratedSha(repoRoot, config = null) {
  const lockRel = lockFileRel(config);
  const lockAbs = path.join(repoRoot, lockRel);
  try { assertNoSymlinkEscape(repoRoot, lockAbs); } catch (err) {
    return { ok: false, sha: null, error: `${lockRel}: ${err.message}` };
  }
  const loaded = readJsonSafe(lockAbs, lockRel, { requireObject: true, allowMissing: false });
  if (!loaded.ok) return { ok: false, sha: null, error: loaded.error };
  if (!isPlainObject(loaded.value.generated)) {
    return { ok: false, sha: null, error: `${lockRel}: generated must be a JSON object` };
  }
  const rows = Object.entries(loaded.value.generated).sort((a, b) => cmpCodeUnit(a[0], b[0]));
  const h = crypto.createHash('sha256');
  h.update('spina-generated-v1\0', 'utf8');
  for (const [rel, expectedSha] of rows) {
    if (typeof expectedSha !== 'string' || !HEX64_RE.test(expectedSha)) {
      return { ok: false, sha: null, error: `${lockRel}: invalid digest for generated file "${rel}"` };
    }
    const abs = path.join(repoRoot, rel);
    let safe;
    try { safe = assertNoSymlinkEscape(repoRoot, abs); } catch (err) {
      return { ok: false, sha: null, error: `generated file "${rel}": ${err.message}` };
    }
    let st;
    try { st = fs.lstatSync(safe); } catch (err) {
      return { ok: false, sha: null, error: `generated file missing "${rel}": ${err.message}` };
    }
    if (!st.isFile()) return { ok: false, sha: null, error: `generated file "${rel}" is not a regular file` };
    const actualSha = sha256File(safe);
    if (actualSha !== expectedSha) {
      return { ok: false, sha: null, error: `generated file drifted from ${lockRel}: "${rel}"` };
    }
    h.update(`${rel}\0${expectedSha}\n`, 'utf8');
  }
  return { ok: true, sha: h.digest('hex'), error: null };
}

/**
 * Inspect `generated/abi-verified.json` strictly fail-closed:
 * - If project is not `inproc` + `cabi-bytes`: returns N/A (`digest: null`) unless `required`.
 * - If `generated/abi-verified.json` exists on disk, ALWAYS verifies it via `verifyAbi`
 *   (stale, tampered, wrong-platform, incomplete, or symlinked caches fail closed!).
 * - If missing and `required`: returns `{ ok: false, status: 'unavailable' }`.
 */
export function inspectEvidenceAbi(repoRoot, config, platform, { required = false } = {}) {
  const isCabi = config.archetype === 'inproc' && config.core.bridge === 'cabi-bytes';
  if (!isCabi) {
    if (required) {
      return { ok: false, status: 'fail', digest: null, error: 'require_abi requires archetype="inproc" with bridge="cabi-bytes"' };
    }
    return { ok: true, status: 'not_applicable', digest: null, error: null };
  }
  const manifestAbs = path.join(repoRoot, 'generated', 'abi-verified.json');
  let st = null;
  try {
    assertNoSymlinkEscape(repoRoot, manifestAbs);
    st = fs.lstatSync(manifestAbs);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      st = null;
    } else {
      return { ok: false, status: 'fail', digest: null, error: `generated/abi-verified.json rejected: ${err.message}` };
    }
  }
  if (st === null) {
    const idxRel = resolveAbiIndexRel(config);
    const idxAbs = path.join(repoRoot, idxRel);
    let idxExists = false;
    try { fs.lstatSync(idxAbs); idxExists = true; } catch {}
    if (idxExists) {
      const idxRes = loadAndVerifyAbiIndex(repoRoot, config, idxRel);
      if (!idxRes.ok) {
        return { ok: false, status: 'fail', digest: null, error: `unverified ABI index (${idxRel}): ${idxRes.errors.join('; ')}` };
      }
      const platformExempt = (platform === 'linux' && (config.targets?.linux ?? 'rust') === 'none')
        || idxRes.nativePort.includes(platform)
        || config.abi?.platform_modes?.[platform] === 'native_port'
        || config.abi?.platform_modes?.[platform] === 'none';
      if (!platformExempt && !idxRes.verified.includes(platform)) {
        return { ok: false, status: 'fail', digest: null, error: `incomplete ABI index (${idxRel} missing verified ABI entry for platform "${platform}")` };
      }
      const digest = canonicalJsonDigest({
        manifest_sha256: sha256File(idxAbs),
        manifest_source: idxRel,
        manifest_version: 2,
        abi_version: idxRes.doc.abi_version,
        abi_sha256: idxRes.fresh.abi_sha256,
        schema_sha256: idxRes.fresh.schema_sha256,
        abi_surface_sha256: idxRes.fresh.abi_surface_sha256,
        platforms: idxRes.doc.platforms,
      });
      return { ok: true, status: 'verified', digest, error: null };
    }
    if (required) {
      return { ok: false, status: 'unavailable', digest: null, error: 'required generated/abi-verified.json is missing' };
    }
    return { ok: true, status: 'absent', digest: null, error: null };
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    return { ok: false, status: 'fail', digest: null, error: 'generated/abi-verified.json must be a regular non-symlink file' };
  }
  const abiRes = verifyAbi(repoRoot);
  if (!abiRes.ok) {
    return { ok: false, status: 'fail', digest: null, error: `unverified ABI cache (generated/abi-verified.json): ${abiRes.errors.join('; ')}` };
  }
  if (abiRes.verified.length === 0) {
    return { ok: false, status: 'fail', digest: null, error: 'incomplete ABI cache (generated/abi-verified.json has 0 verified platforms)' };
  }
  const platformExempt = platform === 'linux' && (config.targets?.linux ?? 'rust') === 'none';
  if (!platformExempt && !abiRes.verified.includes(platform)) {
    return {
      ok: false,
      status: 'fail',
      digest: null,
      error: `incomplete ABI cache (generated/abi-verified.json missing verified ABI artifact for platform "${platform}")`,
    };
  }
  const rawManifest = readJsonSafe(manifestAbs, 'generated/abi-verified.json');
  if (!rawManifest.ok) {
    return { ok: false, status: 'fail', digest: null, error: rawManifest.error };
  }
  const verifiedPlatforms = {};
  for (const pl of [...abiRes.verified].sort(cmpCodeUnit)) {
    const rec = rawManifest.value.platforms?.[pl];
    verifiedPlatforms[pl] = {
      target: rec?.target ?? null,
      artifact_path: rec?.artifact_path ?? null,
      artifact_sha256: rec?.artifact_sha256 ?? null,
    };
  }
  const digestPayload = abiRes.manifest_version === 2
    ? {
        manifest_sha256: sha256File(manifestAbs),
        manifest_version: 2,
        abi_version: abiRes.abi_version,
        abi_sha256: abiRes.abi_sha256,
        schema_sha256: abiRes.schema_sha256,
        abi_surface_sha256: abiRes.abi_surface_sha256,
        platforms: verifiedPlatforms,
      }
    : {
        manifest_sha256: sha256File(manifestAbs),
        manifest_version: 1,
        abi_version: abiRes.abi_version,
        contract_sha256: abiRes.contract_sha256,
        core_sha256: abiRes.core_sha256,
        platforms: verifiedPlatforms,
      };
  const digest = canonicalJsonDigest(digestPayload);
  return { ok: true, status: 'verified', digest, error: null };
}

function hashDeclaredArtifacts(repoRoot, artifacts, excludedPaths = [], config = null) {
  const excludedSet = new Set(excludedPaths.filter(Boolean).map((p) => path.resolve(p)));
  const out = {};
  for (const rel of [...(artifacts ?? [])].sort(cmpCodeUnit)) {
    const abs = path.join(repoRoot, rel);
    if (isInsideContracts(repoRoot, abs, config)) {
      return { ok: false, status: 'fail', hashes: null, error: `artifact "${rel}" cannot reside inside ${contractsDirRel(config)}/ (circular binding)` };
    }
    if (excludedSet.has(path.resolve(abs))) {
      return { ok: false, status: 'fail', hashes: null, error: `artifact "${rel}" cannot equal receipt file path (circular binding)` };
    }
    let safe;
    try { safe = assertNoSymlinkEscape(repoRoot, abs); } catch (err) {
      return { ok: false, status: 'fail', hashes: null, error: `artifact "${rel}": ${err.message}` };
    }
    let st;
    try { st = fs.lstatSync(safe); } catch (err) {
      if (err && err.code === 'ENOENT') {
        return { ok: false, status: 'unavailable', hashes: null, error: `declared artifact missing: "${rel}"` };
      }
      return { ok: false, status: 'fail', hashes: null, error: `declared artifact unreadable "${rel}": ${err.message}` };
    }
    if (!st.isFile()) {
      return { ok: false, status: 'fail', hashes: null, error: `declared artifact "${rel}" must be a regular file` };
    }
    out[rel] = sha256File(safe);
  }
  return { ok: true, status: 'ok', hashes: out, error: null };
}

function probeToolVersions(toolProbes) {
  const tools = {};
  for (const name of [...(toolProbes ?? [])].sort(cmpCodeUnit)) {
    try {
      const res = spawnSync(name, ['--version'], {
        encoding: 'utf8',
        timeout: 5000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      if (res.error) {
        return { ok: false, status: 'unavailable', tools: null, error: `required tool probe unavailable: "${name}" (${res.error.message})` };
      }
      if (res.status !== 0) {
        return { ok: false, status: 'unavailable', tools: null, error: `required tool probe "${name} --version" exited ${res.status}` };
      }
      const line = ((res.stdout || '') + '\n' + (res.stderr || ''))
        .split(/\r?\n/)
        .map((s) => s.trim())
        .find(Boolean) || '';
      tools[name] = line.slice(0, 120);
    } catch (err) {
      return { ok: false, status: 'unavailable', tools: null, error: `required tool probe failed for "${name}": ${err.message}` };
    }
  }
  return { ok: true, status: 'ok', tools, error: null };
}

function isValidReceiptEnvelope(doc) {
  if (!isPlainObject(doc)) return false;
  const keys = Object.keys(doc);
  if (!keys.every((k) => RECEIPT_ENVELOPE_ALLOWED_KEYS.has(k))) return false;
  if (!RECEIPT_ENVELOPE_REQ_KEYS.every((k) => Object.hasOwn(doc, k))) return false;
  if (doc.schema_version !== 1 || (doc.mode !== 'dev' && doc.mode !== 'pr' && doc.mode !== 'release')) return false;
  if (typeof doc.dirty !== 'boolean' || typeof doc.invariant_fail !== 'boolean') return false;
  if (typeof doc.spina_version !== 'string' || !GATE_RECEIPT_VERDICT_NAMES.includes(doc.verdict)) return false;
  if (!isPlainObject(doc.cell_counts) || !Array.isArray(doc.unprovisioned_cells)) return false;
  if (Object.hasOwn(doc, 'evidence_targets') && (!Array.isArray(doc.evidence_targets) || !doc.evidence_targets.every(isPlainObject))) return false;
  if (typeof doc.digest_sha256 !== 'string' || !HEX64_RE.test(doc.digest_sha256)) return false;
  const { digest_sha256, ...body } = doc;
  return canonicalJsonDigest(body) === digest_sha256;
}

/** Strictly load `--evidence-receipts <file>` without following symlinks or accepting corrupt envelopes. */
export function loadEvidenceReceiptsFile(filePath) {
  const abs = path.resolve(filePath);
  let st;
  try { st = fs.lstatSync(abs); } catch (err) {
    return { ok: false, error: `Cannot read --evidence-receipts "${filePath}": ${err.message}`, entries: [] };
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    return { ok: false, error: `--evidence-receipts "${filePath}" must be a regular file (symlinks rejected)`, entries: [] };
  }
  let doc;
  try { doc = JSON.parse(fs.readFileSync(abs, 'utf8')); } catch (err) {
    return { ok: false, error: `Invalid JSON in --evidence-receipts "${filePath}": ${err.message}`, entries: [] };
  }
  if (Array.isArray(doc)) {
    if (!doc.every(isPlainObject)) {
      return { ok: false, error: `--evidence-receipts "${filePath}" array must contain only JSON objects`, entries: [] };
    }
    return { ok: true, error: null, entries: doc };
  }
  if (isPlainObject(doc) && Array.isArray(doc.evidence_targets)) {
    const looksLikeEnvelope = RECEIPT_ENVELOPE_REQ_KEYS.some((k) => Object.hasOwn(doc, k));
    if (looksLikeEnvelope) {
      if (!isValidReceiptEnvelope(doc)) {
        return { ok: false, error: `--evidence-receipts "${filePath}" failed integrity verification (tampered receipt envelope)`, entries: [] };
      }
      if (doc.dirty !== false) {
        return { ok: false, error: `--evidence-receipts "${filePath}" was produced on a dirty working tree (fail closed)`, entries: [] };
      }
      if (doc.verdict === 'FAIL') {
        return { ok: false, error: `--evidence-receipts "${filePath}" enclosing receipt verdict is FAIL (fail closed)`, entries: [] };
      }
    }
    return { ok: true, error: null, entries: doc.evidence_targets };
  }
  return { ok: false, error: `--evidence-receipts "${filePath}" must be a JSON array or receipt object with evidence_targets[]`, entries: [] };
}

function mapsEqual(a, b) {
  if (!isPlainObject(a) || !isPlainObject(b)) return false;
  const ka = Object.keys(a).sort(cmpCodeUnit);
  const kb = Object.keys(b).sort(cmpCodeUnit);
  if (ka.length !== kb.length) return false;
  return ka.every((k, i) => k === kb[i] && a[k] === b[k]);
}

function targetEnvEqual(a, b) {
  if (!isPlainObject(a) || !isPlainObject(b)) return false;
  const reqKeys = ['os', 'arch', 'node_version', 'spina_version', 'tools'];
  if (Object.keys(a).length !== reqKeys.length || !reqKeys.every((k) => Object.hasOwn(a, k))) return false;
  if (a.os !== b.os || a.arch !== b.arch || a.node_version !== b.node_version || a.spina_version !== b.spina_version) return false;
  return mapsEqual(a.tools, b.tools);
}

function checkImportedEntryIntegrity(entry, expected) {
  const reasons = [];
  if (!isPlainObject(entry)) return ['receipt entry is not an object'];
  const keys = Object.keys(entry);
  if (!keys.every((k) => EVIDENCE_ENTRY_KEY_SET.has(k))) reasons.push('unexpected key(s) in evidence receipt entry');
  if (!EVIDENCE_ENTRY_REQ_KEYS.every((k) => Object.hasOwn(entry, k))) {
    return [...reasons, 'incomplete evidence receipt entry (missing required binding field)'];
  }
  if (typeof entry.digest_sha256 !== 'string' || !HEX64_RE.test(entry.digest_sha256)) {
    reasons.push('malformed digest_sha256');
  } else {
    const { digest_sha256, ...body } = entry;
    if (canonicalJsonDigest(body) !== digest_sha256) {
      reasons.push('tampered receipt entry (digest_sha256 mismatch)');
    }
  }
  if (entry.target_id !== expected.targetId) reasons.push(`target_id mismatch (${entry.target_id} !== ${expected.targetId})`);
  if (entry.platform !== expected.platform) reasons.push(`wrong platform (${entry.platform} !== ${expected.platform})`);
  if (entry.variant !== expected.variant) reasons.push(`variant mismatch (${entry.variant} !== ${expected.variant})`);
  if (entry.scope !== expected.scope) reasons.push(`scope mismatch (${entry.scope} !== ${expected.scope})`);
  if (entry.command_sha256 !== expected.commandSha) reasons.push('command_sha256 mismatch (target command changed)');
  if (!STATUS_SET.has(entry.status)) reasons.push(`invalid status "${entry.status}"`);
  if (entry.status === 'pass' && (entry.ok !== true || entry.executed !== true || entry.exit_code !== 0)) {
    reasons.push('self-attested or non-passing receipt fields (requires status="pass", ok=true, executed=true, exit_code=0)');
  }
  if (entry.status !== 'pass' && entry.ok === true) {
    reasons.push('self-attested receipt fields (non-pass status cannot set ok=true)');
  }
  return reasons;
}

/** Verify a single evidence receipt entry strictly against live candidate inputs. */
export function verifyEvidenceEntryBinding(entry, expected, { allowNonPass = false, skipArtifactHashes = false } = {}) {
  const reasons = checkImportedEntryIntegrity(entry, expected);
  if (reasons.some((r) => r.startsWith('incomplete evidence receipt entry') || r === 'receipt entry is not an object')) {
    return { ok: false, status: 'fail', reasons };
  }
  if (entry.status !== 'pass') {
    if (!allowNonPass) {
      reasons.push(`receipt status is "${entry.status}" (only "pass" satisfies gate)`);
      reasons.push('self-attested or non-passing receipt fields (requires status="pass", ok=true, executed=true, exit_code=0)');
    }
  }
  const needRanAt = entry.status === 'pass' || entry.executed === true;
  if (needRanAt ? !normalizeIsoTimestamp(entry.ran_at) : (entry.ran_at !== null && !normalizeIsoTimestamp(entry.ran_at))) {
    reasons.push('missing or invalid ran_at timestamp');
  }

  if (typeof entry.repo_sha !== 'string' || !HEX40_RE.test(entry.repo_sha) || entry.repo_sha !== expected.repoSha) {
    reasons.push(`stale or missing repo_sha (${entry.repo_sha ?? 'null'} !== ${expected.repoSha ?? 'null'})`);
  }
  if (typeof entry.tree_sha !== 'string' || !HEX40_RE.test(entry.tree_sha) || entry.tree_sha !== expected.treeSha) {
    reasons.push(`stale or missing tree_sha (${entry.tree_sha ?? 'null'} !== ${expected.treeSha ?? 'null'})`);
  }
  if (typeof entry.project_root !== 'string' || entry.project_root !== expected.projectRoot) {
    reasons.push(`project_root mismatch (${entry.project_root ?? 'null'} !== ${expected.projectRoot ?? 'null'})`);
  }
  if (entry.dirty !== false) reasons.push('receipt produced on dirty working tree');
  if (entry.contract_sha256 !== expected.contractSha) reasons.push('stale contract_sha256');
  if (entry.generated_sha256 !== expected.generatedSha) reasons.push('stale generated_sha256');
  if (entry.abi_digest_sha256 !== expected.abiDigest) reasons.push('stale or mismatched abi_digest_sha256');
  if (!targetEnvEqual(entry.target_env, expected.targetEnv)) reasons.push('target_env/tool version mismatch');
  if (!skipArtifactHashes && !mapsEqual(entry.artifact_hashes, expected.artifactHashes)) reasons.push('artifact_hashes mismatch (artifact bytes altered or missing)');

  return { ok: reasons.length === 0, status: reasons.length === 0 ? entry.status : (STATUS_SET.has(entry.status) && entry.status !== 'pass' ? entry.status : 'fail'), reasons };
}

function makeSignedEntry(body) {
  return { ...body, digest_sha256: canonicalJsonDigest(body) };
}

function emptyTargetEnv() {
  return { os: process.platform, arch: process.arch, node_version: process.version, spina_version: SPINA_VERSION, tools: {} };
}

function buildCapabilityLedger(cov, entryByTarget) {
  const capRows = [];
  let declaredCount = 0;
  let implementedCount = 0;
  let fixtureVerifiedCount = 0;
  let nativeVerifiedCount = 0;
  let unsupportedScopeCount = 0;
  let gapCount = 0;
  const globalGaps = [];

  for (const cap of cov.capabilities) {
    declaredCount++;
    if (cap.implemented) implementedCount++;
    const scopeRows = [];
    const capGaps = [];
    const supportedLevels = [];

    for (const sc of cap.scopes) {
      if (!sc.supported) {
        unsupportedScopeCount++;
        scopeRows.push({
          platform: sc.platform,
          variant: sc.variant,
          supported: false,
          reason: sc.reason,
          required_level: sc.required_level,
          status: 'unsupported',
          targets: [],
          evidence_refs: [],
          gaps: [],
        });
        continue;
      }

      const evidenceRefs = [];
      const scopeGaps = [];
      let allMappedPassed = sc.targets.length > 0;
      let allNativePassed = false;
      const nativeTargets = [];
      const fixtureTargets = [];

      for (const tid of sc.targets) {
        const entry = entryByTarget.get(tid) ?? null;
        if (!entry) {
          allMappedPassed = false;
          scopeGaps.push(`target "${tid}" has no execution result`);
          continue;
        }
        evidenceRefs.push({
          target_id: tid,
          scope: entry.scope,
          status: entry.status,
          executed: entry.executed,
          reason: entry.reason,
          digest_sha256: entry.digest_sha256,
        });
        if (entry.scope === 'native') nativeTargets.push(entry);
        else fixtureTargets.push(entry);
        if (entry.status !== 'pass' || entry.ok !== true || entry.executed !== true) {
          allMappedPassed = false;
          scopeGaps.push(`target "${tid}" (${entry.scope}) status=${entry.status}${entry.reason ? `: ${entry.reason}` : ''}`);
        }
      }

      const allFixturePassed = fixtureTargets.length > 0 && fixtureTargets.every((e) => e.status === 'pass' && e.ok === true && e.executed === true);
      allNativePassed = nativeTargets.length > 0 && nativeTargets.every((e) => e.status === 'pass' && e.ok === true && e.executed === true);
      if (sc.targets.length === 0 && cap.required) {
        scopeGaps.push('unmapped required capability scope');
      }
      if (!cap.implemented) {
        scopeGaps.push('capability declared as implemented=false');
      }

      let scopeStatus = cap.implemented ? 'implemented' : 'declared';
      if (cap.implemented && allMappedPassed) {
        if (allNativePassed) scopeStatus = 'native-verified';
        else if (allFixturePassed) scopeStatus = 'fixture-verified';
      } else if (cap.implemented && allFixturePassed) {
        // All mapped fixture targets passed even when a separate required native target did not pass.
        scopeStatus = 'fixture-verified';
      }

      if (cap.required && sc.required_level === 'native' && scopeStatus !== 'native-verified') {
        const msg = scopeStatus === 'fixture-verified'
          ? 'fixture-verified only; required native target did not pass'
          : `required native evidence level not met (status=${scopeStatus})`;
        if (!scopeGaps.some((g) => g.includes('native target'))) scopeGaps.push(msg);
      }

      supportedLevels.push(scopeStatus);
      if (cap.required && scopeGaps.length > 0) {
        capGaps.push(...scopeGaps.map((g) => `${sc.platform}:${sc.variant}: ${g}`));
      }
      scopeRows.push({
        platform: sc.platform,
        variant: sc.variant,
        supported: true,
        reason: sc.reason,
        required_level: sc.required_level,
        status: scopeStatus,
        targets: [...sc.targets],
        evidence_refs: evidenceRefs,
        gaps: scopeGaps,
      });
    }

    let capLevel = 'unsupported';
    if (supportedLevels.length > 0) {
      let minRank = Infinity;
      let minName = 'declared';
      for (const lvl of supportedLevels) {
        const r = EVIDENCE_LEVEL_RANK[lvl] ?? 0;
        if (r < minRank) { minRank = r; minName = lvl; }
      }
      capLevel = minName;
    }
    if (capLevel === 'fixture-verified') fixtureVerifiedCount++;
    else if (capLevel === 'native-verified') nativeVerifiedCount++;
    if (cap.required && capGaps.length > 0) {
      gapCount += capGaps.length;
      globalGaps.push(...capGaps.map((g) => `${cap.id}: ${g}`));
    }

    capRows.push({
      id: cap.id,
      surface: cap.surface,
      description: cap.description,
      required: cap.required,
      implemented: cap.implemented,
      evidence_level: cap.evidence_level,
      declared: true,
      verification_level: capLevel,
      scopes: scopeRows,
      gaps: capGaps,
    });
  }

  return {
    counts: {
      declared: declaredCount,
      implemented: implementedCount,
      fixture_verified: fixtureVerifiedCount,
      native_verified: nativeVerifiedCount,
      unsupported: unsupportedScopeCount,
      gaps: gapCount,
    },
    capabilities: capRows,
    unsupported_platforms: cov.unsupportedPlatforms,
    gaps: globalGaps,
  };
}

/**
 * Evaluate and optionally execute project-owned evidence targets against exact candidate inputs.
 */
export function runEvidence(repoRoot, config, {
  mode = 'dev',
  execute = false,
  receiptsPath = null,
  receiptOutPath = null,
  gs = null,
} = {}) {
  const cov = loadAndValidateCoverage(repoRoot, config);
  if (cov.mode === 'legacy') {
    return {
      invariant: 'INV_EVIDENCE_COVERAGE',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no contracts/coverage.json present (legacy opt-out)',
      mode: 'legacy',
      strict_coverage: false,
      entries: [],
      coverage: {
        mode: 'legacy',
        strict_coverage: false,
        counts: { declared: 0, implemented: 0, fixture_verified: 0, native_verified: 0, unsupported: 0, gaps: 0 },
        capabilities: [],
        unsupported_platforms: [],
        gaps: [],
      },
      unprovisioned_checks: [],
      warnings: [],
      errors: [],
    };
  }

  const errors = [...cov.errors];
  const warnings = [];
  const unprovisionedChecks = [];
  const isStrict = cov.mode === 'strict';
  const snap = gs ?? getGitSnapshot(repoRoot);

  // Even if schema validation failed, return fail-closed immediately.
  if (!cov.ok) {
    return {
      invariant: 'INV_EVIDENCE_COVERAGE',
      ok: false,
      verdict: 'FAIL',
      mode: cov.mode,
      strict_coverage: false,
      entries: [],
      coverage: {
        mode: cov.mode,
        strict_coverage: false,
        counts: { declared: cov.capabilities.length, implemented: cov.capabilities.filter((c) => c.implemented).length, fixture_verified: 0, native_verified: 0, unsupported: cov.unsupportedPlatforms.length, gaps: errors.length },
        capabilities: [],
        unsupported_platforms: cov.unsupportedPlatforms,
        gaps: errors,
      },
      unprovisioned_checks: [],
      warnings,
      errors,
    };
  }

  // Load `--evidence-receipts` strictly before any execution (fail closed on corrupt/tampered/symlinked file).
  let importedEntries = [];
  let hasImportedFile = false;
  if (receiptsPath) {
    hasImportedFile = true;
    const imp = loadEvidenceReceiptsFile(receiptsPath);
    if (!imp.ok) {
      errors.push(`INV_EVIDENCE_COVERAGE: ${imp.error}`);
      return {
        invariant: 'INV_EVIDENCE_COVERAGE',
        ok: false,
        verdict: 'FAIL',
        mode: cov.mode,
        strict_coverage: false,
        entries: [],
        coverage: {
          mode: cov.mode,
          strict_coverage: false,
          counts: { declared: cov.capabilities.length, implemented: cov.capabilities.filter((c) => c.implemented).length, fixture_verified: 0, native_verified: 0, unsupported: cov.unsupportedPlatforms.length, gaps: 1 },
          capabilities: [],
          unsupported_platforms: cov.unsupportedPlatforms,
          gaps: [imp.error],
        },
        unprovisioned_checks: [],
        warnings,
        errors,
      };
    }
    importedEntries = imp.entries;
  }

  let contractSha = null;
  try { contractSha = hashContractsDir(repoRoot, config).contractSha256; } catch (err) {
    errors.push(`INV_EVIDENCE_COVERAGE: failed hashing contracts/: ${err.message}`);
  }
  const genRes = computeGeneratedSha(repoRoot, config);
  if (!genRes.ok) {
    errors.push(`INV_EVIDENCE_COVERAGE: ${genRes.error}`);
  }

  // Build map of targets that require ABI (from either target config or referencing capability).
  const targetRequiresAbi = new Set();
  const targetIsRequired = new Set();
  for (const cap of cov.capabilities) {
    for (const sc of cap.scopes) {
      if (!sc.supported) continue;
      for (const tid of sc.targets) {
        if (cap.require_abi) targetRequiresAbi.add(tid);
        if (cap.required) targetIsRequired.add(tid);
      }
    }
  }
  for (const [tid, tCfg] of Object.entries(config.evidence_targets ?? {})) {
    if (tCfg.require_abi) targetRequiresAbi.add(tid);
  }

  const orderedTargets = [...cov.referencedTargets].sort(cmpCodeUnit);
  const entryByTarget = new Map();
  const entries = [];
  let anyPostDirty = false;
  let headMoved = false;
  let anyAbiHardFail = false;
  let anyReceiptRejected = false;
  const shellPath = process.platform === 'win32'
    ? (process.env.ComSpec || process.env.COMSPEC || 'cmd.exe')
    : '/bin/sh';

  const excludedArtifactPaths = [receiptsPath, receiptOutPath];

  for (const tid of orderedTargets) {
    const tCfg = config.evidence_targets[tid];
    const reqAbi = targetRequiresAbi.has(tid);
    const isReq = targetIsRequired.has(tid);
    const cmdSha = sha256String(tCfg.command);
    const recordEntry = (status, reason, { abiDigest = null, targetEnv = emptyTargetEnv(), artifactHashes = {}, hardFail = false } = {}) => {
      const e = makeSignedEntry({
        target_id: tid,
        platform: tCfg.platform,
        variant: tCfg.variant,
        scope: tCfg.scope,
        status,
        ok: false,
        executed: false,
        exit_code: null,
        reason,
        project_root: snap.projectRoot,
        repo_sha: snap.repoSha,
        tree_sha: snap.treeSha,
        dirty: Boolean(snap.dirty),
        contract_sha256: contractSha,
        generated_sha256: genRes.sha,
        abi_digest_sha256: abiDigest,
        command_sha256: cmdSha,
        target_env: targetEnv,
        artifact_hashes: artifactHashes,
        ran_at: null,
      });
      entries.push(e);
      entryByTarget.set(tid, e);
      if (hardFail || (isStrict && isReq && status !== 'skipped')) {
        errors.push(`INV_EVIDENCE_COVERAGE [${tid}]: ${reason}`);
      } else if (status === 'skipped' && mode === 'release' && isStrict && isReq) {
        errors.push(`INV_EVIDENCE_COVERAGE [${tid}]: ${reason}`);
      } else {
        warnings.push(`INV_EVIDENCE_COVERAGE [${tid}]: ${reason}`);
      }
      return e;
    };

    const abiState = inspectEvidenceAbi(repoRoot, config, tCfg.platform, { required: reqAbi });
    if (!abiState.ok) {
      if (abiState.status === 'fail') anyAbiHardFail = true;
      recordEntry(abiState.status, abiState.error, { hardFail: abiState.status === 'fail' });
      continue;
    }

    const probeRes = probeToolVersions(tCfg.tool_probes);
    const targetEnv = probeRes.ok
      ? {
          os: process.platform,
          arch: process.arch,
          node_version: process.version,
          spina_version: SPINA_VERSION,
          tools: probeRes.tools,
        }
      : null;

    const artRes = hashDeclaredArtifacts(repoRoot, tCfg.artifacts, excludedArtifactPaths, config);
    if (!artRes.ok) {
      if (hasImportedFile) {
        const badReasons = [];
        const missingExpected = {
          targetId: tid,
          platform: tCfg.platform,
          variant: tCfg.variant,
          scope: tCfg.scope,
          commandSha: cmdSha,
          repoSha: snap.repoSha,
          treeSha: snap.treeSha,
          projectRoot: snap.projectRoot,
          contractSha,
          generatedSha: genRes.sha,
          abiDigest: abiState.digest,
          targetEnv: targetEnv ?? emptyTargetEnv(),
          artifactHashes: {},
        };
        for (const cand of importedEntries.filter((c) => isPlainObject(c) && c.target_id === tid)) {
          if (snap.dirty) badReasons.push('working tree is dirty; refusing reusable receipt');
          else if (!snap.repoSha || !snap.treeSha || !snap.projectRoot || !contractSha || !genRes.sha) {
            badReasons.push('candidate git/contract/generated binding unavailable');
          }
          const ver = verifyEvidenceEntryBinding(cand, missingExpected, { allowNonPass: true, skipArtifactHashes: true });
          if (!ver.ok) badReasons.push(...ver.reasons);
          if (cand.status === 'pass') badReasons.push('receipt claims pass while declared artifact is missing or unreadable');
        }
        if (badReasons.length > 0) {
          anyReceiptRejected = true;
          recordEntry('fail', `receipt rejected: ${[...new Set(badReasons)].join('; ')}`, { abiDigest: abiState.digest, targetEnv: targetEnv ?? emptyTargetEnv(), hardFail: true });
          continue;
        }
      }
      recordEntry(artRes.status, artRes.error, { abiDigest: abiState.digest, targetEnv: targetEnv ?? emptyTargetEnv(), hardFail: artRes.status === 'fail' });
      continue;
    }

    if (!probeRes.ok) {
      recordEntry(probeRes.status, probeRes.error, { abiDigest: abiState.digest, artifactHashes: artRes.hashes });
      continue;
    }

    const expected = {
      targetId: tid,
      platform: tCfg.platform,
      variant: tCfg.variant,
      scope: tCfg.scope,
      commandSha: cmdSha,
      repoSha: snap.repoSha,
      treeSha: snap.treeSha,
      projectRoot: snap.projectRoot,
      contractSha,
      generatedSha: genRes.sha,
      abiDigest: abiState.digest,
      targetEnv,
      artifactHashes: artRes.hashes,
    };

    // 1. Check imported receipt candidates if supplied (only reuse when exact candidate inputs match and tree is clean).
    let matched = null;
    let rejectionReasons = [];
    if (hasImportedFile) {
      const candidates = importedEntries.filter((c) => isPlainObject(c) && c.target_id === tid);
      const allowNonPass = !isReq || !isStrict;
      if (snap.dirty) {
        rejectionReasons.push('working tree is dirty; refusing reusable receipt');
      } else if (!snap.repoSha || !snap.treeSha || !snap.projectRoot || !contractSha || !genRes.sha) {
        rejectionReasons.push('candidate git/contract/generated binding unavailable');
      } else if (candidates.length === 0) {
        rejectionReasons.push(`absent receipt for target "${tid}"`);
      } else {
        for (const cand of candidates) {
          const ver = verifyEvidenceEntryBinding(cand, expected, { allowNonPass });
          if (ver.ok) { matched = cand; break; }
          rejectionReasons.push(...ver.reasons);
        }
      }
      if (matched) {
        entries.push(matched);
        entryByTarget.set(tid, matched);
        if (matched.status !== 'pass') {
          warnings.push(`INV_EVIDENCE_COVERAGE [${tid}]: status=${matched.status}${matched.reason ? ` (${matched.reason})` : ''}`);
        }
        continue;
      }
      // Verify-only mode (no execute requested): fail closed on stale/wrong-platform/tampered/missing receipt.
      if (!execute) {
        anyReceiptRejected = true;
        const reasonText = [...new Set(rejectionReasons)].join('; ');
        recordEntry('fail', `receipt rejected: ${reasonText}`, { abiDigest: abiState.digest, targetEnv, artifactHashes: artRes.hashes, hardFail: true });
        continue;
      }
    }

    // 2. Host OS restriction check before executing.
    if (Array.isArray(tCfg.os) && tCfg.os.length > 0 && !tCfg.os.includes(process.platform)) {
      recordEntry('unavailable', `host OS "${process.platform}" not in target os=[${tCfg.os.join(', ')}]`, { abiDigest: abiState.digest, targetEnv, artifactHashes: artRes.hashes });
      continue;
    }

    // 3. Not executed (dev mode or read-only `spina check`).
    if (!execute) {
      const reason = `target "${tid}" not executed (run "spina gate run --mode release" or pass --run-evidence / --evidence-receipts)`;
      recordEntry('skipped', reason, { abiDigest: abiState.digest, targetEnv, artifactHashes: artRes.hashes });
      if (!(mode === 'release' && isStrict && isReq) && isStrict && isReq) {
        unprovisionedChecks.push({
          axis: 'evidence_target',
          row: tid,
          col: `${tCfg.platform}:${tCfg.variant}`,
          missing_toolchain: `evidence-receipt (${tCfg.scope})`,
        });
      }
      continue;
    }

    // 4. Execute explicitly configured project-owned command.
    // Trust boundary: runs repo-configured shell commands (`shell: shellPath`); execute only on trusted repositories.
    const execRes = spawnSync(tCfg.command, {
      shell: shellPath,
      cwd: repoRoot,
      env: cleanGitEnv(),
      timeout: (tCfg.timeout_sec ?? 300) * 1000,
      stdio: ['ignore', 'pipe', 'pipe'],
      encoding: 'utf8',
    });

    const ranAt = new Date().toISOString();
    let status = 'pass';
    let exitCode = null;
    let reason = null;
    let executed = true;

    if (execRes.error) {
      if (execRes.error.code === 'ETIMEDOUT') {
        status = 'inconclusive';
        reason = `target timed out after ${tCfg.timeout_sec ?? 300}s`;
      } else if (execRes.error.code === 'ENOENT') {
        status = 'unavailable';
        executed = false;
        reason = `executable unavailable: ${execRes.error.message}`;
      } else {
        status = 'fail';
        reason = execRes.error.message;
      }
    } else if (execRes.signal) {
      status = 'inconclusive';
      reason = `target terminated by signal ${execRes.signal}`;
    } else {
      exitCode = Number.isInteger(execRes.status) ? execRes.status : 1;
      if (tCfg.result_mode === 'json') {
        const rawOut = (execRes.stdout || '').trim();
        let parsed = null;
        try { parsed = JSON.parse(rawOut); } catch {}
        if (!isPlainObject(parsed) || !STATUS_SET.has(parsed.status)) {
          status = 'inconclusive';
          reason = `result_mode="json" expected JSON object with status in [${EVIDENCE_TARGET_STATUSES.join('|')}]`;
        } else {
          status = parsed.status;
          if (typeof parsed.reason === 'string' && parsed.reason.trim()) reason = parsed.reason.trim().slice(0, 240);
          if (status === 'pass' && exitCode !== 0) {
            status = 'fail';
            reason = reason ?? `JSON reported pass but process exited ${exitCode}`;
          }
        }
      } else if (exitCode !== 0) {
        status = 'fail';
        const snippet = ((execRes.stderr || '') || (execRes.stdout || '')).toString().trim().slice(0, 200);
        reason = snippet ? `exit ${exitCode}: ${snippet}` : `exit ${exitCode}`;
      }
    }

    // Post-execution candidate integrity check (no HEAD move, no dirtying tree in release, no artifact mutation).
    const postSnap = getGitSnapshot(repoRoot);
    const moved = postSnap.inGit !== snap.inGit || postSnap.repoSha !== snap.repoSha || postSnap.treeSha !== snap.treeSha || postSnap.projectRoot !== snap.projectRoot;
    const becameDirty = !snap.dirty && postSnap.dirty;
    if (postSnap.dirty) anyPostDirty = true;
    const postArt = hashDeclaredArtifacts(repoRoot, tCfg.artifacts, excludedArtifactPaths, config);
    const artChanged = !postArt.ok || !mapsEqual(postArt.hashes, artRes.hashes);

    if (moved) {
      headMoved = true;
      status = 'fail';
      reason = `target changed git HEAD/tree (${snap.repoSha?.slice(0, 12) ?? 'none'} -> ${postSnap.repoSha?.slice(0, 12) ?? 'none'})`;
    } else if (mode === 'release' && becameDirty) {
      status = 'fail';
      reason = 'target dirtied working tree in release mode (fail closed)';
    } else if (artChanged) {
      status = 'fail';
      reason = postArt.ok ? 'target mutated declared artifact bytes during run (fail closed)' : postArt.error;
    }

    const entryOk = status === 'pass' && executed && exitCode === 0 && !moved && !(mode === 'release' && becameDirty) && !artChanged;
    const entry = makeSignedEntry({
      target_id: tid,
      platform: tCfg.platform,
      variant: tCfg.variant,
      scope: tCfg.scope,
      status: entryOk ? 'pass' : (status === 'pass' ? 'fail' : status),
      ok: entryOk,
      executed,
      exit_code: exitCode,
      reason,
      project_root: snap.projectRoot,
      repo_sha: snap.repoSha,
      tree_sha: snap.treeSha,
      dirty: Boolean(snap.dirty || postSnap.dirty),
      contract_sha256: contractSha,
      generated_sha256: genRes.sha,
      abi_digest_sha256: abiState.digest,
      command_sha256: cmdSha,
      target_env: targetEnv,
      artifact_hashes: artRes.hashes,
      ran_at: ranAt,
    });
    entries.push(entry);
    entryByTarget.set(tid, entry);
    if (!entryOk) {
      const msg = `INV_EVIDENCE_COVERAGE [${tid}]: status=${entry.status}${reason ? ` (${reason})` : ''}`;
      if (isStrict && isReq) errors.push(msg);
      else warnings.push(msg);
    }
    if (moved) break;
  }

  const ledger = buildCapabilityLedger(cov, entryByTarget);
  const allRequiredPassed = ledger.gaps.length === 0;
  const hardFailure = anyAbiHardFail || anyReceiptRejected || headMoved || !genRes.ok || !contractSha || (mode === 'release' && anyPostDirty);
  const hasStrictGap = isStrict && !allRequiredPassed;

  let ok = true;
  let verdict = 'PASS';
  if (hardFailure || (hasStrictGap && (mode === 'release' || execute || hasImportedFile))) {
    ok = false;
    verdict = 'FAIL';
    if (hasStrictGap && errors.length === 0) errors.push(...ledger.gaps.map((g) => `INV_EVIDENCE_COVERAGE: ${g}`));
  } else if (hasStrictGap) {
    ok = true;
    verdict = 'UNPROVISIONED';
  } else if (!isStrict && ledger.gaps.length > 0) {
    warnings.push(`INV_EVIDENCE_COVERAGE [ratchet]: ${ledger.gaps.length} gap(s) remain; strict_coverage=false`);
    verdict = 'PASS';
  }

  const strictCoverage = Boolean(
    isStrict
    && ok
    && !hardFailure
    && allRequiredPassed
    && ledger.counts.declared > 0
    && errors.length === 0,
  );

  let result = {
    invariant: 'INV_EVIDENCE_COVERAGE',
    ok,
    verdict,
    mode: cov.mode,
    strict_coverage: strictCoverage,
    dirty_after: anyPostDirty,
    head_moved: headMoved,
    entries,
    coverage: {
      mode: cov.mode,
      strict_coverage: strictCoverage,
      counts: ledger.counts,
      capabilities: ledger.capabilities,
      unsupported_platforms: ledger.unsupported_platforms,
      gaps: ledger.gaps,
    },
    unprovisioned_checks: unprovisionedChecks,
    warnings,
    errors,
  };
  if (execute) {
    result = revalidateEvidenceBindings(repoRoot, config, result, {
      mode,
      gs: snap,
      cov,
      excludedPaths: excludedArtifactPaths,
    });
  }
  return result;
}

/**
 * Revalidate all previously passing evidence artifact/ABI/git bindings after later targets
 * or renderer commands run, so no subsequent step can invalidate verified shipped bytes.
 */
export function revalidateEvidenceBindings(repoRoot, config, evidenceRes, {
  mode = 'dev',
  gs = null,
  cov = null,
  excludedPaths = [],
} = {}) {
  if (!evidenceRes || evidenceRes.mode === 'legacy' || !Array.isArray(evidenceRes.entries)) {
    return evidenceRes;
  }
  const activeCov = cov ?? loadAndValidateCoverage(repoRoot, config);
  if (!activeCov.ok || activeCov.mode === 'legacy') return evidenceRes;

  const postSnap = gs ? getGitSnapshot(repoRoot) : null;
  const moved = Boolean(
    gs && postSnap && (
      postSnap.inGit !== gs.inGit
      || postSnap.repoSha !== gs.repoSha
      || postSnap.treeSha !== gs.treeSha
      || postSnap.projectRoot !== gs.projectRoot
    ),
  );
  const becameDirty = Boolean(gs && postSnap && !gs.dirty && postSnap.dirty);
  const targetRequiresAbi = new Set();
  for (const cap of activeCov.capabilities) {
    for (const sc of cap.scopes) {
      if (!sc.supported) continue;
      for (const tid of sc.targets) if (cap.require_abi) targetRequiresAbi.add(tid);
    }
  }
  for (const [tid, tCfg] of Object.entries(config.evidence_targets ?? {})) {
    if (tCfg.require_abi) targetRequiresAbi.add(tid);
  }

  let changed = false;
  const newErrors = [...(evidenceRes.errors ?? [])];
  const nextEntries = [];
  const nextByTarget = new Map();

  for (const entry of evidenceRes.entries) {
    if (entry.status !== 'pass') {
      nextEntries.push(entry);
      nextByTarget.set(entry.target_id, entry);
      continue;
    }
    const reasons = [];
    if (moved) {
      reasons.push(`git HEAD/tree changed after target "${entry.target_id}" passed`);
    } else if (mode === 'release' && becameDirty) {
      reasons.push(`working tree became dirty after target "${entry.target_id}" passed`);
    }
    const artKeys = Object.keys(entry.artifact_hashes ?? {});
    if (artKeys.length > 0) {
      const postArt = hashDeclaredArtifacts(repoRoot, artKeys, excludedPaths, config);
      if (!postArt.ok || !mapsEqual(postArt.hashes, entry.artifact_hashes)) {
        reasons.push(postArt.ok
          ? `declared artifact bytes mutated after target "${entry.target_id}" passed`
          : `declared artifact unavailable after target "${entry.target_id}" passed: ${postArt.error}`);
      }
    }
    const postAbi = inspectEvidenceAbi(repoRoot, config, entry.platform, { required: targetRequiresAbi.has(entry.target_id) });
    if (!postAbi.ok || postAbi.digest !== entry.abi_digest_sha256) {
      reasons.push(postAbi.ok
        ? `ABI manifest digest changed after target "${entry.target_id}" passed`
        : `ABI cache invalidated after target "${entry.target_id}" passed: ${postAbi.error}`);
    }
    if (reasons.length === 0) {
      nextEntries.push(entry);
      nextByTarget.set(entry.target_id, entry);
      continue;
    }
    changed = true;
    const reasonText = reasons.join('; ');
    const { digest_sha256: _oldD, ...entryBody } = entry;
    const failed = makeSignedEntry({
      ...entryBody,
      status: 'fail',
      ok: false,
      dirty: Boolean(entry.dirty || postSnap?.dirty),
      reason: reasonText,
    });
    nextEntries.push(failed);
    nextByTarget.set(entry.target_id, failed);
    newErrors.push(`INV_EVIDENCE_COVERAGE [${entry.target_id}]: ${reasonText}`);
  }

  if (!changed) return evidenceRes;
  const ledger = buildCapabilityLedger(activeCov, nextByTarget);
  return {
    ...evidenceRes,
    ok: false,
    verdict: 'FAIL',
    strict_coverage: false,
    dirty_after: Boolean(evidenceRes.dirty_after || postSnap?.dirty),
    head_moved: Boolean(evidenceRes.head_moved || moved),
    entries: nextEntries,
    coverage: {
      mode: activeCov.mode,
      strict_coverage: false,
      counts: ledger.counts,
      capabilities: ledger.capabilities,
      unsupported_platforms: ledger.unsupported_platforms,
      gaps: ledger.gaps,
    },
    errors: newErrors,
  };
}

/** Read-only `spina evidence status` & `spina status` helper. */
export function getEvidenceStatus(repoRoot, { receiptsPath = null, configPath = null } = {}) {
  const cfgRes = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
  const res = runEvidence(repoRoot, cfgRes.config, {
    mode: 'dev',
    execute: false,
    receiptsPath,
  });
  return {
    ok: res.ok,
    verdict: res.verdict,
    mode: res.mode,
    strict_coverage: res.strict_coverage,
    counts: res.coverage.counts,
    capabilities: res.coverage.capabilities,
    unsupported_platforms: res.coverage.unsupported_platforms,
    gaps: res.coverage.gaps,
    evidence_targets: res.entries,
    warnings: res.warnings,
    errors: res.errors,
  };
}
