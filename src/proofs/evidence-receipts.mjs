/**
 * Exact artifact hashing, ABI binding inspection, tool probing, and signed receipt verification.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { SPINA_VERSION, contractsDirRel, lockFileRel } from '../kernel/constants.mjs';
import { loadAndVerifyAbiIndex, resolveAbiIndexRel, verifyAbi } from '../invariants/abi.mjs';
import { assertNoSymlinkEscape, sha256File, sha256String } from '../kernel/hash.mjs';
import { GATE_RECEIPT_VERDICT_NAMES, canonicalJsonDigest, cleanGitEnv } from '../kernel/lifecycle.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe } from '../kernel/utils.mjs';
import {
  EVIDENCE_ENTRY_KEY_SET,
  EVIDENCE_ENTRY_REQ_KEYS,
  HEX40_RE,
  HEX64_RE,
  RECEIPT_ENVELOPE_ALLOWED_KEYS,
  RECEIPT_ENVELOPE_REQ_KEYS,
  STATUS_SET,
  isInsideContracts,
  normalizeIsoTimestamp,
} from './evidence-schema.mjs';

export function computeGeneratedSha(repoRoot, config = null) {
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

export function hashDeclaredArtifacts(repoRoot, artifacts, excludedPaths = [], config = null) {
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

export function probeToolVersions(toolProbes) {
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

export function mapsEqual(a, b) {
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

export function makeSignedEntry(body) {
  return { ...body, digest_sha256: canonicalJsonDigest(body) };
}

export function emptyTargetEnv() {
  return { os: process.platform, arch: process.arch, node_version: process.version, spina_version: SPINA_VERSION, tools: {} };
}

