/**
 * Content-Addressed Per-Capability Proof Shards, External Provenance Receipts &
 * Hermetic Gate Invariant (W3 / Pillar 1 & Pillar 6).
 *
 * Pure Rattle-mirrored decision functions (1:1 with `verification/targets/spina_journal/`):
 *   - proofShardVerdict      (tag 5)
 *   - hermeticGateVerdict    (tag 6)
 *
 * Storage layout:
 *   <contracts>/proofs/<surface>/<CAP-ID>.json   (committed semantic shards, <4 KB, zero timestamps)
 *   .spina/cache/receipts.jsonl                  (gitignored ephemeral provenance keyed by semantic_signature_sha256)
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ALL_PLATFORMS,
  BANNED_PROOF_KEYS,
  PROOF_FILE_MAX_BYTES,
  PROOF_SHARD_MAX_BYTES,
  PROOF_SHARD_OBLIGATIONS,
  PROOF_SHARD_RESULTS,
  PROOF_SHARD_STATUSES,
  RECEIPT_STATUSES,
  contractsDirRel,
} from '../kernel/constants.mjs';
import { gitCatFileBatch, resolveCommit } from '../kernel/git.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit, inventoryRepo } from '../kernel/hash.mjs';
import { langForPath, stripComments } from '../kernel/lexer.mjs';
import { canonicalJsonDigest, cleanGitEnv } from '../kernel/lifecycle.mjs';
import { isPlainObject, writeFileAtomicExcl } from '../kernel/utils.mjs';

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const HEX40_RE = /^[0-9a-f]{40}$/;
const SURFACE_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const CAP_ID_RE = /^[A-Z][A-Z0-9_-]{1,63}$/;
const ISO_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

const BANNED_PROOF_KEYS_SET = new Set(BANNED_PROOF_KEYS.map((k) => k.toLowerCase()));
const SHARD_STATUS_SET = new Set(PROOF_SHARD_STATUSES);
const SHARD_RESULT_SET = new Set(PROOF_SHARD_RESULTS);
const SHARD_OBLIGATION_SET = new Set(PROOF_SHARD_OBLIGATIONS);
const RECEIPT_STATUS_SET = new Set(RECEIPT_STATUSES);
const SHARD_ALLOWED_KEYS = new Set([
  'schema_version',
  'capability_id',
  'surface',
  'obligation',
  'status',
  'result',
  'semantic_signature_sha256',
  'evidence_signature',
  'anchors',
  'test_sha256',
  'contract_sha256',
  'evidence_sha256',
  'reason',
]);
const RECEIPT_ALLOWED_KEYS = new Set([
  'schema_version',
  'semantic_signature_sha256',
  'capability_id',
  'surface',
  'runner_head_sha',
  'stdout_sha256',
  'exit_code',
  'wall_time_ms',
  'ran_at',
  'status',
  'evidence_refs',
]);

const BASELINE_FLAG_NAMES = new Set([
  '--baseline',
  '--config',
  '--policy',
  '--evidence-receipts',
  '--receipts',
  '--faber-evidence',
  '--from-drift-queue',
  '--from-variances-md',
  '--from-mochie-ledger',
  '--from-capability-ledger',
]);
const EPHEMERAL_RECEIPT_FLAGS = new Set(['--receipts', '--evidence-receipts']);
const OUTPUT_FLAG_NAMES = new Set(['--out', '--output', '--receipt', '-o']);
const YAML_BASELINE_SCALAR_KEYS = new Set(['baseline', 'config', 'policy']);
const YAML_BASELINE_LIST_KEYS = new Set(['baselines', 'inputs', 'files', 'artifacts']);
const YAML_SKIP_KEYS = new Set(['watch_paths', 'required_bins', 'repo', 'runner', 'timeout_sec', 'spec_version', 'tier', 'fallback', 'nightly', 'fast', 'sync_repo', 'local_only', 'requires_git', 'replay_target']);
const REPO_PREFIX_RE = /^(?:\.legion|contracts|generated|\.spina|scripts|verification)\//;
const BASELINE_NAME_RE = /(?:^|\/)(?:[^/]*-baseline[^/]*|[^/]*\.baseline\.[^/]+|abi-verified\.json|[^/]*\.policy\.json)$/i;

// ---------------------------------------------------------------------------
// Pure Rattle-Mirrored Decision Functions (verification/targets/spina_journal)
// ---------------------------------------------------------------------------

/**
 * Rattle tag 5: proof shard invariant verdict.
 * 0=PASS, 1=ERR_SHARD_SIZE_EXCEEDED, 2=ERR_BANNED_EPHEMERAL_KEY,
 * 3=ERR_SHARD_SCHEMA, 4=ERR_SHARD_STATUS.
 */
export function proofShardVerdict(byteSize, maxBytes, hasBannedKey, schemaValid, statusValid) {
  if (maxBytes === 0 || byteSize > maxBytes) return 1;
  if (hasBannedKey > 0) return 2;
  if (schemaValid !== 1) return 3;
  if (statusValid !== 1) return 4;
  return 0;
}

/**
 * Rattle tag 6: INV_HERMETIC_GATE verdict.
 * 0=PASS, 1=ERR_SYMLINK_ESCAPE, 2=ERR_GITIGNORED_BASELINE,
 * 3=ERR_UNTRACKED_BASELINE, 4=ERR_MISSING_BASELINE.
 */
export function hermeticGateVerdict(isTracked, isGitignored, existsOnDisk, isEphemeralCacheExempt, isSymlinkEscape) {
  if (isSymlinkEscape > 0) return 1;
  if (isEphemeralCacheExempt === 1) return 0;
  if (isGitignored > 0) return 2;
  if (isTracked !== 1) return 3;
  if (existsOnDisk !== 1) return 4;
  return 0;
}

// ---------------------------------------------------------------------------
// Canonical Path & Serialization Helpers
// ---------------------------------------------------------------------------

function normPosix(rel) {
  return String(rel ?? '').replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
}

export function proofsDirRel(config) {
  return normPosix(config?.proofs?.dir ?? `${contractsDirRel(config)}/proofs`);
}

export function receiptsFileRel(config) {
  return normPosix(config?.proofs?.receipts_file ?? `${config?.journal?.cache_dir ?? '.spina/cache'}/receipts.jsonl`);
}

function sortObjectKeys(val) {
  if (Array.isArray(val)) return val.map(sortObjectKeys);
  if (!isPlainObject(val)) return val;
  const out = {};
  for (const k of Object.keys(val).sort(cmpCodeUnit)) {
    if (val[k] !== undefined) out[k] = sortObjectKeys(val[k]);
  }
  return out;
}

export function serializeProofShard(shard) {
  return JSON.stringify(sortObjectKeys(shard), null, 2) + '\n';
}

/** Recursively find any banned ephemeral/timestamp keys inside a proof shard JSON value. */
export function findBannedProofKeys(val, prefix = '') {
  const hits = [];
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i++) {
      hits.push(...findBannedProofKeys(val[i], `${prefix}[${i}]`));
    }
    return hits;
  }
  if (!isPlainObject(val)) return hits;
  for (const [k, v] of Object.entries(val)) {
    const keyPath = prefix ? `${prefix}.${k}` : k;
    if (BANNED_PROOF_KEYS_SET.has(k.toLowerCase())) {
      hits.push(keyPath);
    }
    hits.push(...findBannedProofKeys(v, keyPath));
  }
  return hits.sort(cmpCodeUnit);
}

// ---------------------------------------------------------------------------
// Semantic Signature Computation (Formatting/Comment-Invariant Hashing)
// ---------------------------------------------------------------------------

/**
 * Strip comments using the shared multi-language lexer and collapse whitespace
 * runs strictly outside quoted literals so formatting refactors yield an
 * identical semantic digest.
 */
const KNOWN_PROOF_SURFACES = new Set([...ALL_PLATFORMS, 'harmonyos', 'ohos', 'win32', 'winui', 'gtk4', 'browser-mv3', 'cli', 'backend', 'core']);
const TIGHT_PUNCT = new Set(['(', ')', '{', '}', '[', ']', ',', ';', '=', ':', '?', '*', '<', '>', '&', '|']);
const ASI_KEYWORDS = new Set(['return', 'throw', 'break', 'continue', 'yield']);
const REGEX_PREV_KEYWORDS = new Set(['return', 'throw', 'case', 'typeof', 'void', 'delete', 'in', 'of', 'new', 'await', 'yield', 'else', 'do']);
const REGEX_PREV_SIG = new Set(['', '(', '[', '{', ',', ';', ':', '=', '!', '&', '|', '?', '~', '^', '+', '-', '*', '%', '<', '>']);

function isCapabilityShardRel(dirRel, rel, { strictAnySurface = false } = {}) {
  const inside = rel.startsWith(`${dirRel}/`) ? rel.slice(dirRel.length + 1) : '';
  const parts = inside.split('/');
  if (parts.length !== 2) return false;
  if (strictAnySurface) {
    return SURFACE_RE.test(parts[0]) && /^[A-Z][A-Z0-9_-]{1,63}\.json$/.test(parts[1]);
  }
  if (!KNOWN_PROOF_SURFACES.has(parts[0])) return false;
  return /^[A-Z][A-Z0-9_-]{1,63}\.json$/.test(parts[1]);
}

function clampCeil(val, hardMax) {
  if (typeof val !== 'number' || !Number.isInteger(val) || val < 0) return hardMax;
  if (val === 0) return 0;
  return Math.min(val, hardMax);
}

function isSafeTightOp(prev, next) {
  if (TIGHT_PUNCT.has(prev) || TIGHT_PUNCT.has(next)) return true;
  if (prev === '/' && next !== '/' && next !== '*') return true;
  if (next === '/' && prev !== '/' && prev !== '*') return true;
  if (prev === '+' && next !== '+') return true;
  if (next === '+' && prev !== '+') return true;
  if (prev === '-' && next !== '-' && next !== '>') return true;
  if (next === '-' && prev !== '-' && prev !== '<') return true;
  return false;
}

export function normalizeCodeForSemanticHash(source, filePath = 'file.js') {
  const lang = langForPath(String(filePath ?? 'file.js'));
  const stripped = stripComments(String(source ?? ''), { lang });
  const asiLang = lang === 'js' || lang === 'go';
  let out = '';
  let pendingSpace = false;
  let pendingNewline = false;
  let lastChar = '';
  let lastWord = '';
  let i = 0;
  const n = stripped.length;
  const flushSep = (nextChar) => {
    if (out.length === 0) { pendingSpace = false; pendingNewline = false; return; }
    if (asiLang && pendingNewline && ASI_KEYWORDS.has(lastWord) && nextChar !== ';' && nextChar !== '}') {
      out += '\n';
    } else if ((pendingSpace || pendingNewline) && !isSafeTightOp(lastChar, nextChar)) {
      out += ' ';
    }
    pendingSpace = false;
    pendingNewline = false;
  };
  while (i < n) {
    const ch = stripped[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      flushSep(ch);
      const quote = ch;
      out += stripped[i++];
      while (i < n) {
        const c = stripped[i++];
        out += c;
        if (c === '\\' && i < n) {
          out += stripped[i++];
        } else if (c === quote) {
          break;
        }
      }
      lastChar = quote;
      lastWord = '';
      continue;
    }
    // Preserve JS/TS regex literals byte-for-byte (never collapse whitespace inside `/^diff --git/`).
    if (lang === 'js' && ch === '/' && stripped[i + 1] !== '/' && stripped[i + 1] !== '*'
      && (REGEX_PREV_KEYWORDS.has(lastWord) || (lastWord === '' && REGEX_PREV_SIG.has(lastChar)))) {
      flushSep(ch);
      out += stripped[i++];
      let inClass = false;
      while (i < n) {
        const c = stripped[i++];
        out += c;
        if (c === '\\' && i < n) {
          out += stripped[i++];
        } else if (c === '[') {
          inClass = true;
        } else if (c === ']') {
          inClass = false;
        } else if (c === '/' && !inClass) {
          while (i < n && /[a-z]/i.test(stripped[i])) out += stripped[i++];
          break;
        } else if (c === '\n') {
          break;
        }
      }
      lastChar = '/';
      lastWord = '';
      continue;
    }
    if (ch === '\n' || ch === '\r' || ch === '\u2028' || ch === '\u2029') {
      pendingNewline = true;
      pendingSpace = true;
      i++;
      continue;
    }
    if (/\s/.test(ch)) {
      pendingSpace = true;
      i++;
      continue;
    }
    flushSep(ch);
    if (/[A-Za-z0-9_$]/.test(ch)) {
      let w = '';
      while (i < n && /[A-Za-z0-9_$]/.test(stripped[i])) {
        w += stripped[i++];
      }
      out += w;
      lastWord = w;
      lastChar = w[w.length - 1];
      continue;
    }
    out += ch;
    lastChar = ch;
    lastWord = '';
    i++;
  }
  return out.trim();
}

/**
 * Compute content-addressed `semantic_signature_sha256` from normalized anchor
 * bodies, contract hash, and test body. Excludes runner SHA, timestamps, and stdout.
 */
export function computeSemanticSignature({
  capabilityId,
  surface,
  obligation = 'required',
  status = 'verified',
  anchors = [],
  contractSha256 = null,
  testSource = null,
  testPath = 'test.mjs',
  evidenceSignature = null,
} = {}) {
  const normAnchors = (Array.isArray(anchors) ? anchors : [])
    .map((a) => {
      if (typeof a === 'string') return { ref: normPosix(a), body_norm: null };
      if (!isPlainObject(a)) return null;
      const file = normPosix(a.file ?? a.path ?? '');
      const symbol = typeof a.symbol === 'string' && a.symbol.trim() ? a.symbol.trim() : null;
      const bodyRaw = typeof a.body === 'string' ? a.body : null;
      return {
        ref: symbol ? `${file}#${symbol}` : file,
        body_norm: bodyRaw !== null ? normalizeCodeForSemanticHash(bodyRaw, file || 'file.js') : null,
      };
    })
    .filter(Boolean)
    .sort((a, b) => cmpCodeUnit(a.ref, b.ref) || cmpCodeUnit(a.body_norm ?? '', b.body_norm ?? ''));

  const payload = {
    schema: 'spina.semantic-sig.v1',
    capability_id: String(capabilityId ?? ''),
    surface: String(surface ?? ''),
    obligation: String(obligation ?? 'required'),
    status: String(status ?? 'verified'),
    contract_sha256: typeof contractSha256 === 'string' ? contractSha256 : null,
    evidence_signature: typeof evidenceSignature === 'string' ? evidenceSignature : null,
    anchors: normAnchors,
    test_body_norm: testSource !== null ? normalizeCodeForSemanticHash(testSource, testPath) : null,
  };
  return canonicalJsonDigest(payload);
}

// ---------------------------------------------------------------------------
// Per-Capability Proof Shards (<4 KB, zero ephemeral keys)
// ---------------------------------------------------------------------------

/** Validate a single per-capability proof shard object + serialized byte budget. */
export function validateProofShard(doc, {
  relPath = '<shard>',
  maxShardBytes = PROOF_SHARD_MAX_BYTES,
  expectedSurface = null,
  expectedCapId = null,
  byteSize = null,
} = {}) {
  const effectiveMax = clampCeil(maxShardBytes, PROOF_SHARD_MAX_BYTES);
  const errors = [];
  if (!isPlainObject(doc)) {
    const code = proofShardVerdict(byteSize ?? 0, effectiveMax, 0, 0, 0);
    return { ok: false, verdict_code: code, errors: [`${relPath}: proof shard must be a JSON object`], banned_keys: [], byte_size: byteSize ?? 0 };
  }
  const serialized = serializeProofShard(doc);
  const actualBytes = byteSize !== null ? byteSize : Buffer.byteLength(serialized, 'utf8');
  const bannedKeys = findBannedProofKeys(doc);
  let schemaValid = 1;
  let statusValid = 1;

  for (const k of Object.keys(doc)) {
    if (!SHARD_ALLOWED_KEYS.has(k)) {
      schemaValid = 0;
      errors.push(`${relPath}: unknown key "${k}" (shard schema is closed)`);
    }
  }
  if (doc.schema_version !== 1) {
    schemaValid = 0;
    errors.push(`${relPath}: schema_version must be 1 (got ${JSON.stringify(doc.schema_version)})`);
  }
  if (typeof doc.capability_id !== 'string' || !CAP_ID_RE.test(doc.capability_id)) {
    schemaValid = 0;
    errors.push(`${relPath}: invalid capability_id ${JSON.stringify(doc.capability_id)}`);
  } else if (expectedCapId && doc.capability_id !== expectedCapId) {
    schemaValid = 0;
    errors.push(`${relPath}: capability_id "${doc.capability_id}" does not match filename "${expectedCapId}"`);
  }
  if (typeof doc.surface !== 'string' || !SURFACE_RE.test(doc.surface)) {
    schemaValid = 0;
    errors.push(`${relPath}: invalid surface ${JSON.stringify(doc.surface)}`);
  } else if (expectedSurface && doc.surface !== expectedSurface) {
    schemaValid = 0;
    errors.push(`${relPath}: surface "${doc.surface}" does not match directory "${expectedSurface}"`);
  }
  if (typeof doc.semantic_signature_sha256 !== 'string' || !SHA256_HEX_RE.test(doc.semantic_signature_sha256)) {
    schemaValid = 0;
    errors.push(`${relPath}: semantic_signature_sha256 must be a 64-char lowercase hex SHA-256`);
  }
  if (Object.hasOwn(doc, 'evidence_signature') && (typeof doc.evidence_signature !== 'string' || doc.evidence_signature.length > 1024)) {
    schemaValid = 0;
    errors.push(`${relPath}: evidence_signature must be a string <= 1024 chars`);
  }
  if (Object.hasOwn(doc, 'anchors') && (!Array.isArray(doc.anchors) || !doc.anchors.every((a) => typeof a === 'string' && a.trim().length > 0 && a.length <= 256))) {
    schemaValid = 0;
    errors.push(`${relPath}: anchors must be an array of compact non-empty strings`);
  }
  for (const hk of ['test_sha256', 'contract_sha256', 'evidence_sha256']) {
    if (Object.hasOwn(doc, hk) && (typeof doc[hk] !== 'string' || !SHA256_HEX_RE.test(doc[hk]))) {
      schemaValid = 0;
      errors.push(`${relPath}: ${hk} must be a 64-char lowercase hex SHA-256`);
    }
  }
  if (Object.hasOwn(doc, 'reason') && (typeof doc.reason !== 'string' || doc.reason.length > 512)) {
    schemaValid = 0;
    errors.push(`${relPath}: reason must be a string <= 512 chars`);
  }

  if (typeof doc.obligation !== 'string' || !SHARD_OBLIGATION_SET.has(doc.obligation)) {
    statusValid = 0;
    errors.push(`${relPath}: invalid obligation ${JSON.stringify(doc.obligation)} (allowed: ${PROOF_SHARD_OBLIGATIONS.join(', ')})`);
  }
  if (typeof doc.status !== 'string' || !SHARD_STATUS_SET.has(doc.status)) {
    statusValid = 0;
    errors.push(`${relPath}: invalid status ${JSON.stringify(doc.status)} (allowed: ${PROOF_SHARD_STATUSES.join(', ')})`);
  }
  if (typeof doc.result !== 'string' || !SHARD_RESULT_SET.has(doc.result)) {
    statusValid = 0;
    errors.push(`${relPath}: invalid result ${JSON.stringify(doc.result)} (allowed: ${PROOF_SHARD_RESULTS.join(', ')})`);
  }

  if (bannedKeys.length > 0) {
    errors.unshift(`${relPath}: banned ephemeral/timestamp key(s) in committed proof shard: ${bannedKeys.join(', ')}`);
  }
  if (effectiveMax === 0 || actualBytes > effectiveMax) {
    errors.unshift(`${relPath}: proof shard size ${actualBytes} bytes exceeds ${effectiveMax}-byte limit (strict <4 KB)`);
  }

  const verdictCode = proofShardVerdict(actualBytes, effectiveMax, bannedKeys.length, schemaValid, statusValid);
  return {
    ok: verdictCode === 0 && errors.length === 0,
    verdict_code: verdictCode,
    byte_size: actualBytes,
    banned_keys: bannedKeys,
    errors,
  };
}

/** Write a validated, canonical, `<4 KB` per-capability proof shard atomically. */
export function writeProofShard(repoRoot, config, shard, { maxShardBytes = null } = {}) {
  const limit = clampCeil(maxShardBytes ?? config?.proofs?.max_shard_bytes ?? PROOF_SHARD_MAX_BYTES, PROOF_SHARD_MAX_BYTES);
  const dirRel = proofsDirRel(config);
  const surface = isPlainObject(shard) ? shard.surface : '';
  const capId = isPlainObject(shard) ? shard.capability_id : '';
  if (typeof surface !== 'string' || !SURFACE_RE.test(surface)) {
    return { ok: false, errors: [`Invalid proof shard surface: ${JSON.stringify(surface)}`], path: null, byte_size: 0 };
  }
  if (typeof capId !== 'string' || !CAP_ID_RE.test(capId)) {
    return { ok: false, errors: [`Invalid proof shard capability_id: ${JSON.stringify(capId)}`], path: null, byte_size: 0 };
  }
  const relPath = `${dirRel}/${surface}/${capId}.json`;
  const serialized = isPlainObject(shard) ? serializeProofShard(shard) : '';
  const byteSize = Buffer.byteLength(serialized, 'utf8');
  const vr = validateProofShard(shard, {
    relPath,
    maxShardBytes: limit,
    expectedSurface: surface,
    expectedCapId: capId,
    byteSize,
  });
  if (!vr.ok) {
    return { ok: false, verdict_code: vr.verdict_code, errors: vr.errors, path: relPath, byte_size: byteSize };
  }
  const absPath = path.join(repoRoot, relPath);
  try {
    assertNoSymlinkEscape(repoRoot, absPath);
  } catch (err) {
    return { ok: false, verdict_code: 3, errors: [`${relPath}: ${err.message}`], path: relPath, byte_size: byteSize };
  }
  writeFileAtomicExcl(absPath, serialized);
  return { ok: true, verdict_code: 0, path: relPath, byte_size: byteSize, errors: [] };
}

function measureGitDiffBytesByFile(repoRoot, dirRel, base, head, includeWorkingTree) {
  const env = cleanGitEnv();
  const oversized = [];
  const diffs = [];
  const scanRaw = (raw, label) => {
    let curFile = null;
    let curBytes = 0;
    const flush = () => {
      if (curFile !== null) diffs.push({ file: curFile, bytes: curBytes, label });
    };
    for (const line of raw.split('\n')) {
      if (line.startsWith('diff --git ')) {
        flush();
        const m = line.match(/^diff --git a\/.+ b\/(.+)$/);
        curFile = m ? normPosix(m[1]) : line;
        curBytes = 0;
      } else if (curFile !== null && (line.startsWith('+') || line.startsWith('-')) && !line.startsWith('+++ ') && !line.startsWith('--- ')) {
        curBytes += Buffer.byteLength(line.slice(1), 'utf8') + 1;
      }
    }
    flush();
  };
  try {
    if (base) {
      const args = includeWorkingTree
        ? ['-C', repoRoot, '-c', 'diff.relative=false', 'diff', '--no-relative', '--no-renames', '--no-ext-diff', '-U0', base, '--', dirRel]
        : ['-C', repoRoot, '-c', 'diff.relative=false', 'diff', '--no-relative', '--no-renames', '--no-ext-diff', '-U0', base, head, '--', dirRel];
      const raw = execFileSync('git', args, { env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
      scanRaw(raw, `${base}..${includeWorkingTree ? 'WORKTREE' : head}`);
    }
  } catch (err) {
    return { ok: false, error: `git diff failed for ${dirRel}: ${err.message}`, diffs, oversized };
  }
  return { ok: true, error: null, diffs, oversized };
}

/**
 * Evaluate `INV_PROOF_DIFF_BOUNDED`:
 *   - Opt-in: `NOT_APPLICABLE` unless `[proofs] enabled = true` OR nested
 *     `<proofs.dir>/<surface>/<CAP-ID>.json` shards exist (keeps unmodified
 *     0.5.x/0.6.x repos with legacy monolithic `*.lock.json` green).
 *   - Enforces per-shard size (`<= 4 KB`), zero banned ephemeral keys, closed
 *     shard schema, single proof file ceiling (`<= 32 KB`), and git diff byte
 *     budget (`<= 32 KB`) when `--base` is supplied.
 */
function loadProofFilesFromGit(repoRoot, dirRel, ref) {
  const env = cleanGitEnv();
  const refRes = resolveCommit(repoRoot, ref, '--head', env);
  if (!refRes.ok) {
    return { ok: false, exists: false, files: [], symlinks: [], error: refRes.error };
  }
  let listed = '';
  try {
    listed = execFileSync('git', ['-C', repoRoot, 'ls-tree', '-r', '-z', refRes.sha, '--', dirRel], {
      env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    return { ok: false, exists: false, files: [], symlinks: [], error: `git ls-tree failed for ${dirRel} at ${refRes.sha.slice(0, 12)}: ${err.message}` };
  }
  const recs = listed.split('\0').filter(Boolean);
  if (recs.length === 0) return { ok: true, exists: false, files: [], symlinks: [], error: null };
  const symlinks = [];
  const jsonPaths = [];
  for (const rec of recs) {
    const tabIdx = rec.indexOf('\t');
    if (tabIdx === -1) continue;
    const [mode, type] = rec.slice(0, tabIdx).split(/\s+/);
    const rel = normPosix(rec.slice(tabIdx + 1));
    if (mode === '120000') symlinks.push(rel);
    else if (type === 'blob' && rel.endsWith('.json')) jsonPaths.push(rel);
  }
  if (symlinks.length > 0 && jsonPaths.length === 0) {
    return { ok: true, exists: true, files: [], symlinks, error: null };
  }
  let batch;
  try {
    batch = gitCatFileBatch(repoRoot, jsonPaths.sort(cmpCodeUnit).map((rel) => `${refRes.sha}:./${rel}`), { env, decodeUtf8: false });
  } catch (err) {
    return { ok: false, exists: true, files: [], symlinks, error: `git cat-file --batch failed at ${refRes.sha.slice(0, 12)}: ${err.message}` };
  }
  const files = [];
  for (const rel of jsonPaths) {
    const ent = batch.get(`${refRes.sha}:./${rel}`);
    files.push({ rel, buf: ent?.exists && ent.type === 'blob' ? ent.buf : null });
  }
  return { ok: true, exists: true, files, symlinks, error: null };
}

export function checkProofDiffBounded(repoRoot, config, {
  base = null,
  head = 'HEAD',
  includeWorkingTree = true,
} = {}) {
  const dirRel = proofsDirRel(config);
  const dirAbs = path.join(repoRoot, dirRel);
  const explicitEnabled = Boolean(config?.proofs?.enabled);
  const maxShardBytes = clampCeil(config?.proofs?.max_shard_bytes ?? PROOF_SHARD_MAX_BYTES, PROOF_SHARD_MAX_BYTES);
  const maxFileBytes = clampCeil(config?.proofs?.max_file_bytes ?? PROOF_FILE_MAX_BYTES, PROOF_FILE_MAX_BYTES);
  const useGitTree = head !== 'HEAD' || !includeWorkingTree;

  let dirExists = false;
  let gitLoad = null;
  let jsonFiles = [];
  let symlinks = [];
  let readErrors = [];

  if (useGitTree) {
    gitLoad = loadProofFilesFromGit(repoRoot, dirRel, head);
    if (!gitLoad.ok) {
      return {
        invariant: 'INV_PROOF_DIFF_BOUNDED',
        ok: false,
        verdict: 'FAIL',
        proofs_dir: dirRel,
        shard_count: 0,
        file_count: 0,
        max_shard_bytes: maxShardBytes,
        max_file_bytes: maxFileBytes,
        errors: [`INV_PROOF_DIFF_BOUNDED: ${gitLoad.error}`],
        warnings: [],
      };
    }
    dirExists = gitLoad.exists;
    symlinks = gitLoad.symlinks;
    jsonFiles = gitLoad.files.sort((a, b) => cmpCodeUnit(a.rel, b.rel));
  } else {
    try {
      fs.lstatSync(dirAbs);
      dirExists = true;
    } catch {}
    if (dirExists) {
      try {
        assertNoSymlinkEscape(repoRoot, dirAbs);
      } catch (err) {
        return {
          invariant: 'INV_PROOF_DIFF_BOUNDED',
          ok: false,
          verdict: 'FAIL',
          proofs_dir: dirRel,
          shard_count: 0,
          file_count: 0,
          max_shard_bytes: maxShardBytes,
          max_file_bytes: maxFileBytes,
          errors: [`INV_PROOF_DIFF_BOUNDED: ${err.message}`],
          warnings: [],
        };
      }
      const inv = inventoryRepo(dirAbs, { topLevelIgnore: new Set(), alwaysIgnore: new Set() });
      symlinks = inv.symlinks;
      readErrors = inv.readErrors;
      jsonFiles = inv.files
        .filter((abs) => abs.endsWith('.json'))
        .map((abs) => ({ abs, rel: path.relative(repoRoot, abs).split(path.sep).join('/'), buf: null }))
        .sort((a, b) => cmpCodeUnit(a.rel, b.rel));
    }
  }

  if (!explicitEnabled && !dirExists && !base) {
    return {
      invariant: 'INV_PROOF_DIFF_BOUNDED',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: '[proofs] not enabled and no proof shards present',
      proofs_dir: dirRel,
      shard_count: 0,
      file_count: 0,
      max_shard_bytes: maxShardBytes,
      max_file_bytes: maxFileBytes,
      errors: [],
      warnings: [],
    };
  }

  const nestedShards = jsonFiles.filter(({ rel }) => isCapabilityShardRel(dirRel, rel, { strictAnySurface: explicitEnabled }));

  if (!explicitEnabled && symlinks.length === 0 && nestedShards.length === 0) {
    return {
      invariant: 'INV_PROOF_DIFF_BOUNDED',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: '[proofs] not enabled and no per-capability shard layout detected',
      proofs_dir: dirRel,
      shard_count: 0,
      file_count: jsonFiles.length,
      max_shard_bytes: maxShardBytes,
      max_file_bytes: maxFileBytes,
      errors: [],
      warnings: [],
    };
  }

  const errors = [];
  if (symlinks.length > 0) {
    errors.push(`INV_PROOF_DIFF_BOUNDED: symlink rejected under ${dirRel}/`);
  }
  for (const re of readErrors) errors.push(`INV_PROOF_DIFF_BOUNDED: ${re}`);

  let shardCount = 0;
  for (const entry of jsonFiles) {
    const { rel } = entry;
    const isShard = isCapabilityShardRel(dirRel, rel, { strictAnySurface: explicitEnabled });
    let rawBuf = entry.buf;
    if (rawBuf === null) {
      if (useGitTree) {
        errors.push(`INV_PROOF_DIFF_BOUNDED (${rel}): unreadable git blob at ${head}`);
        continue;
      }
      try {
        rawBuf = fs.readFileSync(entry.abs);
      } catch (err) {
        errors.push(`INV_PROOF_DIFF_BOUNDED (${rel}): unreadable file (${err.message})`);
        continue;
      }
    }
    const byteSize = rawBuf.length;
    if (byteSize > maxFileBytes) {
      errors.push(`INV_PROOF_DIFF_BOUNDED (${rel}): file size ${byteSize} bytes exceeds ${maxFileBytes}-byte ceiling`);
    }
    let parsed;
    try {
      parsed = JSON.parse(rawBuf.toString('utf8'));
    } catch (err) {
      errors.push(`INV_PROOF_DIFF_BOUNDED (${rel}): invalid JSON (${err.message})`);
      continue;
    }
    if (isShard) {
      shardCount++;
      const inside = rel.startsWith(`${dirRel}/`) ? rel.slice(dirRel.length + 1) : rel;
      const parts = inside.split('/');
      const expSurface = parts[0];
      const expCapId = parts[1].replace(/\.json$/, '');
      const vr = validateProofShard(parsed, {
        relPath: rel,
        maxShardBytes,
        expectedSurface: expSurface,
        expectedCapId: expCapId,
        byteSize,
      });
      for (const e of vr.errors) errors.push(`INV_PROOF_DIFF_BOUNDED: ${e}`);
    } else if (explicitEnabled) {
      const banned = findBannedProofKeys(parsed);
      if (banned.length > 0) {
        errors.push(`INV_PROOF_DIFF_BOUNDED (${rel}): banned ephemeral/timestamp key(s): ${banned.join(', ')}`);
      }
      if (byteSize > maxFileBytes) {
        proofShardVerdict(byteSize, maxFileBytes, banned.length, 1, 1);
      }
    }
  }

  if (base) {
    const diffRes = measureGitDiffBytesByFile(repoRoot, dirRel, base, head, includeWorkingTree);
    if (!diffRes.ok) {
      errors.push(`INV_PROOF_DIFF_BOUNDED: ${diffRes.error}`);
    } else {
      for (const d of diffRes.diffs) {
        if (d.bytes > maxFileBytes) {
          errors.push(`INV_PROOF_DIFF_BOUNDED (${d.file}): diff delta ${d.bytes} bytes exceeds ${maxFileBytes}-byte ceiling (${d.label})`);
        }
      }
    }
  }

  const ok = errors.length === 0;
  return {
    invariant: 'INV_PROOF_DIFF_BOUNDED',
    ok,
    verdict: ok ? 'PASS' : 'FAIL',
    proofs_dir: dirRel,
    shard_count: shardCount,
    file_count: jsonFiles.length,
    max_shard_bytes: maxShardBytes,
    max_file_bytes: maxFileBytes,
    errors,
    warnings: [],
  };
}

// ---------------------------------------------------------------------------
// External Ephemeral Provenance Receipts (.spina/cache/receipts.jsonl)
// ---------------------------------------------------------------------------

export function validateReceiptEntry(entry) {
  const errors = [];
  if (!isPlainObject(entry)) return { ok: false, errors: ['receipt entry must be a JSON object'] };
  for (const k of Object.keys(entry)) {
    if (!RECEIPT_ALLOWED_KEYS.has(k)) errors.push(`unknown receipt key "${k}"`);
  }
  if (entry.schema_version !== 1) errors.push(`schema_version must be 1 (got ${JSON.stringify(entry.schema_version)})`);
  if (typeof entry.semantic_signature_sha256 !== 'string' || !SHA256_HEX_RE.test(entry.semantic_signature_sha256)) {
    errors.push('semantic_signature_sha256 must be a 64-char lowercase hex SHA-256');
  }
  if (typeof entry.status !== 'string' || !RECEIPT_STATUS_SET.has(entry.status)) {
    errors.push(`invalid receipt status ${JSON.stringify(entry.status)}`);
  }
  if (Object.hasOwn(entry, 'capability_id') && entry.capability_id !== null && (typeof entry.capability_id !== 'string' || !CAP_ID_RE.test(entry.capability_id))) {
    errors.push(`invalid receipt capability_id ${JSON.stringify(entry.capability_id)}`);
  }
  if (Object.hasOwn(entry, 'surface') && entry.surface !== null && (typeof entry.surface !== 'string' || !SURFACE_RE.test(entry.surface))) {
    errors.push(`invalid receipt surface ${JSON.stringify(entry.surface)}`);
  }
  if (Object.hasOwn(entry, 'runner_head_sha') && entry.runner_head_sha !== null && (typeof entry.runner_head_sha !== 'string' || !HEX40_RE.test(entry.runner_head_sha))) {
    errors.push('runner_head_sha must be a 40-char lowercase hex SHA or null');
  }
  if (Object.hasOwn(entry, 'stdout_sha256') && entry.stdout_sha256 !== null && (typeof entry.stdout_sha256 !== 'string' || !SHA256_HEX_RE.test(entry.stdout_sha256))) {
    errors.push('stdout_sha256 must be a 64-char lowercase hex SHA or null');
  }
  if (Object.hasOwn(entry, 'exit_code') && entry.exit_code !== null && !Number.isInteger(entry.exit_code)) {
    errors.push('exit_code must be an integer or null');
  }
  if (Object.hasOwn(entry, 'wall_time_ms') && entry.wall_time_ms !== null && (typeof entry.wall_time_ms !== 'number' || entry.wall_time_ms < 0 || !Number.isFinite(entry.wall_time_ms))) {
    errors.push('wall_time_ms must be a non-negative finite number or null');
  }
  if (Object.hasOwn(entry, 'ran_at') && entry.ran_at !== null && (typeof entry.ran_at !== 'string' || !ISO_TS_RE.test(entry.ran_at) || !Number.isFinite(Date.parse(entry.ran_at)))) {
    errors.push('ran_at must be an ISO-8601 UTC timestamp or null');
  }
  if (Object.hasOwn(entry, 'evidence_refs') && entry.evidence_refs !== null && !isPlainObject(entry.evidence_refs)) {
    errors.push('evidence_refs must be a plain object or null');
  }
  return { ok: errors.length === 0, errors };
}

/** Append an ephemeral provenance receipt record to `.spina/cache/receipts.jsonl`. */
export function appendReceipt(repoRoot, config, receipt, { filePath = null } = {}) {
  const rel = filePath ? normPosix(filePath) : receiptsFileRel(config);
  const abs = path.isAbsolute(rel) ? rel : path.join(repoRoot, rel);
  const rootResolved = path.resolve(repoRoot);
  if (abs === rootResolved || abs.startsWith(rootResolved + path.sep)) {
    try {
      assertNoSymlinkEscape(repoRoot, abs);
    } catch (err) {
      return { ok: false, path: rel, errors: [err.message] };
    }
  }
  const vr = validateReceiptEntry(receipt);
  if (!vr.ok) return { ok: false, path: rel, errors: vr.errors };
  const dir = path.dirname(abs);
  fs.mkdirSync(dir, { recursive: true });
  try {
    const st = fs.lstatSync(abs);
    if (st.isSymbolicLink() || !st.isFile()) {
      return { ok: false, path: rel, errors: [`receipts file must be a regular non-symlink file: ${rel}`] };
    }
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      return { ok: false, path: rel, errors: [`cannot stat ${rel}: ${err.message}`] };
    }
  }
  const line = JSON.stringify(sortObjectKeys(receipt)) + '\n';
  fs.appendFileSync(abs, line, 'utf8');
  return { ok: true, path: rel, receipt: sortObjectKeys(receipt), errors: [] };
}

/** Load `.spina/cache/receipts.jsonl` into a `semantic_signature_sha256`-keyed index. */
export function loadReceiptIndex(repoRoot, config = null, { filePath = null } = {}) {
  const rel = filePath ? normPosix(filePath) : receiptsFileRel(config);
  const abs = path.isAbsolute(rel) ? rel : path.join(repoRoot, rel);
  const bySignature = new Map();
  const entries = [];
  const errors = [];
  const rootResolved = path.resolve(repoRoot);
  if (abs === rootResolved || abs.startsWith(rootResolved + path.sep)) {
    try {
      assertNoSymlinkEscape(repoRoot, abs);
    } catch (err) {
      return { ok: false, path: rel, exists: false, entries, bySignature, errors: [err.message] };
    }
  }
  let st;
  try {
    st = fs.lstatSync(abs);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { ok: true, path: rel, exists: false, entries, bySignature, errors };
    }
    return { ok: false, path: rel, exists: false, entries, bySignature, errors: [`${rel}: cannot stat (${err.message})`] };
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    return { ok: false, path: rel, exists: true, entries, bySignature, errors: [`${rel}: must be a regular non-symlink file`] };
  }
  const raw = fs.readFileSync(abs, 'utf8');
  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    let obj;
    try {
      obj = JSON.parse(trimmed);
    } catch (err) {
      errors.push(`${rel}:${i + 1}: invalid JSONL receipt (${err.message})`);
      continue;
    }
    const vr = validateReceiptEntry(obj);
    if (!vr.ok) {
      errors.push(`${rel}:${i + 1}: ${vr.errors.join('; ')}`);
      continue;
    }
    entries.push(obj);
    bySignature.set(obj.semantic_signature_sha256, obj);
  }
  return { ok: errors.length === 0, path: rel, exists: true, entries, bySignature, errors };
}

/** Look up the latest receipt matching a `semantic_signature_sha256`. */
export function lookupReceiptBySignature(index, semanticSigSha256) {
  if (!index?.bySignature || typeof semanticSigSha256 !== 'string' || !SHA256_HEX_RE.test(semanticSigSha256)) {
    return null;
  }
  return index.bySignature.get(semanticSigSha256) ?? null;
}

// ---------------------------------------------------------------------------
// INV_HERMETIC_GATE (.legion/verification.yaml + [evidence_targets])
// ---------------------------------------------------------------------------

function stripYamlInlineComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (quote === '"' && ch === '\\') { i++; continue; }
      if (quote === "'" && ch === "'" && line[i + 1] === "'") { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i).trimEnd();
  }
  return line.trimEnd();
}

function unquoteYamlScalar(raw) {
  const s = raw.trim();
  if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"') {
    try { return JSON.parse(s); } catch { return s.slice(1, -1); }
  }
  if (s.length >= 2 && s[0] === "'" && s[s.length - 1] === "'") {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

/** Minimal zero-dep YAML extractor for `.legion/verification.yaml` `verifiers:` & `rules:` entries. */
export function parseVerificationYamlRefs(yamlText) {
  const refs = []; // { source, path, isBaselineField, isReceiptFlag }
  const lines = String(yamlText ?? '').split(/\r?\n/);
  let section = null; // 'verifiers' | 'rules' | null
  let verifiersIndent = -1;
  let curVerifier = null;
  let curVerifierIndent = -1;
  let curListKey = null;
  let curListIndent = -1;
  let curRuleName = null;
  let inRuleMatch = false;
  let ruleMatchIndent = -1;
  let blockKey = null;
  let blockIndent = -1;
  let blockLines = [];
  let blockVerifier = null;

  const flushBlock = () => {
    if (blockKey === 'command' && blockVerifier && blockLines.length > 0) {
      const cmd = blockLines.join(' ').trim();
      for (const r of extractCommandPathRefs(cmd, `verification.yaml:${blockVerifier}.command`)) refs.push(r);
    }
    blockKey = null;
    blockIndent = -1;
    blockLines = [];
    blockVerifier = null;
  };

  for (const rawLine of lines) {
    if (blockKey !== null) {
      const indentMatch = rawLine.match(/^(\s*)/);
      const ind = indentMatch ? indentMatch[1].length : 0;
      if (rawLine.trim() === '' || ind > blockIndent) {
        blockLines.push(rawLine.trim());
        continue;
      }
      flushBlock();
    }
    const clean = stripYamlInlineComment(rawLine);
    if (!clean.trim()) continue;
    const indent = clean.match(/^(\s*)/)[1].length;
    const body = clean.trim();

    if (indent === 0) {
      curVerifier = null;
      curListKey = null;
      curRuleName = null;
      inRuleMatch = false;
      ruleMatchIndent = -1;
      if (body === 'verifiers:' || body.startsWith('verifiers:')) {
        section = 'verifiers';
        verifiersIndent = 0;
      } else if (body === 'rules:' || body.startsWith('rules:')) {
        section = 'rules';
      } else {
        section = null;
      }
      continue;
    }

    if (section === 'rules') {
      const nm = body.match(/^(?:-\s+)?name:\s*(.+)$/);
      if (nm) {
        curRuleName = unquoteYamlScalar(nm[1]);
        inRuleMatch = false;
        continue;
      }
      if (/^(?:-\s+)?match:\s*$/.test(body)) {
        inRuleMatch = true;
        ruleMatchIndent = indent;
        continue;
      }
      if (inRuleMatch && indent <= ruleMatchIndent && !body.startsWith('- ')) {
        inRuleMatch = false;
      }
      if (inRuleMatch && body.startsWith('- ')) {
        const val = unquoteYamlScalar(body.slice(2));
        if (isCandidateRepoPath(val) && isBaselineArtifactPath(val)) {
          refs.push({
            source: `verification.yaml:rules.${curRuleName ?? 'unnamed'}.match`,
            path: val,
            isBaselineField: true,
            isReceiptFlag: false,
          });
        }
      }
      continue;
    }

    if (section !== 'verifiers') continue;

    if (curListKey !== null && indent <= curListIndent && !body.startsWith('- ')) {
      curListKey = null;
      curListIndent = -1;
    }
    if (curVerifier !== null && indent <= curVerifierIndent && !body.startsWith('- ')) {
      curVerifier = null;
      curVerifierIndent = -1;
    }

    if (curVerifier === null) {
      const vm = body.match(/^([A-Za-z0-9._-]+):\s*$/);
      if (vm && indent > verifiersIndent) {
        curVerifier = vm[1];
        curVerifierIndent = indent;
      }
      continue;
    }

    if (curListKey !== null && body.startsWith('- ')) {
      const val = unquoteYamlScalar(body.slice(2));
      if (isCandidateRepoPath(val)) {
        refs.push({
          source: `verification.yaml:${curVerifier}.${curListKey}`,
          path: val,
          isBaselineField: true,
          isReceiptFlag: false,
        });
      }
      continue;
    }

    const kv = body.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1];
    const valRaw = kv[2].trim();
    if (YAML_SKIP_KEYS.has(key)) {
      curListKey = null;
      continue;
    }
    if (key === 'command') {
      if (/^[|>][+-]?\d*$/.test(valRaw)) {
        blockKey = 'command';
        blockIndent = indent;
        blockLines = [];
        blockVerifier = curVerifier;
      } else if (valRaw) {
        const cmd = unquoteYamlScalar(valRaw);
        for (const r of extractCommandPathRefs(cmd, `verification.yaml:${curVerifier}.command`)) refs.push(r);
      }
      curListKey = null;
    } else if (YAML_BASELINE_SCALAR_KEYS.has(key) && valRaw) {
      const val = unquoteYamlScalar(valRaw);
      if (isCandidateRepoPath(val)) {
        refs.push({
          source: `verification.yaml:${curVerifier}.${key}`,
          path: val,
          isBaselineField: true,
          isReceiptFlag: false,
        });
      }
      curListKey = null;
    } else if (YAML_BASELINE_LIST_KEYS.has(key)) {
      if (!valRaw) {
        curListKey = key;
        curListIndent = indent;
      } else if (valRaw.startsWith('[') && valRaw.endsWith(']')) {
        for (const item of valRaw.slice(1, -1).split(',')) {
          const val = unquoteYamlScalar(item);
          if (isCandidateRepoPath(val)) {
            refs.push({
              source: `verification.yaml:${curVerifier}.${key}`,
              path: val,
              isBaselineField: true,
              isReceiptFlag: false,
            });
          }
        }
      }
    }
  }
  flushBlock();
  return refs;
}

function isCandidateRepoPath(tok) {
  if (typeof tok !== 'string') return false;
  const t = tok.trim().replace(/^["']|["']$/g, '');
  if (!t || t.length > 260) return false;
  if (t.startsWith('-') || t.startsWith('$') || t.startsWith('~') || t.startsWith('/') || /^[a-zA-Z]:/.test(t)) return false;
  if (t.includes('://') || t.includes('\0') || /[*?[\]{}]/.test(t)) return false;
  if (t.includes('=')) return false;
  return true;
}

function tokenizeShellSimple(cmd) {
  const tokens = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (quote) {
      if (quote === '"' && ch === '\\' && i + 1 < cmd.length) { cur += cmd[++i]; continue; }
      if (ch === quote) { quote = null; continue; }
      cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (/\s/.test(ch)) {
      if (cur) { tokens.push(cur); cur = ''; }
      continue;
    }
    if (ch === ';' || ch === '|' || ch === '&') {
      if (cur) { tokens.push(cur); cur = ''; }
      tokens.push(ch);
      continue;
    }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

function extractCommandPathRefs(cmd, source) {
  const refs = [];
  const tokens = tokenizeShellSimple(cmd);
  let skipNext = false;
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (skipNext) { skipNext = false; continue; }
    if (/^(?:\d*|&)>{1,2}$/.test(tok)) { skipNext = true; continue; }
    if (tok === '-e' || tok === '--eval' || tok === '-c') { skipNext = true; continue; }
    const eqIdx = tok.indexOf('=');
    if (eqIdx > 0 && tok.startsWith('--')) {
      const flag = tok.slice(0, eqIdx);
      const val = tok.slice(eqIdx + 1);
      if (OUTPUT_FLAG_NAMES.has(flag)) continue;
      if (BASELINE_FLAG_NAMES.has(flag) && isCandidateRepoPath(val)) {
        refs.push({ source, path: val, isBaselineField: !EPHEMERAL_RECEIPT_FLAGS.has(flag), isReceiptFlag: EPHEMERAL_RECEIPT_FLAGS.has(flag) });
      }
      continue;
    }
    if (OUTPUT_FLAG_NAMES.has(tok)) { skipNext = true; continue; }
    if (BASELINE_FLAG_NAMES.has(tok)) {
      const val = tokens[i + 1];
      if (val && isCandidateRepoPath(val)) {
        refs.push({ source, path: val, isBaselineField: !EPHEMERAL_RECEIPT_FLAGS.has(tok), isReceiptFlag: EPHEMERAL_RECEIPT_FLAGS.has(tok) });
      }
      skipNext = true;
      continue;
    }
    if (isCandidateRepoPath(tok) && (REPO_PREFIX_RE.test(tok) || BASELINE_NAME_RE.test(tok))) {
      refs.push({ source, path: tok, isBaselineField: BASELINE_NAME_RE.test(tok), isReceiptFlag: false });
    }
  }
  return refs;
}

function isBaselineArtifactPath(rel) {
  const n = normPosix(rel);
  return REPO_PREFIX_RE.test(n) && (
    n.startsWith('.legion/')
    || n.startsWith('contracts/')
    || n.startsWith('.spina/')
    || BASELINE_NAME_RE.test(n)
  ) || BASELINE_NAME_RE.test(n);
}

function inspectPathSymlinkEscape(repoRoot, rawRel) {
  const norm = normPosix(rawRel);
  if (norm === '..' || norm.startsWith('../') || path.isAbsolute(rawRel) || path.win32.isAbsolute(rawRel)) {
    return { escape: true, reason: `path escapes repository root: "${rawRel}"` };
  }
  const abs = path.resolve(repoRoot, norm);
  const rootResolved = path.resolve(repoRoot);
  if (abs !== rootResolved && !abs.startsWith(rootResolved + path.sep)) {
    return { escape: true, reason: `path escapes repository root: "${rawRel}"` };
  }
  // Check each existing segment from repoRoot down to abs so missing non-symlinks don't false-error.
  const parts = norm.split('/').filter(Boolean);
  let cur = rootResolved;
  for (const seg of parts) {
    cur = path.join(cur, seg);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === 'ENOENT') return { escape: false, exists: false, reason: null };
      return { escape: true, exists: false, reason: `cannot inspect "${rawRel}": ${err.message}` };
    }
    if (st.isSymbolicLink()) {
      return { escape: true, exists: true, reason: `symlink rejected for baseline reference "${rawRel}"` };
    }
  }
  return { escape: false, exists: true, reason: null };
}

function batchGitTracked(repoRoot, rels, env) {
  const trackedFiles = new Set();
  const unique = [...new Set(rels.filter(Boolean))];
  const CHUNK = 500;
  for (let i = 0; i < unique.length; i += CHUNK) {
    const slice = unique.slice(i, i + CHUNK);
    try {
      const out = execFileSync('git', ['-C', repoRoot, 'ls-files', '-z', '--', ...slice], {
        env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'],
      });
      for (const p of out.split('\0')) {
        if (p) trackedFiles.add(normPosix(p));
      }
    } catch {
      // Fall back to per-path check if a chunk encounters an unexpected git error.
      for (const rel of slice) {
        try {
          execFileSync('git', ['-C', repoRoot, 'ls-files', '--error-unmatch', '--', rel], {
            env, stdio: ['ignore', 'ignore', 'ignore'],
          });
          trackedFiles.add(rel);
        } catch {}
      }
    }
  }
  return trackedFiles;
}

function batchGitIgnoredNoIndex(repoRoot, rels, env) {
  const ignored = new Set();
  const unique = [...new Set(rels.filter(Boolean))];
  if (unique.length === 0) return ignored;
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'check-ignore', '--no-index', '-z', '--stdin'], {
      env,
      input: unique.join('\0') + '\0',
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    for (const p of out.split('\0')) {
      if (p) ignored.add(normPosix(p));
    }
  } catch (err) {
    if (err && err.status === 1) return ignored;
    if (err && err.stdout) {
      for (const p of String(err.stdout).split('\0')) {
        if (p) ignored.add(normPosix(p));
      }
      return ignored;
    }
    for (const rel of unique) {
      try {
        execFileSync('git', ['-C', repoRoot, 'check-ignore', '--no-index', '-q', '--', rel], {
          env, stdio: ['ignore', 'ignore', 'ignore'],
        });
        ignored.add(rel);
      } catch {}
    }
  }
  return ignored;
}

/**
 * Evaluate `INV_HERMETIC_GATE`: reject gitignored/untracked/missing/symlinked
 * baseline files referenced by `.legion/verification.yaml` or `[evidence_targets]`.
 */
export function checkHermeticGate(repoRoot, config, { enforce = true, ctx = null } = {}) {
  const yamlRel = '.legion/verification.yaml';
  const yamlAbs = path.join(repoRoot, yamlRel);
  const hasEvidenceTargets = Boolean(config?.evidence_targets && Object.keys(config.evidence_targets).length > 0);
  let hasYaml = false;
  let yamlStat = null;
  try {
    yamlStat = fs.lstatSync(yamlAbs);
    hasYaml = true;
  } catch (err) {
    if (err && err.code !== 'ENOENT') {
      return {
        invariant: 'INV_HERMETIC_GATE',
        ok: false,
        verdict: 'FAIL',
        checked_refs: 0,
        violations: [{ source: yamlRel, path: yamlRel, verdict_code: 1, reason: err.message }],
        errors: [`INV_HERMETIC_GATE: cannot inspect ${yamlRel}: ${err.message}`],
        warnings: [],
      };
    }
  }

  if (!hasYaml && !hasEvidenceTargets) {
    return {
      invariant: 'INV_HERMETIC_GATE',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no .legion/verification.yaml or [evidence_targets] configured',
      checked_refs: 0,
      violations: [],
      errors: [],
      warnings: [],
    };
  }

  if (hasYaml && yamlStat?.isSymbolicLink()) {
    return {
      invariant: 'INV_HERMETIC_GATE',
      ok: false,
      verdict: 'FAIL',
      checked_refs: 1,
      violations: [{ source: yamlRel, path: yamlRel, verdict_code: 1, reason: 'symlink rejected' }],
      errors: [`INV_HERMETIC_GATE: ERR_SYMLINK_ESCAPE: ${yamlRel} must not be a symlink`],
      warnings: [],
    };
  }

  const env = cleanGitEnv();
  let inGit = false;
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--is-inside-work-tree'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    inGit = out === 'true';
  } catch {}
  if (!inGit) {
    return {
      invariant: 'INV_HERMETIC_GATE',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'not a git repository (cannot evaluate gitignore/tracking)',
      checked_refs: 0,
      violations: [],
      errors: [],
      warnings: [],
    };
  }

  const refs = [];
  if (hasYaml) {
    const yamlText = ctx ? ctx.readText(yamlAbs) : fs.readFileSync(yamlAbs, 'utf8');
    refs.push(...parseVerificationYamlRefs(yamlText));
  }
  for (const [tid, tCfg] of Object.entries(config?.evidence_targets ?? {})) {
    if (typeof tCfg.command === 'string') {
      refs.push(...extractCommandPathRefs(tCfg.command, `evidence_targets.${tid}.command`));
    }
    for (const art of (Array.isArray(tCfg.artifacts) ? tCfg.artifacts : [])) {
      if (isBaselineArtifactPath(art)) {
        refs.push({
          source: `evidence_targets.${tid}.artifacts`,
          path: art,
          isBaselineField: true,
          isReceiptFlag: false,
        });
      }
    }
  }

  const ephemeralCachePath = receiptsFileRel(config);
  const violations = [];
  const errors = [];
  const seen = new Set();
  const entries = [];
  const nonEscapeRels = [];

  for (const ref of refs) {
    const norm = normPosix(ref.path);
    const dedupKey = `${ref.source}\0${norm}\0${ref.isReceiptFlag ? 1 : 0}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);
    const sym = inspectPathSymlinkEscape(repoRoot, ref.path);
    entries.push({ ref, norm, sym });
    if (!sym.escape) nonEscapeRels.push(norm);
  }

  const trackedFiles = batchGitTracked(repoRoot, nonEscapeRels, env);
  const trackedList = trackedFiles.size > 0 ? [...trackedFiles] : [];
  const isTrackedNorm = (norm) => {
    if (trackedFiles.has(norm)) return true;
    const prefix = `${norm}/`;
    return trackedList.some((p) => p.startsWith(prefix));
  };
  const ignoredSet = batchGitIgnoredNoIndex(repoRoot, nonEscapeRels, env);

  for (const { ref, norm, sym } of entries) {
    const isSymlinkEscape = sym.escape ? 1 : 0;
    const isEphemeralCacheExempt = (ref.isReceiptFlag && !ref.isBaselineField && norm === ephemeralCachePath) ? 1 : 0;
    const isTracked = isSymlinkEscape ? 0 : (isTrackedNorm(norm) ? 1 : 0);
    const isGitignored = isSymlinkEscape ? 0 : (ignoredSet.has(norm) ? 1 : 0);
    const existsOnDisk = isSymlinkEscape ? 0 : (sym.exists ? 1 : 0);

    // Tracked files that also happen to match .gitignore are present on clean checkouts;
    // flag gitignore strictly when NOT tracked.
    const effectiveIgnored = (isTracked === 0 && isGitignored === 1) ? 1 : 0;
    const code = hermeticGateVerdict(isTracked, effectiveIgnored, existsOnDisk, isEphemeralCacheExempt, isSymlinkEscape);
    if (code !== 0) {
      const tag = code === 1 ? 'ERR_SYMLINK_ESCAPE'
        : code === 2 ? 'ERR_GITIGNORED_BASELINE'
          : code === 3 ? 'ERR_UNTRACKED_BASELINE'
            : 'ERR_MISSING_BASELINE';
      const detail = sym.reason ?? (
        code === 2 ? `gitignored baseline "${norm}" is absent on clean checkouts/offload hosts`
          : code === 3 ? `untracked baseline "${norm}" is not committed in git`
            : `tracked baseline "${norm}" is missing on disk`
      );
      violations.push({ source: ref.source, path: norm, verdict_code: code, code: tag, reason: detail });
      errors.push(`INV_HERMETIC_GATE (${ref.source}): ${tag}: ${detail}`);
    }
  }

  const ok = errors.length === 0;
  if (!ok && !enforce) {
    return {
      invariant: 'INV_HERMETIC_GATE',
      ok: true,
      verdict: 'UNPROVISIONED',
      checked_refs: seen.size,
      violations,
      errors: [],
      warnings: errors,
    };
  }
  return {
    invariant: 'INV_HERMETIC_GATE',
    ok,
    verdict: ok ? 'PASS' : 'FAIL',
    checked_refs: seen.size,
    violations,
    errors,
    warnings: [],
  };
}
