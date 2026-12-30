/**
 * Append-Only Causal UI/UX Change Journal & Derived Projection (RFC §5 & §6).
 *
 * Pure Rattle-mirrored decision functions (1:1 with `verification/targets/spina_journal/`):
 *   - journalAppendOnlyVerdict
 *   - obligationClosedByClosure
 *   - fakeWaiverVerdict
 *   - changeAccountedVerdict
 *
 * Storage layout:
 *   .spina/journal/YYYY-MM/<YYYYMMDDTHHMMSSZ>-<ULID16>.json  (immutable append-only!)
 *   .spina/cache/{projection,nightly-worklist}.json          (gitignored derived state)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ALL_PLATFORMS,
  DEFAULT_MAX_PERMANENT_VARIANCES,
  SLA_TIER_DEFAULTS,
} from '../kernel/constants.mjs';
import { runClassify } from '../invariants/classify.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit, inventoryRepo, sha256File } from '../kernel/hash.mjs';
import { gitCatFileBatch, resolveCommit } from '../kernel/git.mjs';
import { canonicalJsonDigest, cleanGitEnv } from '../kernel/lifecycle.mjs';
import { buildOwnershipGraph } from '../invariants/ownership.mjs';
import { validateReceiptEntry } from './proof-shards.mjs';
import { rejectBannedCommitTrailers, validateJournalEventSchema } from '../invariants/ui-bookkeeping.mjs';
import { isPlainObject, isStrictIsoDate, readJsonSafe, writeFileAtomicExcl } from '../kernel/utils.mjs';

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const REFACTOR_PROOF_KEYS = Object.freeze([
  'compiled_artifact_sha256',
  'token_output_sha256',
  'ax_tree_sha256',
  'faber_render_sha256',
]);
const ADD_REMOVE_KEYS = Object.freeze([
  'added_files',
  'deleted_files',
  'added_routes',
  'deleted_routes',
  'added_i18n_keys',
  'deleted_i18n_keys',
  'added_exports',
  'deleted_exports',
  'deleted_capabilities',
]);
const LOCKED_CONTRACT_RE = /^contracts\/(?:tokens|i18n|adaptive|ui-spec)(?:\/|\.|$)/i;

// ---------------------------------------------------------------------------
// Pure Rattle-Mirrored Decision Functions (verification/targets/spina_journal)
// ---------------------------------------------------------------------------

/** Rattle tag 1: 0=PASS, 1=ERR_MODIFIED, 2=ERR_DELETED, 3=ERR_SCHEMA, 4=ERR_DUP_IDEMPOTENCY */
export function journalAppendOnlyVerdict(modifiedCount, deletedCount, schemaValid, dupIdempotency) {
  if (modifiedCount > 0) return 1;
  if (deletedCount > 0) return 2;
  if (schemaValid !== 1) return 3;
  if (dupIdempotency > 0) return 4;
  return 0;
}

/** Rattle tag 2: 0=OPEN, 1=CLOSED (causal DAG closure monotonicity — no lost concurrent updates). */
export function obligationClosedByClosure(eventIsUiChange, platformMatches, capMatches, closureCitesEvent, evidenceValid) {
  if (
    eventIsUiChange === 1
    && platformMatches === 1
    && capMatches === 1
    && closureCitesEvent === 1
    && evidenceValid === 1
  ) {
    return 1;
  }
  return 0;
}

/**
 * Rattle tag 3: INV_NO_FAKE_WAIVER rejection matrix.
 * 0=ALLOW, 1=ERR_TRAILER, 2=ERR_BOUNDARY, 3=ERR_ADD_REMOVE, 4=ERR_CONTRACT_EDIT,
 * 5=ERR_CHROME_FLOW_COPY, 6=ERR_TUI_NON_PIXEL, 7=ERR_EXPIRY_OR_APPROVER, 8=ERR_BUDGET.
 */
export function fakeWaiverVerdict(
  hasTrailer,
  boundaryValid,
  isAddRemove,
  isContractEdit,
  chromeCrossPlatformFlowCopy,
  tuiNonPixel,
  expiryOrApproverOk,
  withinBudget,
) {
  if (hasTrailer > 0) return 1;
  if (boundaryValid !== 1) return 2;
  if (isAddRemove > 0) return 3;
  if (isContractEdit > 0) return 4;
  if (chromeCrossPlatformFlowCopy > 0) return 5;
  if (tuiNonPixel > 0) return 6;
  if (expiryOrApproverOk !== 1) return 7;
  if (withinBudget !== 1) return 8;
  return 0;
}

/** Rattle tag 4: 0=ACCOUNTED, 1=UNACCOUNTED. */
export function changeAccountedVerdict(
  isNoiseOrExempt,
  allPlatformsUpdated,
  hasUiChangeEventCoveringAll,
  hasValidVariance,
  hasVerifiedRefactor,
) {
  if (
    isNoiseOrExempt === 1
    || allPlatformsUpdated === 1
    || hasUiChangeEventCoveringAll === 1
    || hasValidVariance === 1
    || hasVerifiedRefactor === 1
  ) {
    return 0;
  }
  return 1;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function normPosix(rel) {
  return path.posix.normalize(String(rel).replace(/\\/g, '/')).replace(/\/+$/, '');
}

function journalRelDir(config) {
  return normPosix(config?.journal?.dir ?? '.spina/journal');
}

function cacheRelDir(config) {
  return normPosix(config?.journal?.cache_dir ?? '.spina/cache');
}

function formatUtcCompact(date) {
  return date.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

export function generateEventId(now = new Date(), randomBytesFn = crypto.randomBytes) {
  const dt = now instanceof Date ? now : new Date(now);
  const ts = formatUtcCompact(dt);
  const bytes = randomBytesFn(16);
  let suffix = '';
  for (let i = 0; i < 16; i++) suffix += CROCKFORD[bytes[i] & 31];
  return `${ts}-${suffix}`;
}

export function computeIdempotencyKey({ kind, capability_ids = [], origin_platforms = [], taxonomy = [], input_blobs = {}, closes_events = [] }) {
  const normArr = (a) => [...new Set(a)].sort(cmpCodeUnit);
  const normObj = (o) => Object.fromEntries(Object.keys(o ?? {}).sort(cmpCodeUnit).map((k) => [k, o[k]]));
  return `sha256:${canonicalJsonDigest({
    kind,
    capability_ids: normArr(capability_ids),
    origin_platforms: normArr(origin_platforms),
    taxonomy: normArr(taxonomy),
    input_blobs: normObj(input_blobs),
    closes_events: normArr(closes_events),
  })}`;
}

function computeTreeSha(repoRoot, env) {
  try {
    return execFileSync('git', ['-C', repoRoot, 'rev-parse', '--verify', 'HEAD^{tree}'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  } catch {
    return '0'.repeat(40);
  }
}

function hashInputBlobs(repoRoot, relFiles) {
  const blobs = {};
  for (const rel of [...new Set(relFiles)].sort(cmpCodeUnit)) {
    const abs = path.join(repoRoot, rel);
    try {
      const st = fs.lstatSync(abs);
      if (st.isFile()) blobs[rel] = sha256File(abs);
    } catch {}
  }
  return blobs;
}

function resolveSlaDays(tier, config) {
  const s = config?.sla ?? {};
  if (tier === 'P0-MVP') return s.p0_days ?? SLA_TIER_DEFAULTS['P0-MVP'].hard_days;
  if (tier === 'P2-Polish') return s.p2_days ?? SLA_TIER_DEFAULTS['P2-Polish'].hard_days;
  return s.p1_days ?? SLA_TIER_DEFAULTS['P1-Consumer'].hard_days;
}

function resolveMaxOpen(tier, config) {
  const s = config?.sla ?? {};
  if (tier === 'P0-MVP') return s.p0_max_open ?? SLA_TIER_DEFAULTS['P0-MVP'].max_open_per_platform;
  if (tier === 'P2-Polish') return s.p2_max_open ?? SLA_TIER_DEFAULTS['P2-Polish'].max_open_per_platform;
  return s.p1_max_open ?? SLA_TIER_DEFAULTS['P1-Consumer'].max_open_per_platform;
}

function daysBetweenIso(aIso, bIso) {
  const toMs = (s) => {
    const [y, m, d] = s.slice(0, 10).split('-').map((n) => Number.parseInt(n, 10));
    return Date.UTC(y, m - 1, d);
  };
  return Math.round((toMs(bIso) - toMs(aIso)) / 86400000);
}

/** Collect all known evidence digests from `--receipts` and `--faber-evidence` directories/files. */
export function loadExternalEvidenceDigests({ receiptsPath = null, faberEvidencePath = null } = {}) {
  const supplied = Boolean(receiptsPath || faberEvidencePath);
  const digests = new Map(); // sha256 -> Set<kind>
  const errors = [];

  const registerDigest = (sha, kind) => {
    if (typeof sha !== 'string' || !SHA256_HEX_RE.test(sha)) return;
    if (!digests.has(sha)) digests.set(sha, new Set());
    digests.get(sha).add(kind);
  };

  const scanJsonObj = (obj, defaultKind) => {
    if (Array.isArray(obj)) {
      for (const item of obj) scanJsonObj(item, defaultKind);
      return;
    }
    if (!isPlainObject(obj)) return;
    for (const k of [...REFACTOR_PROOF_KEYS, 'runner_receipt_sha256', 'digest_sha256', 'sha256']) {
      if (typeof obj[k] === 'string' && SHA256_HEX_RE.test(obj[k])) {
        registerDigest(obj[k], k === 'digest_sha256' || k === 'sha256' ? defaultKind : k);
      }
    }
    if (isPlainObject(obj.evidence_refs)) scanJsonObj(obj.evidence_refs, defaultKind);
    if (Array.isArray(obj.receipts)) scanJsonObj(obj.receipts, defaultKind);
    if (Array.isArray(obj.renders)) scanJsonObj(obj.renders, 'faber_render_sha256');
    if (Array.isArray(obj.entries)) scanJsonObj(obj.entries, defaultKind);
  };

  const latestBySig = new Map();
  const anonEntries = [];

  const scanJsonlFile = (absFile, label) => {
    let raw;
    try {
      raw = fs.readFileSync(absFile, 'utf8');
    } catch (err) {
      errors.push(`Evidence source "${label}" unreadable (${err.message})`);
      return;
    }
    const lines = raw.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) continue;
      let entry;
      try {
        entry = JSON.parse(line);
      } catch (err) {
        errors.push(`${label}:${i + 1}: invalid JSONL (${err.message})`);
        continue;
      }
      const vr = validateReceiptEntry(entry);
      if (!vr.ok) {
        errors.push(`${label}:${i + 1}: invalid receipt (${vr.errors.join('; ')})`);
        continue;
      }
      if (typeof entry.semantic_signature_sha256 === 'string') {
        latestBySig.set(entry.semantic_signature_sha256, entry);
      } else {
        anonEntries.push(entry);
      }
    }
  };

  const loadTarget = (p, kind) => {
    if (!p) return;
    const abs = path.resolve(p);
    let st;
    try {
      st = fs.lstatSync(abs);
    } catch (err) {
      errors.push(`Evidence source "${p}" missing or unreadable (${err.message})`);
      return;
    }
    if (st.isSymbolicLink()) {
      errors.push(`Evidence source "${p}" symlink rejected`);
      return;
    }
    if (st.isFile()) {
      if (abs.endsWith('.jsonl')) {
        scanJsonlFile(abs, p);
      } else {
        const loaded = readJsonSafe(abs, p, { requireObject: false });
        if (!loaded.ok) errors.push(loaded.error);
        else scanJsonObj(loaded.value, kind);
      }
    } else if (st.isDirectory()) {
      const inv = inventoryRepo(abs, { topLevelIgnore: new Set(), alwaysIgnore: new Set() });
      for (const f of inv.files.sort(cmpCodeUnit)) {
        if (f.endsWith('.jsonl')) {
          scanJsonlFile(f, f);
          continue;
        }
        if (!f.endsWith('.json')) continue;
        const loaded = readJsonSafe(f, f, { requireObject: false });
        if (!loaded.ok) errors.push(loaded.error);
        else scanJsonObj(loaded.value, kind);
      }
    }
  };

  loadTarget(receiptsPath, 'runner_receipt_sha256');
  for (const entry of [...latestBySig.values(), ...anonEntries]) {
    if (entry.status === 'pass') scanJsonObj(entry, 'runner_receipt_sha256');
  }
  latestBySig.clear();
  anonEntries.length = 0;
  loadTarget(faberEvidencePath, 'faber_render_sha256');
  for (const entry of [...latestBySig.values(), ...anonEntries]) {
    if (entry.status === 'pass') scanJsonObj(entry, 'faber_render_sha256');
  }
  return { supplied, digests, errors };
}

/** Verify a `refactor_verified` event's output-hash proofs against external receipts/evidence. */
export function verifyRefactorEventProofs(event, evidenceIndex, { strict = false } = {}) {
  const refs = isPlainObject(event?.evidence_refs) ? event.evidence_refs : null;
  if (!refs) return { ok: false, error: 'ERR_REFACTOR_MISSING_PROOF: missing evidence_refs' };
  const presentKeys = REFACTOR_PROOF_KEYS.filter((k) => refs[k] !== undefined && refs[k] !== null);
  if (presentKeys.length === 0) {
    return { ok: false, error: 'ERR_REFACTOR_MISSING_PROOF: at least one output hash required in evidence_refs' };
  }
  for (const k of presentKeys) {
    if (typeof refs[k] !== 'string' || !SHA256_HEX_RE.test(refs[k])) {
      return { ok: false, error: `ERR_REFACTOR_HASH_MISMATCH: invalid sha256 for evidence_refs.${k}` };
    }
  }
  // Optional embedded expected hash comparison (e.g. direct mismatch check in unit/replay verification).
  if (isPlainObject(event.expected_evidence_refs)) {
    for (const k of presentKeys) {
      const exp = event.expected_evidence_refs[k];
      if (typeof exp === 'string' && exp !== refs[k]) {
        return { ok: false, error: `ERR_REFACTOR_HASH_MISMATCH: evidence_refs.${k} (${refs[k]}) !== expected (${exp})` };
      }
    }
  }
  if (evidenceIndex?.supplied || strict) {
    if (!evidenceIndex?.supplied && strict) {
      return { ok: false, error: 'ERR_REFACTOR_MISSING_PROOF: strict verification requires --receipts or --faber-evidence matching refactor_verified hashes' };
    }
    for (const k of presentKeys) {
      const kinds = evidenceIndex.digests.get(refs[k]);
      if (!kinds || !kinds.has(k)) {
        return { ok: false, error: `ERR_REFACTOR_HASH_MISMATCH: evidence_refs.${k} (${refs[k]}) not found with matching proof kind "${k}" in verified receipts/Faber evidence` };
      }
    }
  }
  return { ok: true, error: null };
}

/** Load and validate every journal event under `.spina/journal/`. */
export function loadJournalEvents(repoRoot, config = null, { today = new Date().toISOString().slice(0, 10) } = {}) {
  const dirRel = journalRelDir(config);
  const dirAbs = path.join(repoRoot, dirRel);
  const events = [];
  const errors = [];
  if (!fs.existsSync(dirAbs)) {
    return { ok: true, dir_rel: dirRel, exists: false, events, dup_idempotency: 0, schema_valid: true, errors };
  }
  try {
    assertNoSymlinkEscape(repoRoot, dirAbs);
  } catch (err) {
    return { ok: false, dir_rel: dirRel, exists: true, events, dup_idempotency: 0, schema_valid: false, errors: [err.message] };
  }
  const inv = inventoryRepo(dirAbs, { topLevelIgnore: new Set(), alwaysIgnore: new Set() });
  if (inv.symlinks.length > 0) {
    errors.push(`INV_JOURNAL_APPEND_ONLY: symlink rejected in ${dirRel}/`);
    return { ok: false, dir_rel: dirRel, exists: true, events, dup_idempotency: 0, schema_valid: false, errors };
  }
  errors.push(...inv.readErrors);

  const seenIds = new Map();
  const seenKeys = new Map();
  let dupIdempotency = 0;
  let schemaValid = true;
  let existingPermanentCount = 0;

  for (const abs of inv.files.sort(cmpCodeUnit)) {
    if (!abs.endsWith('.json')) continue;
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    const loaded = readJsonSafe(abs, rel, { rejectDuplicateKeys: true });
    if (!loaded.ok) {
      schemaValid = false;
      errors.push(`INV_JOURNAL_APPEND_ONLY: ${loaded.error}`);
      continue;
    }
    const ev = loaded.value;
    const vr = validateJournalEventSchema(ev, config, { today, existingPermanentCount });
    if (!vr.ok) {
      schemaValid = false;
      for (const e of vr.errors) errors.push(`INV_JOURNAL_APPEND_ONLY (${rel}): ${e.code}: ${e.message}`);
    }
    if (typeof ev.event_id === 'string') {
      const expectedBase = `${ev.event_id}.json`;
      if (path.posix.basename(rel) !== expectedBase) {
        schemaValid = false;
        errors.push(`INV_JOURNAL_APPEND_ONLY (${rel}): filename must equal "${expectedBase}"`);
      }
      const ym = `${ev.event_id.slice(0, 4)}-${ev.event_id.slice(4, 6)}`;
      const expectedPath = `${dirRel}/${ym}/${expectedBase}`;
      if (rel !== expectedPath) {
        schemaValid = false;
        errors.push(`INV_JOURNAL_APPEND_ONLY (${rel}): expected partitioned path "${expectedPath}"`);
      }
      if (seenIds.has(ev.event_id)) {
        dupIdempotency++;
        errors.push(`INV_JOURNAL_APPEND_ONLY: duplicate event_id "${ev.event_id}" (${seenIds.get(ev.event_id)} vs ${rel})`);
      } else {
        seenIds.set(ev.event_id, rel);
      }
    }
    if (typeof ev.idempotency_key === 'string') {
      if (seenKeys.has(ev.idempotency_key)) {
        dupIdempotency++;
        errors.push(`INV_JOURNAL_APPEND_ONLY: duplicate idempotency_key "${ev.idempotency_key}" (${seenKeys.get(ev.idempotency_key)} vs ${rel})`);
      } else {
        seenKeys.set(ev.idempotency_key, rel);
      }
    }
    if (ev.kind === 'platform_variance' && ev.permanent === true) existingPermanentCount++;
    events.push({ ...ev, _path: rel });
  }

  return {
    ok: errors.length === 0,
    dir_rel: dirRel,
    exists: true,
    events: events.sort((a, b) => cmpCodeUnit(a.event_id ?? '', b.event_id ?? '')),
    dup_idempotency: dupIdempotency,
    schema_valid: schemaValid,
    errors,
  };
}

function collectJournalMutations(repoRoot, dirRel, { base, head = 'HEAD', includeWorkingTree = false }) {
  const env = cleanGitEnv();
  const modified = [];
  const deleted = [];
  const added = [];
  if (base) {
    try {
      const baseSha = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--verify', `${base}^{commit}`], {
        env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
      }).trim();
      const headSha = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--verify', `${head}^{commit}`], {
        env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
      }).trim();
      const raw = execFileSync(
        'git',
        ['-C', repoRoot, '-c', 'diff.relative=false', 'diff', '--no-relative', '--no-renames', '--name-status', '-z', baseSha, headSha, '--', dirRel],
        { env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] },
      );
      const parts = raw.split('\0');
      for (let i = 0; i + 1 < parts.length; i += 2) {
        const st = parts[i][0];
        const f = parts[i + 1];
        if (st === 'A') added.push(f);
        else if (st === 'D') deleted.push(f);
        else if (st === 'M' || st === 'T' || st === 'U') modified.push(f);
      }
    } catch (err) {
      return { ok: false, error: `git diff failed for ${dirRel}: ${err.message}`, modified, deleted, added };
    }
  }
  if (includeWorkingTree) {
    try {
      const raw = execFileSync(
        'git',
        ['-C', repoRoot, 'status', '--porcelain=v1', '-z', '--untracked-files=all'],
        { env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] },
      );
      const inJournal = (p) => p === dirRel || p.startsWith(`${dirRel}/`);
      const parts = raw.split('\0');
      for (let i = 0; i < parts.length; i++) {
        const ent = parts[i];
        if (!ent || ent.length < 4) continue;
        const code = ent.slice(0, 2);
        const x = code[0];
        const y = code[1];
        const f = normPosix(ent.slice(3));
        if (x === 'R' || x === 'C' || y === 'R' || y === 'C') {
          const oldF = i + 1 < parts.length ? normPosix(parts[++i]) : null;
          if (oldF && (x === 'R' || y === 'R') && inJournal(oldF) && !deleted.includes(oldF)) {
            deleted.push(oldF);
          }
          if (inJournal(f) && !added.includes(f)) added.push(f);
          continue;
        }
        if (!inJournal(f)) continue;
        if (code === '??' || (x === 'A' && y !== 'D')) {
          if (!added.includes(f)) added.push(f);
        } else if (x === 'D' || y === 'D') {
          if (!deleted.includes(f)) deleted.push(f);
        } else if (code.includes('M') || code.includes('T') || code.includes('U')) {
          if (!modified.includes(f)) modified.push(f);
        }
      }
    } catch {}
  }
  return { ok: true, error: null, modified: [...new Set(modified)], deleted: [...new Set(deleted)], added: [...new Set(added)] };
}

function loadJournalEventsFromGit(repoRoot, config, ref, { today = new Date().toISOString().slice(0, 10) } = {}) {
  const dirRel = journalRelDir(config);
  const env = cleanGitEnv();
  const refRes = resolveCommit(repoRoot, ref, '--head', env);
  if (!refRes.ok) {
    return { ok: false, dir_rel: dirRel, exists: false, events: [], dup_idempotency: 0, schema_valid: false, errors: [`INV_JOURNAL_APPEND_ONLY: ${refRes.error}`] };
  }
  let listed = '';
  try {
    listed = execFileSync('git', ['-C', repoRoot, 'ls-tree', '-r', '-z', refRes.sha, '--', dirRel], {
      env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    return { ok: false, dir_rel: dirRel, exists: false, events: [], dup_idempotency: 0, schema_valid: false, errors: [`INV_JOURNAL_APPEND_ONLY: git ls-tree failed for ${dirRel} at ${refRes.sha.slice(0, 12)}: ${err.message}`] };
  }
  const recs = listed.split('\0').filter(Boolean);
  if (recs.length === 0) {
    return { ok: true, dir_rel: dirRel, exists: false, events: [], dup_idempotency: 0, schema_valid: true, errors: [] };
  }
  const errors = [];
  const jsonPaths = [];
  for (const rec of recs) {
    const tabIdx = rec.indexOf('\t');
    if (tabIdx === -1) continue;
    const [mode, type] = rec.slice(0, tabIdx).split(/\s+/);
    const rel = normPosix(rec.slice(tabIdx + 1));
    if (mode === '120000') {
      errors.push(`INV_JOURNAL_APPEND_ONLY: symlink rejected in ${dirRel}/ at ${refRes.sha.slice(0, 12)}: "${rel}"`);
      return { ok: false, dir_rel: dirRel, exists: true, events: [], dup_idempotency: 0, schema_valid: false, errors };
    }
    if (type === 'blob' && rel.endsWith('.json')) jsonPaths.push(rel);
  }
  let batch;
  try {
    batch = gitCatFileBatch(repoRoot, jsonPaths.sort(cmpCodeUnit).map((rel) => `${refRes.sha}:./${rel}`), { env });
  } catch (err) {
    return { ok: false, dir_rel: dirRel, exists: true, events: [], dup_idempotency: 0, schema_valid: false, errors: [`INV_JOURNAL_APPEND_ONLY: git cat-file --batch failed at ${refRes.sha.slice(0, 12)}: ${err.message}`] };
  }
  const events = [];
  const seenIds = new Map();
  const seenKeys = new Map();
  let dupIdempotency = 0;
  let schemaValid = true;
  let existingPermanentCount = 0;
  for (const rel of jsonPaths) {
    const spec = `${refRes.sha}:./${rel}`;
    const entry = batch.get(spec);
    if (!entry || !entry.exists || entry.type !== 'blob') {
      schemaValid = false;
      errors.push(`INV_JOURNAL_APPEND_ONLY (${rel}): unreadable git blob at ${refRes.sha.slice(0, 12)}`);
      continue;
    }
    let ev;
    try {
      ev = JSON.parse(entry.text);
    } catch (err) {
      schemaValid = false;
      errors.push(`INV_JOURNAL_APPEND_ONLY (${rel}): invalid JSON at ${refRes.sha.slice(0, 12)}: ${err.message}`);
      continue;
    }
    if (!isPlainObject(ev)) {
      schemaValid = false;
      errors.push(`INV_JOURNAL_APPEND_ONLY (${rel}): event must be a JSON object`);
      continue;
    }
    const vr = validateJournalEventSchema(ev, config, { today, existingPermanentCount });
    if (!vr.ok) {
      schemaValid = false;
      for (const e of vr.errors) errors.push(`INV_JOURNAL_APPEND_ONLY (${rel}): ${e.code}: ${e.message}`);
    }
    if (typeof ev.event_id === 'string') {
      const expectedBase = `${ev.event_id}.json`;
      if (path.posix.basename(rel) !== expectedBase) {
        schemaValid = false;
        errors.push(`INV_JOURNAL_APPEND_ONLY (${rel}): filename must equal "${expectedBase}"`);
      }
      const ym = `${ev.event_id.slice(0, 4)}-${ev.event_id.slice(4, 6)}`;
      const expectedPath = `${dirRel}/${ym}/${expectedBase}`;
      if (rel !== expectedPath) {
        schemaValid = false;
        errors.push(`INV_JOURNAL_APPEND_ONLY (${rel}): expected partitioned path "${expectedPath}"`);
      }
      if (seenIds.has(ev.event_id)) {
        dupIdempotency++;
        errors.push(`INV_JOURNAL_APPEND_ONLY: duplicate event_id "${ev.event_id}" (${seenIds.get(ev.event_id)} vs ${rel})`);
      } else {
        seenIds.set(ev.event_id, rel);
      }
    }
    if (typeof ev.idempotency_key === 'string') {
      if (seenKeys.has(ev.idempotency_key)) {
        dupIdempotency++;
        errors.push(`INV_JOURNAL_APPEND_ONLY: duplicate idempotency_key "${ev.idempotency_key}" (${seenKeys.get(ev.idempotency_key)} vs ${rel})`);
      } else {
        seenKeys.set(ev.idempotency_key, rel);
      }
    }
    if (ev.kind === 'platform_variance' && ev.permanent === true) existingPermanentCount++;
    events.push({ ...ev, _path: rel });
  }
  return {
    ok: errors.length === 0,
    dir_rel: dirRel,
    exists: true,
    events: events.sort((a, b) => cmpCodeUnit(a.event_id ?? '', b.event_id ?? '')),
    dup_idempotency: dupIdempotency,
    schema_valid: schemaValid,
    errors,
  };
}

/** Check INV_JOURNAL_APPEND_ONLY (immutable history + valid schema + unique idempotency keys). */
export function checkJournalAppendOnly(repoRoot, config, { base = null, head = 'HEAD', includeWorkingTree = false, mode = 'dev', today = new Date().toISOString().slice(0, 10) } = {}) {
  if (!config?.journal?.enabled) {
    return {
      invariant: 'INV_JOURNAL_APPEND_ONLY',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: '[journal] not enabled in spina.toml',
      errors: [],
      added: [],
      modified: [],
      deleted: [],
      event_count: 0,
    };
  }
  const dirRel = journalRelDir(config);
  const errors = [];
  if (!base && (mode === 'release' || Boolean(config.journal.strict))) {
    errors.push('INV_JOURNAL_APPEND_ONLY: --base <ref> is required when [journal] is enabled in release or strict mode');
  }
  const mut = collectJournalMutations(repoRoot, dirRel, { base, head, includeWorkingTree });
  const loaded = (!includeWorkingTree && head !== 'HEAD')
    ? loadJournalEventsFromGit(repoRoot, config, head, { today })
    : loadJournalEvents(repoRoot, config, { today });
  if (!mut.ok) errors.push(`INV_JOURNAL_APPEND_ONLY: ${mut.error}`);
  for (const f of mut.modified) {
    errors.push(`INV_JOURNAL_APPEND_ONLY: historical journal event modified: "${f}" (events are immutable)`);
  }
  for (const f of mut.deleted) {
    errors.push(`INV_JOURNAL_APPEND_ONLY: historical journal event deleted: "${f}" (events are immutable)`);
  }
  errors.push(...loaded.errors);

  const verdictCode = journalAppendOnlyVerdict(
    mut.modified.length,
    mut.deleted.length,
    loaded.schema_valid ? 1 : 0,
    loaded.dup_idempotency,
  );
  const ok = verdictCode === 0 && mut.ok && errors.length === 0;
  return {
    invariant: 'INV_JOURNAL_APPEND_ONLY',
    ok,
    verdict: ok ? 'PASS' : 'FAIL',
    verdict_code: verdictCode,
    dir: dirRel,
    event_count: loaded.events.length,
    added: mut.added,
    modified: mut.modified,
    deleted: mut.deleted,
    events: loaded.events,
    errors,
  };
}

/** Collect commit messages across `base..head` to enforce INV_NO_FAKE_WAIVER trailer bans. */
export function collectCommitMessages(repoRoot, base, head = 'HEAD') {
  if (!base) return { ok: true, messages: [] };
  const env = cleanGitEnv();
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'log', '--format=%B%x00', `${base}..${head}`], {
      env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { ok: true, messages: out.split('\0').map((s) => s.trim()).filter(Boolean) };
  } catch (err) {
    return { ok: false, error: `git log failed: ${err.message}`, messages: [] };
  }
}

/** Evaluate INV_NO_FAKE_WAIVER over commit trailers and variance events. */
export function checkNoFakeWaiver(repoRoot, config, {
  base = null,
  head = 'HEAD',
  journalEvents = null,
  addedJournalPaths = null,
  diffFacts = null,
  commitMessages = null,
  ownershipGraph = null,
  mode = 'dev',
  today = new Date().toISOString().slice(0, 10),
} = {}) {
  if (!config?.journal?.enabled && !config?.ownership?.enabled) {
    return {
      invariant: 'INV_NO_FAKE_WAIVER',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: '[journal]/[ownership] not enabled in spina.toml',
      violations: [],
      errors: [],
    };
  }
  const errors = [];
  const violations = [];
  if (config?.journal?.enabled && !base && commitMessages === null && (mode === 'release' || Boolean(config.journal.strict))) {
    errors.push('INV_NO_FAKE_WAIVER: --base <ref> is required when [journal] is enabled in release or strict mode (commit trailer check cannot be skipped)');
  }
  const msgs = commitMessages !== null ? { ok: true, messages: commitMessages } : collectCommitMessages(repoRoot, base, head);
  let hasTrailer = 0;
  if (!msgs.ok) {
    errors.push(`INV_NO_FAKE_WAIVER: ${msgs.error}`);
  } else if (!config?.governance?.allow_commit_trailers) {
    const tr = rejectBannedCommitTrailers(msgs.messages);
    if (!tr.ok) {
      hasTrailer = 1;
      for (const v of tr.violations) {
        violations.push(v);
        errors.push(`INV_NO_FAKE_WAIVER: ${v.code}: ${v.message} (${v.line})`);
      }
    }
  }

  const events = journalEvents ?? loadJournalEvents(repoRoot, config, { today }).events;
  const addedSet = addedJournalPaths
    ? new Set(addedJournalPaths)
    : (base ? new Set(collectJournalMutations(repoRoot, journalRelDir(config), { base, head, includeWorkingTree: mode === 'dev' }).added) : null);
  const maxBudget = config?.governance?.max_permanent_variances ?? DEFAULT_MAX_PERMANENT_VARIANCES;
  let permCount = 0;
  for (const ev of events) {
    if (ev.kind !== 'platform_variance') continue;
    if (ev.permanent === true) permCount++;
    const isNewInDiff = addedSet ? addedSet.has(ev._path) : false;
    // Never validate a historical variance against unrelated future diff facts.
    const diffObj = isNewInDiff ? (diffFacts ?? ev.diff_facts ?? null) : (ev.diff_facts ?? null);
    let capabilityScope = ev.capability_scope ?? null;
    if (!capabilityScope && ownershipGraph?.capabilities && Array.isArray(ev.capability_ids)) {
      const scopes = ev.capability_ids.map((id) => ownershipGraph.capabilities.get(id)?.scope).filter(Boolean);
      if (scopes.includes('cross_platform')) capabilityScope = 'cross_platform';
      else if (scopes.length > 0) capabilityScope = scopes[0];
    }
    const vr = validateJournalEventSchema(ev, config, {
      today,
      diff: diffObj,
      capabilityScope,
      existingPermanentCount: ev.permanent === true ? Math.max(0, permCount - 1) : permCount,
    });
    const hasAddRemove = diffObj && ADD_REMOVE_KEYS.some((k) => Number(diffObj[k] ?? 0) > 0) ? 1 : 0;
    const hasContractEdit = diffObj && (
      (Array.isArray(diffObj.changed_files) && diffObj.changed_files.some((f) => LOCKED_CONTRACT_RE.test(f)))
    ) || (isPlainObject(ev.input_blobs) && Object.keys(ev.input_blobs).some((f) => LOCKED_CONTRACT_RE.test(f))) ? 1 : 0;
    const isBoundaryOk = vr.errors.some((e) => e.code === 'ERR_INVALID_OS_BOUNDARY') ? 0 : 1;
    const chromeFail = vr.errors.some((e) => e.code === 'ERR_VARIANCE_CHROME_CROSS_PLATFORM') ? 1 : 0;
    const tuiFail = vr.errors.some((e) => e.code === 'ERR_VARIANCE_TUI_NON_PIXEL') ? 1 : 0;
    const expFail = vr.errors.some((e) => e.code === 'ERR_VARIANCE_EXPIRY' || e.code === 'ERR_VARIANCE_APPROVER' || e.code === 'ERR_VARIANCE_MISSING_PERMANENT') ? 0 : 1;
    const budgetOk = permCount <= maxBudget ? 1 : 0;

    const code = fakeWaiverVerdict(hasTrailer, isBoundaryOk, hasAddRemove, hasContractEdit, chromeFail, tuiFail, expFail, budgetOk);
    if (code !== 0 || !vr.ok) {
      for (const e of vr.errors) {
        violations.push({ event_id: ev.event_id, code: e.code, message: e.message });
        errors.push(`INV_NO_FAKE_WAIVER (${ev.event_id}): ${e.code}: ${e.message}`);
      }
      if (budgetOk === 0 && !vr.errors.some((e) => e.code === 'ERR_VARIANCE_BUDGET')) {
        errors.push(`INV_NO_FAKE_WAIVER (${ev.event_id}): ERR_VARIANCE_BUDGET: ${permCount} > ${maxBudget}`);
      }
    }
  }

  return {
    invariant: 'INV_NO_FAKE_WAIVER',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    mode,
    violations,
    errors,
  };
}

/**
 * Deterministic fold over append-only journal events -> derived projection + SLA/worklist state.
 * Immune to git merge order; enforces causal `closes_events` DAG monotonicity.
 */
export function projectJournal(repoRoot, config, {
  events = null,
  receiptsPath = null,
  faberEvidencePath = null,
  strict = null,
  now = new Date(),
  deterministic = false,
  writeCache = false,
} = {}) {
  const nowDate = now instanceof Date ? now : new Date(now);
  const todayIso = nowDate.toISOString().slice(0, 10);
  const loaded = events !== null ? { events, errors: [] } : loadJournalEvents(repoRoot, config, { today: todayIso });
  const evList = loaded.events;
  const sorted = [...evList].sort((a, b) => cmpCodeUnit(a.event_id ?? '', b.event_id ?? ''));
  const evidenceIdx = loadExternalEvidenceDigests({ receiptsPath, faberEvidencePath });
  const errors = [...loaded.errors, ...evidenceIdx.errors];
  const strictProofs = strict === null ? Boolean(config?.journal?.strict) : Boolean(strict);

  const uiChanges = sorted.filter((e) => e.kind === 'ui_change');
  const closures = sorted.filter((e) => e.kind === 'platform_closure');
  const variances = sorted.filter((e) => e.kind === 'platform_variance');
  const refactors = sorted.filter((e) => e.kind === 'refactor_verified');

  // Verify every refactor_verified event against external receipts/evidence (fails closed when strict or supplied).
  for (const rf of refactors) {
    const check = verifyRefactorEventProofs(rf, evidenceIdx, { strict: strictProofs });
    if (!check.ok) errors.push(`${rf.event_id}: ${check.error}`);
  }

  const byPlatform = Object.fromEntries(
    (config?.platforms ?? ALL_PLATFORMS).map((p) => [p, { open_obligations: [], wip_count: 0, overdue_count: 0 }]),
  );
  const openObligations = [];
  const closedObligations = [];
  const missingVisualProofs = [];

  for (const ev of uiChanges) {
    const reqByCap = isPlainObject(ev.required_by_capability) ? ev.required_by_capability : null;
    const pairs = [];
    if (reqByCap) {
      for (const [capId, plats] of Object.entries(reqByCap).sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
        for (const plat of (Array.isArray(plats) ? plats : [])) pairs.push([plat, capId]);
      }
    } else {
      const reqPlatforms = Array.isArray(ev.required_platforms) ? ev.required_platforms : [];
      const capIds = Array.isArray(ev.capability_ids) && ev.capability_ids.length > 0 ? ev.capability_ids : ['DESIGN_SYSTEM'];
      for (const plat of reqPlatforms) {
        for (const capId of capIds) pairs.push([plat, capId]);
      }
    }
    const tier = ev.sla_tier ?? 'P1-Consumer';
    const hardDays = resolveSlaDays(tier, config);
    const createdMs = Date.parse(ev.created_at);
    const dueIso = typeof ev.due_at === 'string'
      ? ev.due_at
      : new Date(createdMs + hardDays * 86400000).toISOString();
    const overdue = nowDate.getTime() > Date.parse(dueIso);

    for (const [plat, capId] of pairs) {
      let closingEvent = null;
      for (const cl of closures) {
        const cites = Array.isArray(cl.closes_events) && cl.closes_events.includes(ev.event_id) ? 1 : 0;
        const pMatch = Array.isArray(cl.origin_platforms) && cl.origin_platforms.includes(plat) ? 1 : 0;
        const cMatch = Array.isArray(cl.capability_ids) && cl.capability_ids.includes(capId) ? 1 : 0;
        const evidenceOk = isPlainObject(cl.view_blobs) && Object.keys(cl.view_blobs).length > 0 ? 1 : 0;
        if (obligationClosedByClosure(1, pMatch, cMatch, cites, evidenceOk) === 1) {
          closingEvent = cl;
          break;
        }
      }
      if (!closingEvent) {
        for (const vr of variances) {
          const cites = Array.isArray(vr.closes_events) && vr.closes_events.includes(ev.event_id) ? 1 : 0;
          const targets = Array.isArray(vr.target_platforms) ? vr.target_platforms : (Array.isArray(vr.origin_platforms) ? vr.origin_platforms : []);
          const pMatch = targets.includes(plat) ? 1 : 0;
          const cMatch = Array.isArray(vr.capability_ids) && vr.capability_ids.includes(capId) ? 1 : 0;
          if (obligationClosedByClosure(1, pMatch, cMatch, cites, 1) === 1) {
            closingEvent = vr;
            break;
          }
        }
      }
      if (closingEvent) {
        closedObligations.push({
          event_id: ev.event_id,
          platform: plat,
          capability_id: capId,
          closed_by: closingEvent.event_id,
          closed_kind: closingEvent.kind,
          capability_ids: [capId],
        });
        if (closingEvent.kind === 'platform_closure') {
          const faberHash = closingEvent.evidence_refs?.faber_render_sha256 ?? null;
          if (!faberHash || (evidenceIdx.supplied && !evidenceIdx.digests.get(faberHash)?.has('faber_render_sha256'))) {
            missingVisualProofs.push({ event_id: closingEvent.event_id, platform: plat, capability_id: capId, capability_ids: [capId], faber_render_sha256: faberHash });
          }
        }
      } else {
        const entry = {
          event_id: ev.event_id,
          platform: plat,
          capability_id: capId,
          capability_ids: [capId],
          taxonomy: ev.taxonomy ?? [],
          origin_platforms: ev.origin_platforms ?? [],
          origin_input_blobs: ev.input_blobs ?? {},
          spec_refs: ev.spec_refs ?? [],
          summary: ev.summary,
          sla_tier: tier,
          due_at: dueIso,
          overdue,
        };
        openObligations.push(entry);
        if (!byPlatform[plat]) byPlatform[plat] = { open_obligations: [], wip_count: 0, overdue_count: 0 };
        byPlatform[plat].open_obligations.push(entry);
        byPlatform[plat].wip_count++;
        if (overdue) byPlatform[plat].overdue_count++;
      }
    }
  }

  const expiringVariances = [];
  const expiredVariances = [];
  for (const vr of variances) {
    if (vr.permanent === false && isStrictIsoDate(vr.review_by)) {
      const daysLeft = daysBetweenIso(todayIso, vr.review_by);
      if (daysLeft < 0) expiredVariances.push({ event_id: vr.event_id, review_by: vr.review_by, days_left: daysLeft, os_boundary: vr.os_boundary });
      else if (daysLeft <= 14) expiringVariances.push({ event_id: vr.event_id, review_by: vr.review_by, days_left: daysLeft, os_boundary: vr.os_boundary });
    }
  }

  const eventsStatus = Object.fromEntries(
    uiChanges.map((ev) => {
      const openPlats = [...new Set(openObligations.filter((o) => o.event_id === ev.event_id).map((o) => o.platform))].sort(cmpCodeUnit);
      return [ev.event_id, { status: openPlats.length === 0 ? 'CLOSED' : 'OPEN', open_platforms: openPlats }];
    }),
  );

  const projection = {
    ok: errors.length === 0,
    ...(deterministic ? {} : { generated_at: nowDate.toISOString() }),
    event_count: sorted.length,
    counts: {
      ui_changes: uiChanges.length,
      closures: closures.length,
      variances: variances.length,
      refactors: refactors.length,
      open_obligations: openObligations.length,
      closed_obligations: closedObligations.length,
      overdue_obligations: openObligations.filter((o) => o.overdue).length,
      expiring_variances: expiringVariances.length,
      expired_variances: expiredVariances.length,
      missing_visual_proofs: missingVisualProofs.length,
    },
    events_status: eventsStatus,
    open_obligations: openObligations,
    closed_obligations: closedObligations,
    by_platform: byPlatform,
    expiring_variances: expiringVariances,
    expired_variances: expiredVariances,
    missing_visual_proofs: missingVisualProofs,
    errors,
  };

  if (writeCache && projection.ok) {
    const outPath = path.join(repoRoot, cacheRelDir(config), 'projection.json');
    assertNoSymlinkEscape(repoRoot, outPath);
    writeFileAtomicExcl(outPath, JSON.stringify(projection, null, 2) + '\n');
    projection.cache_path = `${cacheRelDir(config)}/projection.json`;
  }
  return projection;
}

/**
 * Evaluate INV_UI_CHANGE_ACCOUNTED: every non-noise UI/UX change in `base..head`
 * must be covered by same-diff multi-platform update, new `ui_change` journal event,
 * valid `platform_variance`, or verified `refactor_verified` output-hash proof.
 */
export function checkUiChangeAccounted(repoRoot, config, {
  base = null,
  head = 'HEAD',
  includeWorkingTree = false,
  mode = 'dev',
  classification = null,
  addedJournalPaths = null,
  journalEvents = null,
  receiptsPath = null,
  faberEvidencePath = null,
  ownershipGraph = null,
} = {}) {
  if (!config?.journal?.enabled) {
    return {
      invariant: 'INV_UI_CHANGE_ACCOUNTED',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: '[journal] not enabled in spina.toml',
      unaccounted: [],
      errors: [],
    };
  }
  if (!base) {
    if (mode === 'release' || Boolean(config.journal.strict)) {
      return {
        invariant: 'INV_UI_CHANGE_ACCOUNTED',
        ok: false,
        verdict: 'FAIL',
        unaccounted: [],
        errors: ['INV_UI_CHANGE_ACCOUNTED: --base <ref> is required when [journal] is enabled in release or strict mode'],
      };
    }
    return {
      invariant: 'INV_UI_CHANGE_ACCOUNTED',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no --base ref supplied (pass --base <ref> for diff accounting)',
      unaccounted: [],
      errors: [],
    };
  }
  const cls = classification ?? runClassify(repoRoot, config, { base, head, includeWorkingTree, ownershipGraph });
  const errors = [...cls.errors];
  const dirRel = journalRelDir(config);
  const addedSet = new Set(
    addedJournalPaths ?? collectJournalMutations(repoRoot, dirRel, { base, head, includeWorkingTree }).added,
  );
  const allEvents = journalEvents ?? loadJournalEvents(repoRoot, config).events;
  const newEvents = allEvents.filter((ev) => addedSet.has(ev._path));
  const evidenceIdx = loadExternalEvidenceDigests({ receiptsPath, faberEvidencePath });
  errors.push(...evidenceIdx.errors);

  const unaccounted = [];
  for (const obl of cls.obligations) {
    const isNoiseOrExempt = 0;
    const allPlatformsUpdated = obl.required_platforms.length === 0 ? 1 : 0;
    const hasUiChange = newEvents.some((ev) => {
      if (ev.kind !== 'ui_change') return false;
      if (!ev.capability_ids.includes(obl.capability_id)) return false;
      const capPlats = isPlainObject(ev.required_by_capability)
        ? ev.required_by_capability[obl.capability_id]
        : ev.required_platforms;
      const covered = new Set(Array.isArray(capPlats) ? capPlats : []);
      return obl.required_platforms.every((p) => covered.has(p));
    }) ? 1 : 0;
    const hasValidVariance = newEvents.some((ev) => {
      if (ev.kind !== 'platform_variance') return false;
      if (!ev.capability_ids.includes(obl.capability_id)) return false;
      return validateJournalEventSchema(ev, config, { diff: cls.diff_facts, capabilityScope: obl.scope }).ok;
    }) ? 1 : 0;
    const hasVerifiedRefactor = newEvents.some((ev) => {
      if (ev.kind !== 'refactor_verified') return false;
      if (!ev.capability_ids.includes(obl.capability_id)) return false;
      return verifyRefactorEventProofs(ev, evidenceIdx, { strict: mode === 'release' || Boolean(config.journal.strict) }).ok;
    }) ? 1 : 0;

    if (changeAccountedVerdict(isNoiseOrExempt, allPlatformsUpdated, hasUiChange, hasValidVariance, hasVerifiedRefactor) !== 0) {
      unaccounted.push(obl);
      errors.push(
        `INV_UI_CHANGE_ACCOUNTED: unaccounted UI/UX change on capability "${obl.capability_id}" `
        + `(missing platforms: [${obl.required_platforms.join(', ')}]; run \`spina record --base ${base} --summary "..."\`)`,
      );
    }
  }

  return {
    invariant: 'INV_UI_CHANGE_ACCOUNTED',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    has_ui_change: cls.has_ui_change,
    obligations_checked: cls.obligations.length,
    new_events_count: newEvents.length,
    unaccounted,
    errors,
  };
}

/** Implement `spina record` — classify diff and append an immutable idempotent journal event. */
export function recordJournalEvent(repoRoot, config, {
  base,
  head = 'HEAD',
  includeWorkingTree = true,
  kind = 'ui_change',
  summary,
  capabilityIds = null,
  originPlatforms = null,
  closesEvents = [],
  osBoundary = null,
  permanent = false,
  reviewBy = null,
  approver = null,
  evidenceRefs = {},
  trackingRef = null,
  dryRun = false,
  now = new Date(),
} = {}) {
  if (!summary || String(summary).trim().length < 8) {
    return { ok: false, errors: ['spina record requires --summary with at least 8 characters'] };
  }
  const env = cleanGitEnv();
  const cls = runClassify(repoRoot, config, { base, head, includeWorkingTree });
  if (!cls.ok) return { ok: false, errors: cls.errors };

  const SLA_TIER_RANK = { 'P0-MVP': 0, 'P1-Consumer': 1, 'P2-Polish': 2 };
  const primary = cls.obligations[0] ?? null;
  const strictestTier = cls.obligations.length > 0
    ? cls.obligations.reduce((best, o) => {
        const t = o.tier ?? 'P1-Consumer';
        return (SLA_TIER_RANK[t] ?? 1) < (SLA_TIER_RANK[best] ?? 1) ? t : best;
      }, cls.obligations[0].tier ?? 'P1-Consumer')
    : 'P1-Consumer';
  const unionTax = cls.obligations.length > 0
    ? [...new Set(cls.obligations.flatMap((o) => o.taxonomy ?? []))].sort(cmpCodeUnit)
    : ['flow_interaction'];
  const resolvedCaps = capabilityIds?.length
    ? [...new Set(capabilityIds)].sort(cmpCodeUnit)
    : (cls.obligations.length > 0 ? [...new Set(cls.obligations.map((o) => o.capability_id))].sort(cmpCodeUnit) : ['DESIGN_SYSTEM']);
  const resolvedOrigin = originPlatforms?.length
    ? [...new Set(originPlatforms)].sort(cmpCodeUnit)
    : (cls.changed_platforms.length > 0 ? cls.changed_platforms : [config.platforms[0]]);
  const resolvedTax = kind === 'platform_variance'
    ? [...new Set([...(cls.obligations.length > 0 ? unionTax : ['visual_tokens']), 'platform_variance'])].sort(cmpCodeUnit)
    : unionTax;
  const inputFiles = cls.diff_facts?.changed_files ?? [];
  const inputBlobs = hashInputBlobs(repoRoot, inputFiles);
  const nowDate = now instanceof Date ? now : new Date(now);
  const eventId = generateEventId(nowDate);
  const idempKey = computeIdempotencyKey({
    kind,
    capability_ids: resolvedCaps,
    origin_platforms: resolvedOrigin,
    taxonomy: resolvedTax,
    input_blobs: inputBlobs,
    closes_events: closesEvents,
  });

  const existing = loadJournalEvents(repoRoot, config);
  const dup = existing.events.find((e) => e.idempotency_key === idempKey);
  if (dup) {
    return { ok: true, idempotent_skip: true, event: dup, path: dup._path, errors: [] };
  }

  const tier = strictestTier;
  const dueAt = new Date(nowDate.getTime() + resolveSlaDays(tier, config) * 86400000).toISOString();
  const reqPlats = [...new Set(cls.obligations.flatMap((o) => o.required_platforms))].sort(cmpCodeUnit);
  const autoExempt = Object.assign({}, ...cls.obligations.map((o) => o.auto_exempt_platforms ?? {}));

  const event = {
    schema_version: 1,
    event_id: eventId,
    idempotency_key: idempKey,
    kind,
    created_at: nowDate.toISOString(),
    origin_tree_sha: computeTreeSha(repoRoot, env),
    origin_platforms: resolvedOrigin,
    capability_ids: resolvedCaps,
    summary: String(summary).trim(),
    ...(trackingRef ? { tracking_ref: String(trackingRef) } : {}),
  };

  if (kind === 'ui_change') {
    event.taxonomy = resolvedTax;
    event.spec_refs = [...new Set(cls.obligations.flatMap((o) => o.spec_refs ?? []))].sort(cmpCodeUnit);
    event.required_platforms = reqPlats;
    if (cls.obligations.length > 0) {
      event.required_by_capability = Object.fromEntries(
        cls.obligations.map((o) => [o.capability_id, [...o.required_platforms].sort(cmpCodeUnit)]),
      );
    }
    event.auto_exempt_platforms = autoExempt;
    event.input_blobs = inputBlobs;
    event.sla_tier = tier;
    event.due_at = dueAt;
  } else if (kind === 'platform_closure') {
    event.closes_events = [...new Set(closesEvents)].sort(cmpCodeUnit);
    event.view_blobs = inputBlobs;
    event.evidence_refs = evidenceRefs;
  } else if (kind === 'platform_variance') {
    event.taxonomy = resolvedTax;
    event.os_boundary = osBoundary;
    event.capability_scope = cls.obligations.some((o) => o.scope === 'cross_platform')
      ? 'cross_platform'
      : (primary?.scope ?? 'cross_platform');
    event.permanent = Boolean(permanent);
    if (!permanent && reviewBy) event.review_by = reviewBy;
    if (permanent && approver) event.approver = approver;
    if (closesEvents.length > 0) event.closes_events = [...new Set(closesEvents)].sort(cmpCodeUnit);
    event.input_blobs = inputBlobs;
    event.changed_token_groups = cls.diff_facts?.changed_token_groups ?? [];
    event.diff_facts = cls.diff_facts;
  } else if (kind === 'refactor_verified') {
    event.input_blobs = inputBlobs;
    event.evidence_refs = evidenceRefs;
  }

  const vr = validateJournalEventSchema(event, config, {
    today: nowDate.toISOString().slice(0, 10),
    diff: cls.diff_facts,
    capabilityScope: event.capability_scope ?? primary?.scope ?? null,
    existingPermanentCount: existing.events.filter((e) => e.kind === 'platform_variance' && e.permanent === true).length,
  });
  if (!vr.ok) {
    return { ok: false, errors: vr.errors.map((e) => `${e.code}: ${e.message}`), event };
  }

  const ym = `${eventId.slice(0, 4)}-${eventId.slice(4, 6)}`;
  const relPath = `${journalRelDir(config)}/${ym}/${eventId}.json`;
  if (!dryRun) {
    const absPath = path.join(repoRoot, relPath);
    assertNoSymlinkEscape(repoRoot, absPath);
    writeFileAtomicExcl(absPath, JSON.stringify(event, null, 2) + '\n');
  }
  return { ok: true, idempotent_skip: false, dry_run: Boolean(dryRun), path: relPath, event, errors: [] };
}

/** Implement `spina drift [--emit-worklist] [--out <file>]`. */
export function runDrift(repoRoot, config, {
  emitWorklist = false,
  outPath = null,
  receiptsPath = null,
  faberEvidencePath = null,
  now = new Date(),
  mode = 'dev',
} = {}) {
  const loaded = loadJournalEvents(repoRoot, config, { today: (now instanceof Date ? now : new Date(now)).toISOString().slice(0, 10) });
  const proj = projectJournal(repoRoot, config, {
    events: loaded.events,
    receiptsPath,
    faberEvidencePath,
    now,
    writeCache: false,
  });
  const errors = [...loaded.errors, ...proj.errors];

  const wipBreaches = [];
  for (const [plat, info] of Object.entries(proj.by_platform)) {
    const countsByTier = new Map();
    for (const o of info.open_obligations) {
      const t = o.sla_tier ?? 'P1-Consumer';
      countsByTier.set(t, (countsByTier.get(t) ?? 0) + 1);
    }
    for (const [tier, count] of [...countsByTier.entries()].sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
      const maxOpen = resolveMaxOpen(tier, config);
      if (count > maxOpen) {
        wipBreaches.push({ platform: plat, sla_tier: tier, wip_count: count, max_open: maxOpen });
      }
    }
  }
  if (mode === 'release') {
    for (const b of wipBreaches) {
      errors.push(`INV_WIP_BREACH: ${b.sla_tier} open obligations on "${b.platform}" (${b.wip_count} > ${b.max_open})`);
    }
    for (const o of proj.open_obligations) {
      if (o.overdue && (o.sla_tier === 'P0-MVP' || o.sla_tier === 'P1-Consumer')) {
        errors.push(`INV_SLA_OVERDUE: overdue ${o.sla_tier} obligation "${o.event_id}" on "${o.platform}" (${o.capability_id})`);
      }
    }
    for (const v of proj.expired_variances) {
      errors.push(`ERR_VARIANCE_EXPIRY: expired temporary variance "${v.event_id}" (review_by=${v.review_by})`);
    }
  }

  const worklist = {
    schema_version: 1,
    counts: proj.counts,
    by_platform: proj.by_platform,
    wip_breaches: wipBreaches,
    expiring_variances: proj.expiring_variances,
    expired_variances: proj.expired_variances,
    missing_visual_proofs: proj.missing_visual_proofs,
  };

  let writtenPath = null;
  if (emitWorklist || outPath) {
    const relOut = outPath ? outPath : path.join(repoRoot, cacheRelDir(config), 'nightly-worklist.json');
    const absOut = path.isAbsolute(relOut) ? relOut : path.join(repoRoot, relOut);
    if (absOut.startsWith(path.resolve(repoRoot) + path.sep)) {
      assertNoSymlinkEscape(repoRoot, absOut);
    }
    writeFileAtomicExcl(absOut, JSON.stringify(worklist, null, 2) + '\n');
    writtenPath = absOut;
  }

  return {
    ok: errors.length === 0,
    mode,
    worklist,
    out_path: writtenPath,
    errors,
  };
}

/** Ensure ownership graph helper is re-exported cleanly for CLI convenience. */
export { buildOwnershipGraph };
