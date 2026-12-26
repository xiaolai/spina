/**
 * Read-only `spina review-snapshot` envelope generator (Decision #430 / #3310).
 * Reuses existing in-process read-only Spina commands so zero invariant logic is duplicated.
 * Produces an immutable, canonical-digest-signed `spina.review-snapshot.v1` JSON artifact
 * for Faber's thin out-of-process `spina.contracts` Seatbelt blade.
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { SPINA_VERSION } from './constants.mjs';
import { loadSpinaConfig } from './config.mjs';
import { runCheck } from './check.mjs';
import { runAdaptiveStatus, runDiff, runDoctor, runStatus } from './ops.mjs';
import { ratchetStatus } from './ratchet-cli.mjs';
import { gitState } from './gate.mjs';
import { assertNoSymlinkEscape } from './hash.mjs';
import { canonicalJsonDigest } from './lifecycle.mjs';
import { readJsonSafe, writeFileAtomicExcl } from './utils.mjs';

export const REVIEW_SNAPSHOT_SCHEMA = 'spina.review-snapshot.v1';
export const REVIEW_SNAPSHOT_SCHEMA_VERSION = 1;
export const DEFAULT_SNAPSHOT_REL_PATH = path.join('.spina', 'review-snapshot.spina-review.json');

export const CHECK_EXPLAIN = Object.freeze({
  INV_SPINA_CLEAN_GEN: 'Run "spina gen" (or "spina diff" to inspect banner vs semantic drift and resolve local edits).',
  INV_ONE_OWNER_RATCHET: 'Keep stores <=500 LOC/file (<=1200 aggregate) and Go <=1000 LOC, or shrink caps with "spina ratchet tighten".',
  INV_RT_AND_WIRING_ISOLATION: 'Ensure core-rt is #![no_std] with zero catch_unwind, AudioWorklet has zero DOM, and commands are wired.',
  INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: 'Keep macos-tcc macOS-only, HarmonyOS DTOs @Sendable, and avoid forked secret catalogs.',
  INV_ADAPTIVE_NO_DEVICE_HARDCODE: 'Replace device-model/screen checks with adaptive window size class APIs.',
  INV_VARIANCE_HONESTY: 'Fix contracts/variances.json (strict schema, non-wildcard existing platform-scoped files, unique id, valid unexpired review_by when permanent=false).',
  INV_CONTRACT_CONSUMPTION: 'Consume generated artifacts from non-test platform code or update [renderers.<platform>] consumption_check (release fails closed on unprovisioned or 0 refs).',
  INV_NO_SILENT_SKIP: 'Install missing SDKs or run "spina abi build" for cabi-bytes; release mode forbids UNPROVISIONED cells.',
});

function readVariancesReadOnly(repoRoot) {
  const rel = 'contracts/variances.json';
  const abs = path.join(repoRoot, rel);
  try {
    assertNoSymlinkEscape(repoRoot, abs);
  } catch (err) {
    return { _error: `${rel}: ${err.message}` };
  }
  const loaded = readJsonSafe(abs, rel, { requireObject: true, rejectDuplicateKeys: true, allowMissing: true });
  if (!loaded.ok) return { _error: loaded.error };
  if (loaded.missing) return null;
  return loaded.value;
}

function attachExplanations(checkResult) {
  const invariants = checkResult?.invariants ?? {};
  const explanations = Object.fromEntries(
    Object.entries(invariants)
      .filter(([, v]) => !v?.ok)
      .map(([k]) => [k, CHECK_EXPLAIN[k] ?? 'Inspect error details above.']),
  );
  return { ...checkResult, explanations };
}

function isExistingSnapshotFile(abs) {
  try {
    const doc = JSON.parse(fs.readFileSync(abs, 'utf8'));
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false;
    if (doc.schema !== REVIEW_SNAPSHOT_SCHEMA || doc.schema_version !== REVIEW_SNAPSHOT_SCHEMA_VERSION) return false;
    if (typeof doc.digest_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(doc.digest_sha256)) return false;
    const { digest_sha256, ...body } = doc;
    return canonicalJsonDigest(body) === digest_sha256;
  } catch {
    return false;
  }
}

function writeSnapshotAtomic(outPath, content, { repoRoot = null, requireInsideRepo = false } = {}) {
  const abs = path.resolve(outPath);
  if (repoRoot) {
    const rootResolved = path.resolve(repoRoot);
    const insideRepo = abs === rootResolved || abs.startsWith(rootResolved + path.sep);
    if (requireInsideRepo || insideRepo) {
      assertNoSymlinkEscape(rootResolved, abs);
    }
  }
  let st = null;
  try {
    st = fs.lstatSync(abs);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  if (st !== null) {
    if (st.isSymbolicLink()) throw new Error(`Refusing to overwrite symlink snapshot path: ${abs}`);
    if (!st.isFile()) throw new Error(`Refusing to overwrite non-file snapshot path: ${abs}`);
    if (!isExistingSnapshotFile(abs)) throw new Error(`Refusing to overwrite existing non-snapshot file: ${abs}`);
  }
  writeFileAtomicExcl(abs, content);
  return abs;
}

/**
 * Collect a strictly read-only, canonical-digest-signed `spina.review-snapshot.v1` envelope.
 * Does not mutate `repoRoot`.
 */
export function buildReviewSnapshot(repoRoot, { mode = 'dev' } = {}) {
  if (mode !== 'dev' && mode !== 'release') {
    return { ok: false, errors: [`Invalid --mode "${mode}" (expected "dev" or "release")`], snapshot: null };
  }
  const cfgRes = loadSpinaConfig(repoRoot);
  if (!cfgRes.ok) {
    return { ok: false, errors: cfgRes.errors, snapshot: null };
  }
  const config = cfgRes.config;
  const gs = gitState(repoRoot);
  const status = runStatus(repoRoot);
  const check = attachExplanations(runCheck(repoRoot, { mode }));
  const diff = runDiff(repoRoot);
  const adaptive = runAdaptiveStatus(repoRoot);
  const ratchet = ratchetStatus(repoRoot);
  const doctor = runDoctor(repoRoot);
  const variances = readVariancesReadOnly(repoRoot);

  const rawBody = {
    schema: REVIEW_SNAPSHOT_SCHEMA,
    schema_version: REVIEW_SNAPSHOT_SCHEMA_VERSION,
    generated_at: new Date().toISOString(),
    spina_version: SPINA_VERSION,
    repo_sha: gs.repoSha,
    dirty: Boolean(gs.dirty),
    app_name: config.app_name,
    archetype: config.archetype,
    platforms: config.platforms,
    status,
    check,
    diff,
    adaptive,
    ratchet,
    doctor,
    variances,
  };
  // Normalize via JSON round-trip before hashing so omitted `undefined` keys never skew verification.
  const body = JSON.parse(JSON.stringify(rawBody));
  const snapshot = {
    ...body,
    digest_sha256: canonicalJsonDigest(body),
  };
  return { ok: true, snapshot, errors: [] };
}

/**
 * Build, optionally write atomically, and optionally open a snapshot via `faber review open`.
 */
export function runReviewSnapshot(repoRoot, { mode = 'dev', outPath = null, open = false } = {}) {
  const built = buildReviewSnapshot(repoRoot, { mode });
  if (!built.ok) {
    return {
      ok: false,
      mode,
      snapshot: null,
      out_path: null,
      opened: false,
      faber_output: null,
      errors: built.errors,
    };
  }
  const snapshot = built.snapshot;
  const errors = [];
  const isDefaultOut = !outPath && open;
  const targetOut = outPath ? path.resolve(outPath) : (open ? path.resolve(repoRoot, DEFAULT_SNAPSHOT_REL_PATH) : null);
  let writtenPath = null;

  if (targetOut) {
    try {
      writtenPath = writeSnapshotAtomic(targetOut, JSON.stringify(snapshot, null, 2) + '\n', {
        repoRoot,
        requireInsideRepo: isDefaultOut,
      });
    } catch (err) {
      errors.push(`Failed writing snapshot: ${err.message}`);
      return {
        ok: false,
        mode,
        snapshot,
        out_path: null,
        opened: false,
        faber_output: null,
        errors,
      };
    }
  }

  let opened = false;
  let faberOutput = null;
  if (open && writtenPath) {
    const proc = spawnSync('faber', ['review', 'open', writtenPath, '--json'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 30000,
    });
    if (proc.error) {
      if (proc.error.code === 'ENOENT') {
        errors.push('Cannot open snapshot: "faber" CLI not found on PATH.');
      } else {
        errors.push(`Failed invoking "faber review open": ${proc.error.message}`);
      }
    } else if (proc.status !== 0) {
      const detail = (proc.stderr || proc.stdout || `exit ${proc.status}`).toString().trim();
      errors.push(`"faber review open" failed (exit ${proc.status}): ${detail.slice(0, 300)}`);
    } else {
      opened = true;
      const rawOut = (proc.stdout || '').toString().trim();
      if (rawOut) {
        try {
          faberOutput = JSON.parse(rawOut);
        } catch {
          faberOutput = rawOut;
        }
      }
    }
  }

  const anyInvariantFailed = Object.values(snapshot.check?.invariants ?? {}).some((v) => v?.ok !== true);
  const matrixVerdict = snapshot.check?.invariants?.INV_NO_SILENT_SKIP?.verdict;
  const verdict = (snapshot.check?.ok !== true || anyInvariantFailed || matrixVerdict === 'FAIL')
    ? 'FAIL'
    : (matrixVerdict ?? 'PASS');

  return {
    ok: errors.length === 0,
    mode,
    schema: snapshot.schema,
    digest_sha256: snapshot.digest_sha256,
    app_name: snapshot.app_name,
    verdict,
    snapshot,
    out_path: writtenPath,
    opened,
    faber_output: faberOutput,
    errors,
  };
}
