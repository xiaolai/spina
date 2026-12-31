/**
 * Read-only `spina review-snapshot` envelope generator (Decision #430 / #3310).
 * Reuses existing in-process read-only Spina commands so zero invariant logic is duplicated.
 * Produces an immutable, canonical-digest-signed `spina.review-snapshot.v1` JSON artifact
 * for Faber's thin out-of-process `spina.contracts` Seatbelt blade.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { SPINA_VERSION, contractsDirRel } from '../kernel/constants.mjs';
import { loadSpinaConfig } from '../kernel/config.mjs';
import { createRepoContext } from '../kernel/context.mjs';
import { runCheck } from '../invariants/check.mjs';
import { runAdaptiveStatus, runDiff, runDoctor, runStatus } from '../cli/ops.mjs';
import { ratchetStatus } from '../cli/ratchet-cli.mjs';
import { gitState } from './gate.mjs';
import { assertNoSymlinkEscape, sha256String } from '../kernel/hash.mjs';
import { canonicalJsonDigest } from '../kernel/lifecycle.mjs';
import { readJsonSafe, writeFileAtomicExcl } from '../kernel/utils.mjs';

export const REVIEW_SNAPSHOT_SCHEMA = 'spina.review-snapshot.v1';
export const REVIEW_SNAPSHOT_SCHEMA_VERSION = 1;

function defaultOpenSnapshotPath(repoRoot, digestSha256) {
  const key = sha256String(path.resolve(repoRoot)).slice(0, 12);
  const shortDigest = String(digestSha256 || '').slice(0, 12) || 'snap';
  const nonce = crypto.randomBytes(4).toString('hex');
  return path.join(os.tmpdir(), 'spina-review', key, `review-snapshot-${shortDigest}-${process.pid}-${nonce}.spina-review.json`);
}

function findExecutableOnPath(cmd) {
  const envPath = process.env.PATH || '';
  for (const dir of envPath.split(path.delimiter)) {
    if (!dir) continue;
    const cand = path.join(dir, cmd);
    try {
      fs.accessSync(cand, fs.constants.X_OK);
      if (fs.statSync(cand).isFile()) return cand;
    } catch {}
  }
  return null;
}

export const CHECK_EXPLAIN = Object.freeze({
  INV_SPINA_CLEAN_GEN: 'Run "spina gen" (or "spina diff" to inspect banner vs semantic drift and resolve local edits).',
  INV_SINGLE_TOKEN_SOT: 'Keep a single canonical token source under contracts/tokens.json (or register compilers under [ui_spec.compilers.<id>]) and run "spina gen".',
  INV_UI_OWNERSHIP_COMPLETE: 'Assign every file/token/i18n key/route under surface_roots to contracts/capabilities/<ID>.json, shared_ui_roots, or contracts/ownership-infra.json.',
  INV_JOURNAL_APPEND_ONLY: 'Never modify or delete committed events under .spina/journal/; append a new event via "spina record" instead.',
  INV_UI_CHANGE_ACCOUNTED: 'Cover every UI/UX change in base..head with matching multi-platform updates or run "spina record --base <ref> --summary ..." (pass --base in release/strict mode).',
  INV_NO_FAKE_WAIVER: 'Remove banned commit trailers (Parity-Scope:/Spina-Scope:/os_hig_only:) and record valid bounded platform_variance events.',
  INV_PROOF_DIFF_BOUNDED: 'Keep per-capability proof shards under <proofs.dir>/<surface>/<CAP-ID>.json <4 KB (<=4095 bytes) with zero banned timestamp/runner_head_sha keys, and every proof file/diff <=32 KB.',
  INV_HERMETIC_GATE: 'Commit baselines referenced by .legion/verification.yaml or [evidence_targets] in git (remove gitignored/untracked/symlinked local baselines).',
  INV_ONE_OWNER_RATCHET: 'Keep stores <=500 LOC/file (<=1200 aggregate) and Go <=1000 LOC, or shrink caps with "spina ratchet tighten".',
  INV_RT_AND_WIRING_ISOLATION: 'Ensure core-rt is #![no_std] with zero catch_unwind, AudioWorklet has zero DOM, and commands are wired.',
  INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: 'Keep macos-tcc macOS-only, HarmonyOS DTOs @Sendable, and avoid forked secret catalogs.',
  INV_ADAPTIVE_NO_DEVICE_HARDCODE: 'Replace device-model/screen checks with adaptive window size class APIs.',
  INV_VARIANCE_HONESTY: 'Fix contracts/variances.json (strict schema, non-wildcard existing platform-scoped files, unique id, valid unexpired review_by when permanent=false).',
  INV_CONTRACT_CONSUMPTION: 'Consume generated artifacts from non-test platform code or update [renderers.<platform>] consumption_check (release fails closed on unprovisioned or 0 refs).',
  INV_I18N_PARITY: 'Fix i18n placeholder multisets, CLDR plurals, RTL bidi balance, untranslated English leaks (or add to [i18n] untranslated_allowlist), locale folders, bundle wiring, or xcstrings lint errors.',
  INV_DISPATCH_OPS_PARITY: 'Wire unwrapped or unused dispatch ops declared in contracts/dispatch_ops.json into non-test platform callers.',
  INV_RUNTIME_FLOORS: 'Bump platform manifest minimum versions to satisfy active API floors declared in contracts/runtime-floors.json.',
  INV_ARCH_BOUNDARIES: 'Enforce authoritative_layer (core/kernel/shell) ownership and register every declared route in all required_registry_targets.',
  INV_HIG_CONFORMANCE: 'Resolve error-level Faber HIG findings, keep suppressions within [faber].max_suppressions, and achieve coverageStatus="FULL" when [faber].require_full is true.',
  INV_UX_PARITY: 'Fix actions/states/shortcuts schemas in contracts/capabilities/*.json, ensure non-waived shortcut bindings exist on all applicable platforms, and cite valid contracts/variances.json IDs.',
  INV_EVIDENCE_COVERAGE: 'Define [evidence_targets.<id>] in spina.toml and contracts/coverage.json or contracts/capabilities.json, then run "spina gate run --mode release" (or supply exact-input --evidence-receipts).',
  INV_NO_SILENT_SKIP: 'Install missing SDKs or run "spina abi build" for cabi-bytes; release mode forbids UNPROVISIONED cells.',
});

function readVariancesReadOnly(repoRoot, config = null) {
  const rel = `${contractsDirRel(config)}/variances.json`;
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
export function buildReviewSnapshot(repoRoot, { mode = 'dev', configPath = null } = {}) {
  if (mode !== 'dev' && mode !== 'pr' && mode !== 'release') {
    return { ok: false, errors: [`Invalid --mode "${mode}" (expected "dev", "pr", or "release")`], snapshot: null };
  }
  let config, snapshot;
  try {
    const cfgRes = loadSpinaConfig(repoRoot, { configPath });
    if (!cfgRes.ok) {
      return { ok: false, errors: cfgRes.errors, snapshot: null };
    }
    config = cfgRes.config;
    const gs = gitState(repoRoot);
    const ctx = createRepoContext(repoRoot, { config, configPath, readOnly: true });
    ctx.diff = null;
    ctx.ratchet = null;
    ctx.abi = null;
    ctx.adaptiveGuard = null;
    const check = attachExplanations(runCheck(repoRoot, { mode, configPath, _ctx: ctx }));
    if (check.invariants?.INV_ADAPTIVE_NO_DEVICE_HARDCODE?.ok !== undefined && !ctx.adaptiveGuard) {
      // Reuse adaptive invariant findings only when enabled; runAdaptiveStatus caches cleanly otherwise.
      if (config.adaptive?.enabled && Array.isArray(check.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE.findings)) {
        ctx.adaptiveGuard = check.invariants.INV_ADAPTIVE_NO_DEVICE_HARDCODE;
      }
    }
    const diff = runDiff(repoRoot, { configPath, _ctx: ctx });
    ctx.diff = diff;
    const status = runStatus(repoRoot, { configPath, _ctx: ctx });
    const adaptive = runAdaptiveStatus(repoRoot, { configPath, _ctx: ctx });
    const ratchet = ctx.ratchet ?? ratchetStatus(repoRoot, { configPath });
    ctx.ratchet = ratchet;
    const doctor = runDoctor(repoRoot, { configPath, _ctx: ctx });
    const variances = readVariancesReadOnly(repoRoot, config);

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
    snapshot = {
      ...body,
      digest_sha256: canonicalJsonDigest(body),
    };
  } catch (err) {
    return { ok: false, errors: [`Snapshot collection failed: ${err.message}`], snapshot: null };
  }
  return { ok: true, snapshot, errors: [] };
}

function computeSnapshotVerdict(snapshot) {
  const anyInvariantFailed = Object.values(snapshot.check?.invariants ?? {}).some((v) => v?.ok !== true);
  const matrixVerdict = snapshot.check?.invariants?.INV_NO_SILENT_SKIP?.verdict;
  return (snapshot.check?.ok !== true || anyInvariantFailed || matrixVerdict === 'FAIL')
    ? 'FAIL'
    : (matrixVerdict ?? 'PASS');
}

/**
 * Build, optionally write atomically, and optionally open a snapshot via `faber review open`.
 */
export function runReviewSnapshot(repoRoot, { mode = 'dev', outPath = null, open = false, configPath = null } = {}) {
  const built = buildReviewSnapshot(repoRoot, { mode, configPath });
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
  if (isDefaultOut && !findExecutableOnPath('faber')) {
    errors.push('Cannot open snapshot: "faber" CLI not found on PATH.');
    return {
      ok: false,
      mode,
      schema: snapshot.schema,
      digest_sha256: snapshot.digest_sha256,
      app_name: snapshot.app_name,
      verdict: computeSnapshotVerdict(snapshot),
      snapshot,
      out_path: null,
      opened: false,
      faber_output: null,
      errors,
    };
  }
  const targetOut = outPath ? path.resolve(outPath) : (open ? defaultOpenSnapshotPath(repoRoot, snapshot.digest_sha256) : null);
  let writtenPath = null;

  if (targetOut) {
    try {
      if (isDefaultOut) {
        const tmpRoot = path.join(os.tmpdir(), 'spina-review');
        fs.mkdirSync(tmpRoot, { recursive: true, mode: 0o700 });
        const keyDir = path.dirname(targetOut);
        if (fs.existsSync(keyDir) && fs.lstatSync(keyDir).isSymbolicLink()) {
          throw new Error(`Refusing to follow symlink temp directory: ${keyDir}`);
        }
        fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
      }
      writtenPath = writeSnapshotAtomic(targetOut, JSON.stringify(snapshot, null, 2) + '\n', {
        repoRoot,
        requireInsideRepo: false,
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

  const verdict = computeSnapshotVerdict(snapshot);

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
