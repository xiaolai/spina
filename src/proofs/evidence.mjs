/**
 * Executable Surface Coverage & Exact Artifact-Bound Evidence Gate (`xiaolai/spina#1`).
 * Orchestrates capability ledger construction, target execution, receipt revalidation, and status.
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { SPINA_VERSION } from '../kernel/constants.mjs';
import { loadSpinaConfig } from '../kernel/config.mjs';
import { assertNoSymlinkEscape, hashContractsDir, sha256String } from '../kernel/hash.mjs';
import { cleanGitEnv } from '../kernel/lifecycle.mjs';
import { cmpCodeUnit, isPlainObject } from '../kernel/utils.mjs';
import {
  EVIDENCE_LEVEL_RANK,
  EVIDENCE_TARGET_STATUSES,
  STATUS_SET,
  getGitSnapshot,
  loadAndValidateCoverage,
} from './evidence-schema.mjs';
import {
  computeGeneratedSha,
  emptyTargetEnv,
  hashDeclaredArtifacts,
  inspectEvidenceAbi,
  loadEvidenceReceiptsFile,
  makeSignedEntry,
  mapsEqual,
  probeToolVersions,
  verifyEvidenceEntryBinding,
} from './evidence-receipts.mjs';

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

    // Skip foreign-OS tool probes (e.g., pwsh on macOS) when no imported receipt is being checked.
    if (!hasImportedFile && Array.isArray(tCfg.os) && tCfg.os.length > 0 && !tCfg.os.includes(process.platform)) {
      recordEntry('unavailable', `host OS "${process.platform}" not in target os=[${tCfg.os.join(',')}]`, { abiDigest: abiState.digest });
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
