/**
 * Layer 4 — Real-Repo Shadow Dry-Run (strictly read-only).
 * Snapshots target Git repos immutably from HEAD via `git archive` (plus `git cat-file --batch`
 * hydration for any `export-ignore`d tracked files), excluding `.env*`, `.git`, `node_modules`,
 * `target`, `dist`, `build`, and symlinks; runs Spina's real contract loaders (Probe A) and static
 * guards (Probe B); cleans up `/tmp`; and reports `source_repos_mutated: 'unknown'` honestly since
 * unrelated concurrent sibling-repo edits are logged as non-blocking `external_drift`.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { FORBIDDEN_LOCAL_GENERATORS } from '../../../src/kernel/constants.mjs';
import { validateSchemaDoc } from '../../../src/emitters/gen-defaults.mjs';
import { loadI18nCatalogs } from '../../../src/emitters/gen-i18n.mjs';
import { extractGroup } from '../../../src/emitters/gen-tokens.mjs';
import { checkOneOwnerRatchet } from '../../../src/invariants/check-ratchet.mjs';
import { checkRtAndWiringIsolation } from '../../../src/invariants/check-rt-wiring.mjs';
import { checkPlatformBoundary } from '../../../src/invariants/check-boundary.mjs';
import { inventoryRepo } from '../../../src/kernel/hash.mjs';
import { resolveLegionRoot, resolveShadowRepo } from '../lib/env.mjs';
import { archiveRepoHead, copyRepoReadOnly, probeGitHead, snapshotGitHead, validateShadowSourceRoot } from '../lib/shadow-copy.mjs';

const REPO_PROFILES = {
  tonus: { archetype: 'inproc', audio_rt: true, platforms: ['macos', 'ios', 'android', 'harmony', 'windows', 'linux', 'web'] },
  gravitas: { archetype: 'daemon', audio_rt: false, platforms: ['macos', 'ios', 'android', 'harmony', 'windows', 'linux', 'web'] },
  'mochie-clients': { archetype: 'daemon', audio_rt: false, platforms: ['macos', 'ios', 'android', 'harmony', 'windows', 'linux', 'web'] },
};

function probeContracts(shadowDir) {
  const gaps = [];
  const found = [];
  const checkExists = (rel) => {
    const abs = path.join(shadowDir, rel);
    if (fs.existsSync(abs)) { found.push(rel); return abs; }
    gaps.push(`missing:${rel}`);
    return null;
  };
  checkExists('spina.toml');
  const tokAbs = checkExists('contracts/tokens.json');
  if (tokAbs) {
    try {
      const tok = JSON.parse(fs.readFileSync(tokAbs, 'utf8'));
      for (const g of ['space', 'radius', 'shadow', 'fontSize', 'motion']) extractGroup(tok, tok[g], g);
      if (!tok.color?.light || !tok.color?.dark) throw new Error('missing color.light or color.dark group');
      const lk = Object.keys(tok.color.light).sort(), dk = Object.keys(tok.color.dark).sort();
      if (JSON.stringify(lk) !== JSON.stringify(dk)) throw new Error('color.light / color.dark key mismatch');
    } catch (err) { gaps.push(`tokens_incompatible:${err.message.slice(0, 180)}`); }
  }
  const schAbs = checkExists('contracts/schema_v1.json');
  if (schAbs) {
    try {
      validateSchemaDoc(JSON.parse(fs.readFileSync(schAbs, 'utf8')));
    } catch (err) { gaps.push(`schema_incompatible:${err.message.slice(0, 180)}`); }
  }
  if (fs.existsSync(path.join(shadowDir, 'contracts/i18n'))) {
    found.push('contracts/i18n');
    try { loadI18nCatalogs(shadowDir); } catch (err) { gaps.push(`i18n_incompatible:${err.message.slice(0, 180)}`); }
  } else {
    gaps.push('missing:contracts/i18n');
  }
  checkExists('contracts/surfaces.json');
  checkExists('contracts/brand.json');

  // Record known alternate contract files honestly (without rewriting them).
  for (const alt of ['contracts/settings.schema.json', 'contracts/ui-spec/tokens.json', 'contracts/ui-spec/settings.schema.json']) {
    if (fs.existsSync(path.join(shadowDir, alt))) found.push(`alternate:${alt}`);
  }
  return { found: found.sort(), gaps: gaps.sort() };
}

function summarizeErrors(errs, limit = 15) {
  const sorted = [...new Set(errs)].sort();
  return { count: sorted.length, sample: sorted.slice(0, limit) };
}

const TEST_DIR_RE = /(?:^|\/)(?:tests?|__tests__|fixtures?|mocks?)\//i;
const TEST_FILE_RE = /(?:\.(?:test|spec)\.[cm]?[jt]sx?|(?:Tests?|Test)\.(?:swift|kt|java|cs)|_test\.go)$/;

function classifyRawUrls(errs) {
  let prod = 0;
  let testFixture = 0;
  for (const e of errs) {
    if (!/\(raw-url=\d+\):/.test(e)) continue;
    const m = e.match(/\(raw-url=\d+\):\s+(.+?)\s+hardcodes\b/);
    if (m && (TEST_DIR_RE.test(m[1]) || TEST_FILE_RE.test(m[1]))) testFixture++;
    else prod++;
  }
  return { prod, test_fixture: testFixture };
}

function breakdownSecretsByPattern(errs) {
  const counts = {};
  for (const e of errs) {
    const m = e.match(/\(secret-scan\):\s+pattern\s+"([^"]+)"\s+matched/);
    if (m) counts[m[1]] = (counts[m[1]] ?? 0) + 1;
  }
  return Object.fromEntries(Object.keys(counts).sort().map((k) => [k, counts[k]]));
}

export function runLayer4({ shadowRepoSpecs = ['tonus', 'gravitas', 'mochie-clients'], pinnedHeads = null }) {
  const t0 = performance.now();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-harness-l4-'));
  const reports = [];
  let unprovisionedCount = 0;
  let failCount = 0;
  const origLegion = process.env.LEGION13_ROOT;
  process.env.LEGION13_ROOT = resolveLegionRoot();

  try {
    if (!Array.isArray(shadowRepoSpecs) || shadowRepoSpecs.length === 0) {
      return {
        layer: 4,
        name: 'Real-Repo Shadow Dry-Run',
        status: 'FAIL',
        source_repos_mutated: 'unknown',
        counts: { total: 0, pass: 0, fail: 1, unprovisioned: 0 },
        reports: [{ name: '<none>', status: 'FAIL', reason: 'shadowRepoSpecs must not be empty' }],
        duration_ms: Math.round(performance.now() - t0),
      };
    }
    const usedDirs = new Set();
    for (const spec of shadowRepoSpecs) {
      const resolved = resolveShadowRepo(spec);
      if (!resolved.path || !fs.existsSync(resolved.path)) {
        unprovisionedCount++;
        reports.push({ name: resolved.name, status: 'UNPROVISIONED', reason: `Repo path not found for "${spec}"` });
        continue;
      }
      const slug = resolved.name.replace(/[^a-zA-Z0-9_-]/g, '_');
      const slugKey = slug.toLowerCase();
      if (usedDirs.has(slugKey)) {
        failCount++;
        reports.push({ name: resolved.name, status: 'FAIL', reason: `Shadow destination collision for "${resolved.name}" (${slug})` });
        continue;
      }
      usedDirs.add(slugKey);
      const rootCheck = validateShadowSourceRoot(resolved.path);
      if (!rootCheck.ok) {
        failCount++;
        reports.push({
          name: resolved.name,
          status: 'FAIL',
          source_head_sha: null,
          source_status_sha256: null,
          snapshot_scope: 'rejected (source root invalid)',
          source_mutated: 'unknown',
          reason: rootCheck.error,
          copy_stats: {
            files_copied: 0,
            excluded_env_count: 0,
            excluded_symlinks: rootCheck.excluded_symlinks,
            excluded_dirs: 0,
            read_error_count: 1,
          },
        });
        continue;
      }

      const probe = probeGitHead(rootCheck.path);
      if (probe.state === 'error') {
        failCount++;
        reports.push({
          name: resolved.name,
          status: 'FAIL',
          source_head_sha: null,
          source_status_sha256: null,
          snapshot_scope: 'failed (git HEAD probe error)',
          source_mutated: 'unknown',
          reason: probe.error,
          copy_stats: {
            files_copied: 0,
            excluded_env_count: 0,
            excluded_symlinks: probe.excluded_symlinks,
            excluded_dirs: 0,
            read_error_count: 1,
          },
        });
        continue;
      }

      const pinnedHead = pinnedHeads && Object.hasOwn(pinnedHeads, resolved.name) ? pinnedHeads[resolved.name] : null;
      if (pinnedHead && probe.state !== 'git') {
        failCount++;
        reports.push({
          name: resolved.name,
          status: 'FAIL',
          source_head_sha: pinnedHead,
          source_status_sha256: null,
          snapshot_scope: 'failed (pinned git HEAD lost)',
          source_mutated: 'unknown',
          reason: 'pinned git HEAD is unavailable because source root is no longer a Git work tree',
          copy_stats: {
            files_copied: 0,
            excluded_env_count: 0,
            excluded_symlinks: probe.excluded_symlinks,
            excluded_dirs: 0,
            read_error_count: 1,
          },
        });
        continue;
      }
      const beforeHead = probe.state === 'git' ? (pinnedHead ?? probe.head) : null;
      const shadowDir = path.join(root, slug);
      let copyStats;
      let snapshotScope;
      if (probe.state === 'git') {
        const tarPath = path.join(root, `${slug}.tar`);
        copyStats = archiveRepoHead(rootCheck.path, beforeHead, shadowDir, tarPath);
        snapshotScope = 'git-archive-head (immutable read-only object DB; source mutation not measured)';
      } else {
        copyStats = copyRepoReadOnly(rootCheck.path, shadowDir);
        snapshotScope = 'working-tree-copy (non-git; source mutation not measured)';
      }
      const copyFailed = copyStats.read_errors.length > 0;

      // Probe A: real contract compatibility against untouched shadow copy.
      const contracts = probeContracts(shadowDir);

      // Probe B: static guard dry-run using an in-shadow-only synthetic config.
      const prof = REPO_PROFILES[resolved.name] ?? { archetype: 'daemon', audio_rt: false, platforms: ['macos', 'ios', 'android', 'web'] };
      const synthCfg = {
        schema_version: 1,
        app_name: resolved.name.replace(/[^a-z0-9]/gi, '').toLowerCase() || 'shadowapp',
        archetype: prof.archetype,
        platforms: prof.platforms,
        core: {
          bridge: prof.archetype === 'inproc' ? 'cabi-bytes' : null,
          audio_rt: prof.audio_rt,
          transport: prof.archetype === 'daemon' ? 'loopback-http' : null,
          macos_unified_tcc: prof.archetype === 'daemon',
          timeline_diff: 'none',
        },
        contracts: { tokens: 'dtcg', i18n: 'json', schema: 'json-lossless' },
        guards: { ratchet_file: null, leak_patterns_ref: '$LEGION13_ROOT/scripts/secret_patterns.json' },
      };

      const inv = inventoryRepo(shadowDir);
      const forkedGens = inv.files
        .filter((abs) => FORBIDDEN_LOCAL_GENERATORS.includes(path.basename(abs)))
        .map((abs) => path.relative(shadowDir, abs).split(path.sep).join('/'))
        .sort();
      const oneOwner = checkOneOwnerRatchet(shadowDir, synthCfg, { mode: 'dev', inventory: inv });
      const rtWiring = checkRtAndWiringIsolation(shadowDir, synthCfg, { inventory: inv });
      const boundary = checkPlatformBoundary(shadowDir, synthCfg, { mode: 'dev', inventory: inv });

      const afterHead = probe.state === 'git' ? snapshotGitHead(rootCheck.path) : null;
      const externalDrift = [];
      if (beforeHead && afterHead && beforeHead !== afterHead) {
        const note = `L4_EXTERNAL_COMMIT: ${resolved.name} HEAD moved externally ${beforeHead.slice(0, 12)} -> ${afterHead.slice(0, 12)}`;
        externalDrift.push(note);
        process.stderr.write(`WARN: ${note}\n`);
      }
      const unprovChecks = boundary.unprovisioned_checks ?? [];
      if (copyFailed) failCount++;
      else if (unprovChecks.length > 0) unprovisionedCount++;

      reports.push({
        name: resolved.name,
        status: copyFailed ? 'FAIL' : (unprovChecks.length > 0 ? 'UNPROVISIONED' : 'PASS'),
        source_head_sha: beforeHead,
        source_status_sha256: copyStats.archive_sha256 ?? null,
        snapshot_scope: snapshotScope,
        source_mutated: 'unknown',
        ...(externalDrift.length > 0 ? { external_drift: externalDrift } : {}),
        ...(copyFailed ? { reason: copyStats.read_errors.join('; ') } : {}),
        copy_stats: {
          files_copied: copyStats.files_copied,
          excluded_env_count: copyStats.excluded_env_count,
          excluded_symlinks: copyStats.excluded_symlinks,
          excluded_dirs: copyStats.excluded_dirs,
          read_error_count: copyStats.read_errors.length,
        },
        probe_a_contracts: contracts,
        probe_b_guards: {
          forked_generators: forkedGens,
          one_owner_ratchet: summarizeErrors(oneOwner.errors),
          rt_and_wiring: summarizeErrors(rtWiring.errors),
          raw_url_breakdown: classifyRawUrls(rtWiring.errors),
          platform_boundary: summarizeErrors(boundary.errors),
          secret_scan_by_pattern: breakdownSecretsByPattern(boundary.errors),
          advisory_identifier_patterns: ['account_id'],
          unprovisioned_checks: unprovChecks,
        },
      });
    }
  } finally {
    if (origLegion === undefined) delete process.env.LEGION13_ROOT;
    else process.env.LEGION13_ROOT = origLegion;
    fs.rmSync(root, { recursive: true, force: true });
  }

  const anyMissing = reports.some((r) => r.status === 'UNPROVISIONED' && /not found/i.test(r.reason ?? ''));
  return {
    layer: 4,
    name: 'Real-Repo Shadow Dry-Run',
    status: failCount > 0 || anyMissing ? 'FAIL' : (unprovisionedCount > 0 ? 'UNPROVISIONED' : 'PASS'),
    source_repos_mutated: 'unknown',
    counts: {
      total: reports.length,
      pass: reports.filter((r) => r.status === 'PASS').length,
      fail: failCount,
      unprovisioned: unprovisionedCount,
    },
    reports,
    duration_ms: Math.round(performance.now() - t0),
  };
}
