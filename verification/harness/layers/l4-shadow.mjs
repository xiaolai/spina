/**
 * Layer 4 — Real-Repo Shadow Dry-Run (strictly read-only).
 * Copies target repos to /tmp excluding .env*, .git, node_modules, target, dist, build, .wt,
 * runs Spina's real contract loaders (Probe A) and static guards (Probe B), cleans up /tmp,
 * and proves source_repos_mutated === false.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { FORBIDDEN_LOCAL_GENERATORS } from '../../../src/constants.mjs';
import { validateSchemaDoc } from '../../../src/gen-defaults.mjs';
import { loadI18nCatalogs } from '../../../src/gen-i18n.mjs';
import { extractGroup } from '../../../src/gen-tokens.mjs';
import { checkOneOwnerRatchet } from '../../../src/check-ratchet.mjs';
import { checkRtAndWiringIsolation } from '../../../src/check-rt-wiring.mjs';
import { checkPlatformBoundary } from '../../../src/check-boundary.mjs';
import { inventoryRepo } from '../../../src/hash.mjs';
import { resolveLegionRoot, resolveShadowRepo } from '../lib/env.mjs';
import { copyRepoReadOnly, snapshotGitState } from '../lib/shadow-copy.mjs';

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

export function runLayer4({ shadowRepoSpecs = ['tonus', 'gravitas', 'mochie-clients'] }) {
  const t0 = performance.now();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-harness-l4-'));
  const reports = [];
  let mutatedAny = false;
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
        source_repos_mutated: false,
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
      const before = snapshotGitState(resolved.path);
      const shadowDir = path.join(root, slug);
      const copyStats = copyRepoReadOnly(resolved.path, shadowDir);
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

      const after = snapshotGitState(resolved.path);
      const snapFailed = before.status_sha256 === null || after.status_sha256 === null || (before.in_git && !after.in_git);
      const mutated = snapFailed || before.head_sha !== after.head_sha || before.status_sha256 !== after.status_sha256;
      const unprovChecks = boundary.unprovisioned_checks ?? [];
      if (mutated) mutatedAny = true;
      if (mutated || copyFailed) failCount++;
      else if (unprovChecks.length > 0) unprovisionedCount++;

      reports.push({
        name: resolved.name,
        status: mutated || copyFailed ? 'FAIL' : (unprovChecks.length > 0 ? 'UNPROVISIONED' : 'PASS'),
        source_head_sha: before.head_sha,
        source_status_sha256: before.status_sha256,
        snapshot_scope: before.snapshot_scope,
        source_mutated: mutated,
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
    source_repos_mutated: mutatedAny,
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
