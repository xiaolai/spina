#!/usr/bin/env node
/**
 * Spina 5-Layer Zero-Blind-Spot Verification Harness CLI.
 * Zero external npm dependencies; forbids all --skip-* flags (exit 2).
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { detectLocalToolchains } from './lib/env.mjs';
import { parseSeed } from './lib/prng.mjs';
import { cleanGitEnv, execSafe } from './lib/proc.mjs';
import { buildScorecard, sha256Text, writeFileAtomic } from './lib/schema.mjs';
import { runLayer1 } from './layers/l1-compilers.mjs';
import { runLayer2 } from './layers/l2-fuzz.mjs';
import { runLayer3 } from './layers/l3-redteam.mjs';
import { runLayer4 } from './layers/l4-shadow.mjs';
import { renderProofCard } from './layers/l5-proof-card.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');

function parseArgs(argv) {
  for (const tok of argv) {
    if (tok.startsWith('--skip-') || tok === '--skip') {
      throw new Error(`Flag "${tok}" is strictly forbidden in Spina verification harness`);
    }
  }
  const opts = {
    layers: [1, 2, 3, 4],
    seed: 0x5f3759df,
    fuzzCases: 1000,
    shadowRepos: ['tonus', 'gravitas', 'mochie-clients'],
    remoteLinux: false,
    requireGtk4: false,
    strictUnprovisioned: false,
    json: false,
    out: null,
    proofCard: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--remote-linux') { opts.remoteLinux = true; continue; }
    if (a === '--require-gtk4') { opts.requireGtk4 = true; continue; }
    if (a === '--strict-unprovisioned') { opts.strictUnprovisioned = true; continue; }
    if (a === '--json') { opts.json = true; continue; }
    if (a === '--layers' && argv[i + 1] !== undefined) {
      const parts = argv[++i].split(',').map((s) => s.trim());
      if (parts.length === 0 || parts.some((s) => !/^[1-4]$/.test(s))) {
        throw new Error('Invalid --layers value (expected CSV subset of 1,2,3,4)');
      }
      opts.layers = [...new Set(parts.map(Number))].sort();
      continue;
    }
    if (a === '--seed' && argv[i + 1] !== undefined) { opts.seed = parseSeed(argv[++i]); continue; }
    if (a === '--fuzz-cases' && argv[i + 1] !== undefined) {
      const raw = argv[++i].trim();
      if (!/^\d+$/.test(raw)) throw new Error('--fuzz-cases must be a decimal integer >= 4');
      const n = Number(raw);
      if (!Number.isSafeInteger(n) || n < 4) throw new Error('--fuzz-cases must be an integer >= 4');
      opts.fuzzCases = n;
      continue;
    }
    if (a === '--shadow-repos' && argv[i + 1] !== undefined) {
      const list = argv[++i].split(',').map((s) => s.trim()).filter(Boolean);
      if (list.length === 0) throw new Error('--shadow-repos must list at least one repository');
      opts.shadowRepos = list;
      continue;
    }
    if (a === '--out' && argv[i + 1] !== undefined) { opts.out = path.resolve(argv[++i]); continue; }
    if (a === '--proof-card' && argv[i + 1] !== undefined) { opts.proofCard = path.resolve(argv[++i]); continue; }
    throw new Error(`Unknown or incomplete argument: ${a}`);
  }
  return opts;
}

function resolveRealOutput(p) {
  const abs = path.resolve(p);
  try { return fs.realpathSync(abs); } catch {
    try { return path.join(fs.realpathSync(path.dirname(abs)), path.basename(abs)); } catch { return abs; }
  }
}

function hashHarnessInputs(excludePaths = []) {
  const excluded = new Set(excludePaths.filter(Boolean).map(resolveRealOutput));
  const parts = [];
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      if (ent.name === '.env' || ent.name.startsWith('.env.')) continue;
      const full = path.join(dir, ent.name);
      let realFull;
      try { realFull = fs.realpathSync(full); } catch { realFull = path.resolve(full); }
      if (excluded.has(path.resolve(full)) || excluded.has(realFull)) continue;
      let st;
      try { st = fs.lstatSync(full); } catch { continue; }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory() && ent.name !== 'node_modules') walk(full);
      else if (st.isFile()) parts.push(`${path.relative(REPO_ROOT, full)}:${sha256Text(fs.readFileSync(full, 'utf8'))}`);
    }
  };
  for (const sub of ['src', 'bin', 'verification/harness']) {
    const abs = path.join(REPO_ROOT, sub);
    if (fs.existsSync(abs)) walk(abs);
  }
  return sha256Text(parts.join('\n'));
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`ERR: ${err.message}\n`);
    process.exit(2);
  }

  const headRes = execSafe('git', ['-C', REPO_ROOT, 'rev-parse', 'HEAD'], { env: cleanGitEnv(), timeout: 5000 });
  const dirtyRes = execSafe('git', ['--no-optional-locks', '-C', REPO_ROOT, 'status', '--porcelain'], { env: cleanGitEnv(), timeout: 5000 });
  const spinaDirty = dirtyRes.ok ? dirtyRes.stdout.trim().length > 0 : null;
  const toolchains = detectLocalToolchains();
  const layers = {};

  if (opts.layers.includes(1)) layers.L1 = runLayer1({ toolchains, remoteLinux: opts.remoteLinux, requireGtk4: opts.requireGtk4 });
  if (opts.layers.includes(2)) layers.L2 = runLayer2({ seed: opts.seed, totalCases: opts.fuzzCases, toolchains });
  if (opts.layers.includes(3)) layers.L3 = runLayer3({ toolchains });
  if (opts.layers.includes(4)) layers.L4 = runLayer4({ shadowRepoSpecs: opts.shadowRepos });

  const scorecard = buildScorecard({
    spinaHeadSha: headRes.ok ? headRes.stdout.trim() : 'unknown',
    spinaDirty,
    seed: opts.seed,
    fuzzCases: opts.fuzzCases,
    requestedLayers: opts.layers,
    hostPlatform: toolchains.host_platform,
    toolchains,
    layers,
    strictUnprovisioned: opts.strictUnprovisioned,
    inputSha256: hashHarnessInputs([opts.out, opts.proofCard]),
  });

  if (spinaDirty === null) scorecard.overall_verdict = 'FAIL';

  const jsonOut = JSON.stringify(scorecard, null, 2) + '\n';
  if (opts.out) writeFileAtomic(opts.out, jsonOut);
  if (opts.proofCard) writeFileAtomic(opts.proofCard, renderProofCard(scorecard));
  if (opts.json) process.stdout.write(jsonOut);
  else process.stdout.write(`Spina harness: ${scorecard.overall_verdict} (${Object.entries(layers).map(([k, v]) => `${k}=${v.status}`).join(' ')}) digest=${scorecard.canonical_digest_sha256.slice(0, 12)}\n`);

  process.exit(scorecard.overall_verdict === 'FAIL' ? 1 : 0);
}

main();
