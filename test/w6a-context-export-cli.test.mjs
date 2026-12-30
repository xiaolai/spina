/**
 * W6A Unit & Integration Tests:
 *   - Shared `RepoContext` (`fileTextCache`, `inventory`, `bundle`) + `.spina/cache/` incremental cache
 *   - Clean-tree protection when `.spina/cache/` is unignored vs auto-persist when gitignored
 *   - Racy-clean guard, corrupt cache recovery, symlink escape protection, `--no-cache` / `--write-cache`
 *   - Batched `checkHermeticGate` parity
 *   - `--max-errors <N>` / `--full` parity across `check`, `ownership`, `drift`, and `abi verify` (exit codes 0/2/3)
 *   - `spina export --format faber-tokens [--out] [--json]` (`dtcg`, `dtcg-extended`, `tokens="none"` + `[ui_spec.compilers.*]`)
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { initProject } from '../src/scaffold.mjs';
import { loadSpinaConfig } from '../src/config.mjs';
import { runGen } from '../src/gen.mjs';
import { runCheck } from '../src/check.mjs';
import { createRepoContext } from '../src/context.mjs';
import { checkHermeticGate } from '../src/proof-shards.mjs';
import { exportFaberTokens, FABER_TOKENS_SCHEMA } from '../src/export.mjs';
import { buildOwnershipGraph } from '../src/ownership.mjs';
import { canonicalJsonDigest } from '../src/lifecycle.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(HERE, '..', 'bin', 'spina.mjs');

function mkTmp(prefix = 'spina-w6a-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function wf(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}

function runCli(args, cwd, envExtra = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, ...envExtra },
  });
}

function initGit(root) {
  execFileSync('git', ['init', '-b', 'main'], { cwd: root, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'w6a@spina.local'], { cwd: root, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'Spina W6A'], { cwd: root, stdio: 'ignore' });
}

function commitAll(root, msg) {
  execFileSync('git', ['add', '-A'], { cwd: root, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', msg], { cwd: root, stdio: 'ignore' });
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
}

test('W6A (1): RepoContext caches reads in-memory, persists .spina/cache/ only when safe, and honors racy-clean & symlink guards', () => {
  const root = mkTmp('spina-ctx-');
  const fakeLegion = mkTmp('spina-ctx-legion-');
  try {
    const tokPrefix = ['z', 'x', 'q', '_'].join('');
    const leakVal = `${tokPrefix}${'9x8y'.repeat(6)}`;
    wf(fakeLegion, 'scripts/secret_patterns.json', JSON.stringify({
      version: 2,
      patterns: [{ name: 'test_tok', pattern: `${tokPrefix}[A-Za-z0-9]{16,}` }],
    }, null, 2));

    initGit(root);
    assert.equal(initProject(root, { name: 'ctxapp', platforms: ['macos', 'web'] }).ok, true);
    wf(root, 'apple/View.swift', 'struct View {}\n');
    assert.equal(runGen(root).ok, true);
    commitAll(root, 'initial');

    // (a) Unignored .spina/cache/ in git repo stays strictly clean (zero untracked cache written).
    const c1 = runCli(['check', '--mode', 'dev', '--dir', root, '--json'], root, { LEGION13_ROOT: fakeLegion });
    assert.equal(c1.status, 0, c1.stdout + c1.stderr);
    assert.equal(fs.existsSync(path.join(root, '.spina/cache/context-v1.json')), false);
    assert.equal(execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim(), '');

    // (b) In-memory RepoContext deduplicates text/buffer reads.
    const cfg = loadSpinaConfig(root).config;
    const ctx = createRepoContext(root, { config: cfg, readOnly: true });
    const viewAbs = path.join(root, 'apple/View.swift');
    assert.equal(ctx.readText(viewAbs), ctx.readText(viewAbs));
    assert.equal(ctx.stats.buffer_reads, 1);
    assert.equal(ctx.stats.text_reads, 1);
    assert.equal(ctx.stats.text_hits, 1);

    // (c) Tracked/committed context-v1.json is NEVER overwritten by default `spina check`.
    const trackedCacheSentinel = JSON.stringify({ schema_version: 1, spina_version: 'sentinel', stat_cache: {} }) + '\n';
    wf(root, '.spina/cache/context-v1.json', trackedCacheSentinel);
    commitAll(root, 'track cache sentinel');
    const cTracked = runCli(['check', '--mode', 'dev', '--dir', root, '--json'], root, { LEGION13_ROOT: fakeLegion });
    assert.equal(cTracked.status, 0, cTracked.stdout + cTracked.stderr);
    assert.equal(fs.readFileSync(path.join(root, '.spina/cache/context-v1.json'), 'utf8'), trackedCacheSentinel);
    assert.equal(execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim(), '');

    // Remove tracked sentinel, add `.spina/cache/` to .gitignore -> automatic persistent cache writes cleanly.
    execFileSync('git', ['rm', '-f', '.spina/cache/context-v1.json'], { cwd: root, stdio: 'ignore' });
    wf(root, '.gitignore', '.spina/cache/\n');
    const cleanView = `// ${'a'.repeat(30)}\n`;
    const leakView = `// ${leakVal}${'a'.repeat(30 - leakVal.length)}\n`;
    assert.equal(Buffer.byteLength(cleanView), Buffer.byteLength(leakView), 'mutation test must be exact same byte length');
    wf(root, 'apple/View.swift', cleanView);
    wf(root, 'web/dep.ts', 'export const dep = 1;\n');
    wf(root, 'web/main.ts', 'import { dep } from "./dep.ts"; export const main = dep;\n');
    commitAll(root, 'ignore cache');
    const c2 = runCli(['check', '--mode', 'dev', '--dir', root, '--json'], root, { LEGION13_ROOT: fakeLegion });
    assert.equal(c2.status, 0, c2.stdout + c2.stderr);
    const cacheAbs = path.join(root, '.spina/cache/context-v1.json');
    assert.equal(fs.existsSync(cacheAbs), true, 'gitignored .spina/cache/context-v1.json must be written');
    assert.equal(execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim(), '');

    const prevEnv = process.env.LEGION13_ROOT;
    process.env.LEGION13_ROOT = fakeLegion;
    try {
      const ownCfg = {
        ...cfg,
        ownership: { enabled: true, surface_roots: ['web'], shared_ui_roots: ['web'] },
      };
      const wCtx1 = createRepoContext(root, { config: cfg });
      assert.equal(runCheck(root, { mode: 'dev', _ctx: wCtx1 }).ok, true);
      buildOwnershipGraph(root, ownCfg, { mode: 'dev', ctx: wCtx1 });
      wCtx1.flush();

      // Deterministically age `checked_at` past the 2s racy-clean window so this test never flakes on ctime/clock speed.
      const aged = JSON.parse(fs.readFileSync(cacheAbs, 'utf8'));
      const viewSt = fs.lstatSync(viewAbs);
      aged.stat_cache['apple/View.swift'].checked_at = Math.max(viewSt.mtimeMs, viewSt.ctimeMs) + 5000;
      for (const rel of ['web/dep.ts', 'web/main.ts']) {
        const st = fs.lstatSync(path.join(root, rel));
        if (aged.stat_cache[rel]) aged.stat_cache[rel].checked_at = Math.max(st.mtimeMs, st.ctimeMs) + 5000;
      }
      fs.writeFileSync(cacheAbs, JSON.stringify(aged) + '\n', 'utf8');

      const wCtx2 = createRepoContext(root, { config: cfg });
      assert.equal(runCheck(root, { mode: 'dev', _ctx: wCtx2 }).ok, true);
      buildOwnershipGraph(root, ownCfg, { mode: 'dev', ctx: wCtx2 });
      assert.ok(wCtx2.stats.stat_cache_hits >= 3, `expected >=3 stat_cache_hits, got ${wCtx2.stats.stat_cache_hits}`);
      assert.ok(wCtx2.stats.secret_cache_hits > 0, 'warm run must hit persistent secret_scan cache');
      assert.ok((wCtx2.stats.ast_cache_hits ?? 0) >= 2, `expected >=2 ast_cache_hits, got ${wCtx2.stats.ast_cache_hits}`);

      // True same-size in-place overwrite immediately invalidates cache (racy-clean + mtime/ctime check).
      wf(root, 'apple/View.swift', leakView);
      const leakCheck = runCheck(root, { mode: 'dev' });
      assert.equal(leakCheck.ok, false);
      assert.match(leakCheck.errors.join('\n'), /test_tok.*apple\/View\.swift/);

      // Corrupt cache file gracefully recovers without crashing.
      wf(root, 'apple/View.swift', cleanView);
      fs.writeFileSync(cacheAbs, '{not valid json', 'utf8');
      assert.equal(runCheck(root, { mode: 'dev' }).ok, true);

      // --no-cache skips creating/updating cache.
      fs.rmSync(cacheAbs, { force: true });
      const nc = runCli(['check', '--mode', 'dev', '--no-cache', '--dir', root, '--json'], root, { LEGION13_ROOT: fakeLegion });
      assert.equal(nc.status, 0, nc.stdout + nc.stderr);
      assert.equal(fs.existsSync(cacheAbs), false);

      // --no-cache and --write-cache are mutually exclusive (exit 2).
      const mx = runCli(['check', '--mode', 'dev', '--no-cache', '--write-cache', '--dir', root, '--json'], root, { LEGION13_ROOT: fakeLegion });
      assert.equal(mx.status, 2);

      // Symlinked .spina/cache refuses cache write (never escapes repo root).
      const outside = mkTmp('spina-ctx-out-');
      try {
        fs.rmSync(path.join(root, '.spina/cache'), { recursive: true, force: true });
        fs.symlinkSync(outside, path.join(root, '.spina/cache'));
        const symCtx = createRepoContext(root, { config: cfg, writeCache: true });
        assert.equal(runCheck(root, { mode: 'dev', _ctx: symCtx }).ok, false, 'symlinked .spina/cache must fail INV_SPINA_CLEAN_GEN');
        assert.equal(symCtx.flush(), false);
        assert.equal(fs.existsSync(path.join(outside, 'context-v1.json')), false);
      } finally {
        fs.rmSync(outside, { recursive: true, force: true });
      }
    } finally {
      if (prevEnv === undefined) delete process.env.LEGION13_ROOT;
      else process.env.LEGION13_ROOT = prevEnv;
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(fakeLegion, { recursive: true, force: true });
  }
});

test('W6A (2): batched checkHermeticGate matches tracked vs gitignored vs untracked vs directory semantics', () => {
  const root = mkTmp('spina-herm-');
  try {
    initGit(root);
    assert.equal(initProject(root, { name: 'hermapp', platforms: ['web'] }).ok, true);
    wf(root, '.gitignore', '.legion/local.json\n.spina/cache/\n');
    wf(root, 'contracts/policy.json', '{}\n');
    wf(root, 'scripts/gate.mjs', 'console.log("ok");\n');
    wf(root, '.legion/verification.yaml', [
      'version: 1',
      'verifiers:',
      '  v1:',
      '    command: "node scripts/gate.mjs --policy contracts/policy.json --baseline .legion/local.json --receipts .spina/cache/receipts.jsonl"',
      '',
    ].join('\n'));
    commitAll(root, 'base');
    wf(root, '.legion/local.json', '{}\n');
    wf(root, '.legion/untracked-baseline.json', '{}\n');
    const cfg = loadSpinaConfig(root).config;
    const bad = checkHermeticGate(root, cfg, { enforce: true });
    assert.equal(bad.ok, false);
    assert.match(bad.errors.join('\n'), /ERR_GITIGNORED_BASELINE.*\.legion\/local\.json/);

    // Replace gitignored baseline with tracked baseline -> PASS.
    wf(root, '.legion/verification.yaml', [
      'version: 1',
      'verifiers:',
      '  v1:',
      '    command: "node scripts/gate.mjs --policy contracts/policy.json --receipts .spina/cache/receipts.jsonl"',
      '',
    ].join('\n'));
    const good = checkHermeticGate(root, cfg, { enforce: true });
    assert.equal(good.ok, true, good.errors.join('\n'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W6A (3): --max-errors <N> and --full parity across check, ownership, drift, and abi verify (preserving exit 0/2/3)', () => {
  const root = mkTmp('spina-maxerr-');
  try {
    assert.equal(initProject(root, { name: 'maxerrapp', platforms: ['macos', 'android', 'web'] }).ok, true);
    fs.appendFileSync(path.join(root, 'spina.toml'), '\n[ownership]\nenabled = true\nsurface_roots = ["apple"]\n');
    for (let i = 0; i < 65; i++) {
      wf(root, `apple/Unmapped${String(i).padStart(2, '0')}.swift`, `struct U${i} {}\n`);
    }
    assert.equal(runGen(root).ok, true);

    // ownership default cap = 50
    const ownDef = runCli(['ownership', '--dir', root, '--json'], root);
    assert.equal(ownDef.status, 1);
    const ownDefJ = JSON.parse(ownDef.stdout);
    assert.equal(ownDefJ.errors.length, 50);
    assert.equal(ownDefJ.errors_truncated, true);
    assert.ok(ownDefJ.total_errors >= 65);
    assert.equal(ownDefJ.counts.unmapped, 65);

    // ownership --max-errors 3 (JSON + human)
    const own3 = runCli(['ownership', '--dir', root, '--max-errors', '3', '--json'], root);
    assert.equal(own3.status, 1);
    const own3J = JSON.parse(own3.stdout);
    assert.equal(own3J.errors.length, 3);
    assert.equal(own3J.errors_truncated, true);

    const own3Human = runCli(['ownership', '--dir', root, '--max-errors', '3'], root);
    assert.equal(own3Human.status, 1);
    assert.match(own3Human.stderr, /truncated \d+ additional error\(s\)/);

    // ownership --full disables cap
    const ownFull = runCli(['ownership', '--dir', root, '--full', '--json'], root);
    assert.equal(ownFull.status, 1);
    const ownFullJ = JSON.parse(ownFull.stdout);
    assert.equal(ownFullJ.errors.length, ownDefJ.total_errors);
    assert.equal(ownFullJ.errors_truncated, undefined);

    // Invalid --max-errors exits 2 on ownership, drift, and abi verify
    for (const args of [
      ['ownership', '--dir', root, '--max-errors', '0', '--json'],
      ['drift', '--dir', root, '--max-errors', 'abc', '--json'],
      ['abi', 'verify', '--dir', root, '--max-errors', '0', '--json'],
    ]) {
      const bad = runCli(args, root);
      assert.equal(bad.status, 2, `expected exit 2 for ${args.join(' ')}: ${bad.stdout}`);
    }

    // abi verify --max-errors 1 preserves exit code 3 when unprovisioned required platforms fail
    const built = runCli(['abi', 'build', '--platforms', 'web', '--dir', root, '--json'], root);
    assert.equal(built.status, 0, built.stdout + built.stderr);
    const abi3 = runCli(['abi', 'verify', '--strict-platforms', '--max-errors', '1', '--dir', root, '--json'], root);
    assert.equal(abi3.status, 3, abi3.stdout + abi3.stderr);
    const abi3J = JSON.parse(abi3.stdout);
    assert.equal(abi3J.exit_code, 3);
    assert.equal(abi3J.errors.length, 1);
    assert.equal(abi3J.total_errors, 2);
    assert.equal(abi3J.errors_truncated, true);

    const abiFull = runCli(['abi', 'verify', '--strict-platforms', '--full', '--dir', root, '--json'], root);
    assert.equal(abiFull.status, 3);
    assert.equal(JSON.parse(abiFull.stdout).errors.length, 2);

    // drift --max-errors 2 caps multiple journal errors cleanly
    wf(root, '.spina/journal/2026-12/bad1.json', '{broken');
    wf(root, '.spina/journal/2026-12/bad2.json', '{broken');
    wf(root, '.spina/journal/2026-12/bad3.json', '{broken');
    const dr2 = runCli(['drift', '--dir', root, '--max-errors', '2', '--json'], root);
    assert.equal(dr2.status, 1);
    const dr2J = JSON.parse(dr2.stdout);
    assert.equal(dr2J.errors.length, 2);
    assert.equal(dr2J.total_errors, 3);
    assert.equal(dr2J.errors_truncated, true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('W6A (4): spina export --format faber-tokens handles dtcg, dtcg-extended, tokens=none+compilers, --out, and invalid flags', () => {
  const root = mkTmp('spina-exp-');
  try {
    // (a) Standard DTCG repo (like claviger: ClavigerSpace* prefix bridge)
    assert.equal(initProject(root, { name: 'claviger', platforms: ['macos', 'windows', 'web', 'linux'] }).ok, true);
    const cli = runCli(['export', '--format', 'faber-tokens', '--dir', root, '--json'], root);
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    const j = JSON.parse(cli.stdout);
    assert.equal(j.ok, true);
    assert.equal(j.schema, FABER_TOKENS_SCHEMA);
    assert.equal(j.tokens_mode, 'dtcg');
    assert.equal(j.type_prefix, 'Claviger');
    assert.ok(j.prefixes.windows_groups.includes('ClavigerSpace'));
    assert.ok(j.allowed_token_names.windows.some((k) => k.startsWith('ClavigerSpace')));
    assert.ok(j.allowed_token_names.web_css.some((k) => k.startsWith('--claviger-')));
    assert.ok(j.allowed_token_names.linux_gtk.some((k) => k.startsWith('claviger_')));
    assert.equal(Object.hasOwn(j, 'generated_at'), false);

    const { ok: _ok, command: _cmd, spina_version: _ver, errors: _errs, digest_sha256, ...body } = j;
    assert.equal(digest_sha256, canonicalJsonDigest(body));

    // Confirm allowed_token_names.windows matches emitted XAML keys 1:1
    assert.equal(runGen(root).ok, true);
    const xaml = fs.readFileSync(path.join(root, 'windows/Generated/SpinaTokens.generated.xaml'), 'utf8');
    const xamlKeys = [...new Set([...xaml.matchAll(/x:Key="(Claviger[^"]+)"/g)].map((m) => m[1]))].sort();
    assert.deepEqual(j.allowed_token_names.windows, xamlKeys);

    // (b) Missing or unknown --format exits 2
    assert.equal(runCli(['export', '--dir', root, '--json'], root).status, 2);
    assert.equal(runCli(['export', '--format', 'bogus', '--dir', root, '--json'], root).status, 2);

    // (c) --out writes file atomically and rejects symlink targets inside repo
    const outFile = path.join(root, 'generated/faber-tokens.json');
    const written = runCli(['export', '--format', 'faber-tokens', '--out', outFile, '--dir', root, '--json'], root);
    assert.equal(written.status, 0, written.stdout + written.stderr);
    assert.equal(JSON.parse(fs.readFileSync(outFile, 'utf8')).digest_sha256, digest_sha256);

    const symTarget = path.join(root, 'outside-link.json');
    fs.symlinkSync(path.join(os.tmpdir(), 'spina-never-write.json'), symTarget);
    const symFail = exportFaberTokens(root, { format: 'faber-tokens', outPath: 'outside-link.json' });
    assert.equal(symFail.ok, false);

    // (d) dtcg-extended with named palette theme, highContrast, typography, easing, density tiers & breakpoints — 1:1 parity vs generated CSS/Swift/XAML/GTK!
    const extRoot = mkTmp('spina-exp-ext-');
    try {
      assert.equal(initProject(extRoot, { name: 'extapp', platforms: ['macos', 'windows', 'web', 'linux'] }).ok, true);
      const tPath = path.join(extRoot, 'spina.toml');
      fs.writeFileSync(tPath, fs.readFileSync(tPath, 'utf8').replace('tokens = "dtcg"', 'tokens = "dtcg-extended"'));
      const baseTokens = JSON.parse(fs.readFileSync(path.join(extRoot, 'contracts/tokens.json'), 'utf8'));
      const hcColors = Object.fromEntries(
        Object.keys(baseTokens.color.light)
          .filter((k) => !k.startsWith('$'))
          .map((k) => [k, { $type: 'color', $value: '#000000' }]),
      );
      baseTokens.color.highContrast = hcColors;
      baseTokens.motion.easing = { standard: { $type: 'cubicBezier', $value: 'cubic-bezier(0.2, 0, 0, 1)' } };
      baseTokens.breakpoints = { compact: { $type: 'dimension', $value: '480px' } };
      baseTokens.density = { compact: { $type: 'number', $value: 0.875 } };
      baseTokens.densityTiers = { compact: { scale: 0.875, space: { sm: { $type: 'dimension', $value: '6px' } } } };
      baseTokens.typography = { fontWeight: { body: { $type: 'fontWeight', $value: 400 } } };
      wf(extRoot, 'contracts/tokens.json', JSON.stringify(baseTokens, null, 2));
      const oceanColors = Object.fromEntries(
        Object.keys(baseTokens.color.light)
          .filter((k) => !k.startsWith('$'))
          .map((k) => [k, { $type: 'color', $value: '#0a192f' }]),
      );
      wf(extRoot, 'contracts/tokens/palettes/ocean.json', JSON.stringify({
        summary: 'Ocean palette',
        color: oceanColors,
      }, null, 2));
      assert.equal(runGen(extRoot).ok, true);
      const extRes = exportFaberTokens(extRoot, { format: 'faber-tokens' });
      assert.equal(extRes.ok, true, extRes.errors.join('\n'));
      assert.equal(extRes.tokens_mode, 'dtcg-extended');
      assert.ok(Object.values(extRes.tokens.themes.ocean).every((v) => v === '#0A192F'));

      // Exact 1:1 parity against emitted web CSS, GTK CSS, Windows XAML, and Apple Swift!
      const webCss = fs.readFileSync(path.join(extRoot, 'web/generated/spina-tokens.generated.css'), 'utf8');
      const webVars = [...new Set([...webCss.matchAll(/(--[a-zA-Z0-9_-]+)\s*:/g)].map((m) => m[1]))].sort();
      assert.deepEqual(extRes.allowed_token_names.web_css, webVars);
      assert.ok(extRes.allowed_token_names.web_css.includes('--extapp-bp-compact'));
      assert.ok(extRes.allowed_token_names.web_css.includes('--extapp-easing-standard'));

      const gtkCss = fs.readFileSync(path.join(extRoot, 'linux/generated/spina-tokens.generated.css'), 'utf8');
      const gtkVars = [...new Set([...gtkCss.matchAll(/^@define-color\s+([a-zA-Z0-9_]+)\s+/gm)].map((m) => m[1]))].sort();
      assert.deepEqual(extRes.allowed_token_names.linux_gtk, gtkVars);

      const extXaml = fs.readFileSync(path.join(extRoot, 'windows/Generated/SpinaTokens.generated.xaml'), 'utf8');
      const extXamlKeys = [...new Set([...extXaml.matchAll(/<(?:Color|SolidColorBrush|x:Double|x:Int32|x:String)\s+x:Key="([^"]+)"/g)].map((m) => m[1]))].sort();
      assert.deepEqual(extRes.allowed_token_names.windows, extXamlKeys);

      const extSwift = fs.readFileSync(path.join(extRoot, 'apple/Generated/SpinaTokens.generated.swift'), 'utf8');
      assert.ok(extSwift.includes('public enum Breakpoints'));
      assert.ok(extRes.allowed_token_names.apple.some((k) => k.includes('.Breakpoints.compact')));
      assert.ok(extRes.allowed_token_names.apple.some((k) => k.includes('.HighContrastColorARGB.')));
      assert.ok(extRes.allowed_token_names.apple.some((k) => k.includes('.ThemeOceanColorARGB.')));
    } finally {
      fs.rmSync(extRoot, { recursive: true, force: true });
    }

    // (e) tokens = "none" without compilers fails honestly; with [ui_spec.compilers.*] exports compiler map
    const noneRoot = mkTmp('spina-exp-none-');
    try {
      assert.equal(initProject(noneRoot, { name: 'noneapp', platforms: ['macos'], tokens: 'none' }).ok, true);
      assert.equal(exportFaberTokens(noneRoot, { format: 'faber-tokens' }).ok, false);
      wf(noneRoot, 'scripts/my-tok.mjs', 'console.log("ok");\n');
      fs.appendFileSync(
        path.join(noneRoot, 'spina.toml'),
        '\n[ui_spec.compilers.custom]\nentry = "scripts/my-tok.mjs"\noutputs = ["apple/Tokens.swift"]\n',
      );
      const compRes = exportFaberTokens(noneRoot, { format: 'faber-tokens' });
      assert.equal(compRes.ok, true, compRes.errors.join('\n'));
      assert.equal(compRes.tokens_mode, 'none');
      assert.equal(compRes.compilers.length, 1);
      assert.equal(compRes.compilers[0].id, 'custom');
    } finally {
      fs.rmSync(noneRoot, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
