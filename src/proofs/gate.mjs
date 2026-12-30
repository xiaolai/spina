/**
 * Governance & CI integration:
 *   - `runGate`       (SHA-bound deterministic receipt via Rattle `computeGateReceiptVerdict`)
 *   - `installHooks`  (worktree-safe git hook dir, default pre-push `--mode dev`, refuses foreign hooks)
 *   - `initCi`        (`.github/workflows/spina.yml` or `.legion/verification.yaml`, never overwrites)
 *   - `readLedger`    (pure read-only `git log` reader — zero SQLite, zero daemon, zero writes)
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { ALL_SURFACES, SPINA_VERSION, configFileRel, contractsDirRel, lockFileRel } from '../kernel/constants.mjs';
import { loadSpinaConfig } from '../kernel/config.mjs';
import { runCheck } from '../invariants/check.mjs';
import { gitCatFileBatch, resolveCommit } from '../kernel/git.mjs';
import { hashContractsDir, sha256String } from '../kernel/hash.mjs';
import { GATE_RECEIPT_VERDICT_NAMES, buildGateReceipt, canonicalJsonDigest, cleanGitEnv } from '../kernel/lifecycle.mjs';
import { hasEvidenceOptIn } from './evidence-schema.mjs';
import { revalidateEvidenceBindings, runEvidence } from './evidence.mjs';
import { isPlainObject, writeFileAtomicExcl } from '../kernel/utils.mjs';

const HOOK_MARKER = '# spina-managed-hook';

export function gitState(repoRoot) {
  const env = cleanGitEnv();
  try {
    const inside = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--is-inside-work-tree'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (inside !== 'true') return { inGit: false, repoSha: null, treeSha: null, dirty: true, projectRoot: null };
  } catch {
    return { inGit: false, repoSha: null, treeSha: null, dirty: true, projectRoot: null };
  }
  let repoSha = null;
  try {
    repoSha = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim() || null;
  } catch {}
  let treeSha = null;
  try {
    treeSha = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD^{tree}'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim() || null;
  } catch {}
  let dirty = true;
  try {
    const status = execFileSync('git', ['-C', repoRoot, 'status', '--porcelain'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    dirty = status.length > 0;
  } catch {}
  let projectRoot = null;
  try {
    const gitPrefix = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--show-prefix'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).replace(/\r?\n$/, '');
    projectRoot = gitPrefix.replace(/\/+$/, '') || '.';
  } catch {}
  return { inGit: true, repoSha, treeSha, dirty, projectRoot };
}

const REQUIRED_RECEIPT_KEYS = [
  'schema_version', 'repo_sha', 'dirty', 'spina_version', 'contract_sha256',
  'mode', 'verdict', 'invariant_fail', 'cell_counts', 'unprovisioned_cells', 'digest_sha256',
];
const OPTIONAL_RECEIPT_KEYS = new Set(['renderer_tests', 'evidence_targets', 'coverage']);
const ALLOWED_RECEIPT_KEYS = new Set([...REQUIRED_RECEIPT_KEYS, ...OPTIONAL_RECEIPT_KEYS]);

function isExistingSpinaReceipt(abs) {
  try {
    const doc = JSON.parse(fs.readFileSync(abs, 'utf8'));
    if (!isPlainObject(doc)) return false;
    const keys = Object.keys(doc);
    if (!keys.every((k) => ALLOWED_RECEIPT_KEYS.has(k))) return false;
    if (!REQUIRED_RECEIPT_KEYS.every((k) => Object.hasOwn(doc, k))) return false;
    if (Object.hasOwn(doc, 'renderer_tests') && (!Array.isArray(doc.renderer_tests) || !doc.renderer_tests.every(isPlainObject))) return false;
    if (Object.hasOwn(doc, 'evidence_targets') && (!Array.isArray(doc.evidence_targets) || !doc.evidence_targets.every(isPlainObject))) return false;
    if (Object.hasOwn(doc, 'coverage') && !isPlainObject(doc.coverage)) return false;
    if (doc.schema_version !== 1 || (doc.mode !== 'dev' && doc.mode !== 'pr' && doc.mode !== 'release')) return false;
    if (typeof doc.dirty !== 'boolean' || typeof doc.invariant_fail !== 'boolean') return false;
    if (typeof doc.spina_version !== 'string' || !GATE_RECEIPT_VERDICT_NAMES.includes(doc.verdict)) return false;
    if (!isPlainObject(doc.cell_counts) || !Array.isArray(doc.unprovisioned_cells)) return false;
    if (typeof doc.digest_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(doc.digest_sha256)) return false;
    const { digest_sha256, ...body } = doc;
    return canonicalJsonDigest(body) === digest_sha256;
  } catch { return false; }
}

function loadRendererReceipts(filePath) {
  const abs = path.resolve(filePath);
  let st;
  try { st = fs.lstatSync(abs); } catch (err) { return { ok: false, error: `Cannot read --renderer-receipts "${filePath}": ${err.message}`, entries: [] }; }
  if (st.isSymbolicLink() || !st.isFile()) return { ok: false, error: `--renderer-receipts "${filePath}" must be a regular file (symlinks rejected)`, entries: [] };
  let doc;
  try { doc = JSON.parse(fs.readFileSync(abs, 'utf8')); } catch (err) { return { ok: false, error: `Invalid JSON in --renderer-receipts "${filePath}": ${err.message}`, entries: [] }; }
  if (Array.isArray(doc)) return { ok: true, error: null, entries: doc };
  if (isPlainObject(doc) && Array.isArray(doc.renderer_tests)) {
    const looksLikeEnvelope = REQUIRED_RECEIPT_KEYS.some((k) => Object.hasOwn(doc, k));
    if (looksLikeEnvelope) {
      if (!isExistingSpinaReceipt(abs)) {
        return { ok: false, error: `--renderer-receipts "${filePath}" is not a valid integrity-checked Spina receipt`, entries: [] };
      }
      if (doc.dirty !== false) {
        return { ok: false, error: `--renderer-receipts "${filePath}" was produced on a dirty working tree (fail closed)`, entries: [] };
      }
      if (doc.verdict === 'FAIL') {
        return { ok: false, error: `--renderer-receipts "${filePath}" enclosing receipt verdict is FAIL (fail closed)`, entries: [] };
      }
    }
    return { ok: true, error: null, entries: doc.renderer_tests };
  }
  return { ok: false, error: `--renderer-receipts "${filePath}" must be a JSON array or receipt object with renderer_tests[]`, entries: [] };
}

function findMatchingRendererReceipt(entries, { platform, repoSha, contractSha, commandSha, projectRoot }) {
  if (!repoSha || !contractSha || !projectRoot) return null;
  for (const e of entries) {
    if (!isPlainObject(e)) continue;
    if (e.platform !== platform || e.repo_sha !== repoSha || e.contract_sha256 !== contractSha || e.command_sha256 !== commandSha) continue;
    if (typeof e.project_root !== 'string' || e.project_root !== projectRoot) continue;
    if (e.dirty !== false) continue;
    if (e.ok !== true || e.exit_code !== 0) continue;
    if (typeof e.digest_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(e.digest_sha256)) continue;
    const { digest_sha256, ...body } = e;
    if (canonicalJsonDigest(body) !== digest_sha256) continue;
    return e;
  }
  return null;
}

export function resolvePathCanonical(abs) {
  const missing = [];
  let cur = path.resolve(abs);
  while (true) {
    try {
      const real = fs.realpathSync(cur);
      return path.resolve(real, ...missing.reverse());
    } catch (err) {
      if (!err || err.code !== 'ENOENT') throw err;
      const parent = path.dirname(cur);
      if (parent === cur) return path.resolve(abs);
      missing.push(path.basename(cur));
      cur = parent;
    }
  }
}

/** Safely write a receipt JSON without clobbering symlinks, directories, non-receipt files, or `contracts/`. */
export function writeReceiptSafe(receiptPath, receiptObj, { repoRoot = null, config = null } = {}) {
  const abs = path.resolve(receiptPath);
  if (repoRoot) {
    const cDir = config?.paths?.contracts ?? config?._contractsDir ?? 'contracts';
    const contractsRoot = path.resolve(repoRoot, cDir);
    const realContractsRoot = resolvePathCanonical(contractsRoot);
    const realTarget = resolvePathCanonical(abs);
    if (
      abs === contractsRoot || abs.startsWith(contractsRoot + path.sep)
      || realTarget === realContractsRoot || realTarget.startsWith(realContractsRoot + path.sep)
    ) {
      throw new Error(`Refusing to write receipt inside ${cDir}/ (circular binding): ${abs}`);
    }
  }
  let st = null;
  try { st = fs.lstatSync(abs); } catch (err) { if (!err || err.code !== 'ENOENT') throw err; }
  if (st !== null) {
    if (st.isSymbolicLink()) throw new Error(`Refusing to overwrite symlink receipt path: ${abs}`);
    if (!st.isFile()) throw new Error(`Refusing to overwrite non-file receipt path: ${abs}`);
    if (!isExistingSpinaReceipt(abs)) throw new Error(`Refusing to overwrite existing non-receipt file: ${abs}`);
  }
  writeFileAtomicExcl(abs, JSON.stringify(receiptObj, null, 2) + '\n');
  return abs;
}

export function runGate(repoRoot, {
  mode = 'dev',
  base = null,
  head = 'HEAD',
  receiptPath = null,
  runRenderers = false,
  rendererReceiptsPath = null,
  runEvidence: shouldRunEvidence = false,
  evidenceReceiptsPath = null,
  configPath = null,
} = {}) {
  const cfgRes = loadSpinaConfig(repoRoot, { configPath });
  const config = cfgRes.ok ? cfgRes.config : null;
  const gs = gitState(repoRoot);
  // Fail closed if --head points to a commit other than the checked-out HEAD bound into the receipt.
  if (head !== 'HEAD' || gs.inGit) {
    if (head !== 'HEAD') {
      const headRes = resolveCommit(repoRoot, head, '--head');
      if (!headRes.ok) {
        return { ok: false, mode, verdict: 'FAIL', receipt: null, receipt_path: null, warnings: [], errors: [headRes.error] };
      }
      if (gs.inGit && gs.repoSha && headRes.sha !== gs.repoSha) {
        return {
          ok: false,
          mode,
          verdict: 'FAIL',
          receipt: null,
          receipt_path: null,
          warnings: [],
          errors: [`spina gate run: --head (${headRes.sha.slice(0, 12)}) must match checked-out HEAD (${gs.repoSha.slice(0, 12)}); checkout the target commit before issuing a SHA-bound receipt`],
        };
      }
    }
  }
  const hasCoverageOptIn = config ? hasEvidenceOptIn(repoRoot, config).optedIn : false;
  const check = runCheck(repoRoot, {
    mode,
    base,
    head,
    receiptsPath: evidenceReceiptsPath,
    evidenceReceiptsPath,
    skipEvidence: hasCoverageOptIn,
    configPath,
  });
  let contractSha = null;
  try { contractSha = hashContractsDir(repoRoot, config).contractSha256; } catch {}

  let receipt = buildGateReceipt({
    repoSha: gs.repoSha,
    dirty: gs.dirty,
    contractSha256: contractSha,
    mode,
    checkResult: check,
  });

  const warnings = [...(check.cell_matrix?.warnings ?? [])];
  const errors = [...(check.errors ?? [])];
  const prAllowUnprov = mode === 'pr'
    ? new Set(Array.isArray(config?.pr?.allow_unprovisioned) ? config.pr.allow_unprovisioned : [])
    : new Set();
  if (mode === 'release' && gs.dirty) {
    errors.push('spina gate run --mode release: working tree is dirty or outside git (fail closed)');
  }

  let evidenceRes = null;
  if (hasCoverageOptIn && config) {
    const executeEvidence = evidenceReceiptsPath
      ? Boolean(shouldRunEvidence)
      : (mode === 'release' || Boolean(shouldRunEvidence));
    evidenceRes = runEvidence(repoRoot, config, {
      mode,
      execute: executeEvidence,
      receiptsPath: evidenceReceiptsPath,
      receiptOutPath: receiptPath,
      gs,
    });
    warnings.push(...(evidenceRes.warnings ?? []));
    errors.push(...(evidenceRes.errors ?? []));

    const { digest_sha256: _oldEvDigest, ...baseEvBody } = receipt;
    const evDirty = Boolean(baseEvBody.dirty || evidenceRes.dirty_after);
    const evInvFail = Boolean(baseEvBody.invariant_fail || !evidenceRes.ok);
    const evUnprovList = evidenceRes.unprovisioned_checks ?? [];
    const evUnprov = evUnprovList.length > 0;
    const evUnexpectedUnprov = mode === 'pr'
      ? evUnprovList.filter((u) => !prAllowUnprov.has(String(u.col ?? '').split(':')[0])).length
      : evUnprovList.length;
    if (mode === 'pr' && evUnexpectedUnprov > 0) {
      errors.push(`INV_EVIDENCE_COVERAGE (pr mode): ${evUnexpectedUnprov} unexpected UNPROVISIONED evidence target(s) fail closed`);
    }
    const evVerdict = (baseEvBody.verdict === 'FAIL' || !evidenceRes.ok || (mode === 'release' && (evDirty || evUnprov)) || (mode === 'pr' && evUnexpectedUnprov > 0))
      ? 'FAIL'
      : (baseEvBody.verdict === 'PASS_WITH_UNPROVISIONED' || evUnprov)
        ? 'PASS_WITH_UNPROVISIONED'
        : 'PASS';
    const nextEvBody = {
      ...baseEvBody,
      dirty: evDirty,
      invariant_fail: evInvFail,
      verdict: evVerdict,
      evidence_targets: evidenceRes.entries,
      coverage: evidenceRes.coverage,
    };
    receipt = { ...nextEvBody, digest_sha256: canonicalJsonDigest(nextEvBody) };
  }

  const configuredRenderers = config
    ? ALL_SURFACES.filter((pl) => typeof config.renderers?.[pl]?.test_cmd === 'string' && config.renderers[pl].test_cmd.length > 0)
    : [];

  if (configuredRenderers.length > 0) {
    let importedEntries = [];
    const rendererTests = [];
    let rendererFail = false;
    let rendererUnprov = false;
    let rendererUnexpectedUnprov = 0;
    let anyPostDirty = false;
    if (rendererReceiptsPath) {
      const imp = loadRendererReceipts(rendererReceiptsPath);
      if (!imp.ok) {
        rendererFail = true;
        errors.push(imp.error);
      } else {
        importedEntries = imp.entries;
      }
    }

    const shellPath = process.platform === 'win32'
      ? (process.env.ComSpec || process.env.COMSPEC || 'cmd.exe')
      : '/bin/sh';

    if (!rendererFail) {
      for (const pl of configuredRenderers) {
        const cmd = config.renderers[pl].test_cmd;
        const cmdSha = sha256String(cmd);
        const matched = (!gs.dirty && gs.projectRoot) ? findMatchingRendererReceipt(importedEntries, {
          platform: pl,
          repoSha: gs.repoSha,
          contractSha,
          commandSha: cmdSha,
          projectRoot: gs.projectRoot,
        }) : null;
        if (matched) {
          rendererTests.push(matched);
          continue;
        }
        if (mode === 'release' || runRenderers) {
          // Trust boundary: renderer `test_cmd` runs repo-configured shell commands; execute only on trusted repositories.
          let exitCode = 0;
          let runErr = null;
          const execRes = spawnSync(cmd, {
            shell: shellPath,
            cwd: repoRoot,
            env: cleanGitEnv(),
            timeout: 300000,
            stdio: ['ignore', 'pipe', 'pipe'],
            encoding: 'utf8',
          });
          if (execRes.error) {
            exitCode = 1;
            runErr = execRes.error.message;
          } else if (execRes.status !== 0) {
            exitCode = Number.isInteger(execRes.status) ? execRes.status : 1;
            runErr = (execRes.stderr || execRes.stdout || `exit ${exitCode}`).toString().trim();
          }
          const postGs = gitState(repoRoot);
          const headChanged = postGs.inGit !== gs.inGit || postGs.repoSha !== gs.repoSha || postGs.projectRoot !== gs.projectRoot;
          const becameDirty = !gs.dirty && postGs.dirty;
          const entryDirty = Boolean(gs.dirty || postGs.dirty);
          if (postGs.dirty) anyPostDirty = true;
          const entryOk = exitCode === 0 && !headChanged && !(gs.inGit && gs.projectRoot === null) && !(mode === 'release' && becameDirty);
          const entryBody = {
            platform: pl,
            project_root: gs.projectRoot,
            command_sha256: cmdSha,
            repo_sha: gs.repoSha,
            contract_sha256: contractSha,
            dirty: entryDirty,
            exit_code: exitCode,
            ok: entryOk,
            ran_at: new Date().toISOString(),
          };
          rendererTests.push({ ...entryBody, digest_sha256: canonicalJsonDigest(entryBody) });
          if (gs.inGit && gs.projectRoot === null) {
            rendererFail = true;
            errors.push(`git rev-parse --show-prefix unavailable for ${pl}; refusing reusable renderer receipt (fail closed)`);
          }
          if (exitCode !== 0) {
            rendererFail = true;
            errors.push(`renderer test_cmd failed for ${pl} (exit ${exitCode})${runErr ? `: ${runErr.slice(0, 200)}` : ''}`);
          }
          if (headChanged) {
            rendererFail = true;
            errors.push(`renderer test_cmd for ${pl} changed HEAD (${gs.repoSha?.slice(0, 12) ?? 'none'} -> ${postGs.repoSha?.slice(0, 12) ?? 'none'}) (fail closed)`);
            break;
          }
          if (mode === 'release' && becameDirty) {
            rendererFail = true;
            errors.push('spina gate run --mode release: renderer test_cmd dirtied working tree (fail closed)');
          }
        } else {
          rendererUnprov = true;
          if (mode === 'pr' && !prAllowUnprov.has(pl)) rendererUnexpectedUnprov++;
          warnings.push(`renderer test UNPROVISIONED for ${pl} (pass --run-renderers or --renderer-receipts)`);
          const entryBody = {
            platform: pl,
            project_root: gs.projectRoot,
            command_sha256: cmdSha,
            repo_sha: gs.repoSha,
            contract_sha256: contractSha,
            dirty: Boolean(gs.dirty),
            exit_code: null,
            ok: null,
            status: 'UNPROVISIONED',
            ran_at: null,
          };
          rendererTests.push({ ...entryBody, digest_sha256: canonicalJsonDigest(entryBody) });
        }
      }
    }

    const { digest_sha256: _oldDigest, ...baseBody } = receipt;
    const finalDirty = Boolean(baseBody.dirty || anyPostDirty);
    let nextInvFail = Boolean(baseBody.invariant_fail);
    let nextEvidenceFields = {};
    if (hasCoverageOptIn && config && evidenceRes) {
      const prevErrLen = (evidenceRes.errors ?? []).length;
      const reval = revalidateEvidenceBindings(repoRoot, config, evidenceRes, {
        mode,
        gs,
        excludedPaths: [evidenceReceiptsPath, receiptPath],
      });
      if (reval !== evidenceRes) {
        evidenceRes = reval;
        nextInvFail = true;
        errors.push(...(reval.errors ?? []).slice(prevErrLen));
        nextEvidenceFields = {
          evidence_targets: reval.entries,
          coverage: reval.coverage,
        };
      }
    }
    if (mode === 'pr' && rendererUnexpectedUnprov > 0) {
      errors.push(`renderer tests (pr mode): ${rendererUnexpectedUnprov} unexpected UNPROVISIONED renderer test(s) fail closed`);
    }
    const nextVerdict = (baseBody.verdict === 'FAIL' || rendererFail || nextInvFail || (mode === 'release' && (finalDirty || rendererUnprov)) || (mode === 'pr' && rendererUnexpectedUnprov > 0))
      ? 'FAIL'
      : (baseBody.verdict === 'PASS_WITH_UNPROVISIONED' || rendererUnprov)
        ? 'PASS_WITH_UNPROVISIONED'
        : 'PASS';
    const nextBody = {
      ...baseBody,
      ...nextEvidenceFields,
      dirty: Boolean(finalDirty || evidenceRes?.dirty_after),
      invariant_fail: nextInvFail,
      verdict: nextVerdict,
      renderer_tests: rendererTests,
    };
    receipt = { ...nextBody, digest_sha256: canonicalJsonDigest(nextBody) };
  }

  let writtenReceipt = null;
  if (receiptPath) {
    try { writtenReceipt = writeReceiptSafe(receiptPath, receipt, { repoRoot, config }); }
    catch (err) { errors.push(`Failed writing receipt: ${err.message}`); }
  }
  const ok = receipt.verdict !== 'FAIL' && errors.length === 0;
  return {
    ok,
    mode,
    verdict: receipt.verdict,
    receipt,
    ...(evidenceRes ? { coverage: evidenceRes.coverage } : {}),
    receipt_path: writtenReceipt,
    warnings,
    errors,
  };
}

export function checkHooksInstallable(repoRoot, { preCommit = false, prePush = false } = {}) {
  const env = cleanGitEnv();
  let hooksRel;
  try {
    hooksRel = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--git-path', 'hooks'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  } catch (err) {
    return { ok: false, hooksDir: null, errors: [`--with-hooks requires an existing git repository: ${err.message}`] };
  }
  const hooksDir = path.resolve(repoRoot, hooksRel);
  const names = [...(preCommit ? ['pre-commit'] : []), ...(prePush || !preCommit ? ['pre-push'] : [])];
  const errors = [];
  for (const name of names) {
    const abs = path.join(hooksDir, name);
    if (fs.existsSync(abs) && !fs.readFileSync(abs, 'utf8').includes(HOOK_MARKER)) {
      errors.push(`Refusing to overwrite existing foreign hook "${abs}" (missing ${HOOK_MARKER} marker)`);
    }
  }
  return { ok: errors.length === 0, hooksDir, errors };
}

function cfgFlagSuffix(explicitCfgRel) {
  if (!explicitCfgRel) return '';
  const quoted = `'${explicitCfgRel.replace(/'/g, "'\\''")}'`;
  return ` --config ${quoted}`;
}

export function installHooks(repoRoot, { preCommit = false, prePush = false, configPath = null } = {}) {
  const pre = checkHooksInstallable(repoRoot, { preCommit, prePush });
  if (!pre.ok) return { ok: false, hooks_dir: pre.hooksDir, installed: [], errors: pre.errors };
  let explicitCfgRel = null;
  if (configPath) {
    const cfgRes = loadSpinaConfig(repoRoot, { configPath });
    if (!cfgRes.ok) return { ok: false, hooks_dir: pre.hooksDir, installed: [], errors: cfgRes.errors };
    explicitCfgRel = configFileRel(cfgRes.config);
  }
  const cfgArg = cfgFlagSuffix(explicitCfgRel);
  const hooksDir = pre.hooksDir;
  const targets = [];
  if (preCommit) targets.push({ name: 'pre-commit', body: `#!/bin/sh\n${HOOK_MARKER}\nset -eu\nspina gen --check${cfgArg}\n` });
  if (prePush || !preCommit) targets.push({ name: 'pre-push', body: `#!/bin/sh\n${HOOK_MARKER}\nset -eu\n# Default dev mode avoids blocking laptops without cross-SDK toolchains (release runs in CI).\nspina gate run --mode dev${cfgArg}\n` });

  const installed = [];
  const errors = [];
  for (const t of targets) {
    const abs = path.join(hooksDir, t.name);
    try {
      fs.mkdirSync(hooksDir, { recursive: true });
      writeFileAtomicExcl(abs, t.body);
      fs.chmodSync(abs, 0o755);
      installed.push(abs);
    } catch (err) {
      errors.push(`Failed installing hook ${t.name}: ${err.message}`);
    }
  }
  return { ok: errors.length === 0, hooks_dir: hooksDir, installed, errors };
}

const githubWorkflow = (cfgArg = '') => {
  const installRef = SPINA_VERSION.includes('-') ? 'main' : `v${SPINA_VERSION}`;
  return `# Generated by spina gate init-ci --provider github
# Node >=20 required. Zero --skip-* flags.
# Dev mode surfaces missing cross-OS SDKs honestly as UNPROVISIONED;
# enable release mode only on runners provisioning every declared target SDK.
name: spina
on:
  pull_request:
  push:
    branches: [main]
jobs:
  check-dev:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - name: Ensure Spina CLI is installed
        run: |
          if ! command -v spina >/dev/null 2>&1; then
            npm install --global "git+https://github.com/xiaolai/spina.git#${installRef}"
          fi
      - run: spina gen --check${cfgArg}
      - name: Run Spina gate
        run: |
          BASE="\${{ github.event.pull_request.base.sha }}"
          if [ -z "$BASE" ] && [ -n "\${{ github.event.before }}" ] && [ "\${{ github.event.before }}" != "0000000000000000000000000000000000000000" ]; then
            BASE="\${{ github.event.before }}"
          fi
          if [ -z "$BASE" ]; then
            BASE="$(git rev-parse --verify --quiet HEAD~1 2>/dev/null || true)"
          fi
          if [ -n "$BASE" ]; then
            spina gate run --mode dev${cfgArg} --base "$BASE" --receipt spina-receipt.json
          else
            spina gate run --mode dev${cfgArg} --receipt spina-receipt.json
          fi
      - uses: actions/upload-artifact@v4
        with:
          name: spina-receipt
          path: spina-receipt.json
`;
};

const legionVerificationYaml = (cfgRel = 'spina.toml', lockRel = 'spina.lock', cDir = 'contracts', ratchetRel = 'spina.ratchet.json', cfgArg = '') => {
  const cfgArgYaml = cfgArg.replace(/'/g, "''");
  return `# Generated by spina gate init-ci --provider legion
# Honest dev vs release split: add release gate only where all target SDKs exist.
# Repos enabling [journal] MUST pass --base <ref> to release/strict gates (e.g. \`spina gate run --mode release --base origin/main\`).
version: 1
always_required:
  - spina_gen_check
  - spina_gate_dev
verifiers:
  spina_gen_check:
    repo: "."
    runner: "local"
    replay_target: "REAL_IMPL"
    command: "spina gen --check${cfgArg.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"
    timeout_sec: 120
    nightly: true
    spec_version: "1"
  spina_gate_dev:
    repo: "."
    runner: "local"
    replay_target: "REAL_IMPL"
    command: 'sh -c ''BASE="$(git rev-parse --verify --quiet HEAD~1 2>/dev/null || true)"; if [ -n "$BASE" ]; then exec spina gate run --mode dev${cfgArgYaml} --base "$BASE"; else exec spina gate run --mode dev${cfgArgYaml}; fi'''
    timeout_sec: 180
    nightly: true
    spec_version: "1"
rules:
  - name: spina-contracts
    match:
      - "${cfgRel}"
      - "${lockRel}"
      - "${ratchetRel}"
      - "${cDir}/**"
    verifiers:
      - spina_gen_check
      - spina_gate_dev
`;
};

export function initCi(repoRoot, { provider = 'github', configPath = null } = {}) {
  if (provider !== 'github' && provider !== 'legion') {
    return { ok: false, errors: [`Unknown CI provider "${provider}" (expected "github" or "legion")`] };
  }
  let explicitCfgRel = null;
  let cfg = null;
  if (configPath) {
    const cfgRes = loadSpinaConfig(repoRoot, { configPath });
    if (!cfgRes.ok) return { ok: false, errors: cfgRes.errors };
    cfg = cfgRes.config;
    explicitCfgRel = configFileRel(cfg);
  } else {
    const cfgRes = loadSpinaConfig(repoRoot);
    if (cfgRes.ok) cfg = cfgRes.config;
  }
  const cfgArg = cfgFlagSuffix(explicitCfgRel);
  const rel = provider === 'github' ? '.github/workflows/spina.yml' : '.legion/verification.yaml';
  const content = provider === 'github'
    ? githubWorkflow(cfgArg)
    : legionVerificationYaml(
      cfg ? configFileRel(cfg) : 'spina.toml',
      cfg ? lockFileRel(cfg) : 'spina.lock',
      cfg ? contractsDirRel(cfg) : 'contracts',
      cfg?.guards?.ratchet_file || 'spina.ratchet.json',
      cfgArg,
    );
  const abs = path.join(repoRoot, rel);
  if (fs.existsSync(abs)) {
    return { ok: false, errors: [`Refusing to overwrite existing CI file "${rel}"`] };
  }
  try {
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    const fd = fs.openSync(abs, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW ?? 0), 0o644);
    try { fs.writeFileSync(fd, content, 'utf8'); } finally { fs.closeSync(fd); }
    return { ok: true, provider, path: rel, errors: [] };
  } catch (err) {
    return { ok: false, errors: [`Failed writing ${rel}: ${err.message}`] };
  }
}

function parseBatchJson(batchMap, ref, rel) {
  const spec = `${ref}:./${rel}`;
  const entry = batchMap.get(spec);
  if (!entry || !entry.exists) return { exists: false, value: null, error: null };
  if (entry.type !== 'blob') return { exists: true, value: null, error: `Failed reading ${ref}:${rel}: object is ${entry.type}, not blob` };
  try {
    return { exists: true, value: JSON.parse(entry.text), error: null };
  } catch (err) {
    return { exists: true, value: null, error: `Failed reading ${ref}:${rel}: ${err.message}` };
  }
}

function resolveParentCommit(repoRoot, sha, env) {
  const out = execFileSync('git', ['-C', repoRoot, 'rev-list', '--parents', '-n', '1', sha], {
    env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
  const parts = out.split(/\s+/).filter(Boolean);
  if (parts.length <= 1) return { hasParent: false, parentSha: null, available: true };
  const parentSha = parts[1];
  try {
    execFileSync('git', ['-C', repoRoot, 'rev-parse', '--verify', '--quiet', `${parentSha}^{commit}`], { env, stdio: 'ignore' });
    return { hasParent: true, parentSha, available: true };
  } catch {
    return { hasParent: true, parentSha, available: false };
  }
}

function computeRatchetDeltas(prevDoc, currDoc) {
  const deltas = {};
  if (!prevDoc && !currDoc) return deltas;
  for (const sec of ['store_files', 'store_aggregates', 'go_files']) {
    const pm = prevDoc?.[sec] ?? {};
    const cm = currDoc?.[sec] ?? {};
    const keys = new Set([...Object.keys(pm), ...Object.keys(cm)]);
    for (const k of [...keys].sort()) {
      const a = Object.hasOwn(pm, k) ? pm[k] : null;
      const b = Object.hasOwn(cm, k) ? cm[k] : null;
      if (a === b) continue;
      deltas[`${sec}.${k}`] = { prev: a, next: b, delta: a !== null && b !== null ? b - a : null };
    }
  }
  return deltas;
}

/** Pure read-only `git log` reader over lockfile, ratchet, and coverage contract (zero SQLite/daemon). */
export function readLedger(repoRoot, { limit = 20, configPath = null } = {}) {
  const env = cleanGitEnv();
  const max = Number.isInteger(limit) && limit > 0 ? limit : 20;
  let lockRel = 'spina.lock';
  let coverageRel = 'contracts/coverage.json';
  let ratchetRel = 'spina.ratchet.json';
  if (configPath !== null && configPath !== undefined) {
    const cfgRes = loadSpinaConfig(repoRoot, { configPath });
    if (!cfgRes.ok) return { ok: false, events: [], errors: cfgRes.errors };
    lockRel = lockFileRel(cfgRes.config);
    coverageRel = `${contractsDirRel(cfgRes.config)}/coverage.json`;
    ratchetRel = cfgRes.config.guards?.ratchet_file || 'spina.ratchet.json';
  } else {
    const cfgRes = loadSpinaConfig(repoRoot);
    if (cfgRes.ok) {
      lockRel = lockFileRel(cfgRes.config);
      coverageRel = `${contractsDirRel(cfgRes.config)}/coverage.json`;
      ratchetRel = cfgRes.config.guards?.ratchet_file || 'spina.ratchet.json';
    }
  }
  try {
    execFileSync('git', ['-C', repoRoot, 'rev-parse', '--is-inside-work-tree'], { env, stdio: 'ignore' });
  } catch {
    return { ok: false, events: [], errors: ['spina ledger requires a git repository (reads immutable git history; zero SQLite/daemon)'] };
  }
  let logOut = '';
  try {
    logOut = execFileSync('git', ['-C', repoRoot, 'log', '-n', String(max), '--format=%H%x1f%aI%x1f%s', '--', lockRel, ratchetRel, coverageRel], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  } catch (err) {
    return { ok: false, events: [], errors: [`git log failed: ${err.message}`] };
  }
  if (!logOut) return { ok: true, events: [], count: 0, errors: [] };

  // Process oldest -> newest and load the predecessor state before rows[0] for accurate deltas.
  const rows = logOut.split(/\r?\n/).filter(Boolean).map((line) => {
    const [sha, date, subject] = line.split('\x1f');
    return { sha, date, subject };
  }).reverse();

  let prevRatchet = null;
  let predUnavailable = false;
  const errors = [];
  const pInfo = resolveParentCommit(repoRoot, rows[0].sha, env);
  const specs = [];
  if (pInfo.hasParent && pInfo.available) specs.push(`${pInfo.parentSha}:./${ratchetRel}`);
  for (const r of rows) {
    specs.push(`${r.sha}:./${lockRel}`, `${r.sha}:./${ratchetRel}`);
  }
  let batchMap;
  try {
    batchMap = gitCatFileBatch(repoRoot, specs, { env });
  } catch (err) {
    return { ok: false, events: [], errors: [`git cat-file --batch failed: ${err.message}`] };
  }

  if (pInfo.hasParent) {
    if (!pInfo.available) {
      predUnavailable = true;
      errors.push(`Predecessor commit ${pInfo.parentSha.slice(0, 12)} unavailable (shallow history); cannot compute initial deltas`);
    } else {
      const pred = parseBatchJson(batchMap, pInfo.parentSha, ratchetRel);
      if (pred.error) { predUnavailable = true; errors.push(pred.error); }
      else if (pred.exists) prevRatchet = pred.value;
    }
  }

  const events = [];
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const lockRes = parseBatchJson(batchMap, r.sha, lockRel);
    const ratchetRes = parseBatchJson(batchMap, r.sha, ratchetRel);
    if (lockRes.error) errors.push(lockRes.error);
    if (ratchetRes.error) errors.push(ratchetRes.error);
    const currRatchet = ratchetRes.error ? prevRatchet : (ratchetRes.exists ? ratchetRes.value : null);
    const ratchetDeltas = (i === 0 && predUnavailable) ? null : computeRatchetDeltas(prevRatchet, currRatchet);
    if (!ratchetRes.error) prevRatchet = currRatchet;
    events.push({
      sha: r.sha,
      date: r.date,
      subject: r.subject,
      spina_version: lockRes.value?.spina_version ?? null,
      contract_sha256: lockRes.value?.contract_sha256 ?? null,
      ratchet_deltas: ratchetDeltas,
    });
  }
  return { ok: errors.length === 0, events, count: events.length, errors };
}
