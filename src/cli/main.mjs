/**
 * Spina CLI — Day-1 Contract, Codegen, Lifecycle & Guard Kit (Decision #398).
 * Declarative noun-verb command table. Zero runtime dependencies in shipped apps;
 * bundles pure-JS TypeScript 5.9.3 parser (Apache-2.0) for static AST consumption checks. Zero `--skip-*` flags.
 */

import fs from 'node:fs';
import path from 'node:path';
import { SPINA_VERSION } from '../kernel/constants.mjs';
import { initProject, addPlatforms, removePlatforms, initAdaptive } from '../emitters/scaffold.mjs';
import { runGen } from '../emitters/gen.mjs';
import { VALID_ONLY_INVARIANT_IDS, runCheck } from '../invariants/check.mjs';
import { loadSpinaConfig } from '../kernel/config.mjs';
import { hashContractsDir } from '../kernel/hash.mjs';
import { resolveCommit } from '../kernel/git.mjs';
import { buildGateReceipt, canonicalJsonDigest, jsonEnvelope } from '../kernel/lifecycle.mjs';
import { runAdopt } from './adopt.mjs';
import { ratchetInit, ratchetStatus, ratchetTighten } from './ratchet-cli.mjs';
import { runAdaptiveStatus, runDiff, runDoctor, runPlatformList, runStatus, runUpgrade } from './ops.mjs';
import { checkHooksInstallable, gitState, initCi, installHooks, readLedger, resolvePathCanonical, runGate, writeReceiptSafe } from '../proofs/gate.mjs';
import { runGateDiff } from '../invariants/gate-diff.mjs';
import { buildAbi, verifyAbi } from '../invariants/abi.mjs';
import { runImpact } from '../proofs/impact.mjs';
import { getEvidenceStatus } from '../proofs/evidence.mjs';
import { CHECK_EXPLAIN, runReviewSnapshot } from '../proofs/review-snapshot.mjs';
import { buildOwnershipGraph, serializeOwnershipSummary } from '../invariants/ownership.mjs';
import { runClassify } from '../invariants/classify.mjs';
import { projectJournal, recordJournalEvent, runDrift } from '../proofs/journal-ops.mjs';
import { runMigrate } from '../proofs/migrate.mjs';
import { runLiteralPolicy } from '../invariants/literal-policy.mjs';
import { checkProofDiffBounded } from '../proofs/proof-shards.mjs';
import { exportFaberTokens } from '../emitters/export.mjs';

const COMMANDS = {
  init: {
    flags: { '--audio-rt': 'audioRt', '--all': 'all', '--adaptive': 'adaptive', '--with-hooks': 'withHooks', '--dry-run': 'dryRun', '--json': 'json' },
    values: { '--dir': 'dir', '--archetype': 'archetype', '--bridge': 'bridge', '--transport': 'transport', '--timeline-diff': 'timelineDiff', '--tokens': 'tokens', '--i18n': 'i18n', '--schema': 'schema', '--platforms': 'platforms', '--with-ci': 'withCi' },
    positional: 'single',
  },
  adopt: { flags: { '--dry-run': 'dryRun', '--write': 'write', '--json': 'json' }, values: { '--dir': 'dir' }, positional: 'none' },
  'add-platform': { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'multi' },
  gen: { flags: { '--check': 'check', '--dry-run': 'dryRun', '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'none' },
  check: { flags: { '--json': 'json', '--explain': 'explain', '--changed-only': 'changedOnly', '--full': 'full', '--no-cache': 'noCache', '--write-cache': 'writeCache' }, values: { '--dir': 'dir', '--config': 'config', '--mode': 'mode', '--only': 'only', '--receipt': 'receipt', '--base': 'base', '--head': 'head', '--evidence-receipts': 'evidenceReceipts', '--receipts': 'receipts', '--faber-evidence': 'faberEvidence', '--max-errors': 'maxErrors' }, positional: 'none' },
  ownership: { flags: { '--json': 'json', '--full': 'full' }, values: { '--dir': 'dir', '--config': 'config', '--mode': 'mode', '--max-errors': 'maxErrors' }, positional: 'none' },
  classify: { flags: { '--json': 'json', '--working-tree': 'workingTree' }, values: { '--dir': 'dir', '--config': 'config', '--base': 'base', '--head': 'head' }, positional: 'none' },
  record: {
    flags: { '--json': 'json', '--dry-run': 'dryRun', '--permanent': 'permanent', '--no-working-tree': 'noWorkingTree' },
    values: { '--dir': 'dir', '--config': 'config', '--base': 'base', '--head': 'head', '--kind': 'kind', '--summary': 'summary', '--caps': 'caps', '--platforms': 'platforms', '--closes': 'closes', '--os-boundary': 'osBoundary', '--review-by': 'reviewBy', '--approver': 'approver', '--tracking-ref': 'trackingRef', '--evidence-hash': 'evidenceHash' },
    positional: 'none',
  },
  project: { flags: { '--json': 'json', '--write-cache': 'writeCache', '--deterministic': 'deterministic' }, values: { '--dir': 'dir', '--config': 'config', '--receipts': 'receipts', '--faber-evidence': 'faberEvidence' }, positional: 'none' },
  drift: { flags: { '--json': 'json', '--emit-worklist': 'emitWorklist', '--full': 'full' }, values: { '--dir': 'dir', '--config': 'config', '--out': 'out', '--mode': 'mode', '--receipts': 'receipts', '--faber-evidence': 'faberEvidence', '--max-errors': 'maxErrors' }, positional: 'none' },
  export: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--format': 'format', '--out': 'out' }, positional: 'none' },
  migrate: { flags: { '--json': 'json', '--dry-run': 'dryRun', '--write': 'write' }, values: { '--dir': 'dir', '--config': 'config', '--from-mochie-ledger': 'fromMochieLedger', '--from-capability-ledger': 'fromCapabilityLedger', '--from-drift-queue': 'fromDriftQueue', '--from-variances-md': 'fromVariancesMd', '--out-dir': 'outDir', '--journal-dir': 'journalDir', '--review-by': 'reviewBy' }, positional: 'none' },
  proofs: {
    sub: {
      check: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--base': 'base', '--head': 'head' }, positional: 'none' },
    },
  },
  'literal-policy': {
    sub: {
      check: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--policy': 'policy' }, positional: 'none' },
      prune: { flags: { '--write': 'write', '--dry-run': 'dryRun', '--keep-hashes': 'keepHashes', '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--policy': 'policy', '--out': 'out' }, positional: 'none' },
      compact: { flags: { '--write': 'write', '--dry-run': 'dryRun', '--keep-hashes': 'keepHashes', '--prune-reasons': 'pruneReasons', '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--policy': 'policy', '--out': 'out' }, positional: 'none' },
    },
  },
  impact: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--base': 'base', '--head': 'head' }, positional: 'none' },
  diff: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'none' },
  upgrade: { flags: { '--check': 'check', '--dry-run': 'dryRun', '--pin': 'pin', '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'none' },
  doctor: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'none' },
  status: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'none' },
  ledger: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--limit': 'limit' }, positional: 'none' },
  platform: {
    sub: {
      list: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'none' },
      add: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'multi' },
      remove: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'multi' },
    },
  },
  adaptive: {
    sub: {
      init: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--compact-height-max': 'compactHeightMax' }, positional: 'none' },
      status: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'none' },
    },
  },
  ratchet: {
    sub: {
      init: { flags: { '--dry-run': 'dryRun', '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'none' },
      status: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'none' },
      tighten: { flags: { '--dry-run': 'dryRun', '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'none' },
    },
  },
  gate: {
    sub: {
      run: { flags: { '--run-renderers': 'runRenderers', '--run-evidence': 'runEvidence', '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--mode': 'mode', '--base': 'base', '--head': 'head', '--receipt': 'receipt', '--renderer-receipts': 'rendererReceipts', '--evidence-receipts': 'evidenceReceipts' }, positional: 'none' },
      diff: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--base': 'base', '--head': 'head', '--mode': 'mode' }, positional: 'none' },
      'install-hooks': { flags: { '--pre-commit': 'preCommit', '--pre-push': 'prePush', '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config' }, positional: 'none' },
      'init-ci': { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--provider': 'provider' }, positional: 'none' },
    },
  },
  abi: {
    sub: {
      build: { flags: { '--json': 'json', '--emit-index': 'emitIndex' }, values: { '--dir': 'dir', '--config': 'config', '--platforms': 'platforms', '--index': 'index' }, positional: 'none' },
      verify: { flags: { '--json': 'json', '--strict-platforms': 'strictPlatforms', '--full': 'full' }, values: { '--dir': 'dir', '--config': 'config', '--require': 'require', '--index': 'index', '--max-errors': 'maxErrors' }, positional: 'none' },
    },
  },
  evidence: {
    sub: {
      status: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--config': 'config', '--evidence-receipts': 'evidenceReceipts' }, positional: 'none' },
    },
  },
  'review-snapshot': {
    flags: { '--open': 'open', '--json': 'json' },
    values: { '--dir': 'dir', '--config': 'config', '--mode': 'mode', '--out': 'out' },
    positional: 'none',
  },
};

const EXPLAIN = CHECK_EXPLAIN;


export function runCommand(argv = [], io = {}) {
  const cwd = io.cwd ? path.resolve(io.cwd) : process.cwd();
  const stdoutChunks = [];
  const stderrChunks = [];
  let commandExitCode = 0;
  const logLine = (...args) => {
    const line = `${args.map((a) => String(a)).join(' ')}\n`;
    stdoutChunks.push(line);
    if (io.writeStdout) io.writeStdout(line);
  };
  const errLine = (...args) => {
    const line = `${args.map((a) => String(a)).join(' ')}\n`;
    stderrChunks.push(line);
    if (io.writeStderr) io.writeStderr(line);
  };
  const savedEnv = new Map();
  if (io.env && typeof io.env === 'object') {
    for (const [k, v] of Object.entries(io.env)) {
      savedEnv.set(k, Object.hasOwn(process.env, k) ? process.env[k] : undefined);
      if (v === undefined) delete process.env[k];
      else process.env[k] = String(v);
    }
  }

function usage() {
  logLine(`spina ${SPINA_VERSION} — pure-native Contract, Codegen, Lifecycle & Guard Kit

Usage:
  spina init <name> [--dir <p>] [--archetype inproc|daemon] [--bridge cabi-bytes|uniffi]
                    [--audio-rt] [--adaptive] [--all | --platforms <csv>] [--with-ci github|legion]
                    [--with-hooks] [--dry-run] [--json]
  spina adopt [--dir <p>] [--dry-run | --write] [--json]
  spina gen [--check] [--dry-run] [--dir <p>] [--config <p>] [--json]
  spina check [--mode dev|pr|release] [--changed-only] [--base <ref>] [--head <ref>] [--only <csv>] [--max-errors <N> | --full] [--no-cache | --write-cache] [--explain] [--evidence-receipts <file>] [--receipts <path>] [--faber-evidence <path>] [--receipt <file>] [--dir <p>] [--config <p>] [--json]
  spina ownership [--mode dev|release] [--max-errors <N> | --full] [--dir <p>] [--config <p>] [--json]
  spina classify --base <ref> [--head <ref>] [--working-tree] [--dir <p>] [--config <p>] [--json]
  spina record --base <ref> --summary "..." [--kind ui_change|platform_closure|platform_variance|refactor_verified] [--closes <csv>] [--os-boundary <val>] [--permanent | --review-by <YYYY-MM-DD>] [--approver <name>] [--evidence-hash <k=sha256>] [--dry-run] [--dir <p>] [--config <p>] [--json]
  spina project [--receipts <path>] [--faber-evidence <path>] [--deterministic] [--write-cache] [--dir <p>] [--config <p>] [--json]
  spina drift [--emit-worklist] [--out <file>] [--mode dev|release] [--max-errors <N> | --full] [--receipts <path>] [--faber-evidence <path>] [--dir <p>] [--config <p>] [--json]
  spina export --format faber-tokens [--out <file>] [--dir <p>] [--config <p>] [--json]
  spina migrate (--from-mochie-ledger <path> | --from-capability-ledger <path> | --from-drift-queue <path> | --from-variances-md <path>) [--out-dir <dir>] [--journal-dir <dir>] [--review-by <YYYY-MM-DD>] [--dry-run | --write] [--dir <p>] [--config <p>] [--json]
  spina proofs check [--base <ref>] [--head <ref>] [--dir <p>] [--config <p>] [--json]
  spina literal-policy check|prune|compact [--policy <file>] [--out <file>] [--keep-hashes] [--prune-reasons] [--dry-run | --write] [--dir <p>] [--config <p>] [--json]
  spina impact --base <ref> [--head <ref>] [--dir <p>] [--config <p>] [--json]
  spina platform list|add <p...>|remove <p...> [--dir <p>] [--json]   (alias: add-platform)
  spina adaptive init [--compact-height-max <240..720>] | status [--dir <p>] [--json]
  spina ratchet init|status|tighten [--dry-run] [--dir <p>] [--json]
  spina diff [--dir <p>] [--json]
  spina upgrade [--check] [--dry-run] [--pin] [--dir <p>] [--json]
  spina doctor [--dir <p>] [--json]
  spina status [--dir <p>] [--json]
  spina gate run [--mode dev|pr|release] [--base <ref>] [--head <ref>] [--run-renderers] [--run-evidence] [--renderer-receipts <file>] [--evidence-receipts <file>] [--receipt <file>] | diff --base <ref> [--head <ref>] [--mode dev|pr|release] | install-hooks [--pre-commit] [--pre-push] | init-ci [--provider github|legion]
  spina ledger [--limit <N>] [--dir <p>] [--json]
  spina evidence status [--evidence-receipts <file>] [--dir <p>] [--json]
  spina abi build [--platforms <csv>] [--emit-index [--index <file>]] | verify [--require <csv>] [--strict-platforms] [--index <file>] [--max-errors <N> | --full] [--dir <p>] [--json]
  spina review-snapshot [--mode dev|pr|release] [--dir <p>] [--out <file>] [--open] [--json]
  spina --version | -v  |  spina --help | -h`);
}


function parseArgs(spec, argv) {
  const opts = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (Object.hasOwn(spec.flags, a)) opts[spec.flags[a]] = true;
    else if (Object.hasOwn(spec.values, a)) {
      const val = argv[++i];
      if (!val || val.startsWith('-')) return { ok: false, error: `${a} requires a value` };
      opts[spec.values[a]] = val;
    } else if (a.startsWith('-')) return { ok: false, error: `unknown option: ${a}` };
    else if (spec.positional === 'none' || (spec.positional === 'single' && positionals.length > 0)) return { ok: false, error: `unexpected positional arg: ${a}` };
    else positionals.push(a);
  }
  return { ok: true, opts, positionals };
}

function parseMaxErrors(opts, isJson) {
  const maxErrors = opts.full
    ? Infinity
    : (opts.maxErrors !== undefined ? Number(opts.maxErrors) : 50);
  if (!opts.full && (!Number.isInteger(maxErrors) || maxErrors < 1)) {
    failUsage('--max-errors must be a positive integer', isJson);
    return null;
  }
  return maxErrors;
}

function truncateResultErrors(res, maxErrors) {
  const errs = Array.isArray(res.errors) ? res.errors : [];
  if (!Number.isFinite(maxErrors) || errs.length <= maxErrors) return res;
  return {
    ...res,
    total_errors: errs.length,
    errors_truncated: true,
    errors: errs.slice(0, maxErrors),
  };
}


function emit(cmdName, opts, res, printHuman, { maxErrors = Infinity, exitCode = null } = {}) {
  if (opts.json) {
    logLine(JSON.stringify(jsonEnvelope(cmdName, res.ok, truncateResultErrors(res, maxErrors)), null, 2));
  } else if (!res.ok) {
    const errs = Array.isArray(res.errors) ? res.errors : [];
    const shown = Number.isFinite(maxErrors) ? errs.slice(0, maxErrors) : errs;
    shown.forEach((e) => errLine(`ERR ${e}`));
    if (errs.length > shown.length) {
      errLine(`... truncated ${errs.length - shown.length} additional error(s) (pass --full or --max-errors <N>)`);
    }
  } else {
    printHuman();
  }
  commandExitCode = exitCode ?? (res.ok ? 0 : 1);
}

function failUsage(msg, isJson) {
  if (isJson) logLine(JSON.stringify(jsonEnvelope('usage', false, { errors: [msg] }), null, 2));
  else errLine(`ERR ${msg}`);
  commandExitCode = 2;
}


function main() {
  const wantJson = argv.includes('--json');
  const skip = argv.find((a) => a.startsWith('--skip'));
  if (skip) {
    failUsage(`spina forbids skip flags (${skip}); use spina.ratchet.json for monotonic legacy baselines.`, wantJson);
    return;
  }
  const cmd = argv[0];
  if (!cmd || cmd === '--help' || cmd === '-h') { usage(); return; }
  if (cmd === '--version' || cmd === '-v') { logLine(SPINA_VERSION); return; }
  if (!Object.hasOwn(COMMANDS, cmd)) { failUsage(`unknown command: ${cmd}`, wantJson); if (!wantJson) usage(); return; }

  let fullCmd = cmd, spec = COMMANDS[cmd], rest = argv.slice(1);
  if (spec.sub) {
    const sub = rest[0];
    if (!sub || !Object.hasOwn(spec.sub, sub)) { failUsage(`expected "${cmd}" subcommand: ${Object.keys(spec.sub).join('|')}`, wantJson); return; }
    fullCmd = `${cmd} ${sub}`;
    spec = spec.sub[sub];
    rest = rest.slice(1);
  }
  const parsed = parseArgs(spec, rest);
  if (!parsed.ok) { failUsage(parsed.error, wantJson); return; }
  const { opts, positionals } = parsed;
  const dir = opts.dir ? path.resolve(cwd, opts.dir) : cwd;
  const resolveCwdPath = (p) => (p ? path.resolve(cwd, p) : null);
  const configPath = opts.config ?? null;

  if (fullCmd === 'init') {
    const name = positionals[0];
    if (!name) { failUsage('spina init requires <name>', opts.json); return; }
    const targetDir = opts.dir ? dir : path.resolve(cwd, name);
    const preErrors = [];
    if (opts.withCi) {
      if (opts.withCi !== 'github' && opts.withCi !== 'legion') preErrors.push(`Unknown CI provider "${opts.withCi}" (expected "github" or "legion")`);
      else {
        const ciRel = opts.withCi === 'github' ? '.github/workflows/spina.yml' : '.legion/verification.yaml';
        const ciAbs = path.join(targetDir, ciRel);
        if (fs.existsSync(ciAbs)) preErrors.push(`Refusing to overwrite existing CI file "${ciRel}"`);
        let cur = path.dirname(ciAbs);
        while (cur !== targetDir && cur.startsWith(targetDir + path.sep)) {
          if (fs.existsSync(cur) && (fs.lstatSync(cur).isSymbolicLink() || !fs.lstatSync(cur).isDirectory())) {
            preErrors.push(`Invalid CI parent path "${path.relative(targetDir, cur)}" (must be a regular directory)`);
            break;
          }
          cur = path.dirname(cur);
        }
      }
    }
    if (opts.withHooks) {
      const hkPre = checkHooksInstallable(targetDir, {});
      if (!hkPre.ok) preErrors.push(...hkPre.errors);
    }
    if (preErrors.length > 0) { emit(fullCmd, opts, { ok: false, errors: preErrors }, () => {}); return; }
    const existedBefore = fs.existsSync(targetDir);
    const platforms = opts.platforms ? opts.platforms.split(',').map((s) => s.trim()).filter(Boolean) : [];
    const res = initProject(targetDir, { ...opts, name, platforms });
    if (res.ok && !opts.dryRun && opts.withCi) {
      const ci = initCi(targetDir, { provider: opts.withCi });
      if (!ci.ok) { if (!existedBefore) try { fs.rmSync(targetDir, { recursive: true, force: true }); } catch {} emit(fullCmd, opts, ci, () => {}); return; }
      res.ci = ci.path;
    }
    if (res.ok && !opts.dryRun && opts.withHooks) {
      const hk = installHooks(targetDir, {});
      if (!hk.ok) { if (!existedBefore) try { fs.rmSync(targetDir, { recursive: true, force: true }); } catch {} emit(fullCmd, opts, hk, () => {}); return; }
      res.hooks = hk.installed;
    }
    emit(fullCmd, opts, res, () => logLine(res.dry_run
      ? `DRY-RUN init ${res.config.app_name} -> ${targetDir} (${res.planned_files.length} planned)`
      : `OK init ${res.config.app_name} (${res.config.archetype}) -> ${targetDir} [${res.config.platforms.join(', ')}] (${res.generated_count} generated)`));
    return;
  }
  if (fullCmd === 'adopt') {
    if (opts.dryRun && opts.write) { failUsage('--dry-run and --write are mutually exclusive', opts.json); return; }
    const res = runAdopt(dir, { write: Boolean(opts.write) });
    emit(fullCmd, opts, res, () => logLine(`${res.mode === 'write' ? 'OK' : 'DRY-RUN'} adopt ${res.app_name} (${res.detected_archetype}) [${res.detected_platforms.join(', ')}] create=${res.mode === 'write' ? res.created.length : res.would_create.length} skipped=${res.skipped_existing.length} ratchet=${res.ratchet_entry_count}`));
    return;
  }
  if (fullCmd === 'gen') {
    if (opts.dryRun) {
      const d = runDiff(dir, { configPath });
      const res = d.ok ? {
        ok: true,
        dry_run: true,
        create: d.entries.filter((e) => e.status === 'NEW_FILE').map((e) => e.path),
        update: d.entries.filter((e) => ['BANNER_ONLY', 'CONTRACT_DRIFT', 'SEMANTIC_GEN_DRIFT'].includes(e.status)).map((e) => e.path),
        remove: d.entries.filter((e) => e.status === 'OBSOLETE_FILE').map((e) => e.path),
        unchanged: d.entries.filter((e) => e.status === 'CLEAN').map((e) => e.path),
        conflicts: d.entries.filter((e) => e.status === 'LOCAL_EDIT_CONFLICT').map((e) => e.path),
        lock_status: d.lock_status,
        lock_update_needed: d.lock_update_needed,
        errors: [],
      } : d;
      emit(fullCmd, opts, res, () => logLine(`DRY-RUN gen create=${res.create.length} update=${res.update.length} remove=${res.remove.length} unchanged=${res.unchanged.length} conflicts=${res.conflicts.length} lock=${res.lock_status}`));
      return;
    }
    const res = runGen(dir, { check: Boolean(opts.check), configPath });
    emit(fullCmd, opts, res, () => logLine(opts.check
      ? `OK gen --check clean (contract_sha256:${res.lock.contract_sha256.slice(0, 12)})`
      : `OK gen (${res.written.length} updated, contract_sha256:${res.lock.contract_sha256.slice(0, 12)})`));
    return;
  }
  if (fullCmd === 'check') {
    const mode = opts.mode ?? 'dev';
    if (mode === 'release' && opts.only) { failUsage('--only is forbidden in --mode release (partial release checks are blocked)', opts.json); return; }
    if (mode === 'release' && opts.changedOnly) { failUsage('--changed-only is forbidden in --mode release (release checks stay full-repo fail-closed)', opts.json); return; }
    if (opts.changedOnly && !opts.base) { failUsage('--changed-only requires --base <ref>', opts.json); return; }
    if (opts.changedOnly && opts.receipt) { failUsage('--receipt cannot be combined with --changed-only (scoped checks cannot emit full-repo receipts)', opts.json); return; }
    if (opts.only && opts.receipt) { failUsage('--receipt cannot be combined with --only (partial checks cannot emit full-repo receipts)', opts.json); return; }
    if (opts.noCache && opts.writeCache) { failUsage('--no-cache and --write-cache are mutually exclusive', opts.json); return; }
    const maxErrors = parseMaxErrors(opts, opts.json);
    if (maxErrors === null) return;
    const onlySet = opts.only ? new Set(opts.only.split(',').map((s) => s.trim()).filter(Boolean)) : null;
    if (onlySet) {
      const validSet = new Set(VALID_ONLY_INVARIANT_IDS);
      const unknownOnly = [...onlySet].filter((inv) => !validSet.has(inv));
      if (unknownOnly.length > 0) {
        failUsage(`Unknown invariant name(s) in --only: ${unknownOnly.join(', ')} (valid: ${VALID_ONLY_INVARIANT_IDS.join(', ')})`, opts.json);
        return;
      }
    }
    const res = runCheck(dir, {
      mode,
      changedOnly: Boolean(opts.changedOnly),
      base: opts.base ?? null,
      head: opts.head ?? 'HEAD',
      only: onlySet,
      evidenceReceiptsPath: resolveCwdPath(opts.evidenceReceipts),
      receiptsPath: resolveCwdPath(opts.receipts),
      faberEvidencePath: resolveCwdPath(opts.faberEvidence),
      configPath,
      useCache: !opts.noCache,
      writeCache: opts.writeCache ? true : null,
    });
    if (onlySet) {
      for (const [k, v] of Object.entries(res.invariants)) {
        if (!onlySet.has(k)) res.invariants[k] = { ...v, display_status: 'NOT_REQUESTED' };
      }
    }
    if (opts.explain) {
      res.explanations = Object.fromEntries(Object.entries(res.invariants).filter(([, v]) => !v.ok).map(([k]) => [k, EXPLAIN[k] ?? 'Inspect error details above.']));
    }
    if (opts.receipt) {
      const receiptPath = resolveCwdPath(opts.receipt);
      let sameInput = false;
      if (opts.evidenceReceipts) {
        const ra = receiptPath;
        const rb = resolveCwdPath(opts.evidenceReceipts);
        if (resolvePathCanonical(ra) === resolvePathCanonical(rb)) {
          sameInput = true;
        } else {
          try {
            const sa = fs.statSync(ra);
            const sb = fs.statSync(rb);
            sameInput = sa.dev === sb.dev && sa.ino === sb.ino;
          } catch (err) {
            if (!err || (err.code !== 'ENOENT' && err.code !== 'ENOTDIR')) throw err;
          }
        }
      }
      if (sameInput) {
        res.ok = false;
        res.errors.push('Refusing to overwrite --evidence-receipts input file with --receipt');
      } else {
        const gs = gitState(dir);
        const reqHead = opts.head ?? 'HEAD';
        let headMismatch = null;
        if (reqHead !== 'HEAD') {
          const hr = resolveCommit(dir, reqHead, '--head');
          if (!hr.ok) headMismatch = hr.error;
          else if (gs.inGit && gs.repoSha && hr.sha !== gs.repoSha) {
            headMismatch = `spina check --receipt: --head (${hr.sha.slice(0, 12)}) must match checked-out HEAD (${gs.repoSha.slice(0, 12)}); checkout the target commit before issuing a SHA-bound receipt`;
          }
        }
        if (headMismatch) {
          res.ok = false;
          res.errors.push(headMismatch);
        } else {
          let cSha = null;
          let cfgObj = null;
          try {
            const cfgR = loadSpinaConfig(dir, { configPath });
            cfgObj = cfgR.ok ? cfgR.config : null;
            cSha = hashContractsDir(dir, cfgObj).contractSha256;
          } catch {}
          let rec = buildGateReceipt({ repoSha: gs.repoSha, dirty: gs.dirty, contractSha256: cSha, mode, checkResult: res });
          if (res.coverage && res.coverage.mode !== 'legacy') {
            const { digest_sha256: _oldDigest, ...recBody } = rec;
            const nextBody = {
              ...recBody,
              evidence_targets: res.evidence_targets ?? [],
              coverage: res.coverage,
            };
            rec = { ...nextBody, digest_sha256: canonicalJsonDigest(nextBody) };
          }
          try {
            res.receipt_path = writeReceiptSafe(receiptPath, rec, { repoRoot: dir, config: cfgObj });
          } catch (err) {
            res.ok = false;
            res.errors.push(`Failed writing receipt: ${err.message}`);
          }
        }
      }
    }
    if (opts.json) {
      let outRes = res;
      if (Number.isFinite(maxErrors)) {
        const totalErrors = res.errors.length;
        const truncatedInvs = {};
        for (const [k, v] of Object.entries(res.invariants)) {
          if (Array.isArray(v.errors) && v.errors.length > maxErrors) {
            truncatedInvs[k] = {
              ...v,
              total_errors: v.errors.length,
              errors_truncated: true,
              errors: v.errors.slice(0, maxErrors),
            };
          } else {
            truncatedInvs[k] = v;
          }
        }
        const anyInvTruncated = Object.keys(truncatedInvs).some((k) => truncatedInvs[k].errors_truncated);
        if (totalErrors > maxErrors || anyInvTruncated) {
          outRes = {
            ...res,
            invariants: truncatedInvs,
            total_errors: totalErrors,
            errors_truncated: totalErrors > maxErrors || anyInvTruncated,
            errors: res.errors.slice(0, maxErrors),
          };
        }
      }
      logLine(JSON.stringify(jsonEnvelope(fullCmd, res.ok, outRes), null, 2));
    } else {
      logLine(`${res.ok ? 'PASS' : 'FAIL'} spina check --mode ${mode}${res.app_name ? ` (${res.app_name})` : ''}`);
      for (const [k, v] of Object.entries(res.invariants)) {
        const tag = v.display_status ?? v.verdict ?? (v.ok ? 'PASS' : 'FAIL');
        const note = tag === 'NOT_APPLICABLE' && v.skipped_reason ? ` (${v.skipped_reason})` : '';
        logLine(`  [${tag}] ${k}${note}`);
        if (opts.explain && !v.ok && EXPLAIN[k]) logLine(`    HINT ${EXPLAIN[k]}`);
      }
      for (const w of res.cell_matrix?.warnings ?? []) logLine(`  WARN ${w}`);
      const shownErrs = Number.isFinite(maxErrors) ? res.errors.slice(0, maxErrors) : res.errors;
      for (const e of shownErrs) errLine(`  ERR ${e}`);
      if (res.errors.length > shownErrs.length) {
        errLine(`  ... truncated ${res.errors.length - shownErrs.length} additional error(s) (pass --full or --max-errors <N>)`);
      }
    }
    commandExitCode = res.ok ? 0 : 1;
    return;
  }
  if (fullCmd === 'platform list') { const res = runPlatformList(dir, { configPath }); emit(fullCmd, opts, res, () => logLine(`OK platforms [${res.platforms.join(', ')}] touch_floor=${res.min_touch_target_floor} adaptive=${res.adaptive_enabled}`)); return; }
  if (fullCmd === 'platform add' || fullCmd === 'add-platform') { const res = addPlatforms(dir, positionals, { configPath }); emit('platform add', opts, res, () => logLine(`OK platforms -> [${res.platforms.join(', ')}] (${res.generated_count} generated)`)); return; }
  if (fullCmd === 'platform remove') { const res = removePlatforms(dir, positionals, { configPath }); emit(fullCmd, opts, res, () => logLine(`OK removed [${res.removed.join(', ')}] -> [${res.platforms.join(', ')}]`)); return; }
  if (fullCmd === 'adaptive init') {
    const chm = opts.compactHeightMax !== undefined ? Number(opts.compactHeightMax) : null;
    if (chm !== null && !Number.isInteger(chm)) { failUsage('--compact-height-max must be an integer', opts.json); return; }
    const res = initAdaptive(dir, { compactHeightMax: chm, configPath });
    emit(fullCmd, opts, res, () => logLine(`OK adaptive init (${res.contract}, compact_height_max=${res.compact_height_max}, ${res.generated_count} generated)`));
    return;
  }
  if (fullCmd === 'adaptive status') { const res = runAdaptiveStatus(dir, { configPath }); emit(fullCmd, opts, res, () => logLine(res.enabled ? `OK adaptive enabled (${res.contract}) breakpoints=[${res.breakpoints.join(', ')}] findings=${res.hardcode_findings}` : 'NOT_APPLICABLE adaptive contract not enabled')); return; }
  if (fullCmd === 'ratchet init') { const res = ratchetInit(dir, { dryRun: Boolean(opts.dryRun), configPath }); emit(fullCmd, opts, res, () => logLine(`${res.dry_run ? 'DRY-RUN' : 'OK'} ratchet init ${res.ratchet_file} (${res.entry_count} entries)\n  NEXT ${res.next_step}`)); return; }
  if (fullCmd === 'ratchet status') { const res = ratchetStatus(dir, { configPath }); emit(fullCmd, opts, res, () => logLine(`OK ratchet ${res.ratchet_file ?? '(none)'} ok=${res.summary.ok} tightenable=${res.summary.tightenable} over=${res.summary.over_cap} gone=${res.summary.gone} reclaimable=${res.summary.reclaimable_loc}`)); return; }
  if (fullCmd === 'ratchet tighten') { const res = ratchetTighten(dir, { dryRun: Boolean(opts.dryRun), configPath }); emit(fullCmd, opts, res, () => logLine(`${res.dry_run ? 'DRY-RUN' : 'OK'} ratchet tighten lowered=${res.lowered.length} removed=${res.removed.length} unchanged=${res.unchanged_count}`)); return; }
  if (fullCmd === 'diff') { const res = runDiff(dir, { configPath }); emit(fullCmd, opts, res, () => logLine(`OK diff (${res.app_name}) lock=${res.lock_spina_version ?? 'none'} ` + Object.entries(res.summary).map(([k, v]) => `${k}=${v}`).join(' '))); return; }
  if (fullCmd === 'ownership') {
    const maxErrors = parseMaxErrors(opts, opts.json);
    if (maxErrors === null) return;
    const cfgR = loadSpinaConfig(dir, { configPath });
    if (!cfgR.ok) { emit(fullCmd, opts, { ok: false, errors: cfgR.errors }, () => {}, { maxErrors }); return; }
    const res = serializeOwnershipSummary(buildOwnershipGraph(dir, cfgR.config, { mode: opts.mode ?? 'dev' }));
    emit(fullCmd, opts, res, () => logLine(`OK ownership caps=${res.counts.capabilities} mapped=${res.counts.capability_mapped} shared=${res.counts.shared_primitive} unmapped=${res.counts.unmapped} orphans=${res.counts.orphan_ui_file}`), { maxErrors });
    return;
  }
  if (fullCmd === 'classify') {
    if (!opts.base) { failUsage('spina classify requires --base <ref>', opts.json); return; }
    const cfgR = loadSpinaConfig(dir, { configPath });
    if (!cfgR.ok) { emit(fullCmd, opts, { ok: false, errors: cfgR.errors }, () => {}); return; }
    const res = runClassify(dir, cfgR.config, { base: opts.base, head: opts.head ?? 'HEAD', includeWorkingTree: Boolean(opts.workingTree) });
    emit(fullCmd, opts, res, () => logLine(`OK classify files=${res.files.length} ui_change=${res.has_ui_change} obligations=${res.obligations.length}`));
    return;
  }
  if (fullCmd === 'record') {
    if (!opts.base || !opts.summary) { failUsage('spina record requires --base <ref> and --summary "..."', opts.json); return; }
    const cfgR = loadSpinaConfig(dir, { configPath });
    if (!cfgR.ok) { emit(fullCmd, opts, { ok: false, errors: cfgR.errors }, () => {}); return; }
    const csv = (v) => v ? v.split(',').map((s) => s.trim()).filter(Boolean) : [];
    const evidenceRefs = {};
    if (opts.evidenceHash) {
      for (const pair of csv(opts.evidenceHash)) {
        const eq = pair.indexOf('=');
        if (eq > 0) evidenceRefs[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
      }
    }
    const res = recordJournalEvent(dir, cfgR.config, {
      base: opts.base,
      head: opts.head ?? 'HEAD',
      includeWorkingTree: !opts.noWorkingTree,
      kind: opts.kind ?? 'ui_change',
      summary: opts.summary,
      capabilityIds: opts.caps ? csv(opts.caps) : null,
      originPlatforms: opts.platforms ? csv(opts.platforms) : null,
      closesEvents: csv(opts.closes),
      osBoundary: opts.osBoundary ?? null,
      permanent: Boolean(opts.permanent),
      reviewBy: opts.reviewBy ?? null,
      approver: opts.approver ?? null,
      evidenceRefs,
      trackingRef: opts.trackingRef ?? null,
      dryRun: Boolean(opts.dryRun),
    });
    emit(fullCmd, opts, res, () => logLine(`${res.idempotent_skip ? 'IDEMPOTENT' : res.dry_run ? 'DRY-RUN' : 'OK'} record ${res.path}`));
    return;
  }
  if (fullCmd === 'project') {
    const cfgR = loadSpinaConfig(dir, { configPath });
    if (!cfgR.ok) { emit(fullCmd, opts, { ok: false, errors: cfgR.errors }, () => {}); return; }
    const res = projectJournal(dir, cfgR.config, { receiptsPath: resolveCwdPath(opts.receipts), faberEvidencePath: resolveCwdPath(opts.faberEvidence), deterministic: Boolean(opts.deterministic), writeCache: Boolean(opts.writeCache) });
    emit(fullCmd, opts, res, () => logLine(`OK project events=${res.event_count} open=${res.counts.open_obligations} closed=${res.counts.closed_obligations} overdue=${res.counts.overdue_obligations}`));
    return;
  }
  if (fullCmd === 'drift') {
    const maxErrors = parseMaxErrors(opts, opts.json);
    if (maxErrors === null) return;
    const cfgR = loadSpinaConfig(dir, { configPath });
    if (!cfgR.ok) { emit(fullCmd, opts, { ok: false, errors: cfgR.errors }, () => {}, { maxErrors }); return; }
    const res = runDrift(dir, cfgR.config, {
      emitWorklist: Boolean(opts.emitWorklist),
      outPath: resolveCwdPath(opts.out),
      mode: opts.mode ?? 'dev',
      receiptsPath: resolveCwdPath(opts.receipts),
      faberEvidencePath: resolveCwdPath(opts.faberEvidence),
    });
    emit(fullCmd, opts, res, () => logLine(`OK drift open=${res.worklist.counts.open_obligations} overdue=${res.worklist.counts.overdue_obligations}${res.out_path ? ` -> ${res.out_path}` : ''}`), { maxErrors });
    return;
  }
  if (fullCmd === 'export') {
    if (!opts.format) { failUsage('spina export requires --format faber-tokens', opts.json); return; }
    if (opts.format !== 'faber-tokens') { failUsage(`Unknown export format "${opts.format}" (expected "faber-tokens")`, opts.json); return; }
    const res = exportFaberTokens(dir, { format: opts.format, outPath: opts.out ?? null, configPath });
    emit(fullCmd, opts, res, () => logLine(`OK export ${res.schema} (${res.app_name}, mode=${res.tokens_mode}, prefix=${res.type_prefix}, digest=${res.digest_sha256.slice(0, 12)})${res.out_path ? ` -> ${res.out_path}` : ''}`));
    return;
  }
  if (fullCmd === 'migrate') {
    if (opts.dryRun && opts.write) { failUsage('--dry-run and --write are mutually exclusive', opts.json); return; }
    let cfgPlatforms = null;
    let cfgJournalDir = opts.journalDir ?? '.spina/journal';
    if (configPath || opts.fromVariancesMd || opts.fromDriftQueue) {
      const cfgR = loadSpinaConfig(dir, { configPath });
      if (cfgR.ok) {
        cfgPlatforms = cfgR.config.platforms;
        if (!opts.journalDir && cfgR.config.journal?.dir) cfgJournalDir = cfgR.config.journal.dir;
      } else if (configPath) {
        emit(fullCmd, opts, { ok: false, errors: cfgR.errors }, () => {});
        return;
      }
    }
    const res = runMigrate(dir, {
      fromMochieLedger: opts.fromMochieLedger ?? null,
      fromCapabilityLedger: opts.fromCapabilityLedger ?? null,
      fromDriftQueue: opts.fromDriftQueue ?? null,
      fromVariancesMd: opts.fromVariancesMd ?? null,
      outDir: opts.outDir ?? 'contracts/capabilities',
      journalDir: cfgJournalDir,
      reviewBy: opts.reviewBy ?? null,
      platforms: cfgPlatforms,
      write: Boolean(opts.write),
    });
    emit(fullCmd, opts, res, () => {
      if (res.source === 'drift-queue') {
        logLine(`${res.dry_run ? 'DRY-RUN' : 'OK'} migrate drift-queue drifts=${res.source_drifts} events=${res.baseline_events_count} skipped=${res.skipped_existing_events} breaches=${res.sla_summary.cap_breaches.length}`);
      } else if (res.source === 'variances-md') {
        logLine(`${res.dry_run ? 'DRY-RUN' : 'OK'} migrate variances-md sections=${res.source_sections} events=${res.baseline_events_count} skipped=${res.skipped_existing_events} review_by=${res.review_by}`);
      } else {
        logLine(`${res.dry_run ? 'DRY-RUN' : 'OK'} migrate ${res.source} caps=${res.emitted_caps}/${res.source_caps} cells=${res.emitted_cells}/${res.source_cells} open_drifts=${res.open_drifts_count}`);
      }
    });
    return;
  }
  if (fullCmd === 'proofs check') {
    const cfgR = loadSpinaConfig(dir, { configPath });
    if (!cfgR.ok) { emit(fullCmd, opts, { ok: false, errors: cfgR.errors }, () => {}); return; }
    const res = checkProofDiffBounded(dir, cfgR.config, {
      base: opts.base ?? null,
      head: opts.head ?? 'HEAD',
      includeWorkingTree: !opts.head,
    });
    emit(fullCmd, opts, res, () => logLine(`${res.verdict} proofs check dir=${res.proofs_dir} shards=${res.shard_count} files=${res.file_count}`));
    return;
  }
  if (fullCmd === 'literal-policy check' || fullCmd === 'literal-policy prune' || fullCmd === 'literal-policy compact') {
    if (opts.dryRun && opts.write) { failUsage('--dry-run and --write are mutually exclusive', opts.json); return; }
    const cfgR = loadSpinaConfig(dir, { configPath });
    if (!cfgR.ok) { emit(fullCmd, opts, { ok: false, errors: cfgR.errors }, () => {}); return; }
    const action = fullCmd.split(' ')[1];
    const res = runLiteralPolicy(dir, cfgR.config, {
      action,
      policyPath: opts.policy ?? null,
      outPath: opts.out ?? null,
      write: Boolean(opts.write),
      dryRun: Boolean(opts.dryRun),
      keepHashes: Boolean(opts.keepHashes),
      pruneUnusedReasons: Boolean(opts.pruneReasons),
    });
    emit(fullCmd, opts, res, () => {
      if (action === 'check') logLine(`OK literal-policy check ${res.path} (v${res.schema_version}, ${res.lines} lines, ${res.files} files, ${res.rules} rules, ${res.reasons} reasons)`);
      else logLine(`${res.written ? 'OK' : 'DRY-RUN'} literal-policy ${action} ${res.path} -> ${res.out_path} (${res.lines_before}->${res.lines_after} lines, ${res.bytes_before}->${res.bytes_after} bytes)`);
    });
    return;
  }
  if (fullCmd === 'impact') {
    if (!opts.base) { failUsage('spina impact requires --base <ref>', opts.json); return; }
    const res = runImpact(dir, { base: opts.base, head: opts.head ?? 'HEAD', configPath });
    emit(fullCmd, opts, res, () => {
      logLine(`OK impact base=${res.base.slice(0, 12)} head=${res.head.slice(0, 12)} abi=${res.abi_classification} domains=[${res.changed_domains.join(', ')}] platforms=[${res.affected_platforms.join(', ')}] invariants=[${res.required_invariants.join(', ')}]`);
    });
    return;
  }
  if (fullCmd === 'upgrade') { const res = runUpgrade(dir, { check: Boolean(opts.check), dryRun: Boolean(opts.dryRun), pin: Boolean(opts.pin), configPath }); emit(fullCmd, opts, res, () => logLine(`OK upgrade (${res.mode})`)); return; }
  if (fullCmd === 'doctor') { const res = runDoctor(dir, { configPath }); emit(fullCmd, opts, res, () => logLine(`OK doctor cli=${res.versions.cli} pin=${res.versions.spina_toml_pin ?? 'none'} lock=${res.versions.spina_lock ?? 'none'} abi=${res.abi.status}`)); return; }
  if (fullCmd === 'status') { const res = runStatus(dir, { configPath }); emit(fullCmd, opts, res, () => logLine(`OK status ${res.app_name} (${res.archetype}) [${res.platforms.join(', ')}] contract=${res.contract_sha256_short ?? 'none'} abi=${res.abi.status} coverage=${res.coverage.mode}(strict=${res.coverage.strict_coverage})`)); return; }
  if (fullCmd === 'gate run') { const res = runGate(dir, { mode: opts.mode ?? 'dev', base: opts.base ?? null, head: opts.head ?? 'HEAD', receiptPath: resolveCwdPath(opts.receipt), runRenderers: Boolean(opts.runRenderers), rendererReceiptsPath: resolveCwdPath(opts.rendererReceipts), runEvidence: Boolean(opts.runEvidence), evidenceReceiptsPath: resolveCwdPath(opts.evidenceReceipts), configPath }); emit(fullCmd, opts, res, () => logLine(`${res.verdict} gate run --mode ${res.mode} sha=${res.receipt.repo_sha?.slice(0, 12) ?? 'none'} digest=${res.receipt.digest_sha256.slice(0, 12)}`)); return; }
  if (fullCmd === 'gate diff') {
    if (!opts.base) { failUsage('spina gate diff requires --base <ref>', opts.json); return; }
    const res = runGateDiff(dir, { base: opts.base, head: opts.head ?? 'HEAD', mode: opts.mode ?? 'dev', configPath });
    emit(fullCmd, opts, res, () => {
      logLine(`${res.verdict} gate diff --base ${res.base.slice(0, 12)} --head ${res.head.slice(0, 12)} --mode ${res.mode} ui=${res.touched_ui_files.length}`);
      for (const w of res.warnings ?? []) logLine(`  WARN ${w}`);
    });
    return;
  }
  if (fullCmd === 'gate install-hooks') { const res = installHooks(dir, { preCommit: Boolean(opts.preCommit), prePush: Boolean(opts.prePush), configPath }); emit(fullCmd, opts, res, () => logLine(`OK installed hooks: ${res.installed.join(', ')}`)); return; }
  if (fullCmd === 'gate init-ci') { const res = initCi(dir, { provider: opts.provider ?? 'github', configPath }); emit(fullCmd, opts, res, () => logLine(`OK initialized ${res.provider} CI: ${res.path}`)); return; }
  if (fullCmd === 'ledger') {
    const limit = opts.limit !== undefined ? Number(opts.limit) : 20;
    if (!Number.isInteger(limit) || limit <= 0) { failUsage('--limit must be a positive integer', opts.json); return; }
    const res = readLedger(dir, { limit, configPath });
    emit(fullCmd, opts, res, () => { for (const ev of res.events) logLine(`${ev.sha.slice(0, 8)} ${ev.date.slice(0, 10)} spina=${ev.spina_version ?? '-'} ${ev.subject}`); });
    return;
  }
  if (fullCmd === 'evidence status') {
    const res = getEvidenceStatus(dir, { receiptsPath: resolveCwdPath(opts.evidenceReceipts), configPath });
    emit(fullCmd, opts, res, () => {
      logLine(`${res.verdict} evidence mode=${res.mode} strict_coverage=${res.strict_coverage} declared=${res.counts.declared} implemented=${res.counts.implemented} fixture=${res.counts.fixture_verified} native=${res.counts.native_verified} unsupported=${res.counts.unsupported} gaps=${res.counts.gaps}`);
      for (const cap of res.capabilities) {
        logLine(`  [${cap.verification_level}] ${cap.id}${cap.gaps.length ? ` — ${cap.gaps.join('; ')}` : ''}`);
      }
      for (const up of res.unsupported_platforms) {
        logLine(`  [unsupported] ${up.platform}: ${up.reason}`);
      }
    });
    return;
  }
  if (fullCmd === 'abi build') {
    const platforms = opts.platforms ? opts.platforms.split(',').map((s) => s.trim()).filter(Boolean) : null;
    const res = buildAbi(dir, { platforms, emitIndex: Boolean(opts.emitIndex), indexPath: opts.index ?? null, configPath });
    emit(fullCmd, opts, res, () => logLine(`OK abi build [${res.built.join(', ')}] unprovisioned=[${res.unprovisioned.map((u) => u.platform).join(', ')}] -> ${res.manifest_path}${res.index_path ? ` (+ ${res.index_path})` : ''}`));
    return;
  }
  if (fullCmd === 'abi verify') {
    const maxErrors = parseMaxErrors(opts, opts.json);
    if (maxErrors === null) return;
    const requirePlatforms = opts.require ? opts.require.split(',').map((s) => s.trim()).filter(Boolean) : null;
    const res = verifyAbi(dir, { requirePlatforms, strictPlatforms: Boolean(opts.strictPlatforms), indexPath: opts.index ?? null, configPath });
    emit(
      fullCmd,
      opts,
      res,
      () => logLine(`OK abi verify [${res.verified.join(', ')}]${res.native_port_platforms?.length ? ` native_port=[${res.native_port_platforms.join(', ')}]` : ''} unprovisioned=[${res.unprovisioned.map((u) => u.platform).join(', ')}] (${res.manifest_source})`),
      { maxErrors, exitCode: res.exit_code ?? (res.ok ? 0 : 1) },
    );
    return;
  }
  if (fullCmd === 'review-snapshot') {
    const mode = opts.mode ?? 'dev';
    if (mode !== 'dev' && mode !== 'pr' && mode !== 'release') {
      failUsage(`Invalid --mode "${mode}" (expected "dev", "pr", or "release")`, opts.json);
      return;
    }
    const res = runReviewSnapshot(dir, { mode, outPath: resolveCwdPath(opts.out), open: Boolean(opts.open), configPath });
    if (opts.json) {
      if (!res.snapshot) {
        logLine(JSON.stringify(jsonEnvelope(fullCmd, false, { errors: res.errors }), null, 2));
      } else if (!res.ok || opts.out || opts.open) {
        const { snapshot: _snap, ...summary } = res;
        logLine(JSON.stringify(jsonEnvelope(fullCmd, res.ok, summary), null, 2));
      } else {
        logLine(JSON.stringify(res.snapshot, null, 2));
      }
      commandExitCode = res.ok ? 0 : 1;
      return;
    }
    if (!res.ok) {
      res.errors.forEach((e) => errLine(`ERR ${e}`));
      commandExitCode = 1;
      return;
    }
    logLine(
      `OK review-snapshot ${res.app_name} (${mode}) verdict=${res.verdict} digest=${res.digest_sha256.slice(0, 12)}`
      + (res.out_path ? ` -> ${res.out_path}` : '')
      + (res.opened ? ' [opened]' : ''),
    );
  }
}

  try {
    main();
  } finally {
    for (const [k, prev] of savedEnv) {
      if (prev === undefined) delete process.env[k];
      else process.env[k] = prev;
    }
  }
  const stdout = stdoutChunks.join('');
  const stderr = stderrChunks.join('');
  return { status: commandExitCode, exitCode: commandExitCode, stdout, stderr };
}
