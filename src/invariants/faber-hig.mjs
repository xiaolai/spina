/**
 * Invariant `INV_HIG_CONFORMANCE` (`[faber]` section in `spina.toml`):
 * optional hermetic bridge to Faber's static/full HIG conformance audit JSON.
 * Defaults to `NOT_APPLICABLE` when `[faber]` is absent or `enabled !== true`.
 * Returns honest `UNPROVISIONED` (never fake `PASS`) when the `faber` binary is absent.
 */

import { spawnSync } from 'node:child_process';
import { isPlainObject } from '../kernel/utils.mjs';

export const DEFAULT_FABER_AUDIT_CMD = 'faber audit --static --json';

/** POSIX-style quote-aware argv tokenizer (zero shell interpolation). */
export function splitCommandArgs(cmd) {
  if (typeof cmd !== 'string' || cmd.includes('\0')) {
    return { ok: false, error: 'audit_cmd must be a non-empty string with no NUL bytes' };
  }
  const args = [];
  let cur = '';
  let inArg = false;
  let quote = null;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      else cur += ch;
      continue;
    }
    if (quote === '"') {
      if (ch === '"') {
        quote = null;
      } else if (ch === '\\' && i + 1 < cmd.length) {
        const next = cmd[i + 1];
        if (next === '"' || next === '\\' || next === '$' || next === '`') {
          cur += next;
          i++;
        } else {
          cur += ch;
        }
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inArg = true;
      continue;
    }
    if (ch === '\\') {
      if (i + 1 >= cmd.length) return { ok: false, error: 'trailing backslash in audit_cmd' };
      cur += cmd[++i];
      inArg = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (inArg) {
        args.push(cur);
        cur = '';
        inArg = false;
      }
      continue;
    }
    cur += ch;
    inArg = true;
  }
  if (quote !== null) return { ok: false, error: `unterminated ${quote} quote in audit_cmd` };
  if (inArg) args.push(cur);
  if (args.length === 0 || !args[0]) return { ok: false, error: 'audit_cmd must name an executable' };
  return { ok: true, bin: args[0], args: args.slice(1) };
}

function isNonNegInt(v) {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0;
}

function extractSuppressionInfo(doc, errors) {
  const supObj = isPlainObject(doc.suppressionBudget)
    ? doc.suppressionBudget
    : (isPlainObject(doc.suppressionSummary) ? doc.suppressionSummary : null);
  let count = null;
  if (supObj) {
    for (const key of ['totalSuppressed', 'total', 'count']) {
      if (!Object.hasOwn(supObj, key)) continue;
      if (!isNonNegInt(supObj[key])) {
        errors.push(`INV_HIG_CONFORMANCE: invalid suppression count "${key}"=${JSON.stringify(supObj[key])}`);
        count = null;
        break;
      }
      count = supObj[key];
      break;
    }
  }
  if (count === null && isPlainObject(doc.summary) && Object.hasOwn(doc.summary, 'suppressedCount')) {
    if (isNonNegInt(doc.summary.suppressedCount)) count = doc.summary.suppressedCount;
    else errors.push(`INV_HIG_CONFORMANCE: invalid summary.suppressedCount=${JSON.stringify(doc.summary.suppressedCount)}`);
  }
  if (count === null && Array.isArray(doc.suppressed)) {
    count = doc.suppressed.length;
  }
  return {
    suppressedCount: count ?? 0,
    budgetExceeded: supObj?.exceeded === true,
  };
}

function evaluateFaberReport(doc, faberCfg, exitStatus = 0) {
  const errors = [];
  const warnings = [];
  if (!isPlainObject(doc)) {
    return {
      invariant: 'INV_HIG_CONFORMANCE',
      ok: false,
      verdict: 'FAIL',
      coverage_status: null,
      suppressed_count: 0,
      findings: [],
      warnings,
      errors: ['INV_HIG_CONFORMANCE: Faber JSON report must be an object'],
    };
  }

  let findings = [];
  if (Object.hasOwn(doc, 'findings')) {
    if (!Array.isArray(doc.findings)) {
      errors.push('INV_HIG_CONFORMANCE: report "findings" field must be an array');
    } else {
      findings = doc.findings;
    }
  }
  for (const f of findings) {
    if (!isPlainObject(f)) continue;
    if (String(f.severity ?? '').toLowerCase() !== 'error') continue;
    const rule = typeof f.ruleId === 'string' && f.ruleId ? f.ruleId : 'HIG-ERROR';
    const loc = typeof f.path === 'string' && f.path
      ? `${f.path}${Number.isInteger(f.line) ? `:${f.line}` : ''}`
      : '';
    const msg = typeof f.message === 'string' && f.message ? f.message : 'error-level HIG finding';
    errors.push(`INV_HIG_CONFORMANCE: [${rule}]${loc ? ` ${loc}:` : ''} ${msg}`);
  }

  if (Object.hasOwn(doc, 'errors')) {
    if (!Array.isArray(doc.errors)) {
      errors.push('INV_HIG_CONFORMANCE: report "errors" field must be an array');
    } else {
      for (const err of doc.errors) {
        const msg = typeof err === 'string'
          ? err
          : (isPlainObject(err) && typeof err.message === 'string' ? err.message : JSON.stringify(err));
        errors.push(`INV_HIG_CONFORMANCE: ${msg}`);
      }
    }
  }

  const { suppressedCount, budgetExceeded } = extractSuppressionInfo(doc, errors);
  if (budgetExceeded) {
    errors.push(`INV_HIG_CONFORMANCE: Faber suppression budget exceeded (suppressed=${suppressedCount})`);
  }
  if (isNonNegInt(faberCfg.max_suppressions) && suppressedCount > faberCfg.max_suppressions) {
    errors.push(`INV_HIG_CONFORMANCE: suppression count ${suppressedCount} exceeds [faber].max_suppressions (${faberCfg.max_suppressions})`);
  }

  const coverageStatus = typeof doc.coverageStatus === 'string' ? doc.coverageStatus : null;
  if (faberCfg.require_full === true && coverageStatus !== 'FULL') {
    errors.push(`INV_HIG_CONFORMANCE: coverageStatus is ${JSON.stringify(coverageStatus ?? 'MISSING')}, required "FULL" ([faber].require_full = true)`);
  }

  const statusStr = typeof doc.status === 'string' ? doc.status.toUpperCase() : '';
  if ((statusStr === 'FAIL' || statusStr === 'INFRA_ERROR') && errors.length === 0) {
    errors.push(`INV_HIG_CONFORMANCE: Faber reported status "${doc.status}"`);
  }
  if (typeof exitStatus === 'number' && exitStatus !== 0 && errors.length === 0) {
    errors.push(`INV_HIG_CONFORMANCE: Faber exited with status ${exitStatus}`);
  }

  return {
    invariant: 'INV_HIG_CONFORMANCE',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    coverage_status: coverageStatus,
    suppressed_count: suppressedCount,
    findings,
    warnings,
    errors,
  };
}

/**
 * Invariant `INV_HIG_CONFORMANCE`: optionally run `faber audit --static --json`
 * (or evaluate an injected `report` / `runner` in tests) when `[faber].enabled = true`.
 */
export function checkFaberHig(repoRoot, config, {
  report = null,
  runner = null,
  timeoutMs = 60000,
} = {}) {
  const faberCfg = config?.faber;
  if (!isPlainObject(faberCfg) || faberCfg.enabled !== true) {
    return {
      invariant: 'INV_HIG_CONFORMANCE',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: '[faber] not enabled in spina.toml',
      coverage_status: null,
      suppressed_count: 0,
      findings: [],
      warnings: [],
      errors: [],
    };
  }

  if (report !== null) {
    let parsed = report;
    if (typeof report === 'string') {
      try {
        parsed = JSON.parse(report);
      } catch (err) {
        return {
          invariant: 'INV_HIG_CONFORMANCE',
          ok: false,
          verdict: 'FAIL',
          coverage_status: null,
          suppressed_count: 0,
          findings: [],
          warnings: [],
          errors: [`INV_HIG_CONFORMANCE: failed parsing injected Faber JSON: ${err.message}`],
        };
      }
    }
    return evaluateFaberReport(parsed, faberCfg, 0);
  }

  const auditCmd = typeof faberCfg.audit_cmd === 'string' && faberCfg.audit_cmd.trim()
    ? faberCfg.audit_cmd.trim()
    : DEFAULT_FABER_AUDIT_CMD;
  const parsedCmd = splitCommandArgs(auditCmd);
  if (!parsedCmd.ok) {
    return {
      invariant: 'INV_HIG_CONFORMANCE',
      ok: false,
      verdict: 'FAIL',
      coverage_status: null,
      suppressed_count: 0,
      findings: [],
      warnings: [],
      errors: [`INV_HIG_CONFORMANCE: invalid [faber].audit_cmd: ${parsedCmd.error}`],
    };
  }

  const execFn = typeof runner === 'function' ? runner : spawnSync;
  const res = execFn(parsedCmd.bin, parsedCmd.args, {
    cwd: repoRoot,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  if (res?.error?.code === 'ENOENT') {
    return {
      invariant: 'INV_HIG_CONFORMANCE',
      ok: true,
      verdict: 'UNPROVISIONED',
      missing_toolchain: parsedCmd.bin,
      coverage_status: null,
      suppressed_count: 0,
      findings: [],
      warnings: [`INV_HIG_CONFORMANCE: "${parsedCmd.bin}" binary not found (install faber or disable [faber])`],
      errors: [],
    };
  }
  if (res?.error) {
    return {
      invariant: 'INV_HIG_CONFORMANCE',
      ok: false,
      verdict: 'FAIL',
      coverage_status: null,
      suppressed_count: 0,
      findings: [],
      warnings: [],
      errors: [`INV_HIG_CONFORMANCE: failed executing "${parsedCmd.bin}": ${res.error.message ?? res.error.code}`],
    };
  }

  const stdout = typeof res?.stdout === 'string' ? res.stdout.trim() : '';
  if (!stdout) {
    const stderr = typeof res?.stderr === 'string' ? res.stderr.trim() : '';
    return {
      invariant: 'INV_HIG_CONFORMANCE',
      ok: false,
      verdict: 'FAIL',
      coverage_status: null,
      suppressed_count: 0,
      findings: [],
      warnings: [],
      errors: [`INV_HIG_CONFORMANCE: "${parsedCmd.bin}" produced empty stdout (status=${res?.status ?? 'null'}${stderr ? `: ${stderr}` : ''})`],
    };
  }

  let doc;
  try {
    doc = JSON.parse(stdout);
  } catch (err) {
    return {
      invariant: 'INV_HIG_CONFORMANCE',
      ok: false,
      verdict: 'FAIL',
      coverage_status: null,
      suppressed_count: 0,
      findings: [],
      warnings: [],
      errors: [`INV_HIG_CONFORMANCE: "${parsedCmd.bin}" emitted invalid JSON: ${err.message}`],
    };
  }

  return evaluateFaberReport(doc, faberCfg, res?.status ?? 0);
}
