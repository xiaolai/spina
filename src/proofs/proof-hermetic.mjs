/**
 * Hermetic gate YAML parser & batched git tracked/ignored checks (`INV_HERMETIC_GATE`).
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { assertNoSymlinkEscape } from '../kernel/hash.mjs';
import { cleanGitEnv } from '../kernel/lifecycle.mjs';
import { cmpCodeUnit, isPlainObject } from '../kernel/utils.mjs';
import { BASELINE_FLAG_NAMES, BASELINE_NAME_RE, EPHEMERAL_RECEIPT_FLAGS, OUTPUT_FLAG_NAMES, REPO_PREFIX_RE, YAML_BASELINE_LIST_KEYS, YAML_BASELINE_SCALAR_KEYS, YAML_SKIP_KEYS, hermeticGateVerdict, normPosix, receiptsFileRel } from './proof-shards.mjs';

function stripYamlInlineComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (quote === '"' && ch === '\\') { i++; continue; }
      if (quote === "'" && ch === "'" && line[i + 1] === "'") { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i).trimEnd();
  }
  return line.trimEnd();
}

function unquoteYamlScalar(raw) {
  const s = raw.trim();
  if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"') {
    try { return JSON.parse(s); } catch { return s.slice(1, -1); }
  }
  if (s.length >= 2 && s[0] === "'" && s[s.length - 1] === "'") {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

/** Minimal zero-dep YAML extractor for `.legion/verification.yaml` `verifiers:` & `rules:` entries. */
export function parseVerificationYamlRefs(yamlText) {
  const refs = []; // { source, path, isBaselineField, isReceiptFlag }
  const lines = String(yamlText ?? '').split(/\r?\n/);
  let section = null; // 'verifiers' | 'rules' | null
  let verifiersIndent = -1;
  let curVerifier = null;
  let curVerifierIndent = -1;
  let curListKey = null;
  let curListIndent = -1;
  let curRuleName = null;
  let inRuleMatch = false;
  let ruleMatchIndent = -1;
  let blockKey = null;
  let blockIndent = -1;
  let blockLines = [];
  let blockVerifier = null;

  const flushBlock = () => {
    if (blockKey === 'command' && blockVerifier && blockLines.length > 0) {
      const cmd = blockLines.join(' ').trim();
      for (const r of extractCommandPathRefs(cmd, `verification.yaml:${blockVerifier}.command`)) refs.push(r);
    }
    blockKey = null;
    blockIndent = -1;
    blockLines = [];
    blockVerifier = null;
  };

  for (const rawLine of lines) {
    if (blockKey !== null) {
      const indentMatch = rawLine.match(/^(\s*)/);
      const ind = indentMatch ? indentMatch[1].length : 0;
      if (rawLine.trim() === '' || ind > blockIndent) {
        blockLines.push(rawLine.trim());
        continue;
      }
      flushBlock();
    }
    const clean = stripYamlInlineComment(rawLine);
    if (!clean.trim()) continue;
    const indent = clean.match(/^(\s*)/)[1].length;
    const body = clean.trim();

    if (indent === 0) {
      curVerifier = null;
      curListKey = null;
      curRuleName = null;
      inRuleMatch = false;
      ruleMatchIndent = -1;
      if (body === 'verifiers:' || body.startsWith('verifiers:')) {
        section = 'verifiers';
        verifiersIndent = 0;
      } else if (body === 'rules:' || body.startsWith('rules:')) {
        section = 'rules';
      } else {
        section = null;
      }
      continue;
    }

    if (section === 'rules') {
      const nm = body.match(/^(?:-\s+)?name:\s*(.+)$/);
      if (nm) {
        curRuleName = unquoteYamlScalar(nm[1]);
        inRuleMatch = false;
        continue;
      }
      if (/^(?:-\s+)?match:\s*$/.test(body)) {
        inRuleMatch = true;
        ruleMatchIndent = indent;
        continue;
      }
      if (inRuleMatch && indent <= ruleMatchIndent && !body.startsWith('- ')) {
        inRuleMatch = false;
      }
      if (inRuleMatch && body.startsWith('- ')) {
        const val = unquoteYamlScalar(body.slice(2));
        if (isCandidateRepoPath(val) && isBaselineArtifactPath(val)) {
          refs.push({
            source: `verification.yaml:rules.${curRuleName ?? 'unnamed'}.match`,
            path: val,
            isBaselineField: true,
            isReceiptFlag: false,
          });
        }
      }
      continue;
    }

    if (section !== 'verifiers') continue;

    if (curListKey !== null && indent <= curListIndent && !body.startsWith('- ')) {
      curListKey = null;
      curListIndent = -1;
    }
    if (curVerifier !== null && indent <= curVerifierIndent && !body.startsWith('- ')) {
      curVerifier = null;
      curVerifierIndent = -1;
    }

    if (curVerifier === null) {
      const vm = body.match(/^([A-Za-z0-9._-]+):\s*$/);
      if (vm && indent > verifiersIndent) {
        curVerifier = vm[1];
        curVerifierIndent = indent;
      }
      continue;
    }

    if (curListKey !== null && body.startsWith('- ')) {
      const val = unquoteYamlScalar(body.slice(2));
      if (isCandidateRepoPath(val)) {
        refs.push({
          source: `verification.yaml:${curVerifier}.${curListKey}`,
          path: val,
          isBaselineField: true,
          isReceiptFlag: false,
        });
      }
      continue;
    }

    const kv = body.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1];
    const valRaw = kv[2].trim();
    if (YAML_SKIP_KEYS.has(key)) {
      curListKey = null;
      continue;
    }
    if (key === 'command') {
      if (/^[|>][+-]?\d*$/.test(valRaw)) {
        blockKey = 'command';
        blockIndent = indent;
        blockLines = [];
        blockVerifier = curVerifier;
      } else if (valRaw) {
        const cmd = unquoteYamlScalar(valRaw);
        for (const r of extractCommandPathRefs(cmd, `verification.yaml:${curVerifier}.command`)) refs.push(r);
      }
      curListKey = null;
    } else if (YAML_BASELINE_SCALAR_KEYS.has(key) && valRaw) {
      const val = unquoteYamlScalar(valRaw);
      if (isCandidateRepoPath(val)) {
        refs.push({
          source: `verification.yaml:${curVerifier}.${key}`,
          path: val,
          isBaselineField: true,
          isReceiptFlag: false,
        });
      }
      curListKey = null;
    } else if (YAML_BASELINE_LIST_KEYS.has(key)) {
      if (!valRaw) {
        curListKey = key;
        curListIndent = indent;
      } else if (valRaw.startsWith('[') && valRaw.endsWith(']')) {
        for (const item of valRaw.slice(1, -1).split(',')) {
          const val = unquoteYamlScalar(item);
          if (isCandidateRepoPath(val)) {
            refs.push({
              source: `verification.yaml:${curVerifier}.${key}`,
              path: val,
              isBaselineField: true,
              isReceiptFlag: false,
            });
          }
        }
      }
    }
  }
  flushBlock();
  return refs;
}

function isCandidateRepoPath(tok) {
  if (typeof tok !== 'string') return false;
  const t = tok.trim().replace(/^["']|["']$/g, '');
  if (!t || t.length > 260) return false;
  if (t.startsWith('-') || t.startsWith('$') || t.startsWith('~') || t.startsWith('/') || /^[a-zA-Z]:/.test(t)) return false;
  if (t.includes('://') || t.includes('\0') || /[*?[\]{}]/.test(t)) return false;
  if (t.includes('=')) return false;
  return true;
}

function tokenizeShellSimple(cmd) {
  const tokens = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (quote) {
      if (quote === '"' && ch === '\\' && i + 1 < cmd.length) { cur += cmd[++i]; continue; }
      if (ch === quote) { quote = null; continue; }
      cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (/\s/.test(ch)) {
      if (cur) { tokens.push(cur); cur = ''; }
      continue;
    }
    if (ch === ';' || ch === '|' || ch === '&') {
      if (cur) { tokens.push(cur); cur = ''; }
      tokens.push(ch);
      continue;
    }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

function extractCommandPathRefs(cmd, source) {
  const refs = [];
  const tokens = tokenizeShellSimple(cmd);
  let skipNext = false;
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (skipNext) { skipNext = false; continue; }
    if (/^(?:\d*|&)>{1,2}$/.test(tok)) { skipNext = true; continue; }
    if (tok === '-e' || tok === '--eval' || tok === '-c') { skipNext = true; continue; }
    const eqIdx = tok.indexOf('=');
    if (eqIdx > 0 && tok.startsWith('--')) {
      const flag = tok.slice(0, eqIdx);
      const val = tok.slice(eqIdx + 1);
      if (OUTPUT_FLAG_NAMES.has(flag)) continue;
      if (BASELINE_FLAG_NAMES.has(flag) && isCandidateRepoPath(val)) {
        refs.push({ source, path: val, isBaselineField: !EPHEMERAL_RECEIPT_FLAGS.has(flag), isReceiptFlag: EPHEMERAL_RECEIPT_FLAGS.has(flag) });
      }
      continue;
    }
    if (OUTPUT_FLAG_NAMES.has(tok)) { skipNext = true; continue; }
    if (BASELINE_FLAG_NAMES.has(tok)) {
      const val = tokens[i + 1];
      if (val && isCandidateRepoPath(val)) {
        refs.push({ source, path: val, isBaselineField: !EPHEMERAL_RECEIPT_FLAGS.has(tok), isReceiptFlag: EPHEMERAL_RECEIPT_FLAGS.has(tok) });
      }
      skipNext = true;
      continue;
    }
    if (isCandidateRepoPath(tok) && (REPO_PREFIX_RE.test(tok) || BASELINE_NAME_RE.test(tok))) {
      refs.push({ source, path: tok, isBaselineField: BASELINE_NAME_RE.test(tok), isReceiptFlag: false });
    }
  }
  return refs;
}

function isBaselineArtifactPath(rel) {
  const n = normPosix(rel);
  return REPO_PREFIX_RE.test(n) && (
    n.startsWith('.legion/')
    || n.startsWith('contracts/')
    || n.startsWith('.spina/')
    || BASELINE_NAME_RE.test(n)
  ) || BASELINE_NAME_RE.test(n);
}

function inspectPathSymlinkEscape(repoRoot, rawRel) {
  const norm = normPosix(rawRel);
  if (norm === '..' || norm.startsWith('../') || path.isAbsolute(rawRel) || path.win32.isAbsolute(rawRel)) {
    return { escape: true, reason: `path escapes repository root: "${rawRel}"` };
  }
  const abs = path.resolve(repoRoot, norm);
  const rootResolved = path.resolve(repoRoot);
  if (abs !== rootResolved && !abs.startsWith(rootResolved + path.sep)) {
    return { escape: true, reason: `path escapes repository root: "${rawRel}"` };
  }
  // Check each existing segment from repoRoot down to abs so missing non-symlinks don't false-error.
  const parts = norm.split('/').filter(Boolean);
  let cur = rootResolved;
  for (const seg of parts) {
    cur = path.join(cur, seg);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === 'ENOENT') return { escape: false, exists: false, reason: null };
      return { escape: true, exists: false, reason: `cannot inspect "${rawRel}": ${err.message}` };
    }
    if (st.isSymbolicLink()) {
      return { escape: true, exists: true, reason: `symlink rejected for baseline reference "${rawRel}"` };
    }
  }
  return { escape: false, exists: true, reason: null };
}

function batchGitTracked(repoRoot, rels, env) {
  const trackedFiles = new Set();
  const unique = [...new Set(rels.filter(Boolean))];
  const CHUNK = 500;
  for (let i = 0; i < unique.length; i += CHUNK) {
    const slice = unique.slice(i, i + CHUNK);
    try {
      const out = execFileSync('git', ['-C', repoRoot, 'ls-files', '-z', '--', ...slice], {
        env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'],
      });
      for (const p of out.split('\0')) {
        if (p) trackedFiles.add(normPosix(p));
      }
    } catch {
      // Fall back to per-path check if a chunk encounters an unexpected git error.
      for (const rel of slice) {
        try {
          execFileSync('git', ['-C', repoRoot, 'ls-files', '--error-unmatch', '--', rel], {
            env, stdio: ['ignore', 'ignore', 'ignore'],
          });
          trackedFiles.add(rel);
        } catch {}
      }
    }
  }
  return trackedFiles;
}

function batchGitIgnoredNoIndex(repoRoot, rels, env) {
  const ignored = new Set();
  const unique = [...new Set(rels.filter(Boolean))];
  if (unique.length === 0) return ignored;
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'check-ignore', '--no-index', '-z', '--stdin'], {
      env,
      input: unique.join('\0') + '\0',
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    for (const p of out.split('\0')) {
      if (p) ignored.add(normPosix(p));
    }
  } catch (err) {
    if (err && err.status === 1) return ignored;
    if (err && err.stdout) {
      for (const p of String(err.stdout).split('\0')) {
        if (p) ignored.add(normPosix(p));
      }
      return ignored;
    }
    for (const rel of unique) {
      try {
        execFileSync('git', ['-C', repoRoot, 'check-ignore', '--no-index', '-q', '--', rel], {
          env, stdio: ['ignore', 'ignore', 'ignore'],
        });
        ignored.add(rel);
      } catch {}
    }
  }
  return ignored;
}

/**
 * Evaluate `INV_HERMETIC_GATE`: reject gitignored/untracked/missing/symlinked
 * baseline files referenced by `.legion/verification.yaml` or `[evidence_targets]`.
 */
export function checkHermeticGate(repoRoot, config, { enforce = true, ctx = null } = {}) {
  const yamlRel = '.legion/verification.yaml';
  const yamlAbs = path.join(repoRoot, yamlRel);
  const hasEvidenceTargets = Boolean(config?.evidence_targets && Object.keys(config.evidence_targets).length > 0);
  let hasYaml = false;
  let yamlStat = null;
  try {
    yamlStat = fs.lstatSync(yamlAbs);
    hasYaml = true;
  } catch (err) {
    if (err && err.code !== 'ENOENT') {
      return {
        invariant: 'INV_HERMETIC_GATE',
        ok: false,
        verdict: 'FAIL',
        checked_refs: 0,
        violations: [{ source: yamlRel, path: yamlRel, verdict_code: 1, reason: err.message }],
        errors: [`INV_HERMETIC_GATE: cannot inspect ${yamlRel}: ${err.message}`],
        warnings: [],
      };
    }
  }

  if (!hasYaml && !hasEvidenceTargets) {
    return {
      invariant: 'INV_HERMETIC_GATE',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no .legion/verification.yaml or [evidence_targets] configured',
      checked_refs: 0,
      violations: [],
      errors: [],
      warnings: [],
    };
  }

  if (hasYaml && yamlStat?.isSymbolicLink()) {
    return {
      invariant: 'INV_HERMETIC_GATE',
      ok: false,
      verdict: 'FAIL',
      checked_refs: 1,
      violations: [{ source: yamlRel, path: yamlRel, verdict_code: 1, reason: 'symlink rejected' }],
      errors: [`INV_HERMETIC_GATE: ERR_SYMLINK_ESCAPE: ${yamlRel} must not be a symlink`],
      warnings: [],
    };
  }

  const env = cleanGitEnv();
  let inGit = false;
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--is-inside-work-tree'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    inGit = out === 'true';
  } catch {}
  if (!inGit) {
    return {
      invariant: 'INV_HERMETIC_GATE',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'not a git repository (cannot evaluate gitignore/tracking)',
      checked_refs: 0,
      violations: [],
      errors: [],
      warnings: [],
    };
  }

  const refs = [];
  if (hasYaml) {
    const yamlText = ctx ? ctx.readText(yamlAbs) : fs.readFileSync(yamlAbs, 'utf8');
    refs.push(...parseVerificationYamlRefs(yamlText));
  }
  for (const [tid, tCfg] of Object.entries(config?.evidence_targets ?? {})) {
    if (typeof tCfg.command === 'string') {
      refs.push(...extractCommandPathRefs(tCfg.command, `evidence_targets.${tid}.command`));
    }
    for (const art of (Array.isArray(tCfg.artifacts) ? tCfg.artifacts : [])) {
      if (isBaselineArtifactPath(art)) {
        refs.push({
          source: `evidence_targets.${tid}.artifacts`,
          path: art,
          isBaselineField: true,
          isReceiptFlag: false,
        });
      }
    }
  }

  const ephemeralCachePath = receiptsFileRel(config);
  const violations = [];
  const errors = [];
  const seen = new Set();
  const entries = [];
  const nonEscapeRels = [];

  for (const ref of refs) {
    const norm = normPosix(ref.path);
    const dedupKey = `${ref.source}\0${norm}\0${ref.isReceiptFlag ? 1 : 0}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);
    const sym = inspectPathSymlinkEscape(repoRoot, ref.path);
    entries.push({ ref, norm, sym });
    if (!sym.escape) nonEscapeRels.push(norm);
  }

  const trackedFiles = batchGitTracked(repoRoot, nonEscapeRels, env);
  const trackedList = trackedFiles.size > 0 ? [...trackedFiles] : [];
  const isTrackedNorm = (norm) => {
    if (trackedFiles.has(norm)) return true;
    const prefix = `${norm}/`;
    return trackedList.some((p) => p.startsWith(prefix));
  };
  const ignoredSet = batchGitIgnoredNoIndex(repoRoot, nonEscapeRels, env);

  for (const { ref, norm, sym } of entries) {
    const isSymlinkEscape = sym.escape ? 1 : 0;
    const isEphemeralCacheExempt = (ref.isReceiptFlag && !ref.isBaselineField && norm === ephemeralCachePath) ? 1 : 0;
    const isTracked = isSymlinkEscape ? 0 : (isTrackedNorm(norm) ? 1 : 0);
    const isGitignored = isSymlinkEscape ? 0 : (ignoredSet.has(norm) ? 1 : 0);
    const existsOnDisk = isSymlinkEscape ? 0 : (sym.exists ? 1 : 0);

    // Tracked files that also happen to match .gitignore are present on clean checkouts;
    // flag gitignore strictly when NOT tracked.
    const effectiveIgnored = (isTracked === 0 && isGitignored === 1) ? 1 : 0;
    const code = hermeticGateVerdict(isTracked, effectiveIgnored, existsOnDisk, isEphemeralCacheExempt, isSymlinkEscape);
    if (code !== 0) {
      const tag = code === 1 ? 'ERR_SYMLINK_ESCAPE'
        : code === 2 ? 'ERR_GITIGNORED_BASELINE'
          : code === 3 ? 'ERR_UNTRACKED_BASELINE'
            : 'ERR_MISSING_BASELINE';
      const detail = sym.reason ?? (
        code === 2 ? `gitignored baseline "${norm}" is absent on clean checkouts/offload hosts`
          : code === 3 ? `untracked baseline "${norm}" is not committed in git`
            : `tracked baseline "${norm}" is missing on disk`
      );
      violations.push({ source: ref.source, path: norm, verdict_code: code, code: tag, reason: detail });
      errors.push(`INV_HERMETIC_GATE (${ref.source}): ${tag}: ${detail}`);
    }
  }

  const ok = errors.length === 0;
  if (!ok && !enforce) {
    return {
      invariant: 'INV_HERMETIC_GATE',
      ok: true,
      verdict: 'UNPROVISIONED',
      checked_refs: seen.size,
      violations,
      errors: [],
      warnings: errors,
    };
  }
  return {
    invariant: 'INV_HERMETIC_GATE',
    ok,
    verdict: ok ? 'PASS' : 'FAIL',
    checked_refs: seen.size,
    violations,
    errors,
    warnings: [],
  };
}
