/**
 * Diff-aware UI contract gate (`spina gate diff`):
 * enforces contract-first UI changes across git base..head with variance & trailer checks.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  ALL_PLATFORMS,
  ALL_SURFACES,
  DEFAULT_ADAPTIVE_CONTRACT_PATH,
  contractsDirRel,
  isManagedOutputPath,
  isUnderContractsDir,
  lockFileRel,
  resolvePaths,
} from '../kernel/constants.mjs';
import { parseToml } from '../kernel/toml.mjs';
import { validateAndExpandConfig } from '../kernel/config.mjs';
import {
  assertNoSymlinkEscape,
  classifyContractDomain,
  cmpCodeUnit,
  hashContractsDir,
  isContractPathIncluded,
} from '../kernel/hash.mjs';
import { canonicalJsonDigest, cleanGitEnv } from '../kernel/lifecycle.mjs';
import { findDuplicateJsonKey, isPlainObject, readJsonSafe } from '../kernel/utils.mjs';
import {
  GATE_DIFF_VERDICT_NAMES,
  TRAILER_VALUE_RE,
  checkVariances,
  contractGateDiffVerdict,
  isRegularGitBlob,
  readGitBlobText,
} from './contract-guard.mjs';

function compileGlobPart(glob, startIdx = 0, stopAtBrace = false) {
  let out = '';
  let i = startIdx;
  while (i < glob.length) {
    const ch = glob[i];
    if (stopAtBrace && (ch === ',' || ch === '}')) return { out, next: i, delim: ch };
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 3;
          continue;
        }
        out += '.*';
        i += 2;
        continue;
      }
      out += '[^/]*';
      i += 1;
      continue;
    }
    if (ch === '?') {
      out += '[^/]';
      i += 1;
      continue;
    }
    if (ch === '[') {
      let j = i + 1;
      let neg = false;
      if (glob[j] === '!' || glob[j] === '^') { neg = true; j++; }
      const clsStart = j;
      while (j < glob.length && !(j > clsStart && glob[j] === ']')) j++;
      if (j < glob.length && glob[j] === ']' && j > clsStart) {
        const rawInner = glob.slice(clsStart, j);
        // Escape regex-special chars in class body; escape leading/trailing `-` so it never forms a range with `/`.
        let cls = '';
        for (let k = 0; k < rawInner.length; k++) {
          const c = rawInner[k];
          if (c === '\\' || c === ']' || c === '^') cls += `\\${c}`;
          else if (c === '-' && (k === 0 || k === rawInner.length - 1)) cls += '\\-';
          else cls += c;
        }
        if (neg) {
          out += `[^/${cls}]`;
        } else {
          // Match both glob character class (e.g. `[co]*.mjs`) and literal route segments (e.g. `web/app/[id]/page.tsx`).
          const litEsc = glob.slice(i, j + 1).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          out += `(?:[${cls}]|${litEsc})`;
        }
        i = j + 1;
        continue;
      }
      out += '\\[';
      i += 1;
      continue;
    }
    if (ch === '{') {
      const alts = [];
      let j = i + 1;
      let closed = false;
      while (j <= glob.length) {
        const sub = compileGlobPart(glob, j, true);
        alts.push(sub.out);
        if (sub.delim === '}') { j = sub.next + 1; closed = true; break; }
        if (sub.delim === ',') { j = sub.next + 1; continue; }
        break;
      }
      if (closed && alts.length > 0) {
        out += `(?:${alts.join('|')})`;
        i = j;
        continue;
      }
      out += '\\{';
      i += 1;
      continue;
    }
    if ('.+^$()|[]\\{}'.includes(ch)) out += `\\${ch}`;
    else out += ch;
    i += 1;
  }
  return { out, next: i, delim: '' };
}

function globToRegExp(glob) {
  return new RegExp(`^${compileGlobPart(glob).out}$`);
}

function hashContractsAtGitRef(repoRoot, ref, env, config = null) {
  const cDir = contractsDirRel(config);
  let raw;
  try {
    raw = execFileSync('git', ['-C', repoRoot, 'ls-tree', '-r', '-z', ref, '--', cDir], {
      env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return { ok: false, error: `failed listing ${cDir}/ at ${ref}` };
  }
  const adaptiveRel = config?.adaptive?.enabled === false
    ? `${cDir}/adaptive.json`
    : (config?.adaptive?.contract ?? `${cDir}/adaptive.json`);
  const rows = [];
  for (const rec of raw.split('\0')) {
    if (!rec) continue;
    const tabIdx = rec.indexOf('\t');
    if (tabIdx === -1) continue;
    const [mode, type, oid] = rec.slice(0, tabIdx).split(/\s+/);
    const rel = rec.slice(tabIdx + 1);
    if (mode === '120000') return { ok: false, error: `symlink rejected in ${cDir}/ at ${ref}: ${rel}` };
    if (type !== 'blob') continue;
    const cat = classifyContractDomain(rel, adaptiveRel, cDir);
    if (cat === 0) continue;
    if (cat === 7 && rel !== `${cDir}/coverage.json` && !isContractPathIncluded(rel, config)) continue;
    let buf;
    try {
      buf = execFileSync('git', ['-C', repoRoot, 'cat-file', 'blob', oid], {
        env, maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch {
      return { ok: false, error: `failed reading contract blob ${rel} at ${ref}` };
    }
    rows.push([rel, crypto.createHash('sha256').update(buf).digest('hex')]);
  }
  rows.sort((a, b) => cmpCodeUnit(a[0], b[0]));
  const bundle = crypto.createHash('sha256');
  for (const [rel, digest] of rows) bundle.update(`${rel}\0${digest}\n`, 'utf8');
  return { ok: true, contractSha256: bundle.digest('hex') };
}

function resolveCommit(repoRoot, ref, label, env) {
  if (typeof ref !== 'string' || ref.trim() === '' || ref.startsWith('-')) {
    return { ok: false, error: `Invalid ${label} ref: ${JSON.stringify(ref)}` };
  }
  try {
    const sha = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--verify', `${ref}^{commit}`], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    return { ok: Boolean(sha), sha, error: sha ? null : `Could not resolve ${label} ref: ${ref}` };
  } catch (err) {
    return { ok: false, error: `Invalid ${label} ref "${ref}": ${(err.stderr || err.message).toString().trim()}` };
  }
}

function stripGitPrefix(repoRel, gitPrefix) {
  if (!gitPrefix) return repoRel;
  if (repoRel.startsWith(gitPrefix)) return repoRel.slice(gitPrefix.length);
  return null;
}

function loadConfigAtRef(repoRoot, ref, env, { required = false, configPath = null, fallbackToAuto = false } = {}) {
  let cands = ['spina.toml', '.spina/spina.toml'];
  if (configPath) {
    const rootResolved = path.resolve(repoRoot);
    const abs = path.isAbsolute(configPath) ? path.resolve(configPath) : path.resolve(rootResolved, configPath);
    const normRel = path.relative(rootResolved, abs).split(path.sep).join('/');
    if (!normRel || normRel === '..' || normRel.startsWith('../') || path.isAbsolute(normRel)) {
      return { ok: false, missing: false, config: null, errors: [`Config path escapes repository root: ${configPath}`] };
    }
    cands = fallbackToAuto ? [...new Set([normRel, 'spina.toml', '.spina/spina.toml'])] : [normRel];
  }
  for (const rel of cands) {
    const info = isRegularGitBlob(repoRoot, ref, rel, env);
    if (!info.exists) continue;
    if (!info.regular) {
      return { ok: false, missing: false, config: null, errors: [`Missing or invalid ${rel} at ${ref.slice(0, 12)}`] };
    }
    try {
      const parsedToml = parseToml(readGitBlobText(repoRoot, ref, rel, env));
      const cfgRes = validateAndExpandConfig(parsedToml);
      if (!cfgRes.ok) return { ok: false, missing: false, config: null, errors: cfgRes.errors };
      Object.defineProperty(cfgRes.config, '_configPath', { value: rel, configurable: true });
      return { ok: true, missing: false, config: cfgRes.config, errors: [] };
    } catch (err) {
      return { ok: false, missing: false, config: null, errors: [`Failed parsing ${rel} at ${ref.slice(0, 12)}: ${err.message}`] };
    }
  }
  return required
    ? { ok: false, missing: true, config: null, errors: [`Missing or invalid spina config (${cands.join(' or ')}) at ${ref.slice(0, 12)}`] }
    : { ok: true, missing: true, config: null, errors: [] };
}

/** `spina gate diff --base <ref> [--head <ref>] [--mode dev|pr|release]`. */
export function runGateDiff(repoRoot, { base, head = 'HEAD', mode = 'dev', today = null, configPath = null } = {}) {
  const warnings = [];
  const errors = [];
  if (mode !== 'dev' && mode !== 'pr' && mode !== 'release') {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, mode, warnings, errors: [`Invalid --mode "${mode}" (expected "dev", "pr", or "release")`] };
  }
  const env = cleanGitEnv();
  const baseRes = resolveCommit(repoRoot, base, '--base', env);
  if (!baseRes.ok) return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, mode, warnings, errors: [baseRes.error] };
  const headRes = resolveCommit(repoRoot, head, '--head', env);
  if (!headRes.ok) return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, mode, warnings, errors: [headRes.error] };

  const baseSha = baseRes.sha;
  const headSha = headRes.sha;

  let gitPrefix = '';
  try {
    gitPrefix = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--show-prefix'], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).replace(/\r?\n$/, '');
  } catch (err) {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, base: baseSha, head: headSha, mode, touched_ui_files: [], semantic_contract_changed: false, semantic_contract_files: [], lock_updated: false, variance_covers_all: false, audit_trailers: [], warnings, errors: [`git rev-parse --show-prefix failed: ${err.message}`] };
  }

  if (mode === 'release') {
    let curHead = null;
    try {
      curHead = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD'], {
        env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
    } catch {}
    if (head === 'HEAD' || (curHead && headSha === curHead)) {
      let dirty = true;
      try {
        dirty = execFileSync('git', ['-C', repoRoot, 'status', '--porcelain', '--', '.'], {
          env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
        }).trim().length > 0;
      } catch {}
      if (dirty) {
        return {
          ok: false,
          verdict: 'FAIL_UNCONTRACTED_UI_DIFF',
          verdict_code: 4,
          base: baseSha,
          head: headSha,
          mode,
          touched_ui_files: [],
          semantic_contract_changed: false,
          semantic_contract_files: [],
          lock_updated: false,
          variance_covers_all: false,
          audit_trailers: [],
          warnings,
          errors: ['spina gate diff --mode release: working tree is dirty (fail closed)'],
        };
      }
    }
  }

  const headCfgRes = loadConfigAtRef(repoRoot, headSha, env, { required: true, configPath });
  if (!headCfgRes.ok) {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, base: baseSha, head: headSha, mode, touched_ui_files: [], semantic_contract_changed: false, semantic_contract_files: [], lock_updated: false, variance_covers_all: false, audit_trailers: [], warnings, errors: headCfgRes.errors };
  }
  const baseCfgRes = loadConfigAtRef(repoRoot, baseSha, env, { required: false, configPath, fallbackToAuto: true });
  if (!baseCfgRes.ok) {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, base: baseSha, head: headSha, mode, touched_ui_files: [], semantic_contract_changed: false, semantic_contract_files: [], lock_updated: false, variance_covers_all: false, audit_trailers: [], warnings, errors: baseCfgRes.errors };
  }
  const config = headCfgRes.config;
  const baseConfig = baseCfgRes.config;

  // Union base + head [ui_surfaces] per platform so removing/narrowing globs in the same diff cannot bypass enforcement.
  const uiMatchers = [];
  for (const cfg of [baseConfig, config]) {
    if (!cfg?.ui_surfaces) continue;
    for (const [plat, globs] of Object.entries(cfg.ui_surfaces)) {
      for (const g of globs ?? []) {
        uiMatchers.push({ platform: plat, rx: globToRegExp(g) });
      }
    }
  }
  if (uiMatchers.length === 0) {
    const note = 'no [ui_surfaces] declared in spina.toml — diff-aware UI gate skipped';
    return {
      ok: true,
      verdict: 'ALLOW_NO_UI_TOUCHED',
      verdict_code: 0,
      base: baseSha,
      head: headSha,
      mode,
      touched_ui_files: [],
      semantic_contract_changed: false,
      semantic_contract_files: [],
      lock_updated: false,
      variance_covers_all: false,
      audit_trailers: [],
      note,
      warnings: [note],
      errors: [],
    };
  }

  let changedRaw;
  try {
    changedRaw = execFileSync('git', ['-C', repoRoot, '-c', 'diff.relative=false', 'diff', '--no-relative', '--no-renames', '--name-only', '-z', baseSha, headSha, '--', '.'], {
      env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err) {
    return { ok: false, verdict: 'FAIL_UNCONTRACTED_UI_DIFF', verdict_code: 4, base: baseSha, head: headSha, mode, touched_ui_files: [], semantic_contract_changed: false, semantic_contract_files: [], lock_updated: false, variance_covers_all: false, audit_trailers: [], warnings, errors: [`git diff failed: ${err.message}`] };
  }

  const changedFiles = [...new Set(
    changedRaw.split('\0').filter(Boolean).map((f) => stripGitPrefix(f, gitPrefix)).filter((f) => f !== null && f.length > 0),
  )].sort(cmpCodeUnit);
  const touchedUiPlatforms = new Map();
  const touchedUiFiles = [];
  for (const rel of changedFiles) {
    if (isManagedOutputPath(rel, config) || (baseConfig && isManagedOutputPath(rel, baseConfig))) continue;
    const plats = new Set();
    for (const m of uiMatchers) {
      if (m.rx.test(rel)) plats.add(m.platform);
    }
    if (plats.size > 0) {
      touchedUiFiles.push(rel);
      touchedUiPlatforms.set(rel, plats);
    }
  }
  if (touchedUiFiles.length === 0) {
    const code = contractGateDiffVerdict(0, 0, 0, 0, 0);
    return {
      ok: true,
      verdict: GATE_DIFF_VERDICT_NAMES[code],
      verdict_code: code,
      base: baseSha,
      head: headSha,
      mode,
      touched_ui_files: [],
      semantic_contract_changed: false,
      semantic_contract_files: [],
      lock_updated: false,
      variance_covers_all: false,
      audit_trailers: [],
      warnings,
      errors: [],
    };
  }

  // Exemption 1: semantic JSON contract change (Spina-owned domains or [contracts].include) + matching lock update.
  const cDir = contractsDirRel(config);
  const baseCDir = baseConfig ? contractsDirRel(baseConfig) : cDir;
  const lockRel = lockFileRel(config);
  const adaptiveRel = config?.adaptive?.enabled === false
    ? `${cDir}/adaptive.json`
    : (config?.adaptive?.contract ?? `${cDir}/adaptive.json`);
  const baseAdaptiveRel = baseConfig?.adaptive?.enabled === false
    ? `${baseCDir}/adaptive.json`
    : (baseConfig?.adaptive?.contract ?? `${baseCDir}/adaptive.json`);
  const semanticFiles = [];
  for (const rel of changedFiles) {
    if ((!isUnderContractsDir(rel, config) && (!baseConfig || !isUnderContractsDir(rel, baseConfig))) || rel.toLowerCase().endsWith('.md') || !rel.toLowerCase().endsWith('.json')) continue;
    // Waivers in contracts/variances.json are governed by Exemption 2 (INV_VARIANCE_HONESTY), not Exemption 1.
    if (rel === `${cDir}/variances.json` || rel.startsWith(`${cDir}/variances/`) || rel === `${baseCDir}/variances.json` || rel.startsWith(`${baseCDir}/variances/`)) continue;
    const headCat = classifyContractDomain(rel, adaptiveRel, cDir);
    const baseCat = baseConfig ? classifyContractDomain(rel, baseAdaptiveRel, baseCDir) : headCat;
    const ownedHead = (headCat >= 1 && headCat <= 6) || isContractPathIncluded(rel, config);
    const ownedBase = (baseCat >= 1 && baseCat <= 6) || (baseConfig ? isContractPathIncluded(rel, baseConfig) : false);
    if (!ownedHead && !ownedBase) continue;
    const baseInfo = isRegularGitBlob(repoRoot, baseSha, rel, env);
    const headInfo = isRegularGitBlob(repoRoot, headSha, rel, env);
    // When contracts dir moves OR is staged via copy (e.g. contracts/ -> core/contracts/), pair unchanged files across roots so relocations/copies never count as semantic changes.
    let baseRelForCmp = rel;
    if (baseCDir !== cDir && !baseInfo.exists && headInfo.regular && rel.startsWith(`${cDir}/`)) {
      const counterpart = `${baseCDir}/${rel.slice(cDir.length + 1)}`;
      if (isRegularGitBlob(repoRoot, baseSha, counterpart, env).regular) baseRelForCmp = counterpart;
    } else if (baseCDir !== cDir && baseInfo.exists && !headInfo.exists && rel.startsWith(`${baseCDir}/`)) {
      const counterpart = `${cDir}/${rel.slice(baseCDir.length + 1)}`;
      if (isRegularGitBlob(repoRoot, headSha, counterpart, env).regular) continue;
    }
    const cmpBaseInfo = baseRelForCmp === rel ? baseInfo : isRegularGitBlob(repoRoot, baseSha, baseRelForCmp, env);
    if (cmpBaseInfo.exists && !headInfo.exists) {
      semanticFiles.push(rel);
      continue;
    }
    if (!headInfo.regular) continue;
    let headVal;
    try {
      const headRaw = readGitBlobText(repoRoot, headSha, rel, env);
      if (findDuplicateJsonKey(headRaw) !== null) {
        errors.push(`Invalid duplicate key in ${rel} at ${headSha.slice(0, 12)}`);
        continue;
      }
      headVal = JSON.parse(headRaw);
    } catch (err) {
      errors.push(`Invalid JSON in ${rel} at ${headSha.slice(0, 12)}: ${err.message}`);
      continue;
    }
    if (!cmpBaseInfo.exists || !cmpBaseInfo.regular) {
      semanticFiles.push(rel);
      continue;
    }
    let baseVal;
    try {
      baseVal = JSON.parse(readGitBlobText(repoRoot, baseSha, baseRelForCmp, env));
    } catch {
      semanticFiles.push(rel);
      continue;
    }
    if (canonicalJsonDigest(baseVal) !== canonicalJsonDigest(headVal)) {
      semanticFiles.push(rel);
    }
  }
  const semanticContractChanged = semanticFiles.length > 0 ? 1 : 0;

  let lockUpdated = 0;
  if (changedFiles.includes(lockRel)) {
    const lockInfo = isRegularGitBlob(repoRoot, headSha, lockRel, env);
    const recomputed = hashContractsAtGitRef(repoRoot, headSha, env, config);
    if (lockInfo.regular && recomputed.ok) {
      try {
        const lockAtHead = JSON.parse(readGitBlobText(repoRoot, headSha, lockRel, env));
        if (isPlainObject(lockAtHead) && lockAtHead.contract_sha256 === recomputed.contractSha256) {
          lockUpdated = 1;
        }
      } catch {}
    } else if (!recomputed.ok) {
      errors.push(recomputed.error);
    }
  }

  // Exemption 2: valid contracts/variances.json at <head> covering ALL touched UI files for EVERY matched platform.
  const varRes = checkVariances(repoRoot, config, { today, gitRef: headSha });
  const coveredByPlat = varRes.covered_files_by_platform ?? {};
  const varianceCoversAll = (
    varRes.ok
    && varRes.verdict !== 'NOT_APPLICABLE'
    && touchedUiFiles.every((f) => {
      const plats = touchedUiPlatforms.get(f);
      return plats && plats.size > 0 && [...plats].every((pl) => Array.isArray(coveredByPlat[pl]) && coveredByPlat[pl].includes(f));
    })
  ) ? 1 : 0;

  // Exemption 3: real Git Spina-Scope trailer on EVERY UI-touching commit in base..head.
  const auditTrailers = [];
  const touchedUiSet = new Set(touchedUiFiles);
  let uiTouchingCommits = 0;
  let allUiCommitsHaveTrailer = true;
  try {
    const revOut = execFileSync('git', ['-C', repoRoot, 'rev-list', `${baseSha}..${headSha}`], {
      env, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    const commitShas = revOut ? revOut.split(/\r?\n/).filter(Boolean) : [];
    for (const sha of commitShas) {
      const parentLine = execFileSync('git', ['-C', repoRoot, 'rev-list', '--parents', '-n', '1', sha], {
        env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
      }).trim();
      const isMerge = parentLine.split(/\s+/).filter(Boolean).length > 2;
      const diffTreeArgs = isMerge
        ? ['-C', repoRoot, '-c', 'diff.relative=false', 'diff-tree', '--cc', '--no-commit-id', '--no-renames', '--name-only', '-r', '-z', sha, '--', '.']
        : ['-C', repoRoot, '-c', 'diff.relative=false', 'diff-tree', '--root', '--no-commit-id', '--no-renames', '--name-only', '-r', '-z', sha, '--', '.'];
      const commitFilesRaw = execFileSync('git', diffTreeArgs, {
        env, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
      });
      const touchesUi = commitFilesRaw
        .split('\0')
        .filter(Boolean)
        .map((f) => stripGitPrefix(f, gitPrefix))
        .some((f) => f !== null && touchedUiSet.has(f));
      if (!touchesUi) continue;
      uiTouchingCommits++;
      const trailerOut = execFileSync('git', ['-C', repoRoot, 'show', '-s', '--format=%(trailers:key=Spina-Scope,valueonly,unfold)', sha], {
        env, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
      });
      const commitReasons = [];
      for (const rawLine of trailerOut.split(/\r?\n/)) {
        const val = rawLine.trim();
        if (!val) continue;
        const m = TRAILER_VALUE_RE.exec(val);
        if (!m) continue;
        const reason = m[1].trim();
        const alnumCount = (reason.match(/[\p{L}\p{N}]/gu) ?? []).length;
        if (reason.length >= 12 && alnumCount >= 3) {
          commitReasons.push(reason);
        }
      }
      if (commitReasons.length === 0) {
        allUiCommitsHaveTrailer = false;
      } else {
        auditTrailers.push(...commitReasons);
      }
    }
  } catch (err) {
    allUiCommitsHaveTrailer = false;
    errors.push(`git log failed reading commit trailers: ${err.message}`);
  }
  const validTrailer = (uiTouchingCommits > 0 && allUiCommitsHaveTrailer) ? 1 : 0;
  if (validTrailer === 1) {
    warnings.push(`AUDIT: UI change(s) allowed via Spina-Scope trailer: ${auditTrailers.join(' | ')}`);
  }

  const code = contractGateDiffVerdict(touchedUiFiles.length, semanticContractChanged, lockUpdated, varianceCoversAll, validTrailer);
  if (!varRes.ok) {
    if (code === 4) errors.push(...varRes.errors);
    else warnings.push(...varRes.errors);
  }
  if (code === 4) {
    errors.push(`FAIL_UNCONTRACTED_UI_DIFF: ${touchedUiFiles.length} UI surface file(s) changed without (1) semantic JSON contract diff + updated spina.lock, (2) full valid contracts/variances.json coverage, or (3) valid Spina-Scope: non-ui-refactor (<reason >= 12 chars>) trailer: ${touchedUiFiles.join(', ')}`);
  }

  return {
    ok: code !== 4 && errors.length === 0,
    verdict: GATE_DIFF_VERDICT_NAMES[code],
    verdict_code: code,
    base: baseSha,
    head: headSha,
    mode,
    touched_ui_files: touchedUiFiles,
    semantic_contract_changed: semanticContractChanged === 1,
    semantic_contract_files: semanticFiles,
    lock_updated: lockUpdated === 1,
    variance_covers_all: varianceCoversAll === 1,
    audit_trailers: auditTrailers,
    warnings,
    errors,
  };
}
