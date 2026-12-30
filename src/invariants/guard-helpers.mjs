/**
 * Shared scanning, path-safety, regex, and comment-stripping helpers
 * for Spina W5 runtime & cross-layer invariant guards.
 */

import fs from 'node:fs';
import path from 'node:path';
import { isManagedOutputPath, isUnderContractsDir, resolvePaths } from '../kernel/constants.mjs';
import { inventoryRepo } from '../kernel/hash.mjs';
import { langForPath, stripComments } from '../kernel/lexer.mjs';
import { isTestOnlyPath } from './ownership.mjs';
import { cmpCodeUnit } from '../kernel/utils.mjs';

export const REGEX_MAX_LEN = 256;
export const SOURCE_CODE_EXT_RE = /\.(?:swift|m|mm|cs|go|ts|tsx|mts|cts|js|jsx|mjs|cjs|ets|kt|kts|rs)$/i;

export function normPosix(rel) {
  return path.posix.normalize(String(rel ?? '').replace(/\\/g, '/')).replace(/^\.\//, '').replace(/\/+$/, '');
}

export function isSafeRepoRel(rel) {
  if (typeof rel !== 'string' || rel.trim() === '' || rel !== rel.trim()) return false;
  if (rel.includes('\\') || rel.includes('\0') || rel.startsWith('/') || rel.startsWith('-')) return false;
  if (path.isAbsolute(rel) || path.win32.isAbsolute(rel) || /^[a-zA-Z]:/.test(rel)) return false;
  return !rel.split('/').some((seg) => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === '.git');
}

export function escapeRe(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function compileSafeRegex(pat, flags = '') {
  if (typeof pat !== 'string' || pat.length === 0 || pat.length > REGEX_MAX_LEN) {
    return { ok: false, error: `pattern must be a non-empty string <= ${REGEX_MAX_LEN} chars` };
  }
  try {
    return { ok: true, rx: new RegExp(pat, flags) };
  } catch (err) {
    return { ok: false, error: `invalid regex "${pat}": ${err.message}` };
  }
}

export function globMatch(rel, pattern) {
  const normP = normPosix(pattern);
  let re = '^';
  for (let i = 0; i < normP.length; i++) {
    const ch = normP[i];
    if (ch === '*' && normP[i + 1] === '*') {
      re += '.*';
      i++;
      if (normP[i + 1] === '/') i++;
    } else if (ch === '*') {
      re += '[^/]*';
    } else if (ch === '?') {
      re += '[^/]';
    } else {
      re += escapeRe(ch);
    }
  }
  re += '$';
  try { return new RegExp(re).test(rel); } catch { return false; }
}

export function listRelFiles(repoRoot, inventory) {
  const inv = inventory ?? inventoryRepo(repoRoot);
  return {
    files: inv.files.map((abs) => path.relative(repoRoot, abs).split(path.sep).join('/')).sort(cmpCodeUnit),
    readErrors: inv.readErrors ?? [],
  };
}

export function isPlatformSourceFile(rel, platform, config) {
  const p = resolvePaths(config);
  if (isManagedOutputPath(rel, config) || isUnderContractsDir(rel, config) || isTestOnlyPath(rel)) return false;
  if (rel.startsWith(`${p.core}/`) || rel.startsWith(`${p.core_rt}/`) || rel.startsWith(`${p.daemon}/`)) return false;
  if (!SOURCE_CODE_EXT_RE.test(rel)) return false;
  const globs = config?.ui_surfaces?.[platform];
  // Always keep platform-root discovery active so UI-only ui_surfaces globs never hide bridge/service files.
  if (Array.isArray(globs) && globs.length > 0 && globs.some((g) => globMatch(rel, g))) return true;
  if (platform === 'macos' || platform === 'ios') {
    if (!rel.startsWith(`${p.apple}/`) && !rel.startsWith(`${platform}/`)) return false;
    const segs = rel.split('/').slice(0, -1).map((s) => s.toLowerCase());
    if (platform === 'macos' && segs.includes('ios')) return false;
    if (platform === 'ios' && segs.includes('macos')) return false;
    return true;
  }
  const root = p[platform] ?? platform;
  return rel.startsWith(`${root}/`);
}

export function stripFileComments(rel, raw) {
  const lang = langForPath(rel);
  return { lang, stripped: stripComments(raw, { lang }) };
}

export function maskLiteralsPreserveOffsets(src, literals) {
  if (literals.length === 0) return src;
  let out = '';
  let pos = 0;
  for (const lit of literals) {
    out += src.slice(pos, lit.start);
    const raw = src.slice(lit.start, lit.end);
    out += raw[0] + raw.slice(1, -1).replace(/[^\n]/g, ' ') + (raw.length > 1 ? raw[raw.length - 1] : '');
    pos = lit.end;
  }
  out += src.slice(pos);
  return out;
}

/** Collect quoted string literal spans with exact start/end offsets from comment-stripped source. */
export function findStringLiterals(src) {
  const out = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      const q = ch;
      const start = i++;
      let val = '';
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n && q !== '`') {
          const esc = src[i + 1];
          val += esc === 'n' ? '\n' : esc === 'r' ? '\r' : esc === 't' ? '\t' : esc;
          i += 2;
          continue;
        }
        if (src[i] === q) {
          i++;
          break;
        }
        if (src[i] === '\n' && q !== '`') break;
        val += src[i++];
      }
      out.push({ start, end: i, value: val });
      continue;
    }
    i++;
  }
  return out;
}

