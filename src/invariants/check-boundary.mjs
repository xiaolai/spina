/**
 * INV_PLATFORM_BOUNDARY_AND_FAST_LOOP:
 *   1. macOS-only `packaging/macos-tcc/` (`lib<app>d.dylib`) on `daemon`.
 *   2. `spina.lock` prebuilt binary digest + `EISDIR`/symlink check + release ban on `SPINA_LOCAL_CORE=1`.
 *   3. HarmonyOS closed nominal `@Sendable` DTOs (multiline `any`/`unknown` + per-decl `@Sendable`).
 *   4. Unicode/CJK-safe `brand` guard (matches CJK terms like `"旧品牌"` directly).
 *   5. External `$LEGION13_ROOT/scripts/secret_patterns.json` (exact basename, honors entry `flags`).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_LEAK_PATTERNS_REF, contractsDirRel, lockFileRel, resolvePaths } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape, inventoryRepo, sha256File } from '../kernel/hash.mjs';
import { langForPath, maskStrings, stripComments } from '../kernel/lexer.mjs';
import { LEGACY_V1_RULE_META } from '../kernel/secret-v1-compat.mjs';
import { HARMONY_HEX_RE, HARMONY_OHOS_RE, isPlainObject, readJsonSafe } from '../kernel/utils.mjs';

const NON_MACOS_RE = /(?:^|\/)(?:ios|android|harmony|windows|linux|web|tui)\//i;
const HARMONY_ANY_RE = /(?::\s*(?:[^;\n=]*\b(?:any|unknown|ESObject)\b)|\bas\s+(?:any|unknown|ESObject)\b|<\s*(?:[^>\n]*\b(?:any|unknown|ESObject)\b)\s*>|\btype\s+\w+\s*=\s*(?:(?:(?!\n\s*(?:export|async|const|let|var|function|class|interface|type|enum|import|return)\b)[^;])*\b(?:any|unknown|ESObject)\b))/s;
const CJK_RE = /[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]/;

const ALLOWED_RHS_FILTERS = new Set(['none', 'env_assign', 'cli_flag', 'bearer']);
const META_FIELD_NAMES = new Set(['display_only', 'source_min_len', 'rhs_filter', 'doc_prose_exempt', 'anchor_trailing_token']);

function validateRuleMeta(rawMeta, label, errors) {
  if (!isPlainObject(rawMeta)) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): ${label} must be a JSON object`);
    return null;
  }
  const out = {};
  for (const k of ['display_only', 'doc_prose_exempt', 'anchor_trailing_token']) {
    if (Object.hasOwn(rawMeta, k) && rawMeta[k] !== undefined) {
      if (typeof rawMeta[k] !== 'boolean') {
        errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): ${label}.${k} must be a boolean`);
      } else {
        out[k] = rawMeta[k];
      }
    }
  }
  if (Object.hasOwn(rawMeta, 'source_min_len') && rawMeta.source_min_len !== undefined) {
    if (!Number.isInteger(rawMeta.source_min_len) || rawMeta.source_min_len < 1) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): ${label}.source_min_len must be a positive integer`);
    } else {
      out.source_min_len = rawMeta.source_min_len;
    }
  }
  if (Object.hasOwn(rawMeta, 'rhs_filter') && rawMeta.rhs_filter !== undefined) {
    if (typeof rawMeta.rhs_filter !== 'string' || !ALLOWED_RHS_FILTERS.has(rawMeta.rhs_filter)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): ${label}.rhs_filter invalid (${JSON.stringify(rawMeta.rhs_filter)})`);
    } else {
      out.rhs_filter = rawMeta.rhs_filter;
    }
  }
  return out;
}

const BENIGN_TOGGLE_OR_SENTINEL_RE = /^(?:0|1|true|false|yes|no|on|off|placeholder|changeme|change[-_]me|example|dummy|fixture|synthetic|unset|none|null|nil|todo|tbd|redacted|masked|\[REDACTED\]|<REDACTED>|\*{3,}|x{3,}|\.{3,})$/i;
const DESCRIPTIVE_PLACEHOLDER_RE = /^(?:replace[-_]with[-_][a-z0-9._-]{2,64}|your[-_][a-z0-9._-]{2,40}[-_]here|insert[-_][a-z0-9._-]{2,40}[-_]here)$/i;
const ANGLE_OR_MUSTACHE_PLACEHOLDER_RE = /^(?:<[A-Za-z][A-Za-z0-9_.-]{0,63}>|\{\{[A-Za-z_][A-Za-z0-9_.]*\}\})$/;
// Allows POSIX required-var guards (${VAR:?msg} / ${VAR?msg}); keeps ${VAR:-default} / ${VAR:=default} fail-closed.
const SHELL_VAR_OR_GUARD_RE = /^(?:\$(?:env:)?[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*(?::?\?[^}]*)?\}|%[A-Za-z_][A-Za-z0-9_]*%|\$\([A-Za-z_][A-Za-z0-9_]*\))$/;
const SPACE_TRUNCATED_REQUIRED_VAR_RE = /^["']\$\{[A-Za-z_][A-Za-z0-9_]*:?\?[^}"']*$/;
// Strictly anchored to single-key lookups (rejects fallbacks like `os.environ.get("K","secret")` or `process.env.K||"secret"`).
const SINGLE_KEY_CODE_LOOKUP_RE = /^(?:(?:os\.(?:environ|getenv)(?:\.get)?|process\.env\.get|ENV\.fetch|System\.getenv|env::var)\(["'][A-Za-z_][A-Za-z0-9_.-]*["']\)|(?:os\.environ|process\.env|ENV)\[["'][A-Za-z_][A-Za-z0-9_.-]*["']\]|process\.env\.[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\[["'][A-Za-z0-9_.-]+["']\])$/;
// Spaced/multiline fallback/concat operators immediately following a variable or single-key lookup.
const TRAILING_FALLBACK_STEP_RE = /^\s*(\|\||\?\?|\bor\b|\+|\?)\s*(\S+)/;
const SHELL_CONTROL_TOKEN_RE = /^(?:exit|return|die|throw|raise|echo|printf|true|false|:)(?:[;)]|$)/i;

function stripBenignTrailingDelimiters(raw) {
  let s = raw.replace(/[,;`]+$/, '');
  let openParens = (s.match(/\(/g) || []).length;
  let closeParens = (s.match(/\)/g) || []).length;
  while (closeParens > openParens && s.endsWith(')')) {
    s = s.slice(0, -1);
    closeParens--;
  }
  return s;
}

function matchBenignLookupOrVarToken(rawToken, restAfterToken = '') {
  let s = stripBenignTrailingDelimiters(rawToken);
  if (SPACE_TRUNCATED_REQUIRED_VAR_RE.test(s)) {
    const q = s[0];
    const closeIdx = restAfterToken.indexOf(`}${q}`);
    if (closeIdx === -1) return { ok: true, rest: '' };
    return { ok: true, rest: restAfterToken.slice(closeIdx + 2) };
  }
  let wasQuoted = false;
  if (s.length >= 2 && s[0] === s[s.length - 1] && (s[0] === '"' || s[0] === "'")) {
    wasQuoted = true;
    s = s.slice(1, -1);
  }
  if (SHELL_VAR_OR_GUARD_RE.test(s)) return { ok: true, rest: restAfterToken };
  if (!wasQuoted && SINGLE_KEY_CODE_LOOKUP_RE.test(s)) return { ok: true, rest: restAfterToken };
  return { ok: false, rest: restAfterToken };
}

function hasUnsafeTrailingFallback(rest) {
  let cur = rest;
  for (let depth = 0; depth < 8; depth++) {
    const m = cur.match(TRAILING_FALLBACK_STEP_RE);
    if (!m) return false;
    const op = m[1];
    const nextRaw = m[2];
    const nextRest = cur.slice(m[0].length);
    if (op === '?') return true;
    if (SHELL_CONTROL_TOKEN_RE.test(nextRaw)) return false;
    const chained = matchBenignLookupOrVarToken(nextRaw, nextRest);
    if (chained.ok) {
      cur = chained.rest;
      continue;
    }
    return true;
  }
  return true;
}

function isBenignSecretAssignmentRhs(rawRhs, restAfterMatch = '') {
  let s = stripBenignTrailingDelimiters(rawRhs);
  if (SPACE_TRUNCATED_REQUIRED_VAR_RE.test(s)) {
    const q = s[0];
    const closeIdx = restAfterMatch.indexOf(`}${q}`);
    if (closeIdx === -1) return true;
    return !hasUnsafeTrailingFallback(restAfterMatch.slice(closeIdx + 2));
  }
  let wasQuoted = false;
  if (s.length >= 2 && s[0] === s[s.length - 1] && (s[0] === '"' || s[0] === "'")) {
    wasQuoted = true;
    s = s.slice(1, -1);
  }
  if (s === '') return true;
  if (BENIGN_TOGGLE_OR_SENTINEL_RE.test(s)) return true;
  if (DESCRIPTIVE_PLACEHOLDER_RE.test(s)) return true;
  if (ANGLE_OR_MUSTACHE_PLACEHOLDER_RE.test(s)) return true;
  if (SHELL_VAR_OR_GUARD_RE.test(s)) return !hasUnsafeTrailingFallback(restAfterMatch);
  if (!wasQuoted && SINGLE_KEY_CODE_LOOKUP_RE.test(s)) return !hasUnsafeTrailingFallback(restAfterMatch);
  return false;
}

function extractAssignmentRhs(rhsFilter, match) {
  if (rhsFilter === 'cli_flag') {
    if (typeof match[1] === 'string' && match[0].startsWith(match[1])) {
      return match[0].slice(match[1].length);
    }
    const m = match[0].match(/^--?[A-Za-z0-9_-]+(?:=|\s+)(.+)$/);
    return m ? m[1] : null;
  }
  const eq = match[0].indexOf('=');
  return eq === -1 ? null : match[0].slice(eq + 1);
}

const MARKDOWN_EXT_RE = /\.(?:md|markdown)$/i;
const PROSE_LOWER_WORD_RE = /^[a-z]{1,20}[.,;:!?)]*$/;

function isSourceSecretMatch(entry, match, text, rel = '') {
  const meta = entry.meta ?? {};
  const rhsFilter = meta.rhs_filter ?? 'none';
  if (rhsFilter === 'bearer') {
    const tok = match[0].replace(/^\S+\s+/, '');
    return !DESCRIPTIVE_PLACEHOLDER_RE.test(tok) && !ANGLE_OR_MUSTACHE_PLACEHOLDER_RE.test(tok);
  }
  if (rhsFilter === 'cli_flag') {
    const matched = match[0];
    // Reject markdown inline-code hyphenated prose compounds where a backtick precedes a single dash.
    if (meta.doc_prose_exempt && MARKDOWN_EXT_RE.test(rel) && matched.startsWith('-') && !matched.startsWith('--') && match.index > 0 && text[match.index - 1] === '`') {
      return false;
    }
    const rhs = extractAssignmentRhs(rhsFilter, match);
    if (rhs !== null) {
      if (meta.doc_prose_exempt && MARKDOWN_EXT_RE.test(rel) && /^--?[A-Za-z0-9_-]+\s+/.test(matched) && PROSE_LOWER_WORD_RE.test(rhs.trim())) {
        return false;
      }
      const afterIdx = match.index + matched.length;
      const restAfterMatch = meta.anchor_trailing_token === false ? '' : text.slice(afterIdx, afterIdx + 4096);
      if (isBenignSecretAssignmentRhs(rhs, restAfterMatch)) return false;
    }
    return true;
  }
  if (rhsFilter === 'env_assign') {
    const rhs = extractAssignmentRhs(rhsFilter, match);
    if (rhs !== null) {
      const afterIdx = match.index + match[0].length;
      const restAfterMatch = text.slice(afterIdx, afterIdx + 4096);
      if (isBenignSecretAssignmentRhs(rhs, restAfterMatch)) return false;
    }
  }
  return true;
}

function collectJsonStrings(val, out = []) {
  if (typeof val === 'string') out.push(val);
  else if (Array.isArray(val)) for (const x of val) collectJsonStrings(x, out);
  else if (val && typeof val === 'object') for (const [k, v] of Object.entries(val)) { out.push(k); collectJsonStrings(v, out); }
  return out;
}

const BINARY_HEADER_BYTES = 8192;
const MAX_FULL_TEXT_SCAN_BYTES = 32 * 1024 * 1024;
const TEXT_CHUNK_BYTES = 4 * 1024 * 1024;
const TEXT_CHUNK_OVERLAP_BYTES = 64 * 1024;

function detectUtfEncoding(buf) {
  if (buf.length >= 4 && ((buf[0] === 0xff && buf[1] === 0xfe && buf[2] === 0x00 && buf[3] === 0x00)
    || (buf[0] === 0x00 && buf[1] === 0x00 && buf[2] === 0xfe && buf[3] === 0xff))) {
    return null; // UTF-32 stays out of UTF-16 text path
  }
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return 'utf16le';
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) return 'utf16be';
  return 'utf8';
}

function decodeTextBuffer(buf, enc) {
  if (enc === 'utf16le') return buf.subarray(2).toString('utf16le');
  if (enc === 'utf16be') {
    const body = Buffer.from(buf.subarray(2));
    if (body.length % 2 === 1) return body.subarray(0, body.length - 1).swap16().toString('utf16le');
    return body.swap16().toString('utf16le');
  }
  return buf.toString('utf8');
}

function isBinaryContent(buf) {
  const enc = detectUtfEncoding(buf);
  if (enc === 'utf16le' || enc === 'utf16be') return false;
  const sample = buf.subarray(0, BINARY_HEADER_BYTES);
  let nulCount = 0;
  for (let i = 0; i < sample.length; i++) if (sample[i] === 0) nulCount++;
  if (buf.length >= 4 && nulCount >= 2) {
    const m = buf.readUInt32BE(0);
    const isPe = buf.length >= 64 && buf[0] === 0x4d && buf[1] === 0x5a
      && (() => { const off = buf.readUInt32LE(60); return off + 4 <= buf.length && buf.readUInt32BE(off) === 0x50450000; })();
    const isRiff = buf.length >= 12 && m === 0x52494646 && /^(?:WAVE|WEBP|AVI )$/.test(buf.subarray(8, 12).toString('ascii'));
    const isPdf = buf.length >= 5 && m === 0x25504446 && buf[4] === 0x2d;
    if (isPe || isRiff || isPdf || m === 0x7f454c46 || m === 0x0061736d || m === 0xfeedface || m === 0xfeedfacf
      || m === 0xcefaedfe || m === 0xcffaedfe || m === 0xcafebabe || m === 0x89504e47
      || m === 0x504b0304 || m === 0x47494638
      || (buf[0] === 0x1f && buf[1] === 0x8b)
      || (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff)) return true;
  }
  if (sample.length === 0) return false;
  return nulCount >= 2 && (nulCount / sample.length) >= 0.02;
}

function scanTextForSecrets(text, compiled, rel = '') {
  for (const entry of compiled) {
    entry.rx.lastIndex = 0;
    let m;
    while ((m = entry.rx.exec(text)) !== null) {
      if (isSourceSecretMatch(entry, m, text, rel)) return entry.name;
      if (m[0].length === 0) entry.rx.lastIndex++;
    }
  }
  return null;
}

function readHeaderBytes(abs) {
  const fd = fs.openSync(abs, 'r');
  try {
    const st = fs.fstatSync(fd);
    const len = Math.min(st.size, BINARY_HEADER_BYTES);
    const head = Buffer.allocUnsafe(len);
    const bytesRead = len > 0 ? fs.readSync(fd, head, 0, len, 0) : 0;
    return { size: st.size, head: head.subarray(0, bytesRead) };
  } finally {
    fs.closeSync(fd);
  }
}

function scanLargeTextFile(abs, enc, compiled, rel = '') {
  const fd = fs.openSync(abs, 'r');
  try {
    const st = fs.fstatSync(fd);
    let offset = enc === 'utf8' ? 0 : 2;
    const chunkBuf = Buffer.allocUnsafe(TEXT_CHUNK_BYTES);
    const isUtf16 = enc === 'utf16le' || enc === 'utf16be';
    const stepBase = TEXT_CHUNK_BYTES - TEXT_CHUNK_OVERLAP_BYTES;
    while (offset < st.size) {
      const toRead = Math.min(TEXT_CHUNK_BYTES, st.size - offset);
      const n = fs.readSync(fd, chunkBuf, 0, toRead, offset);
      if (n <= 0) break;
      const slice = isUtf16 ? chunkBuf.subarray(0, n - (n % 2)) : chunkBuf.subarray(0, n);
      const text = enc === 'utf16be'
        ? Buffer.from(slice).swap16().toString('utf16le')
        : slice.toString(enc === 'utf16le' ? 'utf16le' : 'utf8');
      const hit = scanTextForSecrets(text, compiled, rel);
      if (hit !== null) return hit;
      if (offset + n >= st.size) break;
      offset += stepBase;
    }
    return null;
  } finally {
    fs.closeSync(fd);
  }
}

function safeReadText(abs, errors, label, ctx = null) {
  try {
    return ctx ? ctx.readText(abs) : fs.readFileSync(abs, 'utf8');
  } catch (err) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: failed reading ${label}: ${err.message}`);
    return null;
  }
}

function checkMacosTccBoundary(repoRoot, config, allFiles, errors, p) {
  const tccDir = path.join(repoRoot, 'packaging', 'macos-tcc');
  const tccExists = fs.existsSync(tccDir);
  if (config.archetype === 'inproc' && tccExists) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: packaging/macos-tcc/ is forbidden on archetype = "inproc"');
  }
  if (config.archetype === 'daemon' && tccExists && !config.platforms.includes('macos')) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: packaging/macos-tcc/ requires "macos" in platforms');
  }
  if (config.archetype === 'daemon' && config.core.macos_unified_tcc && !tccExists) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: macos_unified_tcc = true expects packaging/macos-tcc/ directory');
  }
  const nonMacRoots = [p.android, p.harmony, p.windows, p.linux, p.web, p.tui].map((d) => `${d}/`);
  const dylibRe = new RegExp(`packaging/macos-tcc|lib${config.app_name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}d\\.dylib`, 'i');
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!NON_MACOS_RE.test(rel) && !nonMacRoots.some((r) => rel.startsWith(r))) continue;
    const text = safeReadText(abs, errors, rel);
    if (text === null) continue;
    if (dylibRe.test(text)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: non-macOS target "${rel}" references macOS-only packaging/macos-tcc / lib${config.app_name}d.dylib`);
    }
    if (/(?:^|\/)ios\//i.test(rel) && /\bdlopen\s*\(/.test(stripComments(text, { lang: langForPath(rel) })) && /daemon|tcc|d\.dylib/i.test(text)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: iOS target "${rel}" must not dlopen daemon dylib`);
    }
  }
}

function checkPrebuiltAndFastLoop(repoRoot, config, mode, errors) {
  const localCore = String(process.env.SPINA_LOCAL_CORE ?? '').trim().toLowerCase();
  if ((mode === 'release' || mode === 'pr') && (localCore === '1' || localCore === 'true' || localCore === 'yes')) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: SPINA_LOCAL_CORE=1 is strictly forbidden in --mode ${mode}`);
  }
  const lockRel = lockFileRel(config);
  const lockLoaded = readJsonSafe(path.join(repoRoot, lockRel), lockRel, { allowMissing: true });
  if (!lockLoaded.ok) { errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: ${lockLoaded.error}`); return; }
  if (lockLoaded.missing) return;
  const prebuilt = lockLoaded.value.prebuilt_artifacts ?? {};
  const rootResolved = path.resolve(repoRoot);
  for (const [rel, expectedSha] of Object.entries(prebuilt)) {
    let abs;
    try {
      abs = assertNoSymlinkEscape(rootResolved, path.join(rootResolved, rel));
    } catch (err) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: ${err.message}`);
      continue;
    }
    let st;
    try {
      st = fs.lstatSync(abs);
    } catch (err) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: pinned prebuilt artifact missing: ${rel}`);
      continue;
    }
    if (!st.isFile()) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: pinned prebuilt artifact must be a regular file (not dir): ${rel}`);
      continue;
    }
    const realAbs = fs.realpathSync(abs);
    if (!realAbs.startsWith(fs.realpathSync(rootResolved) + path.sep)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: prebuilt artifact resolves outside repo root: ${rel}`);
      continue;
    }
    const actualSha = sha256File(realAbs);
    if (actualSha !== expectedSha) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: prebuilt artifact digest mismatch for ${rel}: expected ${expectedSha}, got ${actualSha}`);
    }
  }
}

function checkHarmonyDtos(repoRoot, allFiles, errors, p, ctx = null) {
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if ((!rel.startsWith(`${p.harmony}/`) && !rel.startsWith('harmony/')) || !/\.(?:ets|ts)$/.test(rel)) continue;
    const isDto = rel.includes('/dto/') || rel.includes('/models/') || /DTO\.(?:ets|ts)$/.test(rel);
    let fileErrs;
    let cachedMeta = null;
    if (ctx?.useCache) {
      try { cachedMeta = ctx.getCachedStatMeta(abs); } catch {}
      if (cachedMeta && typeof cachedMeta.sha256 === 'string') {
        const hit = ctx.getHarmonyScanResult(`${isDto ? 'd' : 's'}:${cachedMeta.sha256}`);
        if (hit !== undefined) fileErrs = hit;
      }
    }
    if (fileErrs === undefined) {
      const raw = safeReadText(abs, errors, rel, ctx);
      if (raw === null) continue;
      let fileSha = null;
      if (ctx?.useCache) {
        fileSha = ctx.sha256BufferCached(abs, ctx.readBuffer(abs));
        const hit = ctx.getHarmonyScanResult(`${isDto ? 'd' : 's'}:${fileSha}`);
        if (hit !== undefined) fileErrs = hit;
      }
      if (fileErrs === undefined) {
        fileErrs = [];
        const lang = langForPath(rel);
        const stripped = stripComments(raw, { lang });
        const typeNorm = maskStrings(stripped, { lang }).replace(/([|&,]|\bas|:\s*)\s*\r?\n\s*/g, '$1 ').replace(/\r?\n\s*([|&])/g, ' $1');
        if (HARMONY_ANY_RE.test(typeNorm)) {
          fileErrs.push('uses forbidden any/unknown/ESObject type');
        }
        if (HARMONY_HEX_RE.test(stripped)) {
          fileErrs.push('contains forbidden raw hex literal');
        }
        if (HARMONY_OHOS_RE.test(stripped)) {
          fileErrs.push('contains legacy ohos_id_* reference');
        }
        if (isDto) {
          const declRe = /((?:@[A-Za-z0-9_]+(?:\([^)]*\))?\s+)*)(?:export\s+)?(?:class|interface)\s+([A-Za-z0-9_]+)/g;
          let dm;
          while ((dm = declRe.exec(stripped)) !== null) {
            const decNames = dm[1].replace(/\([^)]*\)/g, ' ');
            if (!/@Sendable\b/.test(decNames)) {
              fileErrs.push(`DTO "${dm[2]}" must declare @Sendable closed nominal type`);
            }
          }
        }
        if (ctx?.useCache && fileSha) {
          ctx.setHarmonyScanResult(`${isDto ? 'd' : 's'}:${fileSha}`, fileErrs);
          try {
            const st = ctx.lstatCached(abs);
            if (!cachedMeta || cachedMeta.sha256 !== fileSha) {
              ctx.setCachedStatMeta(abs, st, { sha256: fileSha });
            }
          } catch {}
        }
      }
    }
    for (const msg of fileErrs) {
      if (msg.startsWith('DTO "')) {
        errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: HarmonyOS ${msg.replace(' must declare', ` in "${rel}" must declare`)}`);
      } else {
        errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: HarmonyOS ArkTS "${rel}" ${msg}`);
      }
    }
  }
}

function checkBrandGuard(repoRoot, config, allFiles, errors, ctx = null) {
  const brandRel = `${contractsDirRel(config)}/brand.json`;
  const brandLoaded = readJsonSafe(path.join(repoRoot, brandRel), brandRel, { allowMissing: true });
  if (!brandLoaded.ok) { errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (brand): ${brandLoaded.error}`); return; }
  if (brandLoaded.missing) return;
  const brand = brandLoaded.value;
  const forbidden = Array.isArray(brand.forbidden_terms) ? brand.forbidden_terms.filter((t) => typeof t === 'string' && t.length > 0) : [];
  if (forbidden.length === 0) return;

  let masks = [];
  try {
    masks = (Array.isArray(brand.allow_masks) ? brand.allow_masks : []).map((p) => new RegExp(p, 'gi'));
  } catch (err) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (brand): invalid allow_masks regex in ${brandRel}: ${err.message}`);
    return;
  }
  const allowPaths = Array.isArray(brand.allow_paths) ? brand.allow_paths : [];
  const brandSha = ctx?.useCache
    ? crypto.createHash('sha256').update(JSON.stringify({
      forbidden,
      allow_masks: Array.isArray(brand.allow_masks) ? brand.allow_masks : [],
    })).digest('hex')
    : null;
  const compiledForbidden = forbidden.map((term) => {
    const esc = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const rx = CJK_RE.test(term)
      ? new RegExp(esc, 'iu')
      : new RegExp(`(?<![A-Za-z0-9_])${esc}(?![A-Za-z0-9_])`, 'i');
    return { term, rx };
  });
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (rel === brandRel || rel.endsWith('.lock') || rel.endsWith('.png')) continue;
    if (allowPaths.some((p) => rel === p || (p.endsWith('/') && rel.startsWith(p)))) continue;
    const relKind = rel.endsWith('.json') ? 'j' : (/\.(?:ts|tsx|js|mjs|ets|swift|rs)$/.test(rel) ? 'u' : 't');
    let leakedTerms;
    let cachedMeta = null;
    if (ctx?.useCache && brandSha) {
      try { cachedMeta = ctx.getCachedStatMeta(abs); } catch {}
      if (cachedMeta && typeof cachedMeta.sha256 === 'string') {
        const hit = ctx.getBrandScanResult(brandSha, `${relKind}:${cachedMeta.sha256}`);
        if (hit !== undefined) leakedTerms = hit;
      }
    }
    if (leakedTerms === undefined) {
      const masked = safeReadText(abs, errors, rel, ctx);
      if (masked === null) continue;
      let fileSha = null;
      if (ctx?.useCache && brandSha) {
        const buf = ctx.readBuffer(abs);
        fileSha = ctx.sha256BufferCached(abs, buf);
        const hit = ctx.getBrandScanResult(brandSha, `${relKind}:${fileSha}`);
        if (hit !== undefined) leakedTerms = hit;
      }
      if (leakedTerms === undefined) {
        let extraTexts = [];
        if (relKind === 'j') {
          try { extraTexts = collectJsonStrings(JSON.parse(masked)); } catch {}
        } else if (relKind === 'u') {
          const dec = masked.replace(/\\u\{([0-9a-fA-F]+)\}|\\u([0-9a-fA-F]{4})/g, (_, brace, four) => {
            const cp = Number.parseInt(brace ?? four, 16);
            return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
          });
          if (dec !== masked) extraTexts.push(dec);
        }
        const candidates = [masked, ...extraTexts].map((txt) => {
          let m = txt;
          for (const rx of masks) m = m.replace(rx, ' ');
          return m;
        });
        leakedTerms = [];
        for (const { term, rx } of compiledForbidden) {
          if (candidates.some((c) => rx.test(c))) leakedTerms.push(term);
        }
        if (ctx?.useCache && brandSha && fileSha) {
          ctx.setBrandScanResult(brandSha, `${relKind}:${fileSha}`, leakedTerms);
          try {
            const st = ctx.lstatCached(abs);
            if (!cachedMeta || cachedMeta.sha256 !== fileSha) {
              ctx.setCachedStatMeta(abs, st, { sha256: fileSha });
            }
          } catch {}
        }
      }
    }
    for (const term of leakedTerms) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (brand): unallowlisted term "${term}" leaked in ${rel}`);
    }
  }
}

function checkExternalSecretPatterns(repoRoot, config, allFiles, errors, warnings, unprovisionedChecks, mode = 'dev', ctx = null) {
  const ref = config.guards.leak_patterns_ref;
  if (ref !== DEFAULT_LEAK_PATTERNS_REF) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: guards.leak_patterns_ref must equal ${JSON.stringify(DEFAULT_LEAK_PATTERNS_REF)} (got ${JSON.stringify(ref)})`);
    return;
  }
  for (const abs of allFiles) {
    if (/secret[-_]patterns\.json$/i.test(path.basename(abs))) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: forked local secret catalog forbidden (${rel}); reference external $LEGION13_ROOT/scripts/secret_patterns.json`);
    }
  }
  const legionRoot = path.resolve(process.env.LEGION13_ROOT || path.join(process.env.HOME || '', 'Legion-13'));
  const resolved = path.resolve(legionRoot, 'scripts', 'secret_patterns.json');
  const rootReal = fs.existsSync(repoRoot) ? fs.realpathSync(repoRoot) : path.resolve(repoRoot);
  if (resolved === rootReal || resolved.startsWith(rootReal + path.sep)) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): leak_patterns_ref must live outside repository root: ${resolved}`);
    return;
  }
  if (!fs.existsSync(resolved)) {
    if (mode === 'release' || mode === 'pr') {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): external leak_patterns_ref missing in ${mode} mode: ${resolved}`);
    } else {
      warnings.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): UNPROVISIONED — external leak_patterns_ref missing: ${resolved}`);
      unprovisionedChecks.push({ axis: 'guard_dependency', row: 'secret_patterns_json', col: 'secret-scan', missing_toolchain: resolved });
    }
    return;
  }
  let resolvedReal;
  try { resolvedReal = fs.realpathSync(resolved); } catch (err) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): cannot canonicalize ${resolved}: ${err.message}`);
    return;
  }
  if (resolvedReal === rootReal || resolvedReal.startsWith(rootReal + path.sep)) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): leak_patterns_ref resolves inside repository root: ${resolvedReal}`);
    return;
  }
  const catLoaded = readJsonSafe(resolved, 'secret_patterns.json', { requireObject: false });
  if (!catLoaded.ok) { errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): ${catLoaded.error}`); return; }
  const catalog = catLoaded.value;
  const rawPatterns = Array.isArray(catalog) ? catalog : (catalog && typeof catalog === 'object' && Array.isArray(catalog.patterns)) ? catalog.patterns : null;
  if (!rawPatterns || rawPatterns.length === 0) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): unrecognized or empty secret_patterns.json catalog');
    return;
  }
  const catalogVersion = (catalog && !Array.isArray(catalog) && Number.isInteger(catalog.version)) ? catalog.version : 1;
  const allowV1Compat = catalogVersion < 2 && !(catalog && !Array.isArray(catalog) && catalog.strict_metadata === true);
  const catalogMetaMap = (catalog && !Array.isArray(catalog) && isPlainObject(catalog.metadata)) ? catalog.metadata : {};
  const companionMetaPath = path.resolve(legionRoot, 'scripts', 'secret_patterns.meta.json');
  let companionMetaMap = {};
  let companionRawBuf = Buffer.alloc(0);
  if (fs.existsSync(companionMetaPath)) {
    let compReal;
    try {
      compReal = fs.realpathSync(companionMetaPath);
      if (compReal === rootReal || compReal.startsWith(rootReal + path.sep)) {
        errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): secret_patterns.meta.json resolves inside repository root: ${compReal}`);
        return;
      }
      companionRawBuf = fs.readFileSync(compReal);
      const compLoaded = readJsonSafe(compReal, 'secret_patterns.meta.json', { requireObject: true });
      if (!compLoaded.ok) {
        errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): ${compLoaded.error}`);
        return;
      }
      companionMetaMap = isPlainObject(compLoaded.value.rules) ? compLoaded.value.rules : {};
    } catch (err) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): cannot read secret_patterns.meta.json: ${err.message}`);
      return;
    }
  }
  const catalogSha = ctx
    ? crypto.createHash('sha256')
        .update(fs.readFileSync(resolvedReal))
        .update('\0')
        .update(companionRawBuf)
        .update('\0')
        .update(JSON.stringify(LEGACY_V1_RULE_META))
        .digest('hex')
    : null;
  const compiled = [];
  let skippedDisplayOnly = 0;
  let v1CompatRulesUsed = 0;
  const preCompileErrors = errors.length;
  for (const p of rawPatterns) {
    let pat = typeof p === 'string' ? p : p?.pattern || p?.regex;
    const name = typeof p === 'string' ? 'secret' : p?.name || p?.id || 'secret';
    if (typeof pat !== 'string' || pat.length === 0) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): invalid entry "${name}" in secret_patterns.json`);
      continue;
    }
    const flagSet = new Set();
    let badFlag = null;
    if (typeof p === 'object' && Object.hasOwn(p, 'flags') && p.flags !== undefined) {
      if (typeof p.flags !== 'string') {
        errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): invalid non-string flags in pattern "${name}"`);
        continue;
      }
      for (const ch of p.flags) {
        if ('imsu'.includes(ch)) flagSet.add(ch);
        else { badFlag = ch; break; }
      }
    }
    while (!badFlag && pat.startsWith('(?')) {
      const m = pat.match(/^\(\?([imsu]+)\)/);
      if (!m) break;
      for (const ch of m[1]) flagSet.add(ch);
      pat = pat.slice(m[0].length);
    }
    if (badFlag) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): unsupported flag "${badFlag}" in pattern "${name}"`);
      continue;
    }
    const inlineRaw = {};
    let hasInlineMeta = false;
    if (p && typeof p === 'object') {
      for (const mk of META_FIELD_NAMES) {
        if (Object.hasOwn(p, mk)) { inlineRaw[mk] = p[mk]; hasInlineMeta = true; }
      }
    }
    const hasCatMeta = Object.hasOwn(catalogMetaMap, name);
    const hasCompMeta = Object.hasOwn(companionMetaMap, name);
    const compMeta = hasCompMeta ? (validateRuleMeta(companionMetaMap[name], `secret_patterns.meta.json.${name}`, errors) ?? {}) : {};
    const catMeta = hasCatMeta ? (validateRuleMeta(catalogMetaMap[name], `secret_patterns.json.metadata.${name}`, errors) ?? {}) : {};
    const inlineMeta = hasInlineMeta ? (validateRuleMeta(inlineRaw, `secret_patterns.json[${name}]`, errors) ?? {}) : {};
    const usingV1Compat = allowV1Compat && !hasInlineMeta && !hasCatMeta && !hasCompMeta && Object.hasOwn(LEGACY_V1_RULE_META, name);
    const baseMeta = usingV1Compat ? LEGACY_V1_RULE_META[name] : {};
    if (usingV1Compat) v1CompatRulesUsed++;
    const meta = { ...baseMeta, ...compMeta, ...catMeta, ...inlineMeta };

    if (meta.display_only === true) {
      skippedDisplayOnly++;
      continue;
    }
    const minLen = meta.source_min_len;
    if (minLen !== undefined) {
      let rewrote = 0;
      pat = pat.replace(/\{(\d+),\}(?=$|\||\)|\$|\\b)/g, (_, n) => {
        rewrote++;
        return `{${Math.max(Number(n), minLen)},}`;
      });
      if (rewrote === 0 && /\{\d+,\}/.test(pat)) {
        warnings.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): min-length rewrite skipped for rule "${name}" (no branch-end {N,} quantifier found)`);
      }
    }
    try {
      flagSet.add('g');
      compiled.push({ name, meta, rx: new RegExp(pat, [...flagSet].join('')) });
    } catch (err) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): failed to compile pattern "${name}": ${err.message}`);
    }
  }
  if (v1CompatRulesUsed > 0) {
    warnings.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): deprecated v1 compat metadata active for ${v1CompatRulesUsed} rule(s); migrate secret_patterns.json to version 2 with inline rule metadata or secret_patterns.meta.json`);
  }
  if (compiled.length === 0 && skippedDisplayOnly === 0) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): zero compiled patterns in secret_patterns.json');
    return;
  }
  // Content-addressed scan cache: identical vendored copies (e.g. repeated mermaid.min.js)
  // are still verified byte-for-byte via SHA-256 without blind-skipping *.min.js.
  // Large binaries are skipped via bounded header probe without allocating the entire file.
  const canUsePersistentCache = Boolean(ctx?.useCache && catalogSha && errors.length === preCompileErrors);
  const scanCache = new Map();
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    const isMd = MARKDOWN_EXT_RE.test(rel);
    let matchedRule;
    let usedCachedStat = false;
    if (canUsePersistentCache) {
      let cachedMeta = null;
      try { cachedMeta = ctx.getCachedStatMeta(abs); } catch (err) { errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: failed reading ${rel}: ${err.message}`); continue; }
      if (cachedMeta) {
        if (cachedMeta.binary === true) continue;
        if (typeof cachedMeta.sha256 === 'string') {
          const isLarge = cachedMeta.size > MAX_FULL_TEXT_SCAN_BYTES;
          const modeKey = `${isLarge ? 'lg:' : ''}${isMd ? 'md' : 'src'}:${cachedMeta.sha256}`;
          const hit = ctx.getSecretScanResult(catalogSha, modeKey);
          if (hit !== undefined) {
            if (isLarge) {
              warnings.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): large file (${cachedMeta.size} bytes) scanned in ${TEXT_CHUNK_BYTES}-byte streaming chunks: ${rel}`);
            }
            matchedRule = hit;
            usedCachedStat = true;
          }
        }
      }
    }
    if (!usedCachedStat) {
      let size, head, st = null;
      try {
        if (ctx) st = ctx.lstatCached(abs);
        if (ctx && ctx.fileBuffers.has(path.resolve(abs))) {
          const buf = ctx.readBuffer(abs);
          size = buf.length;
          head = buf.subarray(0, BINARY_HEADER_BYTES);
        } else {
          ({ size, head } = readHeaderBytes(abs));
        }
      } catch (err) { errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: failed reading ${rel}: ${err.message}`); continue; }
      if (isBinaryContent(head)) {
        if (canUsePersistentCache && st) ctx.setCachedStatMeta(abs, st, { binary: true, enc: null, sha256: null });
        continue;
      }
      const enc = detectUtfEncoding(head) ?? 'utf8';
      if (size > MAX_FULL_TEXT_SCAN_BYTES) {
        warnings.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): large file (${size} bytes) scanned in ${TEXT_CHUNK_BYTES}-byte streaming chunks: ${rel}`);
        let largeSha = null;
        if (canUsePersistentCache) {
          try {
            const h = crypto.createHash('sha256');
            const fd = fs.openSync(abs, 'r');
            try {
              const b = Buffer.allocUnsafe(1024 * 1024);
              let pos = 0;
              while (pos < size) {
                const n = fs.readSync(fd, b, 0, Math.min(b.length, size - pos), pos);
                if (n <= 0) break;
                h.update(b.subarray(0, n));
                pos += n;
              }
            } finally {
              fs.closeSync(fd);
            }
            largeSha = h.digest('hex');
          } catch {}
        }
        const lgKey = largeSha ? `lg:${isMd ? 'md' : 'src'}:${largeSha}` : null;
        const pHit = (canUsePersistentCache && lgKey) ? ctx.getSecretScanResult(catalogSha, lgKey) : undefined;
        if (pHit !== undefined) {
          matchedRule = pHit;
        } else {
          try { matchedRule = scanLargeTextFile(abs, enc, compiled, rel); } catch (err) { errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: failed scanning ${rel}: ${err.message}`); continue; }
          if (canUsePersistentCache && lgKey) ctx.setSecretScanResult(catalogSha, lgKey, matchedRule);
        }
        if (canUsePersistentCache && st && largeSha) ctx.setCachedStatMeta(abs, st, { binary: false, enc, sha256: largeSha });
      } else {
        let buf;
        try { buf = size <= head.length ? head : (ctx ? ctx.readBuffer(abs) : fs.readFileSync(abs)); } catch (err) { errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: failed reading ${rel}: ${err.message}`); continue; }
        const fileSha = ctx ? ctx.sha256BufferCached(abs, buf) : crypto.createHash('sha256').update(buf).digest('hex');
        const cacheKey = `${isMd ? 'md' : 'src'}:${fileSha}`;
        if (scanCache.has(cacheKey)) {
          matchedRule = scanCache.get(cacheKey);
        } else {
          const pHit = canUsePersistentCache ? ctx.getSecretScanResult(catalogSha, cacheKey) : undefined;
          if (pHit !== undefined) {
            matchedRule = pHit;
          } else {
            const text = (enc === 'utf8' && ctx && ctx.fileTexts.has(path.resolve(abs)))
              ? ctx.fileTexts.get(path.resolve(abs))
              : decodeTextBuffer(buf, enc);
            matchedRule = scanTextForSecrets(text, compiled, rel);
            if (canUsePersistentCache) ctx.setSecretScanResult(catalogSha, cacheKey, matchedRule);
          }
          scanCache.set(cacheKey, matchedRule);
        }
        if (canUsePersistentCache && st) ctx.setCachedStatMeta(abs, st, { binary: false, enc, sha256: fileSha });
      }
    }
    if (matchedRule !== null) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): pattern "${matchedRule}" matched in ${rel}`);
    }
  }
}

export function checkPlatformBoundary(repoRoot, config, { mode = 'dev', inventory = null, ctx = null } = {}) {
  const errors = [];
  const warnings = [];
  const unprovisionedChecks = [];
  const inv = inventory ?? (ctx ? ctx.getInventory() : inventoryRepo(repoRoot));
  const p = resolvePaths(config);
  errors.push(...inv.readErrors);
  checkMacosTccBoundary(repoRoot, config, inv.files, errors, p);
  checkPrebuiltAndFastLoop(repoRoot, config, mode, errors);
  checkHarmonyDtos(repoRoot, inv.files, errors, p, ctx);
  checkBrandGuard(repoRoot, config, inv.files, errors, ctx);
  checkExternalSecretPatterns(repoRoot, config, inv.files, errors, warnings, unprovisionedChecks, mode, ctx);

  return {
    invariant: 'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
    ok: errors.length === 0,
    errors,
    warnings,
    unprovisioned_checks: unprovisionedChecks,
  };
}
