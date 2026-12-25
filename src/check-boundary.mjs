/**
 * INV_PLATFORM_BOUNDARY_AND_FAST_LOOP:
 *   1. macOS-only `packaging/macos-tcc/` (`lib<app>d.dylib`) on `daemon`.
 *   2. `spina.lock` prebuilt binary digest + `EISDIR`/symlink check + release ban on `SPINA_LOCAL_CORE=1`.
 *   3. HarmonyOS closed nominal `@Sendable` DTOs (multiline `any`/`unknown` + per-decl `@Sendable`).
 *   4. Unicode/CJK-safe `brand` guard (matches CJK terms like `"旧品牌"` directly).
 *   5. External `$LEGION13_ROOT/scripts/secret_patterns.json` (exact basename, honors entry `flags`).
 */

import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_LEAK_PATTERNS_REF } from './constants.mjs';
import { assertNoSymlinkEscape, inventoryRepo, sha256File } from './hash.mjs';
import { langForPath, stripComments } from './lexer.mjs';
import { HARMONY_HEX_RE, HARMONY_OHOS_RE, readJsonSafe } from './utils.mjs';

const NON_MACOS_RE = /(?:^|\/)(?:ios|android|harmony|windows|linux|web)\//i;
const HARMONY_ANY_RE = /(?::\s*(?:[^;\n=]*\b(?:any|unknown|ESObject)\b)|\bas\s+(?:any|unknown|ESObject)\b|<\s*(?:[^>\n]*\b(?:any|unknown|ESObject)\b)\s*>|\btype\s+\w+\s*=\s*(?:(?:(?!\n\s*(?:export|async|const|let|var|function|class|interface|type|enum|import|return)\b)[^;])*\b(?:any|unknown|ESObject)\b))/s;
const CJK_RE = /[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]/;

function maskStrings(s) {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const q = s[i];
    if (q === '"' || q === "'") {
      i++; while (i < s.length) { if (s[i] === '\\') i += 2; else if (s[i] === q) break; else i++; }
      out += '""';
    } else if (q === '`') {
      i++;
      while (i < s.length) {
        if (s[i] === '\\') { i += 2; continue; }
        if (s[i] === '`') break;
        if (s[i] === '$' && s[i + 1] === '{') {
          i += 2; let d = 1; const start = i;
          while (i < s.length && d > 0) {
            const c = s[i];
            if (c === '"' || c === "'") { i++; while (i < s.length) { if (s[i] === '\\') i += 2; else if (s[i++] === c) break; } continue; }
            if (c === '`') { i++; while (i < s.length) { if (s[i] === '\\') i += 2; else if (s[i++] === '`') break; } continue; }
            if (c === '/' && s[i + 1] === '/') { while (i < s.length && s[i] !== '\n') i++; continue; }
            if (c === '/' && s[i + 1] === '*') { i += 2; while (i < s.length && !(s[i] === '*' && s[i + 1] === '/')) i++; i += 2; continue; }
            if (c === '{') d++; else if (c === '}') d--; i++;
          }
          out += ' ' + maskStrings(s.slice(start, Math.max(start, i - 1))) + ' ';
          continue;
        }
        i++;
      }
      out += ' ';
    } else out += q;
  }
  return out;
}

function collectJsonStrings(val, out = []) {
  if (typeof val === 'string') out.push(val);
  else if (Array.isArray(val)) for (const x of val) collectJsonStrings(x, out);
  else if (val && typeof val === 'object') for (const [k, v] of Object.entries(val)) { out.push(k); collectJsonStrings(v, out); }
  return out;
}

function isBinaryContent(buf) {
  const sample = buf.subarray(0, 8192);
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

function safeReadText(abs, errors, label) {
  try {
    return fs.readFileSync(abs, 'utf8');
  } catch (err) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: failed reading ${label}: ${err.message}`);
    return null;
  }
}

function checkMacosTccBoundary(repoRoot, config, allFiles, errors) {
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
  const dylibRe = new RegExp(`packaging/macos-tcc|lib${config.app_name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}d\\.dylib`, 'i');
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!NON_MACOS_RE.test(rel)) continue;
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

function checkPrebuiltAndFastLoop(repoRoot, mode, errors) {
  const localCore = String(process.env.SPINA_LOCAL_CORE ?? '').trim().toLowerCase();
  if (mode === 'release' && (localCore === '1' || localCore === 'true' || localCore === 'yes')) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: SPINA_LOCAL_CORE=1 is strictly forbidden in --mode release');
  }
  const lockLoaded = readJsonSafe(path.join(repoRoot, 'spina.lock'), 'spina.lock', { allowMissing: true });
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

function checkHarmonyDtos(repoRoot, allFiles, errors) {
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!rel.startsWith('harmony/') || !/\.(?:ets|ts)$/.test(rel)) continue;
    const raw = safeReadText(abs, errors, rel);
    if (raw === null) continue;
    const stripped = stripComments(raw, { lang: langForPath(rel) });
    const typeNorm = maskStrings(stripped).replace(/([|&,]|\bas|:\s*)\s*\r?\n\s*/g, '$1 ').replace(/\r?\n\s*([|&])/g, ' $1');
    if (HARMONY_ANY_RE.test(typeNorm)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: HarmonyOS ArkTS "${rel}" uses forbidden any/unknown/ESObject type`);
    }
    if (HARMONY_HEX_RE.test(stripped)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: HarmonyOS ArkTS "${rel}" contains forbidden raw hex literal`);
    }
    if (HARMONY_OHOS_RE.test(stripped)) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: HarmonyOS ArkTS "${rel}" contains legacy ohos_id_* reference`);
    }
    if (rel.includes('/dto/') || rel.includes('/models/') || /DTO\.(?:ets|ts)$/.test(rel)) {
      const declRe = /((?:@[A-Za-z0-9_]+(?:\([^)]*\))?\s+)*)(?:export\s+)?(?:class|interface)\s+([A-Za-z0-9_]+)/g;
      let dm;
      while ((dm = declRe.exec(stripped)) !== null) {
        const decNames = dm[1].replace(/\([^)]*\)/g, ' ');
        if (!/@Sendable\b/.test(decNames)) {
          errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: HarmonyOS DTO "${dm[2]}" in "${rel}" must declare @Sendable closed nominal type`);
        }
      }
    }
  }
}

function checkBrandGuard(repoRoot, allFiles, errors) {
  const brandLoaded = readJsonSafe(path.join(repoRoot, 'contracts', 'brand.json'), 'contracts/brand.json', { allowMissing: true });
  if (!brandLoaded.ok) { errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (brand): ${brandLoaded.error}`); return; }
  if (brandLoaded.missing) return;
  const brand = brandLoaded.value;
  const forbidden = Array.isArray(brand.forbidden_terms) ? brand.forbidden_terms.filter((t) => typeof t === 'string' && t.length > 0) : [];
  if (forbidden.length === 0) return;

  let masks = [];
  try {
    masks = (Array.isArray(brand.allow_masks) ? brand.allow_masks : []).map((p) => new RegExp(p, 'gi'));
  } catch (err) {
    errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (brand): invalid allow_masks regex in contracts/brand.json: ${err.message}`);
    return;
  }
  const allowPaths = Array.isArray(brand.allow_paths) ? brand.allow_paths : [];
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (rel === 'contracts/brand.json' || rel.endsWith('.lock') || rel.endsWith('.png')) continue;
    if (allowPaths.some((p) => rel === p || (p.endsWith('/') && rel.startsWith(p)))) continue;
    let masked = safeReadText(abs, errors, rel);
    if (masked === null) continue;
    let extraTexts = [];
    if (rel.endsWith('.json')) {
      try { extraTexts = collectJsonStrings(JSON.parse(masked)); } catch {}
    } else if (/\.(?:ts|tsx|js|mjs|ets|swift|rs)$/.test(rel)) {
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
    for (const term of forbidden) {
      const esc = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const rx = CJK_RE.test(term)
        ? new RegExp(esc, 'iu')
        : new RegExp(`(?<![A-Za-z0-9_])${esc}(?![A-Za-z0-9_])`, 'i');
      if (candidates.some((c) => rx.test(c))) {
        errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (brand): unallowlisted term "${term}" leaked in ${rel}`);
      }
    }
  }
}

function checkExternalSecretPatterns(repoRoot, config, allFiles, errors, warnings, unprovisionedChecks, mode = 'dev') {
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
    if (mode === 'release') {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): external leak_patterns_ref missing in release mode: ${resolved}`);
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
  const compiled = [];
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
    try {
      compiled.push({ name, rx: new RegExp(pat, [...flagSet].join('')) });
    } catch (err) {
      errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): failed to compile pattern "${name}": ${err.message}`);
    }
  }
  if (compiled.length === 0) {
    errors.push('INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): zero compiled patterns in secret_patterns.json');
    return;
  }
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    let buf;
    try { buf = fs.readFileSync(abs); } catch (err) { errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP: failed reading ${rel}: ${err.message}`); continue; }
    if (isBinaryContent(buf)) continue;
    const text = buf.toString('utf8');
    for (const entry of compiled) {
      if (entry.rx.test(text)) {
        errors.push(`INV_PLATFORM_BOUNDARY_AND_FAST_LOOP (secret-scan): pattern "${entry.name}" matched in ${rel}`);
        break;
      }
    }
  }
}

export function checkPlatformBoundary(repoRoot, config, { mode = 'dev', inventory = null } = {}) {
  const errors = [];
  const warnings = [];
  const unprovisionedChecks = [];
  const inv = inventory ?? inventoryRepo(repoRoot);
  errors.push(...inv.readErrors);
  checkMacosTccBoundary(repoRoot, config, inv.files, errors);
  checkPrebuiltAndFastLoop(repoRoot, mode, errors);
  checkHarmonyDtos(repoRoot, inv.files, errors);
  checkBrandGuard(repoRoot, inv.files, errors);
  checkExternalSecretPatterns(repoRoot, config, inv.files, errors, warnings, unprovisionedChecks, mode);

  return {
    invariant: 'INV_PLATFORM_BOUNDARY_AND_FAST_LOOP',
    ok: errors.length === 0,
    errors,
    warnings,
    unprovisioned_checks: unprovisionedChecks,
  };
}
