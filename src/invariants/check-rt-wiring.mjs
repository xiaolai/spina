/**
 * INV_RT_AND_WIRING_ISOLATION:
 *   - Uses shared string/comment-aware lexer (`src/kernel/lexer.mjs`).
 *   - `core-rt`: `#![no_std]`, deny lints (blocks BOTH `#![allow(...)]` and `#[allow(...)]`),
 *     zero `catch_unwind`, Linux `timeout_add*` ban, HarmonyOS `OHAudio` NDK + multiline
 *     ArkTS `setInterval` ban, Web zero-DOM `AudioWorklet` (follows relative imports, zero
 *     `window: number[]` false positives).
 *   - Always-on: `wiring` reachability, `shell-purity`, `raw-url = 0` on daemon clients.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { contractsDirRel, resolvePaths } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape, inventoryRepo } from '../kernel/hash.mjs';
import { foldStrConcat, langForPath, stripComments } from '../kernel/lexer.mjs';
import { readJsonSafe } from '../kernel/utils.mjs';

const REQUIRED_RT_LINTS = [
  'clippy::panic',
  'clippy::unwrap_used',
  'clippy::expect_used',
  'clippy::indexing_slicing',
  'clippy::integer_division',
];

const DOM_FORBIDDEN_RE = /\b(?:document|navigator|localStorage|sessionStorage|HTMLElement|fetch|WebSocket|XMLHttpRequest|indexedDB|requestAnimationFrame)\b|\bglobalThis\s*\[|\.\s*window\b|\bwindow\s*(?:\.|\[)|=\s*window\b|\btypeof\s+window\b|\(\s*window\s*[,)]|,\s*window\s*[,)]|\bwindow\s*[,)]/;
const GLIB_TIMER_RE = /\b(?:glib::)?timeout_add(?:_[a-z0-9_]+)?\s*\(|\bg_timeout_add(?:_[a-z0-9_]+)?\s*\(/;
const RAW_LOOPBACK_URL_RE = /(?:https?|wss?):\/\/(?:localhost|127\.0\.0\.1|127\.1|0\.0\.0\.0|\[\:\:\]|\[\:\:1\]|2130706433)(?::(?:\d+|\$\{[^}]+\}|\\\([^)]+\)|\$[A-Za-z_]\w*)?)?(?![A-Za-z0-9.-])/gi;
const SHELL_IMPURE_IMPORT_RE = /(?:^\s*(?:import\s+.*(?:rusqlite|sqlite3|sql\.DB|better-sqlite3|GRDB|SwiftData)|use\s+(?:rusqlite|sqlx|reqwest))|\brequire\s*\(\s*['"](?:better-sqlite3|sqlite3)['"]|\bimport\s*\(\s*['"](?:better-sqlite3|sqlite3)['"]|\b(?:rusqlite|sqlx|reqwest)::|\b(?:android\.database\.sqlite|androidx\.room|java\.sql)\.)/im;

const makeIsShellFile = (p) => {
  const prefixes = [
    `${p.apple}/`, `${p.android}/`, `${p.harmony}/`, `${p.windows}/`, `${p.linux}/`, `${p.web}/`, `${p.tui}/`,
    ...(p.apple === 'apple' ? ['macos/', 'ios/'] : []),
    ...(p.web === 'web' ? ['clients/'] : []),
  ];
  return (rel) => {
    const pf = prefixes.find((x) => rel.startsWith(x));
    if (!pf) return false;
    return !/(?:^|\/)generated\//i.test(rel.slice(pf.length));
  };
};
const isCodeFile = (rel) => /\.(?:rs|go|swift|kt|java|ets|cs|ts|tsx|js|mjs|cpp|cc|h|hpp)$/.test(rel);

function safeRead(abs, errors, rel) {
  try {
    return fs.readFileSync(abs, 'utf8');
  } catch (err) {
    errors.push(`INV_RT_AND_WIRING_ISOLATION: failed reading ${rel}: ${err.message}`);
    return null;
  }
}

function filesUnder(repoRoot, allFiles, subDir) {
  const prefix = path.posix.normalize(String(subDir).replace(/\\/g, '/')).replace(/\/+$/, '') + '/';
  return allFiles.filter((abs) => path.relative(repoRoot, abs).split(path.sep).join('/').startsWith(prefix));
}

function checkCoreRt(repoRoot, config, errors, paths, allFiles) {
  const rtDir = path.join(repoRoot, paths.core_rt);
  if (!fs.existsSync(rtDir)) {
    errors.push(`INV_RT_AND_WIRING_ISOLATION: audio_rt = true requires ${paths.core_rt}/ crate`);
    return;
  }
  const rtFiles = filesUnder(repoRoot, allFiles, paths.core_rt).filter((f) => f.endsWith('.rs'));
  if (rtFiles.length === 0) {
    errors.push(`INV_RT_AND_WIRING_ISOLATION: ${paths.core_rt}/ contains no Rust source files`);
    return;
  }
  const libFile = rtFiles.find((f) => path.relative(rtDir, f).split(path.sep).join('/') === 'src/lib.rs') ?? rtFiles.find((f) => path.relative(rtDir, f).split(path.sep).join('/') === 'lib.rs');
  if (!libFile) { errors.push(`INV_RT_AND_WIRING_ISOLATION: ${paths.core_rt} requires src/lib.rs crate root`); return; }
  const libRaw = safeRead(libFile, errors, path.relative(repoRoot, libFile));
  if (libRaw === null) return;
  const libSrc = stripComments(libRaw, { lang: 'rust' });
  const rootAttrs = [];
  let p = 0;
  while (p < libSrc.length) {
    while (p < libSrc.length && /\s/.test(libSrc[p])) p++;
    if (libSrc[p] === '#' && libSrc[p + 1] === '!') {
      const rest = libSrc.slice(p);
      const m = rest.match(/^#!\s*\[([^\]]+)\]/);
      if (m) { rootAttrs.push(m[1].trim()); p += m[0].length; continue; }
    }
    break;
  }
  if (!rootAttrs.some((a) => /^no_std$/.test(a))) {
    errors.push('INV_RT_AND_WIRING_ISOLATION: core-rt/src/lib.rs must declare crate-root #![no_std]');
  }
  const denyTokens = new Set();
  for (const a of rootAttrs) {
    const dm = a.match(/^deny\s*\(([\s\S]*)\)$/);
    if (dm) for (const t of dm[1].split(',')) if (t.trim()) denyTokens.add(t.trim().replace(/\s+/g, ''));
  }
  for (const lint of REQUIRED_RT_LINTS) {
    if (!denyTokens.has(lint)) {
      errors.push(`INV_RT_AND_WIRING_ISOLATION: core-rt missing required crate-root #![deny(${lint})]`);
    }
  }
  for (const f of rtFiles) {
    const rel = path.relative(repoRoot, f).split(path.sep).join('/');
    const raw = safeRead(f, errors, rel);
    if (raw === null) continue;
    const src = stripComments(raw, { lang: 'rust' });
    const srcNorm = src.replace(/\s*::\s*/g, '::');
    for (const lint of REQUIRED_RT_LINTS) {
      const esc = lint.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      if (new RegExp(`#!?\\s*\\[\\s*(?:(?:allow|expect|warn)\\s*\\(|cfg_attr\\s*\\([^\\]]*\\b(?:allow|expect|warn)\\s*\\()[^\\]]*${esc}(?![A-Za-z0-9_])`).test(srcNorm)) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: core-rt must not allow/expect/warn "${lint}" (${rel})`);
      }
    }
    if (/\bcatch_unwind\b/.test(src)) {
      errors.push(`INV_RT_AND_WIRING_ISOLATION: catch_unwind is strictly banned on core-rt (${rel})`);
    }
    for (const im of src.matchAll(/\binclude!\s*[\(\[\{]\s*(?:r#*"([^"]+)"#*|["']([^"']+)["'])\s*[\)\]\}]/g)) {
      const incPath = im[1] ?? im[2];
      try { assertNoSymlinkEscape(rtDir, path.resolve(path.dirname(f), incPath)); } catch {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: core-rt include!("${incPath}") escapes crate boundary (${rel})`);
      }
    }
  }

  if (config.platforms.includes('linux')) {
    for (const abs of filesUnder(repoRoot, allFiles, paths.linux)) {
      if (!/\.(?:rs|c|cpp|cc|h|hpp)$/.test(abs)) continue;
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      const raw = safeRead(abs, errors, rel);
      if (raw === null) continue;
      const src = stripComments(raw, { lang: langForPath(rel) });
      const aliases = [...src.matchAll(/\btimeout_add(?:_[a-z0-9_]+)?\s+as\s+([A-Za-z_][A-Za-z0-9_]*)/g)].map((m) => m[1]);
      if (GLIB_TIMER_RE.test(src) || /\b(?:pub\s+)?use\s+glib::[^\n;]*\btimeout_add/.test(src) || aliases.some((a) => new RegExp(`\\b${a}\\s*\\(`).test(src))) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: Linux DSP/audio must not use glib::timeout_add* / g_timeout_add (${rel}); use pipewire-rs RT callback`);
      }
    }
  }

  if (config.platforms.includes('harmony')) {
    const harmonyFiles = filesUnder(repoRoot, allFiles, paths.harmony);
    const hasOhAudio = harmonyFiles.some((f) => {
      if (!/\.(?:cpp|cc|c|mm)$/.test(f)) return false;
      const raw = safeRead(f, errors, path.relative(repoRoot, f));
      if (raw === null) return false;
      const stripped = stripComments(raw);
      return /(?<!\b(?:void|int|int32_t|OH_AudioStream_Result|extern)\s+)\bOH_AudioStreamBuilder_Set(?:Renderer|Capturer)Callback\s*\(/.test(stripped);
    });
    if (!hasOhAudio) {
      errors.push('INV_RT_AND_WIRING_ISOLATION: HarmonyOS audio_rt = true requires real C++ NDK OHAudio callback registration');
    }
    for (const abs of harmonyFiles.filter((f) => f.endsWith('.ets'))) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      const raw = safeRead(abs, errors, rel);
      if (raw === null) continue;
      const ets = stripComments(raw, { lang: 'js' });
      for (const sm of ets.matchAll(/\bsetInterval\s*\(/g)) {
        let j = sm.index + sm[0].length;
        let d = 1;
        while (j < ets.length && d > 0) { if (ets[j] === '(') d++; else if (ets[j] === ')') d--; j++; }
        if (/(?:audio|dsp|pcm|sample)/i.test(ets.slice(sm.index + sm[0].length, j))) {
          errors.push(`INV_RT_AND_WIRING_ISOLATION: ArkTS JS timer audio DSP forbidden (${rel})`);
          break;
        }
      }
    }
  }

  if (config.platforms.includes('web')) {
    const workletFiles = filesUnder(repoRoot, allFiles, paths.web).filter((f) =>
      /(?:worklet|audio-processor).*\.(?:ts|js|mjs|wat)$/i.test(path.basename(f)),
    );
    if (workletFiles.length === 0) {
      errors.push('INV_RT_AND_WIRING_ISOLATION: Web audio_rt = true requires an AudioWorklet processor module');
    }
    let hasRegister = false;
    const visited = new Set();
    const queue = [...workletFiles];
    while (queue.length > 0) {
      const abs = queue.pop();
      if (visited.has(abs) || !fs.existsSync(abs)) continue;
      visited.add(abs);
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      const raw = safeRead(abs, errors, rel);
      if (raw === null) continue;
      const text = stripComments(raw, { lang: 'js' });
      if (/(?<!function\s)(?<!\{\s*)(?<!\.)\bregisterProcessor\s*\([^)]*\)\s*(?!\{)/.test(text)) hasRegister = true;
      const folded = foldStrConcat(text, { lang: 'js' });
      const m = folded.match(DOM_FORBIDDEN_RE);
      if (m) errors.push(`INV_RT_AND_WIRING_ISOLATION: Web AudioWorklet "${rel}" violates zero-DOM rule (matched "${m[0]}")`);
      if (/\b(?:import|export)\s*(?:[^'";]*?\s*from\s*|\(\s*)?['"]wasm-bindgen/.test(text)) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: Web AudioWorklet "${rel}" must use zero-DOM wasm32-unknown-unknown, not wasm-bindgen`);
      }
      for (const imp of text.matchAll(/(?:\b(?:import|export)\s*(?:[^'";]*?\s*from\s*)?|\bimport\s*\(\s*)['"](\.[^'"]+)['"]/g)) {
        const spec = imp[1];
        const base = path.resolve(path.dirname(abs), spec);
        const noExt = base.replace(/\.(?:js|mjs|cjs)$/, '');
        const cands = [base, `${base}.ts`, `${base}.tsx`, `${base}.js`, `${base}.mjs`, `${noExt}.ts`, `${noExt}.tsx`, `${noExt}.mts`, `${noExt}.mjs`, path.join(base, 'index.ts'), path.join(base, 'index.js'), path.join(base, 'index.mjs')];
        let hit = null;
        let escaped = false;
        for (const c of cands) {
          let safe;
          try { safe = assertNoSymlinkEscape(repoRoot, c); } catch { escaped = true; continue; }
          try { if (fs.lstatSync(safe).isFile()) { hit = safe; break; } } catch {}
        }
        if (hit) queue.push(hit);
        else errors.push(`INV_RT_AND_WIRING_ISOLATION: ${escaped ? 'escaping' : 'unresolved'} relative import "${spec}" in Web AudioWorklet "${rel}"`);
      }
    }
    if (workletFiles.length > 0 && !hasRegister) {
      errors.push('INV_RT_AND_WIRING_ISOLATION: Web AudioWorklet must call registerProcessor(...)');
    }
  }
}

function checkWiringReachability(repoRoot, config, allFiles, errors, p, isShellFile, strippedCache) {
  const surfRel = `${contractsDirRel(config)}/surfaces.json`;
  const loaded = readJsonSafe(path.join(repoRoot, surfRel), surfRel, { allowMissing: true });
  if (!loaded.ok) { errors.push(`INV_RT_AND_WIRING_ISOLATION (wiring): ${loaded.error}`); return; }
  if (loaded.missing) return;
  const commands = Array.isArray(loaded.value.commands) ? loaded.value.commands : [];
  if (commands.length === 0) return;

  const stripDeadConsts = (txt) => txt.replace(/^\s*(?:const|let|var)\s+(_[A-Za-z0-9_]*)(?:\s*:\s*[^=;\n]+)?\s*=\s*["'][^"']*["']\s*;?\s*$/gm, (line, id) => {
    const refs = txt.match(new RegExp(`\\b${id}\\b`, 'g')) ?? [];
    return refs.length <= 1 ? '' : line;
  });
  const coreText = [];
  const shellText = [];
  const seenCoreDigest = new Set();
  const seenShellDigest = new Set();
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!isCodeFile(rel)) continue;
    const isCore = rel.startsWith(`${p.core}/`) || rel.startsWith(`${p.core_rt}/`) || rel.startsWith(`${p.daemon}/`);
    const isShell = !isCore && isShellFile(rel);
    if (!isCore && !isShell) continue;
    const entry = strippedCache.get(abs, rel, errors);
    if (entry === null) continue;
    const targetSet = isCore ? seenCoreDigest : seenShellDigest;
    if (targetSet.has(entry.cacheKey)) continue;
    targetSet.add(entry.cacheKey);
    const stripped = stripDeadConsts(entry.stripped);
    if (isCore) coreText.push(stripped);
    else shellText.push(stripped);
  }
  const coreBlob = coreText.join('\n');
  const shellBlob = shellText.join('\n');
  for (const cmd of commands) {
    if (typeof cmd !== 'string' || !cmd.trim()) continue;
    const cmdRe = new RegExp(`(?<![A-Za-z0-9_.])${cmd.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![A-Za-z0-9_.])`);
    if (!cmdRe.test(coreBlob)) errors.push(`INV_RT_AND_WIRING_ISOLATION (wiring): command "${cmd}" in ${surfRel} has no backend handler in ${p.core}/ or ${p.daemon}/`);
    if (!cmdRe.test(shellBlob)) errors.push(`INV_RT_AND_WIRING_ISOLATION (wiring): command "${cmd}" in ${surfRel} is unwired in platform shells`);
  }
}

function makeStrippedCache(ctx = null) {
  const byAbs = new Map();
  const byContentKey = ctx?.strippedCode ?? new Map();
  return {
    get(abs, rel, errors) {
      if (byAbs.has(abs)) return byAbs.get(abs);
      let buf;
      try {
        buf = ctx ? ctx.readBuffer(abs) : fs.readFileSync(abs);
      } catch (err) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: failed reading ${rel}: ${err.message}`);
        return null;
      }
      const lang = langForPath(rel);
      const digest = ctx ? ctx.sha256BufferCached(abs, buf) : crypto.createHash('sha256').update(buf).digest('hex');
      const cacheKey = `${lang}:${digest}`;
      let stripped = byContentKey.get(cacheKey);
      if (stripped === undefined) {
        stripped = stripComments(buf.toString('utf8'), { lang });
        byContentKey.set(cacheKey, stripped);
      }
      const entry = { lang, cacheKey, stripped };
      byAbs.set(abs, entry);
      return entry;
    },
  };
}

export function checkRtAndWiringIsolation(repoRoot, config, { inventory = null, ctx = null } = {}) {
  const errors = [];
  const p = resolvePaths(config);
  const isShellFile = makeIsShellFile(p);
  const inv = inventory ?? (ctx ? ctx.getInventory() : inventoryRepo(repoRoot));
  errors.push(...inv.readErrors);

  const strippedCache = makeStrippedCache(ctx);
  if (config.core.audio_rt) checkCoreRt(repoRoot, config, errors, p, inv.files);
  checkWiringReachability(repoRoot, config, inv.files, errors, p, isShellFile, strippedCache);

  let rawUrlCount = 0;
  const purityCache = new Map();
  for (const abs of inv.files) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!isCodeFile(rel) || !isShellFile(rel)) continue;
    let scan;
    let persistentKey = null;
    const cachedMeta = ctx?.useCache ? (() => { try { return ctx.getCachedStatMeta(abs); } catch { return null; } })() : null;
    if (cachedMeta && typeof cachedMeta.sha256 === 'string') {
      persistentKey = `${config.archetype}:${langForPath(rel)}:${cachedMeta.sha256}`;
      const pHit = ctx.getRtPurityResult(persistentKey);
      if (pHit !== undefined) scan = pHit;
    }
    if (scan === undefined) {
      const entry = strippedCache.get(abs, rel, errors);
      if (entry === null) continue;
      persistentKey = `${config.archetype}:${entry.cacheKey}`;
      scan = purityCache.get(persistentKey) ?? (ctx?.useCache ? ctx.getRtPurityResult(persistentKey) : undefined);
      if (scan === undefined) {
        const impure = entry.stripped.match(SHELL_IMPURE_IMPORT_RE);
        const rawHits = config.archetype === 'daemon'
          ? foldStrConcat(entry.stripped, { lang: entry.lang }).match(RAW_LOOPBACK_URL_RE)
          : null;
        scan = {
          impureMatch: impure ? impure[0].trim() : null,
          rawHitsCount: rawHits ? rawHits.length : 0,
          rawFirstHit: rawHits ? rawHits[0] : null,
        };
        if (ctx?.useCache) ctx.setRtPurityResult(persistentKey, scan);
      }
      purityCache.set(persistentKey, scan);
    }
    if (scan.impureMatch) {
      errors.push(`INV_RT_AND_WIRING_ISOLATION (shell-purity): ${rel} directly imports core I/O (${scan.impureMatch})`);
    }
    if (scan.rawHitsCount > 0) {
      rawUrlCount += scan.rawHitsCount;
      errors.push(`INV_RT_AND_WIRING_ISOLATION (raw-url=${rawUrlCount}): ${rel} hardcodes loopback URL (${scan.rawFirstHit})`);
    }
  }

  return {
    invariant: 'INV_RT_AND_WIRING_ISOLATION',
    ok: errors.length === 0,
    errors,
    stats: { audio_rt: config.core.audio_rt, raw_url_count: rawUrlCount },
  };
}
