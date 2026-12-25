/**
 * INV_RT_AND_WIRING_ISOLATION:
 *   - Uses shared string/comment-aware lexer (`src/lexer.mjs`).
 *   - `core-rt`: `#![no_std]`, deny lints (blocks BOTH `#![allow(...)]` and `#[allow(...)]`),
 *     zero `catch_unwind`, Linux `timeout_add*` ban, HarmonyOS `OHAudio` NDK + multiline
 *     ArkTS `setInterval` ban, Web zero-DOM `AudioWorklet` (follows relative imports, zero
 *     `window: number[]` false positives).
 *   - Always-on: `wiring` reachability, `shell-purity`, `raw-url = 0` on daemon clients.
 */

import fs from 'node:fs';
import path from 'node:path';
import { inventoryRepo } from './hash.mjs';
import { stripComments } from './lexer.mjs';
import { readJsonSafe } from './utils.mjs';

const REQUIRED_RT_LINTS = [
  'clippy::panic',
  'clippy::unwrap_used',
  'clippy::expect_used',
  'clippy::indexing_slicing',
  'clippy::integer_division',
];

const DOM_FORBIDDEN_RE = /\b(?:document|window|navigator|localStorage|sessionStorage)\s*(?:\.|\[)|\btypeof\s+(?:document|window|navigator)\b|\bnew\s+HTMLElement\b/;
const GLIB_TIMER_RE = /\b(?:glib::)?timeout_add(?:_seconds)?(?:_local)?\s*\(/;
const RAW_LOOPBACK_URL_RE = /https?:\/\/(?:localhost|127\.0\.0\.1|\[\:\:1\])(?::\d+)?/g;
const SHELL_IMPURE_IMPORT_RE = /^\s*(?:import\s+.*(?:rusqlite|sqlite3|sql\.DB|better-sqlite3)|use\s+(?:rusqlite|sqlx|reqwest))/im;
const SHELL_PREFIXES = ['apple/', 'macos/', 'ios/', 'android/', 'harmony/', 'windows/', 'linux/', 'web/', 'clients/'];

const isShellFile = (rel) => SHELL_PREFIXES.some((p) => rel.startsWith(p)) && !/\/generated\//i.test(rel);
const isCodeFile = (rel) => /\.(?:rs|go|swift|kt|ets|cs|ts|tsx|js|mjs|cpp|cc|h|hpp)$/.test(rel);

function safeRead(abs, errors, rel) {
  try {
    return fs.readFileSync(abs, 'utf8');
  } catch (err) {
    errors.push(`INV_RT_AND_WIRING_ISOLATION: failed reading ${rel}: ${err.message}`);
    return null;
  }
}

function checkCoreRt(repoRoot, config, errors) {
  const rtDir = path.join(repoRoot, 'core-rt');
  if (!fs.existsSync(rtDir)) {
    errors.push('INV_RT_AND_WIRING_ISOLATION: audio_rt = true requires core-rt/ crate');
    return;
  }
  const rtFiles = inventoryRepo(rtDir).files.filter((f) => f.endsWith('.rs'));
  if (rtFiles.length === 0) {
    errors.push('INV_RT_AND_WIRING_ISOLATION: core-rt/ contains no Rust source files');
    return;
  }
  const libFile = rtFiles.find((f) => path.basename(f) === 'lib.rs') ?? rtFiles[0];
  const libRaw = safeRead(libFile, errors, path.relative(repoRoot, libFile));
  if (libRaw === null) return;
  const libSrc = stripComments(libRaw, { lang: 'rust' });
  if (!/#!\[no_std\]/.test(libSrc)) {
    errors.push('INV_RT_AND_WIRING_ISOLATION: core-rt/src/lib.rs must declare #![no_std]');
  }
  const denyBlocks = [...libSrc.matchAll(/#!\[deny\(([\s\S]*?)\)\]/g)].map((m) => m[1]).join('\n');
  for (const lint of REQUIRED_RT_LINTS) {
    if (!denyBlocks.includes(lint)) {
      errors.push(`INV_RT_AND_WIRING_ISOLATION: core-rt missing required #![deny(...)] lint "${lint}"`);
    }
  }
  for (const f of rtFiles) {
    const rel = path.relative(repoRoot, f).split(path.sep).join('/');
    const raw = safeRead(f, errors, rel);
    if (raw === null) continue;
    const src = stripComments(raw, { lang: 'rust' });
    for (const lint of REQUIRED_RT_LINTS) {
      if (new RegExp(`#!?\\[allow\\([^)]*${lint}`).test(src)) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: core-rt must not allow "${lint}" (${rel})`);
      }
    }
    if (/\bcatch_unwind\b/.test(src)) {
      errors.push(`INV_RT_AND_WIRING_ISOLATION: catch_unwind is strictly banned on core-rt (${rel})`);
    }
  }

  if (config.platforms.includes('linux')) {
    for (const abs of inventoryRepo(path.join(repoRoot, 'linux')).files) {
      if (!abs.endsWith('.rs')) continue;
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      const raw = safeRead(abs, errors, rel);
      if (raw !== null && GLIB_TIMER_RE.test(stripComments(raw, { lang: 'rust' }))) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: Linux DSP/audio must not use glib::timeout_add* (${rel}); use pipewire-rs RT callback`);
      }
    }
  }

  if (config.platforms.includes('harmony')) {
    const harmonyFiles = inventoryRepo(path.join(repoRoot, 'harmony')).files;
    const hasOhAudio = harmonyFiles.some((f) => {
      if (!/\.(?:cpp|cc|h|hpp)$/.test(f)) return false;
      const raw = safeRead(f, errors, path.relative(repoRoot, f));
      return raw !== null && /\bOH_AudioStreamBuilder_[A-Za-z0-9_]+\b|#include\s*<ohaudio\//i.test(stripComments(raw));
    });
    if (!hasOhAudio) {
      errors.push('INV_RT_AND_WIRING_ISOLATION: HarmonyOS audio_rt = true requires real C++ NDK OHAudio RT bypass');
    }
    for (const abs of harmonyFiles.filter((f) => f.endsWith('.ets'))) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      const raw = safeRead(abs, errors, rel);
      if (raw !== null && /\bsetInterval\s*\([\s\S]*?(?:audio|dsp|pcm|sample)/i.test(stripComments(raw))) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: ArkTS JS timer audio DSP forbidden (${rel})`);
      }
    }
  }

  if (config.platforms.includes('web')) {
    const workletFiles = inventoryRepo(path.join(repoRoot, 'web')).files.filter((f) =>
      /(?:worklet|audio-processor).*\.(?:ts|js|mjs|wat)$/i.test(path.basename(f)),
    );
    if (workletFiles.length === 0) {
      errors.push('INV_RT_AND_WIRING_ISOLATION: Web audio_rt = true requires an AudioWorklet processor module');
    }
    const visited = new Set();
    const queue = [...workletFiles];
    while (queue.length > 0) {
      const abs = queue.pop();
      if (visited.has(abs) || !fs.existsSync(abs)) continue;
      visited.add(abs);
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      const raw = safeRead(abs, errors, rel);
      if (raw === null) continue;
      const text = stripComments(raw);
      const m = text.match(DOM_FORBIDDEN_RE);
      if (m) errors.push(`INV_RT_AND_WIRING_ISOLATION: Web AudioWorklet "${rel}" violates zero-DOM rule (matched "${m[0]}")`);
      if (/from\s+['"]wasm-bindgen/.test(text)) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: Web AudioWorklet "${rel}" must use zero-DOM wasm32-unknown-unknown, not wasm-bindgen`);
      }
      for (const imp of text.matchAll(/(?:import|export)\s+(?:[^'"]+\s+from\s+)?['"](\.[^'"]+)['"]/g)) {
        const base = path.resolve(path.dirname(abs), imp[1]);
        for (const cand of [base, `${base}.ts`, `${base}.js`, `${base}.mjs`]) {
          if (fs.existsSync(cand) && fs.statSync(cand).isFile()) { queue.push(cand); break; }
        }
      }
    }
  }
}

function checkWiringReachability(repoRoot, allFiles, errors) {
  const loaded = readJsonSafe(path.join(repoRoot, 'contracts', 'surfaces.json'), 'contracts/surfaces.json', { allowMissing: true });
  if (!loaded.ok) { errors.push(`INV_RT_AND_WIRING_ISOLATION (wiring): ${loaded.error}`); return; }
  if (loaded.missing) return;
  const commands = Array.isArray(loaded.value.commands) ? loaded.value.commands : [];
  if (commands.length === 0) return;

  const coreText = [];
  const shellText = [];
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!isCodeFile(rel)) continue;
    const raw = safeRead(abs, errors, rel);
    if (raw === null) continue;
    if (rel.startsWith('core/') || rel.startsWith('core-rt/') || rel.startsWith('daemon/')) coreText.push(raw);
    else if (isShellFile(rel)) shellText.push(raw);
  }
  const coreBlob = coreText.join('\n');
  const shellBlob = shellText.join('\n');
  for (const cmd of commands) {
    if (typeof cmd !== 'string' || !cmd.trim()) continue;
    const cmdRe = new RegExp(`(?<![A-Za-z0-9_.])${cmd.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![A-Za-z0-9_.])`);
    if (!cmdRe.test(coreBlob)) errors.push(`INV_RT_AND_WIRING_ISOLATION (wiring): command "${cmd}" in contracts/surfaces.json has no backend handler in core/ or daemon/`);
    if (!cmdRe.test(shellBlob)) errors.push(`INV_RT_AND_WIRING_ISOLATION (wiring): command "${cmd}" in contracts/surfaces.json is unwired in platform shells`);
  }
}

export function checkRtAndWiringIsolation(repoRoot, config, { inventory = null } = {}) {
  const errors = [];
  const inv = inventory ?? inventoryRepo(repoRoot);
  errors.push(...inv.readErrors);

  if (config.core.audio_rt) checkCoreRt(repoRoot, config, errors);
  checkWiringReachability(repoRoot, inv.files, errors);

  let rawUrlCount = 0;
  for (const abs of inv.files) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!isCodeFile(rel) || !isShellFile(rel)) continue;
    const raw = safeRead(abs, errors, rel);
    if (raw === null) continue;
    const stripped = stripComments(raw, { lang: rel.endsWith('.rs') ? 'rust' : rel.endsWith('.go') ? 'go' : 'c' });
    const impure = stripped.match(SHELL_IMPURE_IMPORT_RE);
    if (impure) errors.push(`INV_RT_AND_WIRING_ISOLATION (shell-purity): ${rel} directly imports core I/O (${impure[0].trim()})`);
    if (config.archetype === 'daemon') {
      const hits = stripped.match(RAW_LOOPBACK_URL_RE);
      if (hits) {
        rawUrlCount += hits.length;
        errors.push(`INV_RT_AND_WIRING_ISOLATION (raw-url=${rawUrlCount}): ${rel} hardcodes loopback URL (${hits[0]})`);
      }
    }
  }

  return {
    invariant: 'INV_RT_AND_WIRING_ISOLATION',
    ok: errors.length === 0,
    errors,
    stats: { audio_rt: config.core.audio_rt, raw_url_count: rawUrlCount },
  };
}
