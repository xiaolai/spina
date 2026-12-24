/**
 * INV_RT_AND_WIRING_ISOLATION:
 *   - `audio_rt = true`: `core-rt` `#![no_std]`, zero `catch_unwind`, Clippy panic-free lints,
 *     Linux ban on `glib::timeout_add*` DSP, HarmonyOS `OHAudio` C++ RT bypass,
 *     Web zero-DOM `AudioWorklet` WASM import guard.
 *   - Always-on: `wiring` UI-to-backend reachability, `shell-purity`, and `raw-url = 0`
 *     on daemon clients.
 */

import fs from 'node:fs';
import path from 'node:path';
import { listFilesSorted } from './hash.mjs';

const REQUIRED_RT_LINTS = [
  'clippy::panic',
  'clippy::unwrap_used',
  'clippy::expect_used',
  'clippy::indexing_slicing',
  'clippy::integer_division',
];

const DOM_FORBIDDEN_RE = /\b(?:document|window|navigator|localStorage|sessionStorage|HTMLElement)\s*(?:\.|\b)/;
const GLIB_TIMER_RE = /\b(?:glib::)?timeout_add(?:_seconds)?(?:_local)?\s*\(/;
const RAW_LOOPBACK_URL_RE = /https?:\/\/(?:localhost|127\.0\.0\.1|\[\:\:1\])(?::\d+)?/g;
const SHELL_IMPURE_IMPORT_RE = /^\s*(?:import\s+.*(?:rusqlite|sqlite3|sql\.DB|better-sqlite3)|use\s+(?:rusqlite|sqlx|reqwest))/im;
const SHELL_PREFIXES = ['apple/', 'macos/', 'ios/', 'android/', 'harmony/', 'windows/', 'linux/', 'web/'];

function stripCComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
}

function isShellFile(rel) {
  return SHELL_PREFIXES.some((p) => rel.startsWith(p)) && !rel.includes('/generated/') && !rel.includes('/Generated/');
}

function isCodeFile(rel) {
  return /\.(?:rs|go|swift|kt|ets|cs|ts|tsx|js|mjs|cpp|cc|h|hpp)$/.test(rel);
}

function checkCoreRt(repoRoot, config, errors) {
  const rtDir = path.join(repoRoot, 'core-rt');
  if (!fs.existsSync(rtDir)) {
    errors.push('INV_RT_AND_WIRING_ISOLATION: audio_rt = true requires core-rt/ crate');
    return;
  }
  const rtFiles = listFilesSorted(rtDir).filter((f) => f.endsWith('.rs'));
  if (rtFiles.length === 0) {
    errors.push('INV_RT_AND_WIRING_ISOLATION: core-rt/ contains no Rust source files');
    return;
  }
  const libFile = rtFiles.find((f) => path.basename(f) === 'lib.rs') ?? rtFiles[0];
  const libSrc = stripCComments(fs.readFileSync(libFile, 'utf8'));
  if (!/#!\[no_std\]/.test(libSrc)) {
    errors.push('INV_RT_AND_WIRING_ISOLATION: core-rt/src/lib.rs must declare #![no_std]');
  }
  const denyBlocks = [...libSrc.matchAll(/#!\[deny\(([\s\S]*?)\)\]/g)].map((m) => m[1]).join('\n');
  for (const lint of REQUIRED_RT_LINTS) {
    if (!denyBlocks.includes(lint)) {
      errors.push(`INV_RT_AND_WIRING_ISOLATION: core-rt missing required #![deny(...)] lint "${lint}"`);
    }
    if (new RegExp(`#!\\[allow\\([^)]*${lint.replace('::', '::')}`).test(libSrc)) {
      errors.push(`INV_RT_AND_WIRING_ISOLATION: core-rt must not allow "${lint}"`);
    }
  }
  for (const f of rtFiles) {
    const rel = path.relative(repoRoot, f).split(path.sep).join('/');
    const src = stripCComments(fs.readFileSync(f, 'utf8'));
    if (/\bcatch_unwind\b/.test(src)) {
      errors.push(`INV_RT_AND_WIRING_ISOLATION: catch_unwind is strictly banned on core-rt (${rel})`);
    }
  }

  // Linux ban on glib::timeout_add* DSP timers (qualified or imported)
  if (config.platforms.includes('linux')) {
    for (const abs of listFilesSorted(path.join(repoRoot, 'linux'))) {
      if (!abs.endsWith('.rs')) continue;
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      const src = stripCComments(fs.readFileSync(abs, 'utf8'));
      if (GLIB_TIMER_RE.test(src)) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: Linux DSP/audio must not use glib::timeout_add* (${rel}); use pipewire-rs RT callback`);
      }
    }
  }

  // HarmonyOS OHAudio C++ NDK bypass verification (ignore comments)
  if (config.platforms.includes('harmony')) {
    const harmonyFiles = listFilesSorted(path.join(repoRoot, 'harmony'));
    const hasOhAudio = harmonyFiles.some((f) => {
      if (!/\.(?:cpp|cc|h|hpp)$/.test(f)) return false;
      const text = stripCComments(fs.readFileSync(f, 'utf8'));
      return /\bOH_AudioStreamBuilder_[A-Za-z0-9_]+\b|#include\s*<ohaudio\//i.test(text);
    });
    if (!hasOhAudio) {
      errors.push('INV_RT_AND_WIRING_ISOLATION: HarmonyOS audio_rt = true requires real C++ NDK OHAudio RT bypass (OH_AudioStreamBuilder_* / #include <ohaudio/...>)');
    }
    for (const abs of harmonyFiles.filter((f) => f.endsWith('.ets'))) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      const text = stripCComments(fs.readFileSync(abs, 'utf8'));
      if (/\bsetInterval\b.*(?:audio|dsp|pcm|sample)/i.test(text)) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: ArkTS JS timer audio DSP forbidden (${rel})`);
      }
    }
  }

  // Web zero-DOM AudioWorklet WASM import check (follows relative imports)
  if (config.platforms.includes('web')) {
    const workletFiles = listFilesSorted(path.join(repoRoot, 'web')).filter((f) =>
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
      const text = stripCComments(fs.readFileSync(abs, 'utf8'));
      const m = text.match(DOM_FORBIDDEN_RE);
      if (m) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: Web AudioWorklet "${rel}" violates zero-DOM rule (matched "${m[0]}")`);
      }
      if (/from\s+['"]wasm-bindgen/.test(text)) {
        errors.push(`INV_RT_AND_WIRING_ISOLATION: Web AudioWorklet "${rel}" must use zero-DOM wasm32-unknown-unknown, not wasm-bindgen`);
      }
      for (const imp of text.matchAll(/(?:import|export)\s+(?:[^'"]+\s+from\s+)?['"](\.[^'"]+)['"]/g)) {
        const base = path.resolve(path.dirname(abs), imp[1]);
        for (const cand of [base, `${base}.ts`, `${base}.js`, `${base}.mjs`]) {
          if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
            queue.push(cand);
            break;
          }
        }
      }
    }
  }
}

function checkWiringReachability(repoRoot, allFiles, errors) {
  const surfacesPath = path.join(repoRoot, 'contracts', 'surfaces.json');
  if (!fs.existsSync(surfacesPath)) return;
  let doc;
  try {
    doc = JSON.parse(fs.readFileSync(surfacesPath, 'utf8'));
  } catch (err) {
    errors.push(`INV_RT_AND_WIRING_ISOLATION (wiring): invalid JSON in contracts/surfaces.json: ${err.message}`);
    return;
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    errors.push('INV_RT_AND_WIRING_ISOLATION (wiring): contracts/surfaces.json must be a JSON object');
    return;
  }
  const commands = Array.isArray(doc.commands) ? doc.commands : [];
  if (commands.length === 0) return;

  const coreText = [];
  const shellText = [];
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!isCodeFile(rel)) continue;
    const text = fs.readFileSync(abs, 'utf8');
    if (rel.startsWith('core/') || rel.startsWith('core-rt/') || rel.startsWith('daemon/')) {
      coreText.push(text);
    } else if (isShellFile(rel)) {
      shellText.push(text);
    }
  }
  const coreBlob = coreText.join('\n');
  const shellBlob = shellText.join('\n');

  for (const cmd of commands) {
    if (typeof cmd !== 'string' || !cmd.trim()) continue;
    const escaped = cmd.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const cmdRe = new RegExp(`(?<![A-Za-z0-9_.])${escaped}(?![A-Za-z0-9_.])`);
    const inCore = cmdRe.test(coreBlob);
    const inShell = cmdRe.test(shellBlob);
    if (!inCore) {
      errors.push(`INV_RT_AND_WIRING_ISOLATION (wiring): command "${cmd}" in contracts/surfaces.json has no backend handler in core/ or daemon/`);
    }
    if (!inShell) {
      errors.push(`INV_RT_AND_WIRING_ISOLATION (wiring): command "${cmd}" in contracts/surfaces.json is unwired in platform shells`);
    }
  }
}

export function checkRtAndWiringIsolation(repoRoot, config) {
  const errors = [];
  const allFiles = listFilesSorted(repoRoot);

  if (config.core.audio_rt) {
    checkCoreRt(repoRoot, config, errors);
  }

  checkWiringReachability(repoRoot, allFiles, errors);

  // shell-purity + raw-url = 0 on daemon clients
  let rawUrlCount = 0;
  for (const abs of allFiles) {
    const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
    if (!isCodeFile(rel) || !isShellFile(rel)) continue;
    const text = fs.readFileSync(abs, 'utf8');

    const impure = text.match(SHELL_IMPURE_IMPORT_RE);
    if (impure) {
      errors.push(`INV_RT_AND_WIRING_ISOLATION (shell-purity): ${rel} directly imports core I/O (${impure[0].trim()})`);
    }

    if (config.archetype === 'daemon') {
      const hits = text.match(RAW_LOOPBACK_URL_RE);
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
