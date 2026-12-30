/**
 * `spina init <name>` and `spina add-platform <p...>` scaffolders (Decision #398).
 * Zero prompts, orthogonal options, rock-solid defaults.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_PLATFORMS,
  ALL_SURFACES,
  DEFAULT_ADAPTIVE_CONTRACT_PATH,
  DEFAULT_COMPACT_HEIGHT_MAX,
  DEFAULT_LEAK_PATTERNS_REF,
  DEFAULT_PLATFORM_MODALITY,
  DEFAULT_PLATFORMS,
  SPINA_SCHEMA_VERSION,
  configFileRel,
  contractsDirRel,
  isManagedOutputPath,
  resolvePaths,
} from '../kernel/constants.mjs';
import { defaultAdaptiveDoc, loadAdaptiveContract } from '../invariants/adaptive.mjs';
import { copyConfigFlags, loadSpinaConfig, validateAndExpandConfig } from '../kernel/config.mjs';
import { formatSpinaToml, assertNoSymlinkEscape, sha256File } from '../kernel/hash.mjs';
import { buildAllArtifacts, runGen } from './gen.mjs';
import { DEFAULT_VIEWPORTS, REMOVE_PLATFORM_CODES, canRemovePlatform } from '../kernel/lifecycle.mjs';
import { isPlainObject, readJsonSafe, writeFileAtomicExcl } from '../kernel/utils.mjs';

const CABI_CORE_LIB_RS = `//! Control-plane reducer crate (cabi-bytes v1).
//! catch_unwind is mandatory at extern "C" boundaries only (never in core-rt).

use std::mem::ManuallyDrop;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

#[repr(C)]
pub struct SpinaKernelHandle {
    _priv: [u8; 0],
}

#[repr(C)]
pub struct SpinaBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

struct KernelState {
    open: bool,
}

pub fn handle_command(cmd: &str) -> &str {
    if cmd == "spina.ping" {
        "pong"
    } else {
        "unknown"
    }
}

fn empty_buf() -> SpinaBuf {
    SpinaBuf { ptr: ptr::null_mut(), len: 0, cap: 0 }
}

fn vec_to_buf(bytes: Vec<u8>) -> SpinaBuf {
    if bytes.is_empty() {
        return empty_buf();
    }
    let mut owned = ManuallyDrop::new(bytes);
    SpinaBuf { ptr: owned.as_mut_ptr(), len: owned.len(), cap: owned.capacity() }
}

#[no_mangle]
pub extern "C" fn spina_kernel_abi_version() -> u32 {
    1
}

/// # Safety
/// - \`out_handle\` and \`out_buf\` must be valid, writable, non-null pointers.
/// - If \`cfg_len > 0\`, \`cfg_ptr\` must be valid for reads of \`cfg_len\` bytes.
#[no_mangle]
pub unsafe extern "C" fn spina_kernel_open(
    cfg_ptr: *const u8,
    cfg_len: usize,
    out_handle: *mut *mut SpinaKernelHandle,
    out_buf: *mut SpinaBuf,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_handle.is_null() || out_buf.is_null() || (cfg_len > 0 && cfg_ptr.is_null()) {
            return -1;
        }
        let state = Box::new(KernelState { open: true });
        *out_handle = Box::into_raw(state) as *mut SpinaKernelHandle;
        *out_buf = empty_buf();
        0
    }))
    .unwrap_or(-1)
}

/// # Safety
/// - \`handle\` must be a live handle returned by \`spina_kernel_open\` and not yet closed.
/// - \`out_buf\` must be a valid, writable, non-null pointer.
/// - If \`cmd_len > 0\`, \`cmd_ptr\` must be valid for reads of \`cmd_len\` bytes.
#[no_mangle]
pub unsafe extern "C" fn spina_kernel_dispatch(
    handle: *mut SpinaKernelHandle,
    cmd_ptr: *const u8,
    cmd_len: usize,
    out_buf: *mut SpinaBuf,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || out_buf.is_null() || (cmd_len > 0 && cmd_ptr.is_null()) {
            return -1;
        }
        let cmd_bytes = if cmd_len == 0 {
            &[]
        } else {
            slice::from_raw_parts(cmd_ptr, cmd_len)
        };
        let cmd = std::str::from_utf8(cmd_bytes).unwrap_or("");
        let reply = handle_command(cmd).as_bytes().to_vec();
        *out_buf = vec_to_buf(reply);
        0
    }))
    .unwrap_or(-1)
}

/// # Safety
/// - \`handle\` must be a live handle returned by \`spina_kernel_open\` and not yet closed.
/// - \`out_buf\` must be a valid, writable, non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn spina_kernel_snapshot(
    handle: *mut SpinaKernelHandle,
    out_buf: *mut SpinaBuf,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || out_buf.is_null() {
            return -1;
        }
        let state = &*(handle as *const KernelState);
        let payload = if state.open { b"{\\"open\\":true}".to_vec() } else { b"{\\"open\\":false}".to_vec() };
        *out_buf = vec_to_buf(payload);
        0
    }))
    .unwrap_or(-1)
}

/// # Safety
/// - \`handle\` must be a live handle returned by \`spina_kernel_open\` and not yet closed.
/// - \`out_buf\` must be a valid, writable, non-null pointer.
#[no_mangle]
pub unsafe extern "C" fn spina_kernel_poll_effects(
    handle: *mut SpinaKernelHandle,
    _max_items: u32,
    out_buf: *mut SpinaBuf,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || out_buf.is_null() {
            return -1;
        }
        *out_buf = empty_buf();
        0
    }))
    .unwrap_or(-1)
}

/// # Safety
/// - \`handle\` must be null or a live handle returned by \`spina_kernel_open\` and closed at most once.
#[no_mangle]
pub unsafe extern "C" fn spina_kernel_close(handle: *mut SpinaKernelHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            drop(Box::from_raw(handle as *mut KernelState));
        }
    }));
}

/// # Safety
/// - \`buf\` must have been produced by this library's allocator (or have \`ptr == null\` / \`cap == 0\`) and freed at most once.
#[no_mangle]
pub unsafe extern "C" fn spina_buf_free(buf: SpinaBuf) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !buf.ptr.is_null() && buf.cap > 0 {
            drop(Vec::from_raw_parts(buf.ptr, buf.len, buf.cap));
        }
    }));
}
`;

function mkdirTracked(targetDir, dirPath, createdDirs) {
  const missing = [];
  let cur = path.resolve(dirPath);
  const root = path.resolve(targetDir);
  while (cur !== root && cur.startsWith(root + path.sep) && !fs.existsSync(cur)) { missing.push(cur); cur = path.dirname(cur); }
  if (!fs.existsSync(root)) missing.push(root);
  for (const d of missing.reverse()) {
    try { fs.mkdirSync(d); if (createdDirs) createdDirs.push(d); } catch (err) { if (!err || err.code !== 'EEXIST') throw err; }
  }
}

function writeIfMissing(repoRoot, absPath, content, created = null, createdDirs = null) {
  const safe = assertNoSymlinkEscape(repoRoot, absPath);
  mkdirTracked(repoRoot, path.dirname(safe), createdDirs);
  let fd;
  try {
    fd = fs.openSync(safe, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW ?? 0), 0o644);
  } catch (err) {
    if (err && err.code === 'EEXIST') return;
    throw err;
  }
  if (created) created.push(safe);
  try { fs.writeFileSync(fd, content, 'utf8'); } finally { fs.closeSync(fd); }
}

function defaultTokensDoc() {
  return {
    $schema: 'https://tr.designtokens.org/format/2025.10',
    space: { xs: { $value: '4px', $type: 'dimension' }, sm: { $value: '8px', $type: 'dimension' }, md: { $value: '16px', $type: 'dimension' }, lg: { $value: '24px', $type: 'dimension' } },
    radius: { sm: { $value: '6px', $type: 'dimension' }, md: { $value: '12px', $type: 'dimension' } },
    shadow: { sm: { $value: '2px', $type: 'dimension' } },
    fontSize: { body: { $value: '14px', $type: 'dimension' }, title: { $value: '20px', $type: 'dimension' } },
    motion: { fast: { $value: '150ms', $type: 'duration' }, base: { $value: '240ms', $type: 'duration' } },
    color: {
      light: { background: { $value: '#FFFFFF', $type: 'color' }, onBackground: { $value: '#141414', $type: 'color' }, primary: { $value: '#0B57D0', $type: 'color' }, onPrimary: { $value: '#FFFFFF', $type: 'color' }, surface: { $value: '#F5F7FA', $type: 'color' }, onSurface: { $value: '#1E242B', $type: 'color' } },
      dark: { background: { $value: '#101317', $type: 'color' }, onBackground: { $value: '#F0F3F7', $type: 'color' }, primary: { $value: '#7CACF8', $type: 'color' }, onPrimary: { $value: '#062E6F', $type: 'color' }, surface: { $value: '#1B2027', $type: 'color' }, onSurface: { $value: '#E2E7EE', $type: 'color' } },
    },
  };
}

const defaultSchemaDoc = () => ({ schema_version: 1, settings: { autoSyncEnabled: { owner: 'core', type: 'bool', default: true }, sidebarExpanded: { owner: 'shell', type: 'bool', default: true }, telemetrySampleRate: { owner: 'core', type: 'float', default: 1.0 } } });
const defaultI18nEn = (appName) => ({ 'app.greeting': { $leaf: true, description: 'Primary greeting', value: `Welcome to ${appName}, {user}!` }, 'app.title': { $leaf: true, description: 'Application display name', value: appName }, 'status.ready': { $leaf: true, description: 'Idle status label', value: 'Ready' } });
const defaultI18nZh = (appName) => ({ 'app.greeting': { $leaf: true, description: 'Primary greeting', value: `欢迎使用 ${appName}，{user}！` }, 'app.title': { $leaf: true, description: 'Application display name', value: appName }, 'status.ready': { $leaf: true, description: 'Idle status label', value: '就绪' } });

function scaffoldPlatformExtras(targetDir, config, created = null, createdDirs = null) {
  const platforms = new Set(config.platforms);
  const p = resolvePaths(config);
  if (config.archetype === 'inproc' && config.core.audio_rt) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, p.core_rt, 'src', 'lib.rs'),
      [
        '#![no_std]',
        '#![deny(clippy::panic, clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::integer_division)]',
        '',
        '/// Panic-free RT audio callback entrypoint (zero catch_unwind).',
        'pub fn spina_rt_process(samples: &mut [f32]) {',
        '    for s in samples.iter_mut() {',
        '        *s = s.clamp(-1.0, 1.0);',
        '    }',
        '}',
        '',
      ].join('\n'),
      created, createdDirs,
    );
    if (platforms.has('harmony')) {
      writeIfMissing(
        targetDir,
        path.join(targetDir, p.harmony, 'native', 'ohaudio_bridge.cpp'),
        '#include <ohaudio/native_audiostreambuilder.h>\n// C++ NDK OHAudio RT bypass calling Rust extern "C" SPSC buffer.\nvoid spina_setup_ohaudio(OH_AudioStreamBuilder *b, OH_AudioRenderer_Callbacks cb, void *ctx) { OH_AudioStreamBuilder_SetRendererCallback(b, cb, ctx); }\n',
        created, createdDirs,
      );
    }
    if (platforms.has('web')) {
      writeIfMissing(
        targetDir,
        path.join(targetDir, p.web, 'src', 'spina-audio-worklet.ts'),
        '// Zero-DOM AudioWorklet processor backed by wasm32-unknown-unknown core-rt.\ndeclare class AudioWorkletProcessor { process(inputs: Float32Array[][], outputs: Float32Array[][]): boolean; }\ndeclare function registerProcessor(name: string, ctor: new () => AudioWorkletProcessor): void;\nclass SpinaAudioProcessor extends AudioWorkletProcessor { override process(): boolean { return true; } }\nregisterProcessor("spina-rt", SpinaAudioProcessor);\n',
        created, createdDirs,
      );
    }
    if (platforms.has('linux')) {
      writeIfMissing(
        targetDir,
        path.join(targetDir, p.linux, 'src', 'audio_pipewire.rs'),
        '// Linux RT audio runs on pipewire-rs StreamListener::process (never glib::timeout_add*).\n',
        created, createdDirs,
      );
    }
  }

  if (config.archetype === 'daemon' && config.core.macos_unified_tcc && platforms.has('macos')) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, 'packaging', 'macos-tcc', 'README.md'),
      `# macOS-Only Unified TCC Packaging Adapter\n\nLoads \`lib${config.app_name}d.dylib\` via \`dlopen\` on macOS daemon builds only.\nNever link into iOS, Android, HarmonyOS, Windows, Linux, or Web targets.\n`,
      created, createdDirs,
    );
  }

  if (platforms.has('harmony')) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, p.harmony, 'entry', 'src', 'main', 'ets', 'dto', 'AppStateDTO.ets'),
      '@Sendable\nexport interface AppStateDTO {\n  readonly ready: boolean;\n}\n',
      created, createdDirs,
    );
  }

  // Ensure declared wiring command exists in at least one shell file.
  const boot = platforms.has('web') ? [`${p.web}/src/app.ts`, 'export function bootApp(): string { return "spina.ping"; }\n']
    : (platforms.has('macos') || platforms.has('ios')) ? [`${p.apple}/Sources/AppBoot.swift`, 'public func bootApp() -> String { "spina.ping" }\n']
    : platforms.has('android') ? [`${p.android}/src/AppBoot.kt`, 'fun bootApp(): String = "spina.ping"\n']
    : platforms.has('linux') ? [`${p.linux}/src/app.rs`, 'pub fn boot_app() -> &\'static str { "spina.ping" }\n']
    : platforms.has('windows') ? [`${p.windows}/AppBoot.cs`, 'public static class AppBoot { public static string Boot() => "spina.ping"; }\n']
    : platforms.has('harmony') ? [`${p.harmony}/entry/src/main/ets/AppBoot.ets`, 'export function bootApp(): string { return "spina.ping"; }\n']
    : platforms.has('tui') ? [`${p.tui}/internal/app/boot.go`, 'package app\n\nconst PingCommand = "spina.ping"\n'] : null;
  if (boot) writeIfMissing(targetDir, path.join(targetDir, boot[0]), boot[1], created, createdDirs);
}

export function initProject(targetDir, opts) {
  if (opts.all && opts.platforms && opts.platforms.length > 0) {
    return { ok: false, errors: ['--all and --platforms are mutually exclusive'] };
  }
  const existingToml = path.join(targetDir, 'spina.toml');
  let reuseConfig = null;
  if (fs.existsSync(existingToml)) {
    const existing = loadSpinaConfig(targetDir);
    if (!existing.ok) return { ok: false, errors: existing.errors };
    reuseConfig = existing.config;
  }
  const archetype = opts.archetype ?? reuseConfig?.archetype ?? 'inproc';
  const platforms = opts.all
    ? [...ALL_PLATFORMS]
    : opts.platforms && opts.platforms.length > 0
      ? opts.platforms
      : reuseConfig ? [...reuseConfig.platforms] : [...DEFAULT_PLATFORMS];
  const raw = {
    schema_version: SPINA_SCHEMA_VERSION,
    app_name: opts.name,
    archetype,
    platforms,
    core: {},
    contracts: { tokens: opts.tokens ?? reuseConfig?.contracts.tokens ?? 'dtcg', i18n: opts.i18n ?? reuseConfig?.contracts.i18n ?? 'json', schema: opts.schema ?? reuseConfig?.contracts.schema ?? 'json-lossless' },
    guards: { leak_patterns_ref: DEFAULT_LEAK_PATTERNS_REF },
  };
  if (opts.bridge !== undefined) raw.core.bridge = opts.bridge;
  if (opts.audioRt !== undefined) raw.core.audio_rt = opts.audioRt;
  if (opts.transport !== undefined) raw.core.transport = opts.transport;
  if (opts.macosUnifiedTcc !== undefined) raw.core.macos_unified_tcc = opts.macosUnifiedTcc;
  if (opts.timelineDiff !== undefined) raw.core.timeline_diff = opts.timelineDiff;
  if (opts.adaptive) {
    raw.adaptive = { enabled: true, contract: DEFAULT_ADAPTIVE_CONTRACT_PATH, compact_height_max: DEFAULT_COMPACT_HEIGHT_MAX };
    raw.viewports = Object.fromEntries(platforms.filter((p) => Object.hasOwn(DEFAULT_VIEWPORTS, p)).map((p) => [p, [...DEFAULT_VIEWPORTS[p]]]));
  }

  const validated = validateAndExpandConfig(raw);
  if (!validated.ok) return { ok: false, errors: validated.errors };
  if (reuseConfig) {
    const ec = reuseConfig;
    const reqPlatforms = opts.all || (opts.platforms && opts.platforms.length > 0);
    if (ec.app_name !== opts.name || (opts.archetype && ec.archetype !== opts.archetype)
      || (reqPlatforms && ec.platforms.join(',') !== validated.config.platforms.join(','))
      || (opts.tokens !== undefined && ec.contracts.tokens !== opts.tokens)
      || (opts.i18n !== undefined && ec.contracts.i18n !== opts.i18n)
      || (opts.schema !== undefined && ec.contracts.schema !== opts.schema)
      || (opts.audioRt !== undefined && ec.core.audio_rt !== opts.audioRt)
      || (opts.bridge !== undefined && ec.core.bridge !== opts.bridge)
      || (opts.transport !== undefined && ec.core.transport !== opts.transport)
      || (opts.macosUnifiedTcc !== undefined && ec.core.macos_unified_tcc !== opts.macosUnifiedTcc)
      || (opts.timelineDiff !== undefined && ec.core.timeline_diff !== opts.timelineDiff)
      || (opts.adaptive !== undefined && ec.adaptive.enabled !== Boolean(opts.adaptive))) {
      return { ok: false, errors: ['Re-init flags conflict with existing spina.toml'] };
    }
  }
  const config = reuseConfig ?? validated.config;
  if (opts.dryRun) {
    const p = resolvePaths(config);
    const planned = ['spina.toml', 'contracts/schema_v1.json', 'contracts/surfaces.json', 'contracts/brand.json'];
    if (config.contracts.tokens === 'dtcg' || config.contracts.tokens === 'dtcg-extended') planned.push('contracts/tokens.json');
    if (config.contracts.i18n === 'json') planned.push('contracts/i18n/en.json', 'contracts/i18n/zh-Hans.json');
    if (config.adaptive?.enabled) planned.push(config.adaptive.contract);
    if (config.archetype === 'inproc') planned.push(`${p.core}/src/lib.rs`);
    else planned.push(`${p.daemon}/go.mod`, `${p.daemon}/internal/service/ping/ping.go`, `${p.daemon}/internal/gateway/http.go`);
    if (config.archetype === 'inproc' && config.core.audio_rt) planned.push(`${p.core_rt}/src/lib.rs`);
    if (config.archetype === 'daemon' && config.core.macos_unified_tcc && config.platforms.includes('macos')) planned.push('packaging/macos-tcc/README.md');
    return { ok: true, dry_run: true, config, planned_files: planned.sort(), generated_count: 0, targetDir };
  }
  const created = [];
  const createdDirs = [];
  const rollback = () => {
    const rbErrs = [];
    for (const f of created.reverse()) {
      try { const safe = assertNoSymlinkEscape(targetDir, f); fs.rmSync(safe, { force: true }); } catch (err) { rbErrs.push(`rollback failed removing ${f}: ${err.message}`); }
    }
    for (const d of createdDirs.reverse()) {
      try { const safe = assertNoSymlinkEscape(targetDir, d); fs.rmdirSync(safe); } catch {}
    }
    return rbErrs;
  };

  try {
    mkdirTracked(targetDir, targetDir, createdDirs);
    writeIfMissing(targetDir, path.join(targetDir, 'spina.toml'), formatSpinaToml(config), created, createdDirs);
    if (config.contracts.tokens === 'dtcg' || config.contracts.tokens === 'dtcg-extended') {
      writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'tokens.json'), JSON.stringify(defaultTokensDoc(), null, 2) + '\n', created, createdDirs);
    }
    writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'schema_v1.json'), JSON.stringify(defaultSchemaDoc(), null, 2) + '\n', created, createdDirs);
    writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'surfaces.json'), JSON.stringify({ commands: ['spina.ping'] }, null, 2) + '\n', created, createdDirs);
    writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'brand.json'), JSON.stringify({ forbidden_terms: [], allow_masks: [], allow_paths: [] }, null, 2) + '\n', created, createdDirs);
    if (config.adaptive?.enabled) {
      writeIfMissing(targetDir, path.join(targetDir, config.adaptive.contract), JSON.stringify(defaultAdaptiveDoc(config.platforms, config.adaptive.compact_height_max), null, 2) + '\n', created, createdDirs);
    }
    if (config.contracts.i18n === 'json') {
      writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'i18n', 'en.json'), JSON.stringify(defaultI18nEn(config.app_name), null, 2) + '\n', created, createdDirs);
      writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'i18n', 'zh-Hans.json'), JSON.stringify(defaultI18nZh(config.app_name), null, 2) + '\n', created, createdDirs);
    }

    const p = resolvePaths(config);
    if (config.archetype === 'inproc') {
      const libSrc = config.core.bridge === 'cabi-bytes'
        ? CABI_CORE_LIB_RS
        : '// Control-plane reducer crate (UniFFI profile).\npub fn handle_command(cmd: &str) -> &str { if cmd == "spina.ping" { "pong" } else { "unknown" } }\n';
      writeIfMissing(targetDir, path.join(targetDir, p.core, 'src', 'lib.rs'), libSrc, created, createdDirs);
    } else {
      writeIfMissing(targetDir, path.join(targetDir, p.daemon, 'go.mod'), `module example.com/${config.app_name}/daemon\n\ngo 1.23\n`, created, createdDirs);
      writeIfMissing(targetDir, path.join(targetDir, p.daemon, 'internal', 'service', 'ping', 'ping.go'), 'package ping\n\nconst Command = "spina.ping"\n', created, createdDirs);
      writeIfMissing(targetDir, path.join(targetDir, p.daemon, 'internal', 'gateway', 'http.go'), `package gateway\n\nimport "example.com/${config.app_name}/daemon/internal/service/ping"\n\nfunc PingCommand() string { return ping.Command }\n`, created, createdDirs);
    }

    scaffoldPlatformExtras(targetDir, config, created, createdDirs);
  } catch (err) {
    return { ok: false, errors: [err.message, ...rollback()] };
  }
  const gen = runGen(targetDir);
  if (!gen.ok) return { ok: false, errors: [...gen.errors, ...rollback()] };
  return { ok: true, config, generated_count: gen.count, targetDir };
}

export function addPlatforms(repoRoot, newPlatforms, { configPath = null } = {}) {
  if (!newPlatforms || newPlatforms.length === 0) {
    return { ok: false, errors: ['Specify at least one platform to add'] };
  }
  const cfgResult = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgResult.ok) return { ok: false, errors: cfgResult.errors };
  for (const p of newPlatforms) {
    if (!ALL_SURFACES.includes(p)) {
      return { ok: false, errors: [`Unknown platform "${p}" (allowed: ${ALL_SURFACES.join(', ')})`] };
    }
  }
  const addingMacos = newPlatforms.includes('macos') && !cfgResult.config.platforms.includes('macos');
  const merged = ALL_SURFACES.filter((p) => cfgResult.config.platforms.includes(p) || newPlatforms.includes(p));
  const cfgRel = configFileRel(cfgResult.config);
  const tomlPath = path.join(repoRoot, cfgRel);
  let prevToml;
  try {
    assertNoSymlinkEscape(repoRoot, tomlPath);
    prevToml = fs.readFileSync(tomlPath, 'utf8');
  } catch (err) {
    return { ok: false, errors: [err.message] };
  }
  const hasExplicitTcc = cfgResult.config._explicitTcc === true || /^\s*macos_unified_tcc\s*=/m.test(prevToml);
  const nextViewports = { ...(cfgResult.config.viewports ?? {}) };
  if (cfgResult.config.adaptive?.enabled) {
    for (const pl of newPlatforms) {
      if (!Object.hasOwn(nextViewports, pl) && Object.hasOwn(DEFAULT_VIEWPORTS, pl)) {
        nextViewports[pl] = [...DEFAULT_VIEWPORTS[pl]];
      }
    }
    if (newPlatforms.some((pl) => pl === 'android' || pl === 'harmony')) {
      try {
        const adpDoc = loadAdaptiveContract(repoRoot, cfgResult.config);
        const low = adpDoc.tiers.find((t) => t.min_touch_target < 48);
        if (low) {
          const cPath = cfgResult.config.adaptive.contract ?? DEFAULT_ADAPTIVE_CONTRACT_PATH;
          return { ok: false, errors: [`Cannot add android/harmony: ${cPath} tier "${low.id}" has min_touch_target=${low.min_touch_target} (< 48). Raise min_touch_target to >= 48 in ${cPath} before adding android/harmony.`] };
        }
      } catch (err) {
        return { ok: false, errors: [err.message] };
      }
    }
  }
  const nextModality = { ...(cfgResult.config.modality ?? {}) };
  for (const p of merged) {
    if (!Object.hasOwn(nextModality, p)) nextModality[p] = DEFAULT_PLATFORM_MODALITY[p];
  }
  const updated = copyConfigFlags(cfgResult.config, {
    ...cfgResult.config,
    platforms: merged,
    modality: nextModality,
    viewports: nextViewports,
    core: {
      ...cfgResult.config.core,
      macos_unified_tcc: cfgResult.config.archetype === 'daemon' && addingMacos && !hasExplicitTcc ? true : cfgResult.config.core.macos_unified_tcc,
    },
  }, { _explicitTcc: hasExplicitTcc });
  const created = [];
  const createdDirs = [];
  const rollback = () => {
    const rbErrors = [];
    try { writeFileAtomicExcl(assertNoSymlinkEscape(repoRoot, tomlPath), prevToml); } catch (err) { rbErrors.push(`rollback failed restoring spina.toml: ${err.message}`); }
    for (const f of created.reverse()) { try { fs.rmSync(assertNoSymlinkEscape(repoRoot, f), { force: true }); } catch (err) { rbErrors.push(`rollback failed removing ${f}: ${err.message}`); } }
    for (const d of createdDirs.reverse()) { try { fs.rmdirSync(assertNoSymlinkEscape(repoRoot, d)); } catch {} }
    return rbErrors;
  };
  try {
    writeFileAtomicExcl(tomlPath, formatSpinaToml(updated));
    scaffoldPlatformExtras(repoRoot, updated, created, createdDirs);
    const gen = runGen(repoRoot, { configPath });
    if (!gen.ok) return { ok: false, errors: [...gen.errors, ...rollback()] };
    return { ok: true, platforms: merged, generated_count: gen.count };
  } catch (err) {
    return { ok: false, errors: [err.message, ...rollback()] };
  }
}

export function removePlatforms(repoRoot, targetPlatforms, { configPath = null } = {}) {
  if (!targetPlatforms || targetPlatforms.length === 0) {
    return { ok: false, errors: ['Specify at least one platform to remove'] };
  }
  const cfgResult = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgResult.ok) return { ok: false, errors: cfgResult.errors };
  const config = cfgResult.config;
  const cfgRel = configFileRel(config);
  const cDirRel = contractsDirRel(config);
  for (const pl of targetPlatforms) {
    if (!ALL_SURFACES.includes(pl)) return { ok: false, errors: [`Unknown platform "${pl}" (allowed: ${ALL_SURFACES.join(', ')})`] };
    if (!config.platforms.includes(pl)) return { ok: false, errors: [`Platform "${pl}" is not currently enabled`] };
  }
  const removeSet = new Set(targetPlatforms);
  const nextPlatforms = config.platforms.filter((pl) => !removeSet.has(pl));
  const isTccDep = config.archetype === 'daemon' && config.core.macos_unified_tcc && removeSet.has('macos') ? 1 : 0;

  // Reject removal if contracts/variances.json references any platform being removed (keeps variances valid).
  const varRel = `${cDirRel}/variances.json`;
  const varAbs = path.join(repoRoot, varRel);
  try {
    assertNoSymlinkEscape(repoRoot, varAbs);
  } catch (err) {
    return { ok: false, errors: [`${varRel}: ${err.message}`] };
  }
  const varLoaded = readJsonSafe(varAbs, varRel, { requireObject: true, rejectDuplicateKeys: true, allowMissing: true });
  if (!varLoaded.ok) {
    return { ok: false, errors: [`Cannot safely remove platforms: ${varLoaded.error}`] };
  }
  if (!varLoaded.missing && Array.isArray(varLoaded.value.variances)) {
    const offending = varLoaded.value.variances
      .filter((v) => isPlainObject(v) && typeof v.platform === 'string' && removeSet.has(v.platform))
      .map((v) => `${typeof v.id === 'string' ? `"${v.id}"` : '(unnamed)'} (${v.platform})`);
    if (offending.length > 0) {
      return {
        ok: false,
        errors: [`Cannot remove platform(s) referenced by ${varRel}: ${offending.join(', ')}. Update or remove those variance entries first.`],
      };
    }
  }

  // Detect local edits on generated files that will become obsolete upon removal.
  let hasLocalEdits = 0;
  const localEditFiles = [];
  const nextViewports = { ...(config.viewports ?? {}) };
  const nextUiSurfaces = { ...(config.ui_surfaces ?? {}) };
  const nextRenderers = { ...(config.renderers ?? {}) };
  const nextTargets = { ...(config.targets ?? {}) };
  const nextModality = { ...(config.modality ?? {}) };
  for (const pl of removeSet) {
    delete nextModality[pl];
    delete nextViewports[pl];
    delete nextUiSurfaces[pl];
    delete nextRenderers[pl];
    if (pl === 'linux') delete nextTargets.linux;
  }
  const updated = copyConfigFlags(config, {
    ...config,
    platforms: nextPlatforms,
    modality: nextModality,
    viewports: nextViewports,
    ui_surfaces: nextUiSurfaces,
    renderers: nextRenderers,
    targets: nextTargets,
  }, { _hasTargetsSec: config._hasTargetsSec && !removeSet.has('linux') });

  if (nextPlatforms.length > 0 && isTccDep === 0) {
    try {
      const nextBundle = buildAllArtifacts(repoRoot, updated);
      const nextSet = new Set(nextBundle.outputs.map((o) => o.relPath));
      const prevCfg = nextBundle.previousPaths ? { paths: nextBundle.previousPaths } : null;
      for (const [oldRel, lockedSha] of Object.entries(nextBundle.previousGeneratedMap)) {
        if (nextSet.has(oldRel)) continue;
        if (!isManagedOutputPath(oldRel, config) && !isManagedOutputPath(oldRel, prevCfg)) continue;
        const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, oldRel));
        let st;
        try { st = fs.lstatSync(abs); } catch (err) { if (err && err.code === 'ENOENT') continue; throw err; }
        if (!st.isFile()) { hasLocalEdits = 1; localEditFiles.push(oldRel); continue; }
        if (typeof lockedSha !== 'string' || sha256File(abs) !== lockedSha) { hasLocalEdits = 1; localEditFiles.push(oldRel); }
      }
    } catch (err) {
      return { ok: false, errors: [err.message] };
    }
  }

  const code = canRemovePlatform(nextPlatforms.length, isTccDep, hasLocalEdits);
  if (code === REMOVE_PLATFORM_CODES.ERR_LAST_PLATFORM) return { ok: false, code, errors: ['Cannot remove the last remaining platform'] };
  if (code === REMOVE_PLATFORM_CODES.ERR_MACOS_TCC_DEP) return { ok: false, code, errors: ['Cannot remove "macos" while archetype = "daemon" and core.macos_unified_tcc = true'] };
  if (code === REMOVE_PLATFORM_CODES.ERR_LOCAL_EDITS) return { ok: false, code, errors: [`Refusing to remove platforms with locally edited generated file(s): ${localEditFiles.join(', ')}`] };

  const tomlPath = path.join(repoRoot, cfgRel);
  let prevToml;
  try {
    assertNoSymlinkEscape(repoRoot, tomlPath);
    prevToml = fs.readFileSync(tomlPath, 'utf8');
    writeFileAtomicExcl(tomlPath, formatSpinaToml(updated));
    const gen = runGen(repoRoot, { configPath });
    if (!gen.ok) {
      writeFileAtomicExcl(tomlPath, prevToml);
      return { ok: false, errors: gen.errors };
    }
    return { ok: true, removed: [...removeSet], platforms: nextPlatforms, generated_count: gen.count };
  } catch (err) {
    if (prevToml !== undefined) { try { writeFileAtomicExcl(tomlPath, prevToml); } catch {} }
    return { ok: false, errors: [err.message] };
  }
}

export function initAdaptive(repoRoot, { compactHeightMax = null, configPath = null } = {}) {
  const cfgResult = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgResult.ok) return { ok: false, errors: cfgResult.errors };
  const config = cfgResult.config;
  const cfgRel = configFileRel(config);
  const cDirRel = contractsDirRel(config);
  const chm = compactHeightMax ?? config.adaptive?.compact_height_max ?? DEFAULT_COMPACT_HEIGHT_MAX;
  if (!Number.isInteger(chm) || chm < 240 || chm > 720) {
    return { ok: false, errors: [`compact_height_max must be an integer in [240, 720] (got ${compactHeightMax})`] };
  }
  const contractRel = config.adaptive?.contract ?? `${cDirRel}/adaptive.json`;
  const contractAbs = path.join(repoRoot, contractRel);
  try { assertNoSymlinkEscape(repoRoot, contractAbs); } catch (err) { return { ok: false, errors: [err.message] }; }

  const nextViewports = { ...(config.viewports ?? {}) };
  for (const pl of config.platforms) {
    if (!Object.hasOwn(nextViewports, pl) && Object.hasOwn(DEFAULT_VIEWPORTS, pl)) {
      nextViewports[pl] = [...DEFAULT_VIEWPORTS[pl]];
    }
  }
  const updated = copyConfigFlags(config, {
    ...config,
    adaptive: { enabled: true, contract: contractRel, compact_height_max: chm },
    viewports: nextViewports,
  }, { _hasAdaptiveSec: true });
  Object.defineProperty(updated.adaptive, 'compact_height_max_explicit', { value: compactHeightMax !== null });

  const contractExisted = fs.existsSync(contractAbs);
  if (contractExisted) {
    try { loadAdaptiveContract(repoRoot, updated); }
    catch (err) { return { ok: false, errors: [`Existing ${contractRel} is invalid; refusing to overwrite: ${err.message}`] }; }
  }

  const tomlPath = path.join(repoRoot, cfgRel);
  let prevToml;
  const created = [];
  const createdDirs = [];
  try {
    prevToml = fs.readFileSync(tomlPath, 'utf8');
    if (!contractExisted) {
      writeIfMissing(repoRoot, contractAbs, JSON.stringify(defaultAdaptiveDoc(updated.platforms, chm), null, 2) + '\n', created, createdDirs);
    }
    writeFileAtomicExcl(tomlPath, formatSpinaToml(updated));
    const gen = runGen(repoRoot, { configPath });
    if (!gen.ok) {
      writeFileAtomicExcl(tomlPath, prevToml);
      for (const f of created.reverse()) fs.rmSync(f, { force: true });
      for (const d of createdDirs.reverse()) { try { fs.rmdirSync(d); } catch {} }
      return { ok: false, errors: gen.errors };
    }
    return { ok: true, contract: contractRel, compact_height_max: chm, viewports: nextViewports, generated_count: gen.count };
  } catch (err) {
    if (prevToml !== undefined) { try { writeFileAtomicExcl(tomlPath, prevToml); } catch {} }
    for (const f of created.reverse()) { try { fs.rmSync(f, { force: true }); } catch {} }
    return { ok: false, errors: [err.message] };
  }
}
