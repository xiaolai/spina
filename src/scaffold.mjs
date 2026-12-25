/**
 * `spina init <name>` and `spina add-platform <p...>` scaffolders (Decision #398).
 * Zero prompts, orthogonal options, rock-solid defaults.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_PLATFORMS,
  DEFAULT_LEAK_PATTERNS_REF,
  DEFAULT_PLATFORMS,
  SPINA_SCHEMA_VERSION,
} from './constants.mjs';
import { loadSpinaConfig, validateAndExpandConfig } from './config.mjs';
import { formatSpinaToml, assertNoSymlinkEscape } from './hash.mjs';
import { runGen } from './gen.mjs';
import { writeFileAtomicExcl } from './utils.mjs';

function writeIfMissing(repoRoot, absPath, content, created = null) {
  const safe = assertNoSymlinkEscape(repoRoot, absPath);
  try {
    fs.lstatSync(safe);
    return;
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
  writeFileAtomicExcl(safe, content);
  if (created) created.push(safe);
}

function defaultTokensDoc() {
  return {
    $schema: 'https://tr.designtokens.org/format/2025.10',
    space: {
      xs: { $value: '4px', $type: 'dimension' },
      sm: { $value: '8px', $type: 'dimension' },
      md: { $value: '16px', $type: 'dimension' },
      lg: { $value: '24px', $type: 'dimension' },
    },
    radius: {
      sm: { $value: '6px', $type: 'dimension' },
      md: { $value: '12px', $type: 'dimension' },
    },
    shadow: {
      sm: { $value: '2px', $type: 'dimension' },
    },
    fontSize: {
      body: { $value: '14px', $type: 'dimension' },
      title: { $value: '20px', $type: 'dimension' },
    },
    motion: {
      fast: { $value: '150ms', $type: 'duration' },
      base: { $value: '240ms', $type: 'duration' },
    },
    color: {
      light: {
        background: { $value: '#FFFFFF', $type: 'color' },
        onBackground: { $value: '#141414', $type: 'color' },
        primary: { $value: '#0B57D0', $type: 'color' },
        onPrimary: { $value: '#FFFFFF', $type: 'color' },
        surface: { $value: '#F5F7FA', $type: 'color' },
        onSurface: { $value: '#1E242B', $type: 'color' },
      },
      dark: {
        background: { $value: '#101317', $type: 'color' },
        onBackground: { $value: '#F0F3F7', $type: 'color' },
        primary: { $value: '#7CACF8', $type: 'color' },
        onPrimary: { $value: '#062E6F', $type: 'color' },
        surface: { $value: '#1B2027', $type: 'color' },
        onSurface: { $value: '#E2E7EE', $type: 'color' },
      },
    },
  };
}

function defaultSchemaDoc() {
  return {
    schema_version: 1,
    settings: {
      autoSyncEnabled: { owner: 'core', type: 'bool', default: true },
      sidebarExpanded: { owner: 'shell', type: 'bool', default: true },
      telemetrySampleRate: { owner: 'core', type: 'float', default: 1.0 },
    },
  };
}

function defaultI18nEn(appName) {
  return {
    'app.greeting': { $leaf: true, description: 'Primary greeting', value: `Welcome to ${appName}, {user}!` },
    'app.title': { $leaf: true, description: 'Application display name', value: appName },
    'status.ready': { $leaf: true, description: 'Idle status label', value: 'Ready' },
  };
}

function defaultI18nZh(appName) {
  return {
    'app.greeting': { $leaf: true, description: 'Primary greeting', value: `欢迎使用 ${appName}，{user}！` },
    'app.title': { $leaf: true, description: 'Application display name', value: appName },
    'status.ready': { $leaf: true, description: 'Idle status label', value: '就绪' },
  };
}

function scaffoldPlatformExtras(targetDir, config, created = null) {
  const platforms = new Set(config.platforms);
  if (config.archetype === 'inproc' && config.core.audio_rt) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, 'core-rt', 'src', 'lib.rs'),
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
      created,
    );
    if (platforms.has('harmony')) {
      writeIfMissing(
        targetDir,
        path.join(targetDir, 'harmony', 'native', 'ohaudio_bridge.cpp'),
        '#include <ohaudio/native_audiostreambuilder.h>\n// C++ NDK OHAudio RT bypass calling Rust extern "C" SPSC buffer.\nOH_AudioStreamBuilder *spina_builder = nullptr;\n',
        created,
      );
    }
    if (platforms.has('web')) {
      writeIfMissing(
        targetDir,
        path.join(targetDir, 'web', 'src', 'spina-audio-worklet.ts'),
        '// Zero-DOM AudioWorklet processor backed by wasm32-unknown-unknown core-rt.\nexport const WORKLET_NAME = "spina-rt";\n',
        created,
      );
    }
    if (platforms.has('linux')) {
      writeIfMissing(
        targetDir,
        path.join(targetDir, 'linux', 'src', 'audio_pipewire.rs'),
        '// Linux RT audio runs on pipewire-rs StreamListener::process (never glib::timeout_add*).\n',
        created,
      );
    }
  }

  if (config.archetype === 'daemon' && config.core.macos_unified_tcc && platforms.has('macos')) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, 'packaging', 'macos-tcc', 'README.md'),
      `# macOS-Only Unified TCC Packaging Adapter\n\nLoads \`lib${config.app_name}d.dylib\` via \`dlopen\` on macOS daemon builds only.\nNever link into iOS, Android, HarmonyOS, Windows, Linux, or Web targets.\n`,
      created,
    );
  }

  if (platforms.has('harmony')) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, 'harmony', 'entry', 'src', 'main', 'ets', 'dto', 'AppStateDTO.ets'),
      '@Sendable\nexport interface AppStateDTO {\n  readonly ready: boolean;\n}\n',
      created,
    );
  }

  // Ensure declared wiring command exists in at least one shell file.
  if (platforms.has('web')) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, 'web', 'src', 'app.ts'),
      'export function bootApp(): string {\n  return "spina.ping";\n}\n',
      created,
    );
  } else if (platforms.has('macos') || platforms.has('ios')) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, 'apple', 'Sources', 'AppBoot.swift'),
      'public func bootApp() -> String { "spina.ping" }\n',
      created,
    );
  } else if (platforms.has('android')) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, 'android', 'src', 'AppBoot.kt'),
      'fun bootApp(): String = "spina.ping"\n',
      created,
    );
  } else if (platforms.has('linux')) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, 'linux', 'src', 'app.rs'),
      'pub fn boot_app() -> &\'static str { "spina.ping" }\n',
      created,
    );
  } else if (platforms.has('windows')) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, 'windows', 'AppBoot.cs'),
      'public static class AppBoot { public static string Boot() => "spina.ping"; }\n',
      created,
    );
  } else if (platforms.has('harmony')) {
    writeIfMissing(
      targetDir,
      path.join(targetDir, 'harmony', 'entry', 'src', 'main', 'ets', 'AppBoot.ets'),
      'export function bootApp(): string { return "spina.ping"; }\n',
      created,
    );
  }
}

function writeFileAtomic(repoRoot, absPath, content) {
  const safe = assertNoSymlinkEscape(repoRoot, absPath);
  const tmp = path.join(path.dirname(safe), `.spina-tmp-${process.pid}-${Date.now()}`);
  fs.writeFileSync(tmp, content, 'utf8');
  fs.renameSync(tmp, safe);
}

export function initProject(targetDir, opts) {
  if (opts.all && opts.platforms && opts.platforms.length > 0) {
    return { ok: false, errors: ['--all and --platforms are mutually exclusive'] };
  }
  const existingToml = path.join(targetDir, 'spina.toml');
  let reuseConfig = null;
  if (existingToml && fs.existsSync(existingToml)) {
    const existing = loadSpinaConfig(targetDir);
    if (!existing.ok) return { ok: false, errors: existing.errors };
    if (existing.config.app_name !== opts.name || (opts.archetype && existing.config.archetype !== opts.archetype)) {
      return { ok: false, errors: [`Directory already initialized with different app_name/archetype (${existing.config.app_name}/${existing.config.archetype})`] };
    }
    if ((opts.audioRt !== undefined && existing.config.core.audio_rt !== opts.audioRt)
      || (opts.bridge !== undefined && existing.config.core.bridge !== opts.bridge)
      || (opts.transport !== undefined && existing.config.core.transport !== opts.transport)
      || (opts.timelineDiff !== undefined && existing.config.core.timeline_diff !== opts.timelineDiff)) {
      return { ok: false, errors: ['Re-init flags conflict with existing spina.toml'] };
    }
    reuseConfig = existing.config;
  }
  const name = opts.name;
  const archetype = opts.archetype ?? 'inproc';
  const platforms = opts.all
    ? [...ALL_PLATFORMS]
    : opts.platforms && opts.platforms.length > 0
      ? opts.platforms
      : [...DEFAULT_PLATFORMS];

  const raw = {
    schema_version: SPINA_SCHEMA_VERSION,
    app_name: name,
    archetype,
    platforms,
    core: {},
    contracts: {
      tokens: opts.tokens ?? 'dtcg',
      i18n: opts.i18n ?? 'json',
      schema: opts.schema ?? 'json-lossless',
    },
    guards: {
      leak_patterns_ref: DEFAULT_LEAK_PATTERNS_REF,
    },
  };
  if (opts.bridge !== undefined) raw.core.bridge = opts.bridge;
  if (opts.audioRt !== undefined) raw.core.audio_rt = opts.audioRt;
  if (opts.transport !== undefined) raw.core.transport = opts.transport;
  if (opts.macosUnifiedTcc !== undefined) raw.core.macos_unified_tcc = opts.macosUnifiedTcc;
  if (opts.timelineDiff !== undefined) raw.core.timeline_diff = opts.timelineDiff;

  const validated = validateAndExpandConfig(raw);
  if (!validated.ok) {
    return { ok: false, errors: validated.errors };
  }
  const config = reuseConfig ?? validated.config;

  try {
    fs.mkdirSync(targetDir, { recursive: true });
    writeIfMissing(targetDir, path.join(targetDir, 'spina.toml'), formatSpinaToml(config));
    if (config.contracts.tokens === 'dtcg') {
      writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'tokens.json'), JSON.stringify(defaultTokensDoc(), null, 2) + '\n');
    }
    writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'schema_v1.json'), JSON.stringify(defaultSchemaDoc(), null, 2) + '\n');
    writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'surfaces.json'), JSON.stringify({ commands: ['spina.ping'] }, null, 2) + '\n');
    writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'brand.json'), JSON.stringify({ forbidden_terms: [], allow_masks: [], allow_paths: [] }, null, 2) + '\n');
    if (config.contracts.i18n === 'json') {
      writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'i18n', 'en.json'), JSON.stringify(defaultI18nEn(config.app_name), null, 2) + '\n');
      writeIfMissing(targetDir, path.join(targetDir, 'contracts', 'i18n', 'zh-Hans.json'), JSON.stringify(defaultI18nZh(config.app_name), null, 2) + '\n');
    }

    if (config.archetype === 'inproc') {
      writeIfMissing(
        targetDir,
        path.join(targetDir, 'core', 'src', 'lib.rs'),
        '// Control-plane reducer crate (catch_unwind mandatory at extern "C" boundaries only).\npub fn handle_command(cmd: &str) -> &str { if cmd == "spina.ping" { "pong" } else { "unknown" } }\n',
      );
    } else {
      writeIfMissing(targetDir, path.join(targetDir, 'daemon', 'go.mod'), `module example.com/${config.app_name}/daemon\n\ngo 1.23\n`);
      writeIfMissing(
        targetDir,
        path.join(targetDir, 'daemon', 'internal', 'service', 'ping', 'ping.go'),
        'package ping\n\nconst Command = "spina.ping"\n',
      );
      writeIfMissing(
        targetDir,
        path.join(targetDir, 'daemon', 'internal', 'gateway', 'http.go'),
        `package gateway\n\nimport "example.com/${config.app_name}/daemon/internal/service/ping"\n\nfunc PingCommand() string { return ping.Command }\n`,
      );
    }

    scaffoldPlatformExtras(targetDir, config);
  } catch (err) {
    return { ok: false, errors: [err.message] };
  }
  const gen = runGen(targetDir);
  if (!gen.ok) return { ok: false, errors: gen.errors };
  return { ok: true, config, generated_count: gen.count, targetDir };
}

export function addPlatforms(repoRoot, newPlatforms) {
  if (!newPlatforms || newPlatforms.length === 0) {
    return { ok: false, errors: ['Specify at least one platform to add'] };
  }
  const cfgResult = loadSpinaConfig(repoRoot);
  if (!cfgResult.ok) return { ok: false, errors: cfgResult.errors };
  for (const p of newPlatforms) {
    if (!ALL_PLATFORMS.includes(p)) {
      return { ok: false, errors: [`Unknown platform "${p}" (allowed: ${ALL_PLATFORMS.join(', ')})`] };
    }
  }
  const addingMacos = newPlatforms.includes('macos') && !cfgResult.config.platforms.includes('macos');
  const merged = ALL_PLATFORMS.filter((p) => cfgResult.config.platforms.includes(p) || newPlatforms.includes(p));
  const updated = {
    ...cfgResult.config,
    platforms: merged,
    core: {
      ...cfgResult.config.core,
      macos_unified_tcc: cfgResult.config.archetype === 'daemon' && addingMacos ? true : cfgResult.config.core.macos_unified_tcc,
    },
  };
  const tomlPath = path.join(repoRoot, 'spina.toml');
  let prevToml;
  try {
    assertNoSymlinkEscape(repoRoot, tomlPath);
    prevToml = fs.readFileSync(tomlPath, 'utf8');
  } catch (err) {
    return { ok: false, errors: [err.message] };
  }
  const created = [];
  const rollback = () => {
    try { writeFileAtomicExcl(tomlPath, prevToml); } catch {}
    for (const f of created.reverse()) { try { fs.rmSync(f, { force: true }); } catch {} }
  };
  try {
    writeFileAtomicExcl(tomlPath, formatSpinaToml(updated));
    scaffoldPlatformExtras(repoRoot, updated, created);
    const gen = runGen(repoRoot);
    if (!gen.ok) {
      rollback();
      return { ok: false, errors: gen.errors };
    }
    return { ok: true, platforms: merged, generated_count: gen.count };
  } catch (err) {
    rollback();
    return { ok: false, errors: [err.message] };
  }
}
