/**
 * Canonical constants for Spina Phase 0 CLI MVP (Decision #398).
 * Single source of truth for schema enums, platforms, limits, and the fixed
 * 7-symbol `cabi-bytes` v1 C-ABI contract.
 */

export const SPINA_VERSION = '0.8.0';
export const SPINA_GENERATOR_ABI_REV = '1';
export const SPINA_SCHEMA_VERSION = 1;
export const LOCK_SCHEMA_VERSION = 2;
export const CABI_BYTES_ABI_VERSION = 1;

export const ALL_PLATFORMS = Object.freeze([
  'macos',
  'ios',
  'android',
  'harmony',
  'windows',
  'linux',
  'web',
  'tui',
]);

export const EXTRA_SURFACES = Object.freeze(['browser-mv3', 'cli']);
export const ALL_SURFACES = Object.freeze([...ALL_PLATFORMS, ...EXTRA_SURFACES]);

export const DEFAULT_PLATFORMS = Object.freeze(['macos', 'ios', 'android', 'web']);

export const ALLOWED_MODALITIES = Object.freeze(['gui', 'web', 'tui', 'headless']);
export const DEFAULT_PLATFORM_MODALITY = Object.freeze({
  macos: 'gui',
  ios: 'gui',
  android: 'gui',
  harmony: 'gui',
  windows: 'gui',
  linux: 'gui',
  web: 'web',
  tui: 'tui',
  'browser-mv3': 'web',
  cli: 'headless',
});

/** Opt-in UI/UX bookkeeping enums & defaults (Universal UI/UX Bookkeeping RFC v1.0). */
export const UI_TAXONOMY_CATEGORIES = Object.freeze([
  'visual_tokens',
  'structure_layout',
  'flow_interaction',
  'copy_a11y_input',
  'platform_variance',
]);
export const OS_BOUNDARY_ENUM = Object.freeze([
  'os_chrome_material',
  'os_permission_tcc',
  'os_windowing_tray',
  'os_safe_area_gesture',
  'os_ipc_transport',
  'modality_tui_no_pixel',
]);
export const TUI_EXEMPT_TOKEN_GROUPS = Object.freeze([
  'blur',
  'shadow',
  'shadows',
  'elevation',
  'radius',
  'radii',
  'easing',
  'raster_icon',
]);
export const JOURNAL_EVENT_KINDS = Object.freeze([
  'ui_change',
  'platform_closure',
  'platform_variance',
  'refactor_verified',
]);
export const SLA_TIER_DEFAULTS = Object.freeze({
  'P0-MVP': Object.freeze({ hard_days: 7, warn_days: 3, max_open_per_platform: 10 }),
  'P1-Consumer': Object.freeze({ hard_days: 14, warn_days: 7, max_open_per_platform: 25 }),
  'P2-Polish': Object.freeze({ hard_days: 30, warn_days: 14, max_open_per_platform: 50 }),
});
export const DEFAULT_MAX_PERMANENT_VARIANCES = 20;
export const MAX_TEMP_VARIANCE_REVIEW_DAYS = 90;

/** Content-addressed per-capability proof shard limits & banned ephemeral keys (W3 / Pillar 1). */
export const PROOF_SHARD_MAX_BYTES = 4095; // strict < 4 KB (4096 bytes)
export const PROOF_FILE_MAX_BYTES = 32768; // inclusive <= 32 KB
export const BANNED_PROOF_KEYS = Object.freeze([
  'timestamp',
  'generated_at',
  'updated_at',
  'created_at',
  'recorded_at',
  'mtime',
  'ran_at',
  'runner_head_sha',
  'runner_stdout_sha256',
  'stdout_sha256',
  'wall_time_ms',
  'duration_ms',
]);
export const PROOF_SHARD_STATUSES = Object.freeze([
  'verified',
  'untested',
  'pending',
  'unsupported',
  'inapplicable',
]);
export const PROOF_SHARD_RESULTS = Object.freeze([
  'pass',
  'fail',
  'untested',
  'pending',
  'not_applicable',
]);
export const PROOF_SHARD_OBLIGATIONS = Object.freeze([
  'required',
  'optional',
  'inapplicable',
]);
export const RECEIPT_STATUSES = Object.freeze([
  'pass',
  'fail',
  'untested',
  'pending',
  'inconclusive',
  'unavailable',
]);

export const ALLOWED_ARCHETYPES = Object.freeze(['inproc', 'daemon']);
export const ALLOWED_BRIDGES = Object.freeze(['cabi-bytes', 'uniffi']);
export const ALLOWED_ABI_PLATFORM_MODES = Object.freeze(['cabi-bytes', 'uniffi', 'native_port', 'none']);
export const ALLOWED_AUTHORITATIVE_LAYERS = Object.freeze(['core', 'kernel', 'shell']);
export const ALLOWED_CHECK_MODES = Object.freeze(['dev', 'pr', 'release']);
export const ALLOWED_TRANSPORTS = Object.freeze(['loopback-http', 'uds']);
export const ALLOWED_TIMELINE_DIFFS = Object.freeze(['none', 'vector-diff']);
export const ALLOWED_TOKENS = Object.freeze(['dtcg', 'dtcg-extended', 'none']);
export const ALLOWED_I18N = Object.freeze(['json', 'none']);
export const ALLOWED_PLACEHOLDER_STYLES = Object.freeze(['printf', 'named']);
export const ALLOWED_SCHEMAS = Object.freeze(['json-lossless', 'protobuf']);
export const ALLOWED_LINUX_TARGETS = Object.freeze(['rust', 'ts', 'go', 'none']);
export const CONTRACT_DOMAINS = Object.freeze([
  'tokens',
  'i18n',
  'adaptive',
  'abi',
  'schema',
  'variances',
]);
export const ALLOWED_CONSUMPTION_POLICIES = Object.freeze([
  'unprovisioned',
  'warn',
  'enforce',
]);

/** Adaptive multi-form-factor / foldable contract enums (v0.2.0). */
export const ADAPTIVE_SIZE_CLASSES = Object.freeze([
  'cover',
  'compact',
  'medium_fold',
  'expanded',
  'wide',
]);
export const ADAPTIVE_POSTURES = Object.freeze(['flat', 'tabletop', 'book']);
export const ADAPTIVE_DENSITIES = Object.freeze(['compact', 'regular', 'comfortable']);
export const ADAPTIVE_NAV_PATTERNS = Object.freeze([
  'bottom_bar_single_pane',
  'navigation_rail_two_pane',
  'split_view_two_pane',
  'permanent_sidebar_three_pane',
  'tabletop_top_stage_bottom_controls',
]);
export const DEFAULT_ADAPTIVE_CONTRACT_PATH = 'contracts/adaptive.json';
export const DEFAULT_COMPACT_HEIGHT_MAX = 480;

/** Canonical `cabi-bytes` v1 WASM32 function signatures (live-probed via rustc wasm32-unknown-unknown). */
export const CABI_BYTES_WASM_SIGNATURES = Object.freeze({
  spina_kernel_abi_version: Object.freeze({ params: Object.freeze([]), results: Object.freeze([0x7f]) }),
  spina_kernel_open: Object.freeze({ params: Object.freeze([0x7f, 0x7f, 0x7f, 0x7f]), results: Object.freeze([0x7f]) }),
  spina_kernel_dispatch: Object.freeze({ params: Object.freeze([0x7f, 0x7f, 0x7f, 0x7f]), results: Object.freeze([0x7f]) }),
  spina_kernel_snapshot: Object.freeze({ params: Object.freeze([0x7f, 0x7f]), results: Object.freeze([0x7f]) }),
  spina_kernel_poll_effects: Object.freeze({ params: Object.freeze([0x7f, 0x7f, 0x7f]), results: Object.freeze([0x7f]) }),
  spina_kernel_close: Object.freeze({ params: Object.freeze([0x7f]), results: Object.freeze([]) }),
  spina_buf_free: Object.freeze({ params: Object.freeze([0x7f]), results: Object.freeze([]) }),
});

/** Canonical 7-symbol fixed `cabi-bytes` v1 C-ABI surface. */
export const CABI_BYTES_SYMBOLS = Object.freeze([
  'spina_kernel_abi_version',
  'spina_kernel_open',
  'spina_kernel_dispatch',
  'spina_kernel_snapshot',
  'spina_kernel_poll_effects',
  'spina_kernel_close',
  'spina_buf_free',
]);

/** Allowed top-level keys in `spina.ratchet.json` (B3 strict allowlist). */
export const ALLOWED_RATCHET_KEYS = Object.freeze([
  'schema_version',
  'store_files',
  'store_aggregates',
  'go_files',
]);

export const ALLOWED_RATCHET_V2_KEYS = Object.freeze([
  'schema_version',
  'store_files',
  'store_aggregates',
  'go_files',
  'store_clusters',
]);

export const ALLOWED_RATCHET_MODES = Object.freeze(['v1', 'v2']);

export const RATCHET_V2_METRICS = Object.freeze([
  'public_methods',
  'mutated_state_fields',
  'max_func_statements',
  'max_cyclomatic',
  'cross_module_couplings',
  'shell_owned_in_core',
]);

export const RATCHET_V2_DEFAULTS = Object.freeze({
  public_methods: 25,
  mutated_state_fields: 15,
  max_func_statements: 60,
  max_cyclomatic: 15,
  cross_module_couplings: 12,
  shell_owned_in_core: 0,
});

/** Architectural ceiling constants (INV_ONE_OWNER_RATCHET). */
export const LIMITS = Object.freeze({
  NATIVE_STORE_FILE_LOC: 500,
  NATIVE_STORE_AGG_LOC: 1200,
  GO_DAEMON_FILE_LOC: 1000,
});

/** External secret pattern catalog path (zero forked regexes inside Spina). */
export const DEFAULT_LEAK_PATTERNS_REF = '$LEGION13_ROOT/scripts/secret_patterns.json';

/** Forbidden local generator fork names (INV_SPINA_CLEAN_GEN / INV_SINGLE_TOKEN_SOT). */
export const FORBIDDEN_LOCAL_GENERATORS = Object.freeze([
  'gen-ui-tokens.mjs',
  'gen-i18n.mjs',
  'gen-ui-spec.mjs',
  'compile.mjs',
]);

/** Tier-2 OS chrome token namespaces rejected from DTCG Tier-1 contracts. */
export const FORBIDDEN_TIER2_TOKEN_PREFIXES = Object.freeze([
  'glass',
  'liquidglass',
  'mica',
  'acrylic',
  'vibrancy',
  'libadwaita',
  'windowchrome',
  'titlebarblur',
  'systemblur',
  'navigationbarblur',
  'materialyou',
]);

/** Canonical managed output path patterns (never bare basenames — Task #3095 P0). */
export const MANAGED_OUTPUT_RE = /^(?:apple\/Generated\/(?:Spina(?:Tokens|Defaults|KernelBridge|Adaptive)\.generated\.swift|Localizable\.xcstrings)|android\/generated\/(?:Spina(?:Tokens|Defaults|KernelBridge|Adaptive)\.generated\.kt|res\/values(?:-[a-zA-Z0-9+-]+)?\/strings\.xml)|harmony\/(?:generated\/Spina(?:Tokens|Defaults|KernelBridge|Adaptive)\.generated\.ets|entry\/src\/main\/resources\/(?:base|dark|[a-zA-Z0-9-]+)\/element\/(?:color|string)\.json)|windows\/Generated\/(?:SpinaTokens\.generated\.xaml|SpinaDefaults\.g\.cs|SpinaAdaptive\.generated\.cs|SpinaKernelBridge\.(?:g\.cs|props)|LocalizedStrings\.g\.cs|Strings\/[a-zA-Z0-9-]+\/Resources\.resw)|linux\/generated\/(?:spina-(?:tokens|adaptive)\.generated\.css|spina_(?:tokens|defaults|adaptive)\.rs|spina_(?:tokens|defaults|adaptive|kernel_bridge)\.go|spina-(?:defaults|adaptive|kernel-bridge)\.generated\.ts|po\/(?:[a-zA-Z0-9-]+\.po|embed\.go))|web\/generated\/(?:spina-(?:tokens|adaptive)\.generated\.css|spina-(?:defaults|kernel-bridge|adaptive)\.generated\.ts|i18n\.generated\.json)|tui\/generated\/spina_tokens\.go|core\/generated\/spina_defaults\.rs|core\/include\/spina_kernel\.h|daemon\/internal\/generated\/defaults_gen\.go|generated\/(?:ffi-(?:coverage|profile)|manifest)\.json)$/;

/** Map a generated output repo-relative path to its owning contract domain. */
export function artifactDomainKey(relPath) {
  const norm = String(relPath).replace(/\\/g, '/');
  if (norm === 'generated/manifest.json') return 'manifest';
  const base = norm.slice(norm.lastIndexOf('/') + 1);
  if (
    base === 'SpinaTokens.generated.swift' || base === 'SpinaTokens.generated.kt'
    || base === 'SpinaTokens.generated.ets' || base === 'SpinaTokens.generated.xaml'
    || base === 'spina-tokens.generated.css' || base === 'spina_tokens.go' || base === 'spina_tokens.rs' || base === 'color.json'
  ) return 'tokens';
  if (
    base === 'Localizable.xcstrings' || base === 'strings.xml' || base === 'Resources.resw'
    || base === 'LocalizedStrings.g.cs'
    || base === 'string.json' || base.endsWith('.po') || base === 'embed.go' || base === 'i18n.generated.json'
  ) return 'i18n';
  if (base.includes('Adaptive') || base.includes('adaptive')) return 'adaptive';
  if (
    base === 'spina_kernel.h' || base.startsWith('SpinaKernelBridge')
    || base === 'spina-kernel-bridge.generated.ts'
    || base === 'spina_kernel_bridge.go'
    || base === 'ffi-coverage.json' || base === 'ffi-profile.json'
  ) return 'abi';
  if (base.includes('Defaults') || base.includes('defaults')) return 'schema';
  return null;
}

/** Default repository-relative platform & core roots (overridable via `[paths]` in spina.toml). */
export const DEFAULT_PATHS = Object.freeze({
  apple: 'apple',
  android: 'android',
  harmony: 'harmony',
  windows: 'windows',
  linux: 'linux',
  web: 'web',
  tui: 'tui',
  core: 'core',
  core_rt: 'core-rt',
  daemon: 'daemon',
});
export const PATH_KEYS = Object.freeze(Object.keys(DEFAULT_PATHS));
export const EXTRA_PATH_KEYS = Object.freeze(['contracts', 'lock_file']);
export const DEFAULT_CONFIG_REL = 'spina.toml';
export const DOT_SPINA_CONFIG_REL = '.spina/spina.toml';
export const DEFAULT_CONTRACTS_DIR = 'contracts';
export const DEFAULT_LOCK_FILE = 'spina.lock';
export const DEFAULT_ABI_INDEX_REL = 'contracts/abi-index.json';
export const DEFAULT_DISPATCH_OPS_REL = 'contracts/dispatch_ops.json';
export const DEFAULT_CAPABILITIES_LEDGER_REL = 'contracts/capabilities.json';
export const DEFAULT_RUNTIME_FLOORS_REL = 'contracts/runtime-floors.json';
export const ROOT_ALLOWED_DOC_SYMLINKS = Object.freeze(['AGENTS.md', 'CLAUDE.md', 'GEMINI.md']);

export function resolvePaths(config) {
  const out = { ...DEFAULT_PATHS };
  const raw = config?.paths;
  if (raw && typeof raw === 'object') {
    for (const k of PATH_KEYS) {
      if (typeof raw[k] === 'string' && raw[k]) out[k] = raw[k];
    }
  }
  return out;
}

export function configFileRel(config) {
  return typeof config?._configPath === 'string' && config._configPath ? config._configPath : DEFAULT_CONFIG_REL;
}

export function contractsDirRel(config) {
  const raw = (typeof config?._contractsDir === 'string' && config._contractsDir)
    ? config._contractsDir
    : (typeof config?.paths?.contracts === 'string' && config.paths.contracts ? config.paths.contracts : DEFAULT_CONTRACTS_DIR);
  return raw.replace(/\/+$/, '');
}

export function lockFileRel(config) {
  return (typeof config?._lockFile === 'string' && config._lockFile)
    ? config._lockFile
    : (typeof config?.paths?.lock_file === 'string' && config.paths.lock_file ? config.paths.lock_file : DEFAULT_LOCK_FILE);
}

export function isUnderContractsDir(normRel, config = null) {
  const dir = contractsDirRel(config);
  return normRel === dir || normRel.startsWith(`${dir}/`);
}

export function managedOutputDirs(config) {
  const p = resolvePaths(config);
  return [
    `${p.web}/generated/`,
    `${p.apple}/Generated/`,
    `${p.android}/generated/`,
    `${p.harmony}/generated/`,
    `${p.windows}/Generated/`,
    `${p.linux}/generated/`,
    `${p.tui}/generated/`,
    `${p.core}/generated/`,
    `${p.core}/include/`,
    `${p.daemon}/internal/generated/`,
  ];
}

export function isManagedOutputPath(normRel, config = null) {
  if (normRel.startsWith('generated/') && MANAGED_OUTPUT_RE.test(normRel)) return true;
  const p = resolvePaths(config);
  for (const [key, defPrefix] of Object.entries(DEFAULT_PATHS)) {
    const actual = p[key];
    if (normRel.startsWith(`${actual}/`)) {
      return MANAGED_OUTPUT_RE.test(defPrefix + normRel.slice(actual.length));
    }
  }
  return false;
}

/** Enum numeric mappings matching verification/targets/spina_invariants/rattle/src/main.rt */
export const ERROR_CODES = Object.freeze({
  OK: 0,
  ERR_UNKNOWN_KEY: 1,
  ERR_BAD_ARCHETYPE: 2,
  ERR_EMPTY_PLATFORMS: 3,
  ERR_DAEMON_FORBIDS_AUDIO_RT: 4,
  ERR_DAEMON_FORBIDS_BRIDGE: 5,
  ERR_INPROC_FORBIDS_TRANSPORT: 6,
  ERR_INPROC_FORBIDS_MACOS_TCC: 7,
  ERR_MACOS_TCC_REQUIRES_MACOS: 8,
  ERR_MACOS_TCC_NON_MACOS_LINK: 9,
  ERR_BAD_ENUM: 10,
  ERR_VALIDATION: 11,
});

export const CELL_STATUS = Object.freeze({
  PASS: 0,
  FAIL: 1,
  NOT_APPLICABLE: 2,
  UNPROVISIONED: 3,
});

export const CELL_STATUS_NAMES = Object.freeze([
  'PASS',
  'FAIL',
  'NOT_APPLICABLE',
  'UNPROVISIONED',
]);

export const GATE_VERDICT = Object.freeze({
  GATE_PASS: 0,
  GATE_FAIL: 1,
  GATE_DEV_UNPROVISIONED_WARN: 2,
});

export const BUDGET_CODES = Object.freeze({
  OK: 0,
  FAIL_FILE_CEILING: 1,
  FAIL_AGG_CEILING: 2,
  FAIL_RATCHET_REGRESSION: 3,
});
