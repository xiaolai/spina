/**
 * Canonical constants for Spina Phase 0 CLI MVP (Decision #398).
 * Single source of truth for schema enums, platforms, limits, and the fixed
 * 7-symbol `cabi-bytes` v1 C-ABI contract.
 */

export const SPINA_VERSION = '0.1.0';
export const SPINA_SCHEMA_VERSION = 1;
export const CABI_BYTES_ABI_VERSION = 1;

export const ALL_PLATFORMS = Object.freeze([
  'macos',
  'ios',
  'android',
  'harmony',
  'windows',
  'linux',
  'web',
]);

export const DEFAULT_PLATFORMS = Object.freeze(['macos', 'ios', 'android', 'web']);

export const ALLOWED_ARCHETYPES = Object.freeze(['inproc', 'daemon']);
export const ALLOWED_BRIDGES = Object.freeze(['cabi-bytes', 'uniffi']);
export const ALLOWED_TRANSPORTS = Object.freeze(['loopback-http', 'uds']);
export const ALLOWED_TIMELINE_DIFFS = Object.freeze(['none', 'vector-diff']);
export const ALLOWED_TOKENS = Object.freeze(['dtcg', 'none']);
export const ALLOWED_I18N = Object.freeze(['json', 'none']);
export const ALLOWED_SCHEMAS = Object.freeze(['json-lossless', 'protobuf']);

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

/** Architectural ceiling constants (INV_ONE_OWNER_RATCHET). */
export const LIMITS = Object.freeze({
  NATIVE_STORE_FILE_LOC: 500,
  NATIVE_STORE_AGG_LOC: 1200,
  GO_DAEMON_FILE_LOC: 1000,
});

/** External secret pattern catalog path (zero forked regexes inside Spina). */
export const DEFAULT_LEAK_PATTERNS_REF = '$LEGION13_ROOT/scripts/secret_patterns.json';

/** Forbidden local generator fork names (INV_SPINA_CLEAN_GEN). */
export const FORBIDDEN_LOCAL_GENERATORS = Object.freeze([
  'gen-ui-tokens.mjs',
  'gen-i18n.mjs',
  'compile.mjs',
  'verify-harmonyos.mjs',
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
export const MANAGED_OUTPUT_RE = /^(?:apple\/Generated\/(?:Spina(?:Tokens|Defaults|KernelBridge)\.generated\.swift|Localizable\.xcstrings)|android\/generated\/(?:Spina(?:Tokens|Defaults|KernelBridge)\.generated\.kt|res\/values(?:-[a-zA-Z0-9+-]+)?\/strings\.xml)|harmony\/(?:generated\/Spina(?:Tokens|Defaults|KernelBridge)\.generated\.ets|entry\/src\/main\/resources\/(?:base|dark|[a-zA-Z0-9-]+)\/element\/(?:color|string)\.json)|windows\/Generated\/(?:SpinaTokens\.generated\.xaml|SpinaDefaults\.g\.cs|SpinaKernelBridge\.(?:g\.cs|props)|Strings\/[a-zA-Z0-9-]+\/Resources\.resw)|linux\/generated\/(?:spina-tokens\.generated\.css|spina_defaults\.rs|po\/[a-zA-Z0-9-]+\.po)|web\/generated\/(?:spina-tokens\.generated\.css|spina-defaults\.generated\.ts|spina-kernel-bridge\.generated\.ts|i18n\.generated\.json)|core\/generated\/spina_defaults\.rs|core\/include\/spina_kernel\.h|daemon\/internal\/generated\/defaults_gen\.go|generated\/ffi-(?:coverage|profile)\.json)$/;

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
