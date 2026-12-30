/**
 * Deprecated v1-only compatibility metadata for legacy `$LEGION13_ROOT/scripts/secret_patterns.json`
 * (`version: 1` catalogs that omit inline rule metadata and companion `secret_patterns.meta.json`).
 *
 * New/v2 catalogs (`version >= 2` or `strict_metadata: true`) MUST supply metadata directly on each
 * pattern entry (`display_only`, `source_min_len`, `rhs_filter`, `doc_prose_exempt`,
 * `anchor_trailing_token`), in `catalog.metadata`, or in companion `secret_patterns.meta.json`.
 * This shim is never consulted for v2+ catalogs and will be removed once upstream catalogs migrate.
 */

export const LEGACY_V1_RULE_META = Object.freeze({
  account_id: Object.freeze({ display_only: true }),
  proxy_port_8787: Object.freeze({ display_only: true }),
  tailscale_url: Object.freeze({ display_only: true }),
  anthropic_key: Object.freeze({ source_min_len: 20 }),
  openai_key: Object.freeze({ source_min_len: 20 }),
  xai_key: Object.freeze({ source_min_len: 20 }),
  github_token: Object.freeze({ source_min_len: 20 }),
  google_api_key: Object.freeze({ source_min_len: 35 }),
  bearer_token: Object.freeze({ source_min_len: 16, rhs_filter: 'bearer' }),
  generic_secret_env: Object.freeze({ rhs_filter: 'env_assign' }),
  provider_env_assign: Object.freeze({ rhs_filter: 'env_assign' }),
  cli_secret_flag: Object.freeze({ rhs_filter: 'cli_flag', doc_prose_exempt: true, anchor_trailing_token: true }),
});
