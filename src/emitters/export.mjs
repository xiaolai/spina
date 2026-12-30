/**
 * `spina export --format faber-tokens [--out <file>] [--json]`
 * Canonical triad token bridge between Spina (`contracts/tokens.json` +
 * `[ui_spec.compilers.*]`) and Faber static/visual audits (W6A / Pillar 6).
 */

import path from 'node:path';
import { loadSpinaConfig } from '../kernel/config.mjs';
import { loadTokensBundle } from './gen.mjs';
import { compileFaberTokenExport } from './gen-tokens-render.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit, hashContractsDir } from '../kernel/hash.mjs';
import { canonicalJsonDigest } from '../kernel/lifecycle.mjs';
import { isPlainObject, safeAppPrefix, safeTypeName, writeFileAtomicExcl } from '../kernel/utils.mjs';

export const FABER_TOKENS_SCHEMA = 'spina.faber-tokens.v1';
export const FABER_TOKENS_SCHEMA_VERSION = 1;
export const ALLOWED_EXPORT_FORMATS = Object.freeze(['faber-tokens']);

function collectDeclaredCompilers(config) {
  const raw = config?.ui_spec?.compilers;
  if (!isPlainObject(raw)) return [];
  return Object.entries(raw)
    .sort(([a], [b]) => cmpCodeUnit(a, b))
    .map(([id, spec]) => ({
      id,
      entry: typeof spec?.entry === 'string' ? spec.entry : null,
      outputs: Array.isArray(spec?.outputs) ? [...spec.outputs].sort(cmpCodeUnit) : [],
      ...(typeof spec?.mode === 'string' ? { mode: spec.mode } : {}),
    }));
}

/**
 * Build a deterministic, content-addressed `spina.faber-tokens.v1` payload
 * (zero wall-clock timestamps). Reuses `loadTokensBundle` and `compileFaberTokenExport`.
 */
export function exportFaberTokens(repoRoot, { format = 'faber-tokens', outPath = null, configPath = null } = {}) {
  if (!ALLOWED_EXPORT_FORMATS.includes(format)) {
    return {
      ok: false,
      errors: [`Unknown export format "${format}" (expected one of: ${ALLOWED_EXPORT_FORMATS.join(', ')})`],
    };
  }
  const cfgRes = loadSpinaConfig(repoRoot, { configPath });
  if (!cfgRes.ok) {
    return { ok: false, errors: cfgRes.errors };
  }
  const config = cfgRes.config;
  const compilers = collectDeclaredCompilers(config);
  const mode = config.contracts.tokens;
  if (mode === 'none' && compilers.length === 0) {
    return {
      ok: false,
      errors: ['spina export --format faber-tokens requires contracts.tokens ("dtcg" | "dtcg-extended") or [ui_spec.compilers.*]'],
    };
  }

  let body;
  try {
    const { domains } = hashContractsDir(repoRoot, config);
    if (mode === 'dtcg' || mode === 'dtcg-extended') {
      const bundle = loadTokensBundle(repoRoot, config);
      const compiled = compileFaberTokenExport(config, bundle.tokensDoc, domains.tokens_sha256, {
        themes: bundle.themes,
        contrastPairs: bundle.contrastPairs,
        variances: bundle.variances,
        variancesOk: bundle.variancesOk,
        variancesErrors: bundle.variancesErrors,
      });
      body = {
        schema: FABER_TOKENS_SCHEMA,
        schema_version: FABER_TOKENS_SCHEMA_VERSION,
        app_name: config.app_name,
        platforms: config.platforms,
        ...compiled,
        compilers,
      };
    } else {
      const typeName = safeTypeName(config.app_name);
      const appPrefix = safeAppPrefix(config.app_name);
      const gtkPrefix = appPrefix.replace(/-/g, '_');
      body = {
        schema: FABER_TOKENS_SCHEMA,
        schema_version: FABER_TOKENS_SCHEMA_VERSION,
        app_name: config.app_name,
        platforms: config.platforms,
        tokens_mode: 'none',
        tokens_sha256: null,
        type_prefix: typeName,
        css_prefix: appPrefix,
        gtk_prefix: gtkPrefix,
        prefixes: {
          apple: `${typeName}Tokens`,
          android: `${typeName}Tokens`,
          harmony: `${typeName}ColorTokens`,
          windows: typeName,
          web_css: `--${appPrefix}-`,
          linux_gtk: `${gtkPrefix}_`,
          tui: 'spina_tokens',
        },
        tokens: null,
        allowed_token_names: {},
        compilers,
      };
    }
  } catch (err) {
    return { ok: false, errors: [`Failed exporting faber-tokens: ${err.message}`] };
  }

  const normalized = JSON.parse(JSON.stringify(body));
  const payload = {
    ...normalized,
    digest_sha256: canonicalJsonDigest(normalized),
  };

  let writtenPath = null;
  if (outPath) {
    try {
      const rootResolved = path.resolve(repoRoot);
      const absOut = path.resolve(rootResolved, outPath);
      if (absOut === rootResolved || absOut.startsWith(rootResolved + path.sep)) {
        assertNoSymlinkEscape(rootResolved, absOut);
      }
      writeFileAtomicExcl(absOut, JSON.stringify(payload, null, 2) + '\n');
      writtenPath = absOut;
    } catch (err) {
      return { ok: false, errors: [`Failed writing export output: ${err.message}`] };
    }
  }

  return {
    ok: true,
    ...payload,
    ...(writtenPath ? { out_path: writtenPath } : {}),
    errors: [],
  };
}
