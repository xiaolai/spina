/**
 * Compact `literal-policy.json` contract, validator, v1->v2 compactor, and dead-entry pruner.
 * Generalizes monolithic flat literal policies (e.g. 23,265-line v1 `ui-literal-policy.json`)
 * into deterministic single-line tuples + explicitly scoped rules bound to `(file, symbol, kind, value, reason)`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { configFileRel, contractsDirRel } from '../kernel/constants.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit } from '../kernel/hash.mjs';
import { isPlainObject, readJsonSafe, writeFileAtomicExcl } from '../kernel/utils.mjs';

export const LITERAL_POLICY_SCHEMA_VERSION = 2;
export const ALLOWED_LITERAL_KINDS = Object.freeze(['number', 'string', 'color', 'dimension', 'duration', 'float', 'int', 'bool', 'js', 'css', 'other']);
const HEX_HASH_RE = /^[0-9a-f]{8,64}$/i;
const REASON_ID_RE = /^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/;
const RULE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const SAFE_FILE_RE = /^[a-zA-Z0-9._+-]+(?:\/[a-zA-Z0-9._+-]+)*$/;

function isSafeRepoRelFile(v) {
  return typeof v === 'string'
    && v.trim() !== ''
    && v === v.trim()
    && !v.includes('\\')
    && !v.includes('\0')
    && !v.startsWith('-')
    && !path.isAbsolute(v)
    && !path.win32.isAbsolute(v)
    && !/^[a-zA-Z]:/.test(v)
    && !v.split('/').some((seg) => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === '.git')
    && SAFE_FILE_RE.test(v);
}

function isSafeScopeGlob(v) {
  if (typeof v !== 'string' || v.trim() === '' || v !== v.trim()) return false;
  if (v.includes('\\') || v.includes('\0') || v.startsWith('-') || path.isAbsolute(v) || path.win32.isAbsolute(v) || /^[a-zA-Z]:/.test(v)) return false;
  if (v.split('/').some((seg) => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === '.git')) return false;
  // Require at least one concrete non-wildcard directory/file segment so rules cannot silently allow repo-wide "**".
  const segs = v.split('/');
  return segs.some((seg) => !/[*?]/.test(seg));
}

function scopeGlobToRegExp(glob) {
  let re = '^';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        re += glob[i + 2] === '/' ? '(?:.*/)?' : '.*';
        i += glob[i + 2] === '/' ? 2 : 1;
      } else {
        re += '[^/]*';
      }
    } else if (ch === '?') {
      re += '[^/]';
    } else if ('.+^${}()|[]\\'.includes(ch)) {
      re += `\\${ch}`;
    } else {
      re += ch;
    }
  }
  re += '$';
  return new RegExp(re);
}

function detectPolicyVersion(doc) {
  if (!isPlainObject(doc)) return null;
  if (doc.schema_version === 2) return 2;
  if (doc.schema_version === 1 || doc.schema_version === undefined) return 1;
  return doc.schema_version;
}

/**
 * Normalize a site tuple from either:
 *   - v1 (`dot-codices-im`): `[symbol, kind, value, hash, count, reason]`
 *   - v2 (compact):          `[symbol, kind, value, reason, count?, hash?]`
 */
function parseSiteTuple(entry, version, loc, errors) {
  if (!Array.isArray(entry)) {
    errors.push(`${loc} must be an array tuple`);
    return null;
  }
  if (version === 1) {
    if (entry.length !== 6) {
      errors.push(`${loc} (v1) must have exactly 6 elements [symbol, kind, value, hash, count, reason]`);
      return null;
    }
    const [symbol, kind, value, hash, count, reason] = entry;
    return { symbol, kind, value, reason, count, hash };
  }
  if (entry.length < 4 || entry.length > 6) {
    errors.push(`${loc} (v2) must have 4..6 elements [symbol, kind, value, reason, count?, hash?]`);
    return null;
  }
  const [symbol, kind, value, reason, count = 1, hash = null] = entry;
  return { symbol, kind, value, reason, count, hash };
}

/** Validate a v1 or v2 `literal-policy.json` object strictly. */
export function validateLiteralPolicy(doc, { repoRoot = null } = {}) {
  const errors = [];
  if (!isPlainObject(doc)) {
    return { ok: false, version: null, errors: ['literal-policy must be a JSON object'], normalized: null };
  }
  const version = detectPolicyVersion(doc);
  if (version !== 1 && version !== 2) {
    return { ok: false, version, errors: [`Unsupported literal-policy schema_version: ${JSON.stringify(version)} (expected 1 or 2)`], normalized: null };
  }
  const allowedTop = version === 2 ? new Set(['schema_version', 'reasons', 'rules', 'sites']) : new Set(['schema_version', 'reasons', 'sites']);
  for (const k of Object.keys(doc)) {
    if (!allowedTop.has(k)) errors.push(`Unknown top-level key "${k}" in literal-policy`);
  }

  const reasons = {};
  if (!isPlainObject(doc.reasons)) {
    errors.push('literal-policy.reasons must be a JSON object');
  } else {
    for (const [id, desc] of Object.entries(doc.reasons).sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
      if (!REASON_ID_RE.test(id)) errors.push(`Invalid reason id "${id}"`);
      if (typeof desc !== 'string' || desc.trim().length < 8) {
        errors.push(`Reason "${id}" description must be a string >= 8 chars`);
      } else {
        reasons[id] = desc.trim();
      }
    }
  }

  const rules = [];
  const seenRuleIds = new Set();
  if (Object.hasOwn(doc, 'rules')) {
    if (!Array.isArray(doc.rules)) {
      errors.push('literal-policy.rules must be an array');
    } else {
      for (let i = 0; i < doc.rules.length; i++) {
        const r = doc.rules[i];
        const loc = `rules[${i}]`;
        if (!isPlainObject(r)) { errors.push(`${loc} must be an object`); continue; }
        for (const k of Object.keys(r)) {
          if (!['id', 'kind', 'values', 'reason', 'scope', 'files', 'symbol'].includes(k)) {
            errors.push(`${loc} has unknown key "${k}"`);
          }
        }
        if (typeof r.id !== 'string' || !RULE_ID_RE.test(r.id)) errors.push(`${loc}.id invalid: ${JSON.stringify(r.id)}`);
        else if (seenRuleIds.has(r.id)) errors.push(`${loc}.id duplicate: "${r.id}"`);
        else seenRuleIds.add(r.id);
        if (typeof r.kind !== 'string' || !ALLOWED_LITERAL_KINDS.includes(r.kind)) {
          errors.push(`${loc}.kind invalid: ${JSON.stringify(r.kind)} (allowed: ${ALLOWED_LITERAL_KINDS.join(', ')})`);
        }
        if (!Array.isArray(r.values) || r.values.length === 0 || !r.values.every((v) => typeof v === 'string' && v.length > 0)) {
          errors.push(`${loc}.values must be a non-empty array of non-empty strings`);
        }
        if (typeof r.reason !== 'string' || !Object.hasOwn(reasons, r.reason)) {
          errors.push(`${loc}.reason "${r.reason}" is not declared in reasons`);
        }
        const hasScope = Object.hasOwn(r, 'scope');
        const hasFiles = Object.hasOwn(r, 'files');
        if (!hasScope && !hasFiles) {
          errors.push(`${loc} must declare an explicit "scope" glob or "files" list (repo-wide wildcards forbidden)`);
        }
        if (hasScope && !isSafeScopeGlob(r.scope)) {
          errors.push(`${loc}.scope invalid (must be safe repo-relative glob with a concrete segment): ${JSON.stringify(r.scope)}`);
        }
        if (hasFiles) {
          if (!Array.isArray(r.files) || r.files.length === 0 || !r.files.every(isSafeRepoRelFile)) {
            errors.push(`${loc}.files must be a non-empty array of safe repo-relative file paths`);
          }
        }
        if (Object.hasOwn(r, 'symbol') && (typeof r.symbol !== 'string' || r.symbol.trim() === '')) {
          errors.push(`${loc}.symbol must be a non-empty string`);
        }
        if (typeof r.reason === 'string' && Object.hasOwn(reasons, r.reason) && Array.isArray(r.values) && r.values.length > 0 && r.values.every((v) => typeof v === 'string' && v.length > 0) && (!hasFiles || (Array.isArray(r.files) && r.files.every(isSafeRepoRelFile)))) {
          const normRule = {
            id: r.id,
            kind: r.kind,
            values: [...new Set(r.values)].sort(cmpCodeUnit),
            reason: r.reason,
            ...(hasScope ? { scope: r.scope } : {}),
            ...(hasFiles ? { files: [...new Set(r.files)].sort(cmpCodeUnit) } : {}),
            ...(typeof r.symbol === 'string' && r.symbol.trim() !== '' ? { symbol: r.symbol.trim() } : {}),
          };
          rules.push(normRule);
        }
      }
    }
  }

  const sites = {};
  if (!isPlainObject(doc.sites)) {
    errors.push('literal-policy.sites must be a JSON object');
  } else {
    for (const [rel, entries] of Object.entries(doc.sites).sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
      if (!isSafeRepoRelFile(rel)) {
        errors.push(`sites key must be a safe repo-relative file path: ${JSON.stringify(rel)}`);
        continue;
      }
      if (repoRoot) {
        try { assertNoSymlinkEscape(repoRoot, path.join(repoRoot, rel)); }
        catch (err) { errors.push(`sites["${rel}"]: ${err.message}`); continue; }
      }
      if (!Array.isArray(entries)) {
        errors.push(`sites["${rel}"] must be an array`);
        continue;
      }
      const normEntries = [];
      for (let i = 0; i < entries.length; i++) {
        const parsed = parseSiteTuple(entries[i], version, `sites["${rel}"][${i}]`, errors);
        if (!parsed) continue;
        const { symbol, kind, value, reason, count, hash } = parsed;
        if (typeof symbol !== 'string') errors.push(`sites["${rel}"][${i}].symbol must be a string`);
        if (typeof kind !== 'string' || !ALLOWED_LITERAL_KINDS.includes(kind)) {
          errors.push(`sites["${rel}"][${i}].kind invalid: ${JSON.stringify(kind)}`);
        }
        if (typeof value !== 'string' || value.length === 0) errors.push(`sites["${rel}"][${i}].value must be a non-empty string`);
        if (typeof reason !== 'string' || !Object.hasOwn(reasons, reason)) {
          errors.push(`sites["${rel}"][${i}].reason "${reason}" is not declared in reasons`);
        }
        if (!Number.isInteger(count) || count < 1) {
          errors.push(`sites["${rel}"][${i}].count must be a positive integer (got ${JSON.stringify(count)})`);
        }
        if (hash !== null && hash !== undefined && (typeof hash !== 'string' || !HEX_HASH_RE.test(hash))) {
          errors.push(`sites["${rel}"][${i}].hash must be an 8..64 char hex string (got ${JSON.stringify(hash)})`);
        }
        normEntries.push({
          symbol: typeof symbol === 'string' ? symbol.trim() : '',
          kind,
          value,
          reason,
          count,
          hash: hash ?? null,
        });
      }
      sites[rel] = normEntries;
    }
  }

  return {
    ok: errors.length === 0,
    version,
    errors,
    normalized: errors.length === 0 ? { schema_version: LITERAL_POLICY_SCHEMA_VERSION, reasons, rules, sites } : null,
  };
}

function tupleSort(a, b) {
  return cmpCodeUnit(a.symbol, b.symbol)
    || cmpCodeUnit(a.kind, b.kind)
    || cmpCodeUnit(a.value, b.value)
    || cmpCodeUnit(a.reason, b.reason)
    || cmpCodeUnit(a.hash ?? '', b.hash ?? '');
}

/**
 * Deduplicate and compact a validated v1 or v2 policy into canonical v2 format.
 * Emits one JSON tuple per line (eliminating 8x pretty-print bloat from v1) and optionally
 * omits default `count = 1` and hashes when `keepHashes = false`.
 */
export function compactLiteralPolicy(doc, { repoRoot = null, keepHashes = false, pruneUnusedReasons = false } = {}) {
  const val = validateLiteralPolicy(doc, { repoRoot });
  if (!val.ok) return { ok: false, errors: val.errors, policy: null };
  const norm = val.normalized;

  const rules = [...norm.rules].sort((a, b) => cmpCodeUnit(a.id, b.id));
  const usedReasons = new Set(rules.map((r) => r.reason));
  const sites = {};
  let inputSites = 0;
  let outputSites = 0;

  for (const [rel, entries] of Object.entries(norm.sites).sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
    inputSites += entries.length;
    const merged = new Map();
    for (const e of entries) {
      const k = keepHashes
        ? `${e.symbol}\0${e.kind}\0${e.value}\0${e.reason}\0${e.hash ?? ''}`
        : `${e.symbol}\0${e.kind}\0${e.value}\0${e.reason}`;
      const prev = merged.get(k);
      if (prev) {
        prev.count += e.count;
        if (prev.hash !== e.hash) prev.hash = null;
      } else {
        merged.set(k, { ...e, hash: keepHashes ? e.hash : null });
      }
      usedReasons.add(e.reason);
    }
    const rows = [...merged.values()].sort(tupleSort).map((e) => {
      if (keepHashes && e.hash) return [e.symbol, e.kind, e.value, e.reason, e.count, e.hash];
      if (e.count > 1) return [e.symbol, e.kind, e.value, e.reason, e.count];
      return [e.symbol, e.kind, e.value, e.reason];
    });
    if (rows.length > 0) {
      sites[rel] = rows;
      outputSites += rows.length;
    }
  }

  const reasons = {};
  for (const [k, v] of Object.entries(norm.reasons).sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
    if (!pruneUnusedReasons || usedReasons.has(k)) reasons[k] = v;
  }

  return {
    ok: true,
    errors: [],
    stats: {
      source_version: val.version,
      input_sites: inputSites,
      output_sites: outputSites,
      rules: rules.length,
      reasons: Object.keys(reasons).length,
    },
    policy: {
      schema_version: LITERAL_POLICY_SCHEMA_VERSION,
      reasons,
      ...(rules.length > 0 ? { rules } : {}),
      sites,
    },
  };
}

/** Deterministic compact JSON serialization: 1 line per rule and 1 line per site tuple. */
export function formatCompactLiteralPolicy(policy) {
  const lines = ['{', `  "schema_version": ${LITERAL_POLICY_SCHEMA_VERSION},`, '  "reasons": {'];
  const reasonKeys = Object.keys(policy.reasons ?? {}).sort(cmpCodeUnit);
  reasonKeys.forEach((k, i) => {
    const comma = i < reasonKeys.length - 1 ? ',' : '';
    lines.push(`    ${JSON.stringify(k)}: ${JSON.stringify(policy.reasons[k])}${comma}`);
  });
  lines.push('  },');
  const rules = Array.isArray(policy.rules) ? [...policy.rules].sort((a, b) => cmpCodeUnit(a.id, b.id)) : [];
  if (rules.length > 0) {
    lines.push('  "rules": [');
    rules.forEach((r, i) => {
      const comma = i < rules.length - 1 ? ',' : '';
      lines.push(`    ${JSON.stringify(r)}${comma}`);
    });
    lines.push('  ],');
  }
  lines.push('  "sites": {');
  const siteKeys = Object.keys(policy.sites ?? {}).sort(cmpCodeUnit);
  siteKeys.forEach((rel, i) => {
    const rows = policy.sites[rel];
    const outerComma = i < siteKeys.length - 1 ? ',' : '';
    if (!Array.isArray(rows) || rows.length === 0) {
      lines.push(`    ${JSON.stringify(rel)}: []${outerComma}`);
      return;
    }
    lines.push(`    ${JSON.stringify(rel)}: [`);
    rows.forEach((row, j) => {
      const innerComma = j < rows.length - 1 ? ',' : '';
      lines.push(`      ${JSON.stringify(row)}${innerComma}`);
    });
    lines.push(`    ]${outerComma}`);
  });
  lines.push('  }', '}', '');
  return lines.join('\n');
}

function symbolAppearsInText(symbol, text) {
  if (typeof symbol !== 'string' || symbol.trim() === '' || symbol === '*') return true;
  const leaf = symbol.includes('.') ? symbol.slice(symbol.lastIndexOf('.') + 1) : symbol;
  if (!leaf) return true;
  const esc = leaf.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(?<![A-Za-z0-9_])${esc}(?![A-Za-z0-9_])`).test(text);
}

function valueAppearsInText(kind, value, text) {
  if (kind === 'number' || kind === 'int' || kind === 'float') {
    const esc = value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const tail = /^\d+$/.test(value) ? '(?:\\.0+)?' : '';
    return new RegExp(`(?<![A-Za-z0-9_])(?<!\\d\\.)${esc}${tail}(?!\\.\\d)(?![A-Za-z0-9_])`).test(text);
  }
  return text.includes(value);
}

/**
 * Prune dead entries from a literal policy against live repository files:
 *   - missing files on disk
 *   - site entries whose symbol or literal value no longer appears in the file
 *   - rules whose `files`/`scope` match zero existing files
 *   - unreferenced reason definitions
 */
export function pruneLiteralPolicy(repoRoot, doc, { keepHashes = false } = {}) {
  const val = validateLiteralPolicy(doc, { repoRoot });
  if (!val.ok) return { ok: false, errors: val.errors, policy: null, pruned: null };
  const norm = val.normalized;

  const prunedFiles = [];
  const prunedSites = [];
  const prunedRules = [];
  const prunedReasons = [];
  const errors = [];
  const keptSites = {};
  const keptRules = [];
  const usedReasons = new Set();

  // Lazily index repo file list only if a rule uses a scope glob.
  let repoRelFiles = null;
  const getRepoRelFiles = () => {
    if (repoRelFiles) return repoRelFiles;
    const out = [];
    const walk = (cur) => {
      let ents;
      try { ents = fs.readdirSync(cur, { withFileTypes: true }); } catch { return; }
      for (const ent of ents) {
        if (ent.name === '.git' || ent.name === 'node_modules' || ent.name === '.build') continue;
        const full = path.join(cur, ent.name);
        if (ent.isSymbolicLink()) continue;
        if (ent.isDirectory()) walk(full);
        else if (ent.isFile()) out.push(path.relative(repoRoot, full).split(path.sep).join('/'));
      }
    };
    walk(repoRoot);
    repoRelFiles = out;
    return out;
  };

  for (const r of norm.rules) {
    let alive = false;
    if (Array.isArray(r.files) && r.files.length > 0) {
      const keptFiles = r.files.filter((f) => {
        try {
          const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, f));
          return fs.lstatSync(abs).isFile();
        } catch {
          return false;
        }
      });
      if (keptFiles.length > 0) {
        const updated = { ...r, files: keptFiles };
        if (r.scope) {
          const rx = scopeGlobToRegExp(r.scope);
          alive = getRepoRelFiles().some((f) => rx.test(f));
        } else {
          alive = true;
        }
        if (alive) {
          keptRules.push(updated);
          usedReasons.add(r.reason);
        }
      }
    } else if (r.scope) {
      const rx = scopeGlobToRegExp(r.scope);
      alive = getRepoRelFiles().some((f) => rx.test(f));
      if (alive) {
        keptRules.push(r);
        usedReasons.add(r.reason);
      }
    }
    if (!alive) prunedRules.push(r.id);
  }

  for (const [rel, entries] of Object.entries(norm.sites).sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
    const abs = path.join(repoRoot, rel);
    let text;
    try {
      assertNoSymlinkEscape(repoRoot, abs);
      const st = fs.lstatSync(abs);
      if (!st.isFile()) {
        prunedFiles.push(rel);
        continue;
      }
      text = fs.readFileSync(abs, 'utf8');
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        prunedFiles.push(rel);
        continue;
      }
      errors.push(`Failed reading "${rel}" during prune: ${err.message}`);
      continue;
    }
    const alive = [];
    for (const e of entries) {
      const symOk = symbolAppearsInText(e.symbol, text);
      const valOk = valueAppearsInText(e.kind, e.value, text);
      if (symOk && valOk) {
        alive.push(e);
        usedReasons.add(e.reason);
      } else {
        prunedSites.push({ file: rel, symbol: e.symbol, value: e.value, reason: !symOk ? 'missing_symbol' : 'missing_value' });
      }
    }
    if (alive.length > 0) keptSites[rel] = alive;
    else if (entries.length > 0) prunedFiles.push(rel);
  }
  if (errors.length > 0) {
    return { ok: false, errors, policy: null, pruned: null };
  }

  const keptReasons = {};
  for (const [k, v] of Object.entries(norm.reasons).sort((a, b) => cmpCodeUnit(a[0], b[0]))) {
    if (usedReasons.has(k)) keptReasons[k] = v;
    else prunedReasons.push(k);
  }

  const v2Input = {
    schema_version: LITERAL_POLICY_SCHEMA_VERSION,
    reasons: keptReasons,
    ...(keptRules.length > 0 ? { rules: keptRules } : {}),
    sites: Object.fromEntries(Object.entries(keptSites).map(([rel, list]) => [
      rel,
      list.map((e) => (e.hash ? [e.symbol, e.kind, e.value, e.reason, e.count, e.hash] : [e.symbol, e.kind, e.value, e.reason, e.count])),
    ])),
  };
  const finalCompact = compactLiteralPolicy(v2Input, { repoRoot, keepHashes, pruneUnusedReasons: false });
  if (!finalCompact.ok) return { ok: false, errors: finalCompact.errors, policy: null, pruned: null };
  return {
    ok: true,
    errors: [],
    policy: finalCompact.policy,
    stats: finalCompact.stats,
    pruned: {
      files: prunedFiles,
      sites: prunedSites,
      rules: prunedRules,
      reasons: prunedReasons,
    },
  };
}

/** Resolve default literal-policy path inside repoRoot (explicit > contracts/ > config dir > .spina/ui-literal-policy.json). */
export function discoverLiteralPolicyPath(repoRoot, config, explicitPath = null) {
  if (explicitPath !== null && explicitPath !== undefined) {
    if (typeof explicitPath !== 'string' || explicitPath.trim() === '' || explicitPath.includes('\0') || explicitPath.startsWith('-')) {
      return { ok: false, error: `Invalid --policy path: ${JSON.stringify(explicitPath)}`, abs: null, rel: null };
    }
    const abs = path.isAbsolute(explicitPath) ? path.resolve(explicitPath) : path.resolve(repoRoot, explicitPath);
    try {
      assertNoSymlinkEscape(repoRoot, abs);
    } catch (err) {
      return { ok: false, error: err.message, abs: null, rel: null };
    }
    const rel = path.relative(path.resolve(repoRoot), abs).split(path.sep).join('/');
    return { ok: true, missing: !fs.existsSync(abs), abs, rel };
  }
  const cfgDir = path.posix.dirname(configFileRel(config));
  const candidates = [
    `${contractsDirRel(config)}/literal-policy.json`,
    ...(cfgDir !== '.' ? [`${cfgDir}/literal-policy.json`] : []),
    '.spina/ui-literal-policy.json',
  ];
  for (const rel of candidates) {
    const abs = path.join(repoRoot, rel);
    try {
      fs.lstatSync(abs);
      assertNoSymlinkEscape(repoRoot, abs);
      return { ok: true, missing: false, abs, rel };
    } catch (err) {
      if (err && err.code === 'ENOENT') continue;
      return { ok: false, error: err.message, abs: null, rel };
    }
  }
  return { ok: true, missing: true, abs: null, rel: null };
}

/** Opt-in check for `spina check`: only runs when `literal-policy.json` exists in contracts/ or config dir. */
export function checkOptionalLiteralPolicy(repoRoot, config) {
  const cfgDir = path.posix.dirname(configFileRel(config));
  const candidates = [
    `${contractsDirRel(config)}/literal-policy.json`,
    ...(cfgDir !== '.' ? [`${cfgDir}/literal-policy.json`] : []),
  ];
  for (const rel of candidates) {
    const abs = path.join(repoRoot, rel);
    try {
      fs.lstatSync(abs);
    } catch (err) {
      if (err && err.code === 'ENOENT') continue;
      return { ok: false, rel, errors: [`literal-policy (${rel}): ${err.message}`] };
    }
    try {
      assertNoSymlinkEscape(repoRoot, abs);
    } catch (err) {
      return { ok: false, rel, errors: [`literal-policy (${rel}): ${err.message}`] };
    }
    const loaded = readJsonSafe(abs, rel, { rejectDuplicateKeys: true });
    if (!loaded.ok) return { ok: false, rel, errors: [`literal-policy: ${loaded.error}`] };
    const val = validateLiteralPolicy(loaded.value, { repoRoot });
    return {
      ok: val.ok,
      rel,
      errors: val.errors.map((e) => `literal-policy (${rel}): ${e}`),
    };
  }
  return { ok: true, rel: null, errors: [] };
}

/** CLI runner for `spina literal-policy check|prune|compact`. */
export function runLiteralPolicy(repoRoot, config, { action, policyPath = null, outPath = null, write = false, dryRun = false, keepHashes = false, pruneUnusedReasons = false } = {}) {
  const loc = discoverLiteralPolicyPath(repoRoot, config, policyPath);
  if (!loc.ok) return { ok: false, errors: [loc.error] };
  if (loc.missing) return { ok: false, errors: [policyPath ? `Missing literal-policy file: ${policyPath}` : 'No literal-policy.json found (checked contracts/literal-policy.json, config dir, .spina/ui-literal-policy.json)'] };

  const loaded = readJsonSafe(loc.abs, loc.rel, { rejectDuplicateKeys: true });
  if (!loaded.ok) return { ok: false, errors: [loaded.error] };
  const rawText = fs.readFileSync(loc.abs, 'utf8');
  const rawLines = rawText.split(/\r?\n/).length;

  if (action === 'check') {
    const val = validateLiteralPolicy(loaded.value, { repoRoot });
    return {
      ok: val.ok,
      action,
      path: loc.rel,
      schema_version: val.version,
      bytes: Buffer.byteLength(rawText, 'utf8'),
      lines: rawLines,
      reasons: val.normalized ? Object.keys(val.normalized.reasons).length : 0,
      rules: val.normalized ? val.normalized.rules.length : 0,
      files: val.normalized ? Object.keys(val.normalized.sites).length : 0,
      errors: val.errors,
    };
  }

  let res;
  if (action === 'prune') {
    res = pruneLiteralPolicy(repoRoot, loaded.value, { keepHashes });
  } else if (action === 'compact') {
    res = compactLiteralPolicy(loaded.value, { repoRoot, keepHashes, pruneUnusedReasons });
  } else {
    return { ok: false, errors: [`Unknown literal-policy action: ${action}`] };
  }
  if (!res.ok) return { ok: false, action, path: loc.rel, errors: res.errors };

  const formatted = formatCompactLiteralPolicy(res.policy);
  const outLines = formatted.split(/\r?\n/).length;
  if (outPath !== null && outPath !== undefined && (typeof outPath !== 'string' || outPath.trim() === '' || outPath.includes('\0') || outPath.startsWith('-'))) {
    return { ok: false, action, path: loc.rel, errors: [`Invalid --out path: ${JSON.stringify(outPath)}`] };
  }
  const targetRel = outPath ?? loc.rel;
  const targetAbs = path.isAbsolute(targetRel) ? path.resolve(targetRel) : path.resolve(repoRoot, targetRel);
  const relOut = path.relative(path.resolve(repoRoot), targetAbs).split(path.sep).join('/');
  if (!relOut || relOut === '..' || relOut.startsWith('../') || path.isAbsolute(relOut)) {
    return { ok: false, action, path: loc.rel, errors: [`Output path escapes repository root: ${targetRel}`] };
  }
  if (write && !dryRun) {
    try {
      assertNoSymlinkEscape(repoRoot, targetAbs);
      writeFileAtomicExcl(targetAbs, formatted);
    } catch (err) {
      return { ok: false, action, path: loc.rel, errors: [err.message] };
    }
  }
  return {
    ok: true,
    action,
    path: loc.rel,
    out_path: relOut,
    written: Boolean(write && !dryRun),
    dry_run: Boolean(dryRun || !write),
    lines_before: rawLines,
    lines_after: outLines,
    bytes_before: Buffer.byteLength(rawText, 'utf8'),
    bytes_after: Buffer.byteLength(formatted, 'utf8'),
    stats: res.stats,
    ...(res.pruned ? { pruned: res.pruned } : {}),
    errors: [],
  };
}
