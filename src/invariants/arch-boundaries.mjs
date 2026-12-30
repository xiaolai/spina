/**
 * Invariant `INV_ARCH_BOUNDARIES` (`authoritative_layer` + `required_registry_targets`)
 * in `contracts/routes.json`, `contracts/capabilities.json`, and `contracts/capabilities/*.json`.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  ALL_SURFACES,
  ALLOWED_AUTHORITATIVE_LAYERS,
  contractsDirRel,
  isManagedOutputPath,
  isUnderContractsDir,
  resolvePaths,
} from '../kernel/constants.mjs';
import { assertNoSymlinkEscape, inventoryRepo } from '../kernel/hash.mjs';
import { isTestOnlyPath, parseFileSymbolRef } from './ownership.mjs';
import { cmpCodeUnit, isPlainObject, readJsonSafe } from '../kernel/utils.mjs';
import {
  SOURCE_CODE_EXT_RE,
  compileSafeRegex,
  escapeRe,
  findStringLiterals,
  isSafeRepoRel,
  listRelFiles,
  normPosix,
  stripFileComments,
} from './guard-helpers.mjs';

const REGISTRY_TARGET_KEYS = new Set(['platform', 'file', 'symbol', 'token', 'case_token', 'forbid_default_fallback']);

function extractSymbolBlock(stripped, symbolName) {
  const rx = new RegExp(`\\b(?:enum|switch|struct|class|interface|object|func|fun|fn|const|let|var|export)\\b[^\\n{]{0,120}\\b${escapeRe(symbolName)}\\b|\\b${escapeRe(symbolName)}\\s*(?::|=|\\{)`, 'g');
  const m = rx.exec(stripped);
  if (!m) return null;
  const openIdx = stripped.indexOf('{', m.index);
  if (openIdx < 0) return null;
  let depth = 0;
  for (let i = openIdx; i < stripped.length; i++) {
    if (stripped[i] === '{') depth++;
    else if (stripped[i] === '}') {
      depth--;
      if (depth === 0) return stripped.slice(openIdx, i + 1);
    }
  }
  return stripped.slice(openIdx);
}

function hasRouteRegistrationToken(text, token) {
  const t = escapeRe(token);
  // Strict registration contexts only — never credit arbitrary quoted args such as print("board").
  const patterns = [
    new RegExp(`\\bcase\\s+(?:[A-Za-z0-9_]+)?\\.${t}\\b`),
    new RegExp(`\\bcase\\s+["'\`]${t}["'\`]`),
    new RegExp(`\\bcase\\s+${t}\\s*:`),
    new RegExp(`["'\`]${t}["'\`]\\s*(?::|=>)`),
    new RegExp(`\\.${t}\\s*(?:=>|:|\\{|,)`),
    new RegExp(`\\b(?:register|registerRoute|registerPane|registerTab|registerScreen|addRoute|addPane|route|pane)\\s*\\(\\s*["'\`]${t}["'\`]`, 'i'),
  ];
  return patterns.some((rx) => rx.test(text));
}

function collectArchEntries(repoRoot, config, errors) {
  const cDir = contractsDirRel(config);
  const routesRel = normPosix(config?.ownership?.routes_file ?? `${cDir}/routes.json`);
  const capLedgerRel = `${cDir}/capabilities.json`;
  const capDirRel = normPosix(config?.ownership?.capabilities_dir ?? `${cDir}/capabilities`);
  const entries = [];
  let hasOptIn = false;

  const inspectFile = (rel, sourceKind) => {
    const abs = path.join(repoRoot, rel);
    if (!fs.existsSync(abs)) return;
    try { assertNoSymlinkEscape(repoRoot, abs); } catch (err) {
      errors.push(`INV_ARCH_BOUNDARIES (${rel}): ${err.message}`);
      return;
    }
    const loaded = readJsonSafe(abs, rel, { requireObject: false, rejectDuplicateKeys: true });
    if (!loaded.ok) { errors.push(`INV_ARCH_BOUNDARIES (${rel}): ${loaded.error}`); return; }
    const doc = loaded.value;
    if (sourceKind === 'routes') {
      const routeItems = Array.isArray(doc)
        ? doc.map((r) => ({ id: isPlainObject(r) ? String(r.id ?? r.name ?? '') : '', raw: r }))
        : (isPlainObject(doc) && Array.isArray(doc.routes)
            ? doc.routes.map((r) => ({ id: isPlainObject(r) ? String(r.id ?? r.name ?? '') : '', raw: r }))
            : (isPlainObject(doc)
                ? Object.entries(doc)
                    .filter(([k]) => !k.startsWith('$') && k !== 'schema' && k !== 'schema_version' && k !== 'version')
                    .map(([k, v]) => ({ id: isPlainObject(v) && typeof v.id === 'string' && v.id.trim() ? v.id.trim() : k, raw: v }))
                : []));
      for (const { id, raw: r } of routeItems) {
        if (!isPlainObject(r)) continue;
        if (!Object.hasOwn(r, 'authoritative_layer') && !Object.hasOwn(r, 'required_registry_targets')) continue;
        hasOptIn = true;
        entries.push({ kind: 'route', source: rel, id, raw: r });
      }
      return;
    }
    const list = sourceKind === 'cap_ledger'
      ? (isPlainObject(doc) && Array.isArray(doc.capabilities) ? doc.capabilities : [])
      : (isPlainObject(doc) ? [doc] : []);
    for (const c of list) {
      if (!isPlainObject(c)) continue;
      if (!Object.hasOwn(c, 'authoritative_layer') && !Object.hasOwn(c, 'required_registry_targets')) continue;
      hasOptIn = true;
      entries.push({ kind: 'capability', source: rel, id: String(c.id ?? ''), raw: c });
    }
  };

  inspectFile(routesRel, 'routes');
  inspectFile(capLedgerRel, 'cap_ledger');
  const capDirAbs = path.join(repoRoot, capDirRel);
  if (fs.existsSync(capDirAbs)) {
    try {
      assertNoSymlinkEscape(repoRoot, capDirAbs);
      const inv = inventoryRepo(capDirAbs, { topLevelIgnore: new Set(), alwaysIgnore: new Set() });
      for (const abs of inv.files.sort(cmpCodeUnit)) {
        if (!abs.endsWith('.json')) continue;
        inspectFile(path.relative(repoRoot, abs).split(path.sep).join('/'), 'cap_shard');
      }
    } catch (err) {
      errors.push(`INV_ARCH_BOUNDARIES (${capDirRel}): ${err.message}`);
    }
  }
  return { hasOptIn, entries };
}

function stripRustCfgTest(src, rel) {
  if (!rel.endsWith('.rs')) return src;
  const rx = /#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]/g;
  let out = '';
  let last = 0;
  let m;
  while ((m = rx.exec(src)) !== null) {
    out += src.slice(last, m.index);
    const braceIdx = src.indexOf('{', rx.lastIndex);
    if (braceIdx < 0) {
      const semiIdx = src.indexOf(';', rx.lastIndex);
      last = semiIdx >= 0 ? semiIdx + 1 : src.length;
      rx.lastIndex = last;
      continue;
    }
    let depth = 0;
    let endIdx = src.length;
    for (let i = braceIdx; i < src.length; i++) {
      if (src[i] === '{') depth++;
      else if (src[i] === '}') {
        depth--;
        if (depth === 0) { endIdx = i + 1; break; }
      }
    }
    last = endIdx;
    rx.lastIndex = last;
  }
  out += src.slice(last);
  return out;
}

const INERT_OP_CALL_RE = /\b(?:eprintln|println|print|dbg|log|warn|error|info|debug|trace|assert(?:_eq|_ne)?|panic|format)!?\s*\([^;{}]*$/;

function hasCoreDispatchOpImpl(stripped, rel, op) {
  const prodText = stripRustCfgTest(stripped, rel);
  const lits = findStringLiterals(prodText);
  for (const lit of lits) {
    if (lit.value !== op) continue;
    const stmtStart = Math.max(0, prodText.lastIndexOf(';', lit.start - 1) + 1, prodText.lastIndexOf('{', lit.start - 1) + 1, prodText.lastIndexOf('}', lit.start - 1) + 1);
    const prefix = prodText.slice(stmtStart, lit.start);
    if (INERT_OP_CALL_RE.test(prefix)) continue;
    const after = prodText.slice(lit.end, Math.min(prodText.length, lit.end + 16));
    // Accept match/case arms, equality dispatch comparisons, or table/map key entries.
    if (/^\s*(?:=>|:|,|\|)/.test(after) || /(?:==|===|\bcase\b|\bmatch\b)\s*$/.test(prefix)) {
      return true;
    }
  }
  return false;
}

/**
 * Invariant `INV_ARCH_BOUNDARIES`: enforces `authoritative_layer` (`core`/`kernel`/`shell`)
 * and `required_registry_targets` route-registry closure (catches `tonus#1/#2` & `MochieIOSDeckView:1068`).
 */
export function checkArchBoundaries(repoRoot, config, { inventory = null, ctx = null } = {}) {
  const errors = [];
  const warnings = [];
  const { hasOptIn, entries } = collectArchEntries(repoRoot, config, errors);
  if (!hasOptIn && errors.length === 0) {
    return {
      invariant: 'INV_ARCH_BOUNDARIES',
      ok: true,
      verdict: 'NOT_APPLICABLE',
      skipped_reason: 'no authoritative_layer or required_registry_targets declared in routes/capabilities',
      checked_entries: 0,
      warnings: [],
      errors: [],
    };
  }
  const { files, readErrors } = listRelFiles(repoRoot, inventory);
  errors.push(...readErrors.map((e) => `INV_ARCH_BOUNDARIES: ${e}`));
  const p = resolvePaths(config);
  const coreRoots = config?.archetype === 'daemon' ? [p.daemon] : [p.core, p.core_rt];
  const coreFiles = files.filter((f) => !isTestOnlyPath(f) && !isManagedOutputPath(f, config) && coreRoots.some((r) => f.startsWith(`${r}/`)));
  const fileTextCache = new Map();
  const readStripped = (rel) => {
    if (fileTextCache.has(rel)) return fileTextCache.get(rel);
    const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, rel));
    const raw = ctx ? ctx.readText(abs) : fs.readFileSync(abs, 'utf8');
    const res = stripFileComments(rel, raw);
    fileTextCache.set(rel, res);
    return res;
  };

  for (const entry of entries) {
    const r = entry.raw;
    const label = `${entry.kind} "${entry.id || '(unnamed)'}" (${entry.source})`;
    if (Object.hasOwn(r, 'authoritative_layer')) {
      const layer = r.authoritative_layer;
      if (typeof layer !== 'string' || !ALLOWED_AUTHORITATIVE_LAYERS.includes(layer)) {
        errors.push(`INV_ARCH_BOUNDARIES ${label}: invalid authoritative_layer ${JSON.stringify(layer)} (allowed: ${ALLOWED_AUTHORITATIVE_LAYERS.join(', ')})`);
      } else if (layer === 'core' || layer === 'kernel') {
        const mappedCoreFiles = [];
        if (isPlainObject(r.files)) {
          for (const flist of Object.values(r.files)) {
            if (!Array.isArray(flist)) continue;
            for (const f of flist) {
              const ref = parseFileSymbolRef(f);
              if (ref && coreRoots.some((cr) => ref.file.startsWith(`${cr}/`))) mappedCoreFiles.push(ref.file);
            }
          }
        }
        if (isPlainObject(r.layer_files)) {
          for (const lk of ['core', 'kernel']) {
            for (const f of (Array.isArray(r.layer_files[lk]) ? r.layer_files[lk] : [])) {
              const ref = parseFileSymbolRef(f);
              if (ref && coreRoots.some((cr) => ref.file.startsWith(`${cr}/`))) mappedCoreFiles.push(ref.file);
            }
          }
        }
        const coreSymbols = Array.isArray(r.core_symbols) ? r.core_symbols.filter((s) => typeof s === 'string' && s.trim()) : [];
        const dispatchOps = Array.isArray(r.dispatch_ops) ? r.dispatch_ops.filter((s) => typeof s === 'string' && s.trim()) : [];
        const verifiedCoreFiles = [];
        for (const cf of mappedCoreFiles) {
          try {
            const cfAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, cf));
            if (!fs.existsSync(cfAbs) || !fs.lstatSync(cfAbs).isFile()) {
              errors.push(`INV_ARCH_BOUNDARIES ${label}: core implementation file missing: "${cf}"`);
            } else {
              verifiedCoreFiles.push(cf);
            }
          } catch (err) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: core implementation file rejected "${cf}": ${err.message}`);
          }
        }
        if (verifiedCoreFiles.length === 0 && coreSymbols.length === 0 && dispatchOps.length === 0) {
          errors.push(`INV_ARCH_BOUNDARIES ${label}: authoritative_layer="${layer}" requires at least one existing file under [${coreRoots.join(', ')}]/, core_symbols[], or dispatch_ops[]`);
        }
        for (const op of dispatchOps) {
          let foundOp = false;
          for (const cf of coreFiles) {
            try {
              const { stripped } = readStripped(cf);
              if (hasCoreDispatchOpImpl(stripped, cf, op)) { foundOp = true; break; }
            } catch {}
          }
          if (!foundOp) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: dispatch_op "${op}" not implemented under [${coreRoots.join(', ')}]/`);
          }
        }
        for (const sym of coreSymbols) {
          const symRx = new RegExp(`\\b${escapeRe(sym)}\\b`);
          let found = false;
          for (const cf of coreFiles) {
            try { if (symRx.test(readStripped(cf).stripped)) { found = true; break; } } catch {}
          }
          if (!found) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: core_symbol "${sym}" not found under [${coreRoots.join(', ')}]/ (layer bypass or missing core implementation)`);
          }
        }
        const forbiddenPats = Array.isArray(r.forbidden_shell_patterns) ? r.forbidden_shell_patterns : [];
        if (forbiddenPats.length > 0) {
          const shellCandidates = new Set();
          if (Array.isArray(r.shell_files)) {
            for (const sf of r.shell_files) if (isSafeRepoRel(sf) && fs.existsSync(path.join(repoRoot, sf))) shellCandidates.add(normPosix(sf));
          } else if (isPlainObject(r.files)) {
            for (const flist of Object.values(r.files)) {
              if (!Array.isArray(flist)) continue;
              for (const f of flist) {
                const ref = parseFileSymbolRef(f);
                if (ref && !coreRoots.some((cr) => ref.file.startsWith(`${cr}/`)) && fs.existsSync(path.join(repoRoot, ref.file))) {
                  shellCandidates.add(ref.file);
                }
              }
            }
          } else {
            for (const f of files) {
              if (SOURCE_CODE_EXT_RE.test(f) && !isTestOnlyPath(f) && !isManagedOutputPath(f, config) && !isUnderContractsDir(f, config) && !coreRoots.some((cr) => f.startsWith(`${cr}/`))) {
                shellCandidates.add(f);
              }
            }
          }
          for (const pat of forbiddenPats) {
            const rxRes = compileSafeRegex(pat);
            if (!rxRes.ok) { errors.push(`INV_ARCH_BOUNDARIES ${label}: invalid forbidden_shell_pattern: ${rxRes.error}`); continue; }
            for (const sf of shellCandidates) {
              try {
                const { stripped } = readStripped(sf);
                if (rxRes.rx.test(stripped)) {
                  errors.push(`INV_ARCH_BOUNDARIES ${label}: shell layer bypass in "${sf}" matches forbidden pattern /${pat}/ (authoritative_layer="${layer}")`);
                }
              } catch (err) {
                errors.push(`INV_ARCH_BOUNDARIES ${label}: failed scanning "${sf}": ${err.message}`);
              }
            }
          }
        }
        // Single-surface drift check (tonus#1): when applicable_platforms lists sibling platforms
        // and files map covers only a strict subset (no exemption/unsupported scope), fail closed.
        const appPlats = Array.isArray(r.applicable_platforms) ? r.applicable_platforms.filter((pl) => ALL_SURFACES.includes(pl)) : [];
        if (appPlats.length > 1 && isPlainObject(r.files) && Object.keys(r.files).length > 0) {
          const exempt = isPlainObject(r.modality_exemptions) ? r.modality_exemptions : {};
          const unsupportedScope = Array.isArray(r.scopes)
            ? new Set(r.scopes.filter((s) => isPlainObject(s) && s.supported === false).map((s) => s.platform))
            : new Set();
          const missingPlats = appPlats.filter((pl) => {
            if (Object.hasOwn(exempt, pl) || unsupportedScope.has(pl)) return false;
            const list = r.files[pl];
            return !Array.isArray(list) || list.length === 0;
          });
          if (missingPlats.length > 0) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: missing sibling platform implementation(s) [${missingPlats.join(', ')}] for authoritative_layer="${layer}"`);
          }
        }
      }
    }

    if (Object.hasOwn(r, 'required_registry_targets')) {
      const targets = r.required_registry_targets;
      if (!Array.isArray(targets) || targets.length === 0) {
        errors.push(`INV_ARCH_BOUNDARIES ${label}: required_registry_targets must be a non-empty array`);
        continue;
      }
      for (let ti = 0; ti < targets.length; ti++) {
        const rawT = targets[ti];
        let spec;
        if (typeof rawT === 'string') {
          const parsed = parseFileSymbolRef(rawT);
          if (!parsed) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: invalid required_registry_targets[${ti}] ${JSON.stringify(rawT)}`);
            continue;
          }
          spec = { file: parsed.file, symbol: parsed.symbol, token: entry.id, platform: null, forbid_default_fallback: false };
        } else if (isPlainObject(rawT)) {
          for (const k of Object.keys(rawT)) {
            if (!REGISTRY_TARGET_KEYS.has(k)) errors.push(`INV_ARCH_BOUNDARIES ${label}: unknown key "${k}" in required_registry_targets[${ti}]`);
          }
          if (!isSafeRepoRel(rawT.file)) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: invalid file in required_registry_targets[${ti}]`);
            continue;
          }
          if (Object.hasOwn(rawT, 'platform') && !ALL_SURFACES.includes(rawT.platform)) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: unknown platform "${rawT.platform}" in required_registry_targets[${ti}]`);
            continue;
          }
          spec = {
            file: normPosix(rawT.file),
            symbol: typeof rawT.symbol === 'string' && rawT.symbol.trim() ? rawT.symbol.trim() : null,
            token: typeof (rawT.token ?? rawT.case_token) === 'string' && String(rawT.token ?? rawT.case_token).trim()
              ? String(rawT.token ?? rawT.case_token).trim()
              : entry.id,
            platform: rawT.platform ?? null,
            forbid_default_fallback: rawT.forbid_default_fallback === true,
          };
        } else {
          errors.push(`INV_ARCH_BOUNDARIES ${label}: required_registry_targets[${ti}] must be a string or object`);
          continue;
        }
        if (!spec.token) {
          errors.push(`INV_ARCH_BOUNDARIES ${label}: empty route token for required_registry_targets[${ti}]`);
          continue;
        }
        const tAbs = path.join(repoRoot, spec.file);
        try {
          assertNoSymlinkEscape(repoRoot, tAbs);
          if (!fs.existsSync(tAbs) || !fs.lstatSync(tAbs).isFile()) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: missing registry target file "${spec.file}"`);
            continue;
          }
          const { stripped } = readStripped(spec.file);
          const scopeText = spec.symbol ? extractSymbolBlock(stripped, spec.symbol) : stripped;
          if (spec.symbol && scopeText === null) {
            errors.push(`INV_ARCH_BOUNDARIES ${label}: symbol "${spec.symbol}" not found in registry target "${spec.file}"`);
            continue;
          }
          if (!hasRouteRegistrationToken(scopeText, spec.token)) {
            const loc = spec.symbol ? `${spec.file}#${spec.symbol}` : spec.file;
            errors.push(`INV_ARCH_BOUNDARIES ${label}: ERR_MISSING_ROUTE_REGISTRATION — route "${spec.token}" is not registered in "${loc}"${spec.platform ? ` (${spec.platform})` : ''}`);
          }
          if (spec.forbid_default_fallback && (/\bdefault\s*:/.test(scopeText) || /\bcase\s+_\s*:/.test(scopeText))) {
            const loc = spec.symbol ? `${spec.file}#${spec.symbol}` : spec.file;
            errors.push(`INV_ARCH_BOUNDARIES ${label}: forbidden silent default fallback branch in "${loc}"`);
          }
        } catch (err) {
          errors.push(`INV_ARCH_BOUNDARIES ${label}: failed inspecting "${spec.file}": ${err.message}`);
        }
      }
    }
  }

  return {
    invariant: 'INV_ARCH_BOUNDARIES',
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'PASS' : 'FAIL',
    checked_entries: entries.length,
    warnings,
    errors,
  };
}
