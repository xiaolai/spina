/**
 * Zero-dependency structured JSON i18n compiler & parity validator (Decision #398).
 * Handles flat and nested plain-object locale trees, keeps per-level key sorting,
 * rejects empty/reserved keys, validates & emits plural forms, emits valid Android
 * BCP 47 folders (`values-b+zh+Hans`, `values-pt-rBR`), lowercase `aapt2` keys with
 * negative-number safety (`genres.-1` -> `genres_neg_1`), and safe XML/PO escaping.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { SPINA_GENERATOR_ABI_REV, contractsDirRel, resolvePaths } from '../kernel/constants.mjs';
import { cmpCodeUnit, generatedBanner, inventoryRepo } from '../kernel/hash.mjs';
import { stripComments } from '../kernel/lexer.mjs';
import { IDENT_KEYWORDS, isPlainObject, readJsonSafe, sanitizeSegment } from '../kernel/utils.mjs';

export const SOURCE_LOCALE = 'en';
const BCP47_RE = /^[a-z]{2,3}(?:-[A-Z][a-z]{3})?(?:-[A-Z]{2}|-[0-9]{3})?$/;
const RESERVED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const XML_CTRL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]|\p{Cs}/u;
export const RTL_LOCALES = new Set(['ar', 'he', 'fa', 'ur']);
export const NON_LATIN_LANGS = new Set(['zh', 'ja', 'ko', 'ar', 'he', 'fa', 'ur', 'ru', 'uk', 'be', 'bg', 'el', 'th', 'hi']);
const INT_PLACEHOLDER_NAMES = new Set(['count', 'n']);
export const PRINTF_TOKEN_RE = /%%|%([1-9]\d*\$)?[-+# 0']*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|ll|l|j|z|t|L)?[diuxXofFeEgGaAsScp@]/g;
export const RAW_PRINTF_NO_ESC_RE = /%(?:[1-9]\d*\$)?[-+# 0']*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|ll|l|j|z|t|L)?[diuxXofFeEgGaAsScp@]/g;
// Space flag omitted in named mode so prose like "50% in use" or "20% off" is never misread as "% i" / "% o".
const NAMED_FORBIDDEN_PRINTF_RE = /%(?:[1-9]\d*\$)?[-+#0']*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|ll|l|j|z|t|L)?[diuxXofFeEgGaAsScp@]/g;
const NAMED_TOKEN_RE = /\{\{|\}\}|%%|\{([a-zA-Z_][a-zA-Z0-9_]*)(?::(int|float|string))?\}/g;
export const DOLLAR_VAR_RE = /\$([A-Z][A-Z0-9_]*)\$/g;

const stripEscapedBraces = (str) => str.replace(/\{\{|\}\}/g, '');
const extractPlaceholders = (str) => [...stripEscapedBraces(str).matchAll(/\{([a-zA-Z0-9_]+)(?::(?:int|float|string))?\}/g)].map((m) => m[1]).sort(cmpCodeUnit);
const extractDollarVars = (str) => [...str.matchAll(DOLLAR_VAR_RE)].map((m) => m[1]).sort(cmpCodeUnit);
const extractPrintfSpecs = (str) => [...str.replace(/%%/g, '').matchAll(RAW_PRINTF_NO_ESC_RE)].map((m) => m[0]).sort(cmpCodeUnit);

const PLURAL_CATEGORIES = new Set(['zero', 'one', 'two', 'few', 'many', 'other']);
const LEAF_FIELDS = new Set(['value', 'plural', 'description', '$leaf']);

function resolveNamedType(name, explicitType) {
  if (explicitType === 'int' || explicitType === 'float' || explicitType === 'string') return explicitType;
  return INT_PLACEHOLDER_NAMES.has(name) ? 'int' : 'string';
}

function tokenizeNamed(str) {
  const tokens = [];
  let last = 0;
  for (const m of str.matchAll(NAMED_TOKEN_RE)) {
    if (m.index > last) tokens.push({ kind: 'text', value: str.slice(last, m.index) });
    if (m[0] === '{{') tokens.push({ kind: 'lit', value: '{' });
    else if (m[0] === '}}') tokens.push({ kind: 'lit', value: '}' });
    else if (m[0] === '%%') tokens.push({ kind: 'lit', value: '%' });
    else tokens.push({ kind: 'ph', name: m[1], type: resolveNamedType(m[1], m[2]) });
    last = m.index + m[0].length;
  }
  if (last < str.length) tokens.push({ kind: 'text', value: str.slice(last) });
  return tokens;
}

export function extractNamedMultiset(str) {
  return tokenizeNamed(str)
    .filter((t) => t.kind === 'ph')
    .map((t) => `${t.name}:${t.type}`)
    .sort(cmpCodeUnit);
}

function buildNamedArgSpec(baseStr) {
  const order = [];
  const indexMap = new Map();
  const typeMap = new Map();
  for (const tok of tokenizeNamed(baseStr)) {
    if (tok.kind !== 'ph') continue;
    if (!indexMap.has(tok.name)) {
      order.push(tok.name);
      indexMap.set(tok.name, order.length);
      typeMap.set(tok.name, tok.type);
    }
  }
  return { order, indexMap, typeMap };
}

function isNamedOrderReordered(str, indexMap) {
  const seen = [];
  for (const tok of tokenizeNamed(str)) {
    if (tok.kind !== 'ph' || seen.includes(tok.name)) continue;
    seen.push(tok.name);
  }
  for (let i = 1; i < seen.length; i++) {
    if ((indexMap.get(seen[i]) ?? 0) < (indexMap.get(seen[i - 1]) ?? 0)) return true;
  }
  return false;
}

function compileNamedString(str, argSpec, target, { positional = false, goPositional = false } = {}) {
  const tokens = tokenizeNamed(str);
  const escPct = (s) => s.replace(/%/g, '%%');
  const specFor = (type, fmtTarget) => {
    if (fmtTarget === 'swift') return type === 'int' ? 'lld' : type === 'float' ? 'f' : '@';
    return type === 'int' ? 'd' : type === 'float' ? 'f' : 's';
  };
  const hasPlaceholders = argSpec.order.length > 0;
  let out = '';
  for (const tok of tokens) {
    if (tok.kind === 'text' || tok.kind === 'lit') {
      if (target === 'dotnet') out += tok.value.replace(/\{/g, '{{').replace(/\}/g, '}}');
      else if (target === 'plain' || !hasPlaceholders) out += tok.value;
      else out += escPct(tok.value);
      continue;
    }
    const idx = argSpec.indexMap.get(tok.name);
    if (idx === undefined) {
      throw new Error(`Named placeholder "{${tok.name}}" is missing from argument specification`);
    }
    if (target === 'plain') {
      out += `{${tok.name}}`;
    } else if (target === 'dotnet') {
      out += `{${idx - 1}}`;
    } else {
      const sp = specFor(tok.type, target);
      if (goPositional) out += `%[${idx}]${sp}`;
      else if (positional) out += `%${idx}$${sp}`;
      else out += `%${sp}`;
    }
  }
  return out;
}

export function findRawPrintfSpecs(str) {
  return [...str.replace(/%%/g, '').matchAll(NAMED_FORBIDDEN_PRINTF_RE)].map((m) => m[0]);
}

function isStructuredLeaf(obj, allowLegacyFlatLeaf = false, loc = '', fullKey = '') {
  if (!isPlainObject(obj) || typeof obj.value !== 'string') return false;
  if (obj.$group === true) return false;
  const keys = Object.keys(obj);
  if (obj.$leaf === true) {
    for (const k of keys) if (!LEAF_FIELDS.has(k)) throw new Error(`${loc}.json key "${fullKey}" explicit $leaf forbids unknown field "${k}"`);
    if (obj.description !== undefined && typeof obj.description !== 'string') throw new Error(`${loc}.json key "${fullKey}.description" must be a string`);
    return true;
  }
  if (keys.length === 1 && keys[0] === 'value') return true;
  if (Object.hasOwn(obj, 'plural') && obj.plural !== undefined && obj.plural !== null && keys.every((k) => LEAF_FIELDS.has(k))) {
    if (obj.description !== undefined && typeof obj.description !== 'string') throw new Error(`${loc}.json key "${fullKey}.description" must be a string`);
    return true;
  }
  if (keys.length === 2 && keys.every((k) => k === 'value' || k === 'description') && typeof obj.description === 'string') {
    if (allowLegacyFlatLeaf) return true;
    throw new Error(`${loc}.json key "${fullKey}" is ambiguous ({description, value} inside nested catalog); add "$leaf": true or "$group": true`);
  }
  return false;
}

function flattenI18nTree(obj, loc, prefix = '', out = Object.create(null), allowLegacyFlatLeaf = null) {
  // Human-authored input key ordering is allowed; canonical sorting happens on emit (Tonus #3090 ruling).
  const legacyOk = allowLegacyFlatLeaf ?? (
    prefix === '' && !Object.values(obj).some((v) => isPlainObject(v) && (v.$group === true || (!isStructuredLeaf(v, true, loc, '<probe>') && Object.keys(v).some((k) => k !== 'value' && k !== 'description'))))
  );
  for (const k of Object.keys(obj)) {
    if (k === '$group' && obj[k] === true) continue;
    if (k === '$group') throw new Error(`contracts/i18n/${loc}.json "$group" at "${prefix || '<root>'}" must be boolean true`);
    if (k.length === 0) throw new Error(`contracts/i18n/${loc}.json forbids empty key at "${prefix || '<root>'}"`);
    if (RESERVED_KEYS.has(k)) throw new Error(`contracts/i18n/${loc}.json forbids reserved key "${k}"`);
    if (/[\r\n]/.test(k)) throw new Error(`${loc}.json key must not contain newlines: ${JSON.stringify(k)}`);
    const fullKey = prefix ? `${prefix}.${k}` : k;
    const val = obj[k];
    if (isPlainObject(val) && !isStructuredLeaf(val, legacyOk && prefix === '', loc, fullKey)) {
      if (Object.keys(val).filter((x) => x !== '$group').length === 0) {
        throw new Error(`contracts/i18n/${loc}.json nested group "${fullKey}" must not be empty`);
      }
      flattenI18nTree(val, loc, fullKey, out, legacyOk);
    } else {
      if (Object.hasOwn(out, fullKey)) {
        throw new Error(`contracts/i18n/${loc}.json duplicate flattened key "${fullKey}"`);
      }
      out[fullKey] = val;
    }
  }
  return out;
}

function normalizeEntry(entry, loc, key, { placeholderStyle = 'printf' } = {}) {
  if (typeof entry === 'string') {
    if (entry.trim().length === 0) throw new Error(`${loc}.json key "${key}" must be non-empty`);
    if (XML_CTRL_RE.test(entry)) throw new Error(`${loc}.json key "${key}" contains invalid XML 1.0 control char`);
    return { value: entry, description: '', plural: null };
  }
  if (isPlainObject(entry) && typeof entry.value === 'string') {
    if (entry.value.trim().length === 0) throw new Error(`${loc}.json key "${key}.value" must be non-empty`);
    if (XML_CTRL_RE.test(entry.value)) throw new Error(`${loc}.json key "${key}.value" contains invalid XML 1.0 control char`);
    let plural = null;
    if (entry.plural !== undefined && entry.plural !== null) {
      if (!isPlainObject(entry.plural)) throw new Error(`${loc}.json key "${key}.plural" must be an object`);
      const pKeys = Object.keys(entry.plural).sort(cmpCodeUnit);
      if (pKeys.length === 0 || !Object.hasOwn(entry.plural, 'other')) {
        throw new Error(`${loc}.json key "${key}.plural" must include required CLDR "other" fallback`);
      }
      plural = Object.create(null);
      const numericSpecs = new Set();
      for (const pk of pKeys) {
        if (!PLURAL_CATEGORIES.has(pk)) {
          throw new Error(`${loc}.json key "${key}.plural.${pk}" has invalid CLDR plural category`);
        }
        const pv = entry.plural[pk];
        if (typeof pv !== 'string' || pv.trim().length === 0) {
          throw new Error(`${loc}.json key "${key}.plural.${pk}" must be a non-empty string`);
        }
        if (XML_CTRL_RE.test(pv)) throw new Error(`${loc}.json key "${key}.plural.${pk}" contains invalid XML 1.0 control char`);
        const pvNoEsc = pv.replace(/%%/g, '');
        if (!/\{(?:n|count)(?::int)?\}|%(?:\d+\$)?(?:lld|d)/.test(pvNoEsc)) {
          throw new Error(`${loc}.json key "${key}.plural.${pk}" must reference a count placeholder ({n}, {count}, %d, or %lld)`);
        }
        const xcsProbe = pvNoEsc.replace(/\{(?:n|count)(?::int)?\}/g, '%lld');
        const specRe = placeholderStyle === 'named'
          ? /%(?:\d+\$)?[-+#0']*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|ll|l|j|z|t|L)?[diuxXofFeEgGaA]/g
          : /%(?:\d+\$)?[-+# 0']*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|ll|l|j|z|t|L)?[diuxXofFeEgGaA]/g;
        const foundSpecs = [...xcsProbe.matchAll(specRe)].map((m) => m[0]);
        if (foundSpecs.length !== 1) {
          throw new Error(`${loc}.json key "${key}.plural.${pk}" must contain exactly 1 numeric format specifier (found ${foundSpecs.length}: [${foundSpecs.join(', ')}])`);
        }
        numericSpecs.add(foundSpecs[0]);
        if (numericSpecs.size > 1) {
          throw new Error(`${loc}.json key "${key}.plural" has ambiguous or inconsistent numeric format specifiers (${[...numericSpecs].join(', ')})`);
        }
        plural[pk] = pv;
      }
    }
    return { value: entry.value, description: typeof entry.description === 'string' ? entry.description : '', plural };
  }
  throw new Error(`${loc}.json key "${key}" must be a non-empty string or structured leaf object`);
}

function normalizeResourceId(key, { lower = false } = {}) {
  let id = key.split('.').map(sanitizeSegment).join('_').replace(/_+/g, '_');
  if (lower) id = id.toLowerCase();
  if (/^\d/.test(id)) id = `s_${id}`;
  else if (lower && IDENT_KEYWORDS.has(id)) id = `r_${id}`;
  return id;
}

const xmlEscape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function androidEscape(s) {
  let out = xmlEscape(s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/'/g, "\\'"));
  if (/^[@?]/.test(out)) out = `\\${out}`;
  if (/^\s|\s$/.test(s)) out = `"${out}"`;
  return out;
}

const hasUnformattedPercent = (s) => /%(?!(?:\d+\$)?[-+# 0,(]*\d*(?:\.\d+)?[sSdDfFxX%])/.test(s);
const hasUnformattedPercentNamed = (s) => /%(?!(?:\d+\$)?[-+# 0,(]*\d*(?:\.\d+)?[sSdDfFxX])/.test(s.replace(/%%/g, ''));

const poEscape = (s) => s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t');

export function androidLocaleFolder(loc) {
  if (loc === SOURCE_LOCALE) return 'values';
  const parts = loc.split('-');
  if (parts.length === 2 && /^[A-Z]{2}$/.test(parts[1])) return `values-${parts[0]}-r${parts[1]}`;
  return `values-b+${parts.join('+')}`;
}

export function windowsLocaleFolder(loc) {
  return loc === 'en' ? 'en-US' : loc === 'ja' ? 'ja-JP' : loc;
}

export function loadI18nCatalogs(repoRoot, { placeholderStyle = 'printf', contractsDir = 'contracts' } = {}) {
  const dir = path.join(repoRoot, contractsDir, 'i18n');
  if (!fs.existsSync(dir)) throw new Error(`Missing ${contractsDir}/i18n/ directory`);
  const files = fs.readdirSync(dir).sort(cmpCodeUnit);
  const ftlFiles = files.filter((f) => f.endsWith('.ftl'));
  if (ftlFiles.length > 0) throw new Error(`Project Fluent (.ftl) is deferred in Spina v1; found: ${ftlFiles.join(', ')}`);
  const locales = files.filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)).sort(cmpCodeUnit);
  if (!locales.includes(SOURCE_LOCALE)) throw new Error(`${contractsDir}/i18n/ must contain source locale ${SOURCE_LOCALE}.json`);

  const dicts = {};
  for (const loc of locales) {
    if (!BCP47_RE.test(loc)) throw new Error(`Invalid BCP 47 locale filename: "${loc}.json"`);
    const loaded = readJsonSafe(path.join(dir, `${loc}.json`), `${contractsDir}/i18n/${loc}.json`, { rejectDuplicateKeys: true });
    if (!loaded.ok) throw new Error(loaded.error);
    const flat = flattenI18nTree(loaded.value, loc);
    dicts[loc] = Object.create(null);
    for (const k of Object.keys(flat).sort(cmpCodeUnit)) {
      dicts[loc][k] = normalizeEntry(flat[k], loc, k, { placeholderStyle });
    }
  }

  const baseKeys = Object.keys(dicts[SOURCE_LOCALE]).sort(cmpCodeUnit);
  const normRes = new Map();
  for (const k of baseKeys) {
    const r = normalizeResourceId(k, { lower: true });
    if (normRes.has(r)) throw new Error(`i18n resource identifier collision: "${normRes.get(r)}" and "${k}" both normalize to "${r}"`);
    normRes.set(r, k);
  }
  const baseSet = new Set(baseKeys);
  for (const k of baseKeys) {
    if (dicts[SOURCE_LOCALE][k].plural && baseSet.has(`${k}.plural`)) {
      throw new Error(`i18n synthetic key collision: "${k}" has plural variations colliding with key "${k}.plural"`);
    }
  }
  const errors = [];
  const namedMode = placeholderStyle === 'named';
  const checkStrParity = (loc, label, baseStr, locStr) => {
    if (namedMode) {
      const baseNamed = extractNamedMultiset(baseStr);
      const locNamed = extractNamedMultiset(locStr);
      if (JSON.stringify(baseNamed) !== JSON.stringify(locNamed)) {
        errors.push(`${loc}.json key "${label}" named placeholder mismatch: [${baseNamed.join(', ')}] vs [${locNamed.join(', ')}]`);
      }
      const rawPf = findRawPrintfSpecs(locStr);
      if (rawPf.length > 0) {
        errors.push(`${loc}.json key "${label}" forbids raw printf specifier(s) under placeholder_style="named": [${rawPf.join(', ')}]`);
      }
    } else {
      const basePH = extractPlaceholders(baseStr);
      const locPH = extractPlaceholders(locStr);
      if (JSON.stringify(basePH) !== JSON.stringify(locPH)) {
        errors.push(`${loc}.json key "${label}" placeholder mismatch: [${basePH.join(', ')}] vs [${locPH.join(', ')}]`);
      }
      const basePF = extractPrintfSpecs(baseStr);
      const locPF = extractPrintfSpecs(locStr);
      if (JSON.stringify(basePF) !== JSON.stringify(locPF)) {
        errors.push(`${loc}.json key "${label}" printf specifier mismatch: [${basePF.join(', ')}] vs [${locPF.join(', ')}]`);
      }
    }
    const baseDV = extractDollarVars(baseStr);
    const locDV = extractDollarVars(locStr);
    if (JSON.stringify(baseDV) !== JSON.stringify(locDV)) {
      errors.push(`${loc}.json key "${label}" $VAR$ placeholder mismatch: [${baseDV.join(', ')}] vs [${locDV.join(', ')}]`);
    }
  };
  for (const loc of locales) {
    const locSet = new Set(Object.keys(dicts[loc]));
    for (const k of baseKeys) if (!locSet.has(k)) errors.push(`${loc}.json missing key "${k}"`);
    for (const k of locSet) if (!baseSet.has(k)) errors.push(`${loc}.json has extra key "${k}" not in ${SOURCE_LOCALE}.json`);
    for (const k of baseKeys) {
      if (!locSet.has(k)) continue;
      if (namedMode && loc === SOURCE_LOCALE) {
        const rawPf = findRawPrintfSpecs(dicts[loc][k].value);
        if (rawPf.length > 0) {
          errors.push(`${loc}.json key "${k}" forbids raw printf specifier(s) under placeholder_style="named": [${rawPf.join(', ')}]`);
        }
        if (dicts[loc][k].plural) {
          const baseOtherNamed = extractNamedMultiset(dicts[loc][k].plural.other);
          for (const pk of Object.keys(dicts[loc][k].plural).sort(cmpCodeUnit)) {
            const pRaw = findRawPrintfSpecs(dicts[loc][k].plural[pk]);
            if (pRaw.length > 0) {
              errors.push(`${loc}.json key "${k}.plural.${pk}" forbids raw printf specifier(s) under placeholder_style="named": [${pRaw.join(', ')}]`);
            }
            if (pk !== 'other') {
              const pkNamed = extractNamedMultiset(dicts[loc][k].plural[pk]);
              if (JSON.stringify(pkNamed) !== JSON.stringify(baseOtherNamed)) {
                errors.push(`${loc}.json key "${k}.plural.${pk}" named placeholder multiset [${pkNamed.join(', ')}] must match "${k}.plural.other" [${baseOtherNamed.join(', ')}] to avoid gettext argument gaps and Go EXTRA args`);
              }
            }
          }
        }
      }
      checkStrParity(loc, k, dicts[SOURCE_LOCALE][k].value, dicts[loc][k].value);
      const bPl = dicts[SOURCE_LOCALE][k].plural;
      const lPl = dicts[loc][k].plural;
      if (Boolean(bPl) !== Boolean(lPl)) {
        errors.push(`${loc}.json key "${k}" plural presence mismatch vs ${SOURCE_LOCALE}.json`);
      } else if (bPl && lPl) {
        checkStrParity(loc, `${k}.plural.other`, bPl.other, lPl.other);
        for (const pk of Object.keys(lPl).sort(cmpCodeUnit)) {
          if (pk === 'other') continue;
          const ref = Object.hasOwn(bPl, pk) ? bPl[pk] : bPl.other;
          checkStrParity(loc, `${k}.plural.${pk}`, ref, lPl[pk]);
        }
      }
    }
  }
  if (errors.length > 0) throw new Error(`i18n parity check failed:\n  - ${errors.join('\n  - ')}`);
  return { locales, keys: baseKeys, dicts };
}

function buildKeyArgSpecs(locales, keys, dicts, namedMode) {
  if (!namedMode) return null;
  const specs = Object.create(null);
  for (const k of keys) {
    const valSpec = buildNamedArgSpec(dicts[SOURCE_LOCALE][k].value);
    const valTokCount = tokenizeNamed(dicts[SOURCE_LOCALE][k].value).filter((t) => t.kind === 'ph').length;
    const valReordered = valTokCount !== valSpec.order.length || locales.some((loc) => isNamedOrderReordered(dicts[loc][k].value, valSpec.indexMap));
    let pluralSpec = null;
    let pluralReordered = false;
    if (dicts[SOURCE_LOCALE][k].plural) {
      const bPl = dicts[SOURCE_LOCALE][k].plural;
      const orderedCats = ['other', ...Object.keys(bPl).filter((c) => c !== 'other').sort(cmpCodeUnit)];
      const order = [];
      const indexMap = new Map();
      const typeMap = new Map();
      for (const cat of orderedCats) {
        for (const tok of tokenizeNamed(bPl[cat])) {
          if (tok.kind !== 'ph' || indexMap.has(tok.name)) continue;
          order.push(tok.name);
          indexMap.set(tok.name, order.length);
          typeMap.set(tok.name, tok.type);
        }
      }
      pluralSpec = { order, indexMap, typeMap };
      const hasNonSequential = (pv) => {
        const toks = tokenizeNamed(pv).filter((t) => t.kind === 'ph');
        return !toks.every((tok, idx) => pluralSpec.indexMap.get(tok.name) === idx + 1);
      };
      pluralReordered = locales.some((loc) => (
        Object.values(dicts[loc][k].plural ?? {}).some(hasNonSequential)
      ));
    }
    specs[k] = { valSpec, valReordered, pluralSpec, pluralReordered };
  }
  return specs;
}

function renderXcstrings(locales, keys, dicts, { argSpecs = null } = {}) {
  const strings = Object.create(null);
  for (const k of keys) {
    const localizations = Object.create(null);
    const pluralLocs = Object.create(null);
    let hasPlural = false;
    const spec = argSpecs?.[k] ?? null;
    for (const loc of locales) {
      const entry = dicts[loc][k];
      const val = spec
        ? compileNamedString(entry.value, spec.valSpec, 'swift', { positional: spec.valSpec.order.length > 1 || spec.valReordered })
        : entry.value;
      localizations[loc] = { stringUnit: { state: 'translated', value: val } };
      if (entry.plural) {
        hasPlural = true;
        const plural = Object.create(null);
        for (const pk of Object.keys(entry.plural)) {
          const xcsVal = spec
            ? compileNamedString(entry.plural[pk], spec.pluralSpec, 'swift', { positional: spec.pluralSpec.order.length > 1 || spec.pluralReordered })
            : entry.plural[pk].replace(/\{(?:n|count)\}/g, '%lld');
          plural[pk] = { stringUnit: { state: 'translated', value: xcsVal } };
        }
        pluralLocs[loc] = { variations: { plural } };
      }
    }
    const desc = dicts[SOURCE_LOCALE][k].description;
    strings[k] = {
      ...(desc ? { comment: desc } : {}),
      extractionState: 'manual',
      localizations,
    };
    if (hasPlural) {
      strings[`${k}.plural`] = {
        comment: `${k} plural variations`,
        extractionState: 'manual',
        localizations: pluralLocs,
      };
    }
  }
  return JSON.stringify({ sourceLanguage: SOURCE_LOCALE, strings, version: '1.0' }, null, 2) + '\n';
}

function renderAndroidStringsXml(dict, keys, banner, { argSpecs = null } = {}) {
  const rows = [];
  for (const k of keys) {
    const id = normalizeResourceId(k, { lower: true });
    const spec = argSpecs?.[k] ?? null;
    const rawVal = spec ? compileNamedString(dict[k].value, spec.valSpec, 'android', { positional: true }) : dict[k].value;
    const fmtAttr = (spec ? hasUnformattedPercentNamed(rawVal) : hasUnformattedPercent(rawVal)) ? ' formatted="false"' : '';
    rows.push(`    <string name="${id}"${fmtAttr}>${androidEscape(rawVal)}</string>`);
    if (dict[k].plural) {
      rows.push(`    <plurals name="${id}_plural">`);
      for (const pk of Object.keys(dict[k].plural)) {
        const pv = spec ? compileNamedString(dict[k].plural[pk], spec.pluralSpec, 'android', { positional: true }) : dict[k].plural[pk];
        rows.push(`        <item quantity="${xmlEscape(pk)}">${androidEscape(pv)}</item>`);
      }
      rows.push('    </plurals>');
    }
  }
  return `<?xml version="1.0" encoding="utf-8"?>\n${banner}\n<resources>\n${rows.join('\n')}\n</resources>\n`;
}

function printfToDotnet(str) {
  let hasArgSpec = false;
  for (const m of str.matchAll(PRINTF_TOKEN_RE)) {
    if (m[0] !== '%%') { hasArgSpec = true; break; }
  }
  if (!hasArgSpec) return str.replace(/%%/g, '%');
  let idx = 0;
  return str.replace(
    /%%|%([1-9]\d*\$)?[-+# 0']*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|ll|l|j|z|t|L)?[diuxXofFeEgGaAsScp@]|[{}]/g,
    (match, pos) => {
      if (match === '%%') return '%';
      if (match === '{') return '{{';
      if (match === '}') return '}}';
      if (pos) return `{${Number(pos.slice(0, -1)) - 1}}`;
      return `{${idx++}}`;
    },
  );
}

function renderResw(dict, keys, banner, { argSpecs = null } = {}) {
  const rows = keys.map((k) => {
    const safeKey = xmlEscape(k).replace(/--/g, '&#45;&#45;');
    const note = dict[k].plural ? `\n    <comment>UNSUPPORTED_PLURAL: ${safeKey} plural forms omitted in .resw</comment>` : '';
    const spec = argSpecs?.[k] ?? null;
    const val = spec ? compileNamedString(dict[k].value, spec.valSpec, 'dotnet') : printfToDotnet(dict[k].value);
    return `  <data name="${xmlEscape(normalizeResourceId(k))}" xml:space="preserve">\n    <value>${xmlEscape(val)}</value>${note}\n  </data>`;
  });
  return `<?xml version="1.0" encoding="utf-8"?>\n${banner}\n<root>\n  <resheader name="resmimetype"><value>text/microsoft-resx</value></resheader>\n  <resheader name="version"><value>2.0</value></resheader>\n${rows.join('\n')}\n</root>\n`;
}

function renderHarmonyStringJson(dict, keys, { argSpecs = null } = {}) {
  const items = keys.map((k) => {
    const spec = argSpecs?.[k] ?? null;
    const val = spec ? compileNamedString(dict[k].value, spec.valSpec, 'plain') : dict[k].value;
    const base = { name: normalizeResourceId(k, { lower: true }), value: val };
    if (dict[k].plural) base._unsupported_plural = true;
    return base;
  });
  return JSON.stringify({ string: items }, null, 2) + '\n';
}

export function gettextPluralRule(loc) {
  const lower = loc.toLowerCase();
  const base = lower.split('-')[0];
  if (/^(?:zh|ja|ko|th|vi|id|ms)$/.test(base)) return { n: 1, expr: '0', cats: ['other'] };
  if (base === 'fr' || lower === 'pt-br') return { n: 2, expr: '(n > 1)', cats: ['one', 'other'] };
  if (base === 'is') return { n: 2, expr: '(n%10==1 && n%100!=11 ? 0 : 1)', cats: ['one', 'other'] };
  if (/^(?:ru|uk|be|hr|sr|bs)$/.test(base)) return { n: 3, expr: '(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<12 || n%100>14) ? 1 : 2)', cats: ['one', 'few', 'many'] };
  if (base === 'pl') return { n: 3, expr: '(n==1 ? 0 : n%10>=2 && n%10<=4 && (n%100<12 || n%100>14) ? 1 : 2)', cats: ['one', 'few', 'many'] };
  if (base === 'cs' || base === 'sk') return { n: 3, expr: '(n==1 ? 0 : (n>=2 && n<=4) ? 1 : 2)', cats: ['one', 'few', 'other'] };
  if (base === 'ar') return { n: 6, expr: '(n==0 ? 0 : n==1 ? 1 : n==2 ? 2 : n%100>=3 && n%100<=10 ? 3 : n%100>=11 ? 4 : 5)', cats: ['zero', 'one', 'two', 'few', 'many', 'other'] };
  if (base === 'he') return { n: 3, expr: '(n==1 ? 0 : n==2 ? 1 : 2)', cats: ['one', 'two', 'other'], legacyHeaderOnPluralOnly: true };
  if (base === 'fa' || base === 'ur') return { n: 2, expr: '(n != 1)', cats: ['one', 'other'], legacyHeaderOnPluralOnly: true };
  if (/^(?:en|de|nl|es|it|pt|sv|da|nb|nn|no|fi|el|hu|tr|ca|et)$/.test(base)) return { n: 2, expr: '(n != 1)', cats: ['one', 'other'] };
  return null;
}

function renderGettextPo(loc, baseDict, dict, keys, banner, { argSpecs = null, linuxTarget = 'rust' } = {}) {
  const hasPlural = keys.some((k) => Boolean(baseDict[k].plural && dict[k].plural));
  const rule = gettextPluralRule(loc);
  if (hasPlural && !rule) {
    throw new Error(`gettext .po (${loc}) has no registered CLDR Plural-Forms rule; refuse silent English fallback`);
  }
  const effRule = rule ?? { n: 2, expr: '(n != 1)', cats: ['one', 'other'] };
  const pf = `nplurals=${effRule.n}; plural=${effRule.expr};`;
  const lines = [
    banner, 'msgid ""', 'msgstr ""',
    `"Project-Id-Version: spina-app 1.0\\n"`,
    `"PO-Revision-Date: 1970-01-01 00:00+0000\\n"`,
    `"Last-Translator: spina\\n"`,
    `"Language-Team: spina\\n"`,
    `"Language: ${loc}\\n"`,
    '"MIME-Version: 1.0\\n"',
    '"Content-Type: text/plain; charset=UTF-8\\n"',
    '"Content-Transfer-Encoding: 8bit\\n"',
    ...(rule && (!rule.legacyHeaderOnPluralOnly || hasPlural) ? [`"Plural-Forms: ${pf}\\n"`] : []),
    '',
  ];
  const isGo = linuxTarget === 'go';
  for (const k of keys) {
    const bp = baseDict[k].plural;
    const lp = dict[k].plural;
    const spec = argSpecs?.[k] ?? null;
    lines.push(`#. key: ${k}`, `msgctxt "${poEscape(k)}"`);
    if (bp && lp) {
      for (const cat of Object.keys(lp)) {
        const isOneMirror = effRule.n === 1 && cat === 'one' && lp.one === lp.other;
        if (!isOneMirror && !effRule.cats.includes(cat) && !(effRule.n === 3 && cat === 'other')) {
          throw new Error(`gettext .po (${loc}) key "${k}" plural category "${cat}" is unsupported by Plural-Forms (${pf})`);
        }
      }
      const pPos = spec ? spec.pluralReordered : false;
      const pOpts = { positional: !isGo && pPos, goPositional: isGo && pPos };
      const idOne = spec ? compileNamedString(bp.one ?? bp.other, spec.pluralSpec, 'po', pOpts) : (bp.one ?? bp.other);
      const idOther = spec ? compileNamedString(bp.other, spec.pluralSpec, 'po', pOpts) : bp.other;
      lines.push(`msgid "${poEscape(idOne)}"`, `msgid_plural "${poEscape(idOther)}"`);
      for (let i = 0; i < effRule.n; i++) {
        const cat = effRule.cats[i];
        const raw = lp[cat] ?? lp.other;
        const val = spec ? compileNamedString(raw, spec.pluralSpec, 'po', pOpts) : raw;
        lines.push(`msgstr[${i}] "${poEscape(val)}"`);
      }
      lines.push('');
    } else {
      const vPos = spec ? spec.valReordered : false;
      const vOpts = { positional: !isGo && vPos, goPositional: isGo && vPos };
      const idVal = spec ? compileNamedString(baseDict[k].value, spec.valSpec, 'po', vOpts) : baseDict[k].value;
      const locVal = spec ? compileNamedString(dict[k].value, spec.valSpec, 'po', vOpts) : dict[k].value;
      lines.push(`msgid "${poEscape(idVal)}"`, `msgstr "${poEscape(locVal)}"`, '');
    }
  }
  return lines.join('\n');
}

function renderWebJson(locales, keys, dicts, i18nSha256, { argSpecs = null } = {}) {
  const messages = Object.create(null);
  const plurals = Object.create(null);
  for (const loc of locales) {
    messages[loc] = Object.create(null);
    plurals[loc] = Object.create(null);
    for (const k of keys) {
      const spec = argSpecs?.[k] ?? null;
      messages[loc][k] = spec ? compileNamedString(dicts[loc][k].value, spec.valSpec, 'plain') : dicts[loc][k].value;
      if (dicts[loc][k].plural) {
        if (spec) {
          const pOut = Object.create(null);
          for (const pk of Object.keys(dicts[loc][k].plural)) {
            pOut[pk] = compileNamedString(dicts[loc][k].plural[pk], spec.pluralSpec, 'plain');
          }
          plurals[loc][k] = pOut;
        } else {
          plurals[loc][k] = dicts[loc][k].plural;
        }
      }
    }
  }
  return JSON.stringify({
    _generated: `@generated by spina-gen/${SPINA_GENERATOR_ABI_REV} i18n_sha256:${i18nSha256} — DO NOT EDIT`,
    sourceLocale: SOURCE_LOCALE,
    locales,
    messages,
    plurals,
  }, null, 2) + '\n';
}

function renderWinLocalizedStringsHelper(i18nSha256) {
  const banner = generatedBanner(i18nSha256, 'slash', 'i18n');
  return [
    banner,
    '#nullable enable',
    'using System;',
    'using System.Globalization;',
    'using System.Threading;',
    '',
    'namespace Spina.Generated;',
    '',
    'public static class LocalizedStrings',
    '{',
    '    private static readonly object s_loaderLock = new();',
    '    private static Func<string, string?>? s_overrideResolver;',
    '    private static Func<string, string?>? s_loader;',
    '',
    '    /// <summary>Optional host/test resolver override (pass null to restore cached ResourceLoader).</summary>',
    '    public static void SetResolver(Func<string, string?>? resolver) => Volatile.Write(ref s_overrideResolver, resolver);',
    '',
    '    private static Func<string, string?>? GetOrCreateLoader()',
    '    {',
    '        var cached = Volatile.Read(ref s_loader);',
    '        if (cached is not null) return cached;',
    '        lock (s_loaderLock)',
    '        {',
    '            if (s_loader is not null) return s_loader;',
    '            s_loader = CreateResourceLoader();',
    '            return s_loader;',
    '        }',
    '    }',
    '',
    '    private static Func<string, string?>? CreateResourceLoader()',
    '    {',
    '        try',
    '        {',
    '            Type? loaderType =',
    '                Type.GetType("Microsoft.Windows.ApplicationModel.Resources.ResourceLoader, Microsoft.Windows.ApplicationModel.Resources.Projection")',
    '                ?? Type.GetType("Microsoft.Windows.ApplicationModel.Resources.ResourceLoader, Microsoft.Windows.SDK.NET");',
    '            if (loaderType is null)',
    '            {',
    '                foreach (var asm in AppDomain.CurrentDomain.GetAssemblies())',
    '                {',
    '                    loaderType = asm.GetType("Microsoft.Windows.ApplicationModel.Resources.ResourceLoader", throwOnError: false);',
    '                    if (loaderType is not null) break;',
    '                }',
    '            }',
    '            if (loaderType is null) return null;',
    '            var instance = Activator.CreateInstance(loaderType);',
    '            var method = loaderType.GetMethod("GetString", new[] { typeof(string) });',
    '            if (instance is null || method is null) return null;',
    '            return key => method.Invoke(instance, new object[] { key }) as string;',
    '        }',
    '        catch',
    '        {',
    '            return null;',
    '        }',
    '    }',
    '',
    '    public static string Get(string key)',
    '    {',
    '        if (string.IsNullOrEmpty(key)) return key ?? string.Empty;',
    '        var resolver = Volatile.Read(ref s_overrideResolver) ?? GetOrCreateLoader();',
    '        if (resolver is null) return key;',
    '        try',
    '        {',
    '            var value = resolver(key);',
    '            return string.IsNullOrEmpty(value) ? key : value;',
    '        }',
    '        catch',
    '        {',
    '            return key;',
    '        }',
    '    }',
    '',
    '    public static string Format(string key, params object?[] args)',
    '    {',
    '        var template = Get(key);',
    '        if (args is null || args.Length == 0) return template;',
    '        try',
    '        {',
    '            return string.Format(CultureInfo.CurrentCulture, template, args);',
    '        }',
    '        catch (FormatException)',
    '        {',
    '            return template;',
    '        }',
    '        catch (ArgumentNullException)',
    '        {',
    '            return template;',
    '        }',
    '    }',
    '}',
    '',
  ].join('\n');
}

export function goIdentForLocale(loc) {
  return String(loc)
    .split(/[^a-zA-Z0-9]+/)
    .filter(Boolean)
    .map((part) => part[0].toUpperCase() + part.slice(1))
    .join('');
}

function renderGoPoEmbed(locales, i18nSha256) {
  const banner = generatedBanner(i18nSha256, 'slash', 'i18n');
  const lines = [
    banner,
    'package po',
    '',
    'import _ "embed"',
    '',
    '// Embedded gettext catalogs generated by Spina so translations work regardless of working directory.',
  ];
  const seen = new Set();
  for (const loc of [...locales].sort(cmpCodeUnit)) {
    const ident = goIdentForLocale(loc);
    if (!ident || seen.has(ident)) throw new Error(`Go embed identifier collision for locale "${loc}" (${ident})`);
    seen.add(ident);
    lines.push('', `//go:embed ${loc}.po`, `var ${ident} []byte`);
  }
  return lines.join('\n') + '\n';
}


export function generateI18n(config, repoRoot, i18nSha256) {
  if (config.contracts.i18n === 'none') return [];
  const placeholderStyle = config.i18n?.placeholder_style ?? 'printf';
  const namedMode = placeholderStyle === 'named';
  const { locales, keys, dicts } = loadI18nCatalogs(repoRoot, { placeholderStyle, contractsDir: contractsDirRel(config) });
  const argSpecs = buildKeyArgSpecs(locales, keys, dicts, namedMode);
  const platforms = new Set(config.platforms);
  const p = resolvePaths(config);
  const outputs = [];
  const xmlBanner = generatedBanner(i18nSha256, 'xml', 'i18n');
  const hashBanner = generatedBanner(i18nSha256, 'hash', 'i18n');

  if (platforms.has('macos') || platforms.has('ios')) {
    outputs.push({ relPath: `${p.apple}/Generated/Localizable.xcstrings`, content: renderXcstrings(locales, keys, dicts, { argSpecs }) });
  }
  if (platforms.has('android')) {
    for (const loc of locales) {
      outputs.push({ relPath: `${p.android}/generated/res/${androidLocaleFolder(loc)}/strings.xml`, content: renderAndroidStringsXml(dicts[loc], keys, xmlBanner, { argSpecs }) });
    }
  }
  if (platforms.has('windows')) {
    const winSeen = new Set();
    for (const loc of locales) {
      const winLoc = windowsLocaleFolder(loc);
      if (winSeen.has(winLoc)) throw new Error(`Windows locale alias collision: "${loc}" maps to duplicate folder "${winLoc}"`);
      winSeen.add(winLoc);
      outputs.push({ relPath: `${p.windows}/Generated/Strings/${winLoc}/Resources.resw`, content: renderResw(dicts[loc], keys, xmlBanner, { argSpecs }) });
    }
    if (config.i18n?.win_helper === true) {
      outputs.push({ relPath: `${p.windows}/Generated/LocalizedStrings.g.cs`, content: renderWinLocalizedStringsHelper(i18nSha256) });
    }
  }
  if (platforms.has('harmony')) {
    for (const loc of locales) {
      const folder = loc === SOURCE_LOCALE ? 'base' : loc;
      outputs.push({ relPath: `${p.harmony}/entry/src/main/resources/${folder}/element/string.json`, content: renderHarmonyStringJson(dicts[loc], keys, { argSpecs }) });
    }
  }
  if (platforms.has('linux')) {
    const linuxTarget = config.targets?.linux ?? 'rust';
    for (const loc of locales) {
      outputs.push({ relPath: `${p.linux}/generated/po/${loc}.po`, content: renderGettextPo(loc, dicts[SOURCE_LOCALE], dicts[loc], keys, hashBanner, { argSpecs, linuxTarget }) });
    }
    if (config.i18n?.go_embed === true) {
      outputs.push({ relPath: `${p.linux}/generated/po/embed.go`, content: renderGoPoEmbed(locales, i18nSha256) });
    }
  }
  if (platforms.has('web')) {
    outputs.push({ relPath: `${p.web}/generated/i18n.generated.json`, content: renderWebJson(locales, keys, dicts, i18nSha256, { argSpecs }) });
  }
  return outputs;
}
