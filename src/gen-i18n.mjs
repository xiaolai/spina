/**
 * Zero-dependency structured JSON i18n compiler & parity validator (Decision #398).
 * Handles flat and nested plain-object locale trees, keeps per-level key sorting,
 * rejects empty/reserved keys, validates & emits plural forms, emits valid Android
 * BCP 47 folders (`values-b+zh+Hans`, `values-pt-rBR`), lowercase `aapt2` keys with
 * negative-number safety (`genres.-1` -> `genres_neg_1`), and safe XML/PO escaping.
 */

import fs from 'node:fs';
import path from 'node:path';
import { SPINA_VERSION } from './constants.mjs';
import { cmpCodeUnit, generatedBanner } from './hash.mjs';
import { isPlainObject, readJsonSafe, sanitizeSegment } from './utils.mjs';

const SOURCE_LOCALE = 'en';
const BCP47_RE = /^[a-z]{2,3}(?:-[A-Z][a-z]{3})?(?:-[A-Z]{2}|-[0-9]{3})?$/;
const RESERVED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const XML_CTRL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]|\p{Cs}/u;

const extractPlaceholders = (str) => [...new Set([...str.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]))].sort();

const PLURAL_CATEGORIES = new Set(['zero', 'one', 'two', 'few', 'many', 'other']);
const LEAF_FIELDS = new Set(['value', 'plural', 'description', '$leaf']);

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

function isJsArrayIndexKey(k) {
  return /^(?:0|[1-9]\d*)$/.test(k) && Number(k) <= 4294967294;
}

function assertSortedKeys(obj, loc, pathLabel) {
  // ES2015 always hoists array-index keys ("0", "1", ...) before string keys ("-1", "a") on JSON.parse.
  const rawKeys = Object.keys(obj);
  const nonIdx = rawKeys.filter((k) => !isJsArrayIndexKey(k));
  const sortedNonIdx = [...nonIdx].sort(cmpCodeUnit);
  if (JSON.stringify(nonIdx) !== JSON.stringify(sortedNonIdx)) {
    throw new Error(`contracts/i18n/${loc}.json keys at "${pathLabel || '<root>'}" must be sorted alphabetically`);
  }
}

function flattenI18nTree(obj, loc, prefix = '', out = Object.create(null), allowLegacyFlatLeaf = null) {
  assertSortedKeys(obj, loc, prefix);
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

function normalizeEntry(entry, loc, key) {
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
      for (const pk of pKeys) {
        if (!PLURAL_CATEGORIES.has(pk)) {
          throw new Error(`${loc}.json key "${key}.plural.${pk}" has invalid CLDR plural category`);
        }
        const pv = entry.plural[pk];
        if (typeof pv !== 'string' || pv.trim().length === 0) {
          throw new Error(`${loc}.json key "${key}.plural.${pk}" must be a non-empty string`);
        }
        if (XML_CTRL_RE.test(pv)) throw new Error(`${loc}.json key "${key}.plural.${pk}" contains invalid XML 1.0 control char`);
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
  return id;
}

const xmlEscape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function androidEscape(s) {
  let out = xmlEscape(s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/'/g, "\\'"));
  if (/^[@?]/.test(out)) out = `\\${out}`;
  return out;
}

const poEscape = (s) => s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t');

function androidLocaleFolder(loc) {
  if (loc === SOURCE_LOCALE) return 'values';
  const parts = loc.split('-');
  if (parts.length === 2 && /^[A-Z]{2}$/.test(parts[1])) return `values-${parts[0]}-r${parts[1]}`;
  return `values-b+${parts.join('+')}`;
}

export function loadI18nCatalogs(repoRoot) {
  const dir = path.join(repoRoot, 'contracts', 'i18n');
  if (!fs.existsSync(dir)) throw new Error('Missing contracts/i18n/ directory');
  const files = fs.readdirSync(dir).sort(cmpCodeUnit);
  const ftlFiles = files.filter((f) => f.endsWith('.ftl'));
  if (ftlFiles.length > 0) throw new Error(`Project Fluent (.ftl) is deferred in Spina v1; found: ${ftlFiles.join(', ')}`);
  const locales = files.filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)).sort(cmpCodeUnit);
  if (!locales.includes(SOURCE_LOCALE)) throw new Error(`contracts/i18n/ must contain source locale ${SOURCE_LOCALE}.json`);

  const dicts = {};
  for (const loc of locales) {
    if (!BCP47_RE.test(loc)) throw new Error(`Invalid BCP 47 locale filename: "${loc}.json"`);
    const loaded = readJsonSafe(path.join(dir, `${loc}.json`), `contracts/i18n/${loc}.json`, { rejectDuplicateKeys: true });
    if (!loaded.ok) throw new Error(loaded.error);
    const flat = flattenI18nTree(loaded.value, loc);
    dicts[loc] = Object.create(null);
    for (const k of Object.keys(flat).sort(cmpCodeUnit)) {
      dicts[loc][k] = normalizeEntry(flat[k], loc, k);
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
  for (const loc of locales) {
    const locSet = new Set(Object.keys(dicts[loc]));
    for (const k of baseKeys) if (!locSet.has(k)) errors.push(`${loc}.json missing key "${k}"`);
    for (const k of locSet) if (!baseSet.has(k)) errors.push(`${loc}.json has extra key "${k}" not in ${SOURCE_LOCALE}.json`);
    for (const k of baseKeys) {
      if (!locSet.has(k)) continue;
      const basePH = extractPlaceholders(dicts[SOURCE_LOCALE][k].value);
      const locPH = extractPlaceholders(dicts[loc][k].value);
      if (JSON.stringify(basePH) !== JSON.stringify(locPH)) {
        errors.push(`${loc}.json key "${k}" placeholder mismatch: [${basePH.join(', ')}] vs [${locPH.join(', ')}]`);
      }
      const bPl = dicts[SOURCE_LOCALE][k].plural;
      const lPl = dicts[loc][k].plural;
      const bPlKeys = bPl ? Object.keys(bPl).sort(cmpCodeUnit) : null;
      const lPlKeys = lPl ? Object.keys(lPl).sort(cmpCodeUnit) : null;
      if (JSON.stringify(bPlKeys) !== JSON.stringify(lPlKeys)) {
        errors.push(`${loc}.json key "${k}" plural form mismatch`);
      } else if (bPl && lPl) {
        for (const pk of bPlKeys) {
          const bpPH = extractPlaceholders(bPl[pk]);
          const lpPH = extractPlaceholders(lPl[pk]);
          if (JSON.stringify(bpPH) !== JSON.stringify(lpPH)) {
            errors.push(`${loc}.json key "${k}.plural.${pk}" placeholder mismatch`);
          }
        }
      }
    }
  }
  if (errors.length > 0) throw new Error(`i18n parity check failed:\n  - ${errors.join('\n  - ')}`);
  return { locales, keys: baseKeys, dicts };
}

function renderXcstrings(locales, keys, dicts, contractSha256) {
  const strings = Object.create(null);
  for (const k of keys) {
    const localizations = Object.create(null);
    const pluralLocs = Object.create(null);
    let hasPlural = false;
    for (const loc of locales) {
      const entry = dicts[loc][k];
      localizations[loc] = { stringUnit: { state: 'translated', value: entry.value } };
      if (entry.plural) {
        hasPlural = true;
        const plural = Object.create(null);
        for (const pk of Object.keys(entry.plural)) {
          plural[pk] = { stringUnit: { state: 'translated', value: entry.plural[pk] } };
        }
        pluralLocs[loc] = { variations: { plural } };
      }
    }
    strings[k] = {
      comment: dicts[SOURCE_LOCALE][k].description || `spina contract_sha256:${contractSha256}`,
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

function renderAndroidStringsXml(dict, keys, banner) {
  const rows = [];
  for (const k of keys) {
    const id = normalizeResourceId(k, { lower: true });
    rows.push(`    <string name="${id}">${androidEscape(dict[k].value)}</string>`);
    if (dict[k].plural) {
      rows.push(`    <plurals name="${id}_plural">`);
      for (const pk of Object.keys(dict[k].plural)) {
        rows.push(`        <item quantity="${xmlEscape(pk)}">${androidEscape(dict[k].plural[pk])}</item>`);
      }
      rows.push('    </plurals>');
    }
  }
  return `<?xml version="1.0" encoding="utf-8"?>\n${banner}\n<resources>\n${rows.join('\n')}\n</resources>\n`;
}

function renderResw(dict, keys, banner) {
  const rows = keys.map((k) => `  <data name="${xmlEscape(normalizeResourceId(k))}" xml:space="preserve">\n    <value>${xmlEscape(dict[k].value)}</value>\n  </data>`);
  return `<?xml version="1.0" encoding="utf-8"?>\n${banner}\n<root>\n  <resheader name="resmimetype"><value>text/microsoft-resx</value></resheader>\n  <resheader name="version"><value>2.0</value></resheader>\n${rows.join('\n')}\n</root>\n`;
}

function renderHarmonyStringJson(dict, keys) {
  return JSON.stringify({ string: keys.map((k) => ({ name: normalizeResourceId(k, { lower: true }), value: dict[k].value })) }, null, 2) + '\n';
}

function renderGettextPo(loc, baseDict, dict, keys, banner) {
  const lines = [banner, 'msgid ""', 'msgstr ""', `"Language: ${loc}\\n"`, '"Content-Type: text/plain; charset=UTF-8\\n"', '"MIME-Version: 1.0\\n"', ''];
  for (const k of keys) {
    lines.push(`#. key: ${k}`, `msgctxt "${poEscape(k)}"`, `msgid "${poEscape(baseDict[k].value)}"`, `msgstr "${poEscape(dict[k].value)}"`, '');
  }
  return lines.join('\n');
}

function renderWebJson(locales, keys, dicts, contractSha256) {
  const messages = Object.create(null);
  const plurals = Object.create(null);
  for (const loc of locales) {
    messages[loc] = Object.create(null);
    plurals[loc] = Object.create(null);
    for (const k of keys) {
      messages[loc][k] = dicts[loc][k].value;
      if (dicts[loc][k].plural) plurals[loc][k] = dicts[loc][k].plural;
    }
  }
  return JSON.stringify({
    _generated: `@generated by spina ${SPINA_VERSION} contract_sha256:${contractSha256} — DO NOT EDIT`,
    sourceLocale: SOURCE_LOCALE,
    locales,
    messages,
    plurals,
  }, null, 2) + '\n';
}

export function generateI18n(config, repoRoot, contractSha256) {
  if (config.contracts.i18n === 'none') return [];
  const { locales, keys, dicts } = loadI18nCatalogs(repoRoot);
  const platforms = new Set(config.platforms);
  const outputs = [];
  const xmlBanner = generatedBanner(contractSha256, 'xml');
  const hashBanner = generatedBanner(contractSha256, 'hash');

  if (platforms.has('macos') || platforms.has('ios')) {
    outputs.push({ relPath: 'apple/Generated/Localizable.xcstrings', content: renderXcstrings(locales, keys, dicts, contractSha256) });
  }
  if (platforms.has('android')) {
    for (const loc of locales) {
      outputs.push({ relPath: `android/generated/res/${androidLocaleFolder(loc)}/strings.xml`, content: renderAndroidStringsXml(dicts[loc], keys, xmlBanner) });
    }
  }
  if (platforms.has('windows')) {
    const winSeen = new Set();
    for (const loc of locales) {
      const winLoc = loc === 'en' ? 'en-US' : loc === 'ja' ? 'ja-JP' : loc;
      if (winSeen.has(winLoc)) throw new Error(`Windows locale alias collision: "${loc}" maps to duplicate folder "${winLoc}"`);
      winSeen.add(winLoc);
      outputs.push({ relPath: `windows/Generated/Strings/${winLoc}/Resources.resw`, content: renderResw(dicts[loc], keys, xmlBanner) });
    }
  }
  if (platforms.has('harmony')) {
    for (const loc of locales) {
      const folder = loc === SOURCE_LOCALE ? 'base' : loc;
      outputs.push({ relPath: `harmony/entry/src/main/resources/${folder}/element/string.json`, content: renderHarmonyStringJson(dicts[loc], keys) });
    }
  }
  if (platforms.has('linux')) {
    for (const loc of locales) {
      outputs.push({ relPath: `linux/generated/po/${loc}.po`, content: renderGettextPo(loc, dicts[SOURCE_LOCALE], dicts[loc], keys, hashBanner) });
    }
  }
  if (platforms.has('web')) {
    outputs.push({ relPath: 'web/generated/i18n.generated.json', content: renderWebJson(locales, keys, dicts, contractSha256) });
  }
  return outputs;
}
