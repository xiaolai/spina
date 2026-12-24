/**
 * Zero-dependency structured JSON i18n compiler & parity validator.
 * Lifted & refined from `mochie/clients/scripts/gen-i18n.mjs` (Decision #398).
 *
 * Canonical format: `contracts/i18n/<locale>.json` with sorted keys.
 * Entries may be `{ "value": "...", "plural": { ... }, "description": "..." }`
 * or plain non-empty string values. Project Fluent (.ftl) is intentionally
 * deferred in v1.
 *
 * Emits: `.xcstrings`, `strings.xml`, `.resw`, `string.json`, `.po`, Web JSON.
 */

import fs from 'node:fs';
import path from 'node:path';
import { SPINA_VERSION } from './constants.mjs';
import { generatedBanner } from './hash.mjs';

const SOURCE_LOCALE = 'en';

function extractPlaceholders(str) {
  return [...new Set([...str.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]))].sort();
}

function normalizeEntry(entry, loc, key) {
  if (/[\r\n]/.test(key)) {
    throw new Error(`${loc}.json key must not contain newlines: ${JSON.stringify(key)}`);
  }
  if (typeof entry === 'string') {
    if (entry.trim().length === 0) throw new Error(`${loc}.json key "${key}" must be non-empty`);
    return { value: entry, description: '', plural: null };
  }
  if (entry && typeof entry === 'object' && !Array.isArray(entry) && typeof entry.value === 'string') {
    if (entry.value.trim().length === 0) throw new Error(`${loc}.json key "${key}.value" must be non-empty`);
    let plural = null;
    if (entry.plural !== undefined && entry.plural !== null) {
      if (typeof entry.plural !== 'object' || Array.isArray(entry.plural)) {
        throw new Error(`${loc}.json key "${key}.plural" must be an object`);
      }
      plural = Object.create(null);
      for (const [pk, pv] of Object.entries(entry.plural)) {
        if (typeof pv !== 'string' || pv.trim().length === 0) {
          throw new Error(`${loc}.json key "${key}.plural.${pk}" must be a non-empty string`);
        }
        plural[pk] = pv;
      }
    }
    return { value: entry.value, description: typeof entry.description === 'string' ? entry.description : '', plural };
  }
  throw new Error(`${loc}.json key "${key}" must be a non-empty string or { value, plural?, description? } object`);
}

function xmlEscape(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function androidEscape(s) {
  return xmlEscape(s).replace(/'/g, "\\'");
}

function poEscape(s) {
  return s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}

const STRUCTURED_LEAF_KEYS = new Set(['value', 'plural', 'description']);
const RESERVED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isStructuredLeaf(obj) {
  return (
    obj !== null &&
    typeof obj === 'object' &&
    !Array.isArray(obj) &&
    typeof obj.value === 'string' &&
    Object.keys(obj).every((k) => STRUCTURED_LEAF_KEYS.has(k))
  );
}

/**
 * Flatten nested plain-object locale trees (e.g., `{ nav: { tuner: "Tuner" } }`)
 * into dot-delimited keys (`nav.tuner`) while leaving structured leaf objects
 * (`{ value, plural?, description? }`) untouched.
 */
function flattenI18nTree(obj, loc, prefix = '', out = Object.create(null)) {
  const keys = Object.keys(obj);
  for (const k of keys) {
    if (RESERVED_KEYS.has(k)) {
      throw new Error(`contracts/i18n/${loc}.json forbids reserved key "${k}"`);
    }
    if (/[\r\n]/.test(k)) {
      throw new Error(`${loc}.json key must not contain newlines: ${JSON.stringify(k)}`);
    }
    const fullKey = prefix ? `${prefix}.${k}` : k;
    const val = obj[k];
    if (val !== null && typeof val === 'object' && !Array.isArray(val) && !isStructuredLeaf(val)) {
      const subKeys = Object.keys(val);
      if (subKeys.length === 0) {
        throw new Error(`contracts/i18n/${loc}.json nested group "${fullKey}" must not be empty`);
      }
      flattenI18nTree(val, loc, fullKey, out);
    } else {
      if (Object.hasOwn(out, fullKey)) {
        throw new Error(`contracts/i18n/${loc}.json duplicate flattened key "${fullKey}"`);
      }
      out[fullKey] = val;
    }
  }
  return out;
}

export function loadI18nCatalogs(repoRoot) {
  const dir = path.join(repoRoot, 'contracts', 'i18n');
  if (!fs.existsSync(dir)) {
    throw new Error('Missing contracts/i18n/ directory');
  }
  const files = fs.readdirSync(dir).sort();
  const ftlFiles = files.filter((f) => f.endsWith('.ftl'));
  if (ftlFiles.length > 0) {
    throw new Error(`Project Fluent (.ftl) is deferred in Spina v1; found: ${ftlFiles.join(', ')}`);
  }
  const jsonFiles = files.filter((f) => f.endsWith('.json'));
  const locales = jsonFiles.map((f) => f.slice(0, -5)).sort();
  if (!locales.includes(SOURCE_LOCALE)) {
    throw new Error(`contracts/i18n/ must contain source locale ${SOURCE_LOCALE}.json`);
  }

  const dicts = {};
  for (const loc of locales) {
    const raw = JSON.parse(fs.readFileSync(path.join(dir, `${loc}.json`), 'utf8'));
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error(`contracts/i18n/${loc}.json must be a JSON object`);
    }
    const hasNested = Object.values(raw).some(
      (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && !isStructuredLeaf(v),
    );
    if (!hasNested) {
      const rawKeys = Object.keys(raw);
      const sortedRaw = [...rawKeys].sort();
      if (JSON.stringify(rawKeys) !== JSON.stringify(sortedRaw)) {
        throw new Error(`contracts/i18n/${loc}.json keys must be sorted alphabetically`);
      }
    }
    const flat = flattenI18nTree(raw, loc);
    const sorted = Object.keys(flat).sort();
    dicts[loc] = Object.create(null);
    for (const k of sorted) {
      dicts[loc][k] = normalizeEntry(flat[k], loc, k);
    }
  }

  const baseKeys = Object.keys(dicts[SOURCE_LOCALE]).sort();
  const normRes = new Map();
  for (const k of baseKeys) {
    const r = k.replace(/[^a-zA-Z0-9]+/g, '_');
    if (normRes.has(r)) {
      throw new Error(`i18n resource identifier collision: "${normRes.get(r)}" and "${k}" both normalize to "${r}"`);
    }
    normRes.set(r, k);
  }
  const baseSet = new Set(baseKeys);
  const errors = [];
  for (const loc of locales) {
    const locKeys = Object.keys(dicts[loc]).sort();
    const locSet = new Set(locKeys);
    for (const k of baseKeys) {
      if (!locSet.has(k)) errors.push(`${loc}.json missing key "${k}"`);
    }
    for (const k of locKeys) {
      if (!baseSet.has(k)) errors.push(`${loc}.json has extra key "${k}" not in ${SOURCE_LOCALE}.json`);
    }
    for (const k of baseKeys) {
      if (!locSet.has(k)) continue;
      const basePH = extractPlaceholders(dicts[SOURCE_LOCALE][k].value);
      const locPH = extractPlaceholders(dicts[loc][k].value);
      if (JSON.stringify(basePH) !== JSON.stringify(locPH)) {
        errors.push(`${loc}.json key "${k}" placeholder mismatch: [${basePH.join(', ')}] vs [${locPH.join(', ')}]`);
      }
      const basePlural = dicts[SOURCE_LOCALE][k].plural ? Object.keys(dicts[SOURCE_LOCALE][k].plural).sort() : null;
      const locPlural = dicts[loc][k].plural ? Object.keys(dicts[loc][k].plural).sort() : null;
      if (JSON.stringify(basePlural) !== JSON.stringify(locPlural)) {
        errors.push(`${loc}.json key "${k}" plural form mismatch`);
      }
    }
  }
  if (errors.length > 0) {
    throw new Error(`i18n parity check failed:\n  - ${errors.join('\n  - ')}`);
  }
  return { locales, keys: baseKeys, dicts };
}

function renderXcstrings(locales, keys, dicts, contractSha256) {
  const strings = Object.create(null);
  for (const k of keys) {
    const localizations = Object.create(null);
    for (const loc of locales) {
      localizations[loc] = {
        stringUnit: { state: 'translated', value: dicts[loc][k].value },
      };
    }
    strings[k] = {
      comment: dicts[SOURCE_LOCALE][k].description || `spina contract_sha256:${contractSha256}`,
      extractionState: 'manual',
      localizations,
    };
  }
  return JSON.stringify({ sourceLanguage: SOURCE_LOCALE, strings, version: '1.0' }, null, 2) + '\n';
}

function renderAndroidStringsXml(dict, keys, banner) {
  const rows = keys.map((k) => `    <string name="${k.replace(/[^a-zA-Z0-9]+/g, '_')}">${androidEscape(dict[k].value)}</string>`);
  return `<?xml version="1.0" encoding="utf-8"?>\n${banner}\n<resources>\n${rows.join('\n')}\n</resources>\n`;
}

function renderResw(dict, keys, banner) {
  const rows = keys.map(
    (k) => `  <data name="${xmlEscape(k.replace(/\./g, '_'))}" xml:space="preserve">\n    <value>${xmlEscape(dict[k].value)}</value>\n  </data>`,
  );
  return `<?xml version="1.0" encoding="utf-8"?>\n${banner}\n<root>\n  <resheader name="resmimetype"><value>text/microsoft-resx</value></resheader>\n  <resheader name="version"><value>2.0</value></resheader>\n${rows.join('\n')}\n</root>\n`;
}

function renderHarmonyStringJson(dict, keys) {
  return JSON.stringify(
    {
      string: keys.map((k) => ({
        name: k.replace(/[^a-zA-Z0-9]+/g, '_'),
        value: dict[k].value,
      })),
    },
    null,
    2,
  ) + '\n';
}

function renderGettextPo(loc, baseDict, dict, keys, banner) {
  const lines = [
    banner,
    'msgid ""',
    'msgstr ""',
    `"Language: ${loc}\\n"`,
    '"Content-Type: text/plain; charset=UTF-8\\n"',
    '"MIME-Version: 1.0\\n"',
    '',
  ];
  for (const k of keys) {
    lines.push(`#. key: ${k}`);
    lines.push(`msgctxt "${poEscape(k)}"`);
    lines.push(`msgid "${poEscape(baseDict[k].value)}"`);
    lines.push(`msgstr "${poEscape(dict[k].value)}"`);
    lines.push('');
  }
  return lines.join('\n');
}

function renderWebJson(locales, keys, dicts, contractSha256) {
  const messages = {};
  for (const loc of locales) {
    messages[loc] = Object.fromEntries(keys.map((k) => [k, dicts[loc][k].value]));
  }
  return JSON.stringify(
    {
      _generated: `@generated by spina ${SPINA_VERSION} contract_sha256:${contractSha256} — DO NOT EDIT`,
      sourceLocale: SOURCE_LOCALE,
      locales,
      messages,
    },
    null,
    2,
  ) + '\n';
}

export function generateI18n(config, repoRoot, contractSha256) {
  if (config.contracts.i18n === 'none') return [];
  const { locales, keys, dicts } = loadI18nCatalogs(repoRoot);
  const platforms = new Set(config.platforms);
  const outputs = [];
  const xmlBanner = generatedBanner(contractSha256, 'xml');
  const hashBanner = generatedBanner(contractSha256, 'hash');

  if (platforms.has('macos') || platforms.has('ios')) {
    outputs.push({
      relPath: 'apple/Generated/Localizable.xcstrings',
      content: renderXcstrings(locales, keys, dicts, contractSha256),
    });
  }
  if (platforms.has('android')) {
    for (const loc of locales) {
      const m = loc.match(/^([a-z]{2})-([A-Z]{2})$/);
      const folder = loc === SOURCE_LOCALE ? 'values' : m ? `values-${m[1]}-r${m[2]}` : `values-${loc}`;
      outputs.push({
        relPath: `android/generated/res/${folder}/strings.xml`,
        content: renderAndroidStringsXml(dicts[loc], keys, xmlBanner),
      });
    }
  }
  if (platforms.has('windows')) {
    const winSeen = new Set();
    for (const loc of locales) {
      const winLoc = loc === 'en' ? 'en-US' : loc === 'ja' ? 'ja-JP' : loc;
      if (winSeen.has(winLoc)) {
        throw new Error(`Windows locale alias collision: "${loc}" maps to duplicate folder "${winLoc}"`);
      }
      winSeen.add(winLoc);
      outputs.push({
        relPath: `windows/Generated/Strings/${winLoc}/Resources.resw`,
        content: renderResw(dicts[loc], keys, xmlBanner),
      });
    }
  }
  if (platforms.has('harmony')) {
    for (const loc of locales) {
      const folder = loc === SOURCE_LOCALE ? 'base' : loc;
      outputs.push({
        relPath: `harmony/entry/src/main/resources/${folder}/element/string.json`,
        content: renderHarmonyStringJson(dicts[loc], keys),
      });
    }
  }
  if (platforms.has('linux')) {
    for (const loc of locales) {
      outputs.push({
        relPath: `linux/generated/po/${loc}.po`,
        content: renderGettextPo(loc, dicts[SOURCE_LOCALE], dicts[loc], keys, hashBanner),
      });
    }
  }
  if (platforms.has('web')) {
    outputs.push({
      relPath: 'web/generated/i18n.generated.json',
      content: renderWebJson(locales, keys, dicts, contractSha256),
    });
  }
  return outputs;
}
