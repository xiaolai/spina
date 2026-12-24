/**
 * Deterministic codegen orchestrator (`spina gen`), `spina.lock` writer,
 * obsolete-artifact reconciliation, and `INV_SPINA_CLEAN_GEN` byte-diff checker.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { FORBIDDEN_LOCAL_GENERATORS, SPINA_VERSION } from './constants.mjs';
import { loadSpinaConfig } from './config.mjs';
import { generateCabi } from './gen-cabi.mjs';
import { generateDefaults } from './gen-defaults.mjs';
import { generateI18n } from './gen-i18n.mjs';
import { generateTokens } from './gen-tokens.mjs';
import { assertNoSymlinkEscape, cmpCodeUnit, hashContractsDir, listFilesSorted, sha256String } from './hash.mjs';

function readJsonIfExists(repoRoot, absPath) {
  let st;
  try {
    st = fs.lstatSync(absPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Symlink rejected for input file: ${path.relative(repoRoot, absPath).split(path.sep).join('/')}`);
  }
  return JSON.parse(fs.readFileSync(absPath, 'utf8'));
}

function safeWriteFile(repoRoot, relPath, content) {
  const abs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, relPath));
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  assertNoSymlinkEscape(repoRoot, abs);
  const prev = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8') : null;
  if (prev !== content) {
    fs.writeFileSync(abs, content, 'utf8');
    return true;
  }
  return false;
}

export function buildAllArtifacts(repoRoot, config) {
  const { files: contractFiles, contractSha256 } = hashContractsDir(repoRoot);
  const outputs = [];

  if (config.contracts.tokens === 'dtcg') {
    const tokensDoc = readJsonIfExists(repoRoot, path.join(repoRoot, 'contracts', 'tokens.json'));
    if (!tokensDoc) throw new Error('Missing contracts/tokens.json (tokens = "dtcg")');
    outputs.push(...generateTokens(config, tokensDoc, contractSha256));
  }
  if (config.contracts.i18n === 'json') {
    outputs.push(...generateI18n(config, repoRoot, contractSha256));
  }
  const schemaDoc = readJsonIfExists(repoRoot, path.join(repoRoot, 'contracts', 'schema_v1.json'));
  if (!schemaDoc) throw new Error('Missing contracts/schema_v1.json');
  outputs.push(...generateDefaults(config, schemaDoc, contractSha256));
  outputs.push(...generateCabi(config, contractSha256));

  outputs.sort((a, b) => cmpCodeUnit(a.relPath, b.relPath));

  const seenPaths = new Set();
  const generatedHashes = {};
  for (const item of outputs) {
    if (seenPaths.has(item.relPath)) {
      throw new Error(`Duplicate generated output path collision: ${item.relPath}`);
    }
    seenPaths.add(item.relPath);
    generatedHashes[item.relPath] = sha256String(item.content);
  }

  const existingLock = readJsonIfExists(repoRoot, path.join(repoRoot, 'spina.lock'));
  const previousGenerated = existingLock && existingLock.generated && typeof existingLock.generated === 'object'
    ? Object.keys(existingLock.generated)
    : [];
  const prebuiltArtifacts = existingLock && existingLock.prebuilt_artifacts && typeof existingLock.prebuilt_artifacts === 'object'
    ? existingLock.prebuilt_artifacts
    : {};

  const lockObj = {
    spina_version: SPINA_VERSION,
    contract_sha256: contractSha256,
    contracts: contractFiles,
    generated: generatedHashes,
    prebuilt_artifacts: prebuiltArtifacts,
  };
  const lockContent = JSON.stringify(lockObj, null, 2) + '\n';

  return { outputs, lockObj, lockContent, contractSha256, previousGenerated };
}

export function runGen(repoRoot, { check = false } = {}) {
  const cfgResult = loadSpinaConfig(repoRoot);
  if (!cfgResult.ok) {
    return { ok: false, errors: cfgResult.errors, written: [], drifted: [] };
  }
  let bundle;
  try {
    bundle = buildAllArtifacts(repoRoot, cfgResult.config);
  } catch (err) {
    return { ok: false, errors: [err.message], written: [], drifted: [] };
  }

  if (check) {
    const clean = checkCleanGen(repoRoot, cfgResult.config, bundle);
    return { ok: clean.ok, errors: clean.errors, written: [], drifted: clean.drifted, lock: bundle.lockObj };
  }

  const written = [];
  const currentSet = new Set(bundle.outputs.map((o) => o.relPath));
  try {
    for (const item of bundle.outputs) {
      if (safeWriteFile(repoRoot, item.relPath, item.content)) {
        written.push(item.relPath);
      }
    }
    // Remove obsolete generated outputs from prior lockfile (e.g., switching cabi-bytes -> uniffi).
    for (const oldRel of bundle.previousGenerated) {
      if (currentSet.has(oldRel)) continue;
      const oldAbs = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, oldRel));
      if (fs.existsSync(oldAbs)) {
        fs.rmSync(oldAbs, { force: true });
        written.push(`removed:${oldRel}`);
      }
    }
    if (safeWriteFile(repoRoot, 'spina.lock', bundle.lockContent)) {
      written.push('spina.lock');
    }
  } catch (err) {
    return { ok: false, errors: [err.message], written, drifted: [] };
  }
  return { ok: true, errors: [], written, drifted: [], lock: bundle.lockObj, count: bundle.outputs.length };
}

export function checkCleanGen(repoRoot, config, prebuiltBundle = null) {
  const errors = [];
  const drifted = [];

  // Scan ALL dirs (including build/dist/target) and symlinks for forbidden generator forks.
  const allScan = listFilesSorted(repoRoot, { ignore: new Set(['.git', 'node_modules']), includeSymlinks: true });
  for (const abs of allScan) {
    const base = path.basename(abs);
    if (FORBIDDEN_LOCAL_GENERATORS.includes(base)) {
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      errors.push(`INV_SPINA_CLEAN_GEN: forbidden local generator fork "${rel}"`);
    }
  }

  let bundle = prebuiltBundle;
  if (!bundle) {
    try {
      bundle = buildAllArtifacts(repoRoot, config);
    } catch (err) {
      return { ok: false, errors: [...errors, err.message], drifted };
    }
  }

  const currentSet = new Set(bundle.outputs.map((o) => o.relPath));
  for (const oldRel of bundle.previousGenerated) {
    if (!currentSet.has(oldRel) && fs.existsSync(path.join(repoRoot, oldRel))) {
      drifted.push(oldRel);
      errors.push(`Obsolete generated artifact remains on disk: ${oldRel}`);
    }
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-gen-check-'));
  try {
    for (const item of bundle.outputs) {
      const tmpTarget = path.join(tmpDir, item.relPath);
      fs.mkdirSync(path.dirname(tmpTarget), { recursive: true });
      fs.writeFileSync(tmpTarget, item.content, 'utf8');

      let repoTarget;
      try {
        repoTarget = assertNoSymlinkEscape(repoRoot, path.join(repoRoot, item.relPath));
      } catch (err) {
        drifted.push(item.relPath);
        errors.push(err.message);
        continue;
      }
      if (!fs.existsSync(repoTarget)) {
        drifted.push(item.relPath);
        errors.push(`Missing generated artifact: ${item.relPath}`);
        continue;
      }
      if (!fs.readFileSync(repoTarget).equals(fs.readFileSync(tmpTarget))) {
        drifted.push(item.relPath);
        errors.push(`Byte-diff drift in generated artifact: ${item.relPath}`);
      }
    }

    const lockPath = path.join(repoRoot, 'spina.lock');
    if (!fs.existsSync(lockPath)) {
      drifted.push('spina.lock');
      errors.push('Missing spina.lock');
    } else {
      assertNoSymlinkEscape(repoRoot, lockPath);
      if (fs.readFileSync(lockPath, 'utf8') !== bundle.lockContent) {
        drifted.push('spina.lock');
        errors.push('spina.lock is out of sync with contracts/ or generator version');
      }
    }
  } catch (err) {
    errors.push(err.message);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  return { ok: errors.length === 0, errors, drifted, contractSha256: bundle.contractSha256 };
}
