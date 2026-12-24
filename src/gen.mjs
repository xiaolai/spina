/**
 * Deterministic codegen orchestrator (`spina gen`), `spina.lock` writer, and
 * `INV_SPINA_CLEAN_GEN` temp-dir regeneration byte-diff checker.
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
import { hashContractsDir, listFilesSorted, sha256String } from './hash.mjs';

function readJsonIfExists(absPath) {
  if (!fs.existsSync(absPath)) return null;
  return JSON.parse(fs.readFileSync(absPath, 'utf8'));
}

export function buildAllArtifacts(repoRoot, config) {
  const { files: contractFiles, contractSha256 } = hashContractsDir(repoRoot);
  const outputs = [];

  if (config.contracts.tokens === 'dtcg') {
    const tokensDoc = readJsonIfExists(path.join(repoRoot, 'contracts', 'tokens.json'));
    if (!tokensDoc) throw new Error('Missing contracts/tokens.json (tokens = "dtcg")');
    outputs.push(...generateTokens(config, tokensDoc, contractSha256));
  }
  if (config.contracts.i18n === 'json') {
    outputs.push(...generateI18n(config, repoRoot, contractSha256));
  }
  const schemaDoc = readJsonIfExists(path.join(repoRoot, 'contracts', 'schema_v1.json'));
  if (!schemaDoc) throw new Error('Missing contracts/schema_v1.json');
  outputs.push(...generateDefaults(config, schemaDoc, contractSha256));
  outputs.push(...generateCabi(config, contractSha256));

  outputs.sort((a, b) => a.relPath.localeCompare(b.relPath));

  const generatedHashes = {};
  for (const item of outputs) {
    generatedHashes[item.relPath] = sha256String(item.content);
  }

  const existingLock = readJsonIfExists(path.join(repoRoot, 'spina.lock'));
  const prebuiltArtifacts = existingLock && typeof existingLock.prebuilt_artifacts === 'object'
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

  return { outputs, lockObj, lockContent, contractSha256 };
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
  for (const item of bundle.outputs) {
    const abs = path.join(repoRoot, item.relPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    const prev = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8') : null;
    if (prev !== item.content) {
      fs.writeFileSync(abs, item.content, 'utf8');
      written.push(item.relPath);
    }
  }
  const lockPath = path.join(repoRoot, 'spina.lock');
  const prevLock = fs.existsSync(lockPath) ? fs.readFileSync(lockPath, 'utf8') : null;
  if (prevLock !== bundle.lockContent) {
    fs.writeFileSync(lockPath, bundle.lockContent, 'utf8');
    written.push('spina.lock');
  }
  return { ok: true, errors: [], written, drifted: [], lock: bundle.lockObj, count: bundle.outputs.length };
}

export function checkCleanGen(repoRoot, config, prebuiltBundle = null) {
  const errors = [];
  const drifted = [];

  // Reject forbidden forked local generator scripts anywhere in repo.
  for (const abs of listFilesSorted(repoRoot)) {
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

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-gen-check-'));
  try {
    for (const item of bundle.outputs) {
      const tmpTarget = path.join(tmpDir, item.relPath);
      fs.mkdirSync(path.dirname(tmpTarget), { recursive: true });
      fs.writeFileSync(tmpTarget, item.content, 'utf8');

      const repoTarget = path.join(repoRoot, item.relPath);
      if (!fs.existsSync(repoTarget)) {
        drifted.push(item.relPath);
        errors.push(`Missing generated artifact: ${item.relPath}`);
        continue;
      }
      const repoBuf = fs.readFileSync(repoTarget);
      const tmpBuf = fs.readFileSync(tmpTarget);
      if (!repoBuf.equals(tmpBuf)) {
        drifted.push(item.relPath);
        errors.push(`Byte-diff drift in generated artifact: ${item.relPath}`);
      }
    }

    const lockPath = path.join(repoRoot, 'spina.lock');
    if (!fs.existsSync(lockPath)) {
      drifted.push('spina.lock');
      errors.push('Missing spina.lock');
    } else if (fs.readFileSync(lockPath, 'utf8') !== bundle.lockContent) {
      drifted.push('spina.lock');
      errors.push('spina.lock is out of sync with contracts/ or generator version');
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  return { ok: errors.length === 0, errors, drifted, contractSha256: bundle.contractSha256 };
}
