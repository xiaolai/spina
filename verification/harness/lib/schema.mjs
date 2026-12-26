/**
 * Canonical scorecard builder, volatile-field normalizer, SHA-256 digester, and atomic writer.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const VOLATILE_KEYS = new Set(['duration_ms', 'timestamp', 'run_id', 'generated_at', 'canonical_digest_sha256', 'scorecard_sha256', 'external_drift']);

export function sha256Text(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

export function normalizeForDigest(value) {
  if (typeof value === 'string') {
    return value
      .replace(/\/private\/tmp\/spina-harness-[^/\s"']+/g, '<TMP>')
      .replace(/\/tmp\/spina-harness-[^/\s"']+/g, '<TMP>')
      .replace(/\/var\/folders\/[^/\s"']+\/[^/\s"']+\/T\/spina-harness-[^/\s"']+/g, '<TMP>');
  }
  if (Array.isArray(value)) return value.map(normalizeForDigest);
  if (value && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      if (VOLATILE_KEYS.has(k)) continue;
      out[k] = normalizeForDigest(value[k]);
    }
    return out;
  }
  return value;
}

export function canonicalJson(value) {
  return JSON.stringify(normalizeForDigest(value));
}

export function writeFileAtomic(absPath, content) {
  const dir = path.dirname(absPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.spina-harness-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`);
  let fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o644);
  try {
    fs.writeFileSync(fd, content, 'utf8');
    const toClose = fd;
    fd = null;
    fs.closeSync(toClose);
    fs.renameSync(tmp, absPath);
  } catch (err) {
    if (fd !== null) { const c = fd; fd = null; try { fs.closeSync(c); } catch {} }
    try { fs.rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

export function buildScorecard({
  spinaHeadSha,
  spinaDirty,
  seed,
  fuzzCases,
  requestedLayers,
  hostPlatform,
  toolchains,
  layers,
  strictUnprovisioned = false,
  inputSha256,
}) {
  const layerList = Object.values(layers);
  const missingLayer = !Array.isArray(requestedLayers) || requestedLayers.length === 0
    || requestedLayers.some((n) => !layers[`L${n}`] || !layers[`L${n}`].status);
  const hasFail = missingLayer || spinaDirty === null || layerList.some((l) => l.status === 'FAIL');
  const hasUnprov = layerList.some((l) => l.status === 'UNPROVISIONED' || (l.counts?.unprovisioned ?? 0) > 0);
  const overallVerdict = hasFail ? 'FAIL' : (hasUnprov && strictUnprovisioned ? 'FAIL' : (hasUnprov ? 'PASS_WITH_UNPROVISIONED' : 'PASS'));

  const scorecard = {
    schema_version: 1,
    spina_head_sha: spinaHeadSha,
    spina_dirty: spinaDirty === null ? null : Boolean(spinaDirty),
    seed: `0x${(seed >>> 0).toString(16).toUpperCase().padStart(8, '0')}`,
    fuzz_cases: fuzzCases,
    requested_layers: requestedLayers,
    host_platform: hostPlatform,
    strict_unprovisioned: Boolean(strictUnprovisioned),
    toolchains,
    layers,
    overall_verdict: overallVerdict,
    input_sha256: inputSha256,
  };
  // Strip local absolute paths inside toolchain metadata so digest stays portable.
  const digest = sha256Text(canonicalJson(scorecard));
  scorecard.canonical_digest_sha256 = digest;
  return scorecard;
}
