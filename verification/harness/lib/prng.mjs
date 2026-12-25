/**
 * Deterministic seeded PRNG (mulberry32 / splitmix32) and delta shrinker for Layer 2 fuzzing.
 */

export function parseSeed(raw) {
  if (raw === undefined || raw === null || raw === '') return 0x5f3759df;
  const s = String(raw).trim();
  const val = s.startsWith('0x') || s.startsWith('0X') ? Number.parseInt(s.slice(2), 16) : Number.parseInt(s, 10);
  if (!Number.isFinite(val)) throw new Error(`Invalid --seed value: ${raw}`);
  return val >>> 0;
}

export function createPrng(seedInput) {
  let state = seedInput === undefined || seedInput === null ? 0x5f3759df : (seedInput >>> 0);
  const startSeed = state;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (min, max) => min + Math.floor(next() * (max - min + 1));
  const bool = (p = 0.5) => next() < p;
  const pick = (arr) => arr[int(0, arr.length - 1)];
  const shuffle = (arr) => {
    const out = [...arr];
    for (let i = out.length - 1; i > 0; i--) {
      const j = int(0, i);
      [out[i], out[j]] = [out[j], out[i]];
    }
    return out;
  };
  const alphaStr = (minLen = 1, maxLen = 8) => {
    const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_';
    const len = int(minLen, maxLen);
    let out = chars[int(0, 51)];
    for (let i = 1; i < len; i++) out += chars[int(0, chars.length - 1)];
    return out;
  };
  return { next, int, bool, pick, shuffle, alphaStr, seed: startSeed };
}

/** Deterministic delta shrinker reducing failing object/array/string fixtures. */
export function shrinkCase(input, isFailing, maxSteps = 40) {
  let best = input;
  let steps = 0;

  const tryCandidate = (cand) => {
    if (steps >= maxSteps) return false;
    steps++;
    if (isFailing(cand)) {
      best = cand;
      return true;
    }
    return false;
  };

  if (typeof best === 'string') {
    while (best.length > 1 && steps < maxSteps) {
      const half = Math.max(1, Math.floor(best.length / 2));
      if (tryCandidate(best.slice(0, half))) continue;
      if (tryCandidate(best.slice(half))) continue;
      break;
    }
    return best;
  }

  if (Array.isArray(best)) {
    let i = 0;
    while (i < best.length && steps < maxSteps) {
      const reduced = best.filter((_, idx) => idx !== i);
      if (tryCandidate(reduced)) continue;
      i++;
    }
    return best;
  }

  if (best && typeof best === 'object') {
    for (const k of Object.keys(best)) {
      if (steps >= maxSteps) break;
      const copy = { ...best };
      delete copy[k];
      tryCandidate(copy);
    }
    return best;
  }
  return best;
}
