/**
 * Shared git subprocess helpers (`resolveCommit`, `gitCatFileBatch`, `readGitBlob`).
 * Uses raw Buffers for `git cat-file --batch` so UTF-8 multi-byte sizes never desync.
 */

import { execFileSync } from 'node:child_process';
import { cleanGitEnv } from './lifecycle.mjs';

export function resolveCommit(repoRoot, ref, label = 'ref', env = cleanGitEnv()) {
  if (typeof ref !== 'string' || ref.trim() === '' || ref.startsWith('-')) {
    return { ok: false, error: `Invalid ${label} ref: ${JSON.stringify(ref)}` };
  }
  try {
    const sha = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--verify', `${ref}^{commit}`], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    return { ok: Boolean(sha), sha, error: sha ? null : `Could not resolve ${label} ref: ${ref}` };
  } catch (err) {
    return { ok: false, error: `Invalid ${label} ref "${ref}": ${(err.stderr || err.message).toString().trim()}` };
  }
}

/**
 * Batch-read arbitrary git objects (`<rev>:<path>` specs) in a single `git cat-file --batch` call.
 * Returns `Map<spec, { exists: boolean, type: string | null, oid: string | null, buf: Buffer | null, text: string | null }>`.
 */
export function gitCatFileBatch(repoRoot, specs, { env = cleanGitEnv(), decodeUtf8 = true, maxBuffer = 128 * 1024 * 1024 } = {}) {
  const unique = [...new Set(specs.filter((s) => typeof s === 'string' && s.length > 0))];
  const out = new Map();
  if (unique.length === 0) return out;
  const input = `${unique.join('\n')}\n`;
  const raw = execFileSync('git', ['-C', repoRoot, 'cat-file', '--batch'], {
    env,
    input,
    maxBuffer,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let off = 0;
  for (const spec of unique) {
    const nl = raw.indexOf(0x0a, off);
    if (nl === -1) break;
    const header = raw.subarray(off, nl).toString('utf8');
    off = nl + 1;
    if (header.endsWith(' missing') || header.endsWith(' ambiguous') || header.endsWith(' excluded')) {
      out.set(spec, { exists: false, type: null, oid: null, buf: null, text: null });
      continue;
    }
    const parts = header.split(' ');
    const oid = parts[0] ?? null;
    const type = parts[1] ?? null;
    const size = Number.parseInt(parts[2] ?? '', 10);
    if (!Number.isInteger(size) || size < 0 || off + size > raw.length) {
      throw new Error(`Unexpected git cat-file --batch header for "${spec}": ${header}`);
    }
    const buf = raw.subarray(off, off + size);
    off += size;
    if (raw[off] === 0x0a) off++;
    out.set(spec, {
      exists: true,
      type,
      oid,
      buf,
      text: decodeUtf8 && type === 'blob' ? buf.toString('utf8') : null,
    });
  }
  return out;
}

/** Read a regular-file blob from `ref:./rel` with symlink/non-blob rejection. */
export function readGitBlob(repoRoot, ref, rel, env = cleanGitEnv()) {
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'ls-tree', '-z', ref, '--', rel], {
      env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    });
    const rec = out.split('\0').find(Boolean);
    if (!rec) return { exists: false, text: null, error: null, nonRegular: false };
    const tabIdx = rec.indexOf('\t');
    if (tabIdx === -1) return { exists: false, text: null, error: null, nonRegular: false };
    const [mode, type] = rec.slice(0, tabIdx).split(/\s+/);
    if (type !== 'blob' || (mode !== '100644' && mode !== '100755')) {
      return { exists: true, text: null, error: `${rel} at ${ref.slice(0, 12)} is not a regular file blob`, nonRegular: true };
    }
    const spec = `${ref}:./${rel}`;
    const entry = gitCatFileBatch(repoRoot, [spec], { env }).get(spec);
    if (!entry || !entry.exists || entry.type !== 'blob') {
      return { exists: false, text: null, error: null, nonRegular: false };
    }
    return { exists: true, text: entry.text, error: null, nonRegular: false };
  } catch (err) {
    return { exists: true, text: null, error: `failed reading ${rel} at ${ref.slice(0, 12)}: ${err.message}`, nonRegular: false };
  }
}
