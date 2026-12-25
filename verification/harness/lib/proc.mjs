/**
 * Safe subprocess runner for the Spina verification harness.
 * Uses execFileSync exclusively (zero sh -c interpolation) with explicit timeouts.
 */

import { spawnSync } from 'node:child_process';

export function cleanGitEnv(extra = {}) {
  const env = { ...process.env, ...extra };
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR']) {
    delete env[k];
  }
  return env;
}

export function execSafe(bin, args = [], { cwd, env, input, timeout = 30000, maxBuffer = 16 * 1024 * 1024 } = {}) {
  const r = spawnSync(bin, args, {
    cwd,
    env: env ?? process.env,
    input,
    timeout,
    maxBuffer,
    encoding: 'utf8',
    stdio: [input !== undefined ? 'pipe' : 'ignore', 'pipe', 'pipe'],
  });
  const timedOut = r.error?.code === 'ETIMEDOUT' || Boolean(r.signal === 'SIGTERM' && r.status === null);
  const ok = !r.error && r.status === 0;
  return {
    ok,
    status: typeof r.status === 'number' ? r.status : 1,
    stdout: r.stdout ?? '',
    stderr: r.stderr ?? (r.error ? r.error.message : ''),
    timedOut,
    signal: r.signal ?? null,
  };
}

export function hasBin(cmd) {
  return execSafe('which', [cmd], { timeout: 5000 }).ok;
}

export function firstLine(res) {
  return ((res.stdout || res.stderr || '').split(/\r?\n/).find((l) => l.trim().length > 0) ?? '').trim();
}
