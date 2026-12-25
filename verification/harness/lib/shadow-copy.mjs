/**
 * Read-only shadow repository copier for Layer 4.
 * HARD INVARIANTS:
 *   - Never reads, dereferences, or copies `.env` or `.env.*` files.
 *   - Never follows or copies symlinks.
 *   - Excludes `.git`, `node_modules`, `target`, `dist`, `build`, `.wt`.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { cleanGitEnv, execSafe } from './proc.mjs';
import { sha256Text } from './schema.mjs';

const EXCLUDED_DIRS = new Set(['.git', 'node_modules', 'target', 'dist', 'build', '.build', '.wt', '.next']);

export function isEnvFile(name) {
  return name === '.env' || name.startsWith('.env.');
}

function hasSymlinkParent(rootDir, relPosix) {
  const parts = relPosix.split('/');
  let cur = rootDir;
  for (let i = 0; i < parts.length - 1; i++) {
    cur = path.join(cur, parts[i]);
    try { if (fs.lstatSync(cur).isSymbolicLink()) return true; } catch { return true; }
  }
  return false;
}

function hashDirtyFiles(repoDir, porcelainZ) {
  const h = crypto.createHash('sha256');
  const entries = porcelainZ.split('\0').filter(Boolean);
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const code = entry.slice(0, 2);
    const rel = entry.slice(3);
    if (code.includes('R') || code.includes('C')) i++;
    if (isEnvFile(path.basename(rel))) { h.update(`ENV\0${rel}\n`); continue; }
    if (hasSymlinkParent(repoDir, rel)) { h.update(`SYMPARENT\0${rel}\n`); continue; }
    const abs = path.join(repoDir, rel);
    try {
      const st = fs.lstatSync(abs);
      if (st.isSymbolicLink()) h.update(`SYM\0${rel}\0${fs.readlinkSync(abs)}\n`);
      else if (st.isFile()) h.update(`FILE\0${rel}\0${crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex')}\n`);
      else h.update(`OTHER\0${rel}\0${st.mode}\n`);
    } catch {
      h.update(`MISSING\0${rel}\n`);
    }
  }
  return h.digest('hex');
}

export function snapshotGitState(repoDir) {
  const env = cleanGitEnv();
  const head = execSafe('git', ['--no-optional-locks', '-C', repoDir, 'rev-parse', 'HEAD'], { env, timeout: 10000 });
  const status = execSafe('git', ['--no-optional-locks', '-C', repoDir, 'status', '--porcelain', '-z', '--untracked-files=all'], { env, timeout: 15000 });
  const staged = execSafe('git', ['--no-optional-locks', '-C', repoDir, 'diff', '--cached', '--binary', '--', '.', ':(exclude).env', ':(exclude).env.*', ':(exclude)**/.env', ':(exclude)**/.env.*'], { env, timeout: 15000 });
  const dirtyCount = status.ok ? status.stdout.split('\0').filter(Boolean).length : null;
  const contentSha = status.ok ? hashDirtyFiles(repoDir, status.stdout) : null;
  const stagedSha = staged.ok ? sha256Text(staged.stdout) : null;
  return {
    in_git: head.ok,
    head_sha: head.ok ? head.stdout.trim() : null,
    status_sha256: status.ok && staged.ok ? sha256Text(`${status.stdout}\n${contentSha}\n${stagedSha}`) : null,
    dirty_entries: dirtyCount,
    snapshot_scope: 'HEAD + git status -uall + dirty/untracked file contents + staged binary diff',
  };
}

export function copyRepoReadOnly(srcDir, dstDir) {
  const stats = {
    files_copied: 0,
    bytes_copied: 0,
    excluded_env_count: 0,
    excluded_symlinks: 0,
    excluded_dirs: 0,
    read_errors: [],
  };

  const cleanSrc = srcDir.length > 1 ? srcDir.replace(/\/+$/, '') || '/' : srcDir;
  let rootStat;
  try {
    rootStat = fs.lstatSync(cleanSrc);
  } catch (err) {
    stats.read_errors.push(`lstat .: ${err.message}`);
    return stats;
  }
  if (rootStat.isSymbolicLink()) {
    stats.excluded_symlinks++;
    stats.read_errors.push('source root must not be a symlink');
    return stats;
  }
  if (!rootStat.isDirectory()) {
    stats.read_errors.push('source root is not a directory');
    return stats;
  }

  function walk(curSrc, curDst) {
    let entries;
    try {
      entries = fs.readdirSync(curSrc, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    } catch (err) {
      stats.read_errors.push(`readdir ${path.relative(srcDir, curSrc) || '.'}: ${err.message}`);
      return;
    }
    fs.mkdirSync(curDst, { recursive: true });
    for (const ent of entries) {
      if (isEnvFile(ent.name)) {
        stats.excluded_env_count++;
        continue;
      }
      const sPath = path.join(curSrc, ent.name);
      const dPath = path.join(curDst, ent.name);
      let st;
      try {
        st = fs.lstatSync(sPath);
      } catch (err) {
        stats.read_errors.push(`lstat ${path.relative(srcDir, sPath)}: ${err.message}`);
        continue;
      }
      if (st.isSymbolicLink()) {
        stats.excluded_symlinks++;
        continue;
      }
      if (ent.name === '.git') {
        stats.excluded_dirs++;
        continue;
      }
      if (st.isDirectory()) {
        if (EXCLUDED_DIRS.has(ent.name)) {
          stats.excluded_dirs++;
          continue;
        }
        walk(sPath, dPath);
      } else if (st.isFile()) {
        try {
          const buf = fs.readFileSync(sPath);
          fs.writeFileSync(dPath, buf);
          stats.files_copied++;
          stats.bytes_copied += buf.length;
        } catch (err) {
          stats.read_errors.push(`copy ${path.relative(srcDir, sPath)}: ${err.message}`);
        }
      }
    }
  }

  walk(cleanSrc, dstDir);
  return stats;
}
