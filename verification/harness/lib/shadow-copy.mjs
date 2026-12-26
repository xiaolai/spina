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
import { spawnSync } from 'node:child_process';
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
    if (rel.split('/').some((s) => isEnvFile(s))) { h.update(`ENV\0${rel}\n`); continue; }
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
  const env = cleanGitEnv({ LC_ALL: 'C', LANG: 'C', LC_MESSAGES: 'C', LANGUAGE: 'C' });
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

/**
 * Validate that a shadow source root exists, is a directory, and is not a symlink.
 * Must run before any `git -C` probe or archive so symlinks are never dereferenced.
 */
export function validateShadowSourceRoot(srcDir) {
  const cleanSrc = srcDir.length > 1 ? srcDir.replace(/\/+$/, '') || '/' : srcDir;
  let rootStat;
  try {
    rootStat = fs.lstatSync(cleanSrc);
  } catch (err) {
    return { ok: false, path: cleanSrc, excluded_symlinks: 0, error: `lstat .: ${err.message}` };
  }
  if (rootStat.isSymbolicLink()) {
    return { ok: false, path: cleanSrc, excluded_symlinks: 1, error: 'source root must not be a symlink' };
  }
  if (!rootStat.isDirectory()) {
    return { ok: false, path: cleanSrc, excluded_symlinks: 0, error: 'source root is not a directory' };
  }
  return { ok: true, path: cleanSrc, excluded_symlinks: 0, error: null };
}

function hasDotGitMarker(dir) {
  let cur = path.resolve(dir);
  for (;;) {
    try {
      fs.lstatSync(path.join(cur, '.git'));
      return true;
    } catch (err) {
      if (err && err.code !== 'ENOENT' && err.code !== 'ENOTDIR') return true;
    }
    const parent = path.dirname(cur);
    if (parent === cur) return false;
    cur = parent;
  }
}

/**
 * Probe whether `repoDir` is a valid Git work tree, a confirmed non-Git directory,
 * or a failed/unsupported Git probe (broken `.git`, bare repo, `.git` metadata dir).
 * Never silently downgrade Git errors or Git metadata dirs to mutable working-tree copies.
 */
export function probeGitHead(repoDir) {
  const rootChk = validateShadowSourceRoot(repoDir);
  if (!rootChk.ok) return { state: 'error', head: null, excluded_symlinks: rootChk.excluded_symlinks, error: rootChk.error };
  const env = cleanGitEnv({ LC_ALL: 'C', LANG: 'C', LC_MESSAGES: 'C', LANGUAGE: 'C' });
  const hasMarker = hasDotGitMarker(rootChk.path);
  const probe = execSafe(
    'git',
    ['--no-optional-locks', '-C', rootChk.path, 'rev-parse', '--is-inside-work-tree', '--is-inside-git-dir', '--is-bare-repository'],
    { env, timeout: 10000 },
  );
  if (!probe.ok) {
    const errText = (probe.stderr || probe.stdout || '').trim();
    if (!hasMarker && /not a git repository/i.test(errText)) {
      return { state: 'non-git', head: null, excluded_symlinks: 0, error: null };
    }
    return { state: 'error', head: null, excluded_symlinks: 0, error: `git work-tree probe failed: ${errText || `exit ${probe.status}`}` };
  }
  const [inWorkTree, inGitDir, isBare] = probe.stdout.trim().split(/\r?\n/);
  if (inWorkTree !== 'true') {
    if (inGitDir === 'true' || isBare === 'true') {
      return { state: 'error', head: null, excluded_symlinks: 0, error: 'source root is a Git metadata or bare repository directory (work tree required)' };
    }
    return { state: 'error', head: null, excluded_symlinks: 0, error: `git work-tree probe returned unexpected state: ${probe.stdout.trim()}` };
  }
  const head = execSafe('git', ['--no-optional-locks', '-C', rootChk.path, 'rev-parse', '--verify', 'HEAD^{commit}'], { env, timeout: 10000 });
  if (!head.ok || !head.stdout.trim()) {
    const errText = (head.stderr || head.stdout || '').trim();
    return { state: 'error', head: null, excluded_symlinks: 0, error: `git HEAD probe failed: ${errText || `exit ${head.status}`}` };
  }
  return { state: 'git', head: head.stdout.trim(), excluded_symlinks: 0, error: null };
}

export function snapshotGitHead(repoDir) {
  const res = probeGitHead(repoDir);
  return res.state === 'git' ? res.head : null;
}

function readTarOctal(buf, start, len) {
  let s = '';
  for (let i = start; i < start + len; i++) {
    if (buf[i] === 0) break;
    s += String.fromCharCode(buf[i]);
  }
  const trimmed = s.trim();
  if (!trimmed) return 0;
  return parseInt(trimmed, 8);
}

function readTarString(buf, start, len) {
  let end = start;
  while (end < start + len && buf[end] !== 0) end++;
  return buf.toString('utf8', start, end);
}

function parsePaxHeaders(rawBuf) {
  const out = {};
  let pos = 0;
  while (pos < rawBuf.length) {
    const sp = rawBuf.indexOf(0x20, pos);
    if (sp === -1) break;
    const len = Number(rawBuf.toString('ascii', pos, sp));
    if (!Number.isInteger(len) || len <= 0 || pos + len > rawBuf.length) break;
    const rec = rawBuf.toString('utf8', sp + 1, pos + len - 1);
    const eq = rec.indexOf('=');
    if (eq !== -1) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    pos += len;
  }
  return out;
}

function normalizeArchiveRelPath(rawName) {
  let p = String(rawName || '').replace(/\\/g, '/');
  while (p.startsWith('./')) p = p.slice(2);
  p = p.replace(/^\/+/, '');
  p = p.replace(/\/+$/, '');
  if (!p || p.includes('\0')) return null;
  const segs = p.split('/');
  if (segs.some((s) => s === '' || s === '.' || s === '..')) return null;
  return segs.join('/');
}

function extractTarReadOnly(tarPath, dstDir) {
  const stats = {
    files_copied: 0,
    bytes_copied: 0,
    excluded_env_count: 0,
    excluded_symlinks: 0,
    excluded_dirs: 0,
    read_errors: [],
    archive_sha256: null,
  };
  const buf = fs.readFileSync(tarPath);
  const manifestMap = new Map();
  const blobOids = new Map();
  const skippedDirs = new Set();
  let offset = 0;
  let gnuLongName = null;
  let paxPath = null;
  fs.mkdirSync(dstDir, { recursive: true });

  while (offset + 512 <= buf.length) {
    let allZero = true;
    for (let i = 0; i < 512; i++) {
      if (buf[offset + i] !== 0) { allZero = false; break; }
    }
    if (allZero) break;

    const header = buf.subarray(offset, offset + 512);
    const nameField = readTarString(header, 0, 100);
    const prefixField = readTarString(header, 345, 155);
    const typeFlag = header[156] === 0 ? '0' : String.fromCharCode(header[156]);
    const size = readTarOctal(header, 124, 12);
    if (!Number.isFinite(size) || size < 0 || offset + 512 + size > buf.length) {
      stats.read_errors.push(`tar truncated or corrupt entry size at offset ${offset}`);
      break;
    }
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    const nextOffset = dataStart + Math.ceil(size / 512) * 512;

    if (typeFlag === 'L') {
      gnuLongName = buf.toString('utf8', dataStart, dataEnd).replace(/\0+$/, '');
      offset = nextOffset;
      continue;
    }
    if (typeFlag === 'x') {
      const pax = parsePaxHeaders(buf.subarray(dataStart, dataEnd));
      if (typeof pax.path === 'string') paxPath = pax.path;
      offset = nextOffset;
      continue;
    }
    if (typeFlag === 'g') {
      offset = nextOffset;
      continue;
    }

    const rawName = paxPath ?? gnuLongName ?? (prefixField ? `${prefixField}/${nameField}` : nameField);
    paxPath = null;
    gnuLongName = null;

    const rel = normalizeArchiveRelPath(rawName);
    if (!rel) {
      if (typeFlag !== '5' && rawName) stats.read_errors.push(`rejected unsafe tar path: ${rawName}`);
      offset = nextOffset;
      continue;
    }
    const segs = rel.split('/');
    const dirSegs = typeFlag === '5' ? segs : segs.slice(0, -1);
    const excludedDirIdx = dirSegs.findIndex((s) => EXCLUDED_DIRS.has(s));
    if (excludedDirIdx !== -1) {
      const dirKey = dirSegs.slice(0, excludedDirIdx + 1).join('/');
      if (!skippedDirs.has(dirKey)) { skippedDirs.add(dirKey); stats.excluded_dirs++; }
      offset = nextOffset;
      continue;
    }
    if (segs.some((s) => isEnvFile(s))) {
      stats.excluded_env_count++;
      offset = nextOffset;
      continue;
    }
    if (typeFlag === '2' || typeFlag === '1') {
      stats.excluded_symlinks++;
      offset = nextOffset;
      continue;
    }
    if (typeFlag === '5') {
      fs.mkdirSync(path.join(dstDir, rel), { recursive: true });
      offset = nextOffset;
      continue;
    }
    if (typeFlag === '0') {
      try {
        const outPath = path.join(dstDir, rel);
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        const payload = buf.subarray(dataStart, dataEnd);
        fs.writeFileSync(outPath, payload);
        stats.files_copied++;
        stats.bytes_copied += payload.length;
        manifestMap.set(rel, {
          sha256: crypto.createHash('sha256').update(payload).digest('hex'),
          bytes: payload.length,
        });
        const oidSha1 = crypto.createHash('sha1').update(`blob ${payload.length}\0`).update(payload).digest('hex');
        blobOids.set(rel, oidSha1);
      } catch (err) {
        stats.read_errors.push(`extract ${rel}: ${err.message}`);
      }
    }
    offset = nextOffset;
  }

  const manifest = [...manifestMap.keys()].sort().map((k) => `${k}\0${manifestMap.get(k).sha256}`);
  stats.archive_sha256 = sha256Text(manifest.join('\n'));
  stats._manifestMap = manifestMap;
  stats._blobOids = blobOids;
  return stats;
}

function listEligibleTrackedBlobs(srcDir, headSha, env) {
  const res = execSafe(
    'git',
    ['--no-optional-locks', '-C', srcDir, 'ls-tree', '-r', '-z', headSha, '--', '.'],
    { env, timeout: 30000, maxBuffer: 64 * 1024 * 1024 },
  );
  if (!res.ok) return { ok: false, entries: [], error: `git ls-tree ${headSha.slice(0, 12)}: ${(res.stderr || res.stdout || `exit ${res.status}`).trim()}` };
  const entries = [];
  for (const rec of res.stdout.split('\0')) {
    if (!rec) continue;
    const tabIdx = rec.indexOf('\t');
    if (tabIdx === -1) continue;
    const [mode, type, oid] = rec.slice(0, tabIdx).split(/\s+/);
    if (type !== 'blob' || (mode !== '100644' && mode !== '100755')) continue;
    const rel = normalizeArchiveRelPath(rec.slice(tabIdx + 1));
    if (!rel) continue;
    const segs = rel.split('/');
    if (segs.slice(0, -1).some((s) => EXCLUDED_DIRS.has(s))) continue;
    if (segs.some((s) => isEnvFile(s))) continue;
    entries.push({ rel, oid });
  }
  return { ok: true, entries, error: null };
}

function hydrateMissingBlobs(srcDir, dstDir, missing, env, stats) {
  const input = missing.map((m) => `${m.oid}\n`).join('');
  const res = spawnSync(
    'git',
    ['--no-optional-locks', '-C', srcDir, 'cat-file', '--batch'],
    { env, input, timeout: 60000, maxBuffer: 128 * 1024 * 1024, stdio: ['pipe', 'pipe', 'pipe'] },
  );
  if (res.error || res.status !== 0) {
    stats.read_errors.push(`git cat-file --batch: ${res.error ? res.error.message : (res.stderr?.toString('utf8') || `exit ${res.status}`).trim()}`);
    return;
  }
  const buf = res.stdout;
  let pos = 0;
  for (const item of missing) {
    const nl = buf.indexOf(0x0a, pos);
    if (nl === -1) { stats.read_errors.push(`cat-file truncated header for ${item.rel}`); return; }
    const hdr = buf.toString('ascii', pos, nl).trim();
    const parts = hdr.split(/\s+/);
    if (parts.length < 3 || parts[1] !== 'blob') { stats.read_errors.push(`cat-file missing blob for ${item.rel}: ${hdr}`); return; }
    const size = Number(parts[2]);
    const dataStart = nl + 1;
    const dataEnd = dataStart + size;
    if (!Number.isInteger(size) || size < 0 || dataEnd > buf.length) { stats.read_errors.push(`cat-file truncated body for ${item.rel}`); return; }
    const payload = buf.subarray(dataStart, dataEnd);
    try {
      const outPath = path.join(dstDir, item.rel);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, payload);
      const prev = stats._manifestMap.get(item.rel);
      if (prev) {
        stats.bytes_copied -= prev.bytes;
      } else {
        stats.files_copied++;
      }
      stats.bytes_copied += payload.length;
      stats._manifestMap.set(item.rel, {
        sha256: crypto.createHash('sha256').update(payload).digest('hex'),
        bytes: payload.length,
      });
    } catch (err) {
      stats.read_errors.push(`hydrate ${item.rel}: ${err.message}`);
    }
    pos = dataEnd + 1; // trailing LF
  }
}

/**
 * Extract an immutable read-only snapshot of a Git repository at `headSha` via `git archive`
 * without touching the repo's working tree, index, or `.env*` files. Hydrates any tracked
 * regular files omitted by `export-ignore` gitattributes via `git cat-file --batch`.
 */
export function archiveRepoHead(srcDir, headSha, dstDir, tmpTarPath) {
  const emptyStats = {
    files_copied: 0,
    bytes_copied: 0,
    excluded_env_count: 0,
    excluded_symlinks: 0,
    excluded_dirs: 0,
    read_errors: [],
    archive_sha256: null,
  };
  const rootChk = validateShadowSourceRoot(srcDir);
  if (!rootChk.ok) {
    emptyStats.excluded_symlinks += rootChk.excluded_symlinks;
    emptyStats.read_errors.push(rootChk.error);
    return emptyStats;
  }
  const env = cleanGitEnv({ LC_ALL: 'C', LANG: 'C', LC_MESSAGES: 'C', LANGUAGE: 'C' });
  let fd = null;
  try {
    fd = fs.openSync(tmpTarPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC, 0o600);
    const res = spawnSync(
      'git',
      [
        '--no-optional-locks',
        '-C',
        rootChk.path,
        '-c',
        'core.autocrlf=false',
        '-c',
        'core.eol=lf',
        '-c',
        'core.attributesFile=/dev/null',
        'archive',
        '--format=tar',
        `${headSha}^{tree}`,
        '--',
        '.',
        ':(exclude).env',
        ':(exclude).env.*',
        ':(exclude)**/.env',
        ':(exclude)**/.env.*',
      ],
      { env, timeout: 60000, stdio: ['ignore', fd, 'pipe'] },
    );
    fs.closeSync(fd);
    fd = null;
    if (res.error || res.status !== 0) {
      const msg = res.error ? res.error.message : (res.stderr?.toString('utf8') || `exit ${res.status}`).trim();
      emptyStats.read_errors.push(`git archive ${headSha.slice(0, 12)}: ${msg}`);
      return emptyStats;
    }
    const stats = extractTarReadOnly(tmpTarPath, dstDir);
    const expected = listEligibleTrackedBlobs(rootChk.path, headSha, env);
    if (!expected.ok) {
      stats.read_errors.push(expected.error);
    } else {
      const missing = expected.entries.filter((e) => stats._blobOids.get(e.rel) !== e.oid);
      if (missing.length > 0) {
        hydrateMissingBlobs(rootChk.path, dstDir, missing, env, stats);
        const manifest = [...stats._manifestMap.keys()].sort().map((k) => `${k}\0${stats._manifestMap.get(k).sha256}`);
        stats.archive_sha256 = sha256Text(manifest.join('\n'));
      }
    }
    delete stats._manifestMap;
    delete stats._blobOids;
    return stats;
  } catch (err) {
    if (fd !== null) { try { fs.closeSync(fd); } catch {} }
    emptyStats.read_errors.push(`archive error: ${err.message}`);
    return emptyStats;
  } finally {
    try { fs.rmSync(tmpTarPath, { force: true }); } catch {}
  }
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
