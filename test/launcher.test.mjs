import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const LAUNCHER_SRC = path.join(REPO_ROOT, 'packaging', 'launcher', 'spina.c');

function wf(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

test('native macOS launcher resolves symlinks, resists parent ../libexec hijack, forwards args, and fails on missing payload', {
  skip: process.platform !== 'darwin',
}, () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-launcher-test-'));
  try {
    const bin = path.join(root, 'built-spina');
    execFileSync('clang', ['-std=c17', '-O2', '-Wall', '-Wextra', '-Werror', LAUNCHER_SRC, '-o', bin]);

    // 1. Homebrew Cellar layout + symlink resolution + arg forwarding
    const cellarBin = path.join(root, 'cellar', 'bin', 'spina');
    fs.mkdirSync(path.dirname(cellarBin), { recursive: true });
    fs.copyFileSync(bin, cellarBin);
    fs.chmodSync(cellarBin, 0o755);
    wf(root, 'cellar/libexec/bin/spina.mjs', 'console.log(JSON.stringify({ ok: "cellar", args: process.argv.slice(2) }));\n');
    const linkPath = path.join(root, 'linked', 'spina');
    fs.mkdirSync(path.dirname(linkPath), { recursive: true });
    fs.symlinkSync(cellarBin, linkPath);
    const r1 = spawnSync(linkPath, ['check', '--mode', 'dev'], { encoding: 'utf8' });
    assert.equal(r1.status, 0, r1.stderr);
    assert.deepEqual(JSON.parse(r1.stdout), { ok: 'cellar', args: ['check', '--mode', 'dev'] });

    // 2. Extracted tarball beside hostile parent ../libexec/bin/spina.mjs must prefer local ./libexec/
    const hostileParent = path.join(root, 'hostile');
    wf(hostileParent, 'libexec/bin/spina.mjs', 'console.log("HIJACKED");\n');
    const extracted = path.join(hostileParent, 'extracted');
    fs.mkdirSync(extracted, { recursive: true });
    const extBin = path.join(extracted, 'spina');
    fs.copyFileSync(bin, extBin);
    fs.chmodSync(extBin, 0o755);
    wf(extracted, 'libexec/bin/spina.mjs', 'console.log("LOCAL_OK");\n');
    const r2 = spawnSync(extBin, [], { encoding: 'utf8' });
    assert.equal(r2.status, 0, r2.stderr);
    assert.equal(r2.stdout.trim(), 'LOCAL_OK');

    // 3. Non-bin directory must NOT fall back to parent ../libexec/
    const noLocal = path.join(hostileParent, 'no-local');
    fs.mkdirSync(noLocal, { recursive: true });
    const nlBin = path.join(noLocal, 'spina');
    fs.copyFileSync(bin, nlBin);
    fs.chmodSync(nlBin, 0o755);
    const r3 = spawnSync(nlBin, [], { encoding: 'utf8' });
    assert.equal(r3.status, 1);
    assert.match(r3.stderr, /unable to locate spina\.mjs/);

    // 4. Missing payload exits non-zero cleanly
    const lonely = path.join(root, 'lonely', 'bin', 'spina');
    fs.mkdirSync(path.dirname(lonely), { recursive: true });
    fs.copyFileSync(bin, lonely);
    fs.chmodSync(lonely, 0o755);
    const r4 = spawnSync(lonely, ['--version'], { encoding: 'utf8' });
    assert.equal(r4.status, 1);
    assert.match(r4.stderr, /unable to locate spina\.mjs/);

    // 5. Rejects Node < 20 on PATH and selects a compatible >= 20 Node later on PATH (independent of system Node!)
    const oldBinDir = path.join(root, 'old-node-bin');
    const goodBinDir = path.join(root, 'good-node-bin');
    wf(root, 'old-node-bin/node', '#!/bin/sh\nif [ "${1:-}" = "-v" ]; then echo "v18.19.0"; exit 0; fi\necho "WRONG_NODE_18"\nexit 99\n');
    wf(root, 'good-node-bin/node', '#!/bin/sh\nif [ "${1:-}" = "-v" ]; then echo "v22.0.0"; exit 0; fi\necho "PICKED_NODE_22"\nexit 0\n');
    fs.chmodSync(path.join(oldBinDir, 'node'), 0o755);
    fs.chmodSync(path.join(goodBinDir, 'node'), 0o755);
    const r5 = spawnSync(linkPath, ['check'], {
      encoding: 'utf8',
      env: { ...process.env, PATH: `${oldBinDir}:${goodBinDir}` },
    });
    assert.equal(r5.status, 0, r5.stderr);
    assert.equal(r5.stdout.trim(), 'PICKED_NODE_22');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('portable POSIX launcher (spina.sh) resolves chained symlinks, resists ../libexec hijack, forwards args with spaces, and fails on missing payload', {
  skip: process.platform === 'win32',
}, () => {
  const shSrc = path.join(REPO_ROOT, 'packaging', 'launcher', 'spina.sh');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-posix-launcher-'));
  try {
    // 1. Cellar layout + chained relative symlink + spaces in args
    const cellarBin = path.join(root, 'cellar', 'bin', 'spina');
    fs.mkdirSync(path.dirname(cellarBin), { recursive: true });
    fs.copyFileSync(shSrc, cellarBin);
    fs.chmodSync(cellarBin, 0o755);
    wf(root, 'cellar/libexec/bin/spina.mjs', 'console.log(JSON.stringify({ ok: "cellar-sh", args: process.argv.slice(2) }));\n');
    const midLink = path.join(root, 'mid', 'spina');
    fs.mkdirSync(path.dirname(midLink), { recursive: true });
    fs.symlinkSync('../cellar/bin/spina', midLink);
    const topLink = path.join(root, 'linked', 'spina');
    fs.mkdirSync(path.dirname(topLink), { recursive: true });
    fs.symlinkSync(midLink, topLink);
    const r1 = spawnSync(topLink, ['impact', '--base', 'main branch ref'], { encoding: 'utf8' });
    assert.equal(r1.status, 0, r1.stderr);
    assert.deepEqual(JSON.parse(r1.stdout), { ok: 'cellar-sh', args: ['impact', '--base', 'main branch ref'] });

    // 2. Hostile parent ../libexec ignored when local ./libexec exists
    const hostileParent = path.join(root, 'hostile');
    wf(hostileParent, 'libexec/bin/spina.mjs', 'console.log("HIJACKED");\n');
    const extracted = path.join(hostileParent, 'extracted');
    fs.mkdirSync(extracted, { recursive: true });
    const extBin = path.join(extracted, 'spina');
    fs.copyFileSync(shSrc, extBin);
    fs.chmodSync(extBin, 0o755);
    wf(extracted, 'libexec/bin/spina.mjs', 'console.log("LOCAL_SH_OK");\n');
    const r2 = spawnSync(extBin, [], { encoding: 'utf8' });
    assert.equal(r2.status, 0, r2.stderr);
    assert.equal(r2.stdout.trim(), 'LOCAL_SH_OK');

    // 3. Non-bin directory must NOT fall back to parent ../libexec/
    const noLocal = path.join(hostileParent, 'no-local');
    fs.mkdirSync(noLocal, { recursive: true });
    const nlBin = path.join(noLocal, 'spina');
    fs.copyFileSync(shSrc, nlBin);
    fs.chmodSync(nlBin, 0o755);
    const r3 = spawnSync(nlBin, [], { encoding: 'utf8' });
    assert.equal(r3.status, 1);
    assert.match(r3.stderr, /unable to locate spina\.mjs/);

    // 4. Direct repo-layout bin/spina.mjs beside launcher
    const direct = path.join(root, 'direct', 'spina');
    fs.mkdirSync(path.dirname(direct), { recursive: true });
    fs.copyFileSync(shSrc, direct);
    fs.chmodSync(direct, 0o755);
    wf(root, 'direct/bin/spina.mjs', 'console.log("DIRECT_OK");\n');
    const r4 = spawnSync(direct, [], { encoding: 'utf8' });
    assert.equal(r4.status, 0, r4.stderr);
    assert.equal(r4.stdout.trim(), 'DIRECT_OK');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
