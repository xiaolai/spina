/**
 * Real CLI subprocess smoke tests verifying `bin/spina.mjs` public entrypoint:
 * stdout/stderr routing, exit codes (0, 1, 2, 3), `--version`, `--help`,
 * `--skip-*` rejection, unknown command handling, and `--json` envelopes.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { SPINA_VERSION } from '../src/kernel/constants.mjs';
import { runCommand } from '../src/cli/main.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(HERE, '..', 'bin', 'spina.mjs');

function runSubprocess(args, cwd = os.tmpdir()) {
  return spawnSync(process.execPath, [BIN, ...args], { cwd, encoding: 'utf8' });
}

test('CLI smoke: --version, --help, --skip-* (exit 2), unknown command (exit 2)', () => {
  const v = runSubprocess(['--version']);
  assert.equal(v.status, 0);
  assert.equal(v.stdout.trim(), SPINA_VERSION);

  const h = runSubprocess(['--help']);
  assert.equal(h.status, 0);
  assert.match(h.stdout, /spina init/);
  assert.match(h.stdout, /spina check/);

  const skip = runSubprocess(['check', '--skip-all', '--json']);
  assert.equal(skip.status, 2);
  const skipJson = JSON.parse(skip.stdout);
  assert.equal(skipJson.ok, false);
  assert.match(skipJson.errors.join(' '), /skip/i);

  const unk = runSubprocess(['definitely-not-a-command', '--json']);
  assert.equal(unk.status, 2);
  assert.equal(JSON.parse(unk.stdout).ok, false);
});

test('CLI smoke: init -> check (exit 0), missing config (exit 1), abi verify missing manifest (exit 2)', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-cli-smoke-'));
  try {
    const appDir = path.join(root, 'smoke');
    const init = runSubprocess(['init', 'smoke', '--dir', appDir, '--platforms', 'web', '--json'], root);
    assert.equal(init.status, 0, init.stderr || init.stdout);
    assert.equal(JSON.parse(init.stdout).ok, true);

    const chk = runSubprocess(['check', '--mode', 'dev', '--dir', appDir, '--json'], root);
    assert.equal(chk.status, 0, chk.stderr || chk.stdout);
    assert.equal(JSON.parse(chk.stdout).ok, true);

    const emptyDir = path.join(root, 'empty');
    fs.mkdirSync(emptyDir);
    const badCfg = runSubprocess(['check', '--dir', emptyDir, '--json'], root);
    assert.equal(badCfg.status, 1);
    assert.equal(JSON.parse(badCfg.stdout).ok, false);

    const abiDir = path.join(root, 'abi-app');
    const abiInit = runSubprocess(['init', 'abi-app', '--dir', abiDir, '--platforms', 'macos,android', '--json'], root);
    assert.equal(abiInit.status, 0, abiInit.stderr || abiInit.stdout);
    const abi = runSubprocess(['abi', 'verify', '--dir', abiDir, '--strict-platforms', '--json'], root);
    assert.equal(abi.status, 2, abi.stdout || abi.stderr);
    assert.equal(JSON.parse(abi.stdout).ok, false);

    // Regression: in-process runCommand resolves relative --receipt / --out against io.cwd, matching subprocess behavior.
    const subCwd = path.join(root, 'rel-cwd');
    fs.mkdirSync(subCwd);
    const subProc = runSubprocess(['check', '--mode', 'dev', '--dir', appDir, '--receipt', '.', '--json'], subCwd);
    const inProc = runCommand(['check', '--mode', 'dev', '--dir', appDir, '--receipt', '.', '--json'], { cwd: subCwd });
    assert.equal(inProc.status, subProc.status);
    assert.equal(JSON.parse(inProc.stdout).ok, false);
    assert.ok(JSON.parse(inProc.stdout).errors.join(' ').includes(subCwd));
    const snapIn = runCommand(['review-snapshot', '--dir', appDir, '--out', '.', '--json'], { cwd: subCwd });
    assert.equal(snapIn.status, 1);
    assert.ok(JSON.parse(snapIn.stdout).errors.join(' ').includes(subCwd));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
