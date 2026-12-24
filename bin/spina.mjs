#!/usr/bin/env node
/**
 * Spina Phase 0 CLI MVP — Day-1 Contract, Codegen & Guard Kit (Decision #398).
 * Zero runtime dependencies. Zero `--skip-*` flags.
 */

import path from 'node:path';
import { SPINA_VERSION } from '../src/constants.mjs';
import { initProject, addPlatforms } from '../src/scaffold.mjs';
import { runGen } from '../src/gen.mjs';
import { runCheck } from '../src/check.mjs';

function usage() {
  console.log(`spina ${SPINA_VERSION} — Day-1 pure-native Contract, Codegen & Guard Kit

Usage:
  spina init <name> [--dir <path>] [--archetype inproc|daemon]
                    [--bridge cabi-bytes|uniffi] [--audio-rt]
                    [--transport loopback-http|uds] [--timeline-diff none|vector-diff]
                    [--tokens dtcg|none] [--i18n json|none] [--schema json-lossless|protobuf]
                    [--all | --platforms <p1,p2,...>]
  spina add-platform <p...> [--dir <path>]
  spina gen [--check] [--dir <path>]
  spina check [--mode dev|release] [--json] [--dir <path>]
`);
}

function rejectSkipFlags(args) {
  const bad = args.find((a) => a.startsWith('--skip'));
  if (bad) {
    console.error(`ERR spina forbids skip flags (${bad}); use spina.ratchet.json for monotonic legacy baselines.`);
    process.exit(2);
  }
}

function requireOptVal(argv, i, flag) {
  const val = argv[i + 1];
  if (!val || val.startsWith('-')) {
    console.error(`ERR ${flag} requires a value`);
    process.exitCode = 2;
    return null;
  }
  return val;
}

function main() {
  const argv = process.argv.slice(2);
  rejectSkipFlags(argv);
  const cmd = argv[0];
  if (!cmd || cmd === '--help' || cmd === '-h') {
    usage();
    return;
  }
  if (cmd === '--version' || cmd === '-v') {
    console.log(SPINA_VERSION);
    return;
  }

  const rest = argv.slice(1);
  if (cmd === 'init') {
    const opts = { name: null, dir: null, all: false, platforms: [] };
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (a === '--dir') {
        const v = requireOptVal(rest, i, a); if (v === null) return; opts.dir = path.resolve(v); i++;
      } else if (a === '--archetype') {
        const v = requireOptVal(rest, i, a); if (v === null) return; opts.archetype = v; i++;
      } else if (a === '--bridge') {
        const v = requireOptVal(rest, i, a); if (v === null) return; opts.bridge = v; i++;
      } else if (a === '--audio-rt') opts.audioRt = true;
      else if (a === '--transport') {
        const v = requireOptVal(rest, i, a); if (v === null) return; opts.transport = v; i++;
      } else if (a === '--timeline-diff') {
        const v = requireOptVal(rest, i, a); if (v === null) return; opts.timelineDiff = v; i++;
      } else if (a === '--tokens') {
        const v = requireOptVal(rest, i, a); if (v === null) return; opts.tokens = v; i++;
      } else if (a === '--i18n') {
        const v = requireOptVal(rest, i, a); if (v === null) return; opts.i18n = v; i++;
      } else if (a === '--schema') {
        const v = requireOptVal(rest, i, a); if (v === null) return; opts.schema = v; i++;
      } else if (a === '--all') opts.all = true;
      else if (a === '--platforms') {
        const v = requireOptVal(rest, i, a); if (v === null) return;
        opts.platforms = v.split(',').map((s) => s.trim()).filter(Boolean); i++;
      } else if (a.startsWith('-')) {
        console.error(`ERR unknown option: ${a}`);
        process.exitCode = 2;
        return;
      } else if (!opts.name) {
        opts.name = a;
      } else {
        console.error(`ERR unexpected positional arg: ${a}`);
        process.exitCode = 2;
        return;
      }
    }
    if (!opts.name) {
      console.error('ERR spina init requires <name>');
      process.exitCode = 2;
      return;
    }
    const targetDir = opts.dir ?? path.resolve(process.cwd(), opts.name);
    const res = initProject(targetDir, opts);
    if (!res.ok) {
      for (const e of res.errors) console.error(`ERR ${e}`);
      process.exitCode = 1;
      return;
    }
    console.log(`OK init ${res.config.app_name} (${res.config.archetype}) -> ${targetDir} [${res.config.platforms.join(', ')}] (${res.generated_count} generated)`);
    return;
  }

  if (cmd === 'add-platform') {
    let dir = process.cwd();
    const platforms = [];
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === '--dir') {
        const v = requireOptVal(rest, i, '--dir'); if (v === null) return; dir = path.resolve(v); i++;
      } else if (rest[i].startsWith('-')) {
        console.error(`ERR unknown option: ${rest[i]}`);
        process.exitCode = 2;
        return;
      } else {
        platforms.push(rest[i]);
      }
    }
    const res = addPlatforms(dir, platforms);
    if (!res.ok) {
      for (const e of res.errors) console.error(`ERR ${e}`);
      process.exitCode = 1;
      return;
    }
    console.log(`OK platforms -> [${res.platforms.join(', ')}] (${res.generated_count} generated)`);
    return;
  }

  if (cmd === 'gen') {
    let dir = process.cwd();
    let check = false;
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === '--dir') {
        const v = requireOptVal(rest, i, '--dir'); if (v === null) return; dir = path.resolve(v); i++;
      } else if (rest[i] === '--check') check = true;
      else {
        console.error(`ERR unknown option: ${rest[i]}`);
        process.exitCode = 2;
        return;
      }
    }
    const res = runGen(dir, { check });
    if (!res.ok) {
      for (const e of res.errors) console.error(`ERR ${e}`);
      process.exitCode = 1;
      return;
    }
    if (check) {
      console.log(`OK gen --check clean (contract_sha256:${res.lock.contract_sha256.slice(0, 12)})`);
    } else {
      console.log(`OK gen (${res.written.length} updated, contract_sha256:${res.lock.contract_sha256.slice(0, 12)})`);
    }
    return;
  }

  if (cmd === 'check') {
    let dir = process.cwd();
    let mode = 'dev';
    let asJson = false;
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === '--dir') {
        const v = requireOptVal(rest, i, '--dir'); if (v === null) return; dir = path.resolve(v); i++;
      } else if (rest[i] === '--mode') {
        const v = requireOptVal(rest, i, '--mode'); if (v === null) return; mode = v; i++;
      } else if (rest[i] === '--json') asJson = true;
      else {
        console.error(`ERR unknown option: ${rest[i]}`);
        process.exitCode = 2;
        return;
      }
    }
    const res = runCheck(dir, { mode });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      const verdict = res.ok ? 'PASS' : 'FAIL';
      console.log(`${verdict} spina check --mode ${mode}${res.app_name ? ` (${res.app_name})` : ''}`);
      for (const [k, v] of Object.entries(res.invariants)) {
        const tag = v.verdict ?? (v.ok ? 'PASS' : 'FAIL');
        console.log(`  [${tag}] ${k}`);
      }
      for (const w of res.cell_matrix?.warnings ?? []) console.log(`  WARN ${w}`);
      for (const e of res.errors) console.error(`  ERR ${e}`);
    }
    process.exitCode = res.ok ? 0 : 1;
    return;
  }

  console.error(`ERR unknown command: ${cmd}`);
  usage();
  process.exitCode = 2;
}

main();
