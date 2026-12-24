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

function main() {
  const argv = process.argv.slice(2);
  rejectSkipFlags(argv);
  const cmd = argv[0];
  if (!cmd || cmd === '--help' || cmd === '-h') {
    usage();
    process.exit(0);
  }
  if (cmd === '--version' || cmd === '-v') {
    console.log(SPINA_VERSION);
    process.exit(0);
  }

  const rest = argv.slice(1);
  if (cmd === 'init') {
    const opts = { name: null, dir: null, all: false, platforms: [] };
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (a === '--dir' && rest[i + 1]) opts.dir = path.resolve(rest[++i]);
      else if (a === '--archetype' && rest[i + 1]) opts.archetype = rest[++i];
      else if (a === '--bridge' && rest[i + 1]) opts.bridge = rest[++i];
      else if (a === '--audio-rt') opts.audioRt = true;
      else if (a === '--transport' && rest[i + 1]) opts.transport = rest[++i];
      else if (a === '--timeline-diff' && rest[i + 1]) opts.timelineDiff = rest[++i];
      else if (a === '--tokens' && rest[i + 1]) opts.tokens = rest[++i];
      else if (a === '--i18n' && rest[i + 1]) opts.i18n = rest[++i];
      else if (a === '--schema' && rest[i + 1]) opts.schema = rest[++i];
      else if (a === '--all') opts.all = true;
      else if (a === '--platforms' && rest[i + 1]) {
        opts.platforms = rest[++i].split(',').map((s) => s.trim()).filter(Boolean);
      } else if (a.startsWith('-')) {
        console.error(`ERR unknown option: ${a}`);
        process.exit(2);
      } else if (!opts.name) {
        opts.name = a;
      } else {
        console.error(`ERR unexpected positional arg: ${a}`);
        process.exit(2);
      }
    }
    if (!opts.name) {
      console.error('ERR spina init requires <name>');
      process.exit(2);
    }
    const targetDir = opts.dir ?? path.resolve(process.cwd(), opts.name);
    const res = initProject(targetDir, opts);
    if (!res.ok) {
      for (const e of res.errors) console.error(`ERR ${e}`);
      process.exit(1);
    }
    console.log(`OK init ${res.config.app_name} (${res.config.archetype}) -> ${targetDir} [${res.config.platforms.join(', ')}] (${res.generated_count} generated)`);
    return;
  }

  if (cmd === 'add-platform') {
    let dir = process.cwd();
    const platforms = [];
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === '--dir' && rest[i + 1]) dir = path.resolve(rest[++i]);
      else if (rest[i].startsWith('-')) {
        console.error(`ERR unknown option: ${rest[i]}`);
        process.exit(2);
      } else {
        platforms.push(rest[i]);
      }
    }
    const res = addPlatforms(dir, platforms);
    if (!res.ok) {
      for (const e of res.errors) console.error(`ERR ${e}`);
      process.exit(1);
    }
    console.log(`OK platforms -> [${res.platforms.join(', ')}] (${res.generated_count} generated)`);
    return;
  }

  if (cmd === 'gen') {
    let dir = process.cwd();
    let check = false;
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === '--dir' && rest[i + 1]) dir = path.resolve(rest[++i]);
      else if (rest[i] === '--check') check = true;
      else {
        console.error(`ERR unknown option: ${rest[i]}`);
        process.exit(2);
      }
    }
    const res = runGen(dir, { check });
    if (!res.ok) {
      for (const e of res.errors) console.error(`ERR ${e}`);
      process.exit(1);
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
      if (rest[i] === '--dir' && rest[i + 1]) dir = path.resolve(rest[++i]);
      else if (rest[i] === '--mode' && rest[i + 1]) mode = rest[++i];
      else if (rest[i] === '--json') asJson = true;
      else {
        console.error(`ERR unknown option: ${rest[i]}`);
        process.exit(2);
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
    process.exit(res.ok ? 0 : 1);
  }

  console.error(`ERR unknown command: ${cmd}`);
  usage();
  process.exit(2);
}

main();
