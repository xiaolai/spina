#!/usr/bin/env node
/**
 * Spina Phase 0 CLI MVP — Day-1 Contract, Codegen & Guard Kit (Decision #398).
 * Declarative command-table parser. Zero runtime dependencies. Zero `--skip-*` flags.
 */

import path from 'node:path';
import { SPINA_VERSION } from '../src/constants.mjs';
import { initProject, addPlatforms } from '../src/scaffold.mjs';
import { runGen } from '../src/gen.mjs';
import { runCheck } from '../src/check.mjs';

const COMMANDS = {
  init: {
    flags: { '--audio-rt': 'audioRt', '--all': 'all', '--adaptive': 'adaptive' },
    values: {
      '--dir': 'dir', '--archetype': 'archetype', '--bridge': 'bridge',
      '--transport': 'transport', '--timeline-diff': 'timelineDiff',
      '--tokens': 'tokens', '--i18n': 'i18n', '--schema': 'schema', '--platforms': 'platforms',
    },
    positional: 'single',
  },
  'add-platform': { flags: {}, values: { '--dir': 'dir' }, positional: 'multi' },
  gen: { flags: { '--check': 'check' }, values: { '--dir': 'dir' }, positional: 'none' },
  check: { flags: { '--json': 'json' }, values: { '--dir': 'dir', '--mode': 'mode' }, positional: 'none' },
};

function usage() {
  console.log(`spina ${SPINA_VERSION} — Day-1 pure-native Contract, Codegen & Guard Kit

Usage:
  spina init <name> [--dir <path>] [--archetype inproc|daemon]
                    [--bridge cabi-bytes|uniffi] [--audio-rt] [--adaptive]
                    [--transport loopback-http|uds] [--timeline-diff none|vector-diff]
                    [--tokens dtcg|none] [--i18n json|none] [--schema json-lossless|protobuf]
                    [--all | --platforms <p1,p2,...>]
  spina add-platform <p...> [--dir <path>]
  spina gen [--check] [--dir <path>]
  spina check [--mode dev|release] [--json] [--dir <path>]
  spina --version | -v
  spina --help | -h`);
}

function parseCommandArgs(spec, argv) {
  const opts = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (Object.hasOwn(spec.flags, a)) {
      opts[spec.flags[a]] = true;
    } else if (Object.hasOwn(spec.values, a)) {
      const val = argv[++i];
      if (!val || val.startsWith('-')) return { ok: false, error: `${a} requires a value` };
      opts[spec.values[a]] = val;
    } else if (a.startsWith('-')) {
      return { ok: false, error: `unknown option: ${a}` };
    } else {
      if (spec.positional === 'none' || (spec.positional === 'single' && positionals.length > 0)) {
        return { ok: false, error: `unexpected positional arg: ${a}` };
      }
      positionals.push(a);
    }
  }
  return { ok: true, opts, positionals };
}

function main() {
  const argv = process.argv.slice(2);
  const skip = argv.find((a) => a.startsWith('--skip'));
  if (skip) {
    console.error(`ERR spina forbids skip flags (${skip}); use spina.ratchet.json for monotonic legacy baselines.`);
    process.exitCode = 2;
    return;
  }
  const cmd = argv[0];
  if (!cmd || cmd === '--help' || cmd === '-h') { usage(); return; }
  if (cmd === '--version' || cmd === '-v') { console.log(SPINA_VERSION); return; }
  if (!Object.hasOwn(COMMANDS, cmd)) {
    console.error(`ERR unknown command: ${cmd}`);
    usage();
    process.exitCode = 2;
    return;
  }
  const parsed = parseCommandArgs(COMMANDS[cmd], argv.slice(1));
  if (!parsed.ok) {
    console.error(`ERR ${parsed.error}`);
    process.exitCode = 2;
    return;
  }
  const { opts, positionals } = parsed;
  const dir = opts.dir ? path.resolve(opts.dir) : process.cwd();

  if (cmd === 'init') {
    const name = positionals[0];
    if (!name) { console.error('ERR spina init requires <name>'); process.exitCode = 2; return; }
    const targetDir = opts.dir ? path.resolve(opts.dir) : path.resolve(process.cwd(), name);
    const platforms = opts.platforms ? opts.platforms.split(',').map((s) => s.trim()).filter(Boolean) : [];
    const res = initProject(targetDir, { ...opts, name, platforms });
    if (!res.ok) { res.errors.forEach((e) => console.error(`ERR ${e}`)); process.exitCode = 1; return; }
    console.log(`OK init ${res.config.app_name} (${res.config.archetype}) -> ${targetDir} [${res.config.platforms.join(', ')}] (${res.generated_count} generated)`);
    return;
  }
  if (cmd === 'add-platform') {
    const res = addPlatforms(dir, positionals);
    if (!res.ok) { res.errors.forEach((e) => console.error(`ERR ${e}`)); process.exitCode = 1; return; }
    console.log(`OK platforms -> [${res.platforms.join(', ')}] (${res.generated_count} generated)`);
    return;
  }
  if (cmd === 'gen') {
    const res = runGen(dir, { check: Boolean(opts.check) });
    if (!res.ok) { res.errors.forEach((e) => console.error(`ERR ${e}`)); process.exitCode = 1; return; }
    console.log(opts.check
      ? `OK gen --check clean (contract_sha256:${res.lock.contract_sha256.slice(0, 12)})`
      : `OK gen (${res.written.length} updated, contract_sha256:${res.lock.contract_sha256.slice(0, 12)})`);
    return;
  }
  const mode = opts.mode ?? 'dev';
  const res = runCheck(dir, { mode });
  if (opts.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(`${res.ok ? 'PASS' : 'FAIL'} spina check --mode ${mode}${res.app_name ? ` (${res.app_name})` : ''}`);
    for (const [k, v] of Object.entries(res.invariants)) {
      const tag = v.verdict ?? (v.ok ? 'PASS' : 'FAIL');
      const note = tag === 'NOT_APPLICABLE' && v.skipped_reason ? ` (${v.skipped_reason})` : '';
      console.log(`  [${tag}] ${k}${note}`);
    }
    for (const w of res.cell_matrix?.warnings ?? []) console.log(`  WARN ${w}`);
    for (const e of res.errors) console.error(`  ERR ${e}`);
  }
  process.exitCode = res.ok ? 0 : 1;
}

main();
