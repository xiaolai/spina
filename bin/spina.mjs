#!/usr/bin/env node
/**
 * Spina CLI executable entrypoint (public surface).
 * Implementation lives in `src/cli/main.mjs` (`runCommand(argv, io)`).
 */

import { runCommand } from '../src/cli/main.mjs';

const res = runCommand(process.argv.slice(2), {
  cwd: process.cwd(),
  writeStdout: (s) => process.stdout.write(s),
  writeStderr: (s) => process.stderr.write(s),
});
process.exitCode = res.status;
