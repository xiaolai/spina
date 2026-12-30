/**
 * Top-level entry so `node --test test/*.test.mjs` and `.legion/verification.yaml`
 * automatically execute the 9-case historical bug replay suite in `test/regression-corpus/`.
 */
import './regression-corpus/historical-bugs.test.mjs';
