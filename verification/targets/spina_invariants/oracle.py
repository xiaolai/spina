#!/usr/bin/env python3
"""Independent behavioral oracle for Spina Phase 0 formal invariants.

Evaluates concrete scenarios against EITHER:
  - `--binary <path>`: compiled Rattle binary (Stage 1 gate, INV_ORACLE_BEFORE_FREEZE)
  - `--impl`: real Node ESM implementation (`src/config.mjs`, `src/cell-matrix.mjs`, `src/check-ratchet.mjs`)
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
from typing import Callable

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]


def make_binary_eval(binary: Path) -> Callable[[int, list[int]], int]:
    proc = subprocess.Popen(
        [str(binary)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _eval(tag: int, inputs: list[int]) -> int:
        proc.stdin.write(f"{tag} " + " ".join(str(x) for x in inputs) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline().strip()
        if not line:
            raise RuntimeError(f"Empty output for tag={tag} inputs={inputs}")
        return int(line)

    _eval._close = lambda: (proc.stdin.close(), proc.wait(timeout=5))  # type: ignore[attr-defined]
    return _eval


def make_impl_eval() -> Callable[[int, list[int]], int]:
    bridge_js = r"""
import { validateConfigModel, expandDefaultBridge, expandDefaultMacosTcc } from './src/kernel/config.mjs';
import { resolveCellStatus, evaluateMatrixGate } from './src/invariants/cell-matrix.mjs';
import { checkOwnerValid, checkStoreBudget, checkGoDaemonFile, checkRatchetMonotonic, checkRatchetV2Metric, checkRatchetV2ClusterSum } from './src/invariants/check-ratchet.mjs';
import readline from 'node:readline';

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  const parts = line.trim().split(/\s+/).filter(Boolean).map(Number);
  if (parts.length === 0) continue;
  const [tag, ...a] = parts;
  let out = 0;
  if (tag === 1) {
    out = validateConfigModel({
      kind: 'archetype',
      archetype: a[0], hasBridge: a[1], hasAudioRt: a[2], audioRt: a[3],
      hasTransport: a[4], hasMacosTcc: a[5], macosTcc: a[6],
      hasMacosPlatform: a[7], macosTccLinkedNonMacos: a[8],
    });
  } else if (tag === 2) {
    out = validateConfigModel({
      kind: 'shape',
      unknownKeyCount: a[0], platformCount: a[1],
      i18nMode: a[2], tokensMode: a[3], schemaMode: a[4],
      bridgeMode: a[5], transportMode: a[6],
    });
  } else if (tag === 3) {
    out = expandDefaultBridge(a[0], a[1], a[2]);
  } else if (tag === 4) {
    out = expandDefaultMacosTcc(a[0], a[1], a[2], a[3]);
  } else if (tag === 5) {
    out = resolveCellStatus(a[0], a[1], a[2], a[3]);
  } else if (tag === 6) {
    out = evaluateMatrixGate(a[0], a[1], a[2], a[3]);
  } else if (tag === 7) {
    out = checkOwnerValid(a[0], a[1]) ? 1 : 0;
  } else if (tag === 8) {
    out = checkStoreBudget(a[0], a[1], a[2], a[3], a[4]);
  } else if (tag === 9) {
    out = checkGoDaemonFile(a[0], a[1], a[2]);
  } else if (tag === 10) {
    out = checkRatchetMonotonic(a[0], a[1]) ? 1 : 0;
  } else if (tag === 11) {
    out = checkRatchetV2Metric(a[0], a[1], a[2], a[3]);
  } else if (tag === 12) {
    out = checkRatchetV2ClusterSum(a[0], a[1], a[2], a[3]);
  } else {
    throw new Error(`unknown tag ${tag}`);
  }
  process.stdout.write(`${out}\n`);
}
"""
    proc = subprocess.Popen(
        ["node", "--input-type=module", "-e", bridge_js],
        cwd=REPO_ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _eval(tag: int, inputs: list[int]) -> int:
        proc.stdin.write(f"{tag} " + " ".join(str(x) for x in inputs) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline().strip()
        if not line:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Empty Node output for tag={tag} inputs={inputs}: {err}")
        return int(line)

    _eval._close = lambda: (proc.stdin.close(), proc.wait(timeout=5))  # type: ignore[attr-defined]
    return _eval


SCENARIOS: list[tuple[str, int, list[int], int]] = [
    # Tag 1: config_validate_archetype
    ("inproc valid minimal", 1, [0, 0, 0, 0, 0, 0, 0, 1, 0], 0),
    ("inproc audio_rt valid", 1, [0, 1, 1, 1, 0, 0, 0, 1, 0], 0),
    ("daemon valid with macos tcc", 1, [1, 0, 0, 0, 1, 1, 1, 1, 0], 0),
    ("daemon valid without macos", 1, [1, 0, 0, 0, 1, 0, 0, 0, 0], 0),
    ("bad archetype=2 rejected", 1, [2, 0, 0, 0, 0, 0, 0, 1, 0], 2),
    ("daemon rejects audio_rt=true", 1, [1, 0, 1, 1, 0, 0, 0, 1, 0], 4),
    ("daemon rejects explicit audio_rt=false key", 1, [1, 0, 1, 0, 0, 0, 0, 1, 0], 4),
    ("daemon rejects bridge key", 1, [1, 1, 0, 0, 0, 0, 0, 1, 0], 5),
    ("inproc rejects transport key", 1, [0, 0, 0, 0, 1, 0, 0, 1, 0], 6),
    ("inproc rejects macos_unified_tcc=true", 1, [0, 0, 0, 0, 0, 1, 1, 1, 0], 7),
    ("inproc rejects macos_unified_tcc=false key", 1, [0, 0, 0, 0, 0, 1, 0, 1, 0], 7),
    ("daemon macos_tcc=true without macos platform", 1, [1, 0, 0, 0, 0, 1, 1, 0, 0], 8),
    ("macos_tcc linked into non-macos rejected", 1, [1, 0, 0, 0, 0, 1, 1, 1, 1], 9),
    ("inproc macos_tcc linked into non-macos rejected", 1, [0, 0, 0, 0, 0, 0, 0, 1, 1], 9),
    # Tag 2: config_validate_shape
    ("shape valid defaults", 2, [0, 4, 0, 0, 0, 0, 0], 0),
    ("shape valid alt enums", 2, [0, 7, 1, 1, 1, 1, 1], 0),
    ("shape rejects unknown key", 2, [1, 4, 0, 0, 0, 0, 0], 1),
    ("shape rejects empty platforms", 2, [0, 0, 0, 0, 0, 0, 0], 3),
    ("shape rejects fluent i18n=2", 2, [0, 4, 2, 0, 0, 0, 0], 10),
    ("shape rejects bad tokens=2", 2, [0, 4, 0, 2, 0, 0, 0], 10),
    ("shape rejects bad schema=2", 2, [0, 4, 0, 0, 2, 0, 0], 10),
    ("shape rejects bad bridge=2", 2, [0, 4, 0, 0, 0, 2, 0], 10),
    ("shape rejects bad transport=2", 2, [0, 4, 0, 0, 0, 0, 2], 10),
    # Tag 3 & 4: default expansion
    ("expand inproc default bridge -> cabi-bytes(0)", 3, [0, 0, 0], 0),
    ("expand inproc explicit uniffi(1) -> 1", 3, [0, 1, 1], 1),
    ("expand daemon bridge -> none(2)", 3, [1, 0, 0], 2),
    ("expand daemon+macos default tcc -> 1", 4, [1, 1, 0, 0], 1),
    ("expand daemon+macos explicit false -> 0", 4, [1, 1, 1, 0], 0),
    ("expand daemon without macos tcc -> 0", 4, [1, 0, 0, 0], 0),
    ("expand inproc tcc -> 0", 4, [0, 1, 0, 0], 0),
    # Tag 5 & 6: INV_NO_SILENT_SKIP
    ("cell not applicable with reason", 5, [0, 1, 0, 0], 2),
    ("cell not applicable without reason fails", 5, [0, 0, 1, 1], 1),
    ("cell missing toolchain is unprovisioned never pass", 5, [1, 0, 0, 1], 3),
    ("cell passed with toolchain", 5, [1, 0, 1, 1], 0),
    ("cell failed with toolchain", 5, [1, 0, 1, 0], 1),
    ("gate dev clean", 6, [0, 0, 0, 0], 0),
    ("gate dev unprovisioned warns not pass", 6, [0, 0, 2, 0], 2),
    ("gate release unprovisioned fails closed", 6, [1, 0, 1, 0], 1),
    ("gate dev fail fails", 6, [0, 1, 0, 0], 1),
    ("gate release missing reason fails", 6, [1, 0, 0, 1], 1),
    ("gate release clean passes", 6, [1, 0, 0, 0], 0),
    # Tag 7..10: INV_ONE_OWNER_RATCHET
    ("owner zero invalid", 7, [0, 1], 0),
    ("owner duplicate invalid", 7, [2, 1], 0),
    ("owner missing default invalid", 7, [1, 0], 0),
    ("owner single with default valid", 7, [1, 1], 1),
    ("store new at ceiling 500/1200 ok", 8, [500, 1200, 0, 0, 0], 0),
    ("store new file 501 fails file ceiling", 8, [501, 1200, 0, 0, 0], 1),
    ("store new agg 1201 fails agg ceiling", 8, [400, 1201, 0, 0, 0], 2),
    ("store ratchet within baseline ok", 8, [900, 3200, 1, 900, 3200], 0),
    ("store ratchet file regression fails", 8, [901, 3200, 1, 900, 3200], 3),
    ("store ratchet agg regression fails", 8, [800, 3201, 1, 900, 3200], 3),
    ("go daemon 1000 ok", 9, [1000, 0, 0], 0),
    ("go daemon 1001 fails", 9, [1001, 0, 0], 1),
    ("go daemon ratchet regression fails", 9, [1051, 1, 1050], 3),
    ("ratchet shrink ok", 10, [100, 95], 1),
    ("ratchet equal ok", 10, [100, 100], 1),
    ("ratchet grow rejected", 10, [100, 101], 0),
    # Tag 11 & 12: INV_ONE_OWNER_RATCHET (v2) semantic budget & extension anti-evasion
    ("v2 metric within default ok", 11, [15, 15, 0, 0], 0),
    ("v2 metric over default fails ceiling", 11, [16, 15, 0, 0], 1),
    ("v2 metric within ratchet ok", 11, [22, 15, 1, 22], 0),
    ("v2 metric over ratchet regresses", 11, [23, 15, 1, 22], 3),
    ("v2 cluster sum base+ext within cap ok", 12, [15, 10, 25, 0], 0),
    ("v2 cluster sum base+ext over default fails", 12, [20, 6, 25, 0], 1),
    ("v2 cluster sum base+ext over ratchet regresses", 12, [20, 10, 29, 1], 3),
    ("v2 cluster sum base alone over cap fails", 12, [26, 0, 25, 0], 1),
    ("v2 cluster sum base alone over ratchet regresses", 12, [31, 0, 30, 1], 3),
    ("v2 cluster sum exact cap boundary ok", 12, [20, 10, 30, 1], 0),
]


def main() -> int:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--binary", type=Path)
    group.add_argument("--impl", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    ev = make_binary_eval(args.binary) if args.binary else make_impl_eval()
    passed = 0
    failures = []
    exit_code = 0
    try:
        for name, tag, inp, expected in SCENARIOS:
            got = ev(tag, inp)
            if got == expected:
                passed += 1
            else:
                failures.append({"scenario": name, "tag": tag, "inputs": inp, "expected": expected, "got": got})
    finally:
        res = ev._close()  # type: ignore[attr-defined]
        exit_code = res[1] if isinstance(res, tuple) and len(res) > 1 else 0
    if exit_code != 0:
        failures.append({"scenario": "evaluator_exit_code", "tag": -1, "inputs": [], "expected": 0, "got": exit_code})

    report = {
        "target": "spina_invariants",
        "mode": "binary" if args.binary else "REAL_IMPL",
        "scenarios_total": len(SCENARIOS),
        "scenarios_passed": passed,
        "ok": len(failures) == 0,
        "failures": failures,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"oracle ({report['mode']}): {passed}/{len(SCENARIOS)} scenarios passed")
        for f in failures:
            print(f"  FAIL {f['scenario']}: expected {f['expected']}, got {f['got']}")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
