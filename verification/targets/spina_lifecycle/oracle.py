#!/usr/bin/env python3
"""Independent Python oracle for `spina_lifecycle` (INV_ORACLE_BEFORE_FREEZE).
Modes:
  --binary <path>  Validate compiled Rattle binary BEFORE freezing vectors.json.
  --impl           Validate REAL Node ESM implementation in src/kernel/lifecycle.mjs.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]


def expected_upgrade_classify_drift(banner: int, contract: int, semantic: int, local_edit: int) -> int:
    if local_edit > 0:
        return 4
    if contract > 0:
        return 2
    if semantic > 0:
        return 3
    if banner > 0:
        return 1
    return 0


def expected_ratchet_tighten_cap(prev_cap: int, measured_loc: int) -> int:
    return measured_loc if measured_loc < prev_cap else prev_cap


def expected_gate_receipt_verdict(mode: int, fail_count: int, unprov_count: int, dirty: int) -> int:
    if fail_count > 0:
        return 1
    if mode == 1 and (unprov_count > 0 or dirty > 0):
        return 1
    if unprov_count > 0:
        return 2
    return 0


def expected_platform_remove_allowed(remaining: int, is_tcc_dep: int, has_local_edits: int) -> int:
    if remaining < 1:
        return 1
    if is_tcc_dep > 0:
        return 2
    if has_local_edits > 0:
        return 3
    return 0


SCENARIOS: list[tuple[str, int, list[int], int]] = [
    # Tag 1: exhaustive 16-row truth table + non-binary inputs
    *[
        (f"upg_{b}{c}{s}{l}", 1, [b, c, s, l], expected_upgrade_classify_drift(b, c, s, l))
        for b in (0, 1) for c in (0, 1) for s in (0, 1) for l in (0, 1)
    ],
    ("upg_nonbin_local", 1, [0, 0, 0, 2], expected_upgrade_classify_drift(0, 0, 0, 2)),
    ("upg_nonbin_contract", 1, [2, 3, 0, 0], expected_upgrade_classify_drift(2, 3, 0, 0)),
    # Tag 2: ratchet tighten
    ("rat_lower", 2, [600, 540], expected_ratchet_tighten_cap(600, 540)),
    ("rat_equal", 2, [600, 600], expected_ratchet_tighten_cap(600, 600)),
    ("rat_higher", 2, [600, 720], expected_ratchet_tighten_cap(600, 720)),
    ("rat_zero", 2, [500, 0], expected_ratchet_tighten_cap(500, 0)),
    ("rat_both_zero", 2, [0, 0], expected_ratchet_tighten_cap(0, 0)),
    ("rat_zero_prev", 2, [0, 10], expected_ratchet_tighten_cap(0, 10)),
    # Tag 3: gate receipt verdict
    *[
        (f"gate_m{m}_f{f}_u{u}_d{d}", 3, [m, f, u, d], expected_gate_receipt_verdict(m, f, u, d))
        for m in (0, 1) for f in (0, 1) for u in (0, 1) for d in (0, 1)
    ],
    ("gate_rel_dirty2", 3, [1, 0, 0, 2], expected_gate_receipt_verdict(1, 0, 0, 2)),
    ("gate_dev_multi_unprov", 3, [0, 0, 7, 1], expected_gate_receipt_verdict(0, 0, 7, 1)),
    ("gate_rel_multi_fail", 3, [1, 3, 0, 0], expected_gate_receipt_verdict(1, 3, 0, 0)),
    # Tag 4: platform remove safety
    *[
        (f"rm_r{r}_t{t}_e{e}", 4, [r, t, e], expected_platform_remove_allowed(r, t, e))
        for r in (0, 1, 2) for t in (0, 1) for e in (0, 1)
    ],
    ("rm_nonbin_tcc", 4, [2, 2, 0], expected_platform_remove_allowed(2, 2, 0)),
    ("rm_nonbin_edit", 4, [2, 0, 3], expected_platform_remove_allowed(2, 0, 3)),
]

IMPL_JS = r"""
import { classifyUpgradeDrift, tightenRatchetCap, computeGateReceiptVerdict, canRemovePlatform } from './src/kernel/lifecycle.mjs';
const cases = JSON.parse(process.argv[1]);
const out = cases.map(([tag, a]) => {
  switch (tag) {
    case 1: return classifyUpgradeDrift(a[0], a[1], a[2], a[3]);
    case 2: return tightenRatchetCap(a[0], a[1]);
    case 3: return computeGateReceiptVerdict(a[0], a[1], a[2], a[3]);
    case 4: return canRemovePlatform(a[0], a[1], a[2]);
    default: throw new Error(`Unknown tag ${tag}`);
  }
});
console.log(JSON.stringify(out));
"""


def run_binary(binary: Path) -> list[int]:
    payload = "\n".join(f"{tag} " + " ".join(str(x) for x in inp) for _, tag, inp, _ in SCENARIOS) + "\n"
    proc = subprocess.run([str(binary)], input=payload, capture_output=True, text=True, check=True, timeout=60)
    return [int(ln.strip()) for ln in proc.stdout.splitlines() if ln.strip()]


def run_impl() -> list[int]:
    payload = json.dumps([[tag, inp] for _, tag, inp, _ in SCENARIOS])
    proc = subprocess.run(["node", "--input-type=module", "-e", IMPL_JS, payload], cwd=REPO_ROOT, capture_output=True, text=True, check=True, timeout=60)
    return json.loads(proc.stdout)


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--binary", type=Path)
    mode.add_argument("--impl", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    got = run_binary(args.binary) if args.binary else run_impl()
    failures = []
    passed = 0
    for (name, tag, inp, exp), actual in zip(SCENARIOS, got):
        if actual == exp:
            passed += 1
        else:
            failures.append({"scenario": name, "tag": tag, "inputs": inp, "expected": exp, "got": actual})
    if len(got) != len(SCENARIOS):
        failures.append({"scenario": "count_mismatch", "expected": len(SCENARIOS), "got": len(got)})
    rep = {
        "target": "spina_lifecycle",
        "mode": "binary" if args.binary else "REAL_IMPL",
        "ok": len(failures) == 0 and passed == len(SCENARIOS),
        "scenarios_total": len(SCENARIOS),
        "scenarios_passed": passed,
        "failures": failures,
    }
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"oracle ({rep['mode']}): {rep['scenarios_passed']}/{rep['scenarios_total']} scenarios passed")
        for f in failures:
            print(f"  FAIL: {f}")
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
