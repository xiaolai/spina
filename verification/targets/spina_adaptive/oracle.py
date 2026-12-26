#!/usr/bin/env python3
"""Independent Python oracle for `spina_adaptive` (INV_ORACLE_BEFORE_FREEZE).
Modes:
  --binary <path>  Validate compiled Rattle binary BEFORE freezing vectors.json.
  --impl           Validate REAL Node ESM implementation in src/adaptive.mjs & src/check-adaptive.mjs.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]


def expected_validate_breakpoints(b0: int, b1: int, b2: int, b3: int, b4: int) -> int:
    if b0 != 0:
        return 1
    if not (b0 < b1 < b2 < b3 < b4):
        return 2
    if b4 > 4096:
        return 3
    return 0


def expected_classify_tier(w: int, b1: int, b2: int, b3: int, b4: int) -> int:
    for idx, bound in enumerate((b1, b2, b3, b4)):
        if w < bound:
            return idx
    return 4


def expected_validate_tier_spec(tier: int, panes: int, density: int, gutter: int, touch: int, nav: int, is_ah: int) -> int:
    if tier > 4:
        return 1
    if panes < 1 or panes > 3 or (tier == 0 and panes > 1):
        return 2
    if density > 2:
        return 3
    if gutter < 4 or gutter > 64:
        return 4
    if touch < 44 or (is_ah == 1 and touch < 48):
        return 5
    if nav > 4:
        return 6
    return 0


def expected_effective_panes(tier: int, posture: int, base: int) -> int:
    if tier == 0:
        return 1
    if posture == 1:
        return 2
    if posture == 2 and tier >= 1 and base < 2:
        return 2
    return max(1, min(3, base))


def expected_hinge_avoidance(posture: int) -> int:
    return 1 if posture in (1, 2) else 0


def expected_guard_decision(in_cs: int, is_test: int, is_gen: int, is_adapt: int, is_hard: int) -> int:
    if in_cs == 1:
        return 2
    if is_test == 1:
        return 3
    if is_gen == 1:
        return 4
    if is_hard == 1:
        return 1
    if is_adapt == 1:
        return 4
    return 0


SCENARIOS: list[tuple[str, int, list[int], int]] = [
    # Tag 1: breakpoints
    ("bp_default_ok", 1, [0, 375, 600, 840, 1200], expected_validate_breakpoints(0, 375, 600, 840, 1200)),
    ("bp_cover_nonzero", 1, [1, 375, 600, 840, 1200], expected_validate_breakpoints(1, 375, 600, 840, 1200)),
    ("bp_equal_overlap_b1", 1, [0, 0, 600, 840, 1200], expected_validate_breakpoints(0, 0, 600, 840, 1200)),
    ("bp_equal_overlap_b2", 1, [0, 375, 375, 840, 1200], expected_validate_breakpoints(0, 375, 375, 840, 1200)),
    ("bp_decreasing_b3", 1, [0, 375, 600, 500, 1200], expected_validate_breakpoints(0, 375, 600, 500, 1200)),
    ("bp_decreasing_b4", 1, [0, 375, 600, 840, 840], expected_validate_breakpoints(0, 375, 600, 840, 840)),
    ("bp_max_4096_ok", 1, [0, 375, 600, 840, 4096], expected_validate_breakpoints(0, 375, 600, 840, 4096)),
    ("bp_over_4096_err", 1, [0, 375, 600, 840, 4097], expected_validate_breakpoints(0, 375, 600, 840, 4097)),
    ("bp_custom_580_ok", 1, [0, 375, 580, 840, 1200], expected_validate_breakpoints(0, 375, 580, 840, 1200)),
    # Tag 2: classify tier (half-open exact boundaries)
    ("cls_0", 2, [0, 375, 600, 840, 1200], expected_classify_tier(0, 375, 600, 840, 1200)),
    ("cls_360_cover", 2, [360, 375, 600, 840, 1200], expected_classify_tier(360, 375, 600, 840, 1200)),
    ("cls_374_cover", 2, [374, 375, 600, 840, 1200], expected_classify_tier(374, 375, 600, 840, 1200)),
    ("cls_375_compact", 2, [375, 375, 600, 840, 1200], expected_classify_tier(375, 375, 600, 840, 1200)),
    ("cls_594_compact", 2, [594, 375, 600, 840, 1200], expected_classify_tier(594, 375, 600, 840, 1200)),
    ("cls_599_compact", 2, [599, 375, 600, 840, 1200], expected_classify_tier(599, 375, 600, 840, 1200)),
    ("cls_600_medium", 2, [600, 375, 600, 840, 1200], expected_classify_tier(600, 375, 600, 840, 1200)),
    ("cls_839_medium", 2, [839, 375, 600, 840, 1200], expected_classify_tier(839, 375, 600, 840, 1200)),
    ("cls_840_expanded", 2, [840, 375, 600, 840, 1200], expected_classify_tier(840, 375, 600, 840, 1200)),
    ("cls_1199_expanded", 2, [1199, 375, 600, 840, 1200], expected_classify_tier(1199, 375, 600, 840, 1200)),
    ("cls_1200_wide", 2, [1200, 375, 600, 840, 1200], expected_classify_tier(1200, 375, 600, 840, 1200)),
    ("cls_1440_wide", 2, [1440, 375, 600, 840, 1200], expected_classify_tier(1440, 375, 600, 840, 1200)),
    ("cls_custom_594_b2_580_medium", 2, [594, 375, 580, 840, 1200], expected_classify_tier(594, 375, 580, 840, 1200)),
    ("cls_custom_579_b2_580_compact", 2, [579, 375, 580, 840, 1200], expected_classify_tier(579, 375, 580, 840, 1200)),
    ("cls_custom_365_b1_360_compact", 2, [365, 360, 600, 840, 1200], expected_classify_tier(365, 360, 600, 840, 1200)),
    ("cls_custom_359_b1_360_cover", 2, [359, 360, 600, 840, 1200], expected_classify_tier(359, 360, 600, 840, 1200)),
    ("cls_custom_810_b3_800_expanded", 2, [810, 375, 600, 800, 1200], expected_classify_tier(810, 375, 600, 800, 1200)),
    ("cls_custom_799_b3_800_medium", 2, [799, 375, 600, 800, 1200], expected_classify_tier(799, 375, 600, 800, 1200)),
    ("cls_custom_1110_b4_1100_wide", 2, [1110, 375, 600, 840, 1100], expected_classify_tier(1110, 375, 600, 840, 1100)),
    ("cls_custom_1099_b4_1100_expanded", 2, [1099, 375, 600, 840, 1100], expected_classify_tier(1099, 375, 600, 840, 1100)),
    # Tag 3: tier spec
    ("spec_bad_tier", 3, [5, 1, 0, 16, 48, 0, 0], expected_validate_tier_spec(5, 1, 0, 16, 48, 0, 0)),
    ("spec_cover_1pane_ok", 3, [0, 1, 0, 12, 44, 0, 0], expected_validate_tier_spec(0, 1, 0, 12, 44, 0, 0)),
    ("spec_cover_2pane_err", 3, [0, 2, 0, 12, 48, 1, 1], expected_validate_tier_spec(0, 2, 0, 12, 48, 1, 1)),
    ("spec_panes_0_err", 3, [2, 0, 1, 16, 48, 1, 0], expected_validate_tier_spec(2, 0, 1, 16, 48, 1, 0)),
    ("spec_panes_4_err", 3, [4, 4, 2, 24, 48, 3, 0], expected_validate_tier_spec(4, 4, 2, 24, 48, 3, 0)),
    ("spec_bad_density", 3, [1, 1, 3, 16, 48, 0, 0], expected_validate_tier_spec(1, 1, 3, 16, 48, 0, 0)),
    ("spec_gutter_3_err", 3, [1, 1, 1, 3, 48, 0, 0], expected_validate_tier_spec(1, 1, 1, 3, 48, 0, 0)),
    ("spec_gutter_65_err", 3, [1, 1, 1, 65, 48, 0, 0], expected_validate_tier_spec(1, 1, 1, 65, 48, 0, 0)),
    ("spec_touch_43_err", 3, [1, 1, 1, 16, 43, 0, 0], expected_validate_tier_spec(1, 1, 1, 16, 43, 0, 0)),
    ("spec_touch_44_apple_ok", 3, [1, 1, 1, 16, 44, 0, 0], expected_validate_tier_spec(1, 1, 1, 16, 44, 0, 0)),
    ("spec_touch_47_android_err", 3, [1, 1, 1, 16, 47, 0, 1], expected_validate_tier_spec(1, 1, 1, 16, 47, 0, 1)),
    ("spec_touch_48_android_ok", 3, [1, 1, 1, 16, 48, 0, 1], expected_validate_tier_spec(1, 1, 1, 16, 48, 0, 1)),
    ("spec_bad_nav", 3, [3, 2, 2, 24, 48, 5, 1], expected_validate_tier_spec(3, 2, 2, 24, 48, 5, 1)),
    # Tag 4: effective panes
    ("panes_cover_flat", 4, [0, 0, 1], expected_effective_panes(0, 0, 1)),
    ("panes_cover_tabletop", 4, [0, 1, 2], expected_effective_panes(0, 1, 2)),
    ("panes_compact_tabletop", 4, [1, 1, 1], expected_effective_panes(1, 1, 1)),
    ("panes_wide_tabletop", 4, [4, 1, 3], expected_effective_panes(4, 1, 3)),
    ("panes_medium_book_1", 4, [2, 2, 1], expected_effective_panes(2, 2, 1)),
    ("panes_wide_book_3", 4, [4, 2, 3], expected_effective_panes(4, 2, 3)),
    ("panes_cover_book_1", 4, [0, 2, 1], expected_effective_panes(0, 2, 1)),
    ("panes_cover_book_2", 4, [0, 2, 2], expected_effective_panes(0, 2, 2)),
    ("panes_compact_book_1", 4, [1, 2, 1], expected_effective_panes(1, 2, 1)),
    ("panes_compact_book_2", 4, [1, 2, 2], expected_effective_panes(1, 2, 2)),
    ("panes_compact_book_3", 4, [1, 2, 3], expected_effective_panes(1, 2, 3)),
    ("panes_expanded_flat_2", 4, [3, 0, 2], expected_effective_panes(3, 0, 2)),
    # Tag 5: hinge avoidance
    ("hinge_flat", 5, [0], expected_hinge_avoidance(0)),
    ("hinge_tabletop", 5, [1], expected_hinge_avoidance(1)),
    ("hinge_book", 5, [2], expected_hinge_avoidance(2)),
    ("hinge_unknown", 5, [9], expected_hinge_avoidance(9)),
    # Tag 6: exhaustive 32-row guard decision precedence table
    *[
        (f"grd_{c}{t}{g}{a}{h}", 6, [c, t, g, a, h], expected_guard_decision(c, t, g, a, h))
        for c in (0, 1) for t in (0, 1) for g in (0, 1) for a in (0, 1) for h in (0, 1)
    ],
]

IMPL_JS = r"""
import { adaptiveValidateBreakpoints, adaptiveClassifyTier, adaptiveValidateTierSpec, adaptiveEffectivePanes, adaptiveHingeAvoidance } from './src/adaptive.mjs';
import { decideAdaptiveGuard } from './src/check-adaptive.mjs';
const cases = JSON.parse(process.argv[1]);
const out = cases.map(([tag, a]) => {
  switch (tag) {
    case 1: return adaptiveValidateBreakpoints(a[0], a[1], a[2], a[3], a[4]);
    case 2: return adaptiveClassifyTier(a[0], a[1], a[2], a[3], a[4]);
    case 3: return adaptiveValidateTierSpec(a[0], a[1], a[2], a[3], a[4], a[5], a[6]);
    case 4: return adaptiveEffectivePanes(a[0], a[1], a[2]);
    case 5: return adaptiveHingeAvoidance(a[0]) ? 1 : 0;
    case 6: return decideAdaptiveGuard(a[0], a[1], a[2], a[3], a[4]);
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
        "target": "spina_adaptive",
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
