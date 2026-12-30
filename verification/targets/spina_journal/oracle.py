#!/usr/bin/env python3
"""Independent Python oracle for `spina_journal` (INV_ORACLE_BEFORE_FREEZE).
Modes:
  --binary <path>  Validate compiled Rattle binary BEFORE freezing vectors.json.
  --impl           Validate REAL Node ESM implementation in src/proofs/journal.mjs.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]


def expected_journal_append_only_verdict(
    modified_count: int,
    deleted_count: int,
    schema_valid: int,
    dup_idempotency: int,
) -> int:
    if modified_count > 0:
        return 1
    if deleted_count > 0:
        return 2
    if schema_valid != 1:
        return 3
    if dup_idempotency > 0:
        return 4
    return 0


def expected_obligation_closed_by_closure(
    event_is_ui_change: int,
    platform_matches: int,
    cap_matches: int,
    closure_cites_event: int,
    evidence_valid: int,
) -> int:
    if (
        event_is_ui_change == 1
        and platform_matches == 1
        and cap_matches == 1
        and closure_cites_event == 1
        and evidence_valid == 1
    ):
        return 1
    return 0


def expected_fake_waiver_verdict(
    has_trailer: int,
    boundary_valid: int,
    is_add_remove: int,
    is_contract_edit: int,
    chrome_flow_copy: int,
    tui_non_pixel: int,
    expiry_or_approver_ok: int,
    within_budget: int,
) -> int:
    if has_trailer > 0:
        return 1
    if boundary_valid != 1:
        return 2
    if is_add_remove > 0:
        return 3
    if is_contract_edit > 0:
        return 4
    if chrome_flow_copy > 0:
        return 5
    if tui_non_pixel > 0:
        return 6
    if expiry_or_approver_ok != 1:
        return 7
    if within_budget != 1:
        return 8
    return 0


def expected_change_accounted_verdict(
    is_noise_or_exempt: int,
    all_platforms_updated: int,
    has_ui_change: int,
    has_valid_variance: int,
    has_verified_refactor: int,
) -> int:
    if (
        is_noise_or_exempt == 1
        or all_platforms_updated == 1
        or has_ui_change == 1
        or has_valid_variance == 1
        or has_verified_refactor == 1
    ):
        return 0
    return 1


def expected_proof_shard_verdict(
    byte_size: int,
    max_bytes: int,
    has_banned_key: int,
    schema_valid: int,
    status_valid: int,
) -> int:
    if max_bytes == 0 or byte_size > max_bytes:
        return 1
    if has_banned_key > 0:
        return 2
    if schema_valid != 1:
        return 3
    if status_valid != 1:
        return 4
    return 0


def expected_hermetic_gate_verdict(
    is_tracked: int,
    is_gitignored: int,
    exists_on_disk: int,
    is_ephemeral_cache_exempt: int,
    is_symlink_escape: int,
) -> int:
    if is_symlink_escape > 0:
        return 1
    if is_ephemeral_cache_exempt == 1:
        return 0
    if is_gitignored > 0:
        return 2
    if is_tracked != 1:
        return 3
    if exists_on_disk != 1:
        return 4
    return 0


def build_scenarios() -> list[tuple[str, int, list[int], int]]:
    out: list[tuple[str, int, list[int], int]] = []
    # Tag 1: exhaustive binary + non-binary counts
    for m in (0, 1, 2):
        for d in (0, 1, 2):
            for s in (0, 1, 2):
                for dup in (0, 1, 2):
                    if m == 2 and (d or s or dup):
                        continue
                    if d == 2 and (m or s or dup):
                        continue
                    out.append((f"jao_{m}{d}{s}{dup}", 1, [m, d, s, dup], expected_journal_append_only_verdict(m, d, s, dup)))
    # Tag 2: exhaustive 32 binary rows + non-binary guards
    for a in (0, 1):
        for b in (0, 1):
            for c in (0, 1):
                for d in (0, 1):
                    for e in (0, 1):
                        out.append((f"dag_{a}{b}{c}{d}{e}", 2, [a, b, c, d, e], expected_obligation_closed_by_closure(a, b, c, d, e)))
    for extra in ([2, 1, 1, 1, 1], [1, 2, 1, 1, 1], [1, 1, 2, 1, 1], [1, 1, 1, 2, 1], [1, 1, 1, 1, 2]):
        out.append((f"dag_nb_{''.join(map(str, extra))}", 2, extra, expected_obligation_closed_by_closure(*extra)))
    # Tag 3: exhaustive 256-row binary rejection matrix + non-binary guards
    for t in (0, 1):
        for b in (0, 1):
            for ar in (0, 1):
                for ce in (0, 1):
                    for ch in (0, 1):
                        for tui in (0, 1):
                            for ex in (0, 1):
                                for bg in (0, 1):
                                    out.append((f"fw_{t}{b}{ar}{ce}{ch}{tui}{ex}{bg}", 3, [t, b, ar, ce, ch, tui, ex, bg], expected_fake_waiver_verdict(t, b, ar, ce, ch, tui, ex, bg)))
    for extra in (
        [2, 1, 0, 0, 0, 0, 1, 1],
        [0, 2, 0, 0, 0, 0, 1, 1],
        [0, 1, 2, 0, 0, 0, 1, 1],
        [0, 1, 0, 2, 0, 0, 1, 1],
        [0, 1, 0, 0, 2, 0, 1, 1],
        [0, 1, 0, 0, 0, 2, 1, 1],
        [0, 1, 0, 0, 0, 0, 2, 1],
        [0, 1, 0, 0, 0, 0, 1, 2],
    ):
        out.append((f"fw_nb_{''.join(map(str, extra))}", 3, extra, expected_fake_waiver_verdict(*extra)))
    # Tag 4: exhaustive 32-row binary matrix + non-binary guards
    for n in (0, 1):
        for ap in (0, 1):
            for uc in (0, 1):
                for vv in (0, 1):
                    for vr in (0, 1):
                        out.append((f"acc_{n}{ap}{uc}{vv}{vr}", 4, [n, ap, uc, vv, vr], expected_change_accounted_verdict(n, ap, uc, vv, vr)))
    for extra in ([2, 0, 0, 0, 0], [0, 2, 0, 0, 0], [0, 0, 2, 0, 0], [0, 0, 0, 2, 0], [0, 0, 0, 0, 2]):
        out.append((f"acc_nb_{''.join(map(str, extra))}", 4, extra, expected_change_accounted_verdict(*extra)))
    # Tag 5: proof shard boundary + non-binary matrix (strict <4 KB: 4095 PASS, 4096 FAIL; file ceiling 32768 inclusive)
    for bs in (0, 512, 4095, 4096):
        for mb in (0, 4095):
            for bk in (0, 1):
                for sv in (0, 1, 2):
                    for st in (0, 1, 2):
                        if mb == 0 and (bk or sv != 1 or st != 1):
                            continue
                        if bs == 4096 and mb == 4095 and (bk or sv != 1 or st != 1):
                            continue
                        if bs in (0, 512) and mb == 4095 and bk == 1 and (sv != 1 or st != 1):
                            continue
                        out.append((f"ps_{bs}_{mb}_{bk}_{sv}_{st}", 5, [bs, mb, bk, sv, st], expected_proof_shard_verdict(bs, mb, bk, sv, st)))
    out.append(("ps_bk2", 5, [100, 4095, 2, 1, 1], expected_proof_shard_verdict(100, 4095, 2, 1, 1)))
    out.append(("ps_32k_ok", 5, [32768, 32768, 0, 1, 1], expected_proof_shard_verdict(32768, 32768, 0, 1, 1)))
    out.append(("ps_32k_over", 5, [32769, 32768, 0, 1, 1], expected_proof_shard_verdict(32769, 32768, 0, 1, 1)))
    # Tag 6: exhaustive 32-row binary matrix + non-binary guards for INV_HERMETIC_GATE
    for tr in (0, 1):
        for ig in (0, 1):
            for ex in (0, 1):
                for ec in (0, 1):
                    for se in (0, 1):
                        out.append((f"hg_{tr}{ig}{ex}{ec}{se}", 6, [tr, ig, ex, ec, se], expected_hermetic_gate_verdict(tr, ig, ex, ec, se)))
    for extra in (
        [2, 0, 1, 0, 0],
        [1, 2, 1, 0, 0],
        [1, 0, 2, 0, 0],
        [0, 1, 0, 2, 0],
        [1, 0, 1, 0, 2],
        [0, 0, 0, 2, 0],
    ):
        out.append((f"hg_nb_{''.join(map(str, extra))}", 6, extra, expected_hermetic_gate_verdict(*extra)))
    return out


SCENARIOS = build_scenarios()

IMPL_JS = r"""
import {
  journalAppendOnlyVerdict,
  obligationClosedByClosure,
  fakeWaiverVerdict,
  changeAccountedVerdict,
} from './src/proofs/journal.mjs';
import {
  proofShardVerdict,
  hermeticGateVerdict,
} from './src/proofs/proof-shards.mjs';

const cases = JSON.parse(process.argv[1]);
const out = cases.map(([tag, a]) => {
  switch (tag) {
    case 1: return journalAppendOnlyVerdict(a[0], a[1], a[2], a[3]);
    case 2: return obligationClosedByClosure(a[0], a[1], a[2], a[3], a[4]);
    case 3: return fakeWaiverVerdict(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
    case 4: return changeAccountedVerdict(a[0], a[1], a[2], a[3], a[4]);
    case 5: return proofShardVerdict(a[0], a[1], a[2], a[3], a[4]);
    case 6: return hermeticGateVerdict(a[0], a[1], a[2], a[3], a[4]);
    default: throw new Error(`Unknown tag ${tag}`);
  }
});
console.log(JSON.stringify(out));
"""


def find_node() -> str:
    hit = shutil.which("node")
    if hit:
        return hit
    for cand in (
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
        os.path.expanduser("~/.local/bin/node"),
        os.path.expanduser("~/.local/share/mise/shims/node"),
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise FileNotFoundError("node executable not found on PATH or standard install locations")


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--binary", type=Path)
    mode.add_argument("--impl", action="store_true")
    args = parser.parse_args()

    if args.binary:
        payload = "\n".join(f"{tag} " + " ".join(str(x) for x in inputs) for _, tag, inputs, _ in SCENARIOS) + "\n"
        proc = subprocess.run([str(args.binary)], input=payload, capture_output=True, text=True, check=True, timeout=60)
        got_list = [int(ln.strip()) for ln in proc.stdout.splitlines() if ln.strip()]
    else:
        cases = [[tag, inputs] for _, tag, inputs, _ in SCENARIOS]
        proc = subprocess.run(
            [find_node(), "--input-type=module", "-e", IMPL_JS, json.dumps(cases)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
        got_list = json.loads(proc.stdout)

    if len(got_list) != len(SCENARIOS):
        raise RuntimeError(f"Output count mismatch: {len(got_list)} vs {len(SCENARIOS)}")
    failures = []
    for (name, tag, inputs, exp), got in zip(SCENARIOS, got_list):
        if type(got) is not int or got != exp:
            failures.append({"name": name, "tag": tag, "inputs": inputs, "expected": exp, "got": got})
    if failures:
        print(json.dumps({"ok": False, "total": len(SCENARIOS), "failures": failures[:20]}, indent=2))
        return 1
    print(json.dumps({"ok": True, "mode": "binary" if args.binary else "impl", "total": len(SCENARIOS), "passed": len(SCENARIOS)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
