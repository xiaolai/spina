#!/usr/bin/env python3
"""Prove verification/targets/spina_adaptive Rattle/AnTT contracts on Linux x86-64,
execute all 10 AnTT negative controls, run independent oracle.py --binary BEFORE
freezing vectors (INV_ORACLE_BEFORE_FREEZE), and emit vectors.json,
vectors.json.sha256, target.json, proof_receipt.json, and atlas/loop_map.md.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
from typing import Any

PINNED_RATTLE = "3237c1496bb7566637d2bacf51c67d8c984d4e56"
CRATE = "spina_adaptive"
TARGET_ID = "spina_adaptive"
ESCAPE_RE = re.compile(
    r"(^|[^A-Za-z0-9_])(admit|admitted|sorry|axiom|postulate|unproved|unchecked|assume|partial|unsafe|extern|proved)([^A-Za-z0-9_]|$)",
    re.IGNORECASE,
)

HERE = Path(__file__).resolve().parent

NEGATIVE_CONTROLS = [
    {
        "id": "nc01_bp_overlap_allowed",
        "invariant": "SPINA_ADAPTIVE_HALF_OPEN",
        "fn": "adaptive_validate_breakpoints",
        "old": "(b1 <= b0) | (b2 <= b1) | (b3 <= b2) | (b4 <= b3)",
        "new": "(b1 <= b0) | (b2 < b1) | (b3 <= b2) | (b4 <= b3)",
        "title": "Equal breakpoints allowed to overlap",
    },
    {
        "id": "nc02_bp_cover_nonzero",
        "invariant": "SPINA_ADAPTIVE_HALF_OPEN",
        "fn": "adaptive_validate_breakpoints",
        "old": "if b0 != 0 {\n        1",
        "new": "if 1 < b0 {\n        1",
        "title": "Cover tier allowed to start above 0",
    },
    {
        "id": "nc03_tier_gap_wide",
        "invariant": "SPINA_ADAPTIVE_HALF_OPEN",
        "fn": "adaptive_classify_tier",
        "old": "} else if width < b4 {\n        3",
        "new": "} else if width <= b4 {\n        3",
        "title": "Wide tier boundary shifted off-by-one",
    },
    {
        "id": "nc04_cover_allows_multipane",
        "invariant": "SPINA_ADAPTIVE_SPEC",
        "fn": "adaptive_validate_tier_spec",
        "old": "((tier == 0) & (1 < pane_count))",
        "new": "((tier == 0) & (2 < pane_count))",
        "title": "Cover tier silently allows 2 panes",
    },
    {
        "id": "nc05_touch_target_below_44",
        "invariant": "SPINA_ADAPTIVE_SPEC",
        "fn": "adaptive_validate_tier_spec",
        "old": "else if (min_touch_target < 44)",
        "new": "else if (min_touch_target < 40)",
        "title": "Global touch target floor lowered below 44pt",
    },
    {
        "id": "nc06_android_touch_target_below_48",
        "invariant": "SPINA_ADAPTIVE_SPEC",
        "fn": "adaptive_validate_tier_spec",
        "old": "| ((is_android_or_harmony == 1) & (min_touch_target < 48))",
        "new": "| ((is_android_or_harmony == 1) & (min_touch_target < 44))",
        "title": "Android/HarmonyOS touch target floor lowered below 48",
    },
    {
        "id": "nc07_tabletop_no_hinge_avoidance",
        "invariant": "SPINA_ADAPTIVE_POSTURE",
        "fn": "adaptive_hinge_avoidance",
        "old": "{\n    (posture == 1) | (posture == 2)\n}",
        "new": "{\n    posture == 2\n}",
        "title": "Tabletop posture omits hinge avoidance",
    },
    {
        "id": "nc08_guard_adaptive_api_masks_hardcode",
        "invariant": "INV_ADAPTIVE_NO_DEVICE_HARDCODE",
        "fn": "adaptive_guard_decision",
        "old": "} else if is_hardcode == 1 {\n        1\n    } else if is_adaptive_api == 1 {\n        4",
        "new": "} else if is_adaptive_api == 1 {\n        4\n    } else if is_hardcode == 1 {\n        1",
        "title": "Same-line adaptive API masks device hardcode",
    },
    {
        "id": "nc09_book_allows_three_panes",
        "invariant": "SPINA_ADAPTIVE_POSTURE",
        "fn": "adaptive_effective_panes",
        "old": "else if (posture == 1) | (posture == 2) {\n        2",
        "new": "else if (posture == 1) | ((posture == 2) & (base_panes < 2)) {\n        2",
        "title": "Book posture on >=compact allows 3 panes instead of exact 2-pane BookDual",
    },
    {
        "id": "nc10_book_compact_allows_single_pane",
        "invariant": "SPINA_ADAPTIVE_POSTURE",
        "fn": "adaptive_effective_panes",
        "old": "else if (posture == 1) | (posture == 2) {\n        2",
        "new": "else if (posture == 1) | ((posture == 2) & (2 <= tier)) {\n        2",
        "title": "Book posture on compact tier (>=375) drops to 1 pane instead of exact 2-pane BookDual",
    },
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_no_escapes(rattle_dir: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for rel in ("BUILD.bazel", "src/main.rt", "proofs/Lib.antt"):
        p = rattle_dir / rel
        m = ESCAPE_RE.search(p.read_text(encoding="utf-8"))
        if m:
            raise RuntimeError(f"Forbidden proof escape '{m.group(2)}' in {p}")
        hashes[rel] = sha256_file(p)
    return hashes


def count_rattle_proofs(main_rt: Path) -> tuple[int, int]:
    lines = main_rt.read_text(encoding="utf-8").splitlines()
    return sum(1 for ln in lines if ln == "#[total]"), sum(1 for ln in lines if ln.startswith("    ensures "))


def bazel_prove(rattle_root: Path, src_dir: Path, crate: str, *, output_base: Path | None = None) -> tuple[bool, str, Path | None]:
    pkg = Path(tempfile.mkdtemp(dir=rattle_root, prefix=f"legion_{crate}_"))
    try:
        (pkg / "src").mkdir()
        (pkg / "proofs").mkdir()
        shutil.copy2(src_dir / "BUILD.bazel", pkg / "BUILD.bazel")
        shutil.copy2(src_dir / "src/main.rt", pkg / "src/main.rt")
        shutil.copy2(src_dir / "proofs/Lib.antt", pkg / "proofs/Lib.antt")
        cmd = ["bazel"]
        if output_base is not None:
            cmd.append(f"--output_base={output_base}")
        cmd.extend(["build", "--jobs=4", f"//{pkg.name}:{crate}"])
        proc = subprocess.run(cmd, cwd=rattle_root, capture_output=True, text=True, timeout=300)
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if proc.returncode != 0:
            return False, out, None
        built = rattle_root / "bazel-bin" / pkg.name / crate
        if not built.is_file() and output_base is not None:
            bdir = subprocess.check_output(["bazel", f"--output_base={output_base}", "info", "bazel-bin"], cwd=rattle_root, text=True).strip()
            built = Path(bdir) / pkg.name / crate
        if not built.is_file():
            return False, f"missing binary {built}\n{out}", None
        dst = Path(tempfile.mkdtemp(prefix=f"bin_{crate}_")) / crate
        shutil.copy2(built, dst)
        dst.chmod(0o755)
        return True, out, dst
    finally:
        shutil.rmtree(pkg, ignore_errors=True)


def run_negative_controls(rattle_root: Path, src_dir: Path, crate: str, output_base: Path | None = None) -> list[dict[str, Any]]:
    orig_rt = (src_dir / "src/main.rt").read_text(encoding="utf-8")
    results: list[dict[str, Any]] = []
    for nc in NEGATIVE_CONTROLS:
        if orig_rt.count(nc["old"]) != 1:
            raise RuntimeError(f"Negative control {nc['id']}: expected 1 match for snippet")
        mut_rt = orig_rt.replace(nc["old"], nc["new"], 1)
        with tempfile.TemporaryDirectory(prefix=f"neg_{nc['id']}_") as td:
            mdir = Path(td)
            (mdir / "src").mkdir()
            (mdir / "proofs").mkdir()
            shutil.copy2(src_dir / "BUILD.bazel", mdir / "BUILD.bazel")
            shutil.copy2(src_dir / "proofs/Lib.antt", mdir / "proofs/Lib.antt")
            (mdir / "src/main.rt").write_text(mut_rt, encoding="utf-8")
            ok, out, bin_p = bazel_prove(rattle_root, mdir, crate, output_base=output_base)
            if bin_p:
                shutil.rmtree(bin_p.parent, ignore_errors=True)
            if ok:
                raise RuntimeError(f"NEGATIVE CONTROL FAILED: {nc['id']} compiled cleanly!")
            diag = ""
            fn_marker = f"`{nc['fn']}`"
            for ln in out.splitlines():
                if fn_marker in ln and "has goals that its tactic doesn't prove" in ln:
                    diag = ln.strip()
                    break
            if not diag:
                raise RuntimeError(f"NEGATIVE CONTROL {nc['id']} failed unexpectedly:\n{out[-800:]}")
            results.append({**nc, "caught_by_antt": True, "diagnostic": diag})
            print(f"[ANTT CAUGHT] {nc['id']} -> {diag}", flush=True)
    return results


def build_vectors(binary: Path) -> list[dict[str, Any]]:
    vectors: list[dict[str, Any]] = []
    seen: set[tuple[int, tuple[int, ...]]] = set()

    def add(tag: int, action: str, inputs: list[int]) -> None:
        key = (tag, tuple(inputs))
        if key not in seen:
            seen.add(key)
            vectors.append({"id": f"sa-{len(vectors)+1:04d}", "tag": tag, "action": action, "inputs": inputs})

    for b in (
        [0, 375, 600, 840, 1200], [1, 375, 600, 840, 1200], [0, 0, 600, 840, 1200],
        [0, 375, 375, 840, 1200], [0, 375, 600, 600, 1200], [0, 375, 600, 840, 840],
        [0, 375, 600, 840, 4096], [0, 375, 600, 840, 4097], [0, 375, 580, 840, 1200],
    ):
        add(1, "adaptive_validate_breakpoints", b)
    for w in (0, 1, 359, 360, 374, 375, 393, 594, 599, 600, 839, 840, 1100, 1199, 1200, 1440, 4096):
        add(2, "adaptive_classify_tier", [w, 375, 600, 840, 1200])
    for w in (0, 374, 375, 579, 580, 839, 840, 1199, 1200):
        add(2, "adaptive_classify_tier", [w, 375, 580, 840, 1200])
    for spec in (
        [0, 1, 0, 12, 44, 0, 0], [0, 1, 0, 12, 48, 0, 1], [0, 2, 0, 12, 48, 1, 1],
        [5, 1, 0, 16, 48, 0, 0], [1, 0, 1, 16, 48, 0, 0], [1, 4, 1, 16, 48, 0, 0],
        [1, 1, 3, 16, 48, 0, 0], [1, 1, 1, 3, 48, 0, 0], [1, 1, 1, 65, 48, 0, 0],
        [1, 1, 1, 16, 43, 0, 0], [1, 1, 1, 16, 47, 0, 1], [1, 1, 1, 16, 48, 0, 1],
        [2, 2, 1, 20, 48, 1, 1], [3, 2, 2, 24, 48, 2, 1], [4, 3, 2, 24, 48, 3, 1],
        [4, 3, 2, 24, 48, 5, 1], [1, 1, 1, 4, 44, 4, 0], [1, 1, 1, 64, 44, 0, 0],
    ):
        add(3, "adaptive_validate_tier_spec", spec)
    for tier in (0, 1, 2, 3, 4):
        for posture in (0, 1, 2):
            for base in (1, 2, 3):
                add(4, "adaptive_effective_panes", [tier, posture, base])
    for posture in (0, 1, 2, 3, 9):
        add(5, "adaptive_hinge_avoidance", [posture])
    for c in (0, 1):
        for t in (0, 1):
            for g in (0, 1):
                for a in (0, 1):
                    for h in (0, 1):
                        add(6, "adaptive_guard_decision", [c, t, g, a, h])

    payload = "\n".join(f"{v['tag']} " + " ".join(str(x) for x in v["inputs"]) for v in vectors) + "\n"
    proc = subprocess.run([str(binary)], input=payload, capture_output=True, text=True, check=True, timeout=60)
    outs = [int(ln.strip()) for ln in proc.stdout.splitlines() if ln.strip()]
    if len(outs) != len(vectors):
        raise RuntimeError(f"Output count mismatch: {len(outs)} vs {len(vectors)}")
    for v, out in zip(vectors, outs):
        v["expected"] = out
    return vectors


def verify_per_function_contracts(main_rt: Path) -> tuple[int, int]:
    text = main_rt.read_text(encoding="utf-8")
    expected_min = {
        "adaptive_validate_breakpoints": 8,
        "adaptive_classify_tier": 6,
        "adaptive_validate_tier_spec": 25,
        "adaptive_effective_panes": 7,
        "adaptive_hinge_avoidance": 4,
        "adaptive_guard_decision": 6,
    }
    seen_funcs = 0
    seen_clauses = 0
    for fn, min_c in expected_min.items():
        m = re.search(rf"#\[total\]\s+pub fn {fn}\s*\([^)]*\)[\s\S]*?\n\{{", text)
        if not m:
            raise RuntimeError(f"Missing #[total] function {fn} in main.rt")
        header = m.group(0)
        clauses = re.findall(r"^\s*ensures\s+\{.*\}", header, re.MULTILINE)
        distinct = {re.sub(r"\s+", " ", c).strip() for c in clauses}
        if len(distinct) < min_c:
            raise RuntimeError(f"Proof coverage regression in {fn}: {len(distinct)} distinct ensures < {min_c}")
        seen_funcs += 1
        seen_clauses += len(clauses)
    return seen_funcs, seen_clauses


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rattle-root", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--output-base", type=Path, default=None)
    args = parser.parse_args()

    src_dir = HERE / "rattle" / CRATE
    hashes = check_no_escapes(src_dir)
    total_funcs, total_clauses = verify_per_function_contracts(src_dir / "src/main.rt")

    # Verify prover platform, pinned Rattle Git revision, AND clean checkout before attesting provenance.
    sys_name = platform.system()
    mach = platform.machine()
    if sys_name != "Linux" or mach not in ("x86_64", "amd64"):
        raise RuntimeError(f"Unsupported prover platform {sys_name}-{mach}; expected Linux-x86_64")
    rattle_rev = subprocess.check_output(["git", "-C", str(args.rattle_root), "rev-parse", "HEAD"], text=True, timeout=15).strip()
    if rattle_rev != PINNED_RATTLE:
        raise RuntimeError(f"Rattle revision mismatch at {args.rattle_root}: got {rattle_rev}, expected {PINNED_RATTLE}")
    dirty = subprocess.check_output(["git", "-C", str(args.rattle_root), "status", "--porcelain", "--untracked-files=no"], text=True, timeout=15).strip()
    if dirty:
        raise RuntimeError(f"Rattle prover checkout at {args.rattle_root} has uncommitted tracked modifications:\n{dirty}")
    prover_host = f"{sys_name.lower()}-{mach}"
    oracle_sha = sha256_file(HERE / "oracle.py")

    ok, out, binary = bazel_prove(args.rattle_root, src_dir, CRATE, output_base=args.output_base)
    if not ok or binary is None:
        print(out, flush=True)
        raise RuntimeError("Rattle proof/build FAILED")
    try:
        bin_sha = sha256_file(binary)
        oracle_proc = subprocess.run(
            ["python3", str(HERE / "oracle.py"), "--binary", str(binary), "--json"],
            capture_output=True, text=True, check=True, timeout=60,
        )
        oracle_rep = json.loads(oracle_proc.stdout)
        if not oracle_rep["ok"]:
            raise RuntimeError(f"Oracle failed before freeze: {oracle_rep}")
        oracle_completed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        nc_results = run_negative_controls(args.rattle_root, src_dir, CRATE, output_base=args.output_base)
        vectors = build_vectors(binary)

        args.out_dir.mkdir(parents=True, exist_ok=True)
        vec_path = args.out_dir / "vectors.json"
        vec_bytes = (json.dumps({"target": TARGET_ID, "vectors": vectors}, indent=2) + "\n").encode("utf-8")
        vec_path.write_bytes(vec_bytes)
        vec_sha = hashlib.sha256(vec_bytes).hexdigest()
        (args.out_dir / "vectors.json.sha256").write_text(f"{vec_sha}  vectors.json\n", encoding="utf-8")
        vectors_frozen_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        target = {
            "target": TARGET_ID, "crate": CRATE, "rattle": rattle_rev,
            "total_functions": total_funcs, "ensures_clauses": total_clauses,
            "zero_proof_escapes": True, "oracle_passed": True,
            "oracle_sha256": oracle_sha,
            "oracle_completed_at": oracle_completed_at,
            "vectors_frozen_at": vectors_frozen_at,
            "oracle_scenarios_total": oracle_rep["scenarios_total"],
            "oracle_scenarios_passed": oracle_rep["scenarios_passed"],
            "binary_sha256": bin_sha, "vectors_sha256": vec_sha,
            "vector_count": len(vectors), "inputs": hashes,
            "negative_controls": nc_results,
        }
        receipt = {
            "target": TARGET_ID, "crate": CRATE, "rattle": rattle_rev,
            "proved_at": now_iso, "prover_host": prover_host,
            "binary_sha256": bin_sha, "vectors_sha256": vec_sha,
            "oracle_sha256": oracle_sha,
            "oracle_completed_at": oracle_completed_at,
            "vectors_frozen_at": vectors_frozen_at,
            "total_functions": total_funcs, "ensures_clauses": total_clauses,
            "proof_escapes": 0, "oracle_passed": True,
            "oracle_scenarios_total": oracle_rep["scenarios_total"],
            "oracle_scenarios_passed": oracle_rep["scenarios_passed"],
            "vector_count": len(vectors),
            "negative_controls_total": len(nc_results),
            "negative_controls_caught": sum(1 for r in nc_results if r["caught_by_antt"]),
            "inputs": hashes,
        }
        (args.out_dir / "target.json").write_text(json.dumps(target, indent=2) + "\n", encoding="utf-8")
        (args.out_dir / "proof_receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

        atlas_dir = args.out_dir / "atlas"
        atlas_dir.mkdir(exist_ok=True)
        (atlas_dir / "loop_map.md").write_text(
            f"# Spina Adaptive Atlas ({TARGET_ID})\n\n"
            f"- Functions proved: **{total_funcs}** (`{total_clauses}` ensures clauses, **0** escapes)\n"
            f"- Oracle scenarios passed BEFORE freeze: **{oracle_rep['scenarios_passed']}/{oracle_rep['scenarios_total']}**\n"
            f"- AnTT negative controls caught: **{len(nc_results)}/{len(nc_results)}**\n"
            f"- Canonical vectors frozen: **{len(vectors)}** (`{vec_sha[:16]}...`)\n",
            encoding="utf-8",
        )
        print(f"OK proved {TARGET_ID}: {total_funcs} fns, {total_clauses} ensures, 0 escapes, {len(vectors)} vectors, {len(nc_results)}/{len(nc_results)} negative controls caught", flush=True)
        return 0
    finally:
        shutil.rmtree(binary.parent, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
