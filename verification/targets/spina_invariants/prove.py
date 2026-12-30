#!/usr/bin/env python3
"""Prove verification/targets/spina_invariants Rattle/AnTT contracts on Linux x86-64,
execute all 8 AnTT negative-control mutations, run independent oracle.py --binary
BEFORE freezing vectors (INV_ORACLE_BEFORE_FREEZE), and emit vectors.json,
vectors.json.sha256, target.json, proof_receipt.json, and atlas/ artifacts.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any

PINNED_RATTLE = "3237c1496bb7566637d2bacf51c67d8c984d4e56"
CRATE = "spina_invariants"
TARGET_ID = "spina_invariants"
ESCAPE_RE = re.compile(
    r"(^|[^A-Za-z0-9_])(admit|admitted|sorry|axiom|postulate|unproved|unchecked|assume|partial|unsafe|extern|proved)([^A-Za-z0-9_]|$)",
    re.IGNORECASE,
)

HERE = Path(__file__).resolve().parent

NEGATIVE_CONTROLS = [
    {
        "id": "nc01_daemon_audio_rt",
        "invariant": "SPINA_SCHEMA_ORTHOGONAL",
        "fn": "config_validate_archetype",
        "old": "if (0 < has_audio_rt) | (0 < audio_rt) {\n            4",
        "new": "if 9 < has_audio_rt {\n            4",
        "title": "Daemon silently permits audio_rt=true",
    },
    {
        "id": "nc02_daemon_bridge",
        "invariant": "SPINA_SCHEMA_ORTHOGONAL",
        "fn": "config_validate_archetype",
        "old": "} else if 0 < has_bridge {\n            5",
        "new": "} else if 9 < has_bridge {\n            5",
        "title": "Daemon silently permits bridge key",
    },
    {
        "id": "nc03_inproc_transport",
        "invariant": "SPINA_SCHEMA_ORTHOGONAL",
        "fn": "config_validate_archetype",
        "old": "if 0 < has_transport {\n            6",
        "new": "if 9 < has_transport {\n            6",
        "title": "Inproc silently permits transport key",
    },
    {
        "id": "nc04_macos_tcc_boundary",
        "invariant": "INV_PLATFORM_BOUNDARY_AND_FAST_LOOP",
        "fn": "config_validate_archetype",
        "old": "} else if macos_tcc_linked_non_macos == 1 {\n        9",
        "new": "} else if macos_tcc_linked_non_macos == 9 {\n        9",
        "title": "macOS unified TCC allowed to link into non-macOS target",
    },
    {
        "id": "nc05_unknown_key_rejected",
        "invariant": "SPINA_SCHEMA_ORTHOGONAL",
        "fn": "config_validate_shape",
        "old": "if 0 < unknown_key_count {\n        1",
        "new": "if 99 < unknown_key_count {\n        1",
        "title": "Unknown keys in spina.toml silently ignored",
    },
    {
        "id": "nc06_no_silent_skip_cell",
        "invariant": "INV_NO_SILENT_SKIP",
        "fn": "cell_resolve",
        "old": "} else if toolchain_available == 0 {\n        3",
        "new": "} else if toolchain_available == 0 {\n        0",
        "title": "Missing toolchain reported as PASS instead of UNPROVISIONED",
    },
    {
        "id": "nc07_no_silent_skip_release",
        "invariant": "INV_NO_SILENT_SKIP",
        "fn": "matrix_gate_verdict",
        "old": "if mode == 1 { 1 } else { 2 }",
        "new": "if mode == 1 { 0 } else { 2 }",
        "title": "Release gate passes with UNPROVISIONED cells",
    },
    {
        "id": "nc08_store_ceiling_and_ratchet",
        "invariant": "INV_ONE_OWNER_RATCHET",
        "fn": "store_budget_check",
        "old": "} else if 500 < file_loc {\n        1",
        "new": "} else if 5000 < file_loc {\n        1",
        "title": "New native shell store exceeds 500 LOC ceiling silently",
    },
    {
        "id": "nc09_ratchet_v2_metric_over_ceiling",
        "invariant": "INV_ONE_OWNER_RATCHET_V2",
        "fn": "ratchet_v2_metric_check",
        "old": "} else if default_ceiling < measured {\n        1",
        "new": "} else if default_ceiling < measured {\n        0",
        "title": "Ratchet v2 silently passes semantic metric above default ceiling",
    },
    {
        "id": "nc10_ratchet_v2_evasion_ignores_extension",
        "invariant": "INV_ONE_OWNER_RATCHET_V2",
        "fn": "ratchet_v2_cluster_sum_check",
        "old": "} else if (cap - base_val) < ext_val {\n        if has_ratchet == 1 { 3 } else { 1 }",
        "new": "} else if (cap - base_val) < ext_val {\n        0",
        "title": "Ratchet v2 ignores extension-file contribution enabling split evasion",
    },
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_no_escapes(rattle_dir: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for rel in ("BUILD.bazel", "src/main.rt", "proofs/Lib.antt"):
        p = rattle_dir / rel
        text = p.read_text(encoding="utf-8")
        m = ESCAPE_RE.search(text)
        if m:
            raise RuntimeError(f"Forbidden proof escape '{m.group(2)}' in {p}")
        hashes[rel] = sha256_file(p)
    return hashes


def count_rattle_proofs(main_rt: Path) -> tuple[int, int]:
    lines = main_rt.read_text(encoding="utf-8").splitlines()
    funcs = sum(1 for ln in lines if ln == "#[total]")
    clauses = sum(1 for ln in lines if ln.startswith("    ensures "))
    return funcs, clauses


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
                if fn_marker in ln and ("doesn't prove" in ln or "goals" in ln):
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
            vectors.append({"id": f"si-{len(vectors)+1:04d}", "tag": tag, "action": action, "inputs": inputs})

    # Tag 1: archetype cross-product (curated exhaustive over critical flags)
    for arch in (0, 1, 2):
        for hb, har, art, ht, hmt, mt, hmp, nonmac in (
            (0, 0, 0, 0, 0, 0, 1, 0),
            (1, 0, 0, 0, 0, 0, 1, 0),
            (0, 1, 1, 0, 0, 0, 1, 0),
            (0, 1, 0, 0, 0, 0, 1, 0),
            (0, 0, 0, 1, 0, 0, 1, 0),
            (0, 0, 0, 0, 1, 1, 1, 0),
            (0, 0, 0, 0, 1, 0, 1, 0),
            (0, 0, 0, 0, 1, 1, 0, 0),
            (0, 0, 0, 0, 0, 0, 1, 1),
            (1, 1, 1, 0, 1, 1, 0, 1),
        ):
            add(1, "config_validate_archetype", [arch, hb, har, art, ht, hmt, mt, hmp, nonmac])
    # Tag 2: shape
    for uk in (0, 1):
        for pc in (0, 4):
            for i18n, tok, sch, br, tr in (
                (0, 0, 0, 0, 0), (1, 1, 1, 1, 1), (2, 0, 0, 0, 0),
                (0, 2, 0, 0, 0), (0, 0, 2, 0, 0), (0, 0, 0, 2, 0), (0, 0, 0, 0, 2),
            ):
                add(2, "config_validate_shape", [uk, pc, i18n, tok, sch, br, tr])
    # Tag 3 & 4: defaults
    for arch in (0, 1):
        for hb in (0, 1):
            for bm in (0, 1):
                add(3, "config_expand_default_bridge", [arch, hb, bm])
        for hmp in (0, 1):
            for hmt in (0, 1):
                for mt in (0, 1):
                    add(4, "config_expand_default_macos_tcc", [arch, hmp, hmt, mt])
    # Tag 5: cell_resolve exhaustive (2^4 = 16)
    for app in (0, 1):
        for hr in (0, 1):
            for ta in (0, 1):
                for cp in (0, 1):
                    add(5, "cell_resolve", [app, hr, ta, cp])
    # Tag 6: matrix_gate_verdict
    for mode in (0, 1):
        for fc in (0, 1):
            for uc in (0, 1, 2):
                for mr in (0, 1):
                    add(6, "matrix_gate_verdict", [mode, fc, uc, mr])
    # Tag 7: owner_valid
    for oc in (0, 1, 2):
        for hd in (0, 1):
            add(7, "owner_valid", [oc, hd])
    # Tag 8: store_budget_check
    for fl, al, hr, rfc, rac in (
        (0, 0, 0, 0, 0), (500, 1200, 0, 0, 0), (501, 1200, 0, 0, 0),
        (500, 1201, 0, 0, 0), (501, 1201, 0, 0, 0), (900, 3200, 1, 900, 3200),
        (901, 3200, 1, 900, 3200), (900, 3201, 1, 900, 3200), (400, 800, 1, 500, 1200),
    ):
        add(8, "store_budget_check", [fl, al, hr, rfc, rac])
    # Tag 9: go_daemon_file_check
    for fl, hr, rc in (
        (0, 0, 0), (1000, 0, 0), (1001, 0, 0), (1200, 1, 1200), (1201, 1, 1200),
    ):
        add(9, "go_daemon_file_check", [fl, hr, rc])
    # Tag 10: ratchet_monotonic_ok
    for prev, nxt in ((0, 0), (100, 99), (100, 100), (100, 101), (1200, 500), (500, 1200)):
        add(10, "ratchet_monotonic_ok", [prev, nxt])
    # Tag 11: ratchet_v2_metric_check
    for m, dc, hr, rc in (
        (0, 0, 0, 0), (15, 15, 0, 0), (16, 15, 0, 0), (25, 25, 0, 0), (26, 25, 0, 0),
        (22, 15, 1, 22), (23, 15, 1, 22), (0, 0, 1, 0), (1, 0, 1, 0),
    ):
        add(11, "ratchet_v2_metric_check", [m, dc, hr, rc])
    # Tag 12: ratchet_v2_cluster_sum_check
    for bv, ev, cap, hr in (
        (0, 0, 0, 0), (15, 10, 25, 0), (20, 6, 25, 0), (26, 0, 25, 0),
        (20, 10, 30, 1), (20, 10, 29, 1), (31, 0, 30, 1), (18, 8, 25, 1), (12, 13, 25, 0),
    ):
        add(12, "ratchet_v2_cluster_sum_check", [bv, ev, cap, hr])

    payload = "\n".join(f"{v['tag']} " + " ".join(str(x) for x in v["inputs"]) for v in vectors) + "\n"
    proc = subprocess.run([str(binary)], input=payload, capture_output=True, text=True, check=True, timeout=60)
    outs = [int(ln.strip()) for ln in proc.stdout.splitlines() if ln.strip()]
    if len(outs) != len(vectors):
        raise RuntimeError(f"Output count mismatch: {len(outs)} vs {len(vectors)}")
    for v, out in zip(vectors, outs):
        v["expected"] = out
    return vectors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rattle-root", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--output-base", type=Path, default=None)
    args = parser.parse_args()

    src_dir = HERE / "rattle" / CRATE
    hashes = check_no_escapes(src_dir)
    total_funcs, total_clauses = count_rattle_proofs(src_dir / "src/main.rt")

    ok, out, binary = bazel_prove(args.rattle_root, src_dir, CRATE, output_base=args.output_base)
    if not ok or binary is None:
        print(out, flush=True)
        raise RuntimeError("Rattle proof/build FAILED")
    try:
        bin_sha = sha256_file(binary)
        # INV_ORACLE_BEFORE_FREEZE: run independent Python oracle BEFORE freezing vectors!
        oracle_proc = subprocess.run(
            ["python3", str(HERE / "oracle.py"), "--binary", str(binary), "--json"],
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
        oracle_rep = json.loads(oracle_proc.stdout)
        if not oracle_rep["ok"]:
            raise RuntimeError(f"Oracle failed before freeze: {oracle_rep}")

        nc_results = run_negative_controls(args.rattle_root, src_dir, CRATE, output_base=args.output_base)
        vectors = build_vectors(binary)

        args.out_dir.mkdir(parents=True, exist_ok=True)
        vec_path = args.out_dir / "vectors.json"
        vec_bytes = (json.dumps({"target": TARGET_ID, "vectors": vectors}, indent=2) + "\n").encode("utf-8")
        vec_path.write_bytes(vec_bytes)
        vec_sha = hashlib.sha256(vec_bytes).hexdigest()
        (args.out_dir / "vectors.json.sha256").write_text(f"{vec_sha}  vectors.json\n", encoding="utf-8")

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        target = {
            "target": TARGET_ID,
            "crate": CRATE,
            "rattle": PINNED_RATTLE,
            "total_functions": total_funcs,
            "ensures_clauses": total_clauses,
            "zero_proof_escapes": True,
            "oracle_passed": True,
            "oracle_scenarios_total": oracle_rep["scenarios_total"],
            "oracle_scenarios_passed": oracle_rep["scenarios_passed"],
            "binary_sha256": bin_sha,
            "vectors_sha256": vec_sha,
            "vector_count": len(vectors),
            "inputs": hashes,
            "negative_controls": nc_results,
        }
        receipt = {
            "target": TARGET_ID,
            "crate": CRATE,
            "rattle": PINNED_RATTLE,
            "proved_at": now_iso,
            "prover_host": "linux-x86_64",
            "binary_sha256": bin_sha,
            "vectors_sha256": vec_sha,
            "total_functions": total_funcs,
            "ensures_clauses": total_clauses,
            "proof_escapes": 0,
            "oracle_passed": True,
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
            f"# Spina Invariants Atlas ({TARGET_ID})\n\n"
            f"- Functions proved: **{total_funcs}** (`{total_clauses}` ensures clauses, **0** escapes)\n"
            f"- Oracle scenarios passed BEFORE freeze: **{oracle_rep['scenarios_passed']}/{oracle_rep['scenarios_total']}**\n"
            f"- AnTT negative controls caught: **{len(nc_results)}/{len(nc_results)}**\n"
            f"- Canonical vectors frozen: **{len(vectors)}** (`{vec_sha[:16]}...`)\n\n"
            "## Escalation Matrix\n"
            "| Contract | Failure Code | Gate Effect |\n"
            "| --- | --- | --- |\n"
            "| Unknown key in `spina.toml` | `ERR_UNKNOWN_KEY (1)` | Hard fail |\n"
            "| `daemon` + `audio_rt` / `bridge` | `4 / 5` | Hard fail |\n"
            "| `inproc` + `transport` / `macos_unified_tcc` | `6 / 7` | Hard fail |\n"
            "| `macos_unified_tcc` without macOS or cross-linked | `8 / 9` | Hard fail |\n"
            "| Missing toolchain (`INV_NO_SILENT_SKIP`) | `UNPROVISIONED (3)` | Dev warn (`2`), Release fail (`1`) |\n"
            "| Native store > 500/file or > 1,200 agg | `1 / 2` | Hard fail |\n"
            "| Ratchet regression (`delta > 0`) | `3 / false` | Hard fail |\n"
            "| Ratchet v2 semantic ceiling exceeded | `1` | Hard fail |\n"
            "| Ratchet v2 extension-cluster split evasion (`base + ext > cap`) | `1 / 3` | Hard fail |\n",
            encoding="utf-8",
        )
        print(f"OK proved {TARGET_ID}: {total_funcs} fns, {total_clauses} ensures, 0 escapes, {len(vectors)} vectors, {len(nc_results)}/{len(nc_results)} negative controls caught", flush=True)
        return 0
    finally:
        shutil.rmtree(binary.parent, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
