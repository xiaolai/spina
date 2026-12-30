#!/usr/bin/env python3
"""Prove verification/targets/spina_journal Rattle/AnTT contracts on Linux x86-64,
execute all 8 AnTT negative controls, run independent oracle.py --binary BEFORE
freezing vectors (INV_ORACLE_BEFORE_FREEZE), and emit vectors.json,
vectors.json.sha256, target.json, proof_receipt.json, and atlas/loop_map.md.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
from typing import Any

CRATE = "spina_journal"
TARGET_ID = "spina_journal"
ESCAPE_RE = re.compile(
    r"(^|[^A-Za-z0-9_])(admit|admitted|sorry|axiom|postulate|unproved|unchecked|assume|partial|unsafe|extern|proved)([^A-Za-z0-9_]|$)",
    re.IGNORECASE,
)
HERE = Path(__file__).resolve().parent

NEGATIVE_CONTROLS = [
    {
        "id": "nc01_journal_allows_modified",
        "invariant": "INV_JOURNAL_APPEND_ONLY",
        "fn": "journal_append_only_verdict",
        "old": "    if 0 < modified_count {\n        1",
        "new": "    if 1 < modified_count {\n        1",
        "title": "Journal validator allows modifying 1 historical event",
    },
    {
        "id": "nc02_journal_allows_deleted",
        "invariant": "INV_JOURNAL_APPEND_ONLY",
        "fn": "journal_append_only_verdict",
        "old": "    } else if 0 < deleted_count {\n        2",
        "new": "    } else if 1 < deleted_count {\n        2",
        "title": "Journal validator allows deleting 1 historical event",
    },
    {
        "id": "nc03_dag_closes_without_citing_event",
        "invariant": "CAUSAL_DAG_MONOTONICITY",
        "fn": "obligation_closed_by_closure",
        "old": "    if (event_is_ui_change == 1) & (platform_matches == 1) & (cap_matches == 1) & (closure_cites_event == 1) & (evidence_valid == 1) {",
        "new": "    if (event_is_ui_change == 1) & (platform_matches == 1) & (cap_matches == 1) & (evidence_valid == 1) {",
        "title": "Closure event closes concurrent uncited E2 event",
    },
    {
        "id": "nc04_dag_closes_without_evidence",
        "invariant": "CAUSAL_DAG_MONOTONICITY",
        "fn": "obligation_closed_by_closure",
        "old": "& (closure_cites_event == 1) & (evidence_valid == 1) {",
        "new": "& (closure_cites_event == 1) {",
        "title": "Closure event closes obligation without valid evidence",
    },
    {
        "id": "nc05_waiver_allows_trailer",
        "invariant": "INV_NO_FAKE_WAIVER",
        "fn": "fake_waiver_verdict",
        "old": "    if 0 < has_trailer {\n        1",
        "new": "    if 1 < has_trailer {\n        1",
        "title": "Anti-waiver validator lets os_hig_only commit trailer pass",
    },
    {
        "id": "nc06_waiver_allows_add_remove",
        "invariant": "INV_NO_FAKE_WAIVER",
        "fn": "fake_waiver_verdict",
        "old": "    } else if 0 < is_add_remove {\n        3",
        "new": "    } else if 1 < is_add_remove {\n        3",
        "title": "Anti-waiver validator allows platform_variance on UI add/remove",
    },
    {
        "id": "nc07_waiver_allows_contract_edit",
        "invariant": "INV_NO_FAKE_WAIVER",
        "fn": "fake_waiver_verdict",
        "old": "    } else if 0 < is_contract_edit {\n        4",
        "new": "    } else if 1 < is_contract_edit {\n        4",
        "title": "Anti-waiver validator allows waiving shared contract edits",
    },
    {
        "id": "nc08_accounted_silent_pass",
        "invariant": "INV_UI_CHANGE_ACCOUNTED",
        "fn": "change_accounted_verdict",
        "old": "    } else {\n        1\n    }\n}\n\n// 5. Proof Shard Validator",
        "new": "    } else {\n        0\n    }\n}\n\n// 5. Proof Shard Validator",
        "title": "Accounting gate silently passes unaccounted UI change",
    },
    {
        "id": "nc09_shard_allows_oversize",
        "invariant": "INV_PROOF_DIFF_BOUNDED",
        "fn": "proof_shard_verdict",
        "old": "    } else if max_bytes < byte_size {\n        1",
        "new": "    } else if max_bytes < byte_size {\n        0",
        "title": "Proof shard validator allows oversized shard past max_bytes",
    },
    {
        "id": "nc10_shard_allows_banned_key",
        "invariant": "INV_PROOF_DIFF_BOUNDED",
        "fn": "proof_shard_verdict",
        "old": "    } else if 0 < has_banned_key {\n        2",
        "new": "    } else if 1 < has_banned_key {\n        2",
        "title": "Proof shard validator allows 1 banned timestamp/runner key",
    },
    {
        "id": "nc11_hermetic_allows_gitignored",
        "invariant": "INV_HERMETIC_GATE",
        "fn": "hermetic_gate_verdict",
        "old": "    } else if 0 < is_gitignored {\n        2",
        "new": "    } else if 1 < is_gitignored {\n        2",
        "title": "Hermetic gate allows a gitignored baseline reference",
    },
    {
        "id": "nc12_hermetic_allows_symlink_escape",
        "invariant": "INV_HERMETIC_GATE",
        "fn": "hermetic_gate_verdict",
        "old": "    if 0 < is_symlink_escape {\n        1",
        "new": "    if 1 < is_symlink_escape {\n        1",
        "title": "Hermetic gate allows a symlink escape baseline reference",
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


def verify_per_function_contracts(main_rt: Path) -> tuple[int, int]:
    text = main_rt.read_text(encoding="utf-8")
    expected_min = {
        "journal_append_only_verdict": 7,
        "obligation_closed_by_closure": 7,
        "fake_waiver_verdict": 10,
        "change_accounted_verdict": 7,
        "proof_shard_verdict": 8,
        "hermetic_gate_verdict": 9,
    }
    seen_funcs = 0
    seen_clauses = 0
    for fn, min_c in expected_min.items():
        m = re.search(rf"#\[total\]\s+pub fn {fn}\s*\([^)]*\)[\s\S]*?\n\{{", text)
        if not m:
            raise RuntimeError(f"Missing #[total] function {fn} in main.rt")
        clauses = re.findall(r"^\s*ensures\s+\{.*\}", m.group(0), re.MULTILINE)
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

    sys_name = platform.system()
    mach = platform.machine()
    if sys_name != "Linux" or mach not in ("x86_64", "amd64"):
        raise RuntimeError(f"Unsupported prover platform {sys_name}-{mach}; expected Linux-x86_64")
    rattle_rev = subprocess.check_output(["git", "-C", str(args.rattle_root), "rev-parse", "HEAD"], text=True, timeout=15).strip()

    ok, out, binary = bazel_prove(args.rattle_root, src_dir, CRATE, output_base=args.output_base)
    if not ok or binary is None:
        raise RuntimeError(f"Rattle proof failed:\n{out}")

    try:
        # INV_ORACLE_BEFORE_FREEZE: run independent oracle BEFORE freezing vectors.
        oracle_proc = subprocess.run(
            ["python3", str(HERE / "oracle.py"), "--binary", str(binary)],
            capture_output=True, text=True, check=True, timeout=60,
        )
        oracle_summary = json.loads(oracle_proc.stdout)
        oracle_completed_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        spec = importlib.util.spec_from_file_location("spina_journal_oracle", HERE / "oracle.py")
        assert spec is not None and spec.loader is not None
        oracle_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(oracle_mod)

        vectors = [
            {"id": f"sj-{i+1:04d}", "tag": tag, "action": name, "inputs": inputs, "expected": exp}
            for i, (name, tag, inputs, exp) in enumerate(oracle_mod.SCENARIOS)
        ]

        neg_results = run_negative_controls(args.rattle_root, src_dir, CRATE, output_base=args.output_base)
        binary_sha = sha256_file(binary)
    finally:
        shutil.rmtree(binary.parent, ignore_errors=True)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "atlas").mkdir(parents=True, exist_ok=True)

    vectors_frozen_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    vectors_doc = {
        "target": TARGET_ID,
        "schema_version": 1,
        "rattle": rattle_rev,
        "frozen_at": vectors_frozen_at,
        "vector_count": len(vectors),
        "vectors": vectors,
    }
    vectors_path = args.out_dir / "vectors.json"
    vectors_path.write_text(json.dumps(vectors_doc, indent=2) + "\n", encoding="utf-8")
    vectors_sha = sha256_file(vectors_path)
    (args.out_dir / "vectors.json.sha256").write_text(f"{vectors_sha}  vectors.json\n", encoding="utf-8")

    receipt = {
        "target": TARGET_ID,
        "crate": CRATE,
        "rattle": rattle_rev,
        "proved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "prover_host": f"{sys_name.lower()}-{mach}",
        "binary_sha256": binary_sha,
        "vectors_sha256": vectors_sha,
        "oracle_sha256": sha256_file(HERE / "oracle.py"),
        "oracle_completed_at": oracle_completed_at,
        "vectors_frozen_at": vectors_frozen_at,
        "total_functions": total_funcs,
        "ensures_clauses": total_clauses,
        "proof_escapes": 0,
        "oracle_passed": bool(oracle_summary.get("ok")),
        "oracle_scenarios_total": int(oracle_summary["total"]),
        "oracle_scenarios_passed": int(oracle_summary["passed"]),
        "vector_count": len(vectors),
        "negative_controls_total": len(neg_results),
        "negative_controls_caught": sum(1 for n in neg_results if n["caught_by_antt"]),
        "inputs": hashes,
    }
    (args.out_dir / "proof_receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    (args.out_dir / "target.json").write_text(json.dumps({
        "target": TARGET_ID,
        "tier": "T2_FORMAL",
        "crate": CRATE,
        "proof_escapes": 0,
        "total_functions": total_funcs,
        "ensures_clauses": total_clauses,
        "vector_count": len(vectors),
        "vectors_sha256": vectors_sha,
        "negative_controls": neg_results,
    }, indent=2) + "\n", encoding="utf-8")
    (args.out_dir / "atlas" / "loop_map.md").write_text(
        f"# {TARGET_ID} Formal Proof Atlas\n\n"
        f"- Functions proved: `{total_funcs}` (`{total_clauses}` ensures clauses, `0` escapes)\n"
        f"- Frozen vectors: `{len(vectors)}` (`{vectors_sha}`)\n"
        f"- Negative controls caught by AnTT: `{len(neg_results)}/{len(neg_results)}`\n",
        encoding="utf-8",
    )
    print(json.dumps({"ok": True, "vectors": len(vectors), "ensures": total_clauses, "negative_controls": len(neg_results)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
