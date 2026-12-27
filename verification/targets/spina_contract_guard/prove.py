#!/usr/bin/env python3
"""Prove verification/targets/spina_contract_guard Rattle/AnTT contracts on Linux x86-64,
execute all 8 AnTT negative controls, run independent oracle.py --binary BEFORE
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
CRATE = "spina_contract_guard"
TARGET_ID = "spina_contract_guard"
ESCAPE_RE = re.compile(
    r"(^|[^A-Za-z0-9_])(admit|admitted|sorry|axiom|postulate|unproved|unchecked|assume|partial|unsafe|extern|proved)([^A-Za-z0-9_]|$)",
    re.IGNORECASE,
)

HERE = Path(__file__).resolve().parent

NEGATIVE_CONTROLS = [
    {
        "id": "nc01_variance_masks_missing_file",
        "invariant": "INV_VARIANCE_HONESTY",
        "fn": "variance_entry_verdict",
        "old": "    } else if file_exists != 1 {\n        3",
        "new": "    } else if 1 < file_exists {\n        3",
        "title": "Variance validator lets missing file pass",
    },
    {
        "id": "nc02_variance_allows_wildcard_path",
        "invariant": "INV_VARIANCE_HONESTY",
        "fn": "variance_entry_verdict",
        "old": "    } else if path_scoped != 1 {\n        2",
        "new": "    } else if 1 < path_scoped {\n        2",
        "title": "Variance validator lets wildcard/unscoped path pass",
    },
    {
        "id": "nc03_variance_allows_expired",
        "invariant": "INV_VARIANCE_HONESTY",
        "fn": "variance_entry_verdict",
        "old": "        } else if not_expired != 1 {\n            5",
        "new": "        } else if not_expired != 1 {\n            0",
        "title": "Variance validator allows expired temporary variance",
    },
    {
        "id": "nc04_gate_semantic_without_lock",
        "invariant": "CONTRACT_GATE_DIFF",
        "fn": "contract_gate_diff_verdict",
        "old": "    } else if (semantic_contract_changed == 1) & (lock_updated == 1) {\n        1",
        "new": "    } else if semantic_contract_changed == 1 {\n        1",
        "title": "Diff gate accepts semantic contract edit without spina.lock update",
    },
    {
        "id": "nc05_gate_silent_auto_pass",
        "invariant": "CONTRACT_GATE_DIFF",
        "fn": "contract_gate_diff_verdict",
        "old": "    } else {\n        4\n    }\n}\n\n// 3.",
        "new": "    } else {\n        3\n    }\n}\n\n// 3.",
        "title": "Diff gate auto-passes uncontracted UI diff as trailer",
    },
    {
        "id": "nc06_consumption_release_allows_unprov",
        "invariant": "INV_CONTRACT_CONSUMPTION",
        "fn": "consumption_verdict",
        "old": "        if mode == 1 { 1 } else { 2 }",
        "new": "        2",
        "title": "Consumption guard allows UNPROVISIONED in release mode",
    },
    {
        "id": "nc07_consumption_release_allows_zero_warn",
        "invariant": "INV_CONTRACT_CONSUMPTION",
        "fn": "consumption_verdict",
        "old": "    } else if (policy == 1) & (mode == 0) {\n        3",
        "new": "    } else if policy == 1 {\n        3",
        "title": "Consumption guard warns instead of failing on zero refs in release mode",
    },
    {
        "id": "nc08_domain_md_churns_contract",
        "invariant": "DOMAIN_HASH_ISOLATION",
        "fn": "domain_hash_affected",
        "old": "    } else if file_cat == 0 {\n        if target_domain == 7 { 1 } else { 0 }",
        "new": "    } else if file_cat == 0 {\n        if (target_domain == 0) | (target_domain == 7) { 1 } else { 0 }",
        "title": "Prose *.md edit invalidates aggregate contract_sha256",
    },
    {
        "id": "nc09_domain_other_churns_contract",
        "invariant": "DOMAIN_HASH_ISOLATION",
        "fn": "domain_hash_affected",
        "old": "    } else if file_cat == 7 {\n        0",
        "new": "    } else if file_cat == 7 {\n        if target_domain == 0 { 1 } else { 0 }",
        "title": "Unowned OTHER file under contracts/ invalidates aggregate contract_sha256",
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


def build_vectors(binary: Path) -> list[dict[str, Any]]:
    vectors: list[dict[str, Any]] = []
    seen: set[tuple[int, tuple[int, ...]]] = set()

    def add(tag: int, action: str, inputs: list[int]) -> None:
        key = (tag, tuple(inputs))
        if key not in seen:
            seen.add(key)
            vectors.append({"id": f"scg-{len(vectors)+1:04d}", "tag": tag, "action": action, "inputs": inputs})

    # Tag 1: all valid/invalid variance decision paths + non-binary guards
    for s in (0, 1):
        for d in (0, 1):
            for ps in (0, 1):
                for fe in (0, 1):
                    for pm in (0, 1):
                        for dv in (0, 1):
                            for ne in (0, 1):
                                if s == 0 and (d or ps or fe or pm or dv or ne):
                                    continue
                                if d == 1 and (ps or fe or pm or dv or ne):
                                    continue
                                add(1, "variance_entry_verdict", [s, d, ps, fe, pm, dv, ne])
    for extra in (
        [2, 0, 1, 1, 1, 0, 0],
        [1, 2, 1, 1, 0, 1, 1],
        [1, 0, 2, 1, 1, 0, 0],
        [1, 0, 1, 2, 1, 0, 0],
        [1, 0, 1, 1, 2, 1, 1],
        [1, 0, 1, 1, 0, 2, 1],
        [1, 0, 1, 1, 0, 1, 2],
        [1, 1, 1, 1, 1, 0, 0],
        [1, 1, 0, 0, 0, 0, 0],
        [0, 0, 1, 1, 1, 0, 0],
        [0, 0, 1, 1, 0, 1, 1],
    ):
        add(1, "variance_entry_verdict", extra)

    # Tag 2: exhaustive 32 binary rows + non-binary guards
    for u in (0, 1):
        for sc in (0, 1):
            for lu in (0, 1):
                for vc in (0, 1):
                    for tr in (0, 1):
                        add(2, "contract_gate_diff_verdict", [u, sc, lu, vc, tr])
    for extra in (
        [5, 0, 0, 0, 0],
        [3, 1, 0, 0, 0],
        [1, 2, 1, 0, 0],
        [1, 1, 2, 0, 0],
        [1, 0, 0, 2, 0],
        [1, 0, 0, 0, 2],
        [1, 1, 2, 2, 0],
        [1, 2, 1, 0, 2],
        [1, 2, 2, 2, 2],
    ):
        add(2, "contract_gate_diff_verdict", extra)

    # Tag 3: exhaustive consumption matrix
    for mode in (0, 1, 2):
        for pol in (0, 1, 2, 3):
            for rc in (0, 1, 5):
                add(3, "consumption_verdict", [mode, pol, rc])

    # Tag 4: exhaustive 8x8 domain matrix + out-of-range guards
    for fc in range(8):
        for td in range(8):
            add(4, "domain_hash_affected", [fc, td])
    add(4, "domain_hash_affected", [8, 0])
    add(4, "domain_hash_affected", [1, 8])

    payload = "\n".join(f"{v['tag']} " + " ".join(str(x) for x in v["inputs"]) for v in vectors) + "\n"
    proc = subprocess.run([str(binary)], input=payload, capture_output=True, text=True, check=True, timeout=60)
    outs = [int(ln.strip()) for ln in proc.stdout.splitlines() if ln.strip()]
    if len(outs) != len(vectors):
        raise RuntimeError(f"Output count mismatch: {len(outs)} vs {len(vectors)}")
    import importlib.util
    spec = importlib.util.spec_from_file_location("spina_cg_oracle", HERE / "oracle.py")
    assert spec is not None and spec.loader is not None
    oracle_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(oracle_mod)
    oracle_fns = {
        1: oracle_mod.expected_variance_entry_verdict,
        2: oracle_mod.expected_contract_gate_diff_verdict,
        3: oracle_mod.expected_consumption_verdict,
        4: oracle_mod.expected_domain_hash_affected,
    }
    for v, out in zip(vectors, outs):
        exp = oracle_fns[v["tag"]](*v["inputs"])
        if type(out) is not int or type(exp) is not int or out != exp:
            raise RuntimeError(
                f"Independent oracle rejected frozen vector {v['id']} (tag={v['tag']}, inputs={v['inputs']}): binary={out}, oracle={exp}"
            )
        v["expected"] = out
    return vectors


def verify_per_function_contracts(main_rt: Path) -> tuple[int, int]:
    text = main_rt.read_text(encoding="utf-8")
    expected_min = {
        "variance_entry_verdict": 15,
        "contract_gate_diff_verdict": 16,
        "consumption_verdict": 11,
        "domain_hash_affected": 10,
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
            f"# Spina Contract Guard Atlas ({TARGET_ID})\n\n"
            f"- Functions proved: **{total_funcs}** (`{total_clauses}` ensures clauses, **0** escapes)\n"
            f"- Oracle scenarios passed BEFORE freeze: **{oracle_rep['scenarios_passed']}/{oracle_rep['scenarios_total']}**\n"
            f"- AnTT negative controls caught: **{len(nc_results)}/{len(nc_results)}**\n"
            f"- Canonical vectors frozen: **{len(vectors)}** (`{vec_sha[:16]}...`)\n\n"
            f"## Escalation Matrix & Invariants\n\n"
            f"| Tag | Function | Invariant | Key Fail-Closed Guarantee |\n"
            f"| --- | --- | --- | --- |\n"
            f"| 1 | `variance_entry_verdict` | `INV_VARIANCE_HONESTY` | Rejects bad schema, dup ID, unscoped/wildcard path, missing file, bad ISO date, expired non-permanent entry |\n"
            f"| 2 | `contract_gate_diff_verdict` | Contract-First Diff Gate | Requires semantic contract diff **and** updated lock, or full valid variance coverage, or explicit audit trailer |\n"
            f"| 3 | `consumption_verdict` | `INV_CONTRACT_CONSUMPTION` | Release mode (`mode=1`) fails closed on `UNPROVISIONED` or `ref_count=0` (even under `warn`) |\n"
            f"| 4 | `domain_hash_affected` | Domain Hash Isolation | `*.md` (`file_cat=0`) affects only `docs_sha256` (`7`); unowned `OTHER` (`7`) affects nothing; `VARIANCES` (`6`) never churns `1..5` |\n",
            encoding="utf-8",
        )
        print(f"OK proved {TARGET_ID}: {total_funcs} fns, {total_clauses} ensures, 0 escapes, {len(vectors)} vectors, {len(nc_results)}/{len(nc_results)} negative controls caught", flush=True)
        return 0
    finally:
        shutil.rmtree(binary.parent, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
