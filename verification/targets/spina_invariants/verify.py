#!/usr/bin/env python3
"""Stage 3 verifier for `spina_invariants`:
  1. Verifies frozen `vectors.json.sha256` integrity.
  2. Replays all canonical vectors against REAL Node ESM implementation (0 divergence).
  3. Kills 100% of live source mutants in `mutations.json` against isolated temp copies.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]

REPLAY_JS = r"""
import { validateConfigModel, expandDefaultBridge, expandDefaultMacosTcc } from './src/kernel/config.mjs';
import { resolveCellStatus, evaluateMatrixGate } from './src/invariants/cell-matrix.mjs';
import { checkOwnerValid, checkStoreBudget, checkGoDaemonFile, checkRatchetMonotonic, checkRatchetV2Metric, checkRatchetV2ClusterSum } from './src/invariants/check-ratchet.mjs';
import fs from 'node:fs';

const doc = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
const divergences = [];
for (const v of doc.vectors) {
  const a = v.inputs;
  let got;
  switch (v.tag) {
    case 1:
      got = validateConfigModel({
        kind: 'archetype',
        archetype: a[0], hasBridge: a[1], hasAudioRt: a[2], audioRt: a[3],
        hasTransport: a[4], hasMacosTcc: a[5], macosTcc: a[6],
        hasMacosPlatform: a[7], macosTccLinkedNonMacos: a[8],
      });
      break;
    case 2:
      got = validateConfigModel({
        kind: 'shape',
        unknownKeyCount: a[0], platformCount: a[1],
        i18nMode: a[2], tokensMode: a[3], schemaMode: a[4],
        bridgeMode: a[5], transportMode: a[6],
      });
      break;
    case 3: got = expandDefaultBridge(a[0], a[1], a[2]); break;
    case 4: got = expandDefaultMacosTcc(a[0], a[1], a[2], a[3]); break;
    case 5: got = resolveCellStatus(a[0], a[1], a[2], a[3]); break;
    case 6: got = evaluateMatrixGate(a[0], a[1], a[2], a[3]); break;
    case 7: got = checkOwnerValid(a[0], a[1]) ? 1 : 0; break;
    case 8: got = checkStoreBudget(a[0], a[1], a[2], a[3], a[4]); break;
    case 9: got = checkGoDaemonFile(a[0], a[1], a[2]); break;
    case 10: got = checkRatchetMonotonic(a[0], a[1]) ? 1 : 0; break;
    case 11: got = checkRatchetV2Metric(a[0], a[1], a[2], a[3]); break;
    case 12: got = checkRatchetV2ClusterSum(a[0], a[1], a[2], a[3]); break;
    default: throw new Error(`Unknown tag ${v.tag}`);
  }
  if (got !== v.expected) {
    divergences.push({ id: v.id, action: v.action, expected: v.expected, got });
  }
}
console.log(JSON.stringify({ total: doc.vectors.length, divergences }));
process.exit(divergences.length === 0 ? 0 : 1);
"""


def verify_vectors_sha() -> Path:
    vec_path = HERE / "vectors.json"
    sha_path = HERE / "vectors.json.sha256"
    receipt_path = HERE / "proof_receipt.json"
    expected = sha_path.read_text(encoding="utf-8").strip().split()[0]
    actual = hashlib.sha256(vec_path.read_bytes()).hexdigest()
    if actual != expected:
        raise RuntimeError(f"vectors.json SHA mismatch: expected {expected}, got {actual}")
    # Reconcile proof_receipt.json against live vectors.json, mandatory proof conditions, & canonical inputs.
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    if receipt.get("vectors_sha256") != actual:
        raise RuntimeError("proof_receipt.json vectors_sha256 mismatch")
    exact_int = lambda v: type(v) is int
    if not exact_int(receipt.get("proof_escapes")) or receipt.get("proof_escapes") != 0 or receipt.get("oracle_passed") is not True:
        raise RuntimeError("proof_receipt.json fails mandatory proof_escapes==0 / oracle_passed==True")
    nc_tot = receipt.get("negative_controls_total")
    if not exact_int(nc_tot) or nc_tot <= 0 or not exact_int(receipt.get("negative_controls_caught")) or receipt.get("negative_controls_caught") != nc_tot:
        raise RuntimeError("proof_receipt.json fails mandatory negative control coverage")
    ora_tot = receipt.get("oracle_scenarios_total")
    if not exact_int(ora_tot) or ora_tot <= 0 or not exact_int(receipt.get("oracle_scenarios_passed")) or receipt.get("oracle_scenarios_passed") != ora_tot:
        raise RuntimeError("proof_receipt.json fails mandatory oracle scenario coverage")
    target = json.loads((HERE / "target.json").read_text(encoding="utf-8"))
    vecs = json.loads(vec_path.read_text(encoding="utf-8"))
    vec_len = len(vecs.get("vectors") if isinstance(vecs, dict) else vecs)
    ncs = target.get("negative_controls") or []
    req_int_keys = ("total_functions", "ensures_clauses", "oracle_scenarios_total", "oracle_scenarios_passed", "vector_count")
    hex64 = lambda v: isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)
    nc_ids = [x.get("id") for x in ncs if isinstance(x, dict)]
    if (nc_tot != len(ncs) or len(nc_ids) != len(set(nc_ids)) or not all(isinstance(x, dict) and x.get("caught_by_antt") is True and isinstance(x.get("id"), str) and x["id"] for x in ncs)
        or target.get("oracle_passed") is not True or target.get("zero_proof_escapes") is not True
        or any(not exact_int(receipt.get(k)) or not exact_int(target.get(k)) or receipt.get(k) <= 0 or receipt.get(k) != target.get(k) for k in req_int_keys)
        or not hex64(receipt.get("binary_sha256")) or receipt.get("binary_sha256") != target.get("binary_sha256")
        or target.get("vectors_sha256") != actual or target.get("rattle") != receipt.get("rattle")
        or target.get("inputs") != receipt.get("inputs")
        or target.get("vector_count") != vec_len):
        raise RuntimeError("proof_receipt.json disagrees with target.json or vectors.json")
    required_inputs = {"BUILD.bazel", "src/main.rt", "proofs/Lib.antt"}
    rec_inputs = receipt.get("inputs") or {}
    if set(rec_inputs.keys()) != required_inputs:
        raise RuntimeError(f"proof_receipt.json inputs mismatch: expected {sorted(required_inputs)}, got {sorted(rec_inputs.keys())}")
    rattle_dir = HERE / "rattle" / "spina_invariants"
    for rel, rec_sha in rec_inputs.items():
        p = rattle_dir / rel
        if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != rec_sha:
            raise RuntimeError(f"proof_receipt.json input mismatch for {rel}")
    return vec_path


def run_replay(work_root: Path, vec_path: Path) -> tuple[bool, dict]:
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", REPLAY_JS, str(vec_path)],
        cwd=work_root,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if not proc.stdout.strip():
        return False, {"error": proc.stderr.strip() or f"exit {proc.returncode}"}
    data = json.loads(proc.stdout)
    return proc.returncode == 0 and len(data["divergences"]) == 0, data


def run_mutants(vec_path: Path) -> tuple[int, int, list[dict]]:
    mutants = json.loads((HERE / "mutations.json").read_text(encoding="utf-8"))
    killed = 0
    results = []
    for m in mutants:
        with tempfile.TemporaryDirectory(prefix=f"spina_mut_{m['id']}_") as td:
            troot = Path(td)
            shutil.copytree(REPO_ROOT / "src", troot / "src")
            target = (troot / m["file"]).resolve()
            if not str(target).startswith(str(troot.resolve()) + "/"):
                raise RuntimeError(f"Mutant {m['id']}: path escapes temp root: {m['file']}")
            src = target.read_text(encoding="utf-8")
            if src.count(m["old"]) != 1:
                raise RuntimeError(f"Mutant {m['id']}: expected exactly 1 match in {m['file']}")
            target.write_text(src.replace(m["old"], m["new"], 1), encoding="utf-8")
            ok, data = run_replay(troot, vec_path)
            if "divergences" not in data:
                raise RuntimeError(f"Mutant {m['id']}: replay crashed instead of diverging: {data}")
            was_killed = not ok and len(data["divergences"]) > 0
            if was_killed:
                killed += 1
            results.append({
                "id": m["id"],
                "file": m["file"],
                "killed": was_killed,
                "divergences": len(data.get("divergences", [])),
            })
    return killed, len(mutants), results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-mutate", action="store_true")
    parser.add_argument("--mutants-only", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    if args.mutants_only and args.no_mutate:
        raise SystemExit("ERROR: --no-mutate and --mutants-only are mutually exclusive")

    vec_path = verify_vectors_sha()
    report: dict = {"target": "spina_invariants", "replay_target": "REAL_IMPL"}
    ok = True

    # Always run baseline replay first so pre-existing divergence never scores as mutant kills.
    rep_ok, rep_data = run_replay(REPO_ROOT, vec_path)
    report["replay"] = rep_data
    report["replay_ok"] = rep_ok
    ok = ok and rep_ok

    if not args.no_mutate:
        if not rep_ok:
            raise SystemExit("ERROR: baseline replay failed; refusing to score mutants")
        killed, total, m_results = run_mutants(vec_path)
        if total == 0:
            raise SystemExit("ERROR: mutations.json is empty")
        report["mutants_killed"] = killed
        report["mutants_total"] = total
        report["mutants"] = m_results
        ok = ok and (killed == total)

    report["ok"] = ok
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if "replay" in report:
            print(f"replay (REAL_IMPL): {report['replay']['total'] - len(report['replay']['divergences'])}/{report['replay']['total']} matched (0 divergence={report['replay_ok']})")
        if "mutants_total" in report:
            print(f"mutants: {report['mutants_killed']}/{report['mutants_total']} killed")
            for m in report["mutants"]:
                if not m["killed"]:
                    print(f"  SURVIVED: {m['id']} ({m['file']})")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
