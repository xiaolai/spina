#!/usr/bin/env python3
"""Stage 3 verifier for `spina_contract_guard`:
  1. Verifies frozen `vectors.json.sha256` & reconciles `proof_receipt.json` + `target.json`.
  2. Replays all canonical vectors against REAL Node ESM implementation (0 divergence).
  3. Kills 100% of live source mutants in `mutations.json` against isolated temp copies.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]

REPLAY_JS = r"""
import { varianceEntryVerdict, contractGateDiffVerdict, consumptionVerdict, domainHashAffected } from './src/invariants/contract-guard.mjs';
import { classifyContractDomain, hashContractsDir } from './src/kernel/hash.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const CAT_FILES = [
  'contracts/README.md',
  'contracts/tokens.json',
  'contracts/i18n/en.json',
  'contracts/adaptive.json',
  'contracts/abi.json',
  'contracts/schema_v1.json',
  'contracts/variances.json',
  'contracts/custom_other.json',
];
const DOMAIN_KEYS = [null, 'tokens_sha256', 'i18n_sha256', 'adaptive_sha256', 'abi_sha256', 'schema_sha256', 'variances_sha256', null];

function computeDomainMatrix() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-cg-replay-'));
  try {
    for (let i = 0; i < CAT_FILES.length; i++) {
      const abs = path.join(tmp, CAT_FILES[i]);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, i === 0 ? '# base\n' : `{"v":1,"c":${i}}\n`, 'utf8');
    }
    const base = hashContractsDir(tmp);
    const matrix = [];
    for (let fc = 0; fc < CAT_FILES.length; fc++) {
      const cls = classifyContractDomain(CAT_FILES[fc]);
      const abs = path.join(tmp, CAT_FILES[fc]);
      const prev = fs.readFileSync(abs, 'utf8');
      fs.writeFileSync(abs, fc === 0 ? '# modified\n' : `{"v":2,"c":${fc}}\n`, 'utf8');
      const next = hashContractsDir(tmp);
      fs.writeFileSync(abs, prev, 'utf8');
      const row = [];
      for (let td = 0; td < 8; td++) {
        let changed;
        if (td === 0) changed = next.contractSha256 !== base.contractSha256;
        else if (td === 7) changed = next.docsSha256 !== base.docsSha256;
        else changed = next.domains[DOMAIN_KEYS[td]] !== base.domains[DOMAIN_KEYS[td]];
        row.push(cls === fc && changed ? 1 : (changed ? 1 : (cls !== fc ? -1 : 0)));
      }
      matrix.push(row);
    }
    // Custom adaptive.contract under contracts/tokens/ must classify as adaptive and isolate tokens_sha256.
    const customRel = 'contracts/tokens/layout.json';
    const customAbs = path.join(tmp, customRel);
    fs.mkdirSync(path.dirname(customAbs), { recursive: true });
    fs.writeFileSync(customAbs, '{"gutter":8}\n', 'utf8');
    const customCfg = { adaptive: { enabled: true, contract: customRel } };
    const cb = hashContractsDir(tmp, customCfg);
    fs.writeFileSync(customAbs, '{"gutter":16}\n', 'utf8');
    const cn = hashContractsDir(tmp, customCfg);
    const customIsolated = (
      classifyContractDomain(customRel, customRel) === 3
      && cn.domains.adaptive_sha256 !== cb.domains.adaptive_sha256
      && cn.domains.tokens_sha256 === cb.domains.tokens_sha256
      && cn.contractSha256 !== cb.contractSha256
    );
    // Explicit [contracts].include opts an unowned file into contractSha256 without churning domain hashes.
    const incCfg = { contracts: { include: ['contracts/custom_other.json'] } };
    const ib = hashContractsDir(tmp, incCfg);
    const otherAbs = path.join(tmp, 'contracts/custom_other.json');
    const prevOther = fs.readFileSync(otherAbs, 'utf8');
    fs.writeFileSync(otherAbs, '{"v":9}\n', 'utf8');
    const inx = hashContractsDir(tmp, incCfg);
    fs.writeFileSync(otherAbs, prevOther, 'utf8');
    const includeOk = (
      inx.contractSha256 !== ib.contractSha256
      && JSON.stringify(inx.domains) === JSON.stringify(ib.domains)
    );
    return { matrix, customIsolated, includeOk };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

const doc = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
const { matrix: domMatrix, customIsolated, includeOk } = computeDomainMatrix();
const divergences = [];
if (!customIsolated) {
  divergences.push({ id: 'custom-adaptive-domain-isolation', action: 'hashContractsDir', expected: true, got: false });
}
if (!includeOk) {
  divergences.push({ id: 'contracts-include-opt-in', action: 'hashContractsDir', expected: true, got: false });
}
for (const v of doc.vectors) {
  const a = v.inputs;
  let got;
  switch (v.tag) {
    case 1: got = varianceEntryVerdict(a[0], a[1], a[2], a[3], a[4], a[5], a[6]); break;
    case 2: got = contractGateDiffVerdict(a[0], a[1], a[2], a[3], a[4]); break;
    case 3: got = consumptionVerdict(a[0], a[1], a[2]); break;
    case 4: got = (a[0] < 0 || a[0] > 7 || a[1] < 0 || a[1] > 7) ? domainHashAffected(a[0], a[1]) : domMatrix[a[0]][a[1]]; break;
    default: throw new Error(`Unknown tag ${v.tag}`);
  }
  if (typeof got !== 'number' || !Number.isInteger(got) || got !== v.expected) {
    divergences.push({ id: v.id, action: v.action, expected: v.expected, got });
  }
}
console.log(JSON.stringify({ total: doc.vectors.length, divergences }));
process.exitCode = divergences.length === 0 ? 0 : 1;
"""


def parse_tz_timestamp(val: object) -> datetime | None:
    if not isinstance(val, str) or not val.strip():
        return None
    s = val.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else None


def verify_vectors_sha() -> Path:
    vec_path = HERE / "vectors.json"
    sha_path = HERE / "vectors.json.sha256"
    receipt_path = HERE / "proof_receipt.json"
    expected = sha_path.read_text(encoding="utf-8").strip().split()[0]
    actual = hashlib.sha256(vec_path.read_bytes()).hexdigest()
    if actual != expected:
        raise RuntimeError(f"vectors.json SHA mismatch: expected {expected}, got {actual}")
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
    hex40 = lambda v: isinstance(v, str) and len(v) == 40 and all(c in "0123456789abcdef" for c in v)
    nc_ids = [x.get("id") for x in ncs if isinstance(x, dict)]
    if (nc_tot != len(ncs) or len(nc_ids) != len(set(nc_ids))
        or not all(isinstance(x, dict) and x.get("caught_by_antt") is True and isinstance(x.get("id"), str) and x["id"] for x in ncs)
        or target.get("oracle_passed") is not True or target.get("zero_proof_escapes") is not True
        or any(not exact_int(receipt.get(k)) or not exact_int(target.get(k)) or receipt.get(k) <= 0 or receipt.get(k) != target.get(k) for k in req_int_keys)
        or not hex64(receipt.get("binary_sha256")) or receipt.get("binary_sha256") != target.get("binary_sha256")
        or target.get("vectors_sha256") != actual
        or not hex40(receipt.get("rattle")) or not hex40(target.get("rattle")) or target.get("rattle") != receipt.get("rattle")
        or target.get("inputs") != receipt.get("inputs") or target.get("vector_count") != vec_len):
        raise RuntimeError("proof_receipt.json disagrees with target.json or vectors.json")
    required_inputs = {"BUILD.bazel", "src/main.rt", "proofs/Lib.antt"}
    rec_inputs = receipt.get("inputs") or {}
    ora_sha = receipt.get("oracle_sha256")
    ora_done = receipt.get("oracle_completed_at")
    vec_frozen = receipt.get("vectors_frozen_at")
    actual_ora_sha = hashlib.sha256((HERE / "oracle.py").read_bytes()).hexdigest()
    if not hex64(ora_sha) or ora_sha != actual_ora_sha or target.get("oracle_sha256") != ora_sha:
        raise RuntimeError("proof_receipt.json oracle_sha256 mismatch or missing")
    dt_ora = parse_tz_timestamp(ora_done)
    dt_vec = parse_tz_timestamp(vec_frozen)
    if dt_ora is None or dt_vec is None or dt_ora > dt_vec:
        raise RuntimeError("proof_receipt.json missing, naive, malformed, or out-of-order oracle_completed_at <= vectors_frozen_at")
    if target.get("oracle_completed_at") != ora_done or target.get("vectors_frozen_at") != vec_frozen:
        raise RuntimeError("proof_receipt.json disagrees with target.json oracle/freeze timestamps")
    if set(rec_inputs.keys()) != required_inputs:
        raise RuntimeError(f"proof_receipt.json inputs mismatch: {sorted(rec_inputs.keys())}")
    rattle_dir = HERE / "rattle" / "spina_contract_guard"
    for rel, rec_sha in rec_inputs.items():
        p = rattle_dir / rel
        if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != rec_sha:
            raise RuntimeError(f"proof_receipt.json input mismatch for {rel}")
    return vec_path


def run_replay(work_root: Path, vec_path: Path) -> tuple[bool, dict]:
    proc = subprocess.run(["node", "--input-type=module", "-e", REPLAY_JS, str(vec_path)], cwd=work_root, capture_output=True, text=True, timeout=60)
    if not proc.stdout.strip():
        return False, {"error": proc.stderr.strip() or f"exit {proc.returncode}"}
    data = json.loads(proc.stdout)
    return proc.returncode == 0 and len(data["divergences"]) == 0, data


def run_mutants(vec_path: Path) -> tuple[int, int, list[dict]]:
    mutants = json.loads((HERE / "mutations.json").read_text(encoding="utf-8"))
    killed = 0
    results = []
    for m in mutants:
        with tempfile.TemporaryDirectory(prefix=f"spina_cgmut_{m['id']}_") as td:
            troot = Path(td)
            shutil.copytree(REPO_ROOT / "src", troot / "src")
            target = (troot / m["file"]).resolve()
            if not target.is_relative_to(troot.resolve()):
                raise RuntimeError(f"Mutant {m['id']}: path escapes temp root: {m['file']}")
            src = target.read_text(encoding="utf-8")
            if src.count(m["old"]) != 1:
                raise RuntimeError(f"Mutant {m['id']}: expected 1 match in {m['file']}")
            target.write_text(src.replace(m["old"], m["new"], 1), encoding="utf-8")
            ok, data = run_replay(troot, vec_path)
            if "divergences" not in data:
                raise RuntimeError(f"Mutant {m['id']}: replay crashed: {data}")
            was_killed = not ok and len(data["divergences"]) > 0
            if was_killed:
                killed += 1
            results.append({"id": m["id"], "file": m["file"], "killed": was_killed, "divergences": len(data.get("divergences", []))})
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
    report: dict = {"target": "spina_contract_guard", "replay_target": "REAL_IMPL"}
    ok = True
    rep_ok, rep_data = run_replay(REPO_ROOT, vec_path)
    report["replay"] = rep_data
    report["replay_ok"] = rep_ok
    ok = ok and rep_ok

    if not args.no_mutate:
        if not rep_ok:
            report["ok"] = False
            report["error"] = "baseline replay failed; refusing to score mutants"
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(f"ERROR: {report['error']}: {rep_data}")
            return 1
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
            if "divergences" in report["replay"] and "total" in report["replay"]:
                print(f"replay (REAL_IMPL): {report['replay']['total'] - len(report['replay']['divergences'])}/{report['replay']['total']} matched (0 divergence={report['replay_ok']})")
            else:
                print(f"replay (REAL_IMPL): ERROR {report['replay'].get('error', report['replay'])}")
        if "mutants_total" in report:
            print(f"mutants: {report['mutants_killed']}/{report['mutants_total']} killed")
            for m in report["mutants"]:
                if not m["killed"]:
                    print(f"  SURVIVED: {m['id']} ({m['file']})")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
