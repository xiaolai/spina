#!/usr/bin/env python3
"""Stage 3 verifier for `spina_journal`:
  1. Verifies frozen `vectors.json.sha256` & reconciles `proof_receipt.json` + `target.json`.
  2. Replays all canonical vectors against REAL Node ESM implementation (0 divergence).
  3. Kills 100% of live source mutants in `mutations.json` against isolated temp copies.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]

REPLAY_JS = r"""
import fs from 'node:fs';
import {
  journalAppendOnlyVerdict,
  obligationClosedByClosure,
  fakeWaiverVerdict,
  changeAccountedVerdict,
} from './src/journal.mjs';

const doc = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
const divergences = [];
for (const v of doc.vectors) {
  const a = v.inputs;
  let got;
  switch (v.tag) {
    case 1: got = journalAppendOnlyVerdict(a[0], a[1], a[2], a[3]); break;
    case 2: got = obligationClosedByClosure(a[0], a[1], a[2], a[3], a[4]); break;
    case 3: got = fakeWaiverVerdict(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]); break;
    case 4: got = changeAccountedVerdict(a[0], a[1], a[2], a[3], a[4]); break;
    default: throw new Error(`Unknown tag ${v.tag}`);
  }
  if (typeof got !== 'number' || !Number.isInteger(got) || got !== v.expected) {
    divergences.push({ id: v.id, action: v.action, expected: v.expected, got });
  }
}
if (divergences.length > 0) {
  console.log(JSON.stringify({ ok: false, vector_count: doc.vectors.length, divergences: divergences.slice(0, 15) }));
  process.exit(1);
}
console.log(JSON.stringify({ ok: true, vector_count: doc.vectors.length, divergences: 0 }));
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_frozen() -> dict:
    vpath = HERE / "vectors.json"
    sha_line = (HERE / "vectors.json.sha256").read_text(encoding="utf-8").strip().split()[0]
    actual = sha256_file(vpath)
    if actual != sha_line:
        raise RuntimeError(f"vectors.json.sha256 mismatch: {actual} != {sha_line}")
    receipt = json.loads((HERE / "proof_receipt.json").read_text(encoding="utf-8"))
    if receipt.get("vectors_sha256") != actual:
        raise RuntimeError("proof_receipt.json vectors_sha256 mismatch")
    if receipt.get("proof_escapes") != 0:
        raise RuntimeError("proof_receipt.json reports non-zero proof_escapes")
    if not receipt.get("oracle_passed"):
        raise RuntimeError("proof_receipt.json reports oracle_passed != true")
    if receipt.get("negative_controls_caught") != receipt.get("negative_controls_total"):
        raise RuntimeError("proof_receipt.json reports uncaught AnTT negative control")
    return receipt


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


def run_replay(work_root: Path) -> tuple[bool, str]:
    proc = subprocess.run(
        [find_node(), "--input-type=module", "-e", REPLAY_JS, str(HERE / "vectors.json")],
        cwd=work_root,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc.returncode == 0, (proc.stdout or proc.stderr).strip()


def run_mutants() -> dict:
    mut_doc = json.loads((HERE / "mutations.json").read_text(encoding="utf-8"))
    muts = mut_doc["mutations"]
    killed = 0
    survivors = []
    for m in muts:
        with tempfile.TemporaryDirectory(prefix=f"spina-j-mut-{m['id']}-") as td:
            dst = Path(td)
            shutil.copytree(REPO_ROOT / "src", dst / "src")
            (dst / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")
            target = dst / m["file"]
            src_text = target.read_text(encoding="utf-8")
            if src_text.count(m["old"]) != 1:
                raise RuntimeError(f"Mutant {m['id']}: expected 1 match in {m['file']}")
            target.write_text(src_text.replace(m["old"], m["new"], 1), encoding="utf-8")
            ok, _ = run_replay(dst)
            if ok:
                survivors.append(m["id"])
            else:
                killed += 1
    return {"total": len(muts), "killed": killed, "survivors": survivors}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-mutate", action="store_true")
    parser.add_argument("--mutants-only", action="store_true")
    args = parser.parse_args()

    verify_frozen()
    out: dict = {"target": "spina_journal", "ok": True}
    if not args.mutants_only:
        ok, msg = run_replay(REPO_ROOT)
        out["replay"] = json.loads(msg) if msg.startswith("{") else {"ok": ok, "raw": msg}
        if not ok:
            out["ok"] = False
    if not args.no_mutate:
        mr = run_mutants()
        out["mutants"] = mr
        if mr["survivors"]:
            out["ok"] = False
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
