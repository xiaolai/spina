#!/usr/bin/env python3
"""Independent Python oracle for `spina_contract_guard` (INV_ORACLE_BEFORE_FREEZE).
Modes:
  --binary <path>  Validate compiled Rattle binary BEFORE freezing vectors.json.
  --impl           Validate REAL Node ESM implementation in src/invariants/contract-guard.mjs.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]


def expected_variance_entry_verdict(
    schema_ok: int,
    dup_id: int,
    path_scoped: int,
    file_exists: int,
    permanent: int,
    date_valid: int,
    not_expired: int,
) -> int:
    if schema_ok != 1 or dup_id > 0 or permanent > 1:
        return 1
    if path_scoped != 1:
        return 2
    if file_exists != 1:
        return 3
    if permanent == 0:
        if date_valid != 1:
            return 4
        if not_expired != 1:
            return 5
    return 0


def expected_contract_gate_diff_verdict(
    ui_touched: int,
    semantic_contract_changed: int,
    lock_updated: int,
    variance_covers_all: int,
    valid_trailer: int,
) -> int:
    if ui_touched == 0:
        return 0
    if semantic_contract_changed == 1 and lock_updated == 1:
        return 1
    if variance_covers_all == 1:
        return 2
    if valid_trailer == 1:
        return 3
    return 4


def expected_consumption_verdict(mode: int, policy: int, ref_count: int) -> int:
    if mode > 1 or policy > 2:
        return 1
    if policy == 0:
        return 1 if mode == 1 else 2
    if ref_count > 0:
        return 0
    if policy == 1 and mode == 0:
        return 3
    return 1


def expected_domain_hash_affected(file_cat: int, target_domain: int) -> int:
    if file_cat > 7 or target_domain > 7:
        return 0
    if file_cat == 0:
        return 1 if target_domain == 7 else 0
    if file_cat == 7:
        return 0
    if target_domain == 0:
        return 1
    if target_domain == 7:
        return 0
    if file_cat == target_domain:
        return 1
    return 0


SCENARIOS: list[tuple[str, int, list[int], int]] = [
    # Tag 1: all valid/invalid variance decision paths + non-binary guards (100% of frozen vectors)
    *[
        (f"var_{s}{d}{ps}{fe}{pm}{dv}{ne}", 1, [s, d, ps, fe, pm, dv, ne], expected_variance_entry_verdict(s, d, ps, fe, pm, dv, ne))
        for s in (0, 1) for d in (0, 1) for ps in (0, 1) for fe in (0, 1) for pm in (0, 1) for dv in (0, 1) for ne in (0, 1)
        if not (s == 0 and (d or ps or fe or pm or dv or ne)) and not (d == 1 and (ps or fe or pm or dv or ne))
    ],
    ("var_dup_id_nonbin", 1, [1, 2, 1, 1, 0, 1, 1], expected_variance_entry_verdict(1, 2, 1, 1, 0, 1, 1)),
    ("var_schema_nonbin", 1, [2, 0, 1, 1, 1, 0, 0], expected_variance_entry_verdict(2, 0, 1, 1, 1, 0, 0)),
    ("var_perm_nonbin", 1, [1, 0, 1, 1, 2, 1, 1], expected_variance_entry_verdict(1, 0, 1, 1, 2, 1, 1)),
    ("var_scoped_nonbin", 1, [1, 0, 2, 1, 1, 0, 0], expected_variance_entry_verdict(1, 0, 2, 1, 1, 0, 0)),
    ("var_exists_nonbin", 1, [1, 0, 1, 2, 1, 0, 0], expected_variance_entry_verdict(1, 0, 1, 2, 1, 0, 0)),
    ("var_date_nonbin", 1, [1, 0, 1, 1, 0, 2, 1], expected_variance_entry_verdict(1, 0, 1, 1, 0, 2, 1)),
    ("var_exp_nonbin", 1, [1, 0, 1, 1, 0, 1, 2], expected_variance_entry_verdict(1, 0, 1, 1, 0, 1, 2)),
    ("var_dup_id_all_ones", 1, [1, 1, 1, 1, 1, 0, 0], expected_variance_entry_verdict(1, 1, 1, 1, 1, 0, 0)),
    ("var_dup_id_zeros", 1, [1, 1, 0, 0, 0, 0, 0], expected_variance_entry_verdict(1, 1, 0, 0, 0, 0, 0)),
    ("var_schema_bad_perm", 1, [0, 0, 1, 1, 1, 0, 0], expected_variance_entry_verdict(0, 0, 1, 1, 1, 0, 0)),
    ("var_schema_bad_temp", 1, [0, 0, 1, 1, 0, 1, 1], expected_variance_entry_verdict(0, 0, 1, 1, 0, 1, 1)),
    # Tag 2: exhaustive 32-row truth table for binary inputs + non-binary guards
    *[
        (f"gate_{u}{s}{l}{v}{t}", 2, [u, s, l, v, t], expected_contract_gate_diff_verdict(u, s, l, v, t))
        for u in (0, 1) for s in (0, 1) for l in (0, 1) for v in (0, 1) for t in (0, 1)
    ],
    ("gate_multi_ui_uncontracted", 2, [5, 0, 0, 0, 0], expected_contract_gate_diff_verdict(5, 0, 0, 0, 0)),
    ("gate_multi_ui_sem_only", 2, [3, 1, 0, 0, 0], expected_contract_gate_diff_verdict(3, 1, 0, 0, 0)),
    ("gate_nonbin_sem", 2, [1, 2, 1, 0, 0], expected_contract_gate_diff_verdict(1, 2, 1, 0, 0)),
    ("gate_nonbin_lock", 2, [1, 1, 2, 0, 0], expected_contract_gate_diff_verdict(1, 1, 2, 0, 0)),
    ("gate_nonbin_var", 2, [1, 0, 0, 2, 0], expected_contract_gate_diff_verdict(1, 0, 0, 2, 0)),
    ("gate_nonbin_trailer", 2, [1, 0, 0, 0, 2], expected_contract_gate_diff_verdict(1, 0, 0, 0, 2)),
    ("gate_nonbin_lock_var_no_trailer", 2, [1, 1, 2, 2, 0], expected_contract_gate_diff_verdict(1, 1, 2, 2, 0)),
    ("gate_nonbin_sem_trailer", 2, [1, 2, 1, 0, 2], expected_contract_gate_diff_verdict(1, 2, 1, 0, 2)),
    ("gate_nonbin_all_twos", 2, [1, 2, 2, 2, 2], expected_contract_gate_diff_verdict(1, 2, 2, 2, 2)),
    # Tag 3: exhaustive consumption matrix + out-of-range guards
    *[
        (f"cons_m{m}_p{p}_r{r}", 3, [m, p, r], expected_consumption_verdict(m, p, r))
        for m in (0, 1, 2) for p in (0, 1, 2, 3) for r in (0, 1, 5)
    ],
    # Tag 4: exhaustive 8x8 domain matrix + out-of-range guards
    *[
        (f"dom_f{f}_d{d}", 4, [f, d], expected_domain_hash_affected(f, d))
        for f in range(8) for d in range(8)
    ],
    ("dom_f_oob", 4, [8, 0], expected_domain_hash_affected(8, 0)),
    ("dom_d_oob", 4, [1, 8], expected_domain_hash_affected(1, 8)),
]

IMPL_JS = r"""
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { varianceEntryVerdict, contractGateDiffVerdict, consumptionVerdict, domainHashAffected } from './src/invariants/contract-guard.mjs';
import { classifyContractDomain, hashContractsDir } from './src/kernel/hash.mjs';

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
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'spina-cg-dom-'));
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
    // Custom adaptive.contract under contracts/tokens/ must stay isolated in adaptive_sha256.
    const customRel = 'contracts/tokens/layout.json';
    const customAbs = path.join(tmp, customRel);
    fs.mkdirSync(path.dirname(customAbs), { recursive: true });
    fs.writeFileSync(customAbs, '{"gutter":8}\n', 'utf8');
    const customCfg = { adaptive: { enabled: true, contract: customRel } };
    const cb = hashContractsDir(tmp, customCfg);
    fs.writeFileSync(customAbs, '{"gutter":16}\n', 'utf8');
    const cn = hashContractsDir(tmp, customCfg);
    if (
      classifyContractDomain(customRel, customRel) !== 3
      || cn.domains.adaptive_sha256 === cb.domains.adaptive_sha256
      || cn.domains.tokens_sha256 !== cb.domains.tokens_sha256
      || cn.contractSha256 === cb.contractSha256
    ) {
      throw new Error('custom adaptive.contract domain isolation violated');
    }
    return matrix;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

const domMatrix = computeDomainMatrix();
const cases = JSON.parse(process.argv[1]);
const out = cases.map(([tag, a]) => {
  switch (tag) {
    case 1: return varianceEntryVerdict(a[0], a[1], a[2], a[3], a[4], a[5], a[6]);
    case 2: return contractGateDiffVerdict(a[0], a[1], a[2], a[3], a[4]);
    case 3: return consumptionVerdict(a[0], a[1], a[2]);
    case 4: {
      const [fc, td] = a;
      if (fc < 0 || fc > 7 || td < 0 || td > 7) return domainHashAffected(fc, td);
      return domMatrix[fc][td];
    }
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
        if type(actual) is int and actual == exp:
            passed += 1
        else:
            failures.append({"scenario": name, "tag": tag, "inputs": inp, "expected": exp, "got": actual})
    if len(got) != len(SCENARIOS):
        failures.append({"scenario": "count_mismatch", "expected": len(SCENARIOS), "got": len(got)})
    rep = {
        "target": "spina_contract_guard",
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
