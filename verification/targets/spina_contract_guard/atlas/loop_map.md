# Spina Contract Guard Atlas (spina_contract_guard)

- Functions proved: **4** (`56` ensures clauses, **0** escapes)
- Oracle scenarios passed BEFORE freeze: **188/188**
- AnTT negative controls caught: **8/8**
- Canonical vectors frozen: **187** (`aa1eea20e66254a2...`)

## Escalation Matrix & Invariants

| Tag | Function | Invariant | Key Fail-Closed Guarantee |
| --- | --- | --- | --- |
| 1 | `variance_entry_verdict` | `INV_VARIANCE_HONESTY` | Rejects bad schema, dup ID, unscoped/wildcard path, missing file, bad ISO date, expired non-permanent entry |
| 2 | `contract_gate_diff_verdict` | Contract-First Diff Gate | Requires semantic contract diff **and** updated lock, or full valid variance coverage, or explicit audit trailer |
| 3 | `consumption_verdict` | `INV_CONTRACT_CONSUMPTION` | Release mode (`mode=1`) fails closed on `UNPROVISIONED` or `ref_count=0` (even under `warn`) |
| 4 | `domain_hash_affected` | Domain Hash Isolation | `*.md` (`file_cat=0`) affects only `docs_sha256` (`7`); `OTHER` (`7`) & `VARIANCES` (`6`) never churn `1..5` |
