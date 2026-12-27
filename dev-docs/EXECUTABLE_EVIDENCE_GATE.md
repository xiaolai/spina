# Executable Surface Coverage & Artifact-Bound Evidence Gate (`xiaolai/spina#1`)

## Goal
Close the three false-green release-gate paths identified in `xiaolai/spina#1` using the smallest, strictly app-agnostic extension of existing Spina facilities (`spina.toml`, `spina.lock`, `abi-verified.json`, `check`, `gate run`, `status`, `ledger`):

1. **Executable Coverage Mapping (`contracts/coverage.json`)**: Connects declared capability IDs to explicit project-owned target IDs defined in `spina.toml`, with per-scope applicability (`platform`, `variant`, `supported`, `reason`, `evidence_level`: `fixture` | `native`). Shared targets may cover multiple capability IDs; optional/unsupported platforms are explicit.
2. **Scoped Execution & Receipt Verification (`[evidence_targets.<id>]`)**: Executes only explicitly configured project-owned commands in `spina.toml` (never inferred or executed from docs/comments) OR verifies exact-matching existing receipts. Distinguishes `pass`, `fail`, `skipped`, `unavailable`, and `inconclusive`; only required `pass` satisfies a strict release gate.
3. **Exact Artifact Binding (Fail-Closed)**: Every receipt entry binds `repo_sha`, `tree_sha`, `project_root`, `dirty`, `contract_sha256` (includes `contracts/coverage.json`), `generated_sha256` (live-checked against `spina.lock`), `abi_digest_sha256` (live `verifyAbi` digest when `cabi-bytes` applies), `command_sha256`, `target_env` (`os`, `arch`, `node_version`, `spina_version`, probed `tools`), and declared `artifact_hashes`. Any stale, missing, tampered, wrong-platform, incomplete, mismatched, or unverified ABI cache evidence is rejected fail-closed. No circular receipt/hash dependencies and no self-attested success booleans.
4. **Honest Ledger & Opt-In Ratchet**: Reports `declared`, `implemented`, `fixture-verified`, `native-verified`, and `unsupported` per capability and scope with `evidence_refs` and concrete `gaps`. Contract cleanliness or fixture passes never promote a capability to `native-verified`.

## Strict Opt-In & Migration Path
- **`legacy`** (no `contracts/coverage.json` and no `[evidence] strict = true`): `INV_EVIDENCE_COVERAGE` reports `NOT_APPLICABLE`, existing commands/receipts stay unchanged, and `coverage.strict_coverage` is always `false`.
- **`ratchet`** (`contracts/coverage.json` with `"strict": false`): validates schema, references, tampered receipts, and unverified ABI caches fail-closed, surfaces coverage gaps honestly without blocking legacy migrations, and keeps `coverage.strict_coverage = false`.
- **`strict`** (`contracts/coverage.json` with default `"strict": true`, or `[evidence] strict = true` in `spina.toml`): rejects missing `contracts/coverage.json`, unmapped required capabilities, unknown/doc-only targets, unexecuted/skipped/unavailable/inconclusive/failing required targets, and stale/tampered/wrong-platform/unverified-ABI receipts. `coverage.strict_coverage` is `true` only when every required capability achieves its required level with verified exact-input receipts.

## Schema Summary

### `spina.toml`
```toml
[evidence]
strict = true

[evidence_targets.settings-order-probe]
command = "node probes/check-settings-order.mjs"
platform = "web"
variant = "default"
scope = "native"            # "fixture" | "native"
os = ["darwin", "linux"]    # optional host OS restriction
artifacts = ["web/app.js"]  # optional repo-relative non-contracts files
tool_probes = ["node"]      # optional executable names probed via --version
require_abi = false         # optional; true requires live verified cabi-bytes ABI
result_mode = "exit"        # "exit" (default) | "json" ({ status, reason? })
timeout_sec = 300           # optional integer 1..3600
```

### `contracts/coverage.json`
```json
{
  "schema_version": 1,
  "strict": true,
  "unsupported_platforms": [
    { "platform": "windows", "reason": "Windows shell not shipped in v1" }
  ],
  "capabilities": [
    {
      "id": "settings.sections.order",
      "surface": "settings.sections",
      "required": true,
      "implemented": true,
      "evidence_level": "native",
      "scopes": [
        { "platform": "web", "variant": "default", "supported": true, "targets": ["settings-order-probe"] },
        { "platform": "windows", "supported": false, "reason": "Windows shell not shipped in v1" }
      ]
    }
  ]
}
```

## CLI Surface
- `spina check [--mode dev|release] [--evidence-receipts <file>] [--json]` — read-only validation of `contracts/coverage.json`, target mappings, ABI cache freshness, and optional receipt verification (`release` + `strict` fails closed without passing exact-input receipts).
- `spina gate run [--mode dev|release] [--run-evidence] [--evidence-receipts <file>] [--receipt <file>] [--json]` — runs configured `[evidence_targets.*]` in `release` or `--run-evidence` mode; verify-only when `--evidence-receipts` is supplied without `--run-evidence` (stale/wrong-platform/tampered receipts fail closed rather than silently re-running); binds `evidence_targets` and `coverage` into the canonical-digest-signed receipt only when opted in.
- `spina evidence status [--evidence-receipts <file>] [--dir <p>] [--json]` — read-only capability ledger reporting `declared`, `implemented`, `fixture-verified`, `native-verified`, `unsupported`, `evidence_refs`, and `gaps`.
- `spina status [--json]` — includes compact `coverage` summary (`mode`, `strict_coverage`, `counts`).
- `spina ledger [--limit <N>] [--dir <p>] [--json]` — tracks `contracts/coverage.json` alongside `spina.lock` and `spina.ratchet.json`.

## Non-Circularity & Fail-Closed Guarantees
- Receipts are written outside `contracts/` (refused inside `contracts/`), and `digest_sha256` covers the receipt body excluding `digest_sha256`.
- `contracts/coverage.json` is hashed into `contract_sha256`, so changing coverage mappings invalidates prior receipts.
- `generated_sha256` hashes `spina.lock`'s sorted generated output map after verifying every managed file on disk matches `spina.lock` (excludes `generated/abi-verified.json` and receipts).
- For `inproc` + `cabi-bytes` repos, any existing `generated/abi-verified.json` is verified via `verifyAbi`; stale, tampered, symlinked, wrong-platform, or incomplete ABI caches fail closed even if a target sets `require_abi = false`.
- Pre- and post-execution `gitState` checks verify `repo_sha`, `tree_sha`, `project_root`, and cleanliness (`release` fails closed if a target moves HEAD or dirties the working tree).
