# Spina Contracts Blade for Faber (`spina.contracts`)

Thin, zero-dependency, read-only out-of-process Faber plugin (`tier0_ir`, `stdio-jsonrpc`) that inspects and renders Spina contract artifacts under maximum Seatbelt lockdown:

- `permissions: { "fs": "read-packet-only", "network": false, "exec": false }`
- Single self-contained Node ESM entrypoint (`blade.mjs`, zero relative imports, zero subprocesses)
- Strict read-only enforcement (`edit` fails closed with `editUnsupported` — `INV_ZERO_SILENT_MUTATION`)

## Supported Artifact Modes

1. **`spina.review-snapshot.v1`** (`*.spina-review.json`) — verifies canonical `digest_sha256` consistency, enforces presence and boolean `ok` of all 8 `v0.3.1` invariants plus `check.ok`, parses file-scoped errors (`secret-scan`, `Byte-diff drift in generated artifact: <relpath>`) into `code:<relpath>:1-1` anchors, surfaces version skew (`cli != lock`), unprovisioned cells, drift summary, ratchet status, adaptive status, and `variances.json` records.
2. **Official Gate Receipts** (`spina-receipt.json` from `spina gate run --receipt <file>` / `spina check --receipt <file>`) — verifies canonical `digest_sha256`, reconciles `verdict` against `invariant_fail` / `cell_counts.fail` / `unprovisioned_cells`, surfaces `dirty` in inspector metrics (blocking in `release`, advisory in `dev`), shows `invariant_fail` honestly as `>=1 (boolean)` when true (since official receipts carry only a boolean), and lists `unprovisioned_cells` and `renderer_tests`.
3. **Direct Spina Files** (`spina.toml`, `spina.lock`, `spina.ratchet.json`, `contracts/variances.json`) — pure-JS static validation inside Seatbelt (matching Spina v0.3.1 defaults, archetype presence rules, full `spina.lock` hash validation, canonical ratchet schema checks, and variance expiry + `permanent` / `review_by` rules) with an advisory directing you to `spina review-snapshot --open` for live repo-wide verification.

## Install & Verify in Faber

```sh
# 1. Run Faber's 5-hook conformance harness against this blade
faber plugin check integrations/faber-blade --sample /tmp/sample.spina-review.json --json

# 2. Install & trust the blade locally (Faber pins the canonical Merkle directory digest)
faber plugin install integrations/faber-blade --trust --json
```

## Generate & Open a Live Snapshot

```sh
# Emit to a temp snapshot under $TMPDIR/spina-review/<repo-hash>/ and open in Faber Universal Review
# (never dirties a clean Git repo; pass --out <file> to write inside a specific directory)
spina review-snapshot --open

# Or target a specific repo, mode, and output path
spina review-snapshot --dir /path/to/repo --mode release --out /tmp/app.spina-review.json --open --json
```

## Run Unit Tests

```sh
node --test test/review-snapshot.test.mjs integrations/faber-blade/blade.test.mjs
```
