# Spina

A CLI for multi-platform pure-native apps (zero runtime dependencies in shipped apps; bundles pure-JS TypeScript 5.9.3 parser, Apache-2.0, for static AST consumption checks). It generates design tokens, i18n catalogs, typed defaults, C-ABI bridge stubs, and adaptive foldable layout specs from one set of JSON contracts — and fails closed in CI when anything drifts.

Requires Node.js `>= 20`.

## Install

```sh
brew install xiaolai/tap/spina
```

## Quick Start

```sh
spina init myapp --adaptive
spina gen
spina check --mode dev
```

## Commands

- **Scaffold & adopt:** `init <name>`, `adopt [--dry-run|--write]`, `platform list|add|remove` (alias: `add-platform`), `adaptive init|status`.
- **Codegen & inspection:** `gen [--check] [--dry-run]`, `diff`, `status`, `doctor`, `upgrade [--check] [--dry-run] [--pin]`, `review-snapshot [--mode dev|release] [--out <file>] [--open]`.
- **Checks & gates:** `check [--mode dev|release] [--changed-only] [--base <ref>] [--head <ref>] [--only <csv>] [--explain]`, `impact --base <ref> [--head <ref>]`, `ratchet init|status|tighten`, `gate run|diff|install-hooks|init-ci`, `ledger [--limit <N>]`, `evidence status`, `abi build|verify [--require <csv>]`.
- **UI/UX bookkeeping (opt-in via `[ownership]` / `[journal]`):** `ownership`, `classify --base <ref>`, `record --base <ref> --summary "..."`, `project [--write-cache]`, `drift [--emit-worklist] [--mode dev|release]`, `migrate (--from-mochie-ledger | --from-capability-ledger) [--dry-run|--write]`.

## Invariants (zero `--skip-*` flags)

1. `INV_SPINA_CLEAN_GEN` — byte-exact regen, `spina.lock` verification, no forked generators.
2. `INV_SINGLE_TOKEN_SOT` — single canonical token source + locked `[ui_spec.compilers.<id>]` entries.
3. `INV_NO_SILENT_SKIP` — explicit `PASS | FAIL | NOT_APPLICABLE | UNPROVISIONED` cell matrix (`release` fails on `UNPROVISIONED`).
4. `INV_ONE_OWNER_RATCHET` — single `core`/`shell` owner, store LOC ceilings, Go DAG check, monotonic ratchet.
5. `INV_RT_AND_WIRING_ISOLATION` — real-time safety, wiring reachability, shell purity, zero raw loopback URLs.
6. `INV_PLATFORM_BOUNDARY_AND_FAST_LOOP` — macOS TCC isolation, prebuilt digest checks, HarmonyOS `@Sendable` DTOs, brand/secret scans.
7. `INV_ADAPTIVE_NO_DEVICE_HARDCODE` — blocks device-model hardcoding across UI surfaces when `[adaptive]` is enabled.
8. `INV_VARIANCE_HONESTY` — strict schema and expiry enforcement for `contracts/variances.json`.
9. `INV_CONTRACT_CONSUMPTION` — verifies generated artifacts are consumed by non-test platform code.
10. `INV_EVIDENCE_COVERAGE` — executable evidence receipts when `contracts/coverage.json` / `[evidence_targets]` is enabled.
11. `INV_UI_OWNERSHIP_COMPLETE` — opt-in 5-kind ownership closure (`files`, `tokens`, `i18n`, `routes`, `capabilities`).
12. `INV_JOURNAL_APPEND_ONLY` — opt-in immutable append-only `.spina/journal/` history (`--base` required in `release`/`strict`).
13. `INV_UI_CHANGE_ACCOUNTED` — opt-in diff-to-journal accounting (`--base` required in `release`/`strict`).
14. `INV_NO_FAKE_WAIVER` — blocks banned waiver trailers (`Parity-Scope:`, `Spina-Scope:`, `os_hig_only:`) and invalid `platform_variance` events.

Note: `spina gate run --mode release` and `--run-evidence` / `--run-renderers` execute repository-configured shell commands; run them only on trusted repositories.

## Brownfield Layouts

Map existing monorepo folders without moving code via optional `[paths]` in `spina.toml`:

```toml
[paths]
apple = "apps/apple"
android = "apps/android"
harmony = "apps/harmonyos"
windows = "apps/desktop/windows-winui"
linux = "apps/desktop/linux"
web = "apps/web"
```

## License

MIT © Xiaolai Li
