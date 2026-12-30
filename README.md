# Spina

A zero-runtime-dep CLI for multi-platform pure-native apps (bundles pure-JS TypeScript 5.9.3, Apache-2.0, for static AST consumption checks). It generates design tokens (`dtcg` / `dtcg-extended`), i18n catalogs, typed defaults, C-ABI bridge stubs, and adaptive foldable layout specs from one set of JSON contracts — and fails closed in CI when anything drifts.

Requires Node.js `>= 20`. Source layout is modularized under `src/{kernel,emitters,invariants,proofs,cli}/` with thin CLI entrypoint `bin/spina.mjs` (`runCommand(argv, io)`).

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

Pass `--config <path>` to target a custom config file; Spina also auto-discovers `.spina/spina.toml` when root `spina.toml` is absent.

## Commands

- **Scaffold & adopt:** `init <name>`, `adopt [--dry-run|--write]`, `platform list|add|remove` (alias: `add-platform`), `adaptive init|status`.
- **Codegen & export:** `gen [--check] [--dry-run]`, `export --format faber-tokens [--out <file>]`, `diff`, `status`, `doctor`, `upgrade [--check] [--dry-run] [--pin]`, `review-snapshot [--mode dev|pr|release] [--out <file>] [--open]`.
- **Checks & gates:** `check [--mode dev|pr|release] [--changed-only] [--base <ref>] [--head <ref>] [--only <csv>] [--max-errors <N> | --full] [--no-cache | --write-cache] [--explain]`, `impact --base <ref> [--head <ref>]`, `ratchet init|status|tighten`, `gate run|diff|install-hooks|init-ci`, `ledger [--limit <N>]`, `evidence status`, `proofs check [--base <ref>] [--head <ref>]`, `literal-policy check|prune|compact`, `abi build [--emit-index] | verify [--require <csv>] [--strict-platforms] [--index <file>] [--max-errors <N> | --full]`.
- **UI/UX bookkeeping (opt-in via `[ownership]` / `[journal]`):** `ownership [--max-errors <N> | --full]`, `classify --base <ref>`, `record --base <ref> --summary "..."`, `project [--deterministic] [--write-cache]`, `drift [--emit-worklist] [--mode dev|release] [--max-errors <N> | --full]`, `migrate (--from-mochie-ledger <path> | --from-capability-ledger <path> | --from-drift-queue <path> | --from-variances-md <path>) [--dry-run|--write]`.

`spina abi verify` returns exit code `0` on pass, `2` on missing/stale/invalid manifest or config error, and `3` when required platforms (via `--require` or `--strict-platforms`) are missing or unprovisioned.

## Invariants (zero `--skip-*` flags)

1. `INV_SPINA_CLEAN_GEN` — byte-exact regen, `spina.lock` verification, no forked generators.
2. `INV_SINGLE_TOKEN_SOT` — single canonical token source, `contrast-pairs.json` WCAG checks, locked `[ui_spec.compilers.<id>]` entries.
3. `INV_ONE_OWNER_RATCHET` — single `core`/`shell` owner, store LOC ceilings, Go DAG check, monotonic ratchet (`v1` or opt-in `v2` structural clusters).
4. `INV_RT_AND_WIRING_ISOLATION` — real-time safety, wiring reachability, shell purity, zero raw loopback URLs.
5. `INV_PLATFORM_BOUNDARY_AND_FAST_LOOP` — macOS TCC isolation, prebuilt digest checks, HarmonyOS `@Sendable` DTOs, context-aware secret/brand scans.
6. `INV_ADAPTIVE_NO_DEVICE_HARDCODE` — blocks device-model hardcoding across UI surfaces when `[adaptive]` is enabled.
7. `INV_VARIANCE_HONESTY` — strict schema and expiry enforcement for `contracts/variances.json`.
8. `INV_CONTRACT_CONSUMPTION` — verifies generated artifacts are consumed by non-test platform code (including `[renderers.<plat>] i18n_helpers`).
9. `INV_I18N_PARITY` — placeholder multisets (with opt-in `{name}` IR), CLDR plurals, RTL bidi checks, untranslated-EN guard + allowlist, locale folders, optional bundle wiring, Darwin `plutil -lint`.
10. `INV_DISPATCH_OPS_PARITY` — verifies `contracts/dispatch_ops.json` ops are wrapped and consumed by non-test platform callers.
11. `INV_RUNTIME_FLOORS` — checks platform manifest minimum versions against `contracts/runtime-floors.json`.
12. `INV_ARCH_BOUNDARIES` — enforces `authoritative_layer` (`core` / `kernel` / `shell`) ownership and `required_registry_targets` route closure.
13. `INV_UI_OWNERSHIP_COMPLETE` — opt-in 5-kind ownership closure (`files`, `tokens`, `i18n`, `routes`, `capabilities`) with `platform_scaffolding` auto-classification.
14. `INV_JOURNAL_APPEND_ONLY` — opt-in immutable append-only `.spina/journal/` history (`--base` required in `release`/`strict`).
15. `INV_UI_CHANGE_ACCOUNTED` — opt-in diff-to-journal accounting with `file#Symbol` causal attribution.
16. `INV_NO_FAKE_WAIVER` — blocks banned waiver trailers (`Parity-Scope:`, `Spina-Scope:`, `os_hig_only:`) and invalid `platform_variance` events.
17. `INV_PROOF_DIFF_BOUNDED` — `<4 KB` per-capability proof shards (no timestamps or `runner_head_sha`) and `<= 32 KB` proof file/diff cap.
18. `INV_HERMETIC_GATE` — flags gitignored, untracked, or symlinked baselines referenced by `.legion/verification.yaml` or `[evidence_targets]` (warns as `UNPROVISIONED` in dev when `enforce = false`; fails closed when enforced).
19. `INV_EVIDENCE_COVERAGE` — executable evidence receipts when `contracts/coverage.json`, `contracts/capabilities.json`, or `[evidence_targets]` is enabled.
20. `INV_NO_SILENT_SKIP` — explicit `PASS | FAIL | NOT_APPLICABLE | UNPROVISIONED` cell matrix (`pr` and `release` fail on `UNPROVISIONED` required cells).

Note: `spina gate run --mode release` and `--run-evidence` / `--run-renderers` execute repository-configured shell commands; run them only on trusted repositories.

## Brownfield Layouts

Map existing monorepo folders without moving code via optional `[paths]` in `spina.toml` or `.spina/spina.toml`:

```toml
[paths]
contracts = "core/contracts"
lock_file = ".spina/spina.lock"
apple = "apps/apple"
android = "apps/android"
harmony = "apps/harmonyos"
windows = "apps/desktop/windows-winui"
linux = "apps/desktop/linux"
web = "apps/web"
```

## License

MIT © Xiaolai Li
