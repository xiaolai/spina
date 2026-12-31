# Changelog

All notable changes to Spina are documented in this file.

## [0.8.0] - 2026-12-31

Release `v0.8.0` (`#4077`) shipping 10 commits since `v0.7.0` covering Faber Book 3 HIG/UX invariants, per-platform ABI Cargo feature routing, extended DTCG token governance, ownership metadata exclusions, and cross-platform `dispatch-ops` / Windows ABI fixes. Generated code banners remain on `SPINA_GENERATOR_ABI_REV = '1'` (`spina-gen/1`).

### Book 3 Faber & UX Contract Invariants (`#4056`)
- Added optional `[faber]` `INV_HIG_CONFORMANCE` invariant (`src/invariants/faber-hig.mjs`) and UX contract `INV_UX_PARITY` invariant (`src/invariants/ux-parity.mjs`), wired into `spina check`, cell matrix, impact planning, and `review-snapshot`.

### Token Governance & Ownership Exclusions (`#3999`, `#4021`)
- Extended `dtcg-extended` token emitters with `opacity`, `thickness`, and `cornerRadius` groups (`src/emitters/gen-tokens-extended.mjs`, `gen-tokens-render.mjs`).
- Added `[guards] min_token_keys` ratchet (ratcheted on per-platform union) and `forbid_parallel_token_files` enforcement (`src/invariants/consumption.mjs`, `src/invariants/token-sot.mjs`).
- Excluded `contrast-pairs.json`, `palettes/`, schemas, and non-token contrast metadata from `counts.tokens` in `src/invariants/ownership.mjs`.

### ABI & Platform Feature Routing (`#4005`, `#3967`, `a45241c`)
- Added `[abi.platform_features]` configuration (`src/invariants/abi.mjs`, `src/kernel/config-sections.mjs`) with Cargo `--features` forwarding and hard rejection when `wasm32` and host features collide.
- Added PE32+ DLL ABI export inspection, target-scoped Windows MSVC `+crt-static` cdylib linking, and foreign-OS tool probe skipping.

### `dispatch-ops` Matching Fixes (`#3966`, `#3967`, `3e00cd4`, `c96406d`)
- Matched C# generic `Dispatch<T>(` and `DispatchData(`, treated lexer lang `'c'` alongside `'csharp'` for expression-body methods, and classified unqualified `dispatch(...)` calls as bridge adapters while keeping `receiver.dispatch()` as callers.

## [0.7.0] - 2026-12-30

Release `v0.7.0` (`#3851`, following `#3850` / `#3787`) completing Stages 0A, 1, Tier 2, and 2 across Waves `W1A`–`W6B`. Generated code banners stay on `SPINA_GENERATOR_ABI_REV = '1'` (`spina-gen/1`), while `v0.7.0` introduces intentional codegen upgrades (`.resw` `{0}`, pure GTK 4 `@define-color`, compact `xcstrings`, Go GTK 4 scalars). Existing `0.5.x`/`0.6.x` consumer repos fail closed on `upgrade --check` and `INV_SPINA_CLEAN_GEN` until migrated via `spina upgrade` (and `spina upgrade --pin` when `spina.toml` pins `spina_version`).

### Stage 0A — Cross-Platform Emitter Fixes (`#3708`, `#3733`, `#3734`)
- Converted `.resw` printf specifiers to `.NET` `{0}` placeholders with `@` parity checks and escaped mixed braces.
- Emitted pure GTK 4 `@define-color` CSS without `:root` / `--*` custom properties.
- Added `targets.linux = "go"` with package-relative `//go:embed` scanning.
- Added `[renderers.<plat>] i18n_helpers` and Apple `localizedString(forKey:)` consumption matching.

### Wave W1A — i18n Hygiene, Named Placeholder IR & `INV_I18N_PARITY` (`#3788`)
- Stabilized `Localizable.xcstrings` writer by dropping per-key `i18n_sha256` fallback comments (1-key additions change only that key stanza).
- Added opt-in `[i18n] placeholder_style = "named"` neutral `{name}` IR compiling deterministically to Swift, Android XML, `.resw`, and `.po` (zero `%@` leaks in `.po`).
- Added opt-in `[i18n] win_helper = true` emitting `windows/Generated/LocalizedStrings.g.cs` (cached `ResourceLoader` + safe `Format()`).
- Added `INV_I18N_PARITY` covering placeholder multisets, CLDR plurals, RTL bidi checks, untranslated-EN guard + allowlist, locale folders, optional bundle wiring, and Darwin `plutil -lint`.

### Wave W1B — `dtcg-extended` v2, GTK 4 Scalars & Go Adaptive (`#3810`)
- Extended `dtcg-extended` with `contrast-pairs.json` WCAG 2.x contrast validation, `palettes/` discovery, `$meta`/`summary` tolerance, and `compact`/`balanced`/`comfortable` density tier bundles.
- Added typed GTK 4 non-color scalar tokens (`linux/generated/spina_tokens.go` and `linux/generated/spina_tokens.rs`) for explicit `targets.linux = "go" | "rust"`.
- Added Go adaptive emitter (`linux/generated/spina_adaptive.go`) and matching consumption guards.

### Wave W2 — Config Discovery, Scoped Symlinks & Literal Policy (`#3822`)
- Added `--config <path>`, `.spina/spina.toml` auto-discovery, and `[paths] contracts` / `[paths] lock_file` overrides.
- Enforced scoped symlink policy allowing root doc symlinks (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`) while blocking escapes and symlinks inside `contracts/`, `generated/`, and `core/`.
- Externalized secret-scan metadata and removed hardcoded rule names from `src/invariants/check-boundary.mjs`.
- Added `spina literal-policy check|prune|compact` (`src/invariants/literal-policy.mjs`) for compact policy validation and dead-entry pruning.

### Wave W3 — Proof Shards, Receipts Cache, Migrations & `INV_HERMETIC_GATE` (`#3831`)
- Added content-addressed per-capability proof shards (`<4 KB`, zero banned timestamp/`runner_head_sha` keys) and `INV_PROOF_DIFF_BOUNDED` (`<= 32 KB` per proof file/diff) plus `spina proofs check`.
- Added `.spina/cache/receipts.jsonl` keyed by `semantic_signature_sha256` and deterministic projection mode (`spina project --deterministic`).
- Added `spina migrate --from-drift-queue` and `--from-variances-md`.
- Added `INV_HERMETIC_GATE` failing closed on gitignored/untracked/symlinked baselines referenced by `.legion/verification.yaml` or `[evidence_targets]` (warnings when `enforce = false`).
- Refreshed formal Rattle T2 proof in `verification/targets/spina_journal`.

### Wave W4 — Polyglot Symbols, Causal Attribution & Ratchet v2 (`#3832`)
- Added `platform_scaffolding` auto-classification in `src/invariants/ownership.mjs`.
- Added zero-dependency 6-language lexer symbol/import extractor (`src/invariants/lang-symbols.mjs`: Swift, Kotlin, ArkTS, C#, Go, Rust) and `file#Symbol` causal anchors in `src/invariants/classify.mjs`.
- Added opt-in `[guards] ratchet_mode = "v2"` with formatting-invariant structural metrics and type/extension cluster anti-evasion.
- Refreshed formal Rattle T2 proof in `verification/targets/spina_invariants`.

### Wave W5 — ABI Strictness, PR Mode, Runtime Floors & Layer Boundaries (`#3836`)
- Added `spina abi verify --strict-platforms` with granular exit codes (`0`/`2`/`3`), `native_port` ABI mode, `browser-mv3`/`cli` surfaces, and optional committed `contracts/abi-index.json` (`spina abi build --emit-index`).
- Added `contracts/dispatch_ops.json` (`INV_DISPATCH_OPS_PARITY`) and `contracts/capabilities.json` ledger support wired into `INV_EVIDENCE_COVERAGE`.
- Added `spina check --mode pr` (fail-closed on `UNPROVISIONED` required platforms).
- Added `[runtime_floors]` (`contracts/runtime-floors.json`, `INV_RUNTIME_FLOORS`) and cross-layer `authoritative_layer` + `required_registry_targets` (`INV_ARCH_BOUNDARIES`).

### Wave W6A — `RepoContext`, Faber Export, `--max-errors` & Regression Corpus (`#3839`)
- Added shared `RepoContext` (`src/kernel/context.mjs`) with optional `.spina/cache/context-v1.json` caching (`--no-cache | --write-cache`), `ast_cache`, and batched `checkHermeticGate`.
- Added `--max-errors <N> | --full` parity on `ownership`, `drift`, and `abi verify`.
- Added `spina export --format faber-tokens [--out <file>] --json`.
- Added 9-case historical bug regression corpus (`test/regression-corpus/historical-bugs.test.mjs`, `test/w6a-regression-corpus.test.mjs`).

### Wave W6B — Modular Architecture & In-Process Test Runner (`#3843`)
- Reorganized flat `src/*.mjs` into modular `src/{kernel,emitters,invariants,proofs,cli}/` with zero shims and split all modules under 1,000 LOC (67 `.mjs` files across `bin/` + `src/`, max 927 LOC).
- Updated all 5 Rattle verification target paths and re-proved oracles on the remote Linux prover host.
- Converted CLI subprocess test spawns to in-process `runCommand(argv, io)` via `src/cli/main.mjs`.

## [0.6.0] - 2026-12-30

### Phase 0 — Multi-Modality, UI/UX Bookkeeping Schema & Token SoT (`#3464`)
- Added `tui` as the 8th platform target alongside explicit `modality` (`gui | web | tui | headless`), emitting `tui/generated/spina_tokens.go` with TUI-exempt token groups (`blur`, `shadow`, `elevation`, `radius`, `easing`, `raster_icon`).
- Added opt-in UI/UX bookkeeping schema (`[ownership]`, `[journal]`, `[governance]`) with 5 taxonomy categories, closed 6-value `os_boundary` enum, SLA tiers, and variance governance defaults.
- Added `dtcg-extended` token format, locked `[ui_spec.compilers.<id>]` entries, and `INV_SINGLE_TOKEN_SOT` enforcement.
- Hardened compiler outputs, impact scheduling, native `var()` font fallback, and clean `0.5.0` non-opted-in compatibility.

### Phase 1 — Ownership, Reverse Graph, 4-Stage Classify & Causal Journal (`#3465`)
- Implemented opt-in 5-kind ownership manifests (`files`, `tokens`, `i18n`, `routes`, `capabilities`) and `INV_UI_OWNERSHIP_COMPLETE`.
- Added bundled TypeScript + CSS reverse import graph (`fanout_cap=5`) and 4-stage `spina classify --base <ref>` normalizer (lexer, TS, CSS, XML, PO).
- Implemented immutable append-only causal journal under `.spina/journal/` (`record`, `project`, `drift`, `migrate`) with `INV_JOURNAL_APPEND_ONLY`, `INV_UI_CHANGE_ACCOUNTED`, and `INV_NO_FAKE_WAIVER`.
- Added formal Rattle T2 target `verification/targets/spina_journal` (0 escapes, 10/10 mutants killed) and lexer / secret-scan performance improvements.

### Pre-v0.6.0 Codebase Audit & Hardening (`#3624`)
- Resolved P0-1..3, P1-1..9, 6 P2 quick wins, and all Round 1 and Round 2 audit findings across `packaging/launcher/spina.c` and the pre-W6B `src/*.mjs` layout (`abi.mjs`, `check*.mjs`, `classify.mjs`, `gate.mjs`, `gen.mjs`, `git.mjs`, `hash.mjs`, `impact.mjs`, `journal.mjs`, `lexer.mjs`, `lifecycle.mjs`, `migrate.mjs`, `ops.mjs`, `ownership.mjs`).
- Hardened `0.5.x -> 0.6.x` legacy banner compatibility and strict prerelease semver gating.
- Added regression coverage in `test/audit-3624-regressions.test.mjs` and updated `README.md` with the 14 invariants and UI/UX bookkeeping commands.

### Stage 0 Systemic Cross-Project Fixes (`#3645`, Decision `#537`)
- Made `[i18n] go_embed` default to `false` (explicit opt-in) so Go-specific `embed.go` is not emitted into non-Go Linux gettext projects (Decision `#537`).
- Applied systemic fixes across `INV_SINGLE_TOKEN_SOT` (opt-in behavior when `tokens = "none"` and multi-palette buckets), `cell-matrix`, secret-scan, ownership, `upgrade`, `drift`, banners, and `--max-errors` handling.
- Added regression coverage in `test/stage0-3645.test.mjs`.

### Patch Fix Included Since `v0.5.0` (`#3456`)
- Excluded proved `#[cfg(test)]` Rust `src` test modules from ABI surface hashing (`0.5.1` bump, rolled into `0.6.0`).

## [0.5.0] - 2026-12-27
- Domain-scoped `contracts/` hashing and ABI freshness v2 (`#3378`).
- `spina impact` and `spina check --changed-only`.
- Non-Rust Linux targets (`linux = "rust" | "ts" | "none"`) and `generated/manifest.json`.
- Portable POSIX launcher (`packaging/launcher/spina.sh`) and patch-stable `lock_schema_version = 2`.
