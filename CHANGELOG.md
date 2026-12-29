# Changelog

All notable changes to Spina are documented in this file.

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
- Resolved P0-1..3, P1-1..9, 6 P2 quick wins, and all Round 1 and Round 2 audit findings across `packaging/launcher/spina.c`, `src/abi.mjs`, `src/check*.mjs`, `src/classify.mjs`, `src/gate.mjs`, `src/gen.mjs`, `src/git.mjs`, `src/hash.mjs`, `src/impact.mjs`, `src/journal.mjs`, `src/lexer.mjs`, `src/lifecycle.mjs`, `src/migrate.mjs`, `src/ops.mjs`, and `src/ownership.mjs`.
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
