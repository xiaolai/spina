# Spina

**Spina** is a Day-1 multi-platform pure-native **Contract, Codegen & Guard Kit** with zero runtime dependency in shipped apps. It sits cleanly alongside **Faber** (icons, HIG/asset audits, visual verification) and **Rattleon** (formal proofs, differential replay, live mutant kill).

## Commands

- `spina init --archetype inproc|daemon` — scaffold a Day-1 pure-native multi-platform workspace with `contracts/`, guard rules, and archetype wiring.
- `spina gen` — compile deterministic single-source contracts (`tokens`, `i18n`, `schema-defaults`, `protocol`, `abi-matrix`) to native targets (Apple, Android, HarmonyOS, Windows, Linux, Web).
- `spina check` — run static architectural guards (`brand`, `leak`, `dag`, `raw-url`, `ffi-coverage`, `rt-audio`, `token-drift`, `i18n-parity`, `file-size <= 1,000 LOC`).

## Archetypes

1. **Shared Spine (`spina-core`)** — canonical `contracts/{surfaces,version,tokens,i18n,schema_v1}.json`, domain-partitioned pure Rust reducers, and static parity/hygiene guards.
2. **`inproc` (`spina-inproc`)** — headless Rust core + flat `cbindgen` C-ABI + `contracts/ffi-coverage.json` + opt-in `audio-rt` profile (lock-free SPSC + mandatory OS RT callbacks, banning UI-timer DSP).
3. **`daemon` (`spina-daemon`)** — acyclic daemon (`<= 1,000 LOC`/file) + `lib<app>d.dylib` shared-TCC entrypoint + generated client protocol bindings (`raw-url-ratchet = 0`).

## Architecture Study

See [`../dev-docs/SPINA_ARCHITECTURE_STUDY_2026-12-25.md`](../dev-docs/SPINA_ARCHITECTURE_STUDY_2026-12-25.md) for the empirical study and phased rollout plan.
