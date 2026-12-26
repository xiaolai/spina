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

- `spina init <name>` — scaffold a workspace (`--archetype inproc|daemon`, `--bridge cabi-bytes|uniffi`, `--audio-rt`, `--adaptive`, `--all | --platforms <p,...>`).
- `spina add-platform <p...>` — add platforms (`macos`, `ios`, `android`, `harmony`, `windows`, `linux`, `web`).
- `spina gen [--check]` — compile `contracts/` (`tokens`, `i18n`, `schema_v1`, `adaptive`, `cabi-bytes`) with `spina.lock` ownership tracking.
- `spina check [--mode dev|release] [--json]` — enforce all 6 fail-closed invariants (zero `--skip-*` flags):
  1. `INV_SPINA_CLEAN_GEN` — byte-exact regen, lock verification, no forked generators.
  2. `INV_NO_SILENT_SKIP` — explicit `PASS | FAIL | NOT_APPLICABLE | UNPROVISIONED` cell matrix (`release` fails on `UNPROVISIONED`).
  3. `INV_ONE_OWNER_RATCHET` — single `core`/`shell` owner, store LOC ceilings, Go DAG check, monotonic ratchet.
  4. `INV_RT_AND_WIRING_ISOLATION` — real-time safety, wiring reachability, shell purity, zero raw loopback URLs.
  5. `INV_PLATFORM_BOUNDARY_AND_FAST_LOOP` — macOS TCC isolation, prebuilt digest checks, HarmonyOS `@Sendable` DTOs, brand/secret scans.
  6. `INV_ADAPTIVE_NO_DEVICE_HARDCODE` — blocks device-model hardcoding across all 6 UI surfaces when `[adaptive]` is enabled.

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
