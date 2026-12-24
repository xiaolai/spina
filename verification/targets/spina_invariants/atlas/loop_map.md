# Spina Invariants Atlas (spina_invariants)

- Functions proved: **10** (`59` ensures clauses, **0** escapes)
- Oracle scenarios passed BEFORE freeze: **57/57**
- AnTT negative controls caught: **8/8**
- Canonical vectors frozen: **148** (`9007956d356eae9f...`)

## Escalation Matrix
| Contract | Failure Code | Gate Effect |
| --- | --- | --- |
| Unknown key in `spina.toml` | `ERR_UNKNOWN_KEY (1)` | Hard fail |
| `daemon` + `audio_rt` / `bridge` | `4 / 5` | Hard fail |
| `inproc` + `transport` / `macos_unified_tcc` | `6 / 7` | Hard fail |
| `macos_unified_tcc` without macOS or cross-linked | `8 / 9` | Hard fail |
| Missing toolchain (`INV_NO_SILENT_SKIP`) | `UNPROVISIONED (3)` | Dev warn (`2`), Release fail (`1`) |
| Native store > 500/file or > 1,200 agg | `1 / 2` | Hard fail |
| Ratchet regression (`delta > 0`) | `3 / false` | Hard fail |
