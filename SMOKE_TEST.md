# 5-Agent Parallel Smoke Test

Goal: prove that Ghidra analysis, the GhidraMCP REST server, beads work
tracking, and 5-way parallel subagents all work end-to-end before an
official decompilation.

## Prerequisites

1. Binary imported + analyzed in a Ghidra project (e.g. `~/ghidra_projects/VaultTest`,
   program name `vaultkey`):
   `analyzeHeadless ~/ghidra_projects VaultTest -import vaultkey -processor "x86:LE:64:default"`
2. GhidraMCP headless server up on `http://127.0.0.1:8089`
   (`~/ghidra_12.2_PUBLIC/run-mcp-headless.sh`; verify `GET /mcp/health`).
3. Program open on the server (`GET /list_open_programs` shows `vaultkey`).
4. `bd` initialized in this repo; one issue per module:
   `ghidra-smoke:crypto`, `…:checksum`, `…:parser`, `…:matrix`, `…:strings`.

## Agent protocol (one agent per module, 5 concurrent)

1. `bd claim <your-issue>`
2. Via GhidraMCP REST (always pass `program=vaultkey`):
   - `GET /get_functions?program=vaultkey&fields=signature&limit=…` — list every
     function with your module's prefix.
   - `GET /get_functions?program=vaultkey&functions=<csv>&fields=signature,decompiled_code&include_call_context=false`
     — decompile all of them.
   - `GET /search_strings?program=vaultkey&search_term=<marker fragment>` — confirm
     the marker string is present.
   - `GET /detect_crypto_constants?program=vaultkey` (crypto/checksum/matrix agents).
3. Write findings JSON to `$BH_AGENT_WORKSPACE/findings-<module>.json`:
   `{"module", "functions":[{"name","address","magic_constants":[…],"marker"|"null"}]}`
4. `bd update <id> --notes "<one-line summary>"` then `bd close <id> --reason "smoke test passed"`.
5. Return a summary: function count, each magic constant found (hex), marker found y/n.

## Ground truth (for the parent to verify agent claims)

| module   | prefix | functions (must all be found)                                   | magic constants to spot                          | marker string        |
|----------|--------|------------------------------------------------------------------|--------------------------------------------------|----------------------|
| crypto   | `cry_` | hash, xor_crypt, b64like, keywrap, selftest                      | `0xC0FFEE11`, `0x1000193`, `0x41C64E6D`+`12345`(LCG), alphabet tail `+*` | `CRYPTO-SEED-9d2a`   |
| checksum | `chk_` | crc32, fletcher, make_table, selftest                            | `0xEDB88320`, `0xBEEF0022`, `65521`              | `CRC-POLY-4f7b`      |
| parser   | `prs_` | parse_line, count_kv, int_value, selftest                        | max-key `32`, 4 states, delimiters `=` `:`       | `PARSE-STATE-1e8c`   |
| matrix   | `mtx_` | fill_seed, mul, trace, selftest                                  | `1664525` (`0x19660D`), `1013904223` (`0x3C6EF35F`), `% 97 − 48` | `MATRIX-LCG-77a3`    |
| strings  | `str_` | rotkey, count_alpha, is_palin_ci, selftest                       | key `0x5A`, shift base `33`, range `94`          | `STRROT-KEY-55b9`    |

PASS = every agent closed its bead AND its reported constants match this table
AND the findings JSONs parse. Anything else = toolchain bug, not the binary's
fault — the source in `src/` is authoritative.

## Known deviations from this table (measured 2026-12-14, all 5 agents)

- `chk_make_table` is **inlined** into `chk_crc32`/`chk_selftest` at `-O2`;
  expect `chk_table`/`chk_table_ready` as data objects, not a function.
- Markers need **external linkage** (`const char X[]`, not `static`) or `-O2`
  constant-folds the selftest index check and drops them from `.rodata`.
- `search_strings` misses markers typed `undefined1[N]` by the ELF symtab
  (seen with `MATRIX-LCG-77a3`); fix with `/analyze_data_region` +
  `/apply_data_type {type_name:"string"}`.
- GhidraMCP 7.1.0: `/detect_crypto_constants` is a stub; `GET /get_functions`
  can't enumerate (seed names from ELF symtab or `/find_functions`).
- bd 1.4.0: no `bd claim` — `bd update <id> --claim`; `--force` needed for
  `--notes` overwrite and for closing a bead claimed under another actor.
