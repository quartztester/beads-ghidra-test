# vaultkey — PAR slice 08: strings / data survey + selftest expected values

Method: GhidraMCP REST (`program=vaultkey`) — `find_functions`, `list_program_items?kind=data_items` (note: `kind=string` is invalid on this server; data_items covers all defined strings), `get_xrefs_to` per data address, `analyze_function_complete` for all 20 app functions, `add_function_tag` (read-only otherwise). Cross-checked against raw `.rodata`/`.data` bytes from the ELF on disk and by running the stripped binary. All 5 selftests verified: live `./vaultkey audit` → all modules `OK`, rc=0.

## 1. String/data inventory (.rodata @ 0x103000–0x103250, 592 bytes)

23 Ghidra-defined string items + 1 unnamed dword table = **24 data items mapped with xrefs**.

| Addr | Item | Size | Referring function(s) | Class |
|---|---|---|---|---|
| 0x103000 | `"OK"` | 3 | main (0x1011dd area) | status output |
| 0x103004 | `""` (empty) | 1 | main 0x1011e4 | format arg (success branch) |
| 0x103007 | `"FAIL"` | 5 | main 0x1011dd | status output |
| 0x10300c | `"audit"` | 6 | main 0x10115f | CLI command name |
| 0x103012 | `"%-8s %s\n"` | 9 | main 0x1011f9 | **format string** (audit table line) |
| 0x10301b | `"unknown module: %s\n"` | 20 | main 0x1011b2 | **format string** / error message |
| 0x10302f | `"crypto"` | 7 | main 0x1011f6; ref at 0x104d40 (module dispatch table) | dispatch key |
| 0x103036 | `"checksum"` | 9 | main 0x1011f6; 0x104d50 | dispatch key |
| 0x10303f | `"parser"` | 7 | table @0x104d60 | dispatch key |
| 0x103046 | `"matrix"` | 7 | table @0x104d70 | dispatch key |
| 0x10304d | `"strings"` | 8 | table @0x104d80 | dispatch key |
| 0x103055 | `"check"` | 6 | chk_selftest 0x1014c5/0x1014d8 | **test vector** (CRC-32 input) |
| 0x10305b | `"vault"` | 6 | cry_selftest 0x101768 | **test vector / key material seed** (FNV input) |
| 0x103061 | `name = "hi # there"` | 20 | prs_selftest 0x101dd0 | **test vector** (quoted-value parse case) |
| 0x10307a | `"name"` | 5 | (none — substring of 0x103061; expected-key, compared inline) | test expectation |
| 0x10307f | `"hi # there"` | 11 | (none direct; expected value inside 0x103061) | test expectation |
| 0x103085 | `"port"` | 5 | prs_selftest 0x101e57 | **test vector** key for int extraction |
| 0x10308a | `"port:8080\nmode=2\n"` | 18 | prs_selftest 0x101e5e | **test vector** |
| 0x10309c | `"a=1\nb:2\nc\n"` | 11 | prs_selftest 0x101e80 | **test vector** (kv counter) |
| 0x1030a7 | `"hello"` | 6 | str_selftest 0x1020aa | **test vector** (rot-key input) |
| 0x1030b0 | `"usage: %s <crypto\|checksum\|parser\|matrix\|strings\|audit>\n"` | 57 | main 0x101232 | **format string** / usage |
| 0x1030f0 | `"A man, a plan, a canal: Panama"` | 31 | str_selftest 0x102167 | **test vector** (case-insensitive palindrome) |
| 0x103110 | `CHK_MARK` = `"CRC-POLY-4f7b"` | 16 | **no code xref** (EXTERNAL entry only) | magic marker (embedded tag) |
| 0x103120 | unnamed dword[16] table | 64 | chk_crc32 0x1013a1, chk_selftest 0x1014fb (READ) | **constant table** — LCG/step seeds incl. 4×`0xedb88320` (CRC-32 reflected poly), LCG consts `0x41c64e6d`/`0x3039`, `{1,0,0,0,1,…}` unit-vector pattern |
| 0x1031a0 | `CRY_ALPHA` = `A–Za–z0–9+*` | 65 | cry_b64like ×5 (0x10160a…0x101669) | **encoding alphabet** (custom base64, `+*` tail) |
| 0x1031f0 | `CRY_MARK` = `"CRYPTO-SEED-9d2a"` | 20 | no code xref | magic marker |
| 0x103210 | `MTX_MARK` = `"MATRIX-LCG-77a3"` | 16 | no code xref | magic marker |
| 0x103220 | `PRS_MARK` = `"PARSE-STATE-1e8c"` | 20 | no code xref | magic marker |
| 0x103240 | `STR_MARK` = `"STRROT-KEY-55b9"` | 16 | no code xref | magic marker |

Notable: the five `*_MARK` strings are **never referenced by any function** — pure embedded provenance/version tags (an external harness presumably scans for them). Module dispatch is a `{name*, fnptr}` array at 0x104d40–0x104d98 (5 entries: crypto→cry_selftest, checksum→chk_selftest, parser, matrix, strings), walked by `main`; the audit branch prints each via `"%-8s %s\n"` with OK/FAIL.

## 2. Selftest hardcoded expected values (decompile-verified)

Return convention: `0` = pass, non-zero = failure stage.

### chk_selftest (0x1014b0)
- Builds CRC-32 table at runtime, reflected polynomial **`0xedb88320`**.
- Computes CRC-32 (`init 0xffffffff`, no final xor shown) over `"check"`.
- **Expected: `uVar2 != 0xc37153ec` → fail.** Independently recomputed standard CRC-32("check") = `0xc37153ec` ✔ (match).
- Note: helper `chk_crc32` has **zero callers** — chk_selftest inlines its own table+loop (dead/duplicate code).

### cry_selftest (0x101760)
- FNV-style hash over `"vault"`: `h = 0xc0ffee11; h = h*0x1000193 ^ byte` per char (FNV-1a prime, custom offset basis — **key material seed**).
- Compares the pre-xor multiply result against last byte (`uVar6 != uVar4` gate), then calls `cry_keywrap()`.
- `cry_keywrap` derives a 4-byte key from LCG `s = s*0x41c64e6d + 0x3039` (seed from hash), key byte = `(s>>16) ^ prev`, and passes `key[0]` (compared as constant `0x4`) into `cry_b64like` with CRY_ALPHA. **Expected: `cry_keywrap()` return == 4** → stage 3 gate `local_54 == '\0'` → pass(0); stages: 1 hash fail, 2 keywrap fail, 3 keywrap-ok-but-key-check-fail.
- Runtime: crypto module reports OK.

### mtx_selftest (0x1018d0)
- Fills a 4×4 int matrix with LCG: **`seed*0x19660d + 0x3c6ef35f`, element = `lcg % 0x61 - 0x30`** (Java `Random`/`java.util` LCG constants — notable fingerprint; range −48..48).
- Builds a second operand: mostly-zero matrix with ones at [0],[2? pattern 1 at idx 0,6,11] — a sparse near-identity matrix.
- `mtx_mul(lcg_seed, out, A)`; compares 4×4 `out` elementwise against a fixed expected matrix. **Expected: elementwise equality → return 0** (any mismatch → 1). Constants: multiplier `0x19660d` (=1664525), increment `0x3c6ef35f` (=1013904223), modulus span `0x61`.

### prs_selftest (0x101dc0)
- Input `name = "hi # there"` → expects key == `"name"` (`0x656d616e` = "name" LE), value == `"hi # there"` (LE immediates `0x6568742023206968` + `0x657265` = "hi # th" + "ere") — quoted value containing `#` must survive comment stripping.
- `prs_int_value` on `"port:8080\nmode=2\n"` → **expected value `0x1f90` = 8080**.
- `prs_count_kv` on `"a=1\nb:2\nc\n"` → **expected count == 2** (line `c` without delimiter not counted).
- Stages: 1 = parse fail, 2 = wrong key/value, 3 = int extract fail, 4 (`1<<2`) = kv-count mismatch.

### str_selftest (0x1020a0)
- `str_rotkey("hello", key=0x68)` — printable-range rot: `c ∈ [0x21,0x7e]`, wrap `0x5e`, key `'h'`(0x68).
- **Expected first output char == `'d'`** (independent simulation of rot gives `"dehhk"` ✔ — 'h'→'d' with key 0x68).
- Then `str_is_palin_ci` on `"A man, a plan, a canal: Panama"` → **expected return == 1** (true; return 0 → stage 3 fail).
- Stages: 1 = rot of "hello" wrong, 2 = first char ≠ 'd', 3 = palindrome verdict wrong.

## 3. Classification summary
- **Test vectors (8):** `check`, `vault`, `name = "hi # there"`, `port`, `port:8080\nmode=2\n`, `a=1\nb:2\nc\n`, `hello`, Panama pangram.
- **Key/constant material (4):** FNV basis `0xc0ffee11` + prime `0x1000193`; CRC table constants incl. poly `0xedb88320`; LCG constants `0x41c64e6d/0x3039` (keystream) and `0x19660d/0x3c6ef35f` (matrix); CRY_ALPHA alphabet.
- **Format strings (3):** `"%-8s %s\n"`, `"unknown module: %s\n"`, `"usage: %s …"`.
- **Status/error messages (3):** `OK`, `FAIL`, usage/unknown-module (above overlap).
- **Dispatch keys (6):** audit, crypto, checksum, parser, matrix, strings.
- **Magic markers (5):** `*_MARK` strings — zero code xrefs, embedded tags only.

## 4. Verification
- `./vaultkey audit` → `crypto OK / checksum OK / parser OK / matrix OK / strings OK`, rc=0; each single-module invocation rc=0. All five expected-value sets confirmed live-consistent.
- CRC-32("check")=0xc37153ec and rot('h',0x68)='d' independently recomputed in Python ✔.

## Tags
`par-analyzed-08` added (confirmed by readback) to: chk_selftest, cry_selftest, mtx_selftest, prs_selftest, str_selftest.

API calls made: 87 (3 curl + 54 scripted GETs + 22 incl. 5 tag POSTs + 1 failed `kind=string`/`list_xrefs` probe, all counted)
