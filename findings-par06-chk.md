# findings-par06-chk — chk_* module (checksum) of `vaultkey`

Slice: `chk_crc32`, `chk_fletcher`, `chk_selftest`. Program: `vaultkey` @ GhidraMCP REST `127.0.0.1:8089`.
All three tagged `par-analyzed-06` (verified via `add_function_tag` response: 3/3 added).
Analysis = decompiled C + raw ELF byte greps + objdump + python reimplementation + live binary run.

## Module overview

The `chk_*` module is the binary's **checksum/selftest module**, registered under the name
`"checksum"` (string @ `0x103036`) in a module-dispatch table in `.data.rel.ro` @ `0x104d40`
of `{char* name, void(*selftest)(void)}` pairs (stride 0x10):

| addr | name ptr → string | selftest fn |
|---|---|---|
| 0x104d40 | 0x10302f "crypto" | `cry_selftest` @ 0x101760 |
| 0x104d50 | 0x103036 "checksum" | **`chk_selftest` @ 0x1014b0** |
| 0x104d60 | 0x10303f "parser" | `prs_selftest` @ 0x101dc0 |
| 0x104d70 | 0x103046 "matrix" | `mtx_selftest` @ 0x1018d0 |

(`strings` selftest follows; the loop in `main` walks the table to `_DYNAMIC`.)

`main` uses the table two ways: `vaultkey audit` runs all five selftests and prints OK/FAIL
(strings "OK"/"FAIL" @ `0x103004`/`0x103007`; exit code = failure count), and
`vaultkey <module>` runs one selftest by name. Verified live: `./vaultkey checksum` exits 0;
`./vaultkey audit` prints `checksum OK`.

**Inter-module interaction: none.** `chk_crc32` and `chk_fletcher` have zero internal callers
(xref = Entry Point only; they are exported API surface). No `cry_*`, `prs_*`, `str_*`, or
`mtx_*` function references them and `chk_*` calls nothing external (not even PLT thunk
helpers — both checksums are pure computation). The only outbound link is the DATA xref from
the dispatch table to `chk_selftest`. `chk_selftest` does **not** call `chk_crc32` — the
compiler inlined a duplicate copy of the lazy table-build + CRC loop into the selftest (see
per-function notes), which explains `chk_crc32`'s orphan status.

---

## chk_crc32 — 0x00101350

- **Signature:** `uint chk_crc32(uchar *buf, int len)` (args arrive in RDI/ESI; Ghidra left
  the convention unresolved — `unaff_RDI`/`unaff_ESI` in the decompile).
- **Purpose:** textbook reflected CRC-32 (IEEE 802.3), bitwise-identical to zlib `crc32()`.
- **Algorithm:**
  1. **Lazy table build** (guarded by global `chk_table_ready` in .bss): fill `chk_table`
     (256 × uint32) with the classic per-index 8-iteration loop
     `crc = (crc >> 1) ^ (-(crc & 1) & 0xedb88320)`. Compiler emitted a **4-way unrolled,
     SSE2-vectorized** build (MOVDQA/PADDD/PSRLD/PAND/PSUBD/PXOR @ 0x1013a1–0x10140c; the
     garbled `SUB164(...)` in the decompile for lane 3 is a decompiler artifact of the
     vectorized `-(x&1)`): lanes seeded 0,1,2,3, stepped +4 per outer iteration; loop exits
     when the write pointer reaches `&chk_table_ready` (table sits immediately before the
     ready flag in .bss). Then `chk_table_ready = 1`.
  2. `len < 1` → return 0.
  3. `crc = 0xffffffff`; per byte: `crc = (crc >> 8) ^ chk_table[(byte ^ crc) & 0xff]`;
     return `~crc`.
- **Constants (all confirmed present in binary bytes):**
  - `0xedb88320` — reflected CRC-32 poly (bit-reversed `0x04C11DB7`). As immediates it appears
    **4× at file offsets 0x3140–0x314c** (.rodata, the SSE2 4-lane broadcast constant used by
    the unrolled builder; the scalar loop folds the same value).
  - `0xffffffff` — init / final one's complement.
- **Xrefs:** Entry Point (EXTERNAL) only — no internal callers; exported for external/
  dispatch use. Marker string `"CRC-POLY-4f7b"` @ `0x103110` has **no xref from this function**
  (data-only ground-truth anchor).
- **Cross-check:** algorithm reproduces `zlib.crc32` exactly (see chk_selftest KAT below).
- **Confidence: HIGH** — every loop bound, constant, and exit condition matches the canonical
  reflected CRC-32 definition.

## chk_fletcher — 0x00101430

- **Signature:** `uint chk_fletcher(byte *data, int len)` (args RDI/ESI).
- **Purpose:** Fletcher-16-variant checksum with non-default seeds, packed into 32 bits.
- **Algorithm:**
  - `len < 1` → return **`0xbeef0022`** (the two seeds concatenated — the value the loop
    would return for zero iterations).
  - seeds: `s1 = 0xbeef` (high half, accumulates the running sums), `s2 = 0x22` (low half,
    accumulates bytes).
  - per byte: `s2 = (s2 + byte) % 0xfff1; s1 = (s1 + s2) % 0xfff1;`
  - return `(s1 << 16) | s2`.
- **Constants (confirmed in binary bytes):**
  - `0xfff1` = 65521, Fletcher modulus (largest prime < 2^16). Modulo compiled to magic
    multiply `0x80078071`, `shr 0x2f`, `imul 0xfff1`, `sub` (objdump @ 0x1449–0x1488);
    the `f1 ff 00 00` imm also recurs in .rodata (other module sites, not this fn).
  - seed `0xbeef` imm32 at file offset `0x143c`; seed `0x22` @ 0x1441; empty-input return
    `0xbeef0022` materialized at the `len<=0` early-return (0x14a0 `mov eax,0xbeef0022`).
- **Verification (independent python reimplementation):** `chk_fletcher("") = 0xbeef0022`
  (matches guard constant) and `chk_fletcher("check") = 0xc5880220` (agrees with the
  pre-existing repo doc claim, derived independently here).
- **Xrefs:** Entry Point (EXTERNAL) only — no internal callers, exported API surface.
- **Confidence: HIGH** — loop structure, modulus, and both seeds directly visible;
  reimplementation reproduces the observable guard value exactly.

## chk_selftest — 0x001014b0

- **Signature:** `bool chk_selftest(void)` — semantics: returns **0 = pass, nonzero =
  integrity failure** (inverted vs a naive "bool ok"; confirmed by `main`'s OK/FAIL print).
- **Purpose:** known-answer self-check of the CRC-32 table + algorithm.
- **Algorithm:**
  1. Same lazy table-build block as `chk_crc32` — an **inlined duplicate copy** (identical
     SSE2 4-way unrolled builder @ 0x1014fb–0x10156c), not a call.
  2. Computes the raw (pre-final-complement) CRC-32 over the 5-byte literal `"check"`
     (`.rodata` @ `0x103055`, confirmed bytes `63 68 65 63 6b`; length folded into a pointer
     compare against `0x10305a` — no strlen call).
  3. `return raw != 0xc37153ec;` — `0xc37153ec` is the **bitwise complement** of the true
     answer, because the final `~` was strength-reduced into the compare constant
     (`-O2` fold of `~raw != ~K` ↔ `raw != ~K`): reference `zlib.crc32("check") = 0x3c8eac13`,
     `~0x3c8eac13 = 0xc37153ec`. ✓ exact match.
- **Constants:** `0xedb88320` (shared .rodata constant as above); KAT `0xc37153ec` as the
  CMP imm32 at file offset `0x14f0` (vaddr 0x14ef); complement form `0x3c8eac13` appears
  nowhere in the binary (confirming the fold).
- **Xrefs:** 3 — Entry Point; COMPUTED_CALL from `main` @ `0x1011f0` (module dispatch);
  DATA @ `0x104d58` (the `{0x103036 "checksum", 0x1014b0}` dispatch-table entry, confirmed by
  raw memory read).
- **Runtime verification:** `./vaultkey checksum` → exit 0; `./vaultkey audit` → `checksum OK`.
- **Confidence: HIGH** — KAT constant validated against a reference implementation
  (python zlib), dispatch wiring confirmed by memory read and live execution.

---

## Ground-truth anchors noticed

- `"CRC-POLY-4f7b"` @ `0x103110` — data marker, xref count 0 (survives as an unreferenced
  anchor; chk functions don't touch it).
- Existing repo docs `docs/fn-chk_*.md` agree with every value recovered here (independent
  re-derivation, not copied).

## API calls made: 18

(find_functions ×2, analyze_function_complete ×3, get_xrefs_to ×4, mcp/schema ×1,
read_memory ×3 [one 404 at unmapped 0x104d20], inspect_memory_content ×3, get_functions ×1,
add_function_tag ×1)
