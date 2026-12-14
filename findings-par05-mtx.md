# Findings — slice par-05: `mtx_*` (matrix module)

Program: `vaultkey` @ GhidraMCP REST 127.0.0.1:8089 · analyzed 2026-12-14 · tag `par-analyzed-05` applied to all 4 functions.
Module marker: `MTX_MARK` @ `0x103210` = `"MATRIX-LCG-77a3"` (confirmed in `.rodata` bytes; symbol `R`, unreferenced by any instruction — anchored via external linkage, per nm).

## Module overview

The matrix module implements a deterministic 4×4 `int` matrix generator plus linear-algebra helpers, used as a self-test fixture:

- **Generator**: Numerical Recipes LCG — `s = s*1664525 + 1013904223 (mod 2^32)`, cell = `s % 97 - 48` (range −48…48). Constants `0x19660D` / `0x3C6EF35F` and the divide-by-97 reciprocal magic `0x51D07EAF` occur at exactly **two** code sites in the whole binary: `mtx_fill_seed@0x101800` and an inlined duplicate inside `mtx_selftest@0x1018d0` (file offsets 0x1812/0x1905, 0x181C/0x190F, 0x1826/0x1919 — verified by raw byte scan). No other module (cry_/chk_/prs_/str_) shares this LCG.
- **Dispatch**: `mtx_selftest` is never called directly; `main` reaches it through the `MODS` table in `.rodata` @ `0x104d40` — entries `{char* name, fnptr selftest}` = (crypto→cry_selftest, checksum→chk_selftest, parser→prs_selftest, **matrix@0x103046→mtx_selftest@0x1018d0**, strings→str_selftest). The single DATA xref on `mtx_selftest` (0x104d78) is exactly this table slot; table is READ by `main` @ 0x101166/0x101181/0x1011f6.
- **Self-containment**: `mtx_selftest → mtx_mul` is the only intra-module edge. `mtx_fill_seed` and `mtx_trace` have zero in-binary callers (only the EXTERNAL "Entry Point" xref) — dead-but-exported public API.

## mtx_fill_seed — 0x101800 (conf: high)

`void mtx_fill_seed(int *matrix, uint seed)` — fills a 4×4 (16-int, 0x40-byte) matrix from the LCG.

Algorithm (from disasm 0x101800–0x101854; matrix=rdi, seed=esi):
```
s = seed
for i in 0..15:
    s = (s * 1664525 + 1013904223) mod 2^32     # imul $0x19660d @0x101810; add $0x3c6ef35f
    matrix[i] = (s % 97) - 48                    # %97 via imul $0x51d07eaf (magic; quotient formula
                                                 # ((s-hi)>>1)+hi then >>6 — verified == s//97)
```
State advances **before** first output (first cell uses seed advanced once). KAT seed=1 → row0 = `[40, 32, -5, 7]` (python-simulated, matches the selftest code path). Loop bounds visible as sentinel compares `matrix+0x10`/`matrix+0x50` (4 rows × 4 cols).
Xrefs: none in program (exported only). Ghidra note: prototype params show `RCX/EDX` storage ("parameter storage locked" warning) but the machine code uses SysV `rdi/rsi` — locked-symbol artifact, semantics unaffected.

## mtx_mul — 0x101860 (conf: high)

`void mtx_mul(int *a, int *b, int *out)` — plain 4×4 integer matrix product, `out[i][j] = Σk a[i][k]*b[k][j]`, 3-level loop, no modular reduction, `int` wraparound only. Disasm: `a` row ptr advances +4, `b` row ptr advances +0x10, `imul (%r8),%ecx` @0x10187C, accumulate `add %ecx,%r9d`, store `mov %r9d,(%rdx,%r10,1)`.
Xrefs: called once, from `mtx_selftest` `UNCONDITIONAL_CALL` @ 0x101991 (`call mtx_mul` with rdi=M, rsi=I, rdx=out — SysV regs). The decompiler's locked `RCX/RDX/R8` param storage and its odd `*(b + lVar7)` store are register-tracking artifacts; the store target is the 3rd arg (`rdx=out`), confirmed at the call site.

## mtx_trace — 0x1018c0 (conf: high)

`int mtx_trace(int *m)` — 6-instruction leaf: `return m[0] + m[5] + m[10] + m[15]` = diagonal sum of a 4×4 matrix. KAT: trace of seed=1 fill = **112** (python-simulated). Xrefs: none in program (exported only) — not used even by `mtx_selftest`.

## mtx_selftest — 0x1018d0 (conf: high)

`uint mtx_selftest(void)` — KAT: verifies `M·I == M`.
1. Fills `M` (16 ints, `[rsp, rsp+0x40)`) with an **inlined duplicate** of `mtx_fill_seed` at seed=1 (`mov $0x1,%edx` @0x1018d5; same `0x19660D`/`0x3C6EF35F`/`0x51D07EAF` constants @0x101903–0x101931).
2. Loads the 4×4 identity matrix as four 16-byte `movdqa/movaps` row stores @0x101947–0x10198c from `.rodata` constants @ `0x3160–0x3190` (confirmed bytes: diag 1s).
3. `mtx_mul(M, I, out)` @ 0x101991; compares `out` vs `M` element-wise (16 ints) @0x10199F.
4. **Returns 0 on pass, 1 on any mismatch**; stack-canary guard calls `__stack_chk_fail` on corruption. Since cells are ≤48 and mults are exact integers, the KAT passes unconditionally.
Xrefs: EXTERNAL entry + DATA @0x104d78 = the `MODS` dispatch-table slot (name string `"matrix"` @0x103046) consumed by `main`.

## Cross-module notes

- `mtx_selftest` participates in the per-module selftest sweep driven by `main`'s `MODS` table (shared with `cry_`, `chk_`, `prs_`, `str_` selftests); same pattern as sibling slices.
- The MTX LCG shares no constants with `chk_crc32`/`cry_*` (verified by full-binary byte scan of its four constants).
- Marker convention matches other modules (`*_MARK` strings @0x3110–0x3240 in `.rodata`, symbol-only, no code xref).

## API calls made: 26

(4× analyze_function_complete, 5× get_xrefs_to, 2× find_functions/list_xrefs probe + 1 find_functions, 3× mcp/schema, 6× read_memory, 2× search_strings, 2× list_program_items [both rejected param kinds], 1× POST add_function_tag batch, 1× list_function_tags verify.)
