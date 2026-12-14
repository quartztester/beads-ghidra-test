# vaultkey — Function Completeness & Security Audit (par-analyzed-10)

Date: 2026-12-14 · Method: GhidraMCP REST on 127.0.0.1:8089, program `vaultkey`. Read-only endpoints only (`find_functions`, `analyze_function_completeness` bulk ×2, `analyze_function_complete` ×27, `add_function_tag` bulk ×1, verification `find_functions`). All 27 non-thunk functions tagged `par-analyzed-10` (verified by re-list: 27/27, none missing).

## 1. Decompilation completeness

**27/27 functions decompile successfully** (`decompilation_available: true` on every entry of the bulk `analyze_function_completeness` pass). No failed or partial bodies. Gaps are quality/annotation, not correctness:

| Function | eff. score | undef vars | notes |
|---|---|---|---|
| cry_hash | 64.6 | 2 | cleanest app function |
| str_rotkey | 61.3 | 4 | |
| str_count_alpha | 60.4 | 3 | |
| prs_count_kv | 59.0 | 4 | |
| mtx_trace | 56.8 | 0 | |
| mtx_fill_seed | 55.9 | 3 | |
| str_is_palin_ci | 55.9 | 9 | gnarled control flow (see §2) |
| cry_xor_crypt | 55.8 | 3 | reg roles scrambled (unaff_*) |
| chk_fletcher | 55.4 | 4 | |
| mtx_mul | 53.7 | 8 | param-role confusion |
| cry_b64like | 51.1 | 5 | |
| chk_selftest | 46.1 | 13 | |
| _init / _fini | ~45 | 0–1 | CRT trampoline |
| prs_parse_line | 36.7 | 11 | |
| chk_crc32 | 36.7 | 13 | |
| __do_global_dtors_aux / tm_clones | 29.0 | 0 | "Removing unreachable block" warnings — artifacts, bodies correct |
| prs_int_value | 27.5 | 17 | worst parser readability |
| cry_selftest | 26.3 | 9 | |
| cry_keywrap | 23.4 | 9 | decompiled as `void(void)`, real sig `int(const char*,char*)` lost |
| _start | 21.8 | 4 | normal |
| str_selftest | 20.4 | 13 | |
| mtx_selftest | 20.5 | 19 | |
| main | 17.6 | 10 | MODS table mistyped `Elf64_Dyn` |
| prs_selftest | 17.1 | 14 | |

Systemic: 13 functions carry `WARNING: Unknown calling convention -- yet parameter storage is locked`; this is the root cause of most `unaff_*` register variables and the mangled call args in selftests. Scores <30 are dominated by undocumented magic numbers (KAT constants in selftests), not missing decompilation.

## 2. Security-pattern audit (per function)

### Flagged — real patterns
1. **`cry_b64like` (0x1015f0) — unbounded output by API design + int truncation.** No output-size parameter; caller must pre-size `out` to `4*floor(len/3)+1`. Loop condition uses int casts of pointers/length (`(2 - (int)in) + (int)p5 < len`), so `len` near `INT_MAX` wraps → loop never terminates / OOB writes. Only in-binary caller (`cry_keywrap`, len=2) is safe; the API is a landmine for any attacker-influenced `len`.
2. **`str_rotkey` (0x1020e0) — no dst bound.** Writes `strlen(src)+1` bytes into caller `dst` with no size parameter; same trust-boundary class as #1. Charset math itself correct (`(byte)(c-0x21) < 0x5e` matches source `c>=33 && c<=126`, mod-94 via reciprocal-multiply fold — no off-by-one).
3. **`chk_crc32` (0x101350) — layout-dependent loop bound.** Table-build loop terminates on `(int*)p != &chk_table_ready`, i.e. it writes 1024 B and relies on the compiler placing `chk_table_ready` immediately after `chk_table[256]`. Correct in this build, fragile invariant. Input side: `len < 1 → return 0` guard kills negatives, but `buf` vs `len` is caller-trusted (OOB read if len > buffer).
4. **`cry_xor_crypt` (0x1015b0) — "crypto" + unchecked buffers.** `len > 0` guard present (sign-extended int, matches source); no src/dst bounds. The keystream is an LCG (`*0x41c64e6d+0x3039`, = `*1103515245+12345`, seed 0xC0FFEE11) — trivially recoverable; unsuitable as encryption.
5. **`prs_int_value` (0x101c00) — trust-boundary clamp PRESENT.** The one place untrusted text enters (config lines): `len` clamped to 255 before copy (`uVar7 = 0xff; if (uVar4 < 0x100) uVar7 = uVar4`) into `line[256]`, NUL write at ≤255 — matches source exactly, **no overflow**. Residual: `strtol` return not range-checked, no errno check (silent LONG_MIN/MAX/0 on overflow).
6. **`str_is_palin_ci` (0x102140) — heavily folded but bounds-clean.** Reads `s[len]` (the NUL) — in-bounds; every scan pair guarded by `i < j` equivalents; `sVar7 == sVar2` early-goto reproduces source's `i<j` exits. `(int)size_t` casts → UB only for >2 GiB strings. Low-confidence-equivalent verdict: correct, unreadable.

### Audited, no findings
- `prs_parse_line`: key write guarded `ki < 0x1f` (→ ≤32 B into `key[32]`, exact); value guarded `vi < max-1` (decompiled as `(int)line + -1 <= iVar6` — folded but semantically source-identical); `value_size ≤ 0` → never writes. Requires caller `key_out ≥ 32`.
- `prs_count_kv` (`p[-1]` guarded by `p != text`), `str_count_alpha`, `cry_hash`, `mtx_fill_seed`/`mtx_mul`/`mtx_trace` (fixed 4×4, no external size), `main` (argc≥2 guards argv[1]; fortified `__printf_chk`/`__fprintf_chk`; constant format strings; MODS loop is exactly 5 entries — do-while shape is a folded pretest), all 5 selftests (constants only), `_init`/`_fini`/`_start`/`deregister_tm_clones`/`register_tm_clones`/`__do_global_dtors_aux` (CRT, unreachable-block warnings are decompiler artifacts).

### Unsafe-libc inventory
`strtol` (unchecked, §2.5), `strcmp`, `strlen` only — **no** `strcpy/sprintf/gets/alloca`. Stack protector live in 6 buffer-owning functions (`__stack_chk_fail` xrefed); `_FORTIFY` active (chk printf variants). No off-by-one loops found after fold-reversal; the two apparent "loop reads one before array" cases (crc32 table-end, palin `s[len]`) are in-bounds.

## 3. Source vs decompiled divergences (src/ confirmed present: main.c + 5 mod_*.c)

Behavior matches source in every function; divergences are decompiler-quality, plus two compiler folds worth knowing:

1. **Constant-folded KAT branches**: every `*_MARK[n] == c` marker check and `chk_selftest`'s CRC compare against literal (`return uVar2 != 0xc37153ec` = `~0x3C8EAC13`, folded) — marker checks vanished entirely from selftests (compiler proved them at -O2). `chk_selftest`/`cry_selftest` return types narrowed (`bool`/`byte` vs `int` error codes).
2. **Mangled call args in selftests** (calling-convention warning fallout): literals appear as constants — `prs_parse_line((char*)0x40,...)`, `cry_b64like((uchar*)0x4, unaff_RSI, (int)local_28)`, `str_is_palin_ci((char*)(ulonglong)uVar5)`. These are rodata addresses/register misattribution, **not** null-deref bugs.
3. **`cry_keywrap` stack read `local_28[i-4]`** for i=0..3 looks like below-array OOB but is the decompiler mislabeling adjacent `int n` (source passes `&n` into xor_crypt); `local_28[24]` absorbs `enc[16]`+frame.
4. **Param-role rotation** in `mtx_mul` (writes land in param named `b`, which is really `out`) and `cry_xor_crypt` (`iVar2 = (int)dst` is really `len`); `main`'s MODS table typed `Elf64_Dyn`, end bound mislabeled `_DYNAMIC` (actual: end of MODS).
5. `chk_crc32`/`chk_selftest`: table loop bound is `&chk_table_ready` not `i < 256` (§2.3).

**Net security posture**: no exploitable memory-corruption path reachable in the binary itself (all internal callers pass safe sizes; the one untrusted-input clamp is correct). The risk is concentrated in three **exported APIs with no output-bound parameter** (`cry_b64like`, `str_rotkey`, `cry_xor_crypt`) plus unchecked `strtol` — fix by adding `out_cap` params and errno/range checks if this code were production.

## API calls made: 34
(schema 1, find_functions 1+1+1, analyze_function_completeness 2, analyze_function_complete 27, add_function_tag bulk 1)
