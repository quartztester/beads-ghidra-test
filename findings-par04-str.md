# Findings — slice par-analyzed-04: `str_*` (strings module)

Program: `vaultkey` (stripped-then-labeled ELF, x86-64) via GhidraMCP REST @ 127.0.0.1:8089.
All four functions tagged `par-analyzed-04`. Read-only analysis (decompile/disassemble/read/xref/tag only).

## Module overview

The `str_*` module (`mod_strings.c` per symtab) is the string-utility module of a
five-module self-registering CLI (`crypto|checksum|parser|matrix|strings`). `main`
iterates a module table of `{selftest_fn, name_ptr}` entries at `0x104d48`
(Elf64_Dyn-shaped array, stride 0x10); the 5th entry is `{0x1020a0=str_selftest, 0x103054}`
— confirmed by the DATA xref at `0x104d88` into `str_selftest`. Invoked as
`<prog> strings` → runs `str_selftest()`, prints ok/fail per module, exit = fail count.

Module functions: one crypto-adjacent primitive (`str_rotkey`), two locale-aware
classifiers (`str_count_alpha`, `str_is_palin_ci`), and a KAT selftest. `str_rotkey`
and `str_count_alpha` have no internal callers (xref: Entry Point only — exported API);
`str_is_palin_ci` is called only from `str_selftest` (0x10216e). Module marker string
`STRROT-KEY-55b9` at `0x103240` (symtab `STR_MARK`); kept in rodata, no code xref found.
Interacts with other modules only through the shared selftest-dispatch table in `main`
(sibling entries: `cry_selftest` 0x101760, `chk_selftest` 0x1014b0, `prs_selftest`
0x101dc0, `mtx_selftest` 0x1018d0). No data flow with `cry_*`/`chk_*`/`prs_*`/`mtx_*`
primitives observed.

---

## str_rotkey — 0x101eb0
- **Signature:** `void str_rotkey(char *src /*RDI*/, char *dst /*RSI*/, uchar key /*DL*/)`
  (Ghidra's decompiler scrambled params to `unaff_RDI/unaff_RSI` and mislabeled the key
  register as `(byte)dst`; disassembly at 0x101eb4–eb7 shows `R8=src, RDI=dst`, key = DL zero-extended at 0x101ec4.)
- **Purpose:** printable-ASCII Caesar rotation ("ROT-key"), in-place-safe via separate dst buffer.
- **Algorithm (verified against disasm):** for each byte `c` of `src` until NUL:
  - `0x101ed0–ed7`: `LEA ESI,[RAX-0x21]; CMP SIL,0x5d; JA skip` → rotate iff `c - 0x21 <= 0x5d`,
    i.e. `c ∈ ['!'(0x21), '~'(0x7e)]` (94 = **0x5e** printable chars). Non-printable bytes pass through verbatim.
  - `0x101ed9`: `s = c - 0x21 + key`; reduce mod **0x5e** by reciprocal multiply
    (`IMUL R9` with magic **0xae4c415d**, `SHR 0x26` — GCC's division-by-94 constant), then `+ 0x21` (0x101eed).
  - Result: `dst[i] = (c - 0x21 + key) % 94 + 0x21`; NUL-terminates (also handles empty src: writes single 0).
- **Constants:** `0x21`, `0x5e`/`0x5d`, magic `0xae4c415d` (÷94) — all confirmed as immediates in the function body.
- **Xrefs:** Entry Point only (exported, no internal callers; selftest *inlines* the math).
- **Confidence:** high.

## str_count_alpha — 0x101f10
- **Signature:** `int str_count_alpha(char *s)`
- **Purpose:** count of alphabetic bytes, locale-aware via glibc ctype table.
- **Algorithm:** `__ctype_b_loc()`; loop per byte `c`: `n += 1 - ((table[c] & 0x400) == 0)`
  → +1 iff `_ISalpha` (**0x400**, glibc mask), +0 otherwise; NUL stops; empty string returns 0.
  (0x101f10 body: `TEST/JE` early-out then the increment loop; bit 0x400 = glibc `_ISalpha` — confirmed.)
- **Xrefs:** Entry Point only (exported API, unused internally).
- **Confidence:** high.

## str_is_palin_ci — 0x101f70
- **Signature:** `int str_is_palin_ci(char *s)` → 1/0.
- **Purpose:** case-insensitive, alphanumeric-only palindrome check ("A man, a plan…" style).
- **Algorithm:** empty/NUL-first → 1. Two-pointer walk (i up, j down over `strlen(s)`):
  - skip chars while `__ctype_b[c] & 0x8` is clear — disasm `TEST byte ptr [tbl+c*2],0x8` =
    glibc **`_ISalnum` (0x08)** low-byte mask (0x101ffc, 0x10201f);
  - compare via `__ctype_tolower_loc()` table: `tolower[s[j]] != tolower[s[i]]` → return 0;
  - pointers cross → return 1.
- **Constants:** ctype mask `0x8` (`_ISalnum`) confirmed in disasm; no other magic.
- **Xrefs:** Entry Point + `0x10216e` UNCONDITIONAL_CALL from `str_selftest`.
- **Confidence:** high. (Note: it reads `s[strlen]` (the NUL) into a register pre-loop — benign, standard two-pointer prologue.)

## str_selftest — 0x1020a0
- **Signature:** `int str_selftest(void)` → 0 = pass; fail codes 1/2/3.
- **Purpose:** KAT for the whole str module; registered in `main`'s module table (DATA xref `0x104d88`).
- **Algorithm (KAT chain, rotkey math compiler-inlined):**
  1. Copy `"hello"` (rodata `0x1030a7`, xref 0x1020aa) to stack buffer; check it equals
     `0x6c6c6568`/`0x6f` ("hello" as imm) → else **return 1**.
  2. Rotate with key **0x5A ('Z')**, folded by -O2 as `(c + 0x39) % 0x5e + 0x21`
     (0x39 = 0x5A − 0x21, complement-of-offset fold of rotkey's `c − 0x21 + key`).
     Check first byte `== 'd'`: `(0x68 + 0x39) % 0x5e + 0x21 = 0x64` ✓ → else **return 2**.
  3. Call `str_is_palin_ci("A man, a plan, a canal: Panama")` (rodata `0x1030f0`, DATA xref
     0x102167 feeds the call at 0x10216e; Ghidra garbled the arg into `uVar5`) — expects nonzero
     → else **return 3**.
  - Stack-canary guard (`__stack_chk_fail`) present.
- **Constants:** `0x6c6c6568`/`0x6f` ("hello"), `+0x39` (key 0x5A), `0x5e`, `'d'` — all confirmed in decompiled body.
- **Xrefs:** Entry Point + DATA from `0x104d88` (module table in `main`'s dispatch loop).
- **Confidence:** high (KAT chain semantics); medium on exact key literal (0x5A inferred from folded 0x39 — any key ≡ 0x5A mod 94 fits; marker `STRROT-KEY-55b9` hints the source key constant, unconfirmed).

---

API calls made: 33
