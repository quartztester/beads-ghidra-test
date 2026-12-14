# PAR-07 — `main` + startup chain (program: vaultkey)

Tagged `par-analyzed-07`: main, _start, _init, _fini, __do_global_dtors_aux, frame_dummy, deregister_tm_clones, register_tm_clones (8/8).
Method: GhidraMCP REST (`analyze_function_complete`) cross-checked byte-for-byte against `objdump -d` of the on-disk ELF and manual parses of `.rodata` / `.data.rel.ro` / `.init_array` / `.fini_array`. Ghidra's decompiler garbled main's argc/argv registers; the disassembly + data tables below are authoritative.

## Module overview (this slice's view)

`main` is a pure **dispatcher over a function-pointer table**; it contains no crypto/parser logic itself. The table `MODS` @ `.data.rel.ro:0x4d40` (5 entries × 16 B, `{char *name; void (*selftest)(void); }`) binds the five subsystem selftests:

| idx | name (0x3…) | selftest target |
|---|---|---|
| 0 | `crypto` | 0x1760 `cry_selftest` |
| 1 | `checksum` | 0x14b0 `chk_selftest` |
| 2 | `parser` | 0x1dc0 `prs_selftest` |
| 3 | `matrix` | 0x18d0 `mtx_selftest` |
| 4 | `strings` | 0x20a0 `str_selftest` |

Direct libc deps of main: `strcmp@plt`, `__printf_chk@plt`, `__fprintf_chk@plt` — everything module-facing is an indirect call through `MODS`. Relevant strings in `.rodata`: `0x3004 "OK"`, `0x3007 "FAIL"`, `0x300c "audit"`, `0x3012 "%-8s %s\n"`, `0x301b "unknown module: %s\n"`, `0x30b0 "usage: %s <crypto|checksum|parser|matrix|strings|audit>\n"`.

Startup chain is stock GCC/glibc crt startup — no project code runs before `main` (`.init_array` = `[frame_dummy]` only, `.fini_array` = `[__do_global_dtors_aux]` only; `register_tm_clones`' table is empty so it is a no-op).

---

## main — 0x00101140 (entry point body; xrefs: `_start+0x18` `lea -0x13f(%rip),%rdi`, ELF entry record)

Purpose: CLI selftest dispatcher: `vaultkey <module>` runs one module selftest; `vaultkey audit` runs all five.

Recovered C:

```c
struct mod { const char *name; unsigned (*selftest)(void); };
extern struct mod MODS[5];              /* .data.rel.ro @ 0x4d40 */

int main(int argc, char **argv) {
    if (argc <= 1) {                    /* 1152: cmp $0x1,%edi; jle 1228 */
        __printf_chk(2, "usage: %s ...\n", argv[0]);   /* 1228, fd=2 */
        return 1;                       /* 11be: mov $0x1,%r12d */
    }
    const char *arg = argv[1];          /* 115b: mov 0x8(%rsi),%r14 */
    if (strcmp(arg, "audit") == 0) {    /* 115f lea 0x300c; 1175 strcmp -> je 11d6 */
        unsigned fails = 0;             /* r12d (strcmp result was 0) */
        for (struct mod *m = MODS; m != MODS+5; m++) {   /* r15 = rbp+0x50 */
            unsigned r = m->selftest();                 /* 11f0: call *0x8(%rbx) */
            __printf_chk(2, "%-8s %s\n",                /* 11f9: 0x3012; fd=2 */
                         m->name, r == 0 ? "OK" : "FAIL");
            fails += (r != 0);          /* 1215/1219: cmp $1 / sbb $-1 trick */
        }
        return fails;                   /* count of failed modules, 0..5 */
    }
    for (int i = 0; i < 5; i++)         /* 1181 loop, cmp $0x5,%ebx */
        if (strcmp(arg, MODS[i].name) == 0)
            return MODS[i].selftest();  /* 1243: tail jmp *0x8(%rbp+16*i) */
    __fprintf_chk(stderr /*GOT 0x5020*/, 2, "unknown module: %s\n", arg); /* 11a1 */
    return 1;
}
```

Control-flow / semantics notes:
- `argc <= 1`: usage line printed with `argv[0]`, exit **1**.
- `argv[1] == "audit"`: sequential loop over all 5 `MODS` entries, one indirect call each, one `printf` per module (`%-8s %s\n` with `OK`@0x3004 / `FAIL`@0x3007 selected via `cmovne`). The `cmp $0x1,%r14d; sbb $0xffffffff,%r12d` pair is the compiler idiom `fails += (r != 0)` (any nonzero return counts as one failure, including negative values). Exit code = **number of failing selftests (0–5)**.
- `argv[1]` matches a module name: **tail-call** `jmp *%rax` into the module selftest (0x1760/0x14b0/0x1dc0/0x18d0/0x20a0) — the module's return value becomes the process exit code verbatim (0 = pass; nonzero = module-specific failure detail/count — see per-module slices).
- No match: `fprintf(stderr, "unknown module: %s\n", argv[1])`, exit **1**.
- No `__stack_chk_fail` use, no loop over user input beyond 5 fixed strcmps; the `audit` strcmp against `"audit"` is checked *before* the table scan (so `"audit"` can never be shadowed by a table entry).

Constants cited: `0x1` (argc threshold, failure-flag), `0x5` (MODS length), `0x10` (entry stride), `0x50` (table size, `lea 0x50(%rbp),%r15` loop end), fd selector `2` (both `*_chk` calls go to stderr), `0xffffffff` sbb idiom.
Confidence: **high** — disassembly fully linear, table and strings verified in-file at 0x4d40 / 0x3004–0x30b0.

## _start — 0x00101260

Stock glibc entry: `xor %ebp,%ebp` (bp=0 marker), `pop %rsi` (argc), `mov %rsp,%rdx` (argv/envp), `and $0xfffffffffffffff0,%rsp` (align), `push rax; push rsp` (16-B alignment + stack_end arg), `xor %r8d,%r8d` / `xor %ecx,%ecx` (on_exit/fini and init = NULL — init work is done via `.init_array`, not csu), `mov %rdx,%r9` (rtld_fini), `lea -0x13f(%rip),%rdi` → `main`, `call *0x3d53(%rip)` → GOT 0x4fd8 `__libc_start_main@GLIBC_2.34`, then `hlt`.
Confidence: high (standard, verified operands).

## _init — 0x00101000 (.init section)

Section prologue stub; only reachable content is the conditional `__gmon_start__` hook via GOT 0x4ff8 (Ghidra shows `iVar1 = __gmon_start__()`; the GOT-NULL guard lives in the section preamble Ghidra folds in). **Not called in this build** — `_start` passes `init=NULL` to `__libc_start_main` and nothing else references it. Effectively dead.
Confidence: high that it's dead / standard.

## _fini — 0x00102198

Empty: `endbr64; ret`. Terminals are handled by `.fini_array`. Dead (fini=NULL at `_start`).
Confidence: high.

## frame_dummy — 0x00101340 (sole `.init_array[0]` @ 0x4d30)

`endbr64; jmp register_tm_clones` — tail call; registers translation-unit clone tables with the Itanium runtime. Table range `__TMC_BEGIN__..__TMC_END__` is empty here, so it's a runtime no-op.
Confidence: high.

## register_tm_clones — 0x001012c0 (caller: frame_dummy @0x1344)

`lea __TMC_END__(0x5010)` twice, `sub`, `sar $3; sar $1` (÷16 = entry count) → zero → `ret` at 12f8. Dead branches to GOT 0x4ff0 `_ITM_registerTMCloneTable` never taken. No-ops here; no project relevance.
Confidence: high.

## deregister_tm_clones — 0x00101290 (caller: __do_global_dtors_aux @0x1327)

Mirror image: `__TMC_END__ == __TMC_END__` → immediate `ret` at 12b8; dead tail to GOT 0x4fe0 `_ITM_deregisterTMCloneTable`. No-op.
Confidence: high.

## __do_global_dtors_aux — 0x00101300 (sole `.fini_array[0]` @ 0x4d38)

```c
if (!completed_0 /*.data+0x28, GOT-static*/) {
    if (__cxa_finalize@GOT /*0x4ff8*/) __cxa_finalize(__dso_handle /*0x5008*/);
    deregister_tm_clones();
    completed_0 = 1;
}
```
Standard once-guarded destructor runner; flushes C++ static destructors (none registered by this C program) then TM-clone dereg.
Confidence: high.

---

## Cross-module interaction summary

- `main` is the **only** consumer of `MODS` and the only indirect-call site in the binary outside the selftest internals; all five modules (`cry_`, `chk_`, `prs_`, `mtx_`, `str_`) are reached exclusively through `cry_selftest@0x1760`, `chk_selftest@0x14b0`, `prs_selftest@0x1dc0`, `mtx_selftest@0x18d0`, `str_selftest@0x20a0`.
- Exit-code contract set by main: `0` all good; `1` usage error / unknown module / single-module single failure; `2–5` only from `audit` (n failed modules) or a module returning >1 (module slices must document >1 semantics).
- No global state is initialized before `main`; any module-global lazy init (e.g. `chk_crc32`'s `chk_table_ready` @0x5440) is the modules' own responsibility, not the startup chain's.

API calls made: 17 (1 × find_functions, 8 × analyze_function_complete, 8 × add_function_tag POST)
