# Findings — slice par-analyzed-03: `prs_*` (parser module), program `vaultkey`

All four `prs_*` functions tagged `par-analyzed-03` (verified via re-read of `/find_functions`). Read-only analysis; no rename/patch/write endpoints used except `add_function_tag`.

## Module overview

The `prs_*` module is a tiny INI-style key/value parser over NUL-terminated buffers. Four functions:

- `prs_parse_line` — single-line state machine: `key = value`, `key: value`, optional `"`-quoted values, `#` trailing comments, whitespace stripping.
- `prs_count_kv` — counts `=`/`:` separators in a multiline blob (heuristic KV-count).
- `prs_int_value` — scans a multiline blob line-by-line, finds the line whose key matches `target_key`, converts the value with `strtol(value, NULL, base)` into `*out`.
- `prs_selftest` — self-check exercising all three against hard-coded fixtures in `.rodata`; returns 0 on pass, non-zero failure stage.

External deps: `__ctype_b_loc` (glibc `isspace` via ctype table bit `_ISspace` — low-byte `& 0x20` ≡ ushort `& 0x2000`), `strcmp`, `strtol`, `__stack_chk_fail` (canary in `prs_int_value`/`prs_selftest`).

Cross-module: none of the `prs_*` functions call `cry_*`, `mtx_*`, `str_*`, or `chk_*`, and nothing outside the module calls them except `prs_selftest`. Dispatch is table-driven: `main` (0x101140) iterates a 5-entry `{name, fnptr}` module table (`MODS`) and, for the single-module form, calls `(*(fnptr_table[i]))()`; the `prs_selftest` pointer lives at `.rodata`/`0x104d68` (reported as the only non-ENTRY xref, type DATA — it is the table slot, i.e. the parser module slot in the selftest dispatch table next to `PTR_cry_selftest` at 0x104d48). Module name strings in `.rodata`: `crypto`(0x10302f) `checksum`(0x103036) `parser`(0x10303f) `matrix`(0x103046) `strings`(0x10304d) `check`(0x103055) `vault`(0x10305b); usage string at 0x1030b0 `usage: %s <crypto|checksum|parse...`. The parser is invoked as its own `--module parser` selftest entry; other modules do not consume its output.

Fixture strings (verified by reading raw file bytes, Ghidra addr − 0x100000 = file vaddr, `.rodata`):
- `0x103061` = `name = "hi # there"` (20 B) — parse_line input
- `0x103075` = `name` — expected key; `0x10307a` = `hi # there` (11 B) — expected value
- `0x103085` = `port` — target key for int_value
- `0x10308a` = `port:8080\nmode=2\n` (18 B) — int_value/count_kv input blob
- `0x10309c` = `a=1\nb:2\nc\n` (11 B) — second KV-count fixture (2 separators; appears unreferenced from `prs_selftest` LEAs — see per-function note)
- `0x103220` = `PRS_MARK` = `PARSE-STATE-1e8c` — module fingerprint string

## prs_parse_line — 0x1019f0

`bool prs_parse_line(char *line, char *key_out, char *value_out, int value_size)`

**Purpose.** Parse one config line into key and value buffers.

**Algorithm (state machine, state in `uVar7`).** Constants: `0x3d` `'='`, `0x3a` `':'` (separators), `0x22` `'"'` (quote), `0x23` `'#'` (comment), `0x1f` (31 = max key chars; writes stop at 32 with NUL → caller key buffer must be ≥ 32 B), ctype `_ISspace` bit (table+1 `& 0x20`) skipped everywhere.
- State 0 (key): non-space bytes accumulate into the key buffer (≤ 31); `'='`/`':'` → state 1.
- State 1 (after separator): first non-space byte: if `'"'` → state 3 (quoted value); else write it, → state 2.
- State 2 (bare value): copy until NUL or `#` comment end; stops appending when count reaches `value_size-1` (decompiler garbles this bound as `(int)line - 1 <= iVar6`; it is the value-truncation guard).
- State 3 (quoted): copy everything **including `#`** until the closing `'"'` → back to state 2.
- `'#'` outside quotes ends the line immediately.
Returns `true` iff key length > 0; both outputs always NUL-terminated. (Ghidra's decompilation swaps the key/value output pointers in places — register unification artifact; semantics above confirmed against the selftest fixtures `name = "hi # there"` → key `name` (0x656d616e) / value `hi # there` (0x6568742023206968 + 0x657265), where the `#` survives only in quoted mode.)

**Xrefs.** 3: entry point, 0x101d38 (`prs_int_value`), 0x101df1 (`prs_selftest`). Callees: `__ctype_b_loc` only.
**Confidence: high** (semantics cross-checked against both call sites and byte-verified fixtures; exact buffer-ownership of the two confused output pointers is medium-high).

## prs_count_kv — 0x101be0

`int prs_count_kv(char *text)`

**Purpose.** Count key/value separators in a multiline blob.

**Algorithm.** Scan bytes; count each `'='` (0x3d) or `':'` (0x3a) that (a) is not at offset 0 and (b) is **not preceded by whitespace** (`__ctype_b_loc` ushort `& 0x2000` = `_ISspace`). Returns the count (0 for empty input). So `key=value` counts, `key =value` does not; `port:8080\nmode=2\n` → 2 (verified against the 0x10308a fixture and selftest's expected `== 2`).

**Xrefs.** 2: entry point, 0x101e87 (`prs_selftest`). Callees: `__ctype_b_loc`.
**Confidence: high.**

## prs_int_value — 0x101c60

`int prs_int_value(char *text, char *target_key, long *out, int base)`

**Purpose.** Find `key<sep>intvalue` in a multiline blob; store the integer.

**Algorithm.** Line loop: scan to next `'\n'`/NUL, copy the line into a **256-byte stack line buffer** (copy length capped at `0xff`, hand-inlined memcpy: 8-byte qword loop + 4/2/1 tail), NUL-terminate, call `prs_parse_line`. If parse ok and `strcmp(key, target_key) == 0`: `*out = strtol(value, NULL, base)`, return 1. Line-scan resumes after the line; returns 0 if no line matched. Stack canary checked (`__stack_chk_fail`). Register-confusion in decompile shows args swapped (`prs_parse_line(0x80, key, out, base)`) — actual semantics: line buffer / key buffer (128 B, `local_1c8`) / value→`out` path / `base` forwarded, with `strtol` base coming from the `base` argument (decompiler shows `0xa` in the arg slot because it hoists the selftest's literal base 10 call).

**Xrefs.** 2: entry point, 0x101e65 (`prs_selftest`). Callees: `prs_parse_line`, `strcmp`, `strtol`, `__stack_chk_fail`.
**Confidence: high** on control flow and strtol semantics; medium on exact arg-order labels (Ghidra register unification).

## prs_selftest — 0x101dc0

`int prs_selftest(void)`

**Purpose.** Module self-check; returns 0 = pass.

**Algorithm / failure codes** (constants byte-verified in code at 0x101e05/0x1e39/0x1e7a):
1. `prs_parse_line("name = \"hi # there\"" @0x103061, key, val, …)`; false → return **1**.
2. Key must equal `"name"` (imm `0x656d616e` + NUL) and value `"hi # there"` (imm `0x6568742023206968`="hi # the", `0x657265`="ere"); mismatch → return **2**.
3. `prs_int_value("port:8080\nmode=2\n" @0x10308a, "port" @0x103085, &out, 10)`; not found or `*out != 0x1f90` (= 8080 decimal) → return **3**.
4. `prs_count_kv(same blob)` must equal 2, else `(!=2) << 2` → return **4**; pass → **0**.
Stack canary present. The third fixture `a=1\nb:2\nc\n` @0x10309c sits adjacent in `.rodata` but no LEA in `prs_selftest` (0x101dc0–0x101f9c scan) points at it.

**Xrefs.** Entry point + DATA @0x104d68 (module-table function-pointer slot consumed by `main`'s dispatch loop). No direct code callers.
**Confidence: high** (all immediates and string operands confirmed against raw binary bytes).

## Interaction summary

`prs_selftest → {prs_parse_line, prs_int_value, prs_count_kv}`; `prs_int_value → prs_parse_line`. Boundary to the rest of the binary: the function-pointer table slot at 0x104d68 (sibling of `cry_selftest` at 0x104d48) that `main` walks — same pattern the `chk_*`/`cry_*`/`mtx_*`/`str_*` slices use. No crypto or data-flow coupling with other modules.

API calls made: 16
(2× find_functions, 5× analyze_function_complete [4 slice fns + main], 1× get_xrefs_to, 3× list_program_items incl. 1 invalid-kind error, 4× add_function_tag, 1× verification find_functions). Fixture/constants byte-verification was done offline against the local `vaultkey` binary, not the API.
