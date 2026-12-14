# vaultkey — Internal Call Graph Reconstruction (par-09)

Scope: all 27 non-thunk functions. All edges below come from GhidraMCP REST data:
`/analyze_function_complete` (callees+callers for all 27), `/get_xrefs_to` (batch, all 27 addrs),
`/get_full_call_graph?format=json_edges` (server-reported 43 edges), and `/read_memory` to decode
main's function-pointer dispatch table. No rename/patch/write endpoints were used (tagging only).

## 1. The dispatch key: `main` calls the five selftests INDIRECTLY

`main` never `CALL`s `chk/prs/mtx/str_selftest` directly. Its decompilation loops over a
`{fn_ptr, name_ptr}` table at **0x104d40** (Ghidra mislabels its base as `MODS`/`_DYNAMIC`).
Raw memory read of 0x104d40..0x104d78 confirms the slots:

| slot | fn ptr | name string addr | string |
|---|---|---|---|
| 0x104d40 | 0x101760 `cry_selftest` | 0x103036 | `crypto` |
| 0x104d50 | 0x1014b0 `chk_selftest` | 0x10303f | `checksum` |
| 0x104d60 | 0x101dc0 `prs_selftest` | 0x103046 | `parser` |
| 0x104d70 | 0x1018d0 `mtx_selftest` | 0x10304d | `matrix` |
| 0x104d80 | 0x1020a0 `str_selftest` | (0x104d88 DATA xref, string `strings` @0x103054) | `strings` |

Modes: (a) no/`audit`-style arg → loop runs **all 5** selftests via `COMPUTED_CALL @0x1011f0`;
(b) name match → runs the **one** selected selftest via `COMPUTED_CALL @0x101257`.
Ghidra recorded COMPUTED_CALL xrefs only for `cry_selftest`/`chk_selftest`; the other three have
DATA xrefs from their table slots. All five `main → *_selftest` edges are therefore **real but
indirect** — grounded by table contents + the two computed-call sites.

## 2. Adjacency table (internal edges, among the 27 non-thunk functions)

Direct `CALL` edges (UNCONDITIONAL_CALL xrefs + analyze_function_complete callees):

| # | Caller | Callee | Evidence |
|---|---|---|---|
| 1 | `main` | `chk_selftest` | COMPUTED_CALL @0x1011f0 |
| 2 | `main` | `cry_selftest` | COMPUTED_CALL @0x1011f0, @0x101257 |
| 3 | `main` | `prs_selftest` | indirect via table slot 0x104d60 (DATA xref) |
| 4 | `main` | `mtx_selftest` | indirect via table slot 0x104d70 (DATA xref) |
| 5 | `main` | `str_selftest` | indirect via table slot 0x104d88 (DATA xref) |
| 6 | `_start` | `main` | DATA xref @0x101278 (main passed as arg to `__libc_start_main`) |
| 7 | `__do_global_dtors_aux` | `deregister_tm_clones` | UNCONDITIONAL_CALL @0x101327 |
| 8 | `cry_selftest` | `cry_keywrap` | UNCONDITIONAL_CALL @0x1017d6 |
| 9 | `cry_keywrap` | `cry_b64like` | UNCONDITIONAL_CALL @0x10173a |
| 10 | `mtx_selftest` | `mtx_mul` | UNCONDITIONAL_CALL @0x101991 |
| 11 | `prs_selftest` | `prs_parse_line` | UNCONDITIONAL_CALL @0x101df1 |
| 12 | `prs_selftest` | `prs_int_value` | UNCONDITIONAL_CALL @0x101e65 |
| 13 | `prs_selftest` | `prs_count_kv` | UNCONDITIONAL_CALL @0x101e87 |
| 14 | `prs_int_value` | `prs_parse_line` | UNCONDITIONAL_CALL @0x101d38 |
| 15 | `str_selftest` | `str_is_palin_ci` | UNCONDITIONAL_CALL @0x10216e |

**Edge count: 15 internal edges** (10 direct CALL + 5 main→selftest, 4 of them pointer-table).
Plus one caller outside the 27: `frame_dummy → register_tm_clones` (UNCONDITIONAL_CALL @0x101344;
`frame_dummy` is not in the non-thunk function list returned by `/find_functions`).

## 3. Entry points (no internal callers)

- `_start` (0x101260) — ELF entry; → `__libc_start_main(main)`
- `_init` (0x101000) — DT_INIT (`__gmon_start__` only; no internal callees)
- `main` (0x101140) — root of all app logic
- `__do_global_dtors_aux` (0x101300) — DT_FINI_ARRAY slot @0x104d38
- `_fini` (0x102198) — DT_FINI (no internal edges at all)

## 4. Leaves / isolated functions

True leaves (have callers, no internal callees): `deregister_tm_clones`, `cry_b64like`,
`mtx_mul`, `str_is_palin_ci`, `prs_parse_line`, `prs_count_kv`, and `chk_selftest` (see §6).

**Isolated (zero internal callers AND zero internal callees — dead inside the binary):**
`chk_crc32`, `chk_fletcher`, `cry_hash`, `cry_xor_crypt`, `mtx_fill_seed`, `mtx_trace`,
`str_rotkey`, `str_count_alpha`. Each has only the EXTERNAL "Entry Point" xref (i.e. reachable
only if exported/linked externally).

## 5. Module-family coupling

| Family | Internal edges | Cross-family edges |
|---|---|---|
| cry | selftest→keywrap→b64like | **0** |
| chk | (none — see §6) | **0** |
| prs | selftest→{parse_line, int_value, count_kv}; int_value→parse_line | **0** |
| mtx | selftest→mul | **0** |
| str | selftest→is_palin_ci | **0** |

The five families are **fully decoupled**: not a single internal call crosses a family boundary;
no family calls into libc-shared helpers either. The only coupling hub is `main`'s dispatch table.

## 6. Do `*_selftest` functions call their module siblings?

| selftest | sibling calls | siblings NOT called |
|---|---|---|
| `chk_selftest` | **none** — inlines CRC32 table build (0xEDB88320, 4-way unrolled) + CRC over `"check"` inline, compares folded const `0xc37153ec`; never calls `chk_crc32`/`chk_fletcher` | both (fletcher never invoked anywhere) |
| `cry_selftest` | `cry_keywrap` only | `cry_hash`, `cry_xor_crypt` |
| `mtx_selftest` | `mtx_mul` only | `mtx_fill_seed`, `mtx_trace` |
| `prs_selftest` | all three: `prs_parse_line`, `prs_int_value`, `prs_count_kv` | — (only fully-covering selftest) |
| `str_selftest` | `str_is_palin_ci` only | `str_rotkey`, `str_count_alpha` |

Consequence: 8 of 22 non-main non-crt functions are never exercised by the selftests.

## 7. Graph shape (text)

```
_start → main →(table)→ {cry,chk,prs,mtx,str}_selftest
  cry_selftest → cry_keywrap → cry_b64like
  chk_selftest → (nothing; self-contained)
  prs_selftest → prs_int_value → prs_parse_line
               → prs_count_kv, prs_parse_line
  mtx_selftest → mtx_mul
  str_selftest → str_is_palin_ci
crt chain: _init →(ext)  __do_global_dtors_aux → deregister_tm_clones
           frame_dummy(ext of slice) → register_tm_clones   _fini →(nothing)
isolated: chk_crc32 chk_fletcher cry_hash cry_xor_crypt mtx_fill_seed mtx_trace
          str_rotkey str_count_alpha
```

Deepest internal path: `main → prs_selftest → prs_int_value → prs_parse_line` (depth 3,
or 4 counting `_start → main`).

## Verification notes
- `/get_full_call_graph` server edge_count=43 (includes thunk→GOT and libc edges); my 15-edge
  internal set is the exact subset with both endpoints non-thunk and internal (11 of the 43
  server edges are internal CALL edges; the 4 pointer-table main edges are absent from it —
  recovered via `/read_memory` + DATA/COMPUTED_CALL xrefs, which is why table-based edges are
  flagged "indirect").
- All 27 functions tagged `par-analyzed-09`; verified by re-pull of `/find_functions`
  (27/27 show the tag).

API calls made: 35
(find_functions ×2 = 2, analyze_function_complete ×27, /mcp/schema, batch get_xrefs_to,
get_full_call_graph, read_memory ×2, POST add_function_tag batch ×1)
