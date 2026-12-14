# Findings — partition 02, slice cry_hash + cry_b64like (vaultkey)

Analyzed via GhidraMCP REST (http://127.0.0.1:8089, program=vaultkey). Read-only analysis plus
function tags. Both functions tagged `par-analyzed-02`.

## Module overview — crypto primitives (cry_*)

`cry_hash` and `cry_b64like` are two of the five `cry_*` primitives (`cry_hash`,
`cry_xor_crypt`, `cry_b64like`, `cry_keywrap`, `cry_selftest`). They are leaf helpers with no
callees:

- `cry_hash` (0x101580): FNV-1 variant string hash, seed **0xc0ffee11**, FNV-32 prime
  **0x1000193**. The seed constant 0xc0ffee11 recurs module-wide — also in
  `cry_xor_crypt` (mov at 0x15c0), `cry_keywrap` (0x16bb, 0x16f7) and `cry_selftest` (0x176f) —
  i.e. it doubles as the crypto "magic" seed for the whole crypto module.
- `cry_b64like` (0x1015f0): base64-style encoder over a custom 64-char alphabet
  `ABC...XYZabc...xyz0..9+*` (identical to RFC 4648 base64 **except index 63 is `*` instead
  of `/`**). Verified present in `.rodata` at VA 0x31a0 (file offset 0x31a0; disassembly loads
  it via `lea 0x1b8f(%rip),%rcx  # 31a0 <CRY_ALPHA>`).
- Cross-module wiring: `cry_selftest` (0x101760, caller `main`) inlines the same
  `h = h*0x1000193 ^ c` loop over the literal `"vault"` instead of calling `cry_hash`, then
  calls `cry_keywrap`, which calls `cry_b64like` at 0x10173a. So `cry_hash` itself has zero
  internal callers (exported/Entry-Point xref only) — likely used by external API consumers or
  dead in this binary. No direct data-flow observed into `prs_*`, `str_*`, `mtx_*`, `chk_*`
  beyond `main` orchestrating selftests.

## cry_hash — 0x101580

- **Purpose:** 32-bit string hash (seeded FNV variant). Signature `uint cry_hash(char *s)`.
- **Algorithm (from decompiled C, confirmed against disasm IMUL/XOR loop at 0x1590–0x15a3):**
  ```c
  uint h = 0xc0ffee11;
  for (each byte c of s, stop at NUL)
      h = h * 0x1000193 ^ c;      // multiply-then-XOR = FNV-1 ordering
  return h;                        // empty string -> 0xc0ffee11
  ```
  - **0x1000193** = 16777619, the standard FNV-1/FNV-1a 32-bit prime.
  - **0xc0ffee11** = non-standard seed instead of FNV offset basis 0x811c9dc5 → not
    interoperable with stock FNV-1. Byte order of the multiply-then-XOR makes it FNV-1 (not
    the more common FNV-1a).
  - Constants verified in binary: `mov $0xc0ffee11,%eax` at 0x1587.
- **Xrefs:** 1 total — `Entry Point` (EXTERNAL) only; no internal callers. `cry_selftest`
  replicates the loop inline rather than calling it.
- **Test vector (computed):** cry_hash("vault") = 0xac5bf3e7; cry_hash("") = 0xc0ffee11.
- **Confidence: high.** Trivial leaf, C matches disasm line-for-line.

## cry_b64like — 0x1015f0

- **Purpose:** base64-like encoder (no padding). Signature
  `ulong cry_b64like(uchar *in, char *out, int len)`.
- **Algorithm (decompiled + disasm confirmed):**
  - `len < 3`: writes single NUL to `out[0]`, returns 0.
  - Loop over full 3-byte groups: packs `n = in[i]<<16 | in[i+1]<<8 | in[i+2]`, writes four
    alphabet chars `ALPHA[n>>18]`, `ALPHA[n>>12 & 0x3f]`, `ALPHA[n>>6 & 0x3f]`,
    `ALPHA[n & 0x3f]` as one 32-bit store (Ghidra renders this as the CONCAT chain with the
    alphabet string inlined), advances 3 in / 4 out. Loop guard
    `(pbVar5 - in + 2) < len` ⇒ exactly `floor(len/3)` groups.
  - Trailing 1–2 bytes are **dropped silently; no padding chars emitted**. Output is
    NUL-terminated; return value = number of characters written (`4*floor(len/3)`).
- **Constants / data:**
  - Alphabet string `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+*`
    confirmed in binary: `strings -t x vaultkey` → file offset 0x31a0, inside `.rodata`
    (section header: `.rodata` VA 0x3000 = file offset 0x3000, so VA 0x31a0). Disasm label:
    `CRY_ALPHA` at 0x31a0, loaded at 0x160a via RIP-relative `lea`.
  - Alphabet[62]=`+`, [63]=`*` — sole deviation from RFC 4648 base64 (`/` at 63). Hence
    "b64**like**".
- **Callers / xrefs:** 2 — Entry Point (export) + UNCONDITIONAL_CALL from `cry_keywrap`
  (call site 0x10173a, verified in objdump: `call 15f0 <cry_b64like>`). `cry_keywrap`
  key-wraps bytes (XOR chain seeded with 0xc0ffee11) then encodes the wrapped blob with this
  encoder to produce a printable wrapped-key string.
- **Test vectors (model cross-check):** encoder reimplemented in Python reproduces standard
  base64 for inputs with no 62/63 index chars: "vault" → `dmF1` (trailing "lt" dropped),
  "The quick" → `VGhlIHF1aWNr`.
- **Caveat:** no bounds parameter on `out`; caller must size ≥ `4*floor(len/3)+1`. Not a bug
  per se but a trust-boundary assumption inherited by `cry_keywrap`.
- **Confidence: high.**

## Cross-module interaction summary

| Consumer | Interaction |
|---|---|
| cry_selftest (0x101760) | inlines cry_hash's exact loop (seed 0xc0ffee11, prime 0x1000193) over "vault"; calls cry_keywrap |
| cry_keywrap (0x1016b0) | calls cry_b64like at 0x10173a; uses 0xc0ffee11 seed (0x16bb, 0x16f7) |
| cry_xor_crypt (0x1015b0) | shares seed constant 0xc0ffee11 (0x15c0) — same module "key material" |
| main | drives cry_selftest; no direct calls into either slice function |
| prs_* / str_* / mtx_* / chk_* | no observed call or data edges to cry_hash / cry_b64like |

## API calls made: 8

1. GET /find_functions?limit=100
2. GET /analyze_function_complete?function=cry_hash
3. GET /analyze_function_complete?function=cry_b64like
4. GET /get_xrefs_to?address=00101580
5. GET /get_xrefs_to?address=001015f0
6. GET /analyze_function_complete?function=cry_selftest (caller-context only)
7. POST /add_function_tag cry_hash → par-analyzed-02
8. POST /add_function_tag cry_b64like → par-analyzed-02
