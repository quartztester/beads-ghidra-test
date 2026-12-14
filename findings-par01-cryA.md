# Findings — Partition 01, slice cry-A (cry_xor_crypt, cry_keywrap, cry_selftest)

Binary: `vaultkey` (stripped-then-labeled PIE ELF, Ghidra image base 0x1000000 → ELF vaddr = Ghadra addr − 0x1000000).
Method: GhidraMCP REST (analyze_function_complete, get_xrefs_to, find_functions, add_function_tag), cross-verified against `objdump -d` of the in-repo `vaultkey` ELF and raw byte-grep of magic constants in the file. Read-only analysis; no rename/patch/write endpoints used.

## Module overview — cry (crypto), slice A

The cry module is a small hand-rolled crypto kit built on **two shared primitives**:

1. **FNV-1a 32-bit hash with a custom offset basis**: seed `0xc0ffee11` (NOT the standard `0x811c9dc5`), standard FNV prime `0x1000193`, XOR-after-multiply order. Used by `cry_hash` (out of slice) and inlined in `cry_keywrap` + `cry_selftest`.
2. **MSVC CRT `rand()` LCG as a keystream generator**: state = state × `0x41c64e6d` + `0x3039`, output byte = `(state >> 16) & 0xff`, initial state `0xc0ffee11` (appears in decompilers as signed `-0x3f0011ef`; −0x3f0011ef = 0xC0FFEE11 confirmed). Used by `cry_xor_crypt` (per-byte stream) and `cry_keywrap` (4-byte key fold).

Constant grounding (little-endian byte search in the ELF file):
- `6d 4e c6 41` (0x41c64e6d): file offsets 0x15ca (in cry_xor_crypt @0x15c8), 0x1712 (in cry_keywrap @0x1710).
- `93 01 00 01` (0x1000193): 0x1592 (cry_hash), 0x16e2 (cry_keywrap), 0x1792 (cry_selftest).
- `11 ee ff c0` (0xc0ffee11): 0x1588 (cry_hash), 0x15c1 (cry_xor_crypt), 0x16bc + 0x16f8 (cry_keywrap, twice: FNV seed + LCG seed), 0x1770 (cry_selftest).
- ASCII `"vault\0"` at file/vaddr 0x305b (.rodata), referenced RIP-relative by cry_selftest @0x1768.

Interaction with other modules: cry is invoked from `main` only through `cry_selftest`, via a **self-test dispatch table in .data.rel.ro @0x4d40** of {name-ptr, fn-ptr} pairs: {0x302f "crypto"→0x1760 cry_selftest}, {0x3036 "checksum"→0x14b0 chk_selftest}, {0x303f "parser"→0x1dc0 prs_selftest}, {0x3046 "matrix"→0x18d0 mtx_selftest}, {0x304d "strings"→0x20a0 str_selftest}. This table explains the two COMPUTED_CALL xrefs from main (0x1011f0, 0x101257) and the DATA xref @0x4d48 (entry for "crypto"). main prints "OK"/"FAIL" (rodata 0x3004/0x3009) per status. No cry function calls into prs_/str_/mtx_/chk_ code; intra-module edges are cry_selftest → cry_keywrap → cry_b64like, and cry_keywrap duplicates (does not call) cry_hash's FNV loop and cry_xor_crypt's LCG.

---

## cry_xor_crypt — 0x001015b0 (ELF 0x15b0)

- **Prototype (from objdump, authoritative over Ghidra's locked-but-wrong RCX/RDX/R8 storage):** `int cry_xor_crypt(const unsigned char *src /*rdi*/, unsigned char *dst /*rsi*/, int len /*edx*/)`; returns `len` in EAX.
- **Purpose:** symmetric XOR stream "cipher" — keystream from the MSVC `rand()` LCG.
- **Algorithm (verified @0x15b4–0x15ec):**
  ```c
  int cry_xor_crypt(uchar *src, uchar *dst, int len) {
      if (len > 0) {
          unsigned int s = 0xc0ffee11;              // @15c0 (Ghidra shows -0x3f0011ef)
          for (int i = 0; i < len; i++) {
              s = s * 0x41c64e6d + 0x3039;          // @15c8/@15ce  MSVC LCG
              dst[i] = src[i] ^ (unsigned char)(s >> 16);  // @15d7 shr 16, @15db-@15df xor+store
          }
      }
      return len;
  }
  ```
  First keystream bytes for the fixed seed: `a7 cc 18 e4 …` (computed). Fixed-seed, no IV, no key material → trivially breakable; it is an obfuscation/encoding layer, not real encryption. Encryption == decryption (run twice).
- **Xrefs:** count 1 — EXTERNAL only ("Entry Point", export). **No internal callers**: the binary never invokes it; it is module API surface (likely exercised by the external test harness). Callee/caller lists empty; no stack canary, leaf function.
- **Confidence: high.** Disassembly, decompiler and constant grep all agree; Ghidra's parameter storage is the only discrepancy (register-unaff artifact, args actually rdi/rsi/edx per prologue `mov %edx,%eax; test %edx,%edx` and store `(%rsi,%r8,1)`).

## cry_keywrap — 0x001016b0 (ELF 0x16b0)

- **Prototype (recovered; Ghidra shows `void(void)` — wrong):** `int cry_keywrap(const char *passphrase /*rdi*/, char *out /*rsi*/)` — returns whatever `cry_b64like` returns (EAX) = encoded length.
- **Purpose:** derive a 4-byte wrapped key from a passphrase (FNV digest folded into an LCG keystream), then base64-like-encode it into `out`.
- **Algorithm (verified @0x16b4–0x1753):**
  1. `mov %rsi,%rdx` parks the out-buffer for the later call (@16b8).
  2. **Inline FNV-1a over NUL-terminated passphrase** (@16bb–0x16f1): `h = 0xc0ffee11; while (*s) h = h*0x1000193 ^ (byte)*s++;` — byte-identical loop to `cry_hash`, duplicated inline, NOT a call. Stored at `rsp+0xc`.
  3. **Key fold, 4 iterations** (@1710–0x1730): `x = 0xc0ffee11; for i in 0..3 { x = x*0x41c64e6d + 0x3039; key[i] = ((x>>16)&0xff) ^ ((byte*)&h)[i]; }` — stack ops `xor (%r9,%rcx,1),%dil` with r9=&h at rsp+0xc and store to rsp+0x10 confirm Ghidra's odd `local_28[i + -4]` reads are the 4 little-endian bytes of the hash. This is the same LCG as `cry_xor_crypt`, seed shared.
  4. `cry_b64like(key /*rdi=pad*/, 4 /*esi=len*/, out /*rdx*/)` @173a → out receives the 64-char-alphabet (`CRY_ALPHA` @0x31a0) encoding of the 4 key bytes; NUL-terminated by b64like (@1692 `movb $0x0`).
  5. Stack canary (`%fs:0x28`) → `__stack_chk_fail` @1754.
- **Xrefs:** 2 — export + UNCONDITIONAL_CALL from `cry_selftest+0x76` (0x1017d6). Only internal consumer is the self-test.
- **Confidence: high** on algorithm and constants; **medium** on exact return value (depends on cry_b64like's return, out of slice; selftest's `== 4` check is the external evidence for expected output length).

## cry_selftest — 0x00101760 (ELF 0x1760)

- **Prototype:** `unsigned char cry_selftest(void)` (return resolved; EAX byte). Stack canary present.
- **Purpose:** cry-module integrity/behavior self-test run at startup via the main dispatch table; returns a 0–3 status byte consumed by main ("OK"/"FAIL" printer).
- **Algorithm (verified @0x1764–0x17f5):**
  1. **Inline FNV-1a of the rodata literal `"vault"`** (@0x305b via `lea 0x18ec(%rip)` @1768): seed 0xc0ffee11, prime 0x1000193; first byte `'v' (0x76)` is preloaded at @1787 and the loop exits before hashing the NUL → digest of the 5 chars = 0xac5bf3e7 (computed).
  2. Degenerate post-loop check @17ad: `cmp %ecx,%esi` compares the last pre-XOR multiply product `h("vaul")*0x1000193 = 0xac5bf393` against the last byte value `0x74`. Never equal (verified numerically) → the `return 1` path (@17a8) is effectively dead; execution always falls to the keywrap call.
  3. `cry_keywrap("vault" /*rdi*/, stack buffer /*rsi=rsp*/)`.
  4. Status: `EAX != 4` → **2** (@17dd–0x17e5). Else `status = (out[4] != 0) ? 3 : 0` via branchless `movzbl 0x4(%rsp); neg; sbb; and 3` (@17e7–0x17f0) — out[4] is the first char of b64like's tail-group for the 4-byte input.
  So: **0 = full pass, 2 = keywrap output length wrong, 3 = length ok but tail byte nonzero, 1 = dead branch** (hash-check artifact).
- **Xrefs:** 4 — export, DATA xref @0x4d48 (pointer slot in the .data.rel.ro self-test table, entry `"crypto"`), and two COMPUTED_CALLs from `main` (0x1011f0, 0x101257) iterating that table alongside chk/prs/mtx/str selftests.
- **Confidence: high** on structure and status encoding; **high** on the dead-branch finding (arithmetic checked). Note: repo doc `docs/fn-cry_selftest.md` says the FNV loop "runs through the NUL byte" and the result "0x3bc0f4a5 including the NUL multiply" is "compared against 0"; the objdump shows the loop stops at the NUL without hashing it (eax preloaded 0x76, exit on `next==0`) and the final `cmp` is intermediate-product vs last-byte, not vs 0. My reading is from operand-level asm; treat the older doc's hash value as unverified.

---

## Cross-module summary

- cry exposes a fixed-seed, fixed-key toolkit: every constant (`0xc0ffee11` seed, MSVC LCG pair, FNV prime) is hardcoded; there is no key input path anywhere in cry.
- Reuse pattern: FNV-1a (seed 0xc0ffee11) and MSVC-LCG keystream are *duplicated inline* in cry_keywrap/cry_selftest rather than calling cry_hash/cry_xor_crypt — a deliberate self-containedness (or de-obfuscation) signature; a fingerprint of identical loop shapes with the same immediates identifies all cry-module functions.
- main → {cry,chk,prs,mtx,str}_selftest via the 5-entry .data.rel.ro table @0x4d40; cry's status byte must read 0 for "OK".

## Tags applied
`par-analyzed-01` added to cry_xor_crypt (0x1015b0), cry_keywrap (0x1016b0), cry_selftest (0x101760) — all three confirmed `status: success` in POST responses.

API calls made: 12 (find_functions ×2 incl. tag readback, analyze_function_complete ×3, get_xrefs_to ×3, list_program_items ×1, add_function_tag ×3)
