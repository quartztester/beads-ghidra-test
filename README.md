# beads-ghidra-test

Small multi-module C program used to smoke-test a reverse-engineering
toolchain before an official decompilation engagement:

- **beads** (`bd`) for tracked, claimable work items
- **Ghidra** headless import + auto-analysis
- **GhidraMCP** REST server (GhidraMCP 7.1.0 headless, loopback :8089)
- **parallel subagents** — one agent per module, 5 at a time

The binary `vaultkey` is a synthetic "license checker"-style tool with five
independent modules. Each module carries a unique marker string and magic
constants so an agent's findings can be machine-checked against ground truth.

## Layout

```
src/            annotated source (ground truth — analysts don't read it)
vaultkey        the test binary (x86-64 ELF, gcc -O2, symbols kept)
Makefile        make / make test / make stripped
SMOKE_TEST.md   the 5-agent parallel smoke protocol
```

## Modules

| prefix | module   | file            |
|--------|----------|-----------------|
| `cry_` | crypto   | mod_crypto.c    |
| `chk_` | checksum | mod_checksum.c  |
| `prs_` | parser   | mod_parser.c    |
| `mtx_` | matrix   | mod_matrix.c    |
| `str_` | strings  | mod_strings.c   |

`./vaultkey audit` runs all module selftests.

See SMOKE_TEST.md for the ground-truth table and the agent protocol.
