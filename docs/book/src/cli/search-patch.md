# Search & Patch

## Find / search

The `find` group (alias `search`) locates code and data via Ghidra's search
APIs:

```bash
ghidra find string <pattern>       # locate a string
ghidra find bytes <hex>            # locate a byte pattern
ghidra find function <pattern>     # find functions by name pattern
ghidra find calls <target>         # find call sites for a target
```

Each command is a thin pass-through over a Ghidra primitive: `find bytes` and
`find string` use `Memory.findBytes`, `find function` iterates the function
manager by name pattern, and `find calls` returns the call-site references to a
target.

## Patch

The `patch` group modifies program bytes in the warm bridge and can export the
patched image:

```bash
ghidra patch bytes <address> <hex>          # overwrite bytes at an address
ghidra patch nop <address> [--count N]      # replace instruction(s) with NOPs
ghidra patch export -o <output>             # write the patched program to a file
```

`patch bytes` writes raw hex at the address. `patch nop` replaces the
instruction at the address — or, with `--count N`, `N` consecutive instructions
starting there — with NOPs. The NOP bytes are assembled for the program's own
language via Ghidra's assembler, so the encoding is correct for the target
architecture (x86, ARM, AArch64, MIPS, …); if the assembler cannot produce a NOP
for the processor, the command returns a clear error rather than writing invalid
bytes. `patch export` serializes the current (patched) program to `--output`/`-o`.
