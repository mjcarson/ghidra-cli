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
manager by name pattern, and `find calls` returns the call-site references that
call a target (its callers).

`find bytes` takes an even-length, all-hex pattern (spaces and `0x` prefixes are
stripped); an odd number of hex digits is rejected with a clear error. Both
`find bytes` and `find string` cap the returned `results` at 100 and set
`truncated: true` when more matches exist. `find bytes` also reports the `total`
match count, so a partial result is always distinguishable from a complete one.

`find string` reports each match's `length` as a character count, matching
`strings list`.

## Patch

The `patch` group modifies program bytes in the warm bridge and can export the
patched image:

```bash
ghidra patch bytes <address> <hex>          # overwrite bytes at an address
ghidra patch nop <address> [--count N]      # replace instruction(s) with NOPs
ghidra patch export -o <output>             # write the patched program to a file
```

`patch bytes` writes raw hex at the address (an odd number of hex digits is
rejected). Both `patch bytes` and `patch nop` resolve the address through the
bridge's `resolveAddress()`, so a symbol name, `FUN_<hex>`, or named-hex form
works just as it does for `disasm`/`decompile`. `patch nop` replaces the
instruction at the address — or, with `--count N`, `N` consecutive instructions
starting there — with NOPs. The NOP bytes are assembled for the program's own
language via Ghidra's assembler, so the encoding is correct for the target
architecture (x86, ARM, AArch64, MIPS, …); if the assembler cannot produce a NOP
for the processor, the command returns a clear error rather than writing invalid
bytes. `patch export` serializes the current (patched) program to `--output`/`-o`.

## Listing edits

Re-shape the listing when analysis got something wrong:

```bash
ghidra clear <address> [--length N]     # undefine N address units (default 1)
ghidra disassemble-at <address>         # disassemble here, following flow (alias: disasm-at)
```

`clear` undefines existing code units (instructions or data) over the range so
the bytes can be re-typed or re-disassembled; `disassemble-at` then disassembles
from the address following control flow. A common pair: `clear` a
mis-disassembled region, then `disassemble-at` it. (These are distinct from the
read-only `disasm <target>`, which lists existing instructions.)

## Entry points

The `entry-point` group (aliases `entrypoint`, `entry`):

```bash
ghidra entry-point add <address>        # mark an address as a program entry point
ghidra entry-point remove <address>     # alias: rm
ghidra entry-point list                 # alias: ls
```

`list` reports each entry point's address and, when one is a function, its name.
