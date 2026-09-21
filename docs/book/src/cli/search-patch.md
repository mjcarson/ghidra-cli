# Search & Patch

## Find / search

The `find` group (alias `search`):

```bash
ghidra find string <pattern>       # locate a string
ghidra find bytes <hex>            # locate a byte pattern
ghidra find function <pattern>     # find functions by name pattern
ghidra find calls <target>         # find call sites for a target
ghidra find crypto                 # heuristic crypto-constant detection
ghidra find interesting            # heuristic "interesting" findings
```

`find crypto` and `find interesting` are heuristic sweeps: the former looks for
known cryptographic constants/signatures, the latter surfaces potentially
noteworthy locations (e.g. suspicious APIs, anti-analysis patterns).

## Patch

The `patch` group modifies program bytes in the warm bridge and can export the
patched image:

```bash
ghidra patch bytes <address> <hex>     # overwrite bytes at an address
ghidra patch nop <address>             # replace an instruction with NOPs
ghidra patch export -o <output>        # write the patched program to a file
```

`patch bytes` writes raw hex at the address; `patch nop` replaces the
instruction at the address with architecture-appropriate NOPs. `patch export`
serializes the current (patched) program to `--output`/`-o`.

> See [Known Limitations](../reference/limitations.md) for notes on
> `patch nop --count` handling.
