# Strings, Symbols & Memory

## Strings

The `strings` group (aliases `string`, `str`):

```bash
ghidra strings list [--filter EXPR] [--sort FIELD] [--limit N]   # alias: ls
ghidra strings refs <string>                                     # references (alias: references, xrefs)
```

`strings list` is a full query command. `refs` finds cross-references to a
string value.

## Symbols

The `symbol` group (aliases `sym`, `symbols`):

```bash
ghidra symbol list [--filter EXPR] [--limit N]      # alias: ls
ghidra symbol get <name>
ghidra symbol create <address> <name>
ghidra symbol delete <name>
ghidra symbol rename <old> <new>
```

There is also a **top-level `rename`** shortcut (alias `mv`) for
`symbol rename`:

```bash
ghidra rename <old> <new>
ghidra mv <old> <new>
```

## Memory

The `memory` group (alias `mem`):

```bash
ghidra memory map                       # memory block layout
ghidra memory read  <address> <size>    # read bytes
ghidra memory write <address> <bytes>   # write bytes (hex)
ghidra memory search <pattern>          # search memory for a byte/string pattern
```

`memory map` returns blocks with name, start/end, size, permissions, and
initialized/loaded flags (see the [Data Models](../library/models.md)
`MemoryBlock`).

`memory read` resolves its `<address>` through the bridge's `resolveAddress()`,
so a symbol name, `FUN_<hex>`, or named-hex form works alongside a raw hex
address. It returns the raw `hex` bytes plus a `pointers` array that
reinterprets the bytes as pointer-sized windows using the program's own default
pointer size and endianness (so 32-bit and big-endian programs decode
correctly). A window whose value lands on a real function entry (guarded by the
program's memory map, for any architecture and image base) is annotated with the
`function` name.

`memory write` writes raw hex bytes at an address (clearing any code units in
the span first) via Ghidra's `Memory.setBytes`. `memory search` scans program
memory with `Memory.findBytes`: an even-length, all-hex `<pattern>` is matched
as raw bytes, otherwise it is matched as UTF-8 text. The response reports the
`total` number of matches alongside a capped `results` list, and sets
`truncated: true` when the total exceeds the cap — so a partial result is always
distinguishable from a complete one.
