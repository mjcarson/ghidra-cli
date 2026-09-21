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
ghidra memory search <pattern>          # search memory
```

`memory map` returns blocks with name, start/end, size, permissions, and
initialized/loaded flags (see the [Data Models](../library/models.md)
`MemoryBlock`). `memory write` modifies program memory in the warm bridge; to
persist changes to a file, see patch export in [Search & Patch](./search-patch.md).
