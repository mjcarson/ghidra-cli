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
ghidra memory write <address> <bytes>   # write bytes (hex)  — NOT YET IMPLEMENTED
ghidra memory search <pattern>          # search memory      — NOT YET IMPLEMENTED
```

`memory map` returns blocks with name, start/end, size, permissions, and
initialized/loaded flags (see the [Data Models](../library/models.md)
`MemoryBlock`).

> **Caveat:** `memory write` and `memory search` are accepted by the CLI (and
> the `Memory::write`/`Memory::search` facade methods) but the bridge implements
> **no `write_memory`/`search_memory` handler**, so they currently return an
> `Unknown command` error. To persist byte changes to a file today, use `patch
> bytes` and patch export in [Search & Patch](./search-patch.md). See [Known
> Limitations](../reference/limitations.md).
