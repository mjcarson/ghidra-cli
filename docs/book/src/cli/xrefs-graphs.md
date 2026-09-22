# Cross-References & Graphs

## Cross-references

The `x-ref` group (aliases `xref`, `xrefs`, `crossref`, `crossrefs`):

```bash
ghidra x-ref to   <target>     # references TO an address/function
ghidra x-ref from <target>     # references FROM an address/function
ghidra x-ref list <target>     # all references at/for a target
```

Targets accept a name, address, or `FUN_<hex>` (positional or `--target`).

The `ref` group (aliases `reference`, `references`) is the write side — it
creates and deletes references (the `x-ref` group only reads them):

```bash
ghidra ref add <from> <to> [--type TYPE] [--operand N]   # TYPE: CALL|JUMP|READ|WRITE|DATA (default DATA)
ghidra ref delete <from> <to> [--operand N]              # alias: rm
```

`ref add` creates a memory reference from `<from>` to `<to>` (useful for fixing a
missed computed call/jump). `ref delete` removes matching references between the
two addresses, optionally limited to a specific operand index.

## Call graphs

The `graph` group (aliases `callgraph`, `cg`):

```bash
ghidra graph calls [--limit N]              # whole-program call graph
ghidra graph callers <target> [--depth D]   # who calls this function
ghidra graph callees <target> [--depth D]   # what this function calls
ghidra graph export FORMAT                  # export the graph (e.g. dot, json)
```

`--depth` bounds how many levels of callers/callees to traverse (default 1); a
depth of `0` disables the limit and traverses the entire reachable tree. `graph
export` takes a format such as `dot` (Graphviz) or `json` for downstream
tooling; the DOT writer escapes function-name labels, so demangled names
containing quotes or backslashes produce valid DOT.

Combine with formatting for readable output:

```bash
ghidra graph callers main --depth 2 -o tree
ghidra graph export dot > callgraph.dot
```
