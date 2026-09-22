# Command Overview

The CLI binary is `ghidra`. Commands are grouped by theme below; each group has
its own reference chapter. Many groups have short aliases (shown in
parentheses).

| Group | Commands | Chapter |
|-------|----------|---------|
| Bridge lifecycle | `start`, `stop`, `restart`, `status`, `ping` | [Bridge & Project](./bridge-project.md) |
| Project | `project create\|list\|info\|delete` | [Bridge & Project](./bridge-project.md) |
| Setup / health | `setup`, `init`, `doctor`, `version`, `config`, `set-default` | [Bridge & Project](./bridge-project.md) |
| Import / analysis | `import`, `analyze` | [Import & Analysis](./import-analyze.md) |
| Program (`prog`, `programs`) | `list`, `open`, `close`, `delete`, `info`, `export` | [Import & Analysis](./import-analyze.md) |
| Function (`fn`, `func`) | `list`, `get`, `decompile`, `disasm`, `calls`, `xrefs`, `rename`, `create`, `delete`, `set-signature`, `set-return-type`, `set-calling-convention`, `set-var-type`, `set-var-name`, `set-flag` | [Functions & Decompilation](./functions.md) |
| Decompile / disasm shortcuts | `decompile` (`decomp`, `dec`), `disasm` (`dis`) | [Functions & Decompilation](./functions.md) |
| Strings (`string`, `str`) | `list`, `refs` | [Strings, Symbols & Memory](./strings-symbols-memory.md) |
| Symbol (`sym`) | `list`, `get`, `create`, `delete`, `rename`; top-level `rename` (`mv`) | [Strings, Symbols & Memory](./strings-symbols-memory.md) |
| Memory (`mem`) | `map`, `read`, `write`, `search` | [Strings, Symbols & Memory](./strings-symbols-memory.md) |
| XRef (`xref`, `xrefs`, `crossref`) | `to`, `from`, `list` | [Cross-References & Graphs](./xrefs-graphs.md) |
| Ref (`reference`, `references`) | `add`, `delete` (write side of xrefs) | [Cross-References & Graphs](./xrefs-graphs.md) |
| Graph (`callgraph`, `cg`) | `calls`, `callers`, `callees`, `export` | [Cross-References & Graphs](./xrefs-graphs.md) |
| Type (`types`) | `list`, `get`, `create`, `apply`, `delete`, `rename`, `create-enum`, `typedef`, `add-field`, `del-field` | [Types & Comments](./types-comments.md) |
| Comment (`comments`) | `list`, `get`, `set`, `delete` | [Types & Comments](./types-comments.md) |
| Equate (`equates`) | `set`, `get`, `list`, `delete` | [Types & Comments](./types-comments.md) |
| Find (`search`) | `string`, `bytes`, `function`, `calls` | [Search & Patch](./search-patch.md) |
| Patch | `bytes`, `nop`, `export` | [Search & Patch](./search-patch.md) |
| Listing edits | `clear`, `disassemble-at` (`disasm-at`) | [Search & Patch](./search-patch.md) |
| Entry points (`entrypoint`, `entry`) | `add`, `remove`, `list` | [Search & Patch](./search-patch.md) |
| Script (`scripts`) | `run`, `python`, `java`, `list` | [Scripts, Diff & Batch](./scripts-diff-batch.md) |
| Diff | `programs`, `functions` | [Scripts, Diff & Batch](./scripts-diff-batch.md) |
| Batch | `batch` | [Scripts, Diff & Batch](./scripts-diff-batch.md) |
| Query | `query`, `summary` (`info`), `stats`, `dump`/`export` | [Query & Filtering](./query.md) |

## Function targets

Commands that take a function accept it as a **positional** argument or via
`--target`, and the value can be a name, an address (`0x...`), or a Ghidra
`FUN_<hex>` label:

```bash
ghidra function decompile main
ghidra function decompile 0x00401000
ghidra function decompile --target FUN_00401000
```

## `--program` switching

Any command that names a `--program` different from the bridge's currently open
program triggers an automatic `open_program` before the command runs. The set
of commands that support this is defined by `extract_program_from_command` in
`src/main.rs`.

> For the exhaustive per-flag listing, the repository `README.md` is the
> condensed companion to these chapters. This book focuses on grouped,
> example-driven usage and the behavior behind each command.
