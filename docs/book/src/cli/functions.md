# Functions & Decompilation

The `function` group (aliases `fn`, `func`, `functions`) is the core of
interactive analysis. Function targets accept a name, address, or `FUN_<hex>`,
positionally or via `--target` (see [Command Overview](./overview.md)).

## Listing and inspecting

```bash
ghidra function list [--filter EXPR] [--sort FIELD] [--limit N] [-o FMT]
ghidra function get <target>          # details (alias: show, detail)
ghidra function calls <target>        # call sites that call this function (its callers)
ghidra function xrefs <target>        # references to this function
```

`function list` is a full query command — see [Query & Filtering](./query.md)
for filter/sort/field/pagination semantics.

## Decompilation

```bash
ghidra decompile <target>                       # top-level shortcut (decomp, dec)
ghidra function decompile <target> [--with-vars] [--with-params]
```

- `--with-vars` — include local variables (name, type, storage).
- `--with-params` — include parameters (name, type, storage).

The per-function decompiler timeout is `GHIDRA_CLI_DECOMPILE_TIMEOUT` seconds
(default 30). On failure, the bridge returns a descriptive
`Decompilation failed for <name> @ <addr>: <reason>` message rather than a bare
string; these are logged at WARN because callers handle them.

> **.NET note:** if a decompile result looks like .NET managed code (e.g.
> contains `halt_baddata()`), the CLI prints a warning — Ghidra cannot decompile
> .NET IL bytecode; use a dedicated .NET decompiler instead.

## Disassembly

```bash
ghidra disasm <target> [-n N]                  # top-level shortcut (dis)
ghidra function disasm <target>
```

`-n/--instructions N` limits the number of instructions on the top-level
`disasm`. Compact format renders each instruction as
`address  bytes  mnemonic  operands`.

## Mutations

```bash
ghidra function rename <old> <new>
ghidra function create <address> [name]
ghidra function delete <target>

ghidra function set-signature <target> --signature "int main(int argc, char** argv)"
ghidra function set-return-type <target> --type int
ghidra function set-calling-convention <target> --convention __stdcall
ghidra function set-var-type <target> --var local_8 --type "char *"
ghidra function set-var-name <target> --var local_8 --new-name counter
ghidra function set-flag <target> --flag noreturn [--enabled false]
```

- `set-signature` parses a full C-style signature.
- `set-return-type` takes `--type`.
- `set-calling-convention` takes `--convention` (e.g. `__cdecl`, `__stdcall`,
  `__fastcall`).
- `set-var-type` retypes a named local/parameter in the decompiler view
  (`--var` + `--type`).
- `set-var-name` renames a named local/parameter, keeping its type (`--var` +
  `--new-name`).
- `set-flag` toggles a boolean function flag: `noreturn`, `inline`, or
  `varargs`. `--enabled` defaults to `true`; pass `--enabled false` to clear it.
  Marking a function `noreturn` improves decompilation across its callers.

These edits persist to the program in the warm bridge and are reflected in
subsequent decompilation. Type names are resolved by the bridge's
`resolveDataType()` (path, name scan, and pointer syntax).
