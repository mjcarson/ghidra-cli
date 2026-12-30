# Bridge Command Catalog

This is the authoritative list of commands the Java bridge
(`GhidraCliBridge.java`) implements — roughly **88** handlers. Each maps a wire
`command` name to Ghidra API calls. The CLI and the async facade are thin
wrappers over these.

## Core

| Bridge command | Purpose |
|----------------|---------|
| `ping` | Liveness check. |
| `bridge_info` | Bridge metadata (current program, program count). |
| `stats` | Program statistics. |

## Program & analysis

| Bridge command | Purpose |
|----------------|---------|
| `import` | Import a binary, by best guess or with an explicit `loader`, `language`, `compiler` and `base`. |
| `analyze` | Run auto-analysis. |
| `list_programs` | List programs in the project. |
| `open_program` | Open/switch program. |
| `program_info` | Program metadata / summary. |
| `program_close` | Close current program. |
| `program_delete` | Delete a program. |
| `program_export` | Export program (xml/json/asm/c). |

## Functions

| Bridge command | Purpose |
|----------------|---------|
| `list_functions` | List functions. |
| `get_function` | Function details. |
| `decompile` | Decompile a function. |
| `disasm` | Disassemble. |
| `find_calls` | Call sites that call a target (its callers). |
| `create_function` | Create a function; undefined bytes at the entry are disassembled first (reported as `disassembled`). |
| `delete_function` | Delete a function. |
| `rename_function` | Rename a function. |
| `rename_function_batch` | Rename many functions in one call, one transaction, and one save; one result row per item. |
| `function_set_signature` | Set full signature. |
| `function_set_return_type` | Set return type. |
| `function_set_calling_convention` | Set calling convention. |
| `set_var_type` | Retype a variable. |
| `set_var_name` | Rename a variable (keeps its type). |
| `function_set_flag` | Set a boolean function flag (`noreturn`/`inline`/`varargs`). |

## Strings, symbols, memory

| Bridge command | Purpose |
|----------------|---------|
| `list_strings` | List strings. |
| `list_imports` | List imports. |
| `list_exports` | List exports. |
| `memory_map` | Memory block layout. |
| `read_memory` | Read bytes. |
| `write_memory` | Write hex bytes at an address (`Memory.setBytes`). |
| `search_memory` | Search memory for a byte/string pattern (`Memory.findBytes`), with `total`/`truncated`. |
| `emulate` | Budgeted, read-only p-code emulation of a function/entry (`PcodeEmulator`); recovers the ASCII/UTF-16LE strings the run wrote. Empty userop library (syscall/cpuid/... stop as `unimplemented_op`), fuel/revisit/deadline/write-ceiling budgets clamped in the driver, never in `MUTATING_COMMANDS`. |
| `symbol_list` | List symbols. |
| `symbol_get` | Symbol details. |
| `symbol_create` | Create symbol. |
| `symbol_delete` | Delete symbol. |
| `symbol_rename` | Rename symbol. |
| `symbol_rename_batch` | Rename many symbols in one call, one transaction, and one save; one result row per item. |

## Cross-references & graphs

| Bridge command | Purpose |
|----------------|---------|
| `xrefs_to` | References to a target. |
| `xrefs_from` | References from a target. |
| `xrefs_list` | All references for a target. |
| `ref_add` | Create a memory reference from one address to another. |
| `ref_delete` | Delete matching reference(s) between two addresses. |
| `graph_calls` | Whole-program call graph. |
| `graph_callers` | Callers of a function. |
| `graph_callees` | Callees of a function. |
| `graph_export` | Export the graph. |

## Listing edits & entry points

| Bridge command | Purpose |
|----------------|---------|
| `clear_listing` | Undefine code units over an address/length range. |
| `disassemble` | Disassemble at an address, following flow. |
| `entrypoint_add` | Mark an address as a program entry point. |
| `entrypoint_remove` | Remove an entry-point marking. |
| `entrypoint_list` | List entry points. |

## Equates

| Bridge command | Purpose |
|----------------|---------|
| `equate_set` | Create/name a scalar value, optionally bound to an operand. |
| `equate_get` | Get an equate by name. |
| `equate_list` | List equates. |
| `equate_delete` | Delete an equate by name. |

## Types & comments

| Bridge command | Purpose |
|----------------|---------|
| `type_list` | List types. |
| `type_get` | Type details. |
| `type_create` | Create a type. |
| `type_apply` | Apply a type at an address. |
| `type_delete` | Delete a type. |
| `type_rename` | Rename a type. |
| `type_create_enum` | Create an enum. |
| `type_typedef` | Create a typedef. |
| `type_add_field` | Add a struct field. |
| `type_del_field` | Remove a struct field. |
| `comment_list` | List comments. |
| `comment_get` | Get a comment. |
| `comment_set` | Set a comment. |
| `comment_set_batch` | Set many comments in one call, one transaction, and one save; one result row per item. |
| `comment_delete` | Delete a comment. |

## Search, patch, diff

| Bridge command | Purpose |
|----------------|---------|
| `find_string` | Find a string (results capped at 100, sets `truncated`). |
| `find_bytes` | Find a byte pattern (even-length hex; reports `total`, capped `results`, `truncated`). |
| `find_function` | Find functions by pattern. |
| `patch_bytes` | Overwrite bytes. |
| `patch_nop` | NOP instruction(s); NOP bytes assembled for the program's language. |
| `patch_export` | Export the patched program. |
| `diff_programs` | Diff two programs via Ghidra's native `ProgramDiff`. |
| `diff_functions` | Diff two functions (decompiled text, line-level LCS hunks). |

## Scripting & batch

| Bridge command | Purpose |
|----------------|---------|
| `script_run` | Run a GhidraScript file (forwards the `args` array to the script). |
| `script_python` | Accepted but always errors — inline Python is not run in bridge mode. |
| `script_java` | Accepted but always errors — inline Java is not run in bridge mode. |
| `script_list` | List available scripts. |
| `batch` | Batch execution (also driven CLI-side). |

> This table is maintained by hand against the `case "..."` handlers in
> `GhidraCliBridge.java`. When adding a handler, add a row here and — if it
> deserves a typed wrapper — a `BridgeClient`/`AsyncBridgeClient` method and a
> row in [IPC & Wire Protocol](../architecture/ipc.md).
