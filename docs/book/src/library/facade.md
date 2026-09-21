# The `Ghidra` Facade

Besides the CLI binary, ghidra-cli exposes an **async library API** for driving
the bridge from Rust. The entry point is the `Ghidra` facade (`src/client/`),
re-exported at the crate root.

## Connecting

```rust
use ghidra_cli::{Ghidra, models::ListOptions};

# async fn demo() -> anyhow::Result<()> {
let ghidra = Ghidra::builder()
    .project("myproj")
    .connect()
    .await?;

let funcs = ghidra.function.list(ListOptions::default()).await?;
println!("{} functions", funcs.len());
# Ok(()) }
```

`Ghidra::builder()` returns a `GhidraBuilder`:

| Method | Purpose |
|--------|---------|
| `.project(name)` | Project to open. |
| `.program(name)` | Program to open within the project. |
| `.ghidra_install(dir)` | Override the Ghidra install directory. |
| `.projects_dir(dir)` | Override the projects base directory. |
| `.connect()` | Connect to (starting if needed) the bridge for the project. |
| `.import(binary)` | Create a project by importing a binary, then connect. |

You can also connect to a known port directly with
`Ghidra::connect_to_port(port)`.

## Grouped sub-clients

The facade groups operations into sub-structs that mirror the CLI command
groups. Each is a field on `Ghidra`:

| Field | Type | Covers |
|-------|------|--------|
| `function` | `Functions` | list, get, decompile, disasm, calls, xrefs, rename, create, delete, set-signature/return-type/calling-convention/var-type |
| `string` | `Strings` | list, refs |
| `symbol` | `Symbols` | list, get, create, delete, rename |
| `memory` | `Memory` | map, read (write/search forward to bridge handlers that are not yet implemented — see [Limitations](../reference/limitations.md)) |
| `xref` | `XRefs` | to, from, list |
| `types` | `Types` | list, get, create, apply, … |
| `comment` | `Comments` | list, get, set, delete |
| `find` | `Find` | string, bytes, function, calls, crypto, interesting |
| `graph` | `Graph` | calls, callers, callees, export |
| `diff` | `Diff` | programs, functions |
| `patch` | `Patch` | bytes, nop, export |
| `script` | `Script` | run, python, java, list |
| `program` | `Programs` | list, open, close, delete, info, export |

Example — the `Functions` sub-client:

```rust
let f = ghidra.function.get("main").await?;
let src = ghidra.function.decompile("main", true, true).await?;
ghidra.function.rename("FUN_00401000", "parse_header").await?;
ghidra.function.set_var_type("main", "local_8", "char *").await?;
```

## Program switching and escape hatch

```rust
ghidra.open_program("other_program").await?;      // switch programs
let raw = ghidra.command("stats", None).await?;    // any bridge command by name
let port = ghidra.port();                          // the bridge port in use
```

`Ghidra::command(name, args)` is the escape hatch for any bridge command that
lacks a typed wrapper — it maps directly onto the wire protocol described in
[IPC & Wire Protocol](../architecture/ipc.md).

## Transport

The facade uses `AsyncBridgeClient` (Tokio-based) under the hood, with the same
connection-per-request model and the same `GHIDRA_CLI_OP_TIMEOUT` behavior for
long operations as the synchronous CLI client.
