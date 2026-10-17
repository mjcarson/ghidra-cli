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
| `.auto_recover(bool)` | Transparently restart a crashed bridge (default: `true`). |
| `.op_timeout(duration)` | Cap long operations (default: unset — `GHIDRA_CLI_OP_TIMEOUT` env behavior). |
| `.connect()` | Connect to (starting if needed) the bridge for the project. |
| `.import(binary)` | Create a project by importing a binary, then connect. |

You can also connect to a known port directly with
`Ghidra::connect_to_port(port)`; such port-only handles know no project
identity, so auto-recovery is forced off for them.

## Grouped sub-clients

The facade groups operations into sub-structs that mirror the CLI command
groups. Each is a field on `Ghidra`:

| Field | Type | Covers |
|-------|------|--------|
| `function` | `Functions` | list, get, decompile, disasm, calls, xrefs, rename, create, delete, set-signature/return-type/calling-convention/var-type |
| `string` | `Strings` | list, refs |
| `symbol` | `Symbols` | list, get, create, delete, rename |
| `memory` | `Memory` | map, read, write, search |
| `xref` | `XRefs` | to, from, list |
| `types` | `Types` | list, get, create, apply, … |
| `comment` | `Comments` | list, get, set, delete |
| `find` | `Find` | string, bytes, function, calls |
| `graph` | `Graph` | calls, callers, callees, export |
| `diff` | `Diff` | programs, functions |
| `emulate` | `Emulation` | run (budgeted p-code emulation; recovers written strings) |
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

## Crash auto-recovery

Builder-connected handles self-heal when the bridge JVM dies mid-session
(default on; opt out with `.auto_recover(false)`). When a command fails with a
**disconnect** (connect refused/timeout, EOF, mid-exchange I/O fault — never a
read timeout or a bridge-reported error), the handle:

1. Confirms the bridge's real state via `bridge_status`. A **busy-but-alive**
   bridge (`Unresponsive`) is never respawned — the command fails with a
   "bridge is alive but not responding (busy); not restarting" context.
2. If the bridge is **running on a different port** (someone else restarted
   it), adopts that port. If it is **dead**, waits 2s for the killed JVM's
   files to settle, restarts it via `ensure_bridge_running` (opening the
   program the handle last had current), and re-opens that program.
3. Retries the command **once**, and only if it is on an explicit allowlist of
   retry-safe commands: read-only queries plus idempotent mutations (renames,
   comments, set-signature/type, `open_program`, `program_save`). Everything
   else — `import`, `analyze`, `script_*`, `batch`, `patch_*`, creates and
   deletes — is **not** blind-retried: after the restart the call fails with a
   downcastable `BridgeIpcError::BridgeRestarted` telling the caller to
   re-issue the operation. At most one restart is attempted per command.

The bridge auto-saves after every mutating command, so a crash loses at most
the in-flight change. `Ghidra::recovery_count()` reports how many times the
handle restarted a dead bridge, and `Ghidra::port()` always reflects the
current (possibly post-restart) port. The CLI binary's behavior is unaffected:
recovery lives entirely in the async library path.

## Transport

The facade uses `AsyncBridgeClient` (Tokio-based) under the hood, with the same
connection-per-request model and the same `GHIDRA_CLI_OP_TIMEOUT` behavior for
long operations as the synchronous CLI client (`.op_timeout(...)` overrides the
env var per handle). Transport faults are classified as typed
`ghidra_cli::ipc::error::BridgeIpcError` values (recoverable from `anyhow`
errors via `downcast_ref`), and long operations use a liveness-watched read:
during silent 60s windows the bridge PID is checked so a killed/wedged JVM
whose socket never closes feeds recovery instead of hanging an unbounded read
forever.
