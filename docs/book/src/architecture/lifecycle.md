# Bridge Lifecycle

The bridge lifecycle is managed in `src/ghidra/bridge.rs`. This chapter
describes how a bridge starts, is discovered, and shuts down. It mirrors
`src/ghidra/README.md`, the authoritative source.

## Starting a bridge

```text
CLI calls ensure_bridge_running()
  │
  ├─ is a bridge already running? (port file + PID alive + TCP probe)
  │     yes → return the existing port
  │     no  → clean up stale files, call start_bridge()
  │
  ▼
start_bridge()
  1. Write GhidraCliBridge.java to <config_dir>/ghidra-cli/scripts/
  2. Spawn analyzeHeadless … -postScript GhidraCliBridge.java <port_file>
  3. Write the PID file immediately from Rust (child.id())   ← orphan cleanup
  4. Read stdout until {"status":"ready"}
  5. Java binds ServerSocket(0), writes the port file, overwrites the PID file
  6. Return the port to the caller
```

The launch is **bounded** by `launch_timeout_secs` (default 180s, override with
`GHIDRA_CLI_LAUNCH_TIMEOUT`) because the bridge binds its socket *before* any
long analysis. Analysis itself runs afterward as an **unbounded** TCP operation.

### PID file: two writes

1. **Rust writes first**, right after `child.spawn()`, using the OS child PID.
   This guarantees the PID file exists even if the JVM crashes before binding,
   so an orphaned JVM can still be cleaned up. This write is best-effort
   (`.ok()`).
2. **Java overwrites later**, once the socket is bound and the bridge is ready.
   This is the authoritative write and confirms the ready state.

### Failure cleanup

If the ready signal never arrives, `start_bridge`:

1. Checks whether the child is still alive (`try_wait()`).
2. If alive, `kill()` + `wait()` to avoid an orphaned JVM.
3. Calls `cleanup_stale_files()` to remove port/PID files.
4. Returns an error with diagnostics from stdout/stderr.

## Start modes

`BridgeStartMode` selects the `analyzeHeadless` arguments:

| Mode | Args | Use case |
|------|------|----------|
| `Import { binary_path }` | `-import <binary>` | First import of a binary (auto-analyzes during headless processing). |
| `Process { program_name }` | `-process <program> -noanalysis` | Open an already-analyzed program for queries (skips re-analysis). |
| `Project` | (open project, no program) | Project-level operations. |

## Import path (hang-proof)

`run_with_bridge` handles import in three cases so it never hangs:

1. **Bridge already running** → import over TCP into the live project.
2. **Project exists, no bridge** → fast launch in `Project` mode, then import
   over TCP.
3. **Brand-new project** → bootstrap with a clean, short-lived one-shot
   `import` that durably commits the program, then start the persistent bridge
   in `Process` mode against the committed program.

Case 3 replaces an older approach whose persistence depended on
HeadlessAnalyzer's post-script teardown commit — a commit that `stop` could kill
mid-write (the macOS "program file(s) not found" failures). Analysis after
import runs as an unbounded TCP op (`handleAnalyze` does `analyzeAll` +
`program.save()`), so the program persists without relying on a clean shutdown.

## Liveness detection

### `is_bridge_running(project_path) -> Option<u16>`

Returns `Some(port)` when alive, checking in order: port file valid → PID file
valid → PID alive (`kill(pid, 0)` on Unix) → raw TCP connect succeeds. Returning
the port directly eliminates a TOCTOU race between checking and re-reading the
port file.

### `bridge_status(project_path) -> BridgeStatus`

Stronger than `is_bridge_running`: uses `BridgeClient::ping()` (a real command
round-trip) instead of a raw connect. Returns `Running { port, pid }` or
`Stopped`.

### `verify_bridge(client)` (in `main.rs`)

Called after connecting to an *existing* bridge (not after
`ensure_bridge_running`, which already verified). Pings and fails if the bridge
process exists but is unresponsive.

## Per-project isolation

Each project gets unique discovery files keyed by an MD5 hash of the project
path, under the platform data-local dir:

- Port file: `bridge-{md5}.port`
- PID file: `bridge-{md5}.pid`

This lets multiple bridges run at once for different projects.

## Stopping

`stop_bridge()` sends `BridgeClient::shutdown()` for a graceful exit, then
`cleanup_stale_files()` removes the port/PID files (and stale `.lock`/`.lock~`
project files). `cleanup_stale_files` is also called when
`ensure_bridge_running` finds stale files, when `start_bridge` fails, and when
`bridge_status` finds stale files.

## Version mismatch recovery

If a command returns `Unknown command:` — a bridge from an older CLI version is
running — the CLI stops that bridge, restarts one matching the current version,
re-applies any program switch, and retries the command once
(`is_unknown_command_error` in `main.rs`).
