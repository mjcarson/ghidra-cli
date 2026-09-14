# Agent Instructions

## Critical Rules

1. **NEVER SKIP TESTS!** If Ghidra is not installed, the tests MUST fail. `require_ghidra!()` panics when `ghidra doctor` fails.
2. **DEFAULT OUTPUT FORMAT** should be human and agent readable, NOT JSON. Use `--json` and `--pretty` for JSON output. Exception: when stdout is not a TTY (piped/scripted), the default auto-detects to `JsonCompact` for machine consumption — this is standard Unix pipe convention.

## Architecture

ghidra-cli uses a **direct bridge architecture**:
- CLI connects directly to a Java bridge running inside Ghidra's JVM via TCP
- The bridge is a GhidraScript (`GhidraCliBridge.java`) started via `analyzeHeadless -postScript`
- Bridge binds `ServerSocket(0)` on localhost, writes port/PID files for discovery
- One bridge per project, identified by `~/.local/share/ghidra-cli/bridge-{md5}.port`
- Import/Analyze commands auto-start the bridge if not running
- No separate Rust daemon process — the Java bridge IS the persistent server

## Timeouts & Environment Variables

| Var | Default | What it controls |
|-----|---------|------------------|
| `GHIDRA_CLI_DECOMPILE_TIMEOUT` | `30` (seconds) | Per-function decompiler timeout, read by **`GhidraCliBridge.java`** (`decompileTimeoutSecs()`) and passed to `DecompInterface.decompileFunction(func, secs, mon)` at every decompile site. Raise it for large/obfuscated functions that legitimately exceed 30s. Non-positive or unparseable values fall back to 30. |
| `GHIDRA_CLI_OP_TIMEOUT` | unset = unbounded | Rust-side socket **read** ceiling for long ops (import/analyze) in `ipc/client.rs` + `ipc/async_client.rs` (`long_op_timeout()`). `0` or unset = block until the bridge responds. |

Decompilation can legitimately **fail** (a timeout, or the decompiler process
dying). On failure the bridge returns a descriptive message —
`Decompilation failed for <name> @ <addr>: <reason>` (e.g. `... process: timeout`)
via `decompileFailureMessage()` — rather than a bare string, and the typed
`Functions::decompile` / `Functions::disasm` spans log at **WARN** (not ERROR)
because callers are expected to handle these. When adding new decompile call
sites, reuse `decompileTimeoutSecs()` and `decompileFailureMessage()` and check
the `DecompInterface.openProgram()` boolean.
