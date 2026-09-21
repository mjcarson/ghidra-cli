# The Java Bridge

The bridge is a single GhidraScript, `GhidraCliBridge.java`
(`src/ghidra/scripts/`), that runs inside Ghidra's JVM and serves commands over
TCP.

## How it is launched

The Rust side writes the embedded script to
`<config_dir>/ghidra-cli/scripts/GhidraCliBridge.java` and spawns:

```text
analyzeHeadless <project_dir> <project_name> \
    [ -import <binary>  |  -process <program> -noanalysis ] \
    -postScript GhidraCliBridge.java <port_file_path>
```

`analyzeHeadless` opens (or creates) the project and program, then runs the
post-script. The script does not return quickly the way a normal post-script
would — instead it binds a socket and loops, which is what turns a one-shot
analyzer run into a persistent server.

## What the script does

1. Binds `ServerSocket(0)` on `127.0.0.1` — the OS assigns a free port.
2. Writes the chosen port to the port file the launcher passed in, and
   (re)writes the PID file, signalling readiness with a `{"status":"ready"}`
   line on stdout.
3. Enters an accept loop: accept one connection, read one JSON request line,
   dispatch to a command handler, write one JSON response line, close, repeat.
4. Exits cleanly on the `shutdown` command.

Because Ghidra `Program` objects are not thread-safe, the loop is
single-threaded: exactly one command is in flight at a time.

## Command handlers

The bridge implements roughly **69** command handlers spanning program
management, functions, decompilation/disassembly, strings, symbols, memory,
cross-references, types, comments, search, graphs, diff, patching, scripting,
and stats. Each maps a `command` name to Ghidra API calls and returns a compact
JSON payload.

The complete list is in the [Bridge Command Catalog](../reference/command-catalog.md).

## Decompilation timeouts and failures

Decompilation can legitimately fail — a timeout, or the decompiler process
dying. The bridge handles this deliberately:

- The per-function timeout is read from `GHIDRA_CLI_DECOMPILE_TIMEOUT` (seconds,
  default `30`) via `decompileTimeoutSecs()` and passed to
  `DecompInterface.decompileFunction(func, secs, monitor)` at every decompile
  site. Non-positive or unparseable values fall back to 30.
- On failure the bridge returns a descriptive message,
  `Decompilation failed for <name> @ <addr>: <reason>` (via
  `decompileFailureMessage()`), rather than a bare string.
- The typed `Functions::decompile` / `Functions::disasm` spans log at **WARN**,
  not ERROR, because callers are expected to handle these failures.

Raise `GHIDRA_CLI_DECOMPILE_TIMEOUT` for large or obfuscated functions that
legitimately exceed 30 seconds.

## Compile check

`ghidra doctor` doesn't just probe the Java version — it invokes
`ghidra::bridge::compile_check`, which compiles the embedded bridge script
against the *installed* Ghidra. This catches API incompatibilities and JRE
problems (a JRE has no `javac`) before you hit them at runtime.
