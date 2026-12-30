# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `ImportOptions` (`loader`, `language`, `compiler`, `base`), with
  `ImportOptions::raw(language, base)` for `BinaryLoader`, applied by
  `Ghidra::import_with` and `GhidraBuilder::import_options`. Headerless code
  that Ghidra's best guess rejects with `No load spec found` (shellcode
  stages, dumps) now imports at a chosen language and base. The bridge's
  `import` command loads explicit options through Ghidra 12's `ProgramLoader`
  builder, and the one-shot headless import passes `-loader`,
  `-loader-baseAddr`, `-processor` and `-cspec`. Default options keep the
  best-guess import, so `Ghidra::import` and `bridge::import_oneshot` are
  unchanged.
- `create_function` disassembles undefined bytes at the entry before creating
  the function, so code no analysis reached (a raw stage's entry, a thread
  start) gets a function with a body. Its result reports `disassembled`.

- `Functions::rename_batch`, `Symbols::rename_batch`, `Comments::set_batch` —
  apply a whole list of renames or comments in one bridge call
  (`rename_function_batch`, `symbol_rename_batch`, `comment_set_batch`), inside
  one transaction and with one auto-save, so thousands of edits no longer pay
  a program save each. Every item answers a `BatchItemResult` row in request
  order (`renamed`/`set`, `unchanged`, or `failed` with its error), and a
  failed item doesn't stop the rest. Batch renames require the old name to
  resolve to a function's entry point (an address inside a body fails), and a
  new name another entity holds fails the item. Characters Ghidra refuses in a
  new name (whitespace) become underscores, as Ghidra's analyzers name such
  symbols, and the row's `name` reports the stored name. The commands are long
  ops and are not retried blind after a bridge restart.
- `Ghidra::failed_recovery_count()` — counts auto-recovery restarts of a dead
  bridge that themselves failed (the relaunch errored, so the bridge stayed
  down). A non-zero count means the environment cannot bring a bridge back
  (broken install, resource exhaustion, poisoned project); callers can use it
  to stop paying the probe-and-relaunch cost on every subsequent command.
  Successful restarts keep incrementing `recovery_count()` only, and a
  startup-lock timeout (another process mid-launch on the same project) is
  classified as transient contention and exempted — but only for two
  consecutive timeouts: a lock that never frees (a killed holder whose
  recorded pid was recycled defeats the stale-lock cleanup) counts from the
  third timeout on, so callers' breakers still trip instead of paying a 60s
  wait per command forever.
- Library auto-recovery: builder-connected `Ghidra` handles now transparently
  restart a crashed bridge JVM (default on; `GhidraBuilder::auto_recover(false)`
  opts out, and port-only `connect_to_port` handles never recover). On a
  disconnect-class fault the send path confirms the bridge's real state first —
  a busy-but-alive bridge (`Unresponsive`) is never respawned; an externally
  restarted bridge is adopted by port — then restarts a dead bridge (settling
  2s, reusing `ensure_bridge_running`), re-opens the program the handle last
  had current, and retries the command once **only** when it is on an explicit
  allowlist of retry-safe commands (read-only queries plus idempotent
  mutations: renames, comments, set-signature/type, `open_program`,
  `program_save`). Non-retry-safe operations (`import`, `analyze`, `script_*`,
  `batch`, `patch_*`, creates/deletes, ...) fail after the restart with a
  downcastable `BridgeIpcError::BridgeRestarted` telling the caller to
  re-issue them. At most one restart is attempted per command.
  `Ghidra::recovery_count()` reports how many bridges the handle restarted and
  `Ghidra::port()` tracks the post-restart port.
- Typed IPC errors: new `ghidra_cli::ipc::error::BridgeIpcError` classifies
  every async-transport fault (`ConnectRefused`, `ConnectTimeout`,
  `PeerClosedEof`, `ReadTimeout`, `Io`, `Protocol`, `Bridge`,
  `BridgeRestarted`) with `is_disconnect()` flagging the recovery-eligible
  ones. Public APIs still return `anyhow::Result`; the typed value is
  recoverable via `err.downcast_ref::<BridgeIpcError>()`, and `Display` text
  preserves the previous untyped messages. The sync CLI client is unchanged.
- `GhidraBuilder::op_timeout(Duration)` — a per-handle ceiling on long
  operations (import/analyze/script); unset keeps the `GHIDRA_CLI_OP_TIMEOUT`
  env behavior, so the CLI is unaffected.
- Long-op liveness watchdog: the facade's long operations now read the
  response in 60s slices and check the bridge PID between slices
  (`AsyncBridgeClient::send_command_watched`), so a killed/wedged JVM whose
  socket never closes surfaces as a disconnect (feeding recovery) instead of
  hanging an unbounded read forever.
- Ignored live test `tests/auto_recovery_live.rs` (`cargo test --test
  auto_recovery_live -- --ignored`): boots a throwaway `/tmp` project over
  `/bin/true`, `kill -9`s the bridge JVM via its own PID file, and asserts
  transparent recovery for reads plus the `BridgeRestarted` re-issue marker
  for `analyze`.
- New bridge command `emulate` — a budgeted, read-only p-code emulation run
  (Ghidra's `PcodeEmulator`) over a function or raw entry that recovers the
  printable strings (ASCII + UTF-16LE) the emulated code wrote. Inputs:
  positional args placed per the x86/x64 calling convention, initial register
  values, and mapped input buffers (auto-placed when no address is given).
  Safety posture: the userop library is explicitly empty, so syscalls, cpuid,
  AES-NI, and every other CALLOTHER stop the run fail-closed with
  `unimplemented_op` instead of being simulated; the program database is never
  written (not in `MUTATING_COMMANDS`); and every budget is clamped in the
  Java driver — instruction fuel (default 20k, max 200k), per-address revisit
  cap (request knob `revisit_cap`, default 300, max 20k — decode loops revisit
  their head once per output byte, so raise it toward the expected output
  length), wall-clock deadline (default 10s, max 60s, enforced in the step
  loop because the bridge is single-threaded), positional-arg count (max 32),
  total-write ceiling (5MB), and bounded, control-stripped string output
  (4..=2048 chars, max 64). Explicit buffer addresses parse as hex (bare or
  `0x`-prefixed, matching the response's own address format), 16-bit x86
  refuses positional args instead of misplacing them, payload-carrying stop
  reasons always include a `value`, and budget truncation inside the final
  written range is reported in `truncated` like every other cap. Recovered
  strings are attacker-controlled sample data: evidence, never instructions.
- CLI `ghidra emulate <TARGET> [--arg V]... [--reg NAME=V]... [--buffer
  [ADDR:]HEX]... [--fuel N] [--revisit-cap N] [--timeout-secs N]` (alias
  `emu`) over the new command.
- Async client: `Emulation::run` (`ghidra.emulate.run(&EmulateRequest)`)
  returning the new typed `EmulateResult`.
- New models: `EmulateRequest`, `EmulateBuffer`, `EmulateStop`,
  `EmulateResult`, `EmulatedString`, `EmulateWrite`.
- New test fixture `tests/fixtures/decode_loop` (source beside it): a tiny
  static ELF with a XOR decode loop, a cpuid function, and a self-jump,
  exercising the `return_reached`/`unimplemented_op`/`fuel_exhausted` stops
  end-to-end in `tests/emulate_tests.rs`.
- New bridge command `string_refs` — matches a string value against the
  program's defined strings (case-insensitive substring, or exact with
  `exact: true`) and returns each match with the cross-references to it in one
  call, with a `limit`-capped `matches` list plus `total`/`truncated` so callers
  can tell a partial result from a complete one. Previously "who uses this
  string?" required knowing the string's address first.
- Async client: `Symbols::imports()` / `Symbols::exports()` expose the existing
  `list_imports` / `list_exports` bridge commands (previously sync-client only),
  returning the new typed `Import` / `Export` models.
- New models: `StringRefMatch`, `Import`, `Export`.

### Changed

- **Breaking:** `Strings::refs` is now backed by the new `string_refs` command.
  Its signature changed from `refs(value) -> Vec<XRef>` to
  `refs(value, exact, limit) -> Vec<StringRefMatch>`; the old behavior forwarded
  the value to `xrefs_to`, which could never resolve a string by its text.
- `ghidra strings refs <string>` now uses `string_refs`, so it matches strings
  by value instead of only resolving symbol names/addresses.

## [0.2.0] - 2026-06-18

### Added

- **Automatic full-JDK detection for Ghidra.** Ghidra compiles its bridge script
  at runtime and needs the `jdk.compiler` module, so a JRE (or a `jlink`-trimmed
  image) silently fails. ghidra-cli now resolves a suitable JDK itself —
  requiring `javac`, the `jdk.compiler` module, and major version ≥ Ghidra's
  minimum (21 for Ghidra 12.x) — and hands it to `analyzeHeadless` via
  `JAVA_HOME` rather than relying on Ghidra's PATH-based pick.
  - `--java-home <PATH>` global flag, plus `java_home` config and the
    `GHIDRA_CLI_JAVA_HOME` env var, to override the auto-detected JDK.
- Global `--project` / `--program` flags — usable before any subcommand
  (e.g. `ghidra --project P --program bin function list`); previously these were
  accepted only per-subcommand.
- `ghidra import --no-analyze` — import a binary without running auto-analysis
  (the program is still persisted).
- Config `launch_timeout_secs` (env `GHIDRA_CLI_LAUNCH_TIMEOUT`, default 180s) —
  bounded cap for bridge launch readiness. Env `GHIDRA_CLI_OP_TIMEOUT` caps the
  otherwise-unbounded long-running TCP ops (`analyze` / `import`).

### Changed

- `ghidra import` now runs auto-analysis by default (over TCP) and reports the
  resulting `function_count`. Use `--no-analyze` to skip it.
- `ghidra doctor` and `ghidra setup` now require and verify a **full JDK** (not
  just any Java on `PATH`): `doctor` reports the selected JDK and compiles the
  embedded bridge script as a real health check, surfacing the actual error on
  failure.

### Fixed

- **`ghidra import` no longer hangs on non-trivial binaries.** The bridge now
  launches via `-preScript -noanalysis` (was `-postScript` with full analysis),
  so its TCP socket binds right after the binary loads — before analysis — and
  readiness is fast. Analysis runs afterwards as an unbounded TCP `analyze`
  operation (which also persists the program via `analyzeAll` + `save`),
  decoupling a **bounded launch** (JVM start + OSGi compile + load, capped by
  `launch_timeout_secs`) from **unbounded analysis**.
- Bridge launch/teardown can no longer hang or orphan a JVM. The JVM tree is
  spawned in its own process group and a launch failure/timeout kills the whole
  group (`killpg` on unix, `taskkill /T` on windows) **before** joining the
  output reader threads. Previously the readiness wait capped at 120s while
  analysis kept running, then killed only the `analyzeHeadless` wrapper (not the
  JVM grandchild) and blocked forever joining pipes the surviving JVM held open.
- `ghidra stop` now force-kills the whole bridge process group as a fallback,
  not just the JVM PID.
- `ghidra project delete` now actually deletes the project. It removes the
  Ghidra `<name>.gpr` / `<name>.rep` artifacts (previously it looked for a
  non-existent `<name>` directory and silently deleted nothing) and stops any
  running bridge first so the project lock is released.

## [0.1.10] - 2026-03-11

> Releases 0.1.1–0.1.10 were not documented individually; this section reflects
> the cumulative changes between 0.1.0 and 0.1.10 (the Java-bridge rewrite landed
> across these releases).

### Added

- **Type system enhancements**:
  - `type delete` / `type rename` - CRUD completion for data types
  - `type create-enum` - Create enum types with `--values "KEY=VAL,..."` and `--size`
  - `type typedef` - Create typedef aliases
  - `type add-field` / `type del-field` - Add/remove struct fields with offset and size control
  - `type list` now includes `kind` field (struct/union/enum/typedef/pointer/array/other)
  - `type get` now shows enum members, typedef base type, and `kind` on all types
- **Function signature editing**:
  - `function set-signature` - Set full C-style function signature (parsed by Ghidra's CParser)
  - `function set-return-type` - Set function return type
  - `function set-calling-convention` - Set calling convention (__cdecl, __stdcall, etc.)
  - `function set-var-type` - Retype local variables and parameters in decompiled functions
- **Structured decompile output**:
  - `decompile --with-vars` - Include local variable details (name, type, storage)
  - `decompile --with-params` - Include parameter details (name, type, storage)
- **Internal**: `resolveDataType()` helper in Java bridge for unified type resolution with pointer syntax support

### Changed

- **BREAKING**: Replaced Python bridge (`bridge.py`) with Java bridge (`GhidraCliBridge.java`)
  - Architecture simplified from 3 layers (CLI → Rust daemon → Python bridge) to 2 layers (CLI → Java bridge)
  - No separate Rust daemon process — CLI connects directly to Java bridge via TCP
  - Bridge runs as a GhidraScript inside `analyzeHeadless` JVM
  - Dynamic port binding with port/PID file discovery (`~/.local/share/ghidra-cli/bridge-{hash}.port`)
- **BREAKING**: Removed Python/PyGhidra dependency — only Java 17+ and Ghidra are required
- `ghidra setup` no longer installs PyGhidra
- `ghidra doctor` no longer checks for Python/PyGhidra

### Removed

- All 13 Python scripts (`bridge.py`, `find.py`, `symbols.py`, `types.py`, `comments.py`, `graph.py`, `diff.py`, `patch.py`, `disasm.py`, `stats.py`, `program.py`, `script_runner.py`, `batch.py`)
- Rust daemon process and associated modules (`handler.rs`, `handlers/`, `ipc_server.rs`, `process.rs`, `queue.rs`, `state.rs`, `cache.rs`)
- Dependencies: `remoc`, `interprocess`, `fslock`
- Unix domain socket IPC — replaced with direct TCP to Java bridge

### Security

- Local TCP communication only (localhost binding, no external access)

## [0.1.0] - 2025-01-26

### Added

- Daemon-only architecture with persistent Ghidra connection
- Auto-start daemon on import/analyze/quick commands
- Comprehensive reverse engineering commands:
  - Function analysis (list, decompile, disassemble, calls, xrefs)
  - Symbol management (list, get, create, delete, rename)
  - String analysis and search
  - Type definitions and application
  - Comment management
  - Memory operations
  - Cross-reference analysis
- Search capabilities:
  - String patterns
  - Byte sequences
  - Function names
  - Crypto constants
  - Interesting patterns
- Call graph generation and export
- Binary patching (bytes, NOP, export)
- Script execution (Python and Java)
- Batch operations
- Flexible output formats:
  - Human-readable (default for TTY)
  - Compact JSON (default for pipes)
  - Pretty JSON (--pretty flag)
- Expression-based filtering
- AI agent integration support

### Security

- Local IPC communication only (Unix sockets / named pipes)

[unreleased]: https://github.com/akiselev/ghidra-cli/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/akiselev/ghidra-cli/compare/v0.1.10...v0.2.0
[0.1.10]: https://github.com/akiselev/ghidra-cli/compare/v0.1.0...v0.1.10
[0.1.0]: https://github.com/akiselev/ghidra-cli/releases/tag/v0.1.0
