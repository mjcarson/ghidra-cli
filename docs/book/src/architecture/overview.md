# Architecture Overview

ghidra-cli uses a **direct bridge architecture**: the Rust CLI connects directly
to a Java server running inside Ghidra's JVM over a local TCP socket. There is
**no separate Rust daemon** — the Java bridge *is* the persistent server.

## The three layers

```text
┌──────────────────────────────────────────────────────────────┐
│  Rust front end                                                │
│                                                                │
│   src/main.rs        CLI entry: arg parse, bridge lifecycle,   │
│                      program switching, output formatting      │
│   src/cli.rs         clap command/argument definitions         │
│   src/format/        OutputFormat + human/JSON/CSV renderers   │
│   src/query/         client-side filter / fields / sort / page │
│   src/filter/        pest-based filter DSL                     │
│   src/config.rs      config load/save + resolution precedence  │
│   src/client/        async `Ghidra` library facade             │
└───────────────────────────┬────────────────────────────────────┘
                            │ ipc
┌───────────────────────────┴────────────────────────────────────┐
│  Rust IPC layer  (src/ipc/)                                     │
│   protocol.rs        BridgeRequest / BridgeResponse wire types  │
│   client.rs          BridgeClient  (sync, used by the binary)   │
│   async_client.rs    AsyncBridgeClient (used by the facade)     │
└───────────────────────────┬────────────────────────────────────┘
                            │ JSON lines over 127.0.0.1:{port}
┌───────────────────────────┴────────────────────────────────────┐
│  Java bridge  (src/ghidra/scripts/GhidraCliBridge.java)         │
│   ServerSocket(0) on localhost, one connection at a time        │
│   ~69 command handlers over the Ghidra Program API              │
│   runs as a GhidraScript via analyzeHeadless -postScript        │
└──────────────────────────────────────────────────────────────┘
```

## Responsibilities

- **Rust owns** argument parsing, output formatting, client-side query
  processing (the filter DSL, field selection, sorting, pagination), config
  resolution, and the bridge process lifecycle.
- **Java owns** everything touching Ghidra's `Program` API. It speaks compact
  JSON over the socket and never formats for humans — all human-readable
  rendering happens Rust-side at the output boundary. This keeps one stable
  protocol and one place where format decisions are made.

## Why this structure

The design rationale is recorded in `PLAN-java-plugin.md`. Key points:

- **A GhidraScript, not a plugin or extension.** `analyzeHeadless -postScript`
  is the supported headless entry point and needs no Ghidra module build. The
  script binds a socket and loops, turning a one-shot analyzer invocation into a
  persistent server.
- **One bridge per project.** Ghidra `Program` objects are not thread-safe, so
  the bridge processes exactly one command at a time (a single-threaded
  `accept → handle → respond` loop). Per-project isolation lets independent
  projects run concurrently in separate JVMs.
- **Connection-per-request.** The client opens a fresh TCP connection per
  command rather than holding one open. This is simple and robust; the cost is
  negligible next to Ghidra API calls.

## Key invariants

- The bridge binds its `ServerSocket` **before** any long analysis runs, so the
  launch is bounded even though analysis is not.
- Program persistence does not depend on a clean bridge shutdown: import and
  analyze commit/save explicitly (see
  [Bridge Lifecycle](./lifecycle.md)).
- The wire-format types live in exactly one place (`src/ipc/protocol.rs`); the
  bridge module sends nothing over TCP except through `BridgeClient`.

The following chapters expand each layer:
[The Java Bridge](./bridge.md),
[Bridge Lifecycle](./lifecycle.md),
[IPC & Wire Protocol](./ipc.md),
[Output Formatting](./formatting.md), and
[Project Layout](./project-layout.md).
