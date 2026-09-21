# Project Layout

This chapter maps the repository so you know where to make changes. It
complements the navigation index in `CLAUDE.md`.

## Repository tree

```text
ghidra-cli/
├── src/
│   ├── main.rs           CLI entry: lifecycle, program switching, format decision
│   ├── cli.rs            clap command & argument definitions
│   ├── lib.rs            public library API surface (re-exports `Ghidra`)
│   ├── config.rs         Config load/save + resolution precedence
│   ├── error.rs          GhidraError + Result
│   ├── models.rs         typed data models for the async API
│   ├── filter.pest       grammar for the filter DSL
│   ├── filter/           pest parser + evaluator for filters
│   ├── query/            client-side filter / fields / sort / paginate
│   ├── format/           OutputFormat + renderers (human, JSON, CSV, table…)
│   ├── ipc/
│   │   ├── protocol.rs       BridgeRequest / BridgeResponse wire types
│   │   ├── client.rs         BridgeClient (sync)
│   │   ├── async_client.rs   AsyncBridgeClient (async)
│   │   └── README.md         IPC design notes
│   ├── ghidra/
│   │   ├── bridge.rs         bridge process lifecycle (start/stop/status)
│   │   ├── setup.rs          Ghidra download/install, Java checks
│   │   ├── java.rs           JDK detection & version policy
│   │   ├── mod.rs            GhidraClient (project/install operations)
│   │   ├── scripts/GhidraCliBridge.java   the Java bridge server
│   │   └── README.md         bridge lifecycle notes
│   └── client/           async `Ghidra` facade + grouped sub-clients
│       ├── mod.rs            Ghidra, GhidraBuilder
│       ├── functions.rs, strings.rs, symbols.rs, memory.rs, xrefs.rs,
│       ├── types.rs, comments.rs, find.rs, graph.rs, diff.rs, patch.rs,
│       └── programs.rs, script.rs
├── tests/                integration & unit tests
├── examples/             library usage examples (e.g. list_functions.rs)
├── scripts/              helper scripts (e.g. test-docker.sh)
├── docs/                 planning docs + this book (docs/book/)
├── README.md             condensed user-facing guide
├── CLAUDE.md / AGENTS.md navigation index + agent rules
├── PLAN-java-plugin.md   architecture decisions & migration rationale
└── CHANGELOG.md          version history
```

## Where to make a change

| Task | Start in |
|------|----------|
| Add or modify a CLI argument/subcommand | `src/cli.rs` |
| Change entry point, lifecycle, or format detection | `src/main.rs` |
| Add a command variant that supports `--program` switching | `src/main.rs` `extract_program_from_command()` |
| Add/adjust an output format | `src/format/mod.rs` |
| Change bridge start/stop/discovery | `src/ghidra/bridge.rs` |
| Add a Ghidra-side command handler | `src/ghidra/scripts/GhidraCliBridge.java` |
| Resolve a type name to a Ghidra `DataType` | `GhidraCliBridge.java` `resolveDataType()` |
| Change the wire format | `src/ipc/protocol.rs` |
| Add a typed client method | `src/ipc/client.rs` (+ `async_client.rs`) |
| Extend the async library API | `src/client/` |
| Change config keys or resolution | `src/config.rs` |

## Module documentation

Each subsystem has a local README that this book summarizes:

- `src/ghidra/README.md` — bridge lifecycle, PID-file sequence, TOCTOU
  elimination, BridgeClient adoption.
- `src/ipc/README.md` — TCP wire format, `BridgeClient` API, single-
  implementation rationale.
- `tests/README.md` — test structure and conventions.

## Tests

Integration tests live in `tests/` and require a working Ghidra install:
`require_ghidra!()` **panics** if `ghidra doctor` fails, by design — tests must
fail loudly rather than skip when Ghidra is missing (see `AGENTS.md`).
