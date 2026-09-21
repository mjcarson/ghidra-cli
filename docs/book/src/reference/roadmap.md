# Roadmap & Spec Process

This book is the **living specification** for ghidra-cli. New features, fixes,
and behavior changes are planned against it.

## How the spec is used

1. **Design against the book.** Before implementing a feature, locate the
   relevant chapter(s). If the change alters documented behavior, update the
   chapter as part of the same change — the book and the code move together.
2. **Record limitations.** Anything known-broken or intentionally deferred goes
   in [Known Limitations](./limitations.md) with enough detail to schedule it.
3. **Keep the catalog honest.** New bridge handlers get a row in the
   [Bridge Command Catalog](./command-catalog.md); new wire behavior updates
   [IPC & Wire Protocol](../architecture/ipc.md).
4. **Cross-check sources of truth.** The book summarizes; these files are
   canonical and win on conflict:
   - `src/cli.rs` — command/flag surface
   - `src/ghidra/scripts/GhidraCliBridge.java` — bridge handlers
   - `src/ipc/protocol.rs` — wire format
   - `src/models.rs` — data models
   - `src/config.rs` — config keys and resolution
   - `src/format/mod.rs` — output formats

## Building and reading the book

```bash
# from the repository root
mdbook build docs/book       # renders to docs/book/book/
mdbook serve docs/book       # live-reloading local preview
```

The rendered HTML output directory (`docs/book/book/`) is generated and should
not be committed; commit only the `docs/book/src/` sources and `book.toml`.

## Planning documents

Longer-form design docs live alongside this book in `docs/`:

- `PLAN-java-plugin.md` — the architecture decision to replace the Python bridge
  with a Java GhidraScript socket server, including the decision log, rejected
  alternatives, invariants, and tradeoffs.
- `docs/plan-*.md` — feature/stub/test planning documents.

## Backlog themes

Candidate areas for future work (see [Known Limitations](./limitations.md) for
specifics):

- Range-aware patching (`patch nop --count`, `patch bytes` over a span).
- Correct `comment set --comment-type` category handling end to end.
- More robust disassembly test fixtures across Ghidra versions.
- Broader typed library coverage for bridge commands currently reachable only
  via `Ghidra::command()`.
