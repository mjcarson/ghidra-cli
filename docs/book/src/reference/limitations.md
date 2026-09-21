# Known Limitations

This chapter records known gaps and rough edges. Because this book is the
project's living spec, limitations are tracked here explicitly so they can be
scheduled or consciously accepted. Entries should link to a fix plan when one
exists.

## Command / runtime nuances

- **`patch nop --count`** — the `--count` flag is accepted by the CLI but not
  forwarded to the bridge; `patch nop` operates on a single address
  (`execute_via_bridge` calls `client.patch_nop(&address)` with no count). NOPing
  a range currently requires multiple invocations.
- **`memory write` / `memory search`** — the CLI subcommands and the
  `Memory::write`/`Memory::search` facade methods exist, but the bridge
  implements no `write_memory`/`search_memory` handler, so they currently return
  an `Unknown command` error. Only `memory map` and `memory read` reach a real
  bridge handler.
- **`comment set --comment-type`** — a client/bridge key mismatch can cause the
  comment type to fall back to `EOL` rather than the requested category. Verify
  the applied type after setting.
- **`x-ref list <target>`** — a target is effectively required (clap enforces a
  positional or `--target`); it is passed through to the `xrefs_list` bridge
  command.
- **`GHIDRA_DEFAULT_PROGRAM` / `GHIDRA_DEFAULT_PROJECT`** — these env defaults are
  bound only on the `query` command's arguments, so they default `ghidra query`
  specifically, not every command. Use `set-default` or the config fields for a
  global default.

## Analysis / target coverage

- **.NET managed code** — Ghidra cannot decompile .NET IL bytecode. Decompiling
  such a binary yields `halt_baddata()`-style output; the CLI prints a warning
  and suggests a dedicated .NET decompiler.
- **Disassembly of unanalyzed/data addresses** — disassembling an address that
  resolves to data or not-yet-analyzed code returns an error
  (`No instruction at address …; may be data or unanalyzed code`). Some E2E
  disassembly tests are sensitive to which address the resolver picks for the
  test fixture.

## Testing

- A subset of `test_disasm_*` integration tests can fail on certain
  binary/Ghidra-version combinations because the resolved `main` address lands
  on data or unanalyzed code. These are environmental, not a defect in path
  resolution, and are tracked for a more robust fixture.
- Integration tests require a working Ghidra install by design:
  `require_ghidra!()` panics when `ghidra doctor` fails — tests must fail loudly
  rather than skip (see `AGENTS.md`).

## Documentation build

- The mdbook (this book) must be built with `mdbook` installed. In a network-
  restricted environment where `cargo install mdbook` cannot fetch crates, build
  the book on a machine or CI job that has `mdbook` available; the Markdown
  sources under `docs/book/src/` are the deliverable and are always present in
  the repo.

> When you fix one of these, remove or update the entry in the same change and
> note it in `CHANGELOG.md`.
