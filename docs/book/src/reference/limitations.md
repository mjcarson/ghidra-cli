# Known Limitations

This chapter records known gaps and rough edges. Because this book is the
project's living spec, limitations are tracked here explicitly so they can be
scheduled or consciously accepted. Entries should link to a fix plan when one
exists.

## Command / runtime nuances

- **`diff programs` / diff `--format`** — `diff programs` requires `<program1>` to
  be the currently-loaded program (the bridge opens `<program2>` from the project
  to compare against it). Both programs are held open for the diff, so peak memory
  is roughly the sum of the two programs, and `getDifferences` walks the whole
  address set — expect it to be slow on large binaries. The `--format` flag on the
  `diff` subcommands is accepted but not yet applied to the diff output.
- **`graph` cursor is a point-in-time snapshot** — the `graph_calls`/`graph_export`
  keyset cursor (`next_cursor`) is stable across pages only while the program is
  not re-analyzed between requests; creating or deleting functions shifts the set
  and invalidates an in-flight cursor. `graph_callers`/`graph_callees` are bounded
  by depth + a visited-set (no cursor, no silent truncation); stateless cursoring
  for those recursive traversals is deferred to a future stage.
- **`diff functions` is a textual diff** — the line-level LCS diff of decompiled C
  flags decompiler-renamed locals (e.g. `iVar1` vs `iVar2`) and address-suffixed
  labels as changes. A semantically-pinned comparison is a possible future
  enhancement.
- **`x-ref list <target>`** — a target is effectively required (clap enforces a
  positional or `--target`); it is passed through to the `xrefs_list` bridge
  command.
- **`GHIDRA_DEFAULT_PROGRAM` / `GHIDRA_DEFAULT_PROJECT`** — these env defaults are
  bound only on the `query` command's arguments, so they default `ghidra query`
  specifically, not every command. Use `set-default` or the config fields for a
  global default.
- **`graph callers` / `graph callees` `--depth 0` means unbounded** — a depth of
  `0` disables the depth limit and traverses the whole reachable call tree
  (bounded only by the visited set), rather than performing zero traversal. The
  default depth is `1`.
- **`graph calls` `total_functions` counts externals** — the pagination
  denominator (`total_functions`) is the program's full function count
  *including* external/imported functions, but the paged results iterate only
  non-external functions. A client that pages until the accumulated node count
  equals `total_functions` will never reach it; page until `next_cursor` is
  absent instead.
- **`import --program <name>`** — the requested name is echoed in the response
  but the imported `DomainFile` is named from the source binary by
  `AutoImporter`; a subsequent `--program <name>` open resolves against the
  binary-derived name, not the requested one.
- **`type create` makes an empty struct** — the argument is the new structure's
  name, not a C definition; fields are added with `type add-field`. A C-style
  `struct { ... }` body is not parsed.
- **`comment set` types** — only `EOL`, `PRE`, `POST`, and `PLATE` are accepted;
  `REPEATABLE` is not supported.
- **Inline `script python` / `script java`** — exposed as commands but always
  return an error; the Java bridge does not execute inline Python or Java. Use a
  `GhidraScript` file with `script run`.
- **`program export --format json` in the library** — the CLI prints the JSON
  program-info payload, but the typed `Programs::export` facade expects an
  export-result envelope with a `status` field, so the `json`/no-output path is
  not consumable through the typed library method. File-based exports report the
  written path under an `output` key.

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
