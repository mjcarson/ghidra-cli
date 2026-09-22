# Ghidra CLI

A high-performance Rust CLI for automating [Ghidra](https://ghidra-sre.org) reverse
engineering tasks, designed for both direct interactive use and AI agent integration
(such as Claude Code). The binary is named `ghidra`.

Instead of paying JVM + analysis startup cost on every invocation, `ghidra` talks to a
long-lived Java bridge running *inside* Ghidra's own JVM over a local TCP socket. The
first command for a project starts the bridge and analyzes the binary; every command
after that reuses the warm Ghidra instance and returns in well under a second.

## Why this tool

- **Fast, repeatable analysis** — Ghidra stays loaded in memory, so queries, decompiles,
  and edits are near-instant after the first import.
- **Scriptable and agent-friendly** — a broad, consistent subcommand surface with
  structured output makes it easy to drive from shell scripts or an LLM agent.
- **Human-readable by default** — output is a compact, readable format on a terminal, and
  automatically switches to compact JSON when piped into another program.
- **Minimal dependencies** — only Ghidra and a JDK are required. No Python, no PyGhidra,
  no separate daemon.

## Features

- **Direct bridge architecture** — the CLI connects straight to a Java bridge (`GhidraCliBridge.java`) running inside Ghidra's JVM
- **Auto-start bridge** — import, analyze, and query commands start the bridge on demand
- **Project & program management** — create/list/delete projects; open, close, export, and switch between programs
- **Function analysis** — list, inspect, decompile, disassemble, rename, create, and delete functions
- **Signature & variable editing** — set full C signatures, return types, calling conventions, and retype local variables
- **Type system** — create structs/enums/typedefs, add/remove struct fields, apply and rename types
- **Cross-references & call graphs** — trace references to/from addresses and walk caller/callee graphs
- **Search** — find strings, byte patterns, functions, and calls
- **Binary patching** — patch bytes, NOP instructions (architecture-correct encodings), and export a patched binary
- **Symbols, comments, memory** — manage symbols, annotate with comments, read/write/search memory
- **Scripting & batch** — run GhidraScript files (with forwarded arguments) and execute batches of CLI commands
- **Flexible output** — human-readable, compact/pretty JSON, CSV/TSV, table, and more
- **Powerful filtering** — expression-based filters (e.g. `size > 100 AND name ~ 'main'`)

## Documentation

This README is a condensed guide. The **full project documentation and
specification** is an [mdbook](https://rust-lang.github.io/mdBook/) under
[`docs/book/`](docs/book/) — it covers the architecture, project layout, the
complete command and library reference, the wire protocol, and known
limitations, and serves as the requirements document the project is planned
against.

```bash
mdbook build docs/book     # render to docs/book/book/
mdbook serve docs/book      # live-reloading local preview
```

If you don't have mdbook, the chapters are plain Markdown under
[`docs/book/src/`](docs/book/src/) — start at `SUMMARY.md`.

## Architecture

```
┌─────────────────┐         ┌──────────────────────────────────────┐
│   CLI command   │──TCP──▶ │  GhidraCliBridge.java                │
│   ghidra ...    │◀──JSON──│  (GhidraScript in analyzeHeadless)   │
│   --project X   │         │  ServerSocket(0) on 127.0.0.1        │
└─────────────────┘         └──────────────────────────────────────┘
```

`ghidra` uses a **direct bridge** architecture with no separate daemon process:

- The bridge is a GhidraScript started via Ghidra's `analyzeHeadless -postScript`.
- On startup it binds a `ServerSocket(0)` on `localhost`, then writes port and PID files
  for discovery.
- There is **one bridge per project**, identified by a hash of the project path
  (`~/.local/share/ghidra-cli/bridge-{md5}.port`), which lets you analyze multiple
  binaries concurrently — each in its own bridge.
- Commands that need Ghidra (import, analyze, and all queries) auto-start the bridge if it
  is not already running.
- The Java bridge *is* the persistent server — there is no intermediate Rust daemon.

Because the bridge keeps Ghidra warm, the first command for a project is slow (JVM start +
analysis), and every command afterward is fast.

## Installation & Setup

### Build from source

```bash
git clone https://github.com/akiselev/ghidra-cli
cd ghidra-cli
cargo install --path .
```

### Requirements

- **Ghidra 10.0+** — the analysis engine
- **A full JDK 17+** (not just a JRE) — Ghidra compiles the bridge script at runtime, so a
  JRE without `javac` will not work
- **Rust 1.70+** — only needed to build from source

### Getting Ghidra

You can either point the CLI at an existing Ghidra install, or let the CLI download one:

```bash
# Option A: download and configure Ghidra automatically
ghidra setup                     # latest version, default install location
ghidra setup --version 11.0      # pin a specific version
ghidra setup --dir /opt/ghidra   # choose the install directory
ghidra setup --force             # skip the JDK prerequisite check

# Option B: use an existing installation
export GHIDRA_INSTALL_DIR=/path/to/ghidra
# or persist it in config:
ghidra config set ghidra_install_dir /path/to/ghidra
```

`ghidra setup` verifies you have a suitable JDK, downloads and extracts Ghidra into the
data directory (or `--dir`), records the install path in the config file, and confirms that
`analyzeHeadless` is usable. After it completes you can import binaries directly.

### Initialize and verify

```bash
ghidra init      # write a default config (project directory, etc.)
ghidra doctor    # verify the installation end to end
```

`ghidra doctor` checks the Ghidra install directory, that `analyzeHeadless` is present, that
a full JDK of the required version is available, that the embedded bridge script actually
compiles against your Ghidra, and that the project directory and config file are in place.
Run it first whenever something is not working.

## Quick Start

```bash
# 1. Verify your environment
ghidra doctor

# 2. Import a binary (creates the project, starts the bridge, and runs analysis)
ghidra import ./binary --project myproject

# 3. Every later command reuses the running bridge and is fast
ghidra summary --project myproject
ghidra function list --project myproject
ghidra decompile main --project myproject

# 4. Investigate
ghidra find string "password" --project myproject
ghidra x-ref to 0x401000 --project myproject
ghidra graph callers main --depth 3 --project myproject
```

To avoid repeating `--project`/`--program` on every command, set defaults once:

```bash
ghidra set-default project myproject
ghidra set-default program mybinary
ghidra function list          # no flags needed
```

## Global Flags

These flags work with any subcommand:

| Flag | Effect |
|------|--------|
| `--json` | Compact, single-line JSON output |
| `--pretty` | Pretty-printed (indented) JSON output |
| `-v` / `-vv` / `-vvv` | Increase log verbosity to stderr: warn / info / debug |
| `-q`, `--quiet` | Suppress non-essential progress messages |
| `--project <NAME\|PATH>` | Project to operate on (also settable per subcommand) |
| `--program <NAME>` | Program within the project (also settable per subcommand) |
| `--projects-dir <DIR>` | Base directory for Ghidra projects (overrides config/default). Note: Ghidra 12.1+ rejects paths with a dot-prefixed component. |
| `--java-home <DIR>` | Full JDK home for Ghidra (must be a JDK, not a JRE) |

## Command Reference

Most read/query commands accept a common set of **query options** (shown as `[QUERY_OPTS]`
below): `--project`, `--program`, `--filter`, `--fields`, `-o/--format`, `--limit`,
`--offset`, `--sort`, `--count`, and `--json`. See [Query Options](#query-options).

Function-style commands take a **TARGET**, which may be a symbol name, a hex address
(e.g. `0x401000`), or a `FUN_<hex>` label. TARGET can be given positionally or via
`--target`.

### Bridge Lifecycle

The bridge auto-starts, but you can also manage it explicitly:

```bash
ghidra start   [--project P] [--program PROG]   # start the bridge (optionally load a program)
ghidra stop    [--project P]                    # stop the bridge for a project
ghidra restart [--project P] [--program PROG]   # stop then start
ghidra status  [--project P]                    # show PID, port, and current program
ghidra ping    [--project P]                    # check the bridge is responsive
```

### Project Management

```bash
ghidra project create NAME       # create a new project
ghidra project list              # list all projects
ghidra project info [NAME]       # show project path and existence
ghidra project delete NAME       # delete a project (stops its bridge first)
```

### Import & Analysis

```bash
ghidra import BINARY [--project P] [--program PROG] [--no-analyze] [--detach]
ghidra analyze       [--project P] [--program PROG] [--detach]
```

- `import` creates the project if needed, starts the bridge, imports the binary, and runs
  auto-analysis by default. Use `--no-analyze` for a raw import (still persisted), and
  `--detach` to return immediately while the bridge finishes in the background.
- `analyze` re-runs Ghidra's auto-analysis on the current/selected program. `--detach`
  returns immediately.

### Program Management

```bash
ghidra program list [--project P]                     # aliases: prog, programs; alias for list: ls
ghidra program open --program PROG [--project P]      # switch active program (--program required)
ghidra program close [--project P]
ghidra program delete --program PROG [--project P]
ghidra program info [--project P]
ghidra program export FORMAT [-o OUTPUT] [--project P]  # FORMAT: xml, json, asm, c
```

### Function Operations

```bash
ghidra function list [QUERY_OPTS]                        # aliases: fn, func, functions
ghidra function get TARGET [QUERY_OPTS]                  # details for one function
ghidra function decompile TARGET [--with-vars] [--with-params] [QUERY_OPTS]
ghidra function disasm TARGET [QUERY_OPTS]
ghidra function calls TARGET [QUERY_OPTS]                # call sites that call TARGET (its callers)
ghidra function xrefs TARGET [QUERY_OPTS]                # incoming references
ghidra function rename OLD NEW [--project P] [--program PROG]
ghidra function create ADDRESS [NAME] [--project P] [--program PROG]
ghidra function delete TARGET [QUERY_OPTS]
ghidra function set-signature TARGET --signature "int foo(int x, char *y)" [--project P] [--program PROG]
ghidra function set-return-type TARGET --type TYPE [--project P] [--program PROG]
ghidra function set-calling-convention TARGET --convention CC [--project P] [--program PROG]
ghidra function set-var-type TARGET --var VARNAME --type TYPE [--project P] [--program PROG]
ghidra function set-var-name TARGET --var VARNAME --new-name NEW [--project P] [--program PROG]
ghidra function set-flag TARGET --flag noreturn|inline|varargs [--enabled true|false]
```

### Decompile & Disassemble (top-level shortcuts)

```bash
ghidra decompile TARGET [--with-vars] [--with-params] [QUERY_OPTS]   # aliases: decomp, dec
ghidra disasm TARGET [-n COUNT] [QUERY_OPTS]                         # aliases: disassemble, dis
```

`--with-vars` adds local-variable details (name, type, storage) and `--with-params` adds
parameter details to the decompile response alongside the C code. `-n/--instructions`
limits how many instructions `disasm` returns. Use `--json` to see the full structured
output.

> `ghidra decompile` emits a warning when the target looks like .NET managed code (Ghidra
> cannot decompile .NET IL bytecode) — use a .NET decompiler such as ilspy in that case.

### String Operations

```bash
ghidra strings list [QUERY_OPTS]           # aliases: string, str
ghidra strings refs STRING [QUERY_OPTS]    # references to a string
```

### Symbol Operations

```bash
ghidra symbol list [QUERY_OPTS]            # aliases: sym, symbols
ghidra symbol get NAME [QUERY_OPTS]
ghidra symbol create ADDRESS NAME [--project P] [--program PROG]
ghidra symbol delete NAME [QUERY_OPTS]
ghidra symbol rename OLD NEW [--project P] [--program PROG]

ghidra rename OLD NEW [--project P] [--program PROG]   # top-level shortcut for `symbol rename` (alias: mv)
```

### Cross-References

```bash
ghidra x-ref to ADDRESS   [QUERY_OPTS]     # aliases: xref, xrefs, crossref, crossrefs
ghidra x-ref from ADDRESS [QUERY_OPTS]
ghidra x-ref list TARGET  [QUERY_OPTS]     # list cross-references

# Write side (create/delete references) — aliases: reference, references
ghidra ref add FROM TO [--type CALL|JUMP|READ|WRITE|DATA] [--operand N]
ghidra ref delete FROM TO [--operand N]    # alias: rm
```

### Equate Operations

```bash
ghidra equate set NAME VALUE [--address ADDR --operand N]   # alias: equates; VALUE decimal or 0x-hex
ghidra equate get NAME [QUERY_OPTS]
ghidra equate list [QUERY_OPTS]
ghidra equate delete NAME [QUERY_OPTS]                      # alias: rm
```

### Listing Edits & Entry Points

```bash
ghidra clear ADDRESS [--length N]           # undefine code units so they can be re-typed/disassembled
ghidra disassemble-at ADDRESS               # disassemble here, following flow (alias: disasm-at)
ghidra entry-point add ADDRESS              # aliases: entrypoint, entry
ghidra entry-point remove ADDRESS           # alias: rm
ghidra entry-point list [QUERY_OPTS]        # alias: ls
```

### Type Operations

```bash
ghidra type list [QUERY_OPTS]                      # alias: types (results include a "kind" field)
ghidra type get NAME [QUERY_OPTS]                  # struct fields, enum members, typedef base, kind
ghidra type create NAME [--project P] [--program PROG]               # new empty struct named NAME
ghidra type apply ADDRESS TYPE_NAME [--project P] [--program PROG]
ghidra type delete NAME [--project P] [--program PROG]                # alias: rm
ghidra type rename OLD NEW [--project P] [--program PROG]             # alias: mv
ghidra type create-enum NAME --values "A=0,B=1,C=2" [--size 4] [--project P] [--program PROG]
ghidra type typedef NAME BASE_TYPE [--project P] [--program PROG]
ghidra type add-field STRUCT --name FIELD --type TYPE [--offset N] [--size N] [--project P] [--program PROG]
ghidra type del-field STRUCT --name FIELD [--project P] [--program PROG]
```

`type create` registers a new empty structure with the given name; populate it
with `add-field` (it does not parse a C struct body). Enum `--size` is in bytes
(1, 2, 4, or 8; default 4). For `add-field`, omit `--offset` to append at the
end of the struct.

### Comment Operations

```bash
ghidra comment list [QUERY_OPTS]           # alias: comments
ghidra comment get ADDRESS [QUERY_OPTS]
ghidra comment set ADDRESS TEXT [--comment-type TYPE] [--project P] [--program PROG]   # TYPE: EOL, pre, post, plate, repeatable
ghidra comment delete ADDRESS [QUERY_OPTS]
```

### Memory Operations

```bash
ghidra memory map [QUERY_OPTS]             # alias: mem; memory map / blocks
ghidra memory read ADDRESS SIZE [QUERY_OPTS]                       # ADDRESS = name, 0xADDR, or FUN_<hex>
ghidra memory write ADDRESS BYTES [--project P] [--program PROG]   # write hex bytes
ghidra memory search PATTERN [QUERY_OPTS]                          # search for a byte/string pattern
```

`memory read` returns the raw `hex` plus a `pointers` array decoded with the
program's own pointer size and endianness; a window landing on a function entry
is annotated with the function name.

### Search / Find

```bash
ghidra find string PATTERN [QUERY_OPTS]    # alias: search
ghidra find bytes HEX [QUERY_OPTS]         # e.g. "90 90 90"
ghidra find function PATTERN [QUERY_OPTS]  # glob-style name patterns, e.g. "*crypt*"
ghidra find calls TARGET [QUERY_OPTS]      # find calls to a function
```

### Graph / Call Graph

```bash
ghidra graph calls [QUERY_OPTS]                        # aliases: callgraph, cg
ghidra graph callers TARGET [--depth N] [QUERY_OPTS]   # who calls this (aliases: called-by, incoming)
ghidra graph callees TARGET [--depth N] [QUERY_OPTS]   # what this calls (aliases: calls-to, outgoing)
ghidra graph export FORMAT [QUERY_OPTS]                # FORMAT: dot, json
```

### Diff

```bash
ghidra diff programs PROG1 PROG2 [--project P] [--format F]
ghidra diff functions FUNC1 FUNC2 [--project P] [--format F]
```

### Dump / Export

```bash
ghidra dump imports [QUERY_OPTS]           # alias: export
ghidra dump exports [QUERY_OPTS]
ghidra dump functions [QUERY_OPTS]
ghidra dump strings [QUERY_OPTS]
```

### Binary Patching

```bash
ghidra patch bytes ADDRESS HEX [--project P] [--program PROG]   # e.g. HEX "90 90"
ghidra patch nop ADDRESS [--count N] [--project P] [--program PROG]
ghidra patch export -o OUTPUT [--project P] [--program PROG]
```

### Script Execution

```bash
ghidra script run PATH [--project P] [--program PROG] [-- ARGS...]   # run a Ghidra script file (ARGS forwarded to it)
ghidra script list                                                 # list available scripts
```

`script run` resolves PATH as a script name in Ghidra's registered script
directories and forwards any `-- ARGS...` to the script. The `script python` and
`script java` subcommands are exposed but always error — the Java bridge does
not execute inline Python or Java; use a GhidraScript file with `script run`.

### Batch

```bash
ghidra batch SCRIPT_FILE [--project P] [--program PROG]
```

The batch file contains one CLI subcommand per line (without the `ghidra` prefix); blank
lines and lines starting with `#` are ignored. Each line is parsed and run against the same
bridge, and the combined results are returned.

### Universal Query

```bash
ghidra query DATA_TYPE [QUERY_OPTS]
```

`DATA_TYPE` is one of `functions`, `strings`, `imports`, `exports`, or `memory`. This is a
generic entry point that mirrors the dedicated list commands.

### Statistics & Info

```bash
ghidra summary [QUERY_OPTS]     # program overview (alias: info)
ghidra stats [QUERY_OPTS]       # aggregate counts and statistics
```

### Configuration & Utilities

```bash
ghidra init                     # write a default config file
ghidra doctor                   # verify Ghidra, JDK, bridge compilation, project dir, config
ghidra version                  # show version information
ghidra setup [--version V] [--dir D] [--force]   # download & install Ghidra

ghidra config list              # print current configuration
ghidra config get KEY
ghidra config set KEY VALUE      # keys: ghidra_install_dir, ghidra_project_dir,
                                 #       default_program, default_project,
                                 #       default_output_format, timeout, default_limit
ghidra config reset             # reset config to defaults

ghidra set-default KIND VALUE    # KIND: program | project
```

## Query Options

All list/query commands accept the following options:

| Option | Description |
|--------|-------------|
| `--project P` | Project name or path |
| `--program PROG` | Program within the project |
| `--filter EXPR` | Filter expression (see below) |
| `--fields LIST` | Comma-separated fields to include in output |
| `-o`, `--format FORMAT` | Explicit output format (see [Output Formats](#output-formats)) |
| `--limit N` | Maximum number of results |
| `--offset N` | Skip the first N results |
| `--sort FIELDS` | Sort by field(s); comma-separated, prefix a field with `-` for descending |
| `--count` | Return only the number of matching results |
| `--json` | Shorthand for `--format=json` (compact JSON) |

> `ghidra query` additionally honors the `GHIDRA_DEFAULT_PROJECT` and
> `GHIDRA_DEFAULT_PROGRAM` environment variables as defaults for `--project` / `--program`.

### Filter Expressions

```bash
ghidra function list --filter "size > 100"
ghidra function list --filter "name ~ 'main'"
ghidra function list --filter "size > 100 AND name ~ 'main'"
ghidra strings list  --filter "length > 20"
```

Operators: `=`, `!=`, `>`, `>=`, `<`, `<=`, `~` (contains), `^` (starts with),
`$` (ends with), `=~` (regex), plus `AND`, `OR`, `NOT`, `IN`, and `EXISTS`.

Filtering, sorting, field selection, and pagination beyond a simple prefix match are applied
CLI-side, so they work uniformly across commands.

## Output Formats

Output is **human-readable by default** and only becomes JSON when you ask for it or when it
is piped:

- **Terminal (TTY), default** — compact human-readable format (one line per item), designed
  to be readable by both people and agents.
- **Piped / non-TTY, default** — compact JSON (`json-compact`), following standard Unix pipe
  convention for machine consumption.
- **`--json`** — compact, single-line JSON regardless of TTY.
- **`--pretty`** — pretty-printed, indented JSON.
- **`-o/--format FORMAT`** — force a specific format (takes precedence over `--json`/`--pretty`).
- **`GHIDRA_CLI_FORMAT`** — session-wide format preference (see below).
- **config `default_output_format`** — persistent format preference stored in the config file.

Precedence (highest to lowest):

1. explicit `-o/--format`
2. `--pretty`
3. `--json`
4. `GHIDRA_CLI_FORMAT` environment variable
5. config `default_output_format`
6. TTY auto-detection (terminal → `compact`, pipe → `json-compact`)

A value of `auto` (or empty) at levels 4–5 means "no preference; fall through to
auto-detection".

**Preferring human-readable output when piped (e.g. for LLM agents).** Piped
output defaults to JSON, which is convenient for `jq`/scripts but token-heavy for
a model. A consumer that wants compact human-readable text on every command —
without passing `-o compact` each time — can set the preference once:

```bash
export GHIDRA_CLI_FORMAT=compact          # this shell/session
ghidra config set default_output_format compact   # persistent, all sessions
```

Shell pipelines that rely on the JSON default are unaffected unless they opt in.

Available `-o/--format` values:

| Value | Description |
|-------|-------------|
| `compact` | One line per item (default on a terminal) |
| `full` | Multi-line labeled blocks per item |
| `json` | Pretty-printed JSON |
| `json-compact` | Single-line JSON (default when piped) |
| `json-stream` / `ndjson` | One JSON object per line |
| `csv` / `tsv` | Delimited output with a header row |
| `table` | Box-drawn ASCII table |
| `count` | Number of results only |
| `ids` / `minimal` | Address or name only, one per line |
| `tree` | Indented hierarchy |
| `hex` | Hex-oriented rendering |
| `asm` | Assembly |
| `c` | C pseudocode |

The bridge always speaks compact JSON over the socket; all human-readable formatting happens
CLI-side at the output boundary, so there is a single, stable protocol and one place where
format decisions are made.

Examples:

```bash
ghidra function list --json                          # compact JSON
ghidra function list --pretty                        # indented JSON
ghidra function list -o table                        # ASCII table
ghidra function list --fields name,address,size      # select columns
ghidra function list --count                         # just the count
```

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `GHIDRA_INSTALL_DIR` | Ghidra installation path |
| `GHIDRA_PROJECT_DIR` | Base directory for projects |
| `GHIDRA_DEFAULT_PROJECT` | Default `--project` for `ghidra query` |
| `GHIDRA_DEFAULT_PROGRAM` | Default `--program` for `ghidra query` |
| `GHIDRA_CLI_FORMAT` | Session-wide output format preference (e.g. `compact`, `json`, `table`). `auto`/empty = no preference. Overridden by `-o/--format`, `--json`, `--pretty`. |
| `GHIDRA_CLI_CONFIG` | Override the config file path |
| `GHIDRA_CLI_JAVA_HOME` | JDK home for Ghidra (set by the `--java-home` flag) |
| `GHIDRA_CLI_DECOMPILE_TIMEOUT` | Per-function decompiler timeout in seconds (default `30`). Raise it for large/obfuscated functions; non-positive or unparseable values fall back to `30`. |
| `GHIDRA_CLI_OP_TIMEOUT` | CLI-side socket read ceiling in seconds for long operations (import/analyze). Unset or `0` means block until the bridge responds. |
| `GHIDRA_CLI_LAUNCH_TIMEOUT` | Bounded cap (seconds) for bridge launch readiness (default `180`). Overrides the config value. |
| `GITHUB_TOKEN` | When set, authenticates GitHub release lookups during `ghidra setup` to avoid the 60 req/hour unauthenticated rate limit. |

Decompilation can legitimately fail (a timeout, or the decompiler process dying); when it
does, the bridge returns a descriptive message rather than silently producing garbage.

## File Locations

| Path | Purpose |
|------|---------|
| `~/.local/share/ghidra-cli/bridge-{md5}.port` | TCP port of a running bridge |
| `~/.local/share/ghidra-cli/bridge-{md5}.pid` | Bridge process PID |
| `~/.local/share/ghidra-cli/ghidra-cli.log` | Debug log (always written) |
| `~/.config/ghidra-cli/config.yaml` | Configuration |
| `~/.config/ghidra-cli/scripts/GhidraCliBridge.java` | Materialized Java bridge script |

## Multi-Project Support

Each project gets its own bridge process and port file, so you can analyze several binaries
at once without interference:

```bash
ghidra import ./binary_a --project projA
ghidra import ./binary_b --project projB

ghidra function list --project projA     # served by projA's bridge
ghidra function list --project projB     # served by projB's bridge
```

## AI Agent Integration

`ghidra` is built to be driven by AI coding assistants. The consistent subcommand surface,
structured output, and count/filter/field options make automated reverse-engineering
workflows practical:

1. `ghidra import suspicious.exe --project analysis` — import, analyze, and start the bridge
2. `ghidra summary --project analysis` and `ghidra function list --count` — get the lay of the land
3. `ghidra find string <pattern>` / `ghidra find bytes <hex>` — locate strings and byte patterns
4. `ghidra decompile <func>` — examine specific functions
5. `ghidra x-ref to <addr>` / `ghidra graph callers <func> --depth 3` — trace data and control flow
6. `ghidra type ...` and `ghidra function set-signature ...` — annotate types to improve decompilation
7. `ghidra patch nop <addr>` + `ghidra patch export -o patched.bin` — patch and export

Agent tips:

- **Count first:** `ghidra function list --count` before fetching, to gauge volume.
- **Filter server-side:** prefer `--filter` over pulling everything and filtering later.
- **Select fields:** `--fields name,address` keeps responses small.
- **Set defaults:** `ghidra set-default project P` avoids repeating flags.

## Troubleshooting

### Run doctor first

```bash
ghidra doctor
```

It checks the Ghidra install, `analyzeHeadless`, the JDK, whether the bridge script
compiles, the project directory, and the config file.

### Missing X11 libraries (Linux / WSL)

Errors like `libXtst.so.6: cannot open shared object file` mean X11 libraries are missing —
Java AWT is loaded during initialization even in headless mode:

```bash
sudo apt install libxtst6       # Ubuntu / Debian / WSL-Ubuntu
sudo pacman -S libxtst          # Arch / WSL-Arch
sudo dnf install libXtst        # Fedora / RHEL
```

### JDK issues

Ghidra needs a **full JDK 17+** (not a JRE) because it compiles the bridge script at runtime:

```bash
sudo apt install openjdk-21-jdk   # Ubuntu / Debian
sudo pacman -S jdk21-openjdk      # Arch
java -version                     # confirm 17+
```

If the wrong Java is picked up, point at the right one with `--java-home`,
`GHIDRA_CLI_JAVA_HOME`, or the `java_home` config key.

### Common errors

| Problem | Fix |
|---------|-----|
| "No project specified" | Add `--project NAME` or `ghidra set-default project NAME` |
| "Bridge not responding" | `ghidra stop --project P`, then retry (it auto-starts) |
| "Ghidra installation not configured" | `ghidra setup`, or set `GHIDRA_INSTALL_DIR` |
| Function not found | Locate it with `ghidra find function "*pattern*"` |
| Slow first command | Expected — the bridge starts and analyzes on the first call |

## Contributing

Contributions are welcome — please open issues and pull requests.

## License

GPL-3.0 License — see [LICENSE](LICENSE) for details.
