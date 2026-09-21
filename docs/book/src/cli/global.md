# Global Flags & Environment

## Global flags

These are available on (almost) every command:

| Flag | Meaning |
|------|---------|
| `-v` / `-vv` / `-vvv` | Log verbosity to stderr: warn / info / debug. A rolling debug log is always written to the data-local `ghidra-cli/` directory. |
| `-q`, `--quiet` | Suppress non-essential progress messages on stderr. |
| `--json` | Output compact JSON. |
| `--pretty` | Output pretty-printed JSON. |
| `--project <name\|path>` | Project to operate on (also settable per-subcommand). |
| `--program <name>` | Program within the project (also settable per-subcommand). |
| `--projects-dir <path>` | Base directory for projects; overrides config and default. Applied in-process. |
| `--java-home <path>` | Full JDK for Ghidra (must be a JDK, not a JRE); propagated to the bridge launcher via `GHIDRA_CLI_JAVA_HOME`. |

Query-style commands additionally accept `-o/--format`, `--filter`, `--fields`,
`--limit`, `--offset`, `--sort`, and `--count`; see
[Query & Filtering](./query.md).

## Environment variables

| Variable | Purpose |
|----------|---------|
| `GHIDRA_INSTALL_DIR` | Ghidra installation path (root containing `support/`). |
| `GHIDRA_PROJECT_DIR` | Base directory for projects. |
| `GHIDRA_DEFAULT_PROJECT` | Default `--project` for `ghidra query`. |
| `GHIDRA_DEFAULT_PROGRAM` | Default `--program` for `ghidra query`. |
| `GHIDRA_CLI_FORMAT` | Session-wide output-format preference (`compact`, `json`, `table`, …). `auto`/empty = no preference. Overridden by `-o/--format`, `--json`, `--pretty`. |
| `GHIDRA_CLI_CONFIG` | Override the config file path. |
| `GHIDRA_CLI_JAVA_HOME` | JDK home for Ghidra (set by `--java-home`). |
| `GHIDRA_CLI_DECOMPILE_TIMEOUT` | Per-function decompiler timeout in seconds (default `30`). Raise for large/obfuscated functions; non-positive/unparseable → 30. |
| `GHIDRA_CLI_OP_TIMEOUT` | CLI-side socket read ceiling (seconds) for long ops (import/analyze). Unset or `0` = block until the bridge responds. |
| `GHIDRA_CLI_LAUNCH_TIMEOUT` | Bounded cap (seconds) for bridge launch readiness (default `180`). |

> `GHIDRA_DEFAULT_PROJECT` / `GHIDRA_DEFAULT_PROGRAM` are bound only on the
> `query` command's args in `cli.rs`, so they act as defaults for `ghidra query`
> specifically. For a project/program default across all commands, use
> `ghidra set-default` or the `default_project` / `default_program` config keys.

## Verbosity and logging

A daily-rolling debug log is always written under the platform data-local
`ghidra-cli/` directory regardless of verbosity. `-v/-vv/-vvv` additionally
mirror warn/info/debug to stderr. `RUST_LOG`-style filtering via the standard
env filter is honored when set.
