# Scripts, Diff & Batch

## Scripts

The `script` group (alias `scripts`) runs Ghidra scripts and inline code inside
the bridge's JVM:

```bash
ghidra script run <script_path> [-- args...]   # run a GhidraScript file
ghidra script list                             # list available scripts
```

`script run` executes a GhidraScript in the same warm JVM as the bridge, with
access to the current program. Any arguments after `--` are forwarded to the
script (reachable via `GhidraScript.getScriptArgs()`). The path is resolved as a
script name against Ghidra's registered script directories, so the script must
live in one of those directories.

`ghidra script python` and `ghidra script java` are accepted as commands but
return an error: the Java bridge does not execute inline Python or Java. Use a
`GhidraScript` file with `script run` for custom logic.

## Diff

```bash
ghidra diff programs <program1> <program2>
ghidra diff functions <func1> <func2>
```

`diff programs` compares two programs in the project using Ghidra's native
`ProgramDiff` engine. `<program1>` must be the currently-loaded program; the
bridge opens `<program2>` read-only from the project and returns the differences
grouped by category (bytes, code units, symbols, comments, …) with a count and a
sample of representative addresses per category.

`diff functions` compares two functions by decompiling both and running a
line-level LCS (Myers) diff over the decompiled C text. The result carries a
`hunks` array — unified-diff-style groups of `insert`/`delete`/`equal` lines with
old/new line numbers — plus an `insertions`/`deletions` summary. This diff runs
CLI-side, so it is identical for the command-line tool and the library facade.

## Batch

```bash
ghidra batch <script_file> [--project P] [--program PROG]
```

`batch` reads a file of ghidra-cli command lines (blank lines and `#` comments
ignored) and executes each against the **same warm bridge**, collecting results.
Each line is parsed as if typed on the command line. This is the efficient way
to run many operations without paying per-command process startup, and without
re-opening the program between commands.

Example batch file:

```text
# functions of interest
function decompile main
function decompile 0x00401230 --with-vars
x-ref to 0x00402000
strings list --filter http
```

The result is a JSON array of `{command, result}` (or `{command, error}`)
objects, one per line.
