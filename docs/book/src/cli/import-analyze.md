# Import & Analysis

## Import

```bash
ghidra import <binary> --project <name> [--program <name>] [--no-analyze]
```

Import brings a binary into a project. By default it also runs auto-analysis. It
handles bridge startup automatically across three cases (already-running bridge,
existing project, brand-new project) so it never hangs — see
[Bridge Lifecycle](../architecture/lifecycle.md).

- `--program <name>` — names the imported program. When importing into an
  existing project the resulting program is renamed to `<name>`; on a brand-new
  project the program is named from the binary's basename (see
  [Known Limitations](../reference/limitations.md)).
- `--no-analyze` — import without running analysis (analyze later with
  `ghidra analyze`).

Analysis runs as an **unbounded** operation; `handleAnalyze` performs
`analyzeAll` plus `program.save()`, so the program is durably committed without
relying on a clean bridge shutdown.

## Analyze

```bash
ghidra analyze --project <name> [--program <name>]
```

Runs (or re-runs) auto-analysis on the current/selected program via the warm
bridge. Useful after `import --no-analyze`, or to re-analyze after changes.

## Program management

The `program` group (aliases `prog`, `programs`) manages the programs inside a
project:

```bash
ghidra program list [--project P]                 # list programs (alias: ls)
ghidra program open   --program NAME [--project P] # switch the bridge's program
ghidra program info   [--program NAME]            # metadata for a program
ghidra program close                              # close the current program
ghidra program delete --program NAME              # delete a program
ghidra program export FORMAT [--program NAME] [-o OUTPUT]
```

`program export FORMAT` accepts `xml`, `json`, `asm`, or `c`, and writes to
`--output`/`-o` when given (otherwise returns the export inline).

> Opening/closing a program is also implicit: naming a `--program` that differs
> from the bridge's current program on any supporting command switches to it
> automatically before the command runs.
