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

`program export FORMAT` accepts `xml`, `json`, `c`/`cpp`, `asm`/`ascii`,
`binary`/`bin`, `hex`, `html`, and `gzf`. All formats except `json` dispatch to
the corresponding built-in Ghidra `Exporter` and **require** an `--output`/`-o`
path.

- **`c` / `cpp` is Ghidra's whole-program decompiled-C export** — it runs the
  decompiler over every function via `ghidra.app.util.exporter.CppExporter`, the
  same exporter the Ghidra GUI's "Export Program → C/C++" uses. This is the full
  program export, not a per-function decompile (for a single function, use
  `ghidra decompile <target>`).
- **`json`** is a lightweight ghidra-cli summary (program metadata + a function
  list), not a Ghidra exporter. It is the only format that can return inline
  (when no `--output` is given); with `--output` it is written to the file.

> Opening/closing a program is also implicit: naming a `--program` that differs
> from the bridge's current program on any supporting command switches to it
> automatically before the command runs.
