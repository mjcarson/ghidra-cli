# Bridge & Project Management

## Bridge lifecycle

The bridge auto-starts on the first command that needs it, but you can control
it explicitly. Each of these takes `--project` (and `start`/`restart` also take
`--program`); they fall back to the global `--project`/`--program`.

```bash
ghidra start   --project demo [--program prog]   # start a warm bridge
ghidra stop    --project demo                     # graceful shutdown
ghidra restart --project demo [--program prog]    # stop, pause, start
ghidra status  --project demo                     # running? port, PID, current program
ghidra ping    --project demo                     # is it responsive?
```

`status` also queries the running bridge for its current program and program
count when available. See [Bridge Lifecycle](../architecture/lifecycle.md) for
what happens under the hood.

## Project management

```bash
ghidra project create <name>     # create an empty project
ghidra project list              # list projects in the project directory
ghidra project info [name]       # show path and existence
ghidra project delete <name>     # remove the project's .gpr + .rep artifacts
```

> A Ghidra project materializes as sibling files `<name>.gpr` (descriptor) and
> `<name>.rep` (data dir), **not** a `<name>` directory. `project info` and
> `project delete` account for this. `delete` also stops any running bridge
> first so the JVM releases the project lock before files are removed.

## Setup & health

```bash
ghidra setup [--version V] [--dir D] [--force]   # download & install Ghidra
ghidra init                                       # write config, pick project dir
ghidra doctor                                     # full health check
ghidra version                                    # tool version
```

See [Installation & Setup](../getting-started/installation.md) for details on
`setup` and what `doctor` checks.

## Config & defaults

```bash
ghidra config list                       # dump config as YAML
ghidra config get <key>
ghidra config set <key> <value>
ghidra config reset

ghidra set-default project <name>        # persist a default project
ghidra set-default program <name>        # persist a default program
```

Settable config keys and their meanings are documented in
[Configuration](../getting-started/configuration.md).
