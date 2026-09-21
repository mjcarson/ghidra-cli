# Configuration

ghidra-cli stores persistent settings in a YAML config file and layers
environment variables and CLI flags on top.

## Config file location

`<config_dir>/ghidra-cli/config.yaml`, where `<config_dir>` is the
platform config directory (e.g. `~/.config` on Linux). Override the whole path
with `GHIDRA_CLI_CONFIG`.

## Managing config

```bash
ghidra config list                 # dump current config as YAML
ghidra config get <key>            # read one key
ghidra config set <key> <value>    # write one key
ghidra config reset                # reset to defaults
```

## Config keys

| Key | Type | Meaning |
|-----|------|---------|
| `ghidra_install_dir` | path | Ghidra installation root (contains `support/`). |
| `ghidra_project_dir` | path | Base directory under which projects live. |
| `java_home` | path | Full JDK to use (JDK, not JRE). |
| `default_program` | string | Default `--program` when none is given. |
| `default_project` | string | Default `--project` when none is given. |
| `default_output_format` | string | Persistent output-format preference (see below). `auto` = no preference. |
| `default_limit` | number | Default result cap for list commands (default `1000`). |
| `timeout` | number | General timeout (seconds). |
| `launch_timeout_secs` | number | Bounded cap for bridge launch readiness (default `180`). |
| `aliases` | map | User-defined aliases. |

> `config set` only accepts a known subset of these keys. `ghidra_install_dir`,
> `ghidra_project_dir`, `default_program`, `default_project`,
> `default_output_format`, `timeout`, and `default_limit` are settable via the
> CLI; others are edited in the file directly.

## `default_output_format`

This key is honored in the output-format decision (level 5 in the precedence
chain). Setting it to `compact` makes every command emit compact human-readable
text regardless of TTY, without passing `-o compact` each time. A value of
`auto` (the default) means "no preference — fall through to TTY auto-detection."
See [Output Formatting](../architecture/formatting.md).

## Precedence

Most settings resolve **env var → config field → default**, and a matching CLI
flag (applied in-process) takes precedence over both. For example, the Ghidra
install directory resolves as:

1. `GHIDRA_INSTALL_DIR` env var
2. `ghidra_install_dir` config field
3. platform auto-detection (Windows)

and the project directory as:

1. `--projects-dir` flag (in-process override)
2. `GHIDRA_PROJECT_DIR` env var
3. `ghidra_project_dir` config field
4. platform default (`~/ghidra-cli-projects` on Linux; cache dir elsewhere)

## Project directory constraint (Ghidra 12.1+)

Ghidra 12.1+ rejects a project *location* path containing any dot-prefixed
component (its `NamingUtilities.checkName` check). Because every Linux XDG base
dir lives under a hidden directory, ghidra-cli's default project directory on
Linux is the non-hidden `~/ghidra-cli-projects`. macOS (`~/Library/Caches`) and
Windows (`~/AppData/Local`) have no hidden components and keep the cache-dir
default. If you set `ghidra_project_dir` yourself, avoid dot-prefixed path
components.
