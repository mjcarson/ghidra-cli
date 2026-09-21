# Quickstart

Assuming `ghidra doctor` is green, here is the fastest path from a binary to
useful output.

## Import and analyze

```bash
# Import a binary into a project. Auto-analysis runs by default, and the bridge
# starts on demand — no separate "start" step required.
ghidra import ./target-binary --project demo
```

The first command for a project boots the Java bridge (a JVM start plus a
one-time script compile), so it is the slow one. Everything afterward is fast
because it reuses the warm bridge.

## Ask questions

```bash
# List functions (compact, human-readable on a terminal)
ghidra function list --project demo

# Decompile a function by name or address
ghidra decompile main --project demo
ghidra function decompile 0x00401000 --project demo --with-vars

# Disassemble
ghidra disasm main --project demo -n 40

# Strings and cross-references
ghidra strings list --project demo --filter password
ghidra x-ref to 0x00401000 --project demo

# Call graph
ghidra graph callers main --project demo --depth 2
```

## Set a default project

To stop repeating `--project demo`:

```bash
ghidra set-default project demo
ghidra function list          # uses the default project now
```

## Output format

- On a **terminal**, output is compact and human-readable.
- When **piped**, output defaults to compact JSON for machine consumption.
- Override anytime with `-o/--format`, `--json`, or `--pretty`.

Agents and scripts that want human-readable text even when piped can set a
preference once:

```bash
export GHIDRA_CLI_FORMAT=compact
```

See [Output Formatting](../architecture/formatting.md) for the full precedence
rules.

## Bridge management (optional)

The bridge auto-starts, but you can drive it explicitly:

```bash
ghidra status --project demo    # is a bridge running? which port/PID?
ghidra ping --project demo      # is it responsive?
ghidra stop --project demo      # shut it down
ghidra start --project demo     # start it warm, ahead of time
```
