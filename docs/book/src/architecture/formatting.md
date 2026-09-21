# Output Formatting

All human-readable rendering happens Rust-side at the output boundary
(`src/format/mod.rs`). The bridge always returns compact JSON; the CLI decides
how to present it.

## The format decision

Output format is chosen in `run_with_bridge` (`src/main.rs`) with this
precedence, highest to lowest:

1. **`-o/--format <fmt>`** — explicit, per-command.
2. **`--pretty`** — pretty-printed JSON.
3. **`--json`** (global or per-command) — compact JSON.
4. **`GHIDRA_CLI_FORMAT`** environment variable — session preference.
5. **config `default_output_format`** — persistent preference.
6. **auto-detection** — terminal → `Compact`; pipe/non-TTY → `JsonCompact`.

A value of `auto` (or empty) at levels 4–5 means "no preference; fall through."
An unknown value at those levels is ignored (falls through) rather than erroring.

### Why levels 4 and 5 exist

TTY detection alone conflates two very different non-TTY consumers:

| Consumer | non-TTY? | Wants |
|----------|----------|-------|
| Interactive human | no | compact human |
| Shell / `jq` pipeline | yes | JSON |
| **LLM agent** | **yes** | **compact human** |

A pipeline and an agent are both non-TTY but want opposite things, and a TTY
check cannot tell them apart. Levels 4–5 give the agent (or any non-pipeline
consumer) an explicit, low-friction signal:

```bash
export GHIDRA_CLI_FORMAT=compact            # once per session
ghidra config set default_output_format compact   # persistent
```

Because the decision is made at a single point that runs for *all* bridge
commands, this preference applies uniformly — including to commands that don't
accept `-o` — while shell pipelines keep the JSON default.

## Available formats

`OutputFormat` (`src/format/mod.rs`):

| Value | Description |
|-------|-------------|
| `compact` | One line per item; default on a terminal. Special-cased for decompile (signature + C) and disasm (`addr bytes mnem operands`). |
| `full` | Multi-line labeled blocks per item. |
| `minimal` / `ids` | Address or name only, one per line. |
| `json` | Pretty-printed JSON. |
| `json-compact` | Single-line JSON; default when piped. |
| `json-stream` / `ndjson` | One JSON object per line. |
| `csv` / `tsv` | Delimited, with a header row. |
| `table` | Box-drawn (UTF-8) table. |
| `count` | Number of results only. |
| `tree` | Indented hierarchy. |
| `hex` | Hex-oriented rendering. |
| `asm` | Assembly. |
| `c` | C pseudocode. |

## Response unwrapping

Bridge responses are envelopes like `{"count": N, "functions": [...]}`. Before
formatting, `unwrap_bridge_response` extracts the inner array (recognizing known
array keys such as `functions`, `strings`, `xrefs`, `symbols`, `types`, …) so
formatters render individual items. Decompile responses (with a `code` key) are
passed through whole for special rendering.

## Client-side query processing

When a command carries `QueryOptions` (filter, fields, sort, limit, offset,
count), `src/query/` applies them Rust-side *after* the bridge returns. This
matters because the bridge's list handlers only support a literal substring
match on the primary name field, not the full filter DSL. When a full filter,
sort, or count is requested, the CLI fetches the complete dataset (no
server-side limit/filter) and processes it locally. See
[Query & Filtering](../cli/query.md).
