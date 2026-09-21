# Query & Filtering

Several commands share a common set of query options for filtering, field
selection, sorting, and pagination. This includes `query`, `function list`,
`strings list`, `symbol list`, `type list`, `comment list`, `memory map`,
`dump *`, and more.

## The universal `query` command

```bash
ghidra query <data_type> [options]
```

`<data_type>` is one of `functions`, `strings`, `imports`, `exports`, `memory`.
It is the generic front door to the list commands.

## Query options

| Option | Meaning |
|--------|---------|
| `-f`, `--filter <expr>` | Filter expression (DSL below). |
| `--fields <a,b,c>` | Select/limit output columns. |
| `-o`, `--format <fmt>` | Output format (see [Output Formatting](../architecture/formatting.md)). |
| `--limit <n>` | Max results (defaults to config `default_limit`, 1000). |
| `--offset <n>` | Skip the first *n* results. |
| `--sort <spec>` | Sort by field(s), comma-separated; prefix a field with `-` for descending. |
| `--count` | Return only the number of results. |
| `--json` | Shorthand for compact JSON. |

## Filter expression DSL

Filtering is implemented Rust-side (`src/filter/`, a `pest` grammar) and applied
*after* the bridge returns results. This is richer than the bridge's own list
handlers, which only support a literal substring match on the primary name
field. When you pass `--filter`, `--sort`, `--count`, or `--offset`, the CLI
fetches the full dataset and processes it locally so the result is correct.

Typical operators:

- Comparison: `=`, `!=`, `<`, `<=`, `>`, `>=`
- String: substring / pattern match on string fields
- Logical: `and`, `or`, and grouping
- Numeric and hex literals (e.g. `size > 0x100`)

Examples:

```bash
ghidra function list --filter 'size > 256 and name != "main"'
ghidra function list --filter 'name ~ "crypt"' --sort -size --limit 20
ghidra strings list  --filter 'value ~ "http"' --fields address,value
ghidra query functions --count --filter 'size > 1000'
```

> The exact operator surface is defined by `src/filter.pest` and evaluated in
> `src/filter/evaluator.rs`. Consult those for the authoritative grammar.

## Dump / export

The `dump` group (alias `export`) is a convenience wrapper over the list
commands, sharing the same query options:

```bash
ghidra dump functions [--filter EXPR] [--sort FIELD]
ghidra dump strings   [--filter EXPR]
ghidra dump imports
ghidra dump exports
```

## Summary & stats

```bash
ghidra summary [--program P]    # program metadata (alias: info)
ghidra stats                    # program statistics
```
