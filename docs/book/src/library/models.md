# Data Models

The typed data models returned by the async facade live in `src/models.rs`.
They are `serde`-serializable, so they round-trip cleanly to the JSON formats
the CLI emits.

## `ListOptions`

Options passed to `list` methods:

```rust
ListOptions::new().limit(100).filter("crypt")
```

| Field | Type | Meaning |
|-------|------|---------|
| `limit` | `Option<usize>` | Max results. |
| `filter` | `Option<String>` | Substring/name filter passed to the bridge. |

Builder methods `.limit(n)` and `.filter(s)` are chainable.

## `Function`

| Field | Type |
|-------|------|
| `name` | `String` |
| `address` | `String` |
| `size` | `u64` |
| `signature` | `Option<String>` |
| `entry_point` | `String` |
| `calling_convention` | `Option<String>` |
| `parameters` | `Vec<Parameter>` |
| `local_variables` | `Vec<LocalVariable>` |
| `calls` | `Vec<String>` |
| `called_by` | `Vec<String>` |
| `decompiled` | `Option<String>` |
| `comment` | `Option<String>` |

The `list_functions` / `get_function` handlers populate `name`, `address`,
`size`, `signature`, `entry_point`, `calling_convention`, and `comment`. The
`parameters`, `local_variables`, `calls`, `called_by`, and `decompiled` fields
carry serde defaults (empty / `None`) and are reserved for callers that
assemble them from the dedicated `decompile`, `calls`, and `xrefs` commands; the
functions handlers do not fill them in.

### `Parameter`
`name: String`, `data_type: String`, `ordinal: u32`.

### `LocalVariable`
`name: String`, `data_type: String`, `stack_offset: Option<i32>`.

## `DecompileResult`

| Field | Type |
|-------|------|
| `name` | `String` |
| `address` | `String` |
| `signature` | `Option<String>` |
| `code` | `String` |
| `params` | `Vec<DecompiledSymbol>` |
| `vars` | `Vec<DecompiledSymbol>` |

### `DecompiledSymbol`
`name: String`, `type_name: String`, `size: i64`, `storage: String`.

## `StringData`
`address`, `value`, `length` (character count), `encoding: Option<String>`,
`references: Vec<String>`. The `list_strings` handler emits `address`, `value`,
and `length`; `encoding` and `references` are reserved and stay `None`/empty.

## `Symbol`
`name`, `address`, `symbol_type: String`, `namespace: Option<String>`,
`source: Option<String>`. The symbol handlers emit `name`/`address`/`type`/
`source`; `namespace` is reserved and left `None`. `Symbols::get` unwraps the
first entry of the `symbols` envelope the bridge returns for a name/address
lookup.

## `MemoryBlock`
`name`, `start`, `end`, `size: u64`, `permissions: String`,
`is_initialized: bool`, `is_loaded: bool`.

## `Instruction`
`address`, `mnemonic`, `operands: Vec<String>` (one entry per operand),
`bytes: Option<String>`, `length: Option<u32>`, `flow_type: Option<String>`.

## `Comment`
`address`, `comment_type: String`, `text: String`.

## `PatchResult`
`status: String`, `address: Option<String>`, `bytes_written: Option<usize>`,
`original_bytes: Option<String>`. `patch bytes` / `patch nop` / `memory write`
report the byte count under the wire key `bytes`, which `bytes_written` reads via
a serde alias.

> Mutation methods return a `MutationResult` describing the change. For the
> authoritative and complete field list, consult `src/models.rs` directly — this
> page tracks it but the source is canonical.
