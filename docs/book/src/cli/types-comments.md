# Types & Comments

## Types

The `type` group (alias `types`) manages the program's data-type system:

```bash
ghidra type list [--filter EXPR] [--limit N]
ghidra type get <name>
ghidra type create <definition>            # create from a C-style definition
ghidra type apply <address> <type_name>    # apply a type at an address
ghidra type delete <name>                  # alias: rm
ghidra type rename <old> <new>             # alias: mv
ghidra type create-enum <name> <values> [--size N]
ghidra type typedef <name> <base_type>
ghidra type add-field <type_name> <field_name> <field_type> [--offset O] [--size S]
ghidra type del-field <type_name> <field_name>
```

- `create` accepts a C-style struct/type definition string.
- `apply` lays a named type over data at an address.
- `create-enum` builds an enum from name/value pairs with an optional storage
  size.
- `typedef` aliases an existing base type.
- `add-field` / `del-field` edit struct members (offset/size optional).

Type names throughout are resolved by the bridge's `resolveDataType()`, which
understands full type paths, a name scan, and pointer syntax (e.g. `char *`,
`MyStruct **`).

## Comments

The `comment` group (alias `comments`):

```bash
ghidra comment list [--filter EXPR] [--limit N]
ghidra comment get <address>
ghidra comment set <address> <text> [--comment-type TYPE]
ghidra comment delete <address>
```

`--comment-type` selects the comment category (e.g. EOL, pre, post, plate,
repeatable). See [Known Limitations](../reference/limitations.md) for the
current state of comment-type handling.
