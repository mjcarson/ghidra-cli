# Types & Comments

## Types

The `type` group (alias `types`) manages the program's data-type system:

```bash
ghidra type list [--filter EXPR] [--limit N]
ghidra type get <name>
ghidra type create <name>                  # create a new empty struct named <name>
ghidra type apply <address> <type_name>    # apply a type at an address
ghidra type delete <name>                  # alias: rm
ghidra type rename <old> <new>             # alias: mv
ghidra type create-enum <name> <values> [--size N]
ghidra type typedef <name> <base_type>
ghidra type add-field <type_name> <field_name> <field_type> [--offset O] [--size S]
ghidra type del-field <type_name> <field_name>
```

- `create` registers a new empty structure named by its argument, ready for
  `add-field` to populate. It does not parse a C body — the argument is the
  struct's name, not a `struct { ... }` definition. Use `add-field` to add
  members, `create-enum` for enums, and `typedef` for aliases.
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

`--comment-type` selects the comment category: `EOL`, `pre`, `post`, or `plate`
(case-insensitive). Any other value is rejected with an `Invalid comment type`
error.
