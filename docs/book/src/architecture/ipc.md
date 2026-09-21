# IPC & Wire Protocol

All CLI-to-bridge communication goes through the IPC layer in `src/ipc/`. The
wire format lives in exactly one place; there is a single client implementation
per transport.

## Files

| File | Purpose |
|------|---------|
| `protocol.rs` | `BridgeRequest` / `BridgeResponse` — the wire-format structs. |
| `client.rs` | `BridgeClient` — the synchronous client used by the CLI binary. |
| `async_client.rs` | `AsyncBridgeClient` — the async client used by the `Ghidra` library facade. |

## Wire format

Requests and responses are each a single newline-terminated JSON line over
`127.0.0.1:{port}`.

### Request — `BridgeRequest`

```json
{"command":"list_functions","args":{"limit":100,"filter":"main"}}
```

- `command` (string, required) — the command name.
- `args` (object, optional) — command-specific arguments; omitted from the JSON
  when `None`.

### Response — `BridgeResponse`

```json
{"status":"success","data":{"functions":[...]},"message":null}
```

- `status` (string) — `"success"`, `"error"`, or `"shutdown"`.
- `data` (optional) — result payload (absent on error).
- `message` (optional string) — error description (absent on success).

## Connection model

Both clients use **connection-per-request**: each command opens a fresh
`TcpStream`, writes one request line, reads one response line, and closes.

A `send_command()` call:

1. Connects to `127.0.0.1:{port}`.
2. Sets read/write timeouts.
3. Serializes the `BridgeRequest` and writes it as one line.
4. Reads one response line and deserializes a `BridgeResponse`.
5. Returns `Ok(data)` on success, `Err(message)` on error.

This is not persistent because the bridge's `accept()` loop handles one
connection at a time — sequential processing is required since Ghidra `Program`
objects are not thread-safe.

### Response handling

| Status | Client behavior |
|--------|-----------------|
| `success` | Return the `data` field (or empty `{}`). |
| `error` | Return `Err` with the `message` field. |
| `shutdown` | Return `Ok({"status":"shutdown"})`. |
| other | Return the `data` field (or empty `{}`). |

## Timeouts

Short interactive commands use a default read timeout; long operations
(import/analyze) can exceed any fixed cap and so run **unbounded** by default.

- `long_op_timeout()` (in both `client.rs` and `async_client.rs`) reads
  `GHIDRA_CLI_OP_TIMEOUT` (seconds). `0` or unset means block until the bridge
  responds or the connection drops.
- The sync and async helpers mirror each other exactly, so both transports
  behave identically.

## Typed command methods

`BridgeClient` (and `AsyncBridgeClient`) wrap bridge commands as typed methods —
`list_functions()`, `decompile()`, `xrefs_to()`, `symbol_rename()`,
`type_create()`, `patch_bytes()`, and so on — each delegating to
`send_command(name, args)`. For a command without a typed wrapper, call
`send_command()` (or the facade's `Ghidra::command()`) directly.

## Single-implementation rationale

`bridge.rs` once carried its own copies of the request/response structs and
`send_command`/`send_typed_command`. That duplication was removed:
`protocol.rs` is now the single source of truth for the wire types, and
`bridge.rs` uses `BridgeClient` for `stop_bridge()` and `bridge_status()`. The
only raw `TcpStream` use left outside the IPC module is the lightweight liveness
*probe* in `bridge.rs` (a bare connect, no request/response).
