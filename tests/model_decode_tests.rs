//! Non-Ghidra regression tests for the bridge→Rust decode contract (hop 3).
//!
//! Each interface fix the implementer made changes the *shape* of the JSON the
//! Java bridge emits and/or the Rust model that consumes it. These tests pin
//! those shapes by decoding representative bridge payloads through the exact
//! public [`ghidra_cli::models`] types the async facade and formatters use — so
//! a future drift (e.g. renaming a JSON key back, or flipping a field type)
//! fails here without needing a live Ghidra bridge.
//!
//! (These are the deliberate exception to the "Ghidra-gated" rule in AGENTS.md:
//! they exercise pure serde decoding of the public models, which has no Ghidra
//! dependency, so they must run everywhere.)

use ghidra_cli::models::{DecompileResult, Instruction, MemoryRead, PatchResult, Symbol};
use serde_json::json;

// ---------------------------------------------------------------------------
// Instruction.operands: bridge emits a JSON array; model is Vec<String>.
// ---------------------------------------------------------------------------

/// The bridge's `disasm` handler emits `operands` as a JSON array of strings.
/// `Instruction.operands` must decode it as `Vec<String>`; the old
/// `Option<String>` made typed `Functions::disasm` error on every instruction
/// that had operands.
#[test]
fn instruction_operands_decode_as_array() {
    let insn: Instruction = serde_json::from_value(json!({
        "address": "00401000",
        "mnemonic": "MOV",
        "operands": ["EAX", "dword ptr [EBX + 0x4]"],
        "bytes": "8b4304",
        "length": 3,
        "flow_type": "FALL_THROUGH"
    }))
    .expect("instruction with an operands array must decode");
    assert_eq!(
        insn.operands,
        vec!["EAX".to_string(), "dword ptr [EBX + 0x4]".to_string()]
    );
}

/// A `disasm` envelope (`{"instructions": [...]}`) full of multi-operand rows
/// round-trips into a `Vec<Instruction>` — the shape the library's
/// `Functions::disasm` extracts. This is the end-to-end hop-3 contract, not
/// just a single row.
#[test]
fn disasm_envelope_of_instructions_decodes() {
    let payload = json!({
        "instructions": [
            {"address": "00401000", "mnemonic": "PUSH", "operands": ["RBP"]},
            {"address": "00401001", "mnemonic": "MOV", "operands": ["RBP", "RSP"]},
            {"address": "00401004", "mnemonic": "RET", "operands": []}
        ]
    });
    let instrs: Vec<Instruction> =
        serde_json::from_value(payload["instructions"].clone()).expect("decode instruction list");
    assert_eq!(instrs.len(), 3);
    assert_eq!(
        instrs[1].operands,
        vec!["RBP".to_string(), "RSP".to_string()]
    );
    // A zero-operand instruction (RET) must decode to an empty vec, not error.
    assert!(instrs[2].operands.is_empty());
}

/// An instruction with no `operands` key at all still decodes (serde default),
/// yielding an empty operand list rather than a missing-field error.
#[test]
fn instruction_without_operands_defaults_empty() {
    let insn: Instruction = serde_json::from_value(json!({
        "address": "00401000",
        "mnemonic": "NOP"
    }))
    .expect("instruction without operands must decode via serde default");
    assert!(insn.operands.is_empty());
}

// ---------------------------------------------------------------------------
// PatchResult.bytes_written: bridge emits the count under `bytes`.
// ---------------------------------------------------------------------------

/// The `patch_bytes` / `patch_nop` handlers report the written count under the
/// `bytes` key; `PatchResult.bytes_written` must pick it up via `#[serde(alias
/// = "bytes")]`. Before the alias the count silently decoded to `None`.
#[test]
fn patch_result_reads_bytes_key_via_alias() {
    let patch: PatchResult = serde_json::from_value(json!({
        "status": "patched",
        "address": "00401000",
        "bytes": 4
    }))
    .expect("patch payload with a `bytes` key must decode");
    assert_eq!(patch.status, "patched");
    assert_eq!(patch.bytes_written, Some(4));
}

/// The canonical `bytes_written` key must still decode (the alias adds a second
/// accepted spelling; it must not displace the original field name).
#[test]
fn patch_result_still_reads_bytes_written_key() {
    let patch: PatchResult = serde_json::from_value(json!({
        "status": "patched",
        "bytes_written": 2,
        "original_bytes": "7400"
    }))
    .expect("patch payload with the canonical key must still decode");
    assert_eq!(patch.bytes_written, Some(2));
    assert_eq!(patch.original_bytes.as_deref(), Some("7400"));
}

// ---------------------------------------------------------------------------
// DecompileResult.vars: bridge key renamed `variables` -> `vars`.
// ---------------------------------------------------------------------------

/// With `--with-vars`, the bridge now emits the recovered locals under `vars`
/// (renamed from `variables`) to match `DecompileResult.vars`. A payload using
/// the `vars` key must populate the field; the old `variables` key would leave
/// it empty.
#[test]
fn decompile_result_reads_vars_key() {
    let dec: DecompileResult = serde_json::from_value(json!({
        "name": "main",
        "address": "00401000",
        "signature": "int main(void)",
        "code": "int main(void) { return 0; }",
        "vars": [
            {"name": "local_8", "type": "int", "size": 4, "storage": "Stack[-0x8]:4"}
        ]
    }))
    .expect("decompile payload with a `vars` array must decode");
    assert_eq!(dec.vars.len(), 1);
    assert_eq!(dec.vars[0].name, "local_8");
    assert_eq!(dec.vars[0].type_name, "int");
}

/// A decompile payload emitting the *old* `variables` key must NOT populate
/// `vars` — this is the regression guard proving the rename actually took
/// effect (the field is keyed on `vars`, so a stray `variables` is ignored and
/// `vars` defaults to empty).
#[test]
fn decompile_result_ignores_legacy_variables_key() {
    let dec: DecompileResult = serde_json::from_value(json!({
        "name": "main",
        "address": "00401000",
        "code": "int main(void) { return 0; }",
        "variables": [
            {"name": "local_8", "type": "int", "size": 4, "storage": "Stack[-0x8]:4"}
        ]
    }))
    .expect("decompile payload must still decode even with the legacy key");
    assert!(
        dec.vars.is_empty(),
        "the legacy `variables` key must not populate `vars`; only `vars` is read"
    );
}

// ---------------------------------------------------------------------------
// MemoryRead: pointer windows carry variable width; missing function is null.
// ---------------------------------------------------------------------------

/// A `read_memory` payload decodes into a `MemoryRead`, including the
/// pointer-window array. The window width is program-defined (the handler sizes
/// it to the default pointer size), so a 4-byte value must decode just as a
/// 8-byte one does, and a window that resolves to no function leaves
/// `function` as `None`.
#[test]
fn memory_read_decodes_pointer_windows() {
    let read: MemoryRead = serde_json::from_value(json!({
        "address": "00401000",
        "size": 8,
        "hex": "0010400000000000",
        "pointers": [
            {"offset": 0, "address": "00401000", "value": "00401000", "function": "main"},
            {"offset": 4, "address": "00401004", "value": "00000000"}
        ]
    }))
    .expect("read_memory payload must decode");
    assert_eq!(read.size, 8);
    assert_eq!(read.pointers.len(), 2);
    assert_eq!(read.pointers[0].function.as_deref(), Some("main"));
    // A window with no resolving function omits the key -> None (not a crash).
    assert!(read.pointers[1].function.is_none());
}

/// `read_memory` with no `pointers` key (the bridge omits it for
/// non-pointer-aligned reads) still decodes, defaulting to an empty window
/// list.
#[test]
fn memory_read_without_pointers_defaults_empty() {
    let read: MemoryRead = serde_json::from_value(json!({
        "address": "00401000",
        "size": 3,
        "hex": "909090"
    }))
    .expect("read_memory without pointers must decode");
    assert!(read.pointers.is_empty());
}

// ---------------------------------------------------------------------------
// find_calls: a missing caller is JSON null, not the string "unknown".
// ---------------------------------------------------------------------------

/// `find_calls` now emits `JsonNull` for a call site with no containing
/// function (matching the xrefs handlers), so the optional caller decodes to
/// `None`. A `Symbol`-style optional field must accept an explicit `null`
/// without erroring.
#[test]
fn optional_caller_field_accepts_json_null() {
    // The `xrefs`/`find_calls` rows carry an optional containing-function field;
    // model it via Symbol's optional `namespace`/`source` which use the same
    // `#[serde(default)]` + Option pattern. An explicit null must decode to None.
    let sym: Symbol = serde_json::from_value(json!({
        "name": "sub_401000",
        "address": "00401000",
        "type": "Function",
        "namespace": null,
        "source": null
    }))
    .expect("explicit JSON null on optional fields must decode to None");
    assert!(sym.namespace.is_none());
    assert!(sym.source.is_none());
}
