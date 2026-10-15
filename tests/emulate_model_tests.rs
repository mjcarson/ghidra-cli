//! Non-Ghidra regression tests for the bridge→Rust `emulate` wire contract.
//!
//! These pin the JSON shapes the Java bridge's `emulate` handler emits (and
//! the request shape it parses) by decoding representative payloads through
//! the exact public [`ghidra_cli::models`] types the async facade uses — so a
//! drift in either side fails here without needing a live Ghidra bridge.
//!
//! (Like `model_decode_tests.rs`, these are a deliberate exception to the
//! "Ghidra-gated" rule in AGENTS.md: pure serde decoding of public models.)

use ghidra_cli::models::{EmulateBuffer, EmulateRequest, EmulateResult, EmulateStop};
use serde_json::json;

/// Every unit stop reason decodes from its adjacently-tagged wire form.
#[test]
fn stop_unit_reasons_decode() {
    // the three budget/return stops carry no value payload
    for (wire, expected) in [
        ("return_reached", EmulateStop::ReturnReached),
        ("fuel_exhausted", EmulateStop::FuelExhausted),
        ("timeout", EmulateStop::Timeout),
    ] {
        let stop: EmulateStop = serde_json::from_value(json!({"reason": wire}))
            .unwrap_or_else(|e| panic!("stop reason '{}' must decode: {}", wire, e));
        assert_eq!(stop, expected);
    }
}

/// Every valued stop reason decodes its `value` payload.
#[test]
fn stop_valued_reasons_decode() {
    // the fail-closed userop stop names the refused operation
    let stop: EmulateStop =
        serde_json::from_value(json!({"reason": "unimplemented_op", "value": "syscall"})).unwrap();
    assert_eq!(stop, EmulateStop::UnimplementedOp("syscall".to_string()));
    // the unmapped-access stop carries the faulting program counter
    let stop: EmulateStop =
        serde_json::from_value(json!({"reason": "unmapped_access", "value": "00401000"})).unwrap();
    assert_eq!(stop, EmulateStop::UnmappedAccess("00401000".to_string()));
    // the generic error stop carries the message
    let stop: EmulateStop =
        serde_json::from_value(json!({"reason": "error", "value": "boom"})).unwrap();
    assert_eq!(stop, EmulateStop::Error("boom".to_string()));
}

/// A full bridge `emulate` payload decodes into a typed [`EmulateResult`].
#[test]
fn emulate_result_decodes_full_envelope() {
    // a representative successful run with every field populated
    let result: EmulateResult = serde_json::from_value(json!({
        "stop": {"reason": "fuel_exhausted"},
        "stop_detail": "address revisit cap (300) at 00401016",
        "steps": 20000,
        "strings": [
            {"address": "00402012", "text": "THORPAL_EMU_MARKER", "encoding": "ascii"},
            {"address": "00403000", "text": "wide", "encoding": "utf-16le"}
        ],
        "writes": [{"address": "00402012", "size": 19}],
        "write_bytes_total": 19,
        "buffers": [{"address": "00500000", "size": 32}],
        "registers": {"RAX": "0x12", "RSP": "0x7f000"},
        "truncated": "string extraction capped at 64"
    }))
    .expect("full emulate envelope must decode");
    assert_eq!(result.stop, EmulateStop::FuelExhausted);
    assert_eq!(result.steps, 20000);
    assert_eq!(result.strings.len(), 2);
    assert_eq!(result.strings[0].text, "THORPAL_EMU_MARKER");
    assert_eq!(result.strings[1].encoding, "utf-16le");
    assert_eq!(result.writes[0].size, 19);
    assert_eq!(result.write_bytes_total, 19);
    assert_eq!(result.buffers[0].address, "00500000");
    assert_eq!(result.registers["RAX"], "0x12");
    assert!(result.truncated.is_some());
}

/// A minimal payload (optional fields absent) still decodes via defaults.
#[test]
fn emulate_result_decodes_minimal_envelope() {
    // the bridge omits empty collections and absent notes
    let result: EmulateResult = serde_json::from_value(json!({
        "stop": {"reason": "unimplemented_op", "value": "cpuid_basic_info"},
        "steps": 2
    }))
    .expect("minimal emulate envelope must decode");
    assert_eq!(
        result.stop,
        EmulateStop::UnimplementedOp("cpuid_basic_info".to_string())
    );
    assert!(result.strings.is_empty());
    assert!(result.writes.is_empty());
    assert!(result.registers.is_empty());
    assert!(result.truncated.is_none());
}

/// The request serializes with exactly the field names the bridge parses.
#[test]
fn emulate_request_serializes_bridge_field_names() {
    // a request exercising every input the handler reads
    let req = EmulateRequest {
        entry: "decode_xor".to_string(),
        registers: [("RDX".to_string(), 7u64)].into_iter().collect(),
        args: vec![1, 2],
        buffers: vec![EmulateBuffer {
            address: None,
            bytes_hex: "deadbeef".to_string(),
        }],
        fuel: Some(1000),
        revisit_cap: Some(500),
        timeout_secs: Some(5),
        max_write_bytes: None,
        max_strings: Some(16),
    };
    let wire = serde_json::to_value(&req).unwrap();
    // the handler reads these exact keys; renaming any breaks the bridge
    assert_eq!(wire["entry"], "decode_xor");
    assert_eq!(wire["registers"]["RDX"], 7);
    assert_eq!(wire["args"], json!([1, 2]));
    assert_eq!(wire["buffers"][0]["bytes_hex"], "deadbeef");
    assert_eq!(wire["fuel"], 1000);
    assert_eq!(wire["revisit_cap"], 500);
    assert_eq!(wire["timeout_secs"], 5);
    assert_eq!(wire["max_strings"], 16);
}
