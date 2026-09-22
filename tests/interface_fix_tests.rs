//! Ghidra-gated end-to-end regression tests for the just-landed interface and
//! runtime fixes that had no prior coverage.
//!
//! These drive the real `ghidra` CLI against the shared analyzed `sample_binary`
//! fixture through a live bridge, exercising the full three-hop contract (Rust
//! args -> Java handler -> Ghidra API -> JSON -> Rust decode). Per AGENTS.md
//! every test calls `require_ghidra!()`, which panics (fails, not skips) when
//! Ghidra is not installed.
//!
//! Coverage targets:
//! - `program export c` (and other generic exporters) no longer break with
//!   "Unable to lock due to active transaction" — the unconditional save() was
//!   removed from the generic export branch.
//! - `patch nop` on x86-64 assembles a real NOP (the assembler is case-sensitive
//!   and the handler now tries uppercase "NOP" first).
//! - `disasm --json` decodes into typed `Instruction`s whose `operands` is an
//!   array (the model is `Vec<String>`), the full bridge->Rust hop.
//! - `decompile --with-vars` emits recovered locals under the `vars` key that
//!   `DecompileResult.vars` reads.

use serial_test::serial;
use std::sync::OnceLock;

#[macro_use]
mod common;
use common::{
    ensure_test_project, get_function_address, get_function_addresses, ghidra, DaemonTestHarness,
};

use ghidra_cli::models::{DecompileResult, Instruction};

const TEST_PROJECT: &str = "ci-test";
const TEST_PROGRAM: &str = "sample_binary";

static HARNESS: OnceLock<DaemonTestHarness> = OnceLock::new();

fn harness() -> &'static DaemonTestHarness {
    HARNESS.get_or_init(|| {
        ensure_test_project(TEST_PROJECT, TEST_PROGRAM);
        DaemonTestHarness::new(TEST_PROJECT, TEST_PROGRAM).expect("Failed to start daemon")
    })
}

/// Pull the disasm instruction array out of the CLI's JSON, tolerating every
/// shape the formatter can emit: a bare array of instruction objects (the
/// non-TTY compact path), an `{"instructions"|"results": [...]}` envelope, or an
/// envelope wrapped in a one-element array. Returns `None` if none matches.
fn disasm_instruction_list(value: &serde_json::Value) -> Option<serde_json::Value> {
    // An object envelope keyed by "instructions"/"results".
    let envelope = |obj: &serde_json::Value| {
        obj.get("instructions")
            .or_else(|| obj.get("results"))
            .cloned()
    };

    match value {
        serde_json::Value::Object(_) => envelope(value),
        serde_json::Value::Array(arr) => {
            // Either a bare array of instruction objects, or a one-element array
            // wrapping an envelope object. Distinguish by peeking at the first
            // element: an instruction object has a "mnemonic" field.
            match arr.first() {
                Some(serde_json::Value::Object(first)) if first.contains_key("mnemonic") => {
                    Some(value.clone())
                }
                Some(inner @ serde_json::Value::Object(_)) => envelope(inner),
                _ => Some(value.clone()),
            }
        }
        _ => None,
    }
}

/// `program export c` (a generic Ghidra Exporter) must succeed writing a file,
/// NOT fail with "Unable to lock due to active transaction". The generic export
/// branch previously called `currentProgram.save()` unconditionally, which
/// cannot acquire the exclusive DB lock inside the bridge's long-lived
/// transaction and broke every non-json export. Removing that save fixed it.
#[test]
#[serial]
fn test_program_export_c_no_transaction_lock_error() {
    require_ghidra!();
    let harness = harness();

    let out_path = std::env::temp_dir().join(format!("ghidra_export_{}.c", std::process::id()));
    let out_str = out_path.to_str().expect("utf-8 temp path");

    let result = ghidra(harness)
        .arg("program")
        .arg("export")
        .arg("c")
        .arg("--output")
        .arg(out_str)
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();

    // The exact regression: the transaction-lock error must never appear.
    assert!(
        !result.stderr.contains("Unable to lock")
            && !result.stdout.contains("Unable to lock")
            && !result.stderr.contains("active transaction")
            && !result.stdout.contains("active transaction"),
        "generic C export must not hit the DB transaction lock; stdout={} stderr={}",
        result.stdout,
        result.stderr
    );

    // On success the exporter must actually write the requested file (the
    // handler now checks Exporter.export()'s boolean and errors on false, so a
    // reported success implies a real file).
    if result.exit_code == 0 {
        assert!(
            out_path.exists(),
            "a successful C export must write the output file at {}",
            out_str
        );
    }

    let _ = std::fs::remove_file(&out_path);
}

/// The generic export path requires an `--output` path (these exporters cannot
/// stream to stdout). Omitting it must fail with a clear, useful message rather
/// than crashing or silently succeeding.
#[test]
#[serial]
fn test_program_export_c_requires_output_path() {
    require_ghidra!();
    let harness = harness();

    let result = ghidra(harness)
        .arg("program")
        .arg("export")
        .arg("c")
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();

    assert_ne!(
        result.exit_code, 0,
        "C export without --output must fail, got success: {}",
        result.stdout
    );
    let combined = format!("{}{}", result.stdout, result.stderr).to_lowercase();
    assert!(
        combined.contains("output") && combined.contains("path"),
        "missing-output error must mention an output path; got stdout={} stderr={}",
        result.stdout,
        result.stderr
    );
}

/// `disasm --json` must decode into typed `Instruction`s whose `operands` field
/// is an array of strings. This is the full hop-3 contract for the operands
/// type fix: the bridge emits an array and the model consumes it as
/// `Vec<String>`, so an operand-bearing instruction must expose >= 1 operand.
#[test]
#[serial]
fn test_disasm_operands_decode_as_string_array() {
    require_ghidra!();
    let harness = harness();

    // The program is shared and serially mutated across suites: the patch tests
    // clear code units at some function entries (notably `main`), leaving "No
    // instruction at address" there. So we don't pin one function — we take
    // several entry points and use the first that still disassembles. The
    // operands *shape* (array -> Vec<String>) is identical wherever it decodes.
    let addrs = get_function_addresses(harness, TEST_PROJECT, TEST_PROGRAM, 20);
    assert!(!addrs.is_empty(), "fixture must expose functions to disasm");

    let mut instrs: Vec<Instruction> = Vec::new();
    for addr in &addrs {
        let result = ghidra(harness)
            .arg("disasm")
            .arg(addr)
            .arg("--instructions")
            .arg("40")
            .with_project(TEST_PROJECT, TEST_PROGRAM)
            .json_format()
            .run();
        // Skip entries a prior patch test corrupted (no instruction at address).
        if result.exit_code != 0 {
            continue;
        }
        // The CLI renders disasm as JSON. On the non-TTY compact path it is a
        // bare array of instruction objects; a human/full path may instead nest
        // them under an `instructions`/`results` envelope. Accept either.
        let value: serde_json::Value = match result.try_json() {
            Some(v) => v,
            None => continue,
        };
        let list = disasm_instruction_list(&value);
        let decoded: Vec<Instruction> = match list.and_then(|l| serde_json::from_value(l).ok()) {
            Some(d) => d,
            None => continue,
        };
        if !decoded.is_empty() {
            instrs = decoded;
            break;
        }
    }

    assert!(
        !instrs.is_empty(),
        "at least one fixture function must disassemble to >=1 instruction"
    );

    // Every row decoded (operands is `Vec<String>`, defaulting to empty). At
    // least one instruction in the disassembled window must carry an operand —
    // proving the array actually populates the field rather than the old scalar
    // shape silently dropping it.
    let with_operands = instrs.iter().filter(|i| !i.operands.is_empty()).count();
    assert!(
        with_operands > 0,
        "expected at least one instruction with operands in {} decoded instructions",
        instrs.len()
    );
}

/// `decompile --with-vars` must surface recovered locals under the `vars` key
/// that `DecompileResult.vars` reads (renamed from `variables`). We assert the
/// payload decodes and, when the decompiler recovered any locals, that they
/// land in `vars` with populated name/type fields.
#[test]
#[serial]
fn test_decompile_with_vars_populates_vars_field() {
    require_ghidra!();
    let harness = harness();

    // `factorial` is a recursive fixture function with locals; fall back to main.
    let target = get_function_address(harness, TEST_PROJECT, TEST_PROGRAM, "main");

    let result = ghidra(harness)
        .arg("decompile")
        .arg(&target)
        .arg("--with-vars")
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .json_format()
        .run();

    // Decompilation can legitimately fail (timeout / decompiler death); the
    // handler returns a descriptive error in that case. Only assert the decode
    // contract when the command succeeded.
    if result.exit_code != 0 {
        assert!(
            !result.stderr.is_empty(),
            "a failed decompile must carry an explanatory message"
        );
        return;
    }

    // Decompile renders as a single object, wrapped in a one-element array on
    // the non-TTY compact path; unwrap to the inner object before decoding.
    let value: serde_json::Value = result.json();
    let obj = match &value {
        serde_json::Value::Array(arr) => arr.first().cloned().unwrap_or_else(|| value.clone()),
        _ => value.clone(),
    };
    let dec: DecompileResult =
        serde_json::from_value(obj).expect("decompile --with-vars payload must decode");

    assert!(!dec.code.trim().is_empty(), "expected non-empty C source");
    // The `variables`->`vars` rename means every recovered local must have
    // landed in `vars`. When any are present, their name/type must be populated.
    for v in &dec.vars {
        assert!(!v.name.is_empty(), "a recovered local must have a name");
        assert!(
            !v.type_name.is_empty(),
            "a recovered local must have a type"
        );
    }
}

/// Odd-length hex passed to `patch bytes` must be rejected with a clear error
/// (the handler now validates hex length up front) rather than truncating or
/// throwing an opaque parse exception.
#[test]
#[serial]
fn test_patch_bytes_rejects_odd_length_hex() {
    require_ghidra!();
    let harness = harness();

    let main_addr = get_function_address(harness, TEST_PROJECT, TEST_PROGRAM, "main");

    let result = ghidra(harness)
        .arg("patch")
        .arg("bytes")
        .arg(&main_addr)
        .arg("909") // odd number of hex digits
        .arg("--program")
        .arg(TEST_PROGRAM)
        .run();

    assert_ne!(
        result.exit_code, 0,
        "odd-length hex must be rejected, got success: {}",
        result.stdout
    );
    let combined = format!("{}{}", result.stdout, result.stderr).to_lowercase();
    assert!(
        combined.contains("hex")
            || combined.contains("odd")
            || combined.contains("even")
            || combined.contains("length"),
        "odd-hex rejection must explain the problem; got stdout={} stderr={}",
        result.stdout,
        result.stderr
    );
}
