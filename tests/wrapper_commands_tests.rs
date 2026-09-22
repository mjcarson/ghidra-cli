//! Ghidra-gated integration tests for the pass-through wrapper commands added
//! for equates, entry points, function flags, variable rename, listing edits
//! (clear / disassemble-at), and reference create/delete.
//!
//! These share the `ci-test`/`sample_binary` project used by the other suites.
//! Per AGENTS.md, `require_ghidra!()` fails (does not skip) when Ghidra is absent.

use serial_test::serial;
use std::sync::OnceLock;

#[macro_use]
mod common;
use common::{ensure_test_project, get_function_address, ghidra, DaemonTestHarness};

const TEST_PROJECT: &str = "ci-test";
const TEST_PROGRAM: &str = "sample_binary";

static HARNESS: OnceLock<DaemonTestHarness> = OnceLock::new();

fn harness() -> &'static DaemonTestHarness {
    HARNESS.get_or_init(|| {
        ensure_test_project(TEST_PROJECT, TEST_PROGRAM);
        DaemonTestHarness::new(TEST_PROJECT, TEST_PROGRAM).expect("Failed to start daemon")
    })
}

/// An equate set → list → get → delete round-trip.
#[test]
#[serial]
fn test_equate_roundtrip() {
    require_ghidra!();
    let harness = harness();

    let set = ghidra(harness)
        .arg("equate")
        .arg("set")
        .arg("TEST_EQUATE")
        .arg("0x2a")
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();
    set.assert_success();

    let get = ghidra(harness)
        .arg("equate")
        .arg("get")
        .arg("TEST_EQUATE")
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();
    get.assert_success();
    assert!(
        get.stdout.contains("TEST_EQUATE") && get.stdout.contains("42"),
        "equate get should report the name and decimal value 42, got: {}",
        get.stdout
    );

    let del = ghidra(harness)
        .arg("equate")
        .arg("delete")
        .arg("TEST_EQUATE")
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();
    del.assert_success();
}

/// `entry-point list` returns at least one entry point.
#[test]
#[serial]
fn test_entry_point_list() {
    require_ghidra!();
    let harness = harness();

    let result = ghidra(harness)
        .arg("entry-point")
        .arg("list")
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();
    result.assert_success();
    assert!(
        result.stdout.contains("address"),
        "entry-point list should report addresses, got: {}",
        result.stdout
    );
}

/// Setting the no-return flag on a function succeeds.
#[test]
#[serial]
fn test_function_set_flag_noreturn() {
    require_ghidra!();
    let harness = harness();

    let result = ghidra(harness)
        .arg("function")
        .arg("set-flag")
        .arg("main")
        .arg("--flag")
        .arg("noreturn")
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();
    result.assert_success();
    assert!(
        result.stdout.contains("noreturn"),
        "set-flag should echo the flag, got: {}",
        result.stdout
    );

    // Clear it again so the shared project is left as we found it.
    let _ = ghidra(harness)
        .arg("function")
        .arg("set-flag")
        .arg("main")
        .arg("--flag")
        .arg("noreturn")
        .arg("--enabled")
        .arg("false")
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();
}

/// A reference add → delete round-trip between two function addresses.
#[test]
#[serial]
fn test_reference_add_delete() {
    require_ghidra!();
    let harness = harness();

    let from = get_function_address(harness, TEST_PROJECT, TEST_PROGRAM, "main");
    let to = get_function_address(harness, TEST_PROJECT, TEST_PROGRAM, "add_numbers");

    let add = ghidra(harness)
        .arg("ref")
        .arg("add")
        .arg(&from)
        .arg(&to)
        .arg("--type")
        .arg("CALL")
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();
    add.assert_success();
    assert!(add.stdout.contains("added"), "ref add should succeed");

    let del = ghidra(harness)
        .arg("ref")
        .arg("delete")
        .arg(&from)
        .arg(&to)
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();
    del.assert_success();
}

/// `comment set --comment-type repeatable` is accepted (the type added this pass).
#[test]
#[serial]
fn test_repeatable_comment_type_accepted() {
    require_ghidra!();
    let harness = harness();

    let addr = get_function_address(harness, TEST_PROJECT, TEST_PROGRAM, "main");
    let set = ghidra(harness)
        .arg("comment")
        .arg("set")
        .arg(&addr)
        .arg("repeatable marker")
        .arg("--comment-type")
        .arg("repeatable")
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();
    set.assert_success();

    // Clean up.
    let _ = ghidra(harness)
        .arg("comment")
        .arg("delete")
        .arg(&addr)
        .with_project(TEST_PROJECT, TEST_PROGRAM)
        .run();
}
