//! Exercises datatype deletion in a project isolated from other mutation suites.

use predicates::prelude::*;

#[macro_use]
mod common;
use common::{ensure_test_project, DaemonTestHarness};

/// The dedicated project for deletion tests, separate from the shared type-application suite.
const TEST_PROJECT: &str = "ci-type-delete";
/// The repository-owned benign fixture analyzed statically by this test.
const TEST_PROGRAM: &str = "sample_binary";

/// Builds a type command against the deletion test's isolated project.
///
/// # Arguments
///
/// * `action` - The type operation to run
/// * `name` - The datatype name or pointer expression to target
fn type_command(action: &str, name: &str) -> assert_cmd::Command {
    // attach an explicit project and program to every mutating or observing request
    let mut command = assert_cmd::cargo::cargo_bin_cmd!("ghidra");
    command.args([
        "type",
        action,
        name,
        "--project",
        TEST_PROJECT,
        "--program",
        TEST_PROGRAM,
    ]);
    command
}

/// Verifies deletion reports real removal and preserves types after a refused removal.
#[test]
fn delete_result_and_missing_type() {
    // hold a dedicated bridge only for this test so other mutation suites cannot invalidate it
    require_ghidra!();
    ensure_test_project(TEST_PROJECT, TEST_PROGRAM);
    let _harness = DaemonTestHarness::new(TEST_PROJECT, TEST_PROGRAM)
        .expect("start the isolated deletion bridge");
    let name = format!("DeleteRegression{}", uuid::Uuid::new_v4().simple());
    // create a manager-owned datatype whose lifetime is controlled by this test
    type_command("create", &name).assert().success();
    // an unresolved pointer datatype is not manager-owned and must not report deletion
    type_command("delete", &format!("{name} *"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("Failed to remove type"));
    // a refused pointer removal must leave its underlying manager-owned type intact
    type_command("get", &name).assert().success();
    // successful removal reports the deleted type and removes it from subsequent lookup
    type_command("delete", &name)
        .assert()
        .success()
        .stdout(predicate::str::contains("deleted"));
    type_command("get", &name).assert().failure();
    // a repeated delete is a missing-type error rather than a second claimed success
    type_command("delete", &name)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Type not found"));
}
