//! Ghidra-gated end-to-end tests for the bridge `emulate` command.
//!
//! Uses its own tiny fixture (`tests/fixtures/decode_loop`, source checked in
//! beside it) in its own project, so the shared `ci-test` project and its
//! caching are untouched. The three tests pin the three interesting stop
//! paths: a clean decode run, the fail-closed userop refusal, and the fuel
//! budget.

use serde_json::json;
use serial_test::serial;
use std::path::PathBuf;
use std::sync::{Once, OnceLock};
use std::time::Duration;

#[macro_use]
mod common;
use common::{run_cli_with_timeout, DaemonTestHarness};

const TEST_PROJECT: &str = "emu-test";
const TEST_PROGRAM: &str = "decode_loop";

/// Get the path to the decode_loop fixture.
fn fixture_decode_loop() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("decode_loop")
}

/// Ensure the emulate test project exists with the analyzed decode_loop
/// fixture (mirrors `common::ensure_test_project`, which is hard-wired to the
/// shared sample_binary fixture/project).
fn ensure_emulate_project() {
    static SETUP: Once = Once::new();
    SETUP.call_once(|| {
        let binary = fixture_decode_loop();
        if !binary.exists() {
            panic!(
                "Test fixture not found: {:?}\nRun: gcc -nostdlib -static -Wl,--build-id=none \
                 -o tests/fixtures/decode_loop tests/fixtures/decode_loop.s",
                binary
            );
        }

        // reuse a cached project only when it actually holds program data
        // (same validity rule as common::ensure_test_project)
        let projects_dir = ghidra_cli::config::Config::default_project_dir()
            .expect("Could not determine default project dir");
        let gpr_file = projects_dir.join(format!("{}.gpr", TEST_PROJECT));
        let rep_dir = projects_dir.join(format!("{}.rep", TEST_PROJECT));
        let idata_dir = rep_dir.join("idata");
        let idata_has_data = idata_dir.is_dir()
            && std::fs::read_dir(&idata_dir)
                .map(|entries| entries.filter_map(|e| e.ok()).any(|e| e.path().is_dir()))
                .unwrap_or(false);
        if gpr_file.exists() && idata_has_data {
            eprintln!("=== Using cached emulate test project: {:?} ===", gpr_file);
            return;
        }
        if gpr_file.exists() {
            let _ = std::fs::remove_file(&gpr_file);
            let _ = std::fs::remove_dir_all(&rep_dir);
        }

        // import + analyze the fixture, then stop the bridge so the program is
        // durably flushed to the project (same sequence as the shared setup)
        let ghidra_bin = assert_cmd::cargo::cargo_bin!("ghidra");
        let import = run_cli_with_timeout(
            ghidra_bin,
            &[
                "import",
                binary.to_str().unwrap(),
                "--project",
                TEST_PROJECT,
                "--program",
                TEST_PROGRAM,
            ],
            Duration::from_secs(300),
        );
        assert!(
            matches!(import, Ok(status) if status.success()),
            "decode_loop import failed"
        );
        let analyze = run_cli_with_timeout(
            ghidra_bin,
            &[
                "analyze",
                "--project",
                TEST_PROJECT,
                "--program",
                TEST_PROGRAM,
            ],
            Duration::from_secs(600),
        );
        assert!(
            matches!(analyze, Ok(status) if status.success()),
            "decode_loop analyze failed"
        );
        let _ = run_cli_with_timeout(
            ghidra_bin,
            &["stop", "--project", TEST_PROJECT],
            Duration::from_secs(120),
        );
    });
}

static HARNESS: OnceLock<DaemonTestHarness> = OnceLock::new();

/// Start (once) and return the shared bridge harness for this suite.
fn harness() -> &'static DaemonTestHarness {
    HARNESS.get_or_init(|| {
        ensure_emulate_project();
        DaemonTestHarness::new(TEST_PROJECT, TEST_PROGRAM).expect("Failed to start daemon")
    })
}

/// A clean decode run returns `return_reached` and recovers the marker string
/// the loop wrote into `.bss`.
#[test]
#[serial]
fn emulate_decode_loop_recovers_marker() {
    require_ghidra!();
    let client = harness().client().expect("client");

    let result = client
        .send_command("emulate", Some(json!({"entry": "decode_xor"})))
        .expect("emulate decode_xor");

    assert_eq!(
        result["stop"]["reason"], "return_reached",
        "decode_xor should return cleanly, got: {}",
        result
    );
    // the XOR loop's output must be recovered from the tracked writes
    let strings = result["strings"].as_array().expect("strings array");
    assert!(
        strings
            .iter()
            .any(|s| s["text"] == "THORPAL_EMU_MARKER" && s["encoding"] == "ascii"),
        "marker string not recovered: {}",
        result
    );
    // the run wrote the 18 marker bytes plus the NUL terminator
    assert!(
        result["write_bytes_total"].as_u64().unwrap() >= 19,
        "write accounting missing: {}",
        result
    );
}

/// CPUID's SLEIGH semantics are pcodeops; with the empty userop library the
/// run must stop fail-closed with `unimplemented_op`.
#[test]
#[serial]
fn emulate_cpuid_stops_unimplemented() {
    require_ghidra!();
    let client = harness().client().expect("client");

    let result = client
        .send_command("emulate", Some(json!({"entry": "uses_cpuid"})))
        .expect("emulate uses_cpuid");

    assert_eq!(
        result["stop"]["reason"], "unimplemented_op",
        "cpuid must fault the run, got: {}",
        result
    );
    // the refused userop is named so callers can tell what stopped the run
    assert!(
        result["stop"]["value"]
            .as_str()
            .map(|name| name.to_lowercase().contains("cpuid"))
            .unwrap_or(false),
        "stop value should name the cpuid userop: {}",
        result
    );
}

/// A self-jump burns exactly its fuel budget and stops `fuel_exhausted`.
#[test]
#[serial]
fn emulate_spin_exhausts_fuel() {
    require_ghidra!();
    let client = harness().client().expect("client");

    let result = client
        .send_command(
            "emulate",
            Some(json!({"entry": "spin_forever", "fuel": 50})),
        )
        .expect("emulate spin_forever");

    assert_eq!(
        result["stop"]["reason"], "fuel_exhausted",
        "the spin must stop on a budget, got: {}",
        result
    );
}
