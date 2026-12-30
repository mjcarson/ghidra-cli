//! Live raw-import tests for the async [`ghidra_cli::Ghidra`] library API.
//!
//! These boot a REAL bridge for a throwaway `/tmp` project and import tiny
//! headerless x86 blobs with `BinaryLoader` at a chosen language and base, both
//! through the one-shot `analyzeHeadless` path (a brand-new project) and over
//! TCP into the running bridge. They then create a function at the blob's base,
//! where no instruction exists yet, and decompile it.
//!
//! The test is `#[ignore]`d because it costs a few minutes of JVM launches.
//! Run it explicitly:
//!
//! ```sh
//! cargo test --test raw_import_live -- --ignored --nocapture
//! ```
//!
//! Everything it touches lives under its own fresh `/tmp` scratch directory
//! (plus that project's hash-keyed discovery files); it never reads another
//! project's PID file and never kills any other process.

use std::path::PathBuf;

use ghidra_cli::config::Config;
use ghidra_cli::ghidra::bridge;
use ghidra_cli::models::ImportOptions;
use ghidra_cli::Ghidra;

/// An invented x86 function: `push ebp; mov ebp, esp; mov eax, 42; pop ebp; ret`
const BLOB_RET_42: &[u8] = &[0x55, 0x89, 0xe5, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0x5d, 0xc3];

/// An invented x86 function: `mov eax, 7; ret`
const BLOB_RET_7: &[u8] = &[0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3];

/// Resolve the Ghidra install directory for the live test.
///
/// Prefers `GHIDRA_INSTALL_DIR`, then the user's ghidra-cli config; panics
/// (never skips) when neither resolves, matching the repo's test policy.
fn resolve_install_dir() -> PathBuf {
    // the env var wins so CI/boxes can point at a specific install
    if let Ok(dir) = std::env::var("GHIDRA_INSTALL_DIR") {
        return PathBuf::from(dir);
    }
    // otherwise fall back to the configured install
    Config::load()
        .ok()
        .and_then(|c| c.get_ghidra_install_dir().ok())
        .expect("Ghidra install not found: set GHIDRA_INSTALL_DIR or run 'ghidra setup'")
}

/// RAII guard that force-kills the scratch project's bridge on drop.
///
/// Reads the pid ONLY from this scratch project's own PID file, so a failing
/// test can never touch any other bridge on the machine.
struct ScratchBridgeGuard {
    /// The scratch project path whose bridge this guard owns
    project_path: PathBuf,
}

impl Drop for ScratchBridgeGuard {
    /// Stop the scratch bridge (by its own PID file) and clean its files.
    fn drop(&mut self) {
        // read the pid recorded for OUR scratch project only
        if let Ok(Some(pid)) = bridge::read_pid_file(&self.project_path) {
            // force-kill it so a failed test never leaks a JVM
            let _ = std::process::Command::new("kill")
                .args(["-9", &pid.to_string()])
                .output();
        }
        // drop the scratch project's discovery/lock files
        let _ = bridge::cleanup_stale_files(&self.project_path);
    }
}

/// Create a function at a raw blob's base and check its decompiled return value
///
/// # Arguments
///
/// * `ghidra` - The handle whose current program is the raw blob
/// * `base` - The blob's base address as `0x`-hex
/// * `bytes` - The blob's bytes, expected at the base
/// * `ret` - The constant the decompiled function must return
async fn assert_raw_function(ghidra: &Ghidra, base: &str, bytes: &[u8], ret: &str) {
    // the blob's first byte sits at the base
    let read = ghidra
        .memory
        .read(base, bytes.len())
        .await
        .expect("read the blob at its base");
    let expected: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(read.hex, expected, "the blob is mapped at {base}");
    // no analysis ran, so creating the function must disassemble first
    let created = ghidra
        .function
        .create(base, Some("raw_entry"))
        .await
        .expect("create a function over undefined bytes");
    assert_eq!(created.status.as_deref(), Some("created"));
    // the created function decompiles to the blob's constant return
    let decomp = ghidra
        .function
        .decompile("raw_entry", false, false)
        .await
        .expect("decompile the created function");
    assert!(
        decomp.code.contains(ret),
        "decompiled code should return {ret}: {}",
        decomp.code
    );
}

/// Raw blobs import with BinaryLoader at a language and base, one-shot and over
/// TCP, and a function created at the base decompiles.
#[tokio::test]
#[ignore = "live Ghidra bridge test: a few minutes of JVM launches; run explicitly"]
async fn raw_blobs_import_at_base_and_get_functions() {
    // resolve the install and build a fresh, non-hidden /tmp scratch dir
    // (Ghidra 12.1+ rejects project paths containing dot components)
    let install = resolve_install_dir();
    let scratch = tempfile::Builder::new()
        .prefix("gcli-raw-import-live-")
        .tempdir_in("/tmp")
        .expect("create scratch dir");
    let project_path = scratch.path().join("raw_proj");
    let _guard = ScratchBridgeGuard {
        project_path: project_path.clone(),
    };
    // write the invented blobs next to the project
    let first = scratch.path().join("stage_one.bin");
    std::fs::write(&first, BLOB_RET_42).expect("write the first blob");
    let second = scratch.path().join("stage_two.bin");
    std::fs::write(&second, BLOB_RET_7).expect("write the second blob");
    // a brand-new project imports through the one-shot headless path
    let (ghidra, imported) = Ghidra::builder()
        .projects_dir(scratch.path())
        .project("raw_proj")
        .ghidra_install(&install)
        .import_options(ImportOptions::raw("x86:LE:32:default", 0x1000_0000))
        .import(&first, false)
        .await
        .expect("raw one-shot import of a headerless blob");
    assert_eq!(imported.program, "stage_one.bin");
    // the bridge reports the language as processor/endian/size/variant
    let info = ghidra.program.info().await.expect("program info");
    assert!(
        info.language
            .as_deref()
            .is_some_and(|lang| lang.starts_with("x86/little/32")),
        "the raw import uses the requested language: {:?}",
        info.language
    );
    assert_raw_function(&ghidra, "0x10000000", BLOB_RET_42, "0x2a").await;
    // a second blob imports over TCP into the running bridge, under a new name
    let second_import = ghidra
        .import_with(
            &second,
            Some("stage_two_raw"),
            false,
            &ImportOptions::raw("x86:LE:32:default", 0x2000_0000),
        )
        .await
        .expect("raw TCP import of a headerless blob");
    assert_eq!(second_import.program, "stage_two_raw");
    assert_raw_function(&ghidra, "0x20000000", BLOB_RET_7, "7").await;
    // the best-guess import of the same headerless bytes still finds no loader
    let guessed = ghidra.import(&second, Some("stage_two_guess"), false).await;
    let error = format!(
        "{:#}",
        guessed.expect_err("a headerless blob has no best guess")
    );
    eprintln!("best-guess import error: {error}");
    assert!(
        error.to_lowercase().contains("load spec"),
        "the best-guess failure names the missing load spec: {error}"
    );
}
