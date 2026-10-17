//! Live auto-recovery test for the async [`ghidra_cli::Ghidra`] library API.
//!
//! This boots a REAL bridge for a throwaway `/tmp` project (importing
//! `/bin/true`), `kill -9`s the bridge JVM — reading the pid ONLY from this
//! scratch project's own PID file — and asserts the facade's self-healing send
//! path:
//!
//! - a retry-safe read command transparently restarts the bridge, restores the
//!   current program, succeeds, and bumps `recovery_count()`;
//! - a non-retry-safe long operation (`analyze`) after another kill restarts
//!   the bridge but fails with the downcastable
//!   [`BridgeIpcError::BridgeRestarted`] marker instead of being blind-retried.
//!
//! The test is `#[ignore]`d because it costs several minutes of JVM launches
//! and must never run implicitly alongside other suites (bridge launches are
//! heavyweight and this box may host unrelated live bridges). Run it
//! explicitly:
//!
//! ```sh
//! cargo test --test auto_recovery_live -- --ignored --nocapture
//! ```
//!
//! Everything this test touches lives under its own fresh `/tmp` scratch
//! directory (plus that project's hash-keyed discovery files); it never reads
//! another project's PID file and never kills any other process.

use std::path::{Path, PathBuf};
use std::time::Duration;

use ghidra_cli::config::Config;
use ghidra_cli::ghidra::bridge;
use ghidra_cli::ipc::error::BridgeIpcError;
use ghidra_cli::models::ListOptions;
use ghidra_cli::Ghidra;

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
    /// Kill the scratch bridge (by its own PID file) and clean its files.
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

/// Force-kill the scratch project's bridge JVM and wait for it to die.
///
/// # Arguments
///
/// * `project_path` - The scratch project whose PID file names the victim
fn kill_scratch_bridge(project_path: &Path) -> u32 {
    // the pid comes from THIS project's pid file and nowhere else
    let pid = bridge::read_pid_file(project_path)
        .expect("read pid file")
        .expect("bridge pid file should exist");
    // SIGKILL the bridge JVM to simulate a crash
    let out = std::process::Command::new("kill")
        .args(["-9", &pid.to_string()])
        .output()
        .expect("spawn kill");
    assert!(out.status.success(), "kill -9 {} failed: {:?}", pid, out);
    // wait for the process to actually disappear
    for _ in 0..100 {
        if !bridge::is_pid_alive(pid) {
            return pid;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("bridge pid {} still alive after kill -9", pid);
}

/// End-to-end crash recovery: transparent retry for safe commands, restart +
/// re-issue marker for unsafe ones.
#[tokio::test]
#[ignore = "live Ghidra bridge test: several minutes of JVM launches; run explicitly"]
async fn kill9_recovery_restores_reads_and_flags_unsafe_ops() {
    // resolve the install and build a fresh, non-hidden /tmp scratch dir
    // (Ghidra 12.1+ rejects project paths containing dot components, so the
    // tempdir prefix must not be hidden)
    let install = resolve_install_dir();
    let scratch = tempfile::Builder::new()
        .prefix("gcli-recovery-live-")
        .tempdir_in("/tmp")
        .expect("create scratch dir");
    let project_path = scratch.path().join("recovery_proj");
    let _guard = ScratchBridgeGuard {
        project_path: project_path.clone(),
    };

    // create the project by importing /bin/true (no analysis: keep it fast)
    let (ghidra, imported) = Ghidra::builder()
        .projects_dir(scratch.path())
        .project("recovery_proj")
        .ghidra_install(&install)
        .import("/bin/true", false)
        .await
        .expect("import /bin/true into a fresh scratch project");
    assert_eq!(
        imported.program, "true",
        "one-shot import names the program"
    );
    assert_eq!(ghidra.recovery_count(), 0, "no recoveries yet");

    // a baseline read must work on the healthy bridge
    ghidra
        .function
        .list(ListOptions::default())
        .await
        .expect("baseline function list");

    // CRASH 1: kill -9 the bridge JVM (pid from OUR scratch pid file only)
    let killed = kill_scratch_bridge(&project_path);
    eprintln!("killed bridge pid {} (crash 1)", killed);

    // the next retry-safe command must transparently recover and succeed
    let funcs = ghidra
        .function
        .list(ListOptions::default())
        .await
        .expect("function list should transparently recover after kill -9");
    eprintln!("post-recovery list returned {} functions", funcs.len());
    assert_eq!(
        ghidra.recovery_count(),
        1,
        "exactly one transparent recovery"
    );

    // the restarted bridge must have the same program current again
    let info = ghidra
        .program
        .info()
        .await
        .expect("program info after recovery");
    assert_eq!(info.name, "true", "current program restored after restart");

    // CRASH 2: kill the restarted JVM (fresh pid from the same scratch file)
    let killed2 = kill_scratch_bridge(&project_path);
    assert_ne!(killed, killed2, "restart must have produced a new JVM");
    eprintln!("killed bridge pid {} (crash 2)", killed2);

    // a non-retry-safe long op must NOT be blind-retried: the bridge is
    // restarted, but the call fails with the typed re-issue marker
    let err = ghidra
        .analyze()
        .await
        .expect_err("analyze must not be blind-retried after a crash");
    let typed = err
        .downcast_ref::<BridgeIpcError>()
        .expect("error should downcast to BridgeIpcError");
    assert!(
        matches!(typed, BridgeIpcError::BridgeRestarted { command } if command == "analyze"),
        "expected BridgeRestarted marker, got: {typed:?}"
    );
    assert_eq!(
        ghidra.recovery_count(),
        2,
        "the second crash also counts one recovery"
    );

    // the restart behind that error must have left a live, usable bridge:
    // pings answer and the re-issued class of work can proceed
    assert!(
        ghidra.ping().await.expect("ping"),
        "bridge alive after restart"
    );
    let info = ghidra
        .program
        .info()
        .await
        .expect("program info after second recovery");
    assert_eq!(info.name, "true", "current program restored again");

    // tear the scratch bridge down cleanly (guard also covers failure paths)
    ghidra.shutdown().await.expect("shutdown scratch bridge");
}
