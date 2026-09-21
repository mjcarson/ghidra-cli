//! Bridge status tests that do NOT require a Ghidra installation.
//!
//! These lock in the regression fix where `bridge_status()` must stay
//! read-only: when the recorded PID is alive but the bridge does not answer a
//! ping (e.g. it is busy in a long, single-threaded `analyze`), status must
//! report [`BridgeStatus::Unresponsive`] and MUST NOT delete the discovery
//! files — deleting the port/PID of a live JVM would make it undiscoverable and
//! cause a second bridge to collide on Ghidra's exclusive project lock.
//!
//! No Ghidra is needed: we fabricate the discovery files pointing at a fake
//! localhost TCP server that accepts connections but never answers the ping,
//! using the current process's own PID (guaranteed alive).

use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;

use ghidra_cli::ghidra::bridge::{
    self, bridge_status, cleanup_stale_files, pid_file_path, port_file_path, BridgeStatus,
};

/// A unique fake project path for this test process (keeps the per-project
/// discovery-file hash distinct from any real project).
fn fake_project_path() -> PathBuf {
    std::env::temp_dir().join(format!("ghidra-cli-status-test-{}", uuid::Uuid::new_v4()))
}

/// Start a TCP server that accepts connections but never sends a response, so
/// `BridgeClient::ping()` times out and reports "not responding". Returns port.
fn spawn_unresponsive_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    thread::spawn(move || {
        // Hold accepted connections open without ever writing back. Loop so a
        // ping retry (new connection) is also left hanging.
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    // Leak the stream so it stays open for the socket's lifetime.
                    std::mem::forget(stream);
                }
                Err(_) => break,
            }
        }
    });
    port
}

#[test]
fn bridge_status_reports_unresponsive_and_preserves_files() {
    let project = fake_project_path();
    let port = spawn_unresponsive_server();

    // Write discovery files: a real port with a live PID (our own process).
    let port_file = port_file_path(&project).expect("port file path");
    let pid_file = pid_file_path(&project).expect("pid file path");
    std::fs::write(&port_file, port.to_string()).expect("write port file");
    std::fs::write(&pid_file, std::process::id().to_string()).expect("write pid file");

    // Sanity: our own PID must be considered alive.
    assert!(
        bridge::is_pid_alive(std::process::id()),
        "current process PID should be reported alive"
    );

    let status = bridge_status(&project).expect("bridge_status should succeed");

    match status {
        BridgeStatus::Unresponsive { port: p, pid } => {
            assert_eq!(p, port, "reported port should match the discovery file");
            assert_eq!(
                pid,
                std::process::id(),
                "reported PID should match the discovery file"
            );
        }
        other => panic!("expected Unresponsive, got {:?}", other),
    }

    // CRITICAL: the discovery files must still exist — status must be read-only
    // for a live-but-busy bridge.
    assert!(
        port_file.exists(),
        "port file must NOT be deleted for a live-but-unresponsive bridge"
    );
    assert!(
        pid_file.exists(),
        "pid file must NOT be deleted for a live-but-unresponsive bridge"
    );

    // Cleanup.
    let _ = cleanup_stale_files(&project);
}

#[test]
fn bridge_status_stopped_when_no_files() {
    let project = fake_project_path();
    // No discovery files exist for this fresh path.
    let status = bridge_status(&project).expect("bridge_status should succeed");
    assert!(
        matches!(status, BridgeStatus::Stopped),
        "expected Stopped when no discovery files exist, got {:?}",
        status
    );
}

#[test]
fn bridge_status_cleans_files_when_pid_dead() {
    let project = fake_project_path();

    // Use a PID that is essentially guaranteed not to be a live process.
    // (u32::MAX is not a valid live PID on Linux/macOS/Windows.)
    let dead_pid = u32::MAX;
    let port_file = port_file_path(&project).expect("port file path");
    let pid_file = pid_file_path(&project).expect("pid file path");
    std::fs::write(&port_file, "65000").expect("write port file");
    std::fs::write(&pid_file, dead_pid.to_string()).expect("write pid file");

    // Guard: if this PID happens to be alive on some exotic platform, skip the
    // destructive assertion rather than produce a false failure.
    if bridge::is_pid_alive(dead_pid) {
        let _ = cleanup_stale_files(&project);
        return;
    }

    let status = bridge_status(&project).expect("bridge_status should succeed");
    assert!(
        matches!(status, BridgeStatus::Stopped),
        "expected Stopped when the recorded PID is dead, got {:?}",
        status
    );

    // The stale files should have been cleaned up on the dead-PID path.
    assert!(
        !port_file.exists(),
        "stale port file should be removed when the recorded PID is dead"
    );
    assert!(
        !pid_file.exists(),
        "stale pid file should be removed when the recorded PID is dead"
    );
}
