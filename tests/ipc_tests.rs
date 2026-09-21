//! IPC transport tests that do NOT require a Ghidra installation.
//!
//! These exercise the Rust-side [`BridgeClient`]/[`AsyncBridgeClient`] send
//! paths against a throwaway localhost TCP server, so they run in CI without a
//! live bridge. They lock in the regression fix where a peer that closes the
//! connection without responding must surface a clear "bridge closed the
//! connection" error instead of feeding an empty string to `serde_json` (which
//! produced a confusing "EOF while parsing" message).

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::thread;

use ghidra_cli::ipc::async_client::AsyncBridgeClient;
use ghidra_cli::ipc::client::BridgeClient;

/// Start a one-shot TCP server on localhost that accepts a single connection,
/// reads the request line, then closes the socket WITHOUT writing a response —
/// simulating a bridge that crashed mid-request. Returns the bound port.
fn spawn_silent_closing_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();

    thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            // Drain the request line so the client's write/flush succeeds, then
            // drop the stream to close the connection without responding.
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            drop(stream);
        }
    });

    port
}

#[test]
fn sync_send_command_reports_closed_connection() {
    let port = spawn_silent_closing_server();
    let client = BridgeClient::new(port);

    let err = client
        .send_command("ping", None)
        .expect_err("expected an error when the peer closes without responding");

    let msg = err.to_string();
    assert!(
        msg.contains("closed the connection without responding"),
        "expected a clear closed-connection error, got: {}",
        msg
    );
    // Must NOT be the confusing serde EOF error the fix replaced.
    assert!(
        !msg.contains("EOF while parsing"),
        "should not surface a raw serde_json EOF error, got: {}",
        msg
    );
}

#[tokio::test]
async fn async_send_command_reports_closed_connection() {
    let port = spawn_silent_closing_server();
    let client = AsyncBridgeClient::new(port);

    let err = client
        .send_command("ping", None)
        .await
        .expect_err("expected an error when the peer closes without responding");

    let msg = err.to_string();
    assert!(
        msg.contains("closed the connection without responding"),
        "expected a clear closed-connection error, got: {}",
        msg
    );
    assert!(
        !msg.contains("EOF while parsing"),
        "should not surface a raw serde_json EOF error, got: {}",
        msg
    );
}

/// A well-formed success response must still parse correctly — the empty-line
/// guard must not reject legitimate single-line JSON responses.
#[test]
fn sync_send_command_parses_success_response() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();

    thread::spawn(move || {
        use std::io::Write;
        if let Ok((mut stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream for reading"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            // Respond with a valid single-line success payload.
            let _ = writeln!(stream, r#"{{"status":"success","data":{{"pong":true}}}}"#);
            let _ = stream.flush();
        }
    });

    let client = BridgeClient::new(port);
    let data = client
        .send_command("ping", None)
        .expect("valid response should parse");
    assert_eq!(data.get("pong").and_then(|v| v.as_bool()), Some(true));
}
