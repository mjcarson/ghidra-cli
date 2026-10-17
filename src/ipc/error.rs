//! Typed errors for the bridge IPC transport.
//!
//! [`BridgeIpcError`] classifies every way one connect-per-request round-trip
//! to the Java bridge can fail, so callers (notably the `Ghidra` facade's
//! auto-recovery path) can distinguish "the bridge is gone" from "the bridge is
//! alive but busy" and from "the bridge answered with an application error".
//!
//! Public APIs keep returning `anyhow::Result`; these errors are wrapped so
//! `err.downcast_ref::<BridgeIpcError>()` recovers the typed value. The
//! `Display` text intentionally preserves the historical untyped messages so
//! downstream consumers that match on the strings keep working.
//!
//! This module is compiled by the CLI binary too (it recompiles `ipc/mod.rs`),
//! but only the async library path constructs these values, so the module is
//! `allow(dead_code)` to keep the binary build warning-free (mirroring
//! `async_client.rs`).
#![allow(dead_code)]

use std::fmt;

/// A typed fault from one bridge IPC round-trip.
#[derive(Debug)]
pub enum BridgeIpcError {
    /// The OS refused/failed the TCP connect — nothing is listening on the
    /// bridge's recorded port (the bridge is dead or was restarted elsewhere).
    ConnectRefused {
        /// The port the connect targeted
        port: u16,
        /// The underlying OS connect error
        source: std::io::Error,
    },
    /// The TCP connect did not complete within the connect window.
    ConnectTimeout {
        /// The port the connect targeted
        port: u16,
    },
    /// The bridge closed the connection without sending a response — it
    /// crashed (or was killed) mid-request.
    PeerClosedEof,
    /// The bridge stayed silent past the read deadline.
    ///
    /// NOT a disconnect: the bridge is likely alive but busy in a long,
    /// single-threaded operation and will answer eventually.
    ReadTimeout {
        /// The deadline that elapsed, in seconds
        secs: u64,
    },
    /// A transport fault while writing the request or reading the response.
    Io(std::io::Error),
    /// The response line was not valid protocol JSON (or the request could not
    /// be serialized).
    Protocol(serde_json::Error),
    /// The bridge itself reported `{"status":"error"}` — the bridge is alive
    /// and responding; the command failed at the application level.
    Bridge {
        /// The bridge-reported error message
        message: String,
    },
    /// The bridge crashed and was restarted by auto-recovery, but the command
    /// is not safe to retry blindly and must be re-issued by the caller.
    BridgeRestarted {
        /// The command that was in flight when the bridge died
        command: String,
    },
}

impl BridgeIpcError {
    /// Whether this error means the connection to the bridge is gone (or was
    /// never established) — the signal that auto-recovery may act on.
    ///
    /// # Examples
    ///
    /// ```
    /// use ghidra_cli::ipc::error::BridgeIpcError;
    ///
    /// assert!(BridgeIpcError::PeerClosedEof.is_disconnect());
    /// assert!(!BridgeIpcError::ReadTimeout { secs: 60 }.is_disconnect());
    /// ```
    pub fn is_disconnect(&self) -> bool {
        // only transport-level faults count; timeouts and bridge-reported
        // errors mean the bridge is (probably) still alive
        matches!(
            self,
            BridgeIpcError::ConnectRefused { .. }
                | BridgeIpcError::ConnectTimeout { .. }
                | BridgeIpcError::PeerClosedEof
                | BridgeIpcError::Io(_)
        )
    }
}

impl fmt::Display for BridgeIpcError {
    /// Render the error, preserving the historical untyped message text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // same text the async client used to bail with on connect failure
            BridgeIpcError::ConnectRefused { port, source } => {
                write!(
                    f,
                    "Failed to connect to bridge on port {}: {}",
                    port, source
                )
            }
            // same text as the old connect-timeout bail (the window is fixed)
            BridgeIpcError::ConnectTimeout { port } => write!(
                f,
                "Timed out connecting to bridge on port {} after {}s",
                port,
                super::async_client::CONNECT_TIMEOUT.as_secs()
            ),
            // same text as the old crashed-mid-request bail
            BridgeIpcError::PeerClosedEof => write!(
                f,
                "bridge closed the connection without responding (it may have crashed)"
            ),
            // same text as the old read-timeout bail
            BridgeIpcError::ReadTimeout { secs } => {
                write!(f, "Timed out waiting for bridge response after {}s", secs)
            }
            // io/serde faults used to surface as the bare inner error via `?`
            BridgeIpcError::Io(e) => write!(f, "{}", e),
            BridgeIpcError::Protocol(e) => write!(f, "{}", e),
            // bridge-reported errors used to surface as the bare message
            BridgeIpcError::Bridge { message } => write!(f, "{}", message),
            // new condition introduced by auto-recovery
            BridgeIpcError::BridgeRestarted { command } => write!(
                f,
                "the bridge crashed during '{}' and was restarted; \
                 the operation was not retried and must be re-issued",
                command
            ),
        }
    }
}

impl std::error::Error for BridgeIpcError {
    /// Expose the underlying transport/parse error when one exists.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // connect/io/protocol variants carry a real underlying error
            BridgeIpcError::ConnectRefused { source, .. } => Some(source),
            BridgeIpcError::Io(e) => Some(e),
            BridgeIpcError::Protocol(e) => Some(e),
            // the rest are leaf conditions
            _ => None,
        }
    }
}
