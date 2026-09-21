//! Async wire client for the Java bridge.
//!
//! This is the async twin of [`crate::ipc::client::BridgeClient`]. It speaks the
//! exact same protocol (connect-per-command, one newline-delimited JSON request,
//! one newline-delimited JSON response) but over [`tokio::net::TcpStream`] with
//! `tokio` I/O, so it never parks a caller's async runtime thread while waiting
//! on a slow Ghidra operation. Only the generic send primitives and `ping` live
//! here; typed, per-command methods live on the [`crate::Ghidra`] facade.
//!
//! This module is consumed by the library's `client` facade. The CLI binary
//! recompiles `ipc/mod.rs` but does not use the async client, so the whole
//! module is `allow(dead_code)` to keep the binary build warning-free (in the
//! library build every item below is actually used).
#![allow(dead_code)]

use std::time::Duration;

use anyhow::Result;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tracing::{debug, instrument};

use super::protocol::{BridgeRequest, BridgeResponse};

/// Default socket read timeout for short, interactive commands.
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(300);

/// How long to wait for the initial TCP connect before giving up.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Read timeout for long-running operations (analyze/import of large binaries).
///
/// `None` means block until the bridge responds or the connection drops — these
/// ops can legitimately exceed any fixed cap. Power users can impose a ceiling
/// via `GHIDRA_CLI_OP_TIMEOUT` (seconds); `0` or unset means unbounded. This
/// mirrors the sync client's helper exactly so both transports behave the same.
pub fn long_op_timeout() -> Option<Duration> {
    // read the optional ceiling from the environment, tolerating garbage values
    match std::env::var("GHIDRA_CLI_OP_TIMEOUT")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        // `0` or unset => no ceiling (unbounded read)
        Some(0) | None => None,
        // otherwise honor the requested number of seconds
        Some(secs) => Some(Duration::from_secs(secs)),
    }
}

/// Async client for communicating with the Ghidra Java bridge over TCP.
#[derive(Debug, Clone)]
pub struct AsyncBridgeClient {
    /// The localhost port the bridge's `ServerSocket` is bound to.
    port: u16,
}

impl AsyncBridgeClient {
    /// Create a client for a known bridge port.
    ///
    /// # Arguments
    ///
    /// * `port` - The localhost TCP port the bridge is listening on
    pub fn new(port: u16) -> Self {
        // the client is stateless beyond the target port (connect-per-command)
        Self { port }
    }

    /// Get the port this client connects to.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Send a command to the bridge and return the `data` payload.
    ///
    /// Uses [`DEFAULT_READ_TIMEOUT`] for the response wait — suitable for short,
    /// interactive commands. Long-running ops should use
    /// [`Self::send_command_with_timeout`] with [`long_op_timeout`].
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name (e.g. `list_functions`)
    /// * `args` - Optional JSON arguments object for the command
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ghidra_cli::ipc::async_client::AsyncBridgeClient;
    /// # async fn demo() -> anyhow::Result<()> {
    /// let client = AsyncBridgeClient::new(12345);
    /// let programs = client.send_command("list_programs", None).await?;
    /// # Ok(()) }
    /// ```
    pub async fn send_command(
        &self,
        command: &str,
        args: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        // route short commands through the shared path with the default timeout
        self.send_command_with_timeout(command, args, Some(DEFAULT_READ_TIMEOUT))
            .await
    }

    /// Send a command with an explicit socket read timeout.
    ///
    /// `read_timeout = None` blocks until the bridge responds or the connection
    /// drops — required for operations whose duration is unbounded (e.g. analysis
    /// of a large binary), which would otherwise spuriously time out.
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name
    /// * `args` - Optional JSON arguments object for the command
    /// * `read_timeout` - Optional cap on how long to await the response line
    #[instrument(name = "AsyncBridgeClient::send", skip_all, err(Debug))]
    pub async fn send_command_with_timeout(
        &self,
        command: &str,
        args: Option<serde_json::Value>,
        read_timeout: Option<Duration>,
    ) -> Result<serde_json::Value> {
        // resolve the loopback address for the bridge's port
        let addr = format!("127.0.0.1:{}", self.port);

        // connect with a bounded timeout so a dead bridge fails fast
        let connect = TcpStream::connect(&addr);
        let mut stream = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
            // connected within the window
            Ok(Ok(stream)) => stream,
            // the OS refused/failed the connection
            Ok(Err(e)) => {
                anyhow::bail!("Failed to connect to bridge on port {}: {}", self.port, e)
            }
            // the connect itself exceeded CONNECT_TIMEOUT
            Err(_) => anyhow::bail!(
                "Timed out connecting to bridge on port {} after {}s",
                self.port,
                CONNECT_TIMEOUT.as_secs()
            ),
        };

        // build and serialize the request envelope
        let request = BridgeRequest {
            command: command.to_string(),
            args,
        };
        let request_json = serde_json::to_string(&request)?;
        debug!("Sending: {}", request_json);

        // write the request as a single newline-terminated line, then flush
        stream.write_all(request_json.as_bytes()).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await?;

        // read exactly one response line, honoring the optional read timeout
        let mut reader = BufReader::new(&mut stream);
        let mut response_line = String::new();
        let n = match read_timeout {
            // bounded read: fail if the bridge is silent past the cap
            Some(timeout) => {
                match tokio::time::timeout(timeout, reader.read_line(&mut response_line)).await {
                    Ok(res) => res?,
                    Err(_) => anyhow::bail!(
                        "Timed out waiting for bridge response after {}s",
                        timeout.as_secs()
                    ),
                }
            }
            // unbounded read: block until the line arrives or the peer closes
            None => reader.read_line(&mut response_line).await?,
        };
        debug!("Received: {}", response_line.trim());

        // A zero-byte read (or an empty line) means the peer closed the
        // connection without responding — typically the bridge crashed
        // mid-request. Surface a clear error instead of a confusing
        // "EOF while parsing" from serde_json on an empty string.
        if n == 0 || response_line.trim().is_empty() {
            anyhow::bail!("bridge closed the connection without responding (it may have crashed)");
        }

        // parse the envelope and map its status onto Ok/Err
        let response: BridgeResponse = serde_json::from_str(&response_line)?;
        match response.status.as_str() {
            // success => hand back the data payload (or an empty object)
            "success" => Ok(response.data.unwrap_or(json!({}))),
            // error => surface the bridge's message as an anyhow error
            "error" => {
                let msg = response
                    .message
                    .unwrap_or_else(|| "Unknown error".to_string());
                anyhow::bail!("{}", msg)
            }
            // shutdown => report a small marker object
            "shutdown" => Ok(json!({"status": "shutdown"})),
            // any other status => pass the data through unchanged
            _ => Ok(response.data.unwrap_or(json!({}))),
        }
    }

    /// Check whether the bridge is responding to a `ping`.
    ///
    /// Uses a short read timeout so readiness polling stays snappy (a missing or
    /// unbound socket fails fast rather than blocking). Never errors: an
    /// unreachable bridge simply yields `Ok(false)`.
    #[instrument(name = "AsyncBridgeClient::ping", skip_all, err(Debug))]
    pub async fn ping(&self) -> Result<bool> {
        // treat any transport/parse failure as "not responding"
        match self
            .send_command_with_timeout("ping", None, Some(Duration::from_secs(5)))
            .await
        {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }
}
