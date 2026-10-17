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

use std::future::Future;
use std::time::Duration;

use anyhow::Result;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tracing::{debug, instrument};

use super::error::BridgeIpcError;
use super::protocol::{BridgeRequest, BridgeResponse};

/// Default socket read timeout for short, interactive commands.
pub(crate) const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(300);

/// How long to wait for the initial TCP connect before giving up.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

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
        // run the typed exchange and wrap the fault so it stays downcastable
        self.send_typed(command, args, read_timeout)
            .await
            .map_err(anyhow::Error::new)
    }

    /// Send a command and classify every failure as a [`BridgeIpcError`].
    ///
    /// This is the typed core behind [`Self::send_command_with_timeout`]; the
    /// `Ghidra` facade's auto-recovery path uses it to tell disconnects apart
    /// from busy-bridge timeouts and application errors.
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name
    /// * `args` - Optional JSON arguments object for the command
    /// * `read_timeout` - Optional cap on how long to await the response line
    pub async fn send_typed(
        &self,
        command: &str,
        args: Option<serde_json::Value>,
        read_timeout: Option<Duration>,
    ) -> std::result::Result<serde_json::Value, BridgeIpcError> {
        // connect and write the request line
        let mut stream = self.connect_and_send(command, args).await?;

        // read exactly one response line, honoring the optional read timeout
        let mut reader = BufReader::new(&mut stream);
        let mut response_line = String::new();
        let read = reader.read_line(&mut response_line);
        let n = match read_timeout {
            // bounded read: fail if the bridge is silent past the cap
            Some(timeout) => match tokio::time::timeout(timeout, read).await {
                Ok(res) => res.map_err(BridgeIpcError::Io)?,
                Err(_) => {
                    return Err(BridgeIpcError::ReadTimeout {
                        secs: timeout.as_secs(),
                    })
                }
            },
            // unbounded read: block until the line arrives or the peer closes
            None => read.await.map_err(BridgeIpcError::Io)?,
        };
        debug!("Received: {}", response_line.trim());

        // A zero-byte read means the peer closed without responding —
        // typically the bridge crashed mid-request (parse_response also
        // treats an empty line this way).
        if n == 0 {
            return Err(BridgeIpcError::PeerClosedEof);
        }

        // parse the envelope and map its status onto Ok/Err
        Self::parse_response(&response_line)
    }

    /// Send a long-running command with a liveness watchdog on the read.
    ///
    /// Instead of a single (possibly unbounded) read, the response wait is
    /// sliced into `probe_interval` windows; after each silent window `probe`
    /// is polled. A `false` from the probe means the bridge process is dead,
    /// and the wait ends with [`BridgeIpcError::PeerClosedEof`] (which feeds
    /// auto-recovery) instead of hanging forever on a wedged JVM whose socket
    /// never closes. `op_timeout` optionally caps the total wait, yielding
    /// [`BridgeIpcError::ReadTimeout`] exactly like the plain bounded read.
    ///
    /// The read loop uses cancel-safe chunked reads so a probe window elapsing
    /// can never drop response bytes that are mid-arrival.
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name
    /// * `args` - Optional JSON arguments object for the command
    /// * `op_timeout` - Optional cap on the total response wait
    /// * `probe_interval` - How long to wait silently between liveness probes
    /// * `probe` - Returns `false` once the bridge process is known dead
    #[instrument(name = "AsyncBridgeClient::send_watched", skip_all, err(Debug))]
    pub async fn send_command_watched<F, Fut>(
        &self,
        command: &str,
        args: Option<serde_json::Value>,
        op_timeout: Option<Duration>,
        probe_interval: Duration,
        mut probe: F,
    ) -> std::result::Result<serde_json::Value, BridgeIpcError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = bool>,
    {
        // connect and write the request line
        let mut stream = self.connect_and_send(command, args).await?;

        // accumulate response bytes until the first newline (scanning only
        // each new chunk, so a very large response line stays O(n))
        let started = std::time::Instant::now();
        let mut buf: Vec<u8> = Vec::new();
        let line_end = loop {
            // size this wait slice: the probe interval, clipped to what is
            // left of the overall ceiling (when one is set)
            let slice = match op_timeout {
                Some(cap) => {
                    // give up once the total ceiling has elapsed
                    let elapsed = started.elapsed();
                    if elapsed >= cap {
                        return Err(BridgeIpcError::ReadTimeout {
                            secs: cap.as_secs(),
                        });
                    }
                    probe_interval.min(cap - elapsed)
                }
                None => probe_interval,
            };

            // wait up to one slice for more response bytes
            let mut chunk = [0u8; 8192];
            match tokio::time::timeout(slice, stream.read(&mut chunk)).await {
                // EOF before a full line: the peer closed without responding
                Ok(Ok(0)) => return Err(BridgeIpcError::PeerClosedEof),
                // bytes arrived — accumulate and stop at the first newline
                Ok(Ok(n)) => {
                    let newline_at = chunk[..n].iter().position(|&b| b == b'\n');
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = newline_at {
                        // the line ends where the newline landed in the buffer
                        break buf.len() - n + pos;
                    }
                }
                // a mid-exchange transport fault
                Ok(Err(e)) => return Err(BridgeIpcError::Io(e)),
                // silent window elapsed — ask the probe if the peer is alive
                Err(_) => {
                    if !probe().await {
                        // the bridge process is dead but the socket never
                        // closed; synthesize the disconnect it implies
                        return Err(BridgeIpcError::PeerClosedEof);
                    }
                }
            }
        };

        // decode up to the first newline as the single response line
        let response_line = String::from_utf8_lossy(&buf[..line_end]).into_owned();
        debug!("Received: {}", response_line.trim());

        // parse the envelope and map its status onto Ok/Err
        Self::parse_response(&response_line)
    }

    /// Connect to the bridge and write one request line, typed-error style.
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name
    /// * `args` - Optional JSON arguments object for the command
    async fn connect_and_send(
        &self,
        command: &str,
        args: Option<serde_json::Value>,
    ) -> std::result::Result<TcpStream, BridgeIpcError> {
        // resolve the loopback address for the bridge's port
        let addr = format!("127.0.0.1:{}", self.port);

        // connect with a bounded timeout so a dead bridge fails fast
        let connect = TcpStream::connect(&addr);
        let mut stream = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
            // connected within the window
            Ok(Ok(stream)) => stream,
            // the OS refused/failed the connection
            Ok(Err(e)) => {
                return Err(BridgeIpcError::ConnectRefused {
                    port: self.port,
                    source: e,
                })
            }
            // the connect itself exceeded CONNECT_TIMEOUT
            Err(_) => return Err(BridgeIpcError::ConnectTimeout { port: self.port }),
        };

        // build and serialize the request envelope
        let request = BridgeRequest {
            command: command.to_string(),
            args,
        };
        let request_json = serde_json::to_string(&request).map_err(BridgeIpcError::Protocol)?;
        debug!("Sending: {}", request_json);

        // write the request as a single newline-terminated line, then flush
        stream
            .write_all(request_json.as_bytes())
            .await
            .map_err(BridgeIpcError::Io)?;
        stream.write_all(b"\n").await.map_err(BridgeIpcError::Io)?;
        stream.flush().await.map_err(BridgeIpcError::Io)?;
        Ok(stream)
    }

    /// Parse one response line into the `data` payload or a typed error.
    ///
    /// # Arguments
    ///
    /// * `response_line` - The single newline-delimited response line
    fn parse_response(
        response_line: &str,
    ) -> std::result::Result<serde_json::Value, BridgeIpcError> {
        // An empty line means the peer closed the connection without
        // responding — typically the bridge crashed mid-request. Surface a
        // clear error instead of a confusing "EOF while parsing" from
        // serde_json on an empty string.
        if response_line.trim().is_empty() {
            return Err(BridgeIpcError::PeerClosedEof);
        }

        // decode the response envelope
        let response: BridgeResponse =
            serde_json::from_str(response_line).map_err(BridgeIpcError::Protocol)?;
        match response.status.as_str() {
            // success => hand back the data payload (or an empty object)
            "success" => Ok(response.data.unwrap_or(json!({}))),
            // error => surface the bridge's message as a typed bridge error
            "error" => Err(BridgeIpcError::Bridge {
                message: response
                    .message
                    .unwrap_or_else(|| "Unknown error".to_string()),
            }),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader as StdBufReader, Write};
    use std::net::TcpListener;

    /// Bind an ephemeral listener, close it, and return its (now dead) port.
    fn dead_port() -> u16 {
        // bind to grab a free port, then drop the listener so connects refuse
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        port
    }

    /// Spawn a scripted one-shot server that runs `script` on the accepted
    /// connection, returning its port.
    fn scripted_server(script: impl FnOnce(std::net::TcpStream) + Send + 'static) -> u16 {
        // bind an ephemeral listener and serve exactly one connection
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                script(stream);
            }
        });
        port
    }

    /// Pull the typed error back out of an anyhow error.
    fn downcast(err: anyhow::Error) -> BridgeIpcError {
        // the public API wraps typed errors; downcasting must recover them
        err.downcast::<BridgeIpcError>()
            .expect("error should downcast to BridgeIpcError")
    }

    /// A refused connect yields `ConnectRefused`, a disconnect-class error,
    /// with the historical message text.
    #[tokio::test]
    async fn connect_refused_is_typed_disconnect() {
        // target a port nothing is listening on
        let port = dead_port();
        let client = AsyncBridgeClient::new(port);
        // the exchange must fail at connect time
        let err = client
            .send_command("ping", None)
            .await
            .expect_err("connect should fail");
        let text = format!("{}", err);
        let typed = downcast(err);
        // the variant, classification, and legacy text all hold
        assert!(matches!(typed, BridgeIpcError::ConnectRefused { .. }));
        assert!(typed.is_disconnect());
        assert!(
            text.starts_with(&format!("Failed to connect to bridge on port {}", port)),
            "unexpected text: {text}"
        );
    }

    /// A peer that accepts and closes without responding yields
    /// `PeerClosedEof`, a disconnect-class error, with the historical text.
    #[tokio::test]
    async fn eof_after_accept_is_typed_disconnect() {
        // the server reads the request then drops the socket silently
        let port = scripted_server(|stream| {
            let mut reader = StdBufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            // dropping the stream closes the connection with no response
        });
        let client = AsyncBridgeClient::new(port);
        let err = client
            .send_command("list_programs", None)
            .await
            .expect_err("EOF should fail");
        let text = format!("{}", err);
        let typed = downcast(err);
        assert!(matches!(typed, BridgeIpcError::PeerClosedEof));
        assert!(typed.is_disconnect());
        assert_eq!(
            text,
            "bridge closed the connection without responding (it may have crashed)"
        );
    }

    /// A silent-but-open peer past the read timeout yields `ReadTimeout`,
    /// which is NOT a disconnect (the bridge is likely just busy).
    #[tokio::test]
    async fn stall_past_timeout_is_read_timeout_not_disconnect() {
        // the server reads the request then stalls with the socket open
        let port = scripted_server(|stream| {
            let mut reader = StdBufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            // hold the connection open well past the client's tiny timeout
            std::thread::sleep(Duration::from_secs(2));
        });
        let client = AsyncBridgeClient::new(port);
        let err = client
            .send_command_with_timeout("stats", None, Some(Duration::from_millis(50)))
            .await
            .expect_err("stall should time out");
        let text = format!("{}", err);
        let typed = downcast(err);
        assert!(matches!(typed, BridgeIpcError::ReadTimeout { secs: 0 }));
        assert!(!typed.is_disconnect());
        assert_eq!(text, "Timed out waiting for bridge response after 0s");
    }

    /// A bridge-reported `{"status":"error"}` yields `Bridge`, which is NOT a
    /// disconnect, and its Display is the bare bridge message.
    #[tokio::test]
    async fn bridge_error_json_is_typed_bridge_error() {
        // the server answers with a protocol-level error envelope
        let port = scripted_server(|mut stream| {
            let mut reader = StdBufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = stream.write_all(b"{\"status\":\"error\",\"message\":\"No program loaded\"}\n");
        });
        let client = AsyncBridgeClient::new(port);
        let err = client
            .send_command("stats", None)
            .await
            .expect_err("bridge error should fail");
        let text = format!("{}", err);
        let typed = downcast(err);
        assert!(matches!(
            typed,
            BridgeIpcError::Bridge { ref message } if message == "No program loaded"
        ));
        assert!(!typed.is_disconnect());
        assert_eq!(text, "No program loaded");
    }

    /// A non-JSON response line yields `Protocol`, which is NOT a disconnect.
    #[tokio::test]
    async fn garbage_response_is_protocol_error() {
        // the server answers with a line that is not protocol JSON
        let port = scripted_server(|mut stream| {
            let mut reader = StdBufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let _ = stream.write_all(b"definitely not json\n");
        });
        let client = AsyncBridgeClient::new(port);
        let err = client
            .send_command("stats", None)
            .await
            .expect_err("garbage should fail to parse");
        let typed = downcast(err);
        assert!(matches!(typed, BridgeIpcError::Protocol(_)));
        assert!(!typed.is_disconnect());
    }

    /// The watched read keeps waiting while the probe reports the peer alive
    /// and still delivers a late response intact.
    #[tokio::test]
    async fn watched_read_survives_silent_windows_when_alive() {
        // the server stays silent past several probe windows, then answers
        let port = scripted_server(|mut stream| {
            let mut reader = StdBufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            std::thread::sleep(Duration::from_millis(200));
            let _ = stream.write_all(b"{\"status\":\"success\",\"data\":{\"ok\":true}}\n");
        });
        let client = AsyncBridgeClient::new(port);
        // tiny probe windows so several liveness checks happen before the reply
        let value = client
            .send_command_watched("analyze", None, None, Duration::from_millis(20), || async {
                true
            })
            .await
            .expect("late response should still succeed");
        assert_eq!(value["ok"], serde_json::json!(true));
    }

    /// The watched read synthesizes `PeerClosedEof` as soon as the probe says
    /// the peer is dead, even though the socket is still open.
    #[tokio::test]
    async fn watched_read_synthesizes_eof_when_probe_reports_dead() {
        // the server wedges: request read, then silence with the socket open
        let port = scripted_server(|stream| {
            let mut reader = StdBufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            std::thread::sleep(Duration::from_secs(2));
        });
        let client = AsyncBridgeClient::new(port);
        let err = client
            .send_command_watched("analyze", None, None, Duration::from_millis(20), || async {
                false
            })
            .await
            .expect_err("dead probe should synthesize a disconnect");
        assert!(matches!(err, BridgeIpcError::PeerClosedEof));
        assert!(err.is_disconnect());
    }

    /// The watched read honors the overall op ceiling with `ReadTimeout` when
    /// the peer stays alive but silent.
    #[tokio::test]
    async fn watched_read_honors_op_ceiling() {
        // the server wedges with the socket open, probe always says alive
        let port = scripted_server(|stream| {
            let mut reader = StdBufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            std::thread::sleep(Duration::from_secs(2));
        });
        let client = AsyncBridgeClient::new(port);
        let err = client
            .send_command_watched(
                "analyze",
                None,
                Some(Duration::from_millis(80)),
                Duration::from_millis(20),
                || async { true },
            )
            .await
            .expect_err("ceiling should bound the wait");
        assert!(matches!(err, BridgeIpcError::ReadTimeout { secs: 0 }));
        assert!(!err.is_disconnect());
    }

    /// `ConnectTimeout` classifies as a disconnect and renders the legacy text
    /// (constructed directly: a real SYN blackhole is not simulatable locally).
    #[test]
    fn connect_timeout_shape_and_text() {
        let err = BridgeIpcError::ConnectTimeout { port: 43111 };
        assert!(err.is_disconnect());
        assert_eq!(
            format!("{}", err),
            format!(
                "Timed out connecting to bridge on port 43111 after {}s",
                CONNECT_TIMEOUT.as_secs()
            )
        );
    }

    /// `BridgeRestarted` is NOT a disconnect and names the in-flight command.
    #[test]
    fn bridge_restarted_shape_and_text() {
        let err = BridgeIpcError::BridgeRestarted {
            command: "analyze".to_string(),
        };
        assert!(!err.is_disconnect());
        let text = format!("{}", err);
        assert!(text.contains("'analyze'"), "unexpected text: {text}");
        assert!(text.contains("restarted"), "unexpected text: {text}");
        assert!(text.contains("re-issue"), "unexpected text: {text}");
    }

    /// `Io` classifies as a disconnect; `source()` exposes the inner error.
    #[test]
    fn io_variant_is_disconnect_with_source() {
        let inner = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe broke");
        let err = BridgeIpcError::Io(inner);
        assert!(err.is_disconnect());
        // the io fault is reachable through the standard source chain
        assert!(std::error::Error::source(&err).is_some());
    }
}
