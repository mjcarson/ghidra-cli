//! The async [`Ghidra`] library facade.
//!
//! `Ghidra` is the top-level handle a Rust program uses to drive a Ghidra bridge
//! programmatically. Operations are grouped into sub-structs exposed as public
//! fields, mirroring the CLI's command groups, e.g.:
//!
//! ```no_run
//! use ghidra_cli::{Ghidra, models::ListOptions};
//!
//! # async fn demo() -> anyhow::Result<()> {
//! // start (or attach to) a bridge for a project, opening a program
//! let ghidra = Ghidra::builder()
//!     .project("myproj")
//!     .program("sample_binary")
//!     .connect()
//!     .await?;
//!
//! // list functions, then decompile the first one
//! let funcs = ghidra.function.list(ListOptions::default()).await?;
//! if let Some(first) = funcs.first() {
//!     let dec = ghidra.function.decompile(&first.address, false, false).await?;
//!     println!("{}", dec.code);
//! }
//! # Ok(()) }
//! ```
//!
//! ## Async model
//!
//! The per-command TCP round-trip is fully async ([`AsyncBridgeClient`]) so it
//! never parks a runtime worker thread. The Java bridge is single-threaded, so
//! commands are serialized through an internal [`tokio::sync::Mutex`]; this
//! matches the bridge's real capacity and avoids piling connections into its
//! accept backlog.
//!
//! ## Lifecycle
//!
//! Starting/stopping the bridge process reuses the crate's battle-tested
//! synchronous launcher in [`crate::ghidra::bridge`], invoked exactly once per
//! [`Ghidra::builder`]`.connect()` / [`Ghidra::shutdown`] via
//! [`tokio::task::spawn_blocking`]. The bridge is a persistent, per-project
//! resource: dropping a `Ghidra` handle does **not** stop it (matching CLI
//! semantics); call [`Ghidra::shutdown`] to stop it explicitly.

// One module per operation group; each defines a single sub-struct plus its
// docs and tests. The public types are re-exported below so callers see them as
// `ghidra_cli::client::<Type>`.
mod comments;
mod diff;
mod emulate;
mod find;
mod functions;
mod graph;
mod memory;
mod patch;
mod programs;
mod script;
mod strings;
mod symbols;
mod types;
mod xrefs;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::task::spawn_blocking;
use tracing::{instrument, warn};

use crate::config::Config;
use crate::ghidra::bridge::{self, BridgeStartMode, BridgeStatus};
use crate::ipc::async_client::{long_op_timeout, AsyncBridgeClient, DEFAULT_READ_TIMEOUT};
use crate::ipc::error::BridgeIpcError;
use crate::models::{AnalyzeResult, ImportOptions, ImportResult, ProgramInfo, Stats};

pub use comments::Comments;
pub use diff::Diff;
pub use emulate::Emulation;
pub use find::Find;
pub use functions::Functions;
pub use graph::Graph;
pub use memory::Memory;
pub use patch::Patch;
pub use programs::Programs;
pub use script::Script;
pub use strings::Strings;
pub use symbols::Symbols;
pub use types::Types;
pub use xrefs::XRefs;

/// How long the self-healing send path waits between liveness probes while a
/// long operation's response is silent.
const LIVENESS_PROBE_INTERVAL: Duration = Duration::from_secs(60);

/// How long auto-recovery sleeps after confirming a dead bridge, so a killed
/// JVM's port/PID/lock files and sockets settle before the restart.
const RESTART_SETTLE_DELAY: Duration = Duration::from_secs(2);

/// How many consecutive startup-lock timeouts stay exempt from the
/// failed-recovery count.
///
/// Each timeout already cost its caller a 60s wait, so two tolerated
/// timeouts cover any real concurrent launch (the 180s readiness window
/// overlaps at most a couple of 60s waits); from the third on, the
/// "contention" is evidently not healing and counts as a failed recovery so
/// callers' breakers can trip instead of paying 60s per command forever.
const CONTENTION_GRACE: u64 = 2;

/// Whether a send path is a short interactive command or a long operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpClass {
    /// A short command bounded by the default read timeout.
    Short,
    /// A long operation (import/analyze/script) with the op timeout and the
    /// liveness-watched read.
    Long,
}

/// The bridge commands that are safe to retry once, blind, after an automatic
/// bridge restart.
///
/// Membership rule: a command qualifies only if re-executing it when the first
/// attempt may ALREADY have been applied (the bridge auto-saves after every
/// mutating command, possibly an instant before dying) yields the same state
/// and a success. That covers all read-only queries plus idempotent "set"
/// mutations (renames, comments, signatures/types on a fixed target).
///
/// Deliberately excluded — these return [`BridgeIpcError::BridgeRestarted`]
/// after a successful restart instead of being retried:
/// - `import`, `analyze`, `script_run`/`script_java`/`script_python`, `batch`:
///   long, expensive, or arbitrary-side-effect operations.
/// - `rename_function_batch`, `symbol_rename_batch`, `comment_set_batch`: a
///   resent batch would report the items the first attempt already applied
///   as `unchanged`, so the caller re-issues it knowingly.
/// - `patch_bytes`/`patch_nop`/`patch_export`, `write_memory`: byte-level
///   writes the caller must consciously re-issue.
/// - creates/deletes (`create_function`, `symbol_create`, `type_create*`,
///   `*_delete`, `type_add_field`, ...): a second application can duplicate,
///   or report a misleading "not found" for work that actually succeeded.
/// - `type_rename` is listed (rename class) but `equate_set`, `disassemble`,
///   `clear_listing`, `ref_add`/`ref_delete`, `entrypoint_add`/`remove`,
///   `program_close`/`program_delete`/`program_export`, `graph_export`, and
///   `emulate` are not: their re-application semantics are not provably clean.
const RETRY_SAFE_COMMANDS: &[&str] = &[
    // read-only queries
    "ping",
    "bridge_info",
    "program_info",
    "stats",
    "list_functions",
    "get_function",
    "decompile",
    "disasm",
    "list_strings",
    "string_refs",
    "list_imports",
    "list_exports",
    "memory_map",
    "xrefs_to",
    "xrefs_from",
    "xrefs_list",
    "list_programs",
    "find_string",
    "find_bytes",
    "find_function",
    "find_calls",
    "symbol_list",
    "symbol_get",
    "type_list",
    "type_get",
    "equate_get",
    "equate_list",
    "entrypoint_list",
    "comment_list",
    "comment_get",
    "graph_calls",
    "graph_callers",
    "graph_callees",
    "diff_programs",
    "diff_functions",
    "script_list",
    "read_memory",
    "search_memory",
    // idempotent mutations: renames, comments, set-signature/type
    "rename_function",
    "symbol_rename",
    "type_rename",
    "set_var_name",
    "set_var_type",
    "function_set_signature",
    "function_set_return_type",
    "function_set_calling_convention",
    "function_set_flag",
    "type_apply",
    "comment_set",
    "comment_delete",
    // program switching/saving is idempotent
    "open_program",
    "program_save",
];

/// Whether a bridge command may be retried once after an automatic restart.
///
/// # Arguments
///
/// * `command` - The bridge command name
fn retry_safe(command: &str) -> bool {
    // membership in the explicit allowlist is the only qualification
    RETRY_SAFE_COMMANDS.contains(&command)
}

/// Shared, reference-counted context behind every [`Ghidra`] sub-struct.
///
/// Holds the bridge port, the command serialization lock, the project identity
/// needed to shut the bridge down (and restart it), and the auto-recovery
/// state: the last-observed current program, the recovery counter, and the
/// builder knobs.
pub(crate) struct GhidraInner {
    /// The bridge port currently in use (updated when recovery restarts the
    /// bridge, which always lands on a fresh ephemeral port).
    port: AtomicU16,
    /// Serializes commands so only one is in flight (the bridge is serial).
    cmd_lock: Mutex<()>,
    /// The on-disk project path, when known (enables full `shutdown` cleanup
    /// and auto-recovery).
    project_path: Option<PathBuf>,
    /// The Ghidra install dir, when known (needed to restart a dead bridge).
    install_dir: Option<PathBuf>,
    /// The program the bridge currently has open, as last observed on this
    /// handle (restored after an auto-recovery restart).
    current_program: Mutex<Option<String>>,
    /// How many times this handle transparently restarted a dead bridge.
    recovered: AtomicU64,
    /// How many times an auto-recovery restart of a dead bridge failed (the
    /// relaunch itself errored, so the bridge stayed down).
    failed_recoveries: AtomicU64,
    /// How many CONSECUTIVE restart attempts timed out on the startup lock.
    ///
    /// Lock contention is exempt from `failed_recoveries` only within a
    /// bounded grace streak: a lock that never frees (a SIGKILL'd holder
    /// whose recorded pid was recycled to a long-lived process defeats the
    /// stale-lock cleanup) must still trip a caller's breaker eventually.
    lock_contended_streak: AtomicU64,
    /// Whether the send path may restart a dead bridge (builder knob; forced
    /// off when no project path is known).
    auto_recover: bool,
    /// Optional ceiling on long operations (builder knob; `None` keeps the
    /// env-driven `GHIDRA_CLI_OP_TIMEOUT` behavior).
    op_timeout: Option<Duration>,
}

impl GhidraInner {
    /// Build a new shared context.
    ///
    /// # Arguments
    ///
    /// * `port` - The bridge port to talk to
    /// * `project_path` - The on-disk project path, when known
    /// * `install_dir` - The Ghidra install directory, when known
    /// * `auto_recover` - Whether the send path may restart a dead bridge
    /// * `op_timeout` - Optional ceiling on long operations
    fn new(
        port: u16,
        project_path: Option<PathBuf>,
        install_dir: Option<PathBuf>,
        auto_recover: bool,
        op_timeout: Option<Duration>,
    ) -> Self {
        // recovery needs the project identity to find/restart the bridge, so
        // the knob is forced off for port-only handles
        let auto_recover = auto_recover && project_path.is_some();
        Self {
            port: AtomicU16::new(port),
            cmd_lock: Mutex::new(()),
            project_path,
            install_dir,
            current_program: Mutex::new(None),
            recovered: AtomicU64::new(0),
            failed_recoveries: AtomicU64::new(0),
            lock_contended_streak: AtomicU64::new(0),
            auto_recover,
            op_timeout,
        }
    }

    /// Record one failed auto-recovery relaunch, classifying lock contention
    ///
    /// Pure startup-lock contention (another process mid-launch on this
    /// project) heals by itself and is exempt from `failed_recoveries` --
    /// but only for [`CONTENTION_GRACE`] consecutive timeouts: a lock that
    /// never frees must still read as a failed recovery so callers' breakers
    /// trip instead of paying a 60s wait on every command forever. Any
    /// non-contention failure counts immediately and resets the streak.
    ///
    /// # Arguments
    ///
    /// * `err` - The error the relaunch attempt failed with
    fn note_restart_failure(&self, err: &anyhow::Error) {
        // contended timeouts ride the bounded grace streak
        if err.downcast_ref::<bridge::StartupLockContended>().is_some() {
            let streak = self.lock_contended_streak.fetch_add(1, Ordering::Relaxed) + 1;
            if streak <= CONTENTION_GRACE {
                return;
            }
        } else {
            // a different failure class ends any contention streak
            self.lock_contended_streak.store(0, Ordering::Relaxed);
        }
        self.failed_recoveries.fetch_add(1, Ordering::Relaxed);
    }

    /// The bridge port currently in use.
    fn port(&self) -> u16 {
        // reads pair with the store done when recovery adopts a new port
        self.port.load(Ordering::Acquire)
    }

    /// Build a wire client for the current port (connection-per-request, so a
    /// fresh client per command picks up port changes from recovery).
    fn client(&self) -> AsyncBridgeClient {
        // the client is stateless beyond the port
        AsyncBridgeClient::new(self.port())
    }

    /// Send a short command, serialized behind the command lock, with
    /// auto-recovery on disconnect.
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name
    /// * `args` - Optional JSON arguments object
    pub(crate) async fn send(&self, command: &str, args: Option<Value>) -> Result<Value> {
        // hold the lock for the whole round-trip so commands never interleave
        let _guard = self.cmd_lock.lock().await;
        // issue the request through the self-healing path
        self.send_recoverable(command, args, OpClass::Short).await
    }

    /// Send a long-running command (import/analyze/script) with the op
    /// timeout and liveness-watched read, serialized behind the command lock,
    /// with auto-recovery on disconnect.
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name
    /// * `args` - Optional JSON arguments object
    pub(crate) async fn send_long(&self, command: &str, args: Option<Value>) -> Result<Value> {
        // hold the lock across the (potentially very long) operation
        let _guard = self.cmd_lock.lock().await;
        // issue the request through the self-healing path
        self.send_recoverable(command, args, OpClass::Long).await
    }

    /// One wire round-trip against the current port (no recovery, no retry).
    ///
    /// Short commands use the bounded default read timeout. Long operations
    /// use the configured op ceiling (builder knob, else the env-driven
    /// `GHIDRA_CLI_OP_TIMEOUT`) and — when the project is known — a
    /// liveness-watched read that detects a dead-but-unclosed bridge instead
    /// of hanging forever.
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name
    /// * `args` - Optional JSON arguments object
    /// * `class` - Whether this is a short command or a long operation
    async fn dispatch(
        &self,
        command: &str,
        args: Option<Value>,
        class: OpClass,
    ) -> std::result::Result<Value, BridgeIpcError> {
        // build a client against whatever port is current right now
        let client = self.client();
        match class {
            // short commands keep the bounded interactive timeout
            OpClass::Short => {
                client
                    .send_typed(command, args, Some(DEFAULT_READ_TIMEOUT))
                    .await
            }
            OpClass::Long => {
                // the builder knob wins; else fall back to the env ceiling
                let ceiling = self.op_timeout.or_else(long_op_timeout);
                match &self.project_path {
                    // project known: watch the pid file so a wedged/killed JVM
                    // whose socket never closes cannot hang the read forever
                    Some(project) => {
                        let project = project.clone();
                        client
                            .send_command_watched(
                                command,
                                args,
                                ceiling,
                                LIVENESS_PROBE_INTERVAL,
                                move || {
                                    // probe off the runtime: pid file + kill(0)
                                    let project = project.clone();
                                    async move {
                                        spawn_blocking(move || bridge_pid_alive(&project))
                                            .await
                                            // a failed probe task must never
                                            // kill a healthy wait
                                            .unwrap_or(true)
                                    }
                                },
                            )
                            .await
                    }
                    // port-only handles keep today's single (maybe unbounded) read
                    None => client.send_typed(command, args, ceiling).await,
                }
            }
        }
    }

    /// The self-healing send path: one attempt, then (on a disconnect-class
    /// fault with recovery enabled) confirm the bridge's real state, restart
    /// it if it is dead, and retry once when the command is provably safe.
    ///
    /// Must be called with `cmd_lock` held.
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name
    /// * `args` - Optional JSON arguments object
    /// * `class` - Whether this is a short command or a long operation
    async fn send_recoverable(
        &self,
        command: &str,
        args: Option<Value>,
        class: OpClass,
    ) -> Result<Value> {
        // first attempt against the current port
        let err = match self.dispatch(command, args.clone(), class).await {
            // success: keep the current-program tracker in sync and return
            Ok(value) => {
                self.track_program(command, args.as_ref(), &value).await;
                return Ok(value);
            }
            Err(err) => err,
        };

        // only disconnect-class faults are recoverable, and only when the
        // handle opted in and knows its project identity; a failing shutdown
        // must never resurrect the bridge it is tearing down
        if !err.is_disconnect() || !self.auto_recover || command == "shutdown" {
            return Err(anyhow::Error::new(err));
        }
        let (Some(project), Some(install)) = (self.project_path.clone(), self.install_dir.clone())
        else {
            return Err(anyhow::Error::new(err));
        };
        warn!(
            "Bridge command '{}' hit a disconnect ({}); checking bridge state",
            command, err
        );

        // confirm the bridge's real state off the async runtime
        let status = {
            let probe_project = project.clone();
            match spawn_blocking(move || bridge::bridge_status(&probe_project)).await {
                Ok(Ok(status)) => status,
                // the status probe failed: surface the original fault with
                // that context rather than guessing at the bridge's state
                Ok(Err(probe_err)) => {
                    return Err(anyhow::Error::new(err).context(format!(
                        "bridge status check failed during auto-recovery: {probe_err}"
                    )))
                }
                Err(join_err) => {
                    return Err(anyhow::Error::new(err).context(format!(
                        "bridge status task failed during auto-recovery: {join_err}"
                    )))
                }
            }
        };

        // act on the confirmed state; `restarted` records whether the bridge
        // the retry would hit is a different incarnation than the one that
        // took the first attempt
        let restarted = match status {
            // alive but busy (e.g. mid-analyze): never respawn a busy bridge
            BridgeStatus::Unresponsive { .. } => {
                return Err(anyhow::Error::new(err)
                    .context("the bridge is alive but not responding (busy); not restarting"));
            }
            BridgeStatus::Running { port, .. } => {
                if port == self.port() {
                    // same port and answering pings: the fault was transient;
                    // nothing was restarted
                    false
                } else {
                    // someone else already restarted the bridge — adopt the
                    // new port and restore our program on that incarnation
                    warn!(
                        "Bridge was restarted externally (port {} -> {}); adopting it",
                        self.port(),
                        port
                    );
                    self.port.store(port, Ordering::Release);
                    self.reopen_current_program().await?;
                    true
                }
            }
            BridgeStatus::Stopped => {
                // the bridge is dead: give the killed JVM's files/sockets a
                // moment to settle before relaunching
                warn!(
                    "Bridge for {} is dead; restarting it (auto-recovery)",
                    project.display()
                );
                tokio::time::sleep(RESTART_SETTLE_DELAY).await;

                // restart opening the tracked program when one is set, else
                // plain project mode (mirrors how the builder started it)
                let mode = match self.current_program.lock().await.clone() {
                    Some(name) => BridgeStartMode::Process { program_name: name },
                    None => BridgeStartMode::Project,
                };
                let (start_project, start_install) = (project.clone(), install.clone());
                let port = match spawn_blocking(move || {
                    bridge::ensure_bridge_running(&start_project, &start_install, mode)
                })
                .await
                {
                    Ok(Ok(port)) => port,
                    // the restart failed: classify and count it so callers
                    // can stop paying for relaunch attempts that keep failing
                    Ok(Err(restart_err)) => {
                        self.note_restart_failure(&restart_err);
                        return Err(restart_err.context(format!(
                            "the bridge died during '{command}' ({err}) and the automatic \
                             restart failed"
                        )));
                    }
                    Err(join_err) => {
                        return Err(anyhow::Error::new(err).context(format!(
                            "bridge restart task failed during auto-recovery: {join_err}"
                        )))
                    }
                };

                // adopt the fresh port and count the recovery; a real
                // restart also proves the startup lock frees, so the
                // contention grace streak resets
                self.port.store(port, Ordering::Release);
                self.recovered.fetch_add(1, Ordering::Relaxed);
                self.lock_contended_streak.store(0, Ordering::Relaxed);

                // restore the program the handle had open (start mode already
                // opens it, but this also covers the project-mode restart and
                // verifies the new bridge actually serves commands)
                self.reopen_current_program().await?;
                true
            }
        };

        // retry decision: exactly one blind retry, and only for commands that
        // are provably safe to re-execute
        if retry_safe(command) {
            return match self.dispatch(command, args.clone(), class).await {
                Ok(value) => {
                    // keep the tracker in sync on the retried success too
                    self.track_program(command, args.as_ref(), &value).await;
                    Ok(value)
                }
                // a second fault in the same command is final — no more
                // restart attempts
                Err(retry_err) => Err(anyhow::Error::new(retry_err)
                    .context("command failed again after bridge auto-recovery")),
            };
        }

        // not retry-safe: when a (re)start happened, tell the caller the
        // bridge is back but the operation must be re-issued deliberately
        if restarted {
            return Err(anyhow::Error::new(BridgeIpcError::BridgeRestarted {
                command: command.to_string(),
            }));
        }
        // no restart happened (transient same-port fault): the original error
        // stands
        Err(anyhow::Error::new(err))
    }

    /// Re-open the tracked current program after a restart was adopted.
    ///
    /// Direct dispatch (never recurses into recovery); a failure here is the
    /// recovery's failure.
    async fn reopen_current_program(&self) -> Result<()> {
        // snapshot the tracked program; nothing to restore when none is set
        let name = { self.current_program.lock().await.clone() };
        let Some(name) = name else { return Ok(()) };
        // open it on the (possibly brand-new) bridge incarnation
        self.dispatch(
            "open_program",
            Some(json!({ "program": name })),
            OpClass::Short,
        )
        .await
        .map(|_| ())
        .map_err(|reopen_err| {
            anyhow::Error::new(reopen_err).context(format!(
                "the bridge was restarted but re-opening program '{name}' on it failed"
            ))
        })
    }

    /// Keep the current-program tracker in sync with a successful command.
    ///
    /// The bridge's current program changes via `open_program` (builder
    /// connect, `Programs::open`, `ensure_program`, the import flows, and the
    /// raw `command` escape hatch all funnel through it) and empties via
    /// `program_close`/`program_delete`; every successful `program_info` also
    /// reports it, which self-corrects the tracker for programs opened at
    /// bridge launch (`-process <name>`).
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command that just succeeded
    /// * `args` - The arguments it was sent with
    /// * `value` - The success payload it returned
    async fn track_program(&self, command: &str, args: Option<&Value>, value: &Value) {
        match command {
            // an explicit open names the program in its args
            "open_program" => {
                if let Some(name) = args.and_then(|a| a.get("program")).and_then(Value::as_str) {
                    *self.current_program.lock().await = Some(name.to_string());
                }
            }
            // closing always empties the bridge's current program
            "program_close" => {
                *self.current_program.lock().await = None;
            }
            // deleting the tracked program empties it too
            "program_delete" => {
                if let Some(name) = args.and_then(|a| a.get("program")).and_then(Value::as_str) {
                    let mut tracked = self.current_program.lock().await;
                    if tracked.as_deref() == Some(name) {
                        *tracked = None;
                    }
                }
            }
            // program_info reports the authoritative current program
            "program_info" => {
                if let Some(name) = value.get("name").and_then(Value::as_str) {
                    *self.current_program.lock().await = Some(name.to_string());
                }
            }
            // every other command leaves the tracker alone
            _ => {}
        }
    }

    /// Build a dummy shared context for the group unit tests.
    ///
    /// Targets an unused port; the tests that use it only construct/clone the
    /// group handles and never perform I/O.
    #[cfg(test)]
    pub(crate) fn dummy() -> Arc<Self> {
        // an unconnected context is enough to instantiate a group handle
        Arc::new(Self::new(0, None, None, false, None))
    }
}

/// Whether the bridge JVM recorded for a project is still alive, judged by its
/// PID file (used as the long-op liveness probe).
///
/// Errs on the side of "alive" for read failures so a flaky probe can never
/// abort a healthy long operation; a cleanly missing PID file means the bridge
/// is gone (its files were cleaned up).
///
/// # Arguments
///
/// * `project_path` - The project whose bridge PID file to check
fn bridge_pid_alive(project_path: &Path) -> bool {
    match bridge::read_pid_file(project_path) {
        // a recorded pid answers kill(0) only while the process exists
        Ok(Some(pid)) => bridge::is_pid_alive(pid),
        // no pid file: the bridge is gone (stopped or cleaned up)
        Ok(None) => false,
        // unreadable file: assume alive rather than killing a healthy wait
        Err(_) => true,
    }
}

/// A handle to a running Ghidra bridge, exposing grouped async operations.
///
/// Cheaply cloneable: every field is an `Arc`-backed handle sharing one
/// connection and command lock.
#[derive(Clone)]
pub struct Ghidra {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
    /// Function operations (`ghidra.function.*`).
    pub function: Functions,
    /// String operations (`ghidra.string.*`).
    pub string: Strings,
    /// Symbol operations (`ghidra.symbol.*`).
    pub symbol: Symbols,
    /// Memory operations (`ghidra.memory.*`).
    pub memory: Memory,
    /// Cross-reference operations (`ghidra.xref.*`).
    pub xref: XRefs,
    /// Data type operations (`ghidra.types.*`; `type` is a reserved word).
    pub types: Types,
    /// Comment operations (`ghidra.comment.*`).
    pub comment: Comments,
    /// Search operations (`ghidra.find.*`).
    pub find: Find,
    /// Call graph operations (`ghidra.graph.*`).
    pub graph: Graph,
    /// Diff operations (`ghidra.diff.*`).
    pub diff: Diff,
    /// Emulation operations (`ghidra.emulate.*`).
    pub emulate: Emulation,
    /// Patch operations (`ghidra.patch.*`).
    pub patch: Patch,
    /// Script operations (`ghidra.script.*`).
    pub script: Script,
    /// Program/project-file operations (`ghidra.program.*`).
    pub program: Programs,
}

impl Ghidra {
    /// Start building a connection to a bridge.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ghidra_cli::Ghidra;
    /// # async fn demo() -> anyhow::Result<()> {
    /// let ghidra = Ghidra::builder().project("myproj").connect().await?;
    /// # Ok(()) }
    /// ```
    pub fn builder() -> GhidraBuilder {
        // hand back an empty builder to be configured fluently
        GhidraBuilder::default()
    }

    /// Attach to an already-running bridge by port, without managing its
    /// lifecycle (no project path is known, so [`Ghidra::shutdown`] falls back to
    /// a best-effort TCP shutdown).
    ///
    /// # Arguments
    ///
    /// * `port` - The localhost port the bridge is listening on
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ghidra_cli::Ghidra;
    /// # async fn demo() -> anyhow::Result<()> {
    /// let ghidra = Ghidra::connect_to_port(43111).await?;
    /// # Ok(()) }
    /// ```
    #[instrument(name = "Ghidra::connect_to_port", skip_all, err(Debug))]
    pub async fn connect_to_port(port: u16) -> Result<Self> {
        // build a handle with no project/install context
        let ghidra = Self::from_port(port, None, None);
        // verify the bridge actually answers before returning
        if !ghidra.ping().await? {
            anyhow::bail!("No responsive bridge on port {}", port);
        }
        Ok(ghidra)
    }

    /// Assemble a `Ghidra` handle around a known port and optional identity,
    /// with default recovery knobs (auto-recovery on when the project is
    /// known, env-driven long-op timeout).
    ///
    /// # Arguments
    ///
    /// * `port` - The bridge port
    /// * `project_path` - The on-disk project path, when known
    /// * `install_dir` - The Ghidra install directory, when known
    fn from_port(port: u16, project_path: Option<PathBuf>, install_dir: Option<PathBuf>) -> Self {
        // defer to the full constructor with the default knobs
        Self::from_parts(port, project_path, install_dir, true, None)
    }

    /// Assemble a `Ghidra` handle around a known port, optional identity, and
    /// explicit recovery knobs.
    ///
    /// # Arguments
    ///
    /// * `port` - The bridge port
    /// * `project_path` - The on-disk project path, when known
    /// * `install_dir` - The Ghidra install directory, when known
    /// * `auto_recover` - Whether the send path may restart a dead bridge
    /// * `op_timeout` - Optional ceiling on long operations
    fn from_parts(
        port: u16,
        project_path: Option<PathBuf>,
        install_dir: Option<PathBuf>,
        auto_recover: bool,
        op_timeout: Option<Duration>,
    ) -> Self {
        // wrap the shared context in an Arc (the context forces the recovery
        // knob off when no project path is known)
        let inner = Arc::new(GhidraInner::new(
            port,
            project_path,
            install_dir,
            auto_recover,
            op_timeout,
        ));
        Self::from_inner(inner)
    }

    /// Build the facade and all sub-structs from a shared context.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    fn from_inner(inner: Arc<GhidraInner>) -> Self {
        // clone the Arc into each group handle (cheap refcount bumps)
        Self {
            function: Functions::new(inner.clone()),
            string: Strings::new(inner.clone()),
            symbol: Symbols::new(inner.clone()),
            memory: Memory::new(inner.clone()),
            xref: XRefs::new(inner.clone()),
            types: Types::new(inner.clone()),
            comment: Comments::new(inner.clone()),
            find: Find::new(inner.clone()),
            graph: Graph::new(inner.clone()),
            diff: Diff::new(inner.clone()),
            emulate: Emulation::new(inner.clone()),
            patch: Patch::new(inner.clone()),
            script: Script::new(inner.clone()),
            program: Programs::new(inner.clone()),
            inner,
        }
    }

    /// The bridge port this handle is connected to (reflects the newest port
    /// after an auto-recovery restart).
    pub fn port(&self) -> u16 {
        // delegate to the shared context's current port
        self.inner.port()
    }

    /// How many times this handle's auto-recovery transparently restarted a
    /// dead bridge.
    ///
    /// Externally restarted bridges that were merely adopted (port changed but
    /// another process did the restart) are not counted.
    pub fn recovery_count(&self) -> u64 {
        // expose the shared context's recovery counter
        self.inner.recovered.load(Ordering::Relaxed)
    }

    /// How many times this handle's auto-recovery FAILED to restart a dead
    /// bridge (the relaunch itself errored, so the bridge stayed down).
    ///
    /// A non-zero count means the environment could not bring a bridge back
    /// (broken install, resource exhaustion, a poisoned project): callers can
    /// use it to stop paying the full probe-and-relaunch cost on every
    /// subsequent command against a bridge that will not return.
    pub fn failed_recovery_count(&self) -> u64 {
        // expose the shared context's failed-recovery counter
        self.inner.failed_recoveries.load(Ordering::Relaxed)
    }

    /// Probe whether the bridge is responding (bypasses the command lock so a
    /// liveness check isn't blocked behind a long-running operation).
    #[instrument(name = "Ghidra::ping", skip_all, err(Debug))]
    pub async fn ping(&self) -> Result<bool> {
        // send the ping directly on a client for the current port
        self.inner.client().ping().await
    }

    /// Fetch bridge metadata (current program, project name, uptime, program
    /// count). Returned untyped since the shape is diagnostic-only.
    #[instrument(name = "Ghidra::bridge_info", skip_all, err(Debug))]
    pub async fn bridge_info(&self) -> Result<Value> {
        // pass the raw bridge_info payload straight through
        self.inner.send("bridge_info", None).await
    }

    /// Run auto-analysis on the current program (an unbounded operation that
    /// also saves the program).
    #[instrument(name = "Ghidra::analyze", skip_all, err(Debug))]
    pub async fn analyze(&self) -> Result<AnalyzeResult> {
        // drive analysis with the long-op timeout, then decode the summary
        let value = self.inner.send_long("analyze", None).await?;
        extract_obj(value)
    }

    /// Gather program statistics.
    #[instrument(name = "Ghidra::stats", skip_all, err(Debug))]
    pub async fn stats(&self) -> Result<Stats> {
        // the bridge nests stats under a "stats" key; unwrap then decode
        let value = self.inner.send("stats", None).await?;
        extract_nested(value, "stats")
    }

    /// Fetch metadata for the currently open program (alias: [`Self::summary`]).
    #[instrument(name = "Ghidra::info", skip_all, err(Debug))]
    pub async fn info(&self) -> Result<ProgramInfo> {
        // delegate to the program group
        self.program.info().await
    }

    /// Fetch metadata for the currently open program (alias for [`Self::info`]).
    pub async fn summary(&self) -> Result<ProgramInfo> {
        // same payload as `info`, provided for CLI-parity naming
        self.info().await
    }

    /// Switch the bridge to a different program (no-op if already current).
    ///
    /// # Arguments
    ///
    /// * `name` - The program (domain file) name to open
    #[instrument(name = "Ghidra::open_program", skip_all, err(Debug))]
    pub async fn open_program(&self, name: &str) -> Result<()> {
        // ensure the requested program is the active one
        self.ensure_program(name).await
    }

    /// Import a binary into the running bridge, open it, and optionally analyze.
    ///
    /// This targets the bridge this handle is already connected to (the common
    /// "add another binary to an open project" case). To create a brand-new
    /// project from a binary, use [`GhidraBuilder::import`] instead.
    ///
    /// # Arguments
    ///
    /// * `binary` - Path to the binary file on disk
    /// * `program` - Optional explicit program name (defaults to the file name)
    /// * `analyze` - Whether to run auto-analysis after import
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ghidra_cli::Ghidra;
    /// # async fn demo(ghidra: Ghidra) -> anyhow::Result<()> {
    /// let res = ghidra.import("/bin/ls", None, true).await?;
    /// println!("imported {} (analyzed={})", res.program, res.analyzed);
    /// # Ok(()) }
    /// ```
    #[instrument(name = "Ghidra::import", skip_all, err(Debug))]
    pub async fn import(
        &self,
        binary: impl AsRef<Path>,
        program: Option<&str>,
        analyze: bool,
    ) -> Result<ImportResult> {
        // a best-guess import is an import with default options
        self.import_with(binary, program, analyze, &ImportOptions::default())
            .await
    }

    /// Import a binary into the running bridge with a chosen loader, language
    /// and base address, open it, and optionally analyze.
    ///
    /// Default options give the same best-guess import as [`Ghidra::import`].
    ///
    /// # Arguments
    ///
    /// * `binary` - Path to the binary file on disk
    /// * `program` - Optional explicit program name (defaults to the file name)
    /// * `analyze` - Whether to run auto-analysis after import
    /// * `options` - The loader, language and base address to import with
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ghidra_cli::Ghidra;
    /// # use ghidra_cli::models::ImportOptions;
    /// # async fn demo(ghidra: Ghidra) -> anyhow::Result<()> {
    /// let opts = ImportOptions::raw("x86:LE:32:default", 0x1000);
    /// let res = ghidra.import_with("stage.bin", None, true, &opts).await?;
    /// println!("imported {} raw", res.program);
    /// # Ok(()) }
    /// ```
    #[instrument(name = "Ghidra::import_with", skip_all, err(Debug))]
    pub async fn import_with(
        &self,
        binary: impl AsRef<Path>,
        program: Option<&str>,
        analyze: bool,
        options: &ImportOptions,
    ) -> Result<ImportResult> {
        // resolve the path and send the (long-running) import command
        let binary = binary.as_ref();
        let value = self
            .inner
            .send_long("import", Some(import_args(binary, program, options)))
            .await?;

        // determine the program name: explicit override, else what the bridge reported
        let name = program.map(str::to_string).unwrap_or_else(|| {
            value
                .get("program")
                .and_then(|p| p.as_str())
                .unwrap_or("unknown")
                .to_string()
        });

        // open the freshly imported program so later commands target it
        self.program.open(&name).await?;

        // optionally drive analysis as a follow-up long operation
        let analyzed = if analyze {
            self.analyze().await?;
            true
        } else {
            false
        };

        Ok(ImportResult {
            program: name,
            analyzed,
        })
    }

    /// Send a raw command to the bridge and return its untyped `data` payload.
    ///
    /// Escape hatch for capabilities without a typed wrapper (e.g. niche
    /// `find_*`/`diff_*`/`script_*` shapes).
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name
    /// * `args` - Optional JSON arguments object
    #[instrument(name = "Ghidra::command", skip_all, err(Debug))]
    pub async fn command(&self, command: &str, args: Option<Value>) -> Result<Value> {
        // forward verbatim through the serialized send path
        self.inner.send(command, args).await
    }

    /// Stop the bridge process for this handle's project.
    ///
    /// When the project path is known (builder-connected), this runs the full
    /// synchronous teardown (graceful TCP shutdown, PID wait, lock-file cleanup)
    /// once via `spawn_blocking`. When only a port is known
    /// ([`Ghidra::connect_to_port`]), it falls back to a best-effort TCP
    /// `shutdown` command.
    #[instrument(name = "Ghidra::shutdown", skip_all, err(Debug))]
    pub async fn shutdown(&self) -> Result<()> {
        match &self.inner.project_path {
            // full teardown path: reuse the sync stopper off the runtime
            Some(path) => {
                let path = path.clone();
                spawn_blocking(move || bridge::stop_bridge(&path)).await??;
            }
            // port-only path: ask the bridge to shut itself down, best-effort
            None => {
                let _ = self.inner.send("shutdown", None).await;
            }
        }
        Ok(())
    }

    /// Ensure `name` is the bridge's current program, opening it if not.
    ///
    /// # Arguments
    ///
    /// * `name` - The program name that should be active
    async fn ensure_program(&self, name: &str) -> Result<()> {
        // if we can read the current program and it already matches, do nothing
        match self.program.info().await {
            Ok(info) if info.name == name => Ok(()),
            // otherwise (different program, or none loaded) open the requested one
            _ => {
                self.program.open(name).await?;
                Ok(())
            }
        }
    }
}

/// Fluent builder for connecting to (or starting) a bridge.
#[derive(Debug, Clone)]
pub struct GhidraBuilder {
    /// The project name or absolute path.
    project: Option<String>,
    /// The initial program to open, when starting in process mode.
    program: Option<String>,
    /// An explicit Ghidra install directory override.
    ghidra_install: Option<PathBuf>,
    /// An explicit projects directory override (mirrors `--projects-dir`).
    projects_dir: Option<PathBuf>,
    /// Whether the handle may transparently restart a crashed bridge.
    auto_recover: bool,
    /// Optional ceiling on long operations (import/analyze/script).
    op_timeout: Option<Duration>,
    /// The loader, language and base address [`GhidraBuilder::import`] uses.
    import_options: ImportOptions,
}

impl Default for GhidraBuilder {
    /// An empty builder with auto-recovery enabled and the env-driven long-op
    /// timeout.
    fn default() -> Self {
        // auto-recovery defaults ON for builder-connected handles
        Self {
            project: None,
            program: None,
            ghidra_install: None,
            projects_dir: None,
            auto_recover: true,
            op_timeout: None,
            import_options: ImportOptions::default(),
        }
    }
}

impl GhidraBuilder {
    /// Set the project (name resolved via config, or an absolute path).
    ///
    /// # Arguments
    ///
    /// * `project` - The project name or path
    pub fn project<S: Into<String>>(mut self, project: S) -> Self {
        // record the target project
        self.project = Some(project.into());
        self
    }

    /// Set the program to open after connecting.
    ///
    /// # Arguments
    ///
    /// * `program` - The program (domain file) name
    pub fn program<S: Into<String>>(mut self, program: S) -> Self {
        // record the initial program
        self.program = Some(program.into());
        self
    }

    /// Override the Ghidra installation directory (else config/env/auto-detect).
    ///
    /// # Arguments
    ///
    /// * `dir` - The Ghidra install directory
    pub fn ghidra_install<P: Into<PathBuf>>(mut self, dir: P) -> Self {
        // record the install-dir override
        self.ghidra_install = Some(dir.into());
        self
    }

    /// Override the projects directory (mirrors the CLI's `--projects-dir`).
    ///
    /// # Arguments
    ///
    /// * `dir` - The directory under which projects are stored
    pub fn projects_dir<P: Into<PathBuf>>(mut self, dir: P) -> Self {
        // record the projects-dir override
        self.projects_dir = Some(dir.into());
        self
    }

    /// Enable/disable transparent restart of a crashed bridge (default: on).
    ///
    /// When enabled and a command fails with a disconnect, the handle confirms
    /// the bridge process is actually dead (a busy-but-alive bridge is never
    /// respawned), restarts it, re-opens the program that was current, and
    /// retries the command once when it is provably safe to re-execute.
    /// Commands that are not safe to re-execute (import/analyze/scripts/
    /// patches/creates/deletes) instead fail with a downcastable
    /// [`crate::ipc::error::BridgeIpcError::BridgeRestarted`] after the
    /// restart, telling the caller to re-issue them.
    ///
    /// # Arguments
    ///
    /// * `enabled` - Whether to self-heal on bridge crashes
    pub fn auto_recover(mut self, enabled: bool) -> Self {
        // record the auto-recovery knob
        self.auto_recover = enabled;
        self
    }

    /// Cap how long long operations (import/analyze/script) may wait for the
    /// bridge's response (default: unset, honoring `GHIDRA_CLI_OP_TIMEOUT`,
    /// which means unbounded when that is unset too).
    ///
    /// # Arguments
    ///
    /// * `timeout` - The ceiling on a long operation's response wait
    pub fn op_timeout(mut self, timeout: Duration) -> Self {
        // record the long-op ceiling
        self.op_timeout = Some(timeout);
        self
    }

    /// Choose the loader, language and base address [`GhidraBuilder::import`]
    /// imports with (default: Ghidra's best guess from the file's header).
    ///
    /// # Arguments
    ///
    /// * `options` - The import options to use
    pub fn import_options(mut self, options: ImportOptions) -> Self {
        // record the options every import case passes on
        self.import_options = options;
        self
    }

    /// Connect to the project's bridge, starting it if needed, and open the
    /// configured program (if any). The project must already exist on disk; to
    /// create one from a binary use [`GhidraBuilder::import`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ghidra_cli::Ghidra;
    /// # async fn demo() -> anyhow::Result<()> {
    /// let ghidra = Ghidra::builder()
    ///     .project("myproj")
    ///     .program("sample_binary")
    ///     .connect()
    ///     .await?;
    /// # Ok(()) }
    /// ```
    #[instrument(name = "GhidraBuilder::connect", skip_all, err(Debug))]
    pub async fn connect(self) -> Result<Ghidra> {
        // resolve project path + install dir from the builder + config
        let config = load_config(self.projects_dir.as_deref())?;
        let project_path = resolve_project_path(self.project.as_deref(), &config)?;
        let install = resolve_install(self.ghidra_install.as_deref(), &config)?;

        // pick the launch mode: open a specific program, else just the project
        let program = self.program.clone();
        let mode = match &program {
            Some(p) => BridgeStartMode::Process {
                program_name: p.clone(),
            },
            None => BridgeStartMode::Project,
        };

        // ensure the bridge is running (one spawn_blocking off the runtime)
        let pp = project_path.clone();
        let idir = install.clone();
        let port =
            spawn_blocking(move || bridge::ensure_bridge_running(&pp, &idir, mode)).await??;

        // build the handle (with the builder's recovery knobs) and verify the
        // bridge answers
        let ghidra = Ghidra::from_parts(
            port,
            Some(project_path),
            Some(install),
            self.auto_recover,
            self.op_timeout,
        );
        if !ghidra.ping().await? {
            anyhow::bail!("Bridge started but is not responding on port {}", port);
        }

        // switch to the requested program if it isn't already current
        if let Some(p) = program {
            ghidra.ensure_program(&p).await?;
        }
        Ok(ghidra)
    }

    /// Import a binary into the project, creating the project if it does not yet
    /// exist, then return a connected handle plus the import result.
    ///
    /// Mirrors the CLI's three-case import flow: import into a running bridge;
    /// start (project mode) then import into an existing project; or bootstrap a
    /// brand-new project via a clean one-shot import before starting the
    /// persistent bridge in process mode. Every case imports with the
    /// options from [`GhidraBuilder::import_options`].
    ///
    /// # Arguments
    ///
    /// * `binary` - Path to the binary file on disk
    /// * `analyze` - Whether to run auto-analysis after import
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ghidra_cli::Ghidra;
    /// # async fn demo() -> anyhow::Result<()> {
    /// let (ghidra, res) = Ghidra::builder()
    ///     .project("fresh")
    ///     .import("/bin/ls", true)
    ///     .await?;
    /// println!("created program {}", res.program);
    /// # Ok(()) }
    /// ```
    #[instrument(name = "GhidraBuilder::import", skip_all, err(Debug))]
    pub async fn import(
        self,
        binary: impl AsRef<Path>,
        analyze: bool,
    ) -> Result<(Ghidra, ImportResult)> {
        // validate inputs and resolve project/install context up front
        let binary = binary.as_ref().to_path_buf();
        if !binary.exists() {
            anyhow::bail!("Binary not found: {}", binary.display());
        }
        let config = load_config(self.projects_dir.as_deref())?;
        let project_path = resolve_project_path(self.project.as_deref(), &config)?;
        let install = resolve_install(self.ghidra_install.as_deref(), &config)?;
        let requested = self.program.clone();
        let options = self.import_options.clone();

        // CASE 1: a bridge is already running -> TCP import into it
        if let Some(port) = bridge::is_bridge_running(&project_path) {
            let ghidra = Ghidra::from_parts(
                port,
                Some(project_path),
                Some(install),
                self.auto_recover,
                self.op_timeout,
            );
            let result = ghidra
                .import_with(&binary, requested.as_deref(), analyze, &options)
                .await?;
            return Ok((ghidra, result));
        }

        // CASE 2: the project exists but no bridge -> start (project mode), import
        if project_exists(&project_path) {
            let pp = project_path.clone();
            let idir = install.clone();
            let port = spawn_blocking(move || {
                bridge::ensure_bridge_running(&pp, &idir, BridgeStartMode::Project)
            })
            .await??;
            let ghidra = Ghidra::from_parts(
                port,
                Some(project_path),
                Some(install),
                self.auto_recover,
                self.op_timeout,
            );
            let result = ghidra
                .import_with(&binary, requested.as_deref(), analyze, &options)
                .await?;
            return Ok((ghidra, result));
        }

        // CASE 3: brand-new project -> one-shot import creates+commits it, then
        // start the persistent bridge in process mode against that program
        let pp = project_path.clone();
        let idir = install.clone();
        let bin = binary.clone();
        let program_name =
            spawn_blocking(move || bridge::import_oneshot_with(&pp, &bin, &idir, &options))
                .await??;

        let pp2 = project_path.clone();
        let idir2 = install.clone();
        let name2 = program_name.clone();
        let port = spawn_blocking(move || {
            bridge::ensure_bridge_running(
                &pp2,
                &idir2,
                BridgeStartMode::Process {
                    program_name: name2,
                },
            )
        })
        .await??;

        // connect, open the committed program, and optionally analyze
        let ghidra = Ghidra::from_parts(
            port,
            Some(project_path),
            Some(install),
            self.auto_recover,
            self.op_timeout,
        );
        ghidra.program.open(&program_name).await?;
        let analyzed = if analyze {
            ghidra.analyze().await?;
            true
        } else {
            false
        };
        Ok((
            ghidra,
            ImportResult {
                program: program_name,
                analyzed,
            },
        ))
    }
}

// --- Envelope decoding helpers (shared by the group sub-structs) ---

/// Deserialize a whole `data` payload into a typed value.
///
/// # Arguments
///
/// * `value` - The bridge `data` payload
pub(crate) fn extract_obj<T: DeserializeOwned>(value: Value) -> Result<T> {
    // straight typed decode of the payload object
    Ok(serde_json::from_value(value)?)
}

/// Deserialize the object nested under `key` into a typed value.
///
/// # Arguments
///
/// * `value` - The bridge `data` payload
/// * `key` - The key whose nested object should be decoded
pub(crate) fn extract_nested<T: DeserializeOwned>(value: Value, key: &str) -> Result<T> {
    // pull the nested object out (or bail if it's missing/mistyped)
    match value {
        Value::Object(mut map) => match map.remove(key) {
            Some(inner) => Ok(serde_json::from_value(inner)?),
            None => anyhow::bail!("Response missing expected key '{}'", key),
        },
        other => anyhow::bail!("Expected object with key '{}', got {}", key, other),
    }
}

/// Deserialize the array under `key` (or a bare array payload) into `Vec<T>`.
///
/// # Arguments
///
/// * `value` - The bridge `data` payload (an envelope object, or a bare array)
/// * `key` - The envelope key holding the array (e.g. `functions`)
pub(crate) fn extract_list<T: DeserializeOwned>(value: Value, key: &str) -> Result<Vec<T>> {
    // locate the array: either the payload itself, or the named envelope key
    let arr = match value {
        // already an array — use it directly
        Value::Array(arr) => arr,
        // envelope object — pull out the named array key
        Value::Object(mut map) => match map.remove(key) {
            Some(Value::Array(arr)) => arr,
            Some(other) => anyhow::bail!("Expected array at key '{}', got {}", key, other),
            None => anyhow::bail!("Response missing expected array key '{}'", key),
        },
        other => anyhow::bail!("Expected object or array, got {}", other),
    };

    // decode each element into the target type
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(serde_json::from_value(item)?);
    }
    Ok(out)
}

/// Decode a batch mutation's per-item results and check they cover the request.
///
/// The bridge answers one row per item, in request order; a reply with a
/// different count or order is refused rather than misattributed.
///
/// # Arguments
///
/// * `value` - The bridge `data` payload (`{results: [...]}`)
/// * `expected` - How many items the request sent
pub(crate) fn extract_batch(
    value: Value,
    expected: usize,
) -> Result<Vec<crate::models::BatchItemResult>> {
    // decode the rows under the results envelope
    let results: Vec<crate::models::BatchItemResult> = extract_list(value, "results")?;
    // every item must have exactly one row, in order
    if results.len() != expected {
        anyhow::bail!(
            "batch reply has {} results for {} items",
            results.len(),
            expected
        );
    }
    if let Some((position, row)) = results
        .iter()
        .enumerate()
        .find(|(position, row)| row.index != *position)
    {
        anyhow::bail!(
            "batch reply row {} is for item {}, out of order",
            position,
            row.index
        );
    }
    Ok(results)
}

// --- Config/project resolution (mirrors the CLI's helpers) ---

/// Load config, applying an optional projects-dir override onto the config.
///
/// # Arguments
///
/// * `projects_dir` - Optional override for `ghidra_project_dir`
fn load_config(projects_dir: Option<&Path>) -> Result<Config> {
    // load the persisted config from disk (or defaults)
    let mut config = Config::load()?;
    // apply the in-process projects-dir override, when provided
    if let Some(dir) = projects_dir {
        config.ghidra_project_dir = Some(dir.to_path_buf());
    }
    Ok(config)
}

/// Resolve a project name/path to its absolute on-disk path.
///
/// # Arguments
///
/// * `project` - The project name or absolute path (falls back to the default)
/// * `config` - The loaded configuration
fn resolve_project_path(project: Option<&str>, config: &Config) -> Result<PathBuf> {
    // pick the explicit project, else the configured default, else error
    let project_name = project
        .map(str::to_string)
        .or_else(|| config.default_project.clone())
        .ok_or_else(|| anyhow::anyhow!("No project specified and no default project configured"))?;

    // resolve the directory that holds projects
    let project_dir = config.get_project_dir()?;

    // absolute names are used verbatim; relative names join the projects dir
    if PathBuf::from(&project_name).is_absolute() {
        Ok(PathBuf::from(project_name))
    } else {
        Ok(project_dir.join(project_name))
    }
}

/// Resolve the Ghidra install directory (explicit override > config > env).
///
/// # Arguments
///
/// * `explicit` - An explicit install-dir override, when provided
/// * `config` - The loaded configuration
fn resolve_install(explicit: Option<&Path>, config: &Config) -> Result<PathBuf> {
    // prefer the explicit override, then the config field, then env/auto-detect
    explicit
        .map(Path::to_path_buf)
        .or_else(|| config.ghidra_install_dir.clone())
        .or_else(|| config.get_ghidra_install_dir().ok())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Ghidra installation directory not configured. Run 'ghidra setup' first."
            )
        })
}

/// Stop the bridge for a project if one is currently running.
///
/// Resolves the project's on-disk path exactly like
/// [`GhidraBuilder::connect`]/[`GhidraBuilder::import`] do (the persisted
/// config, the optional projects-dir override, and the `GHIDRA_PROJECT_DIR`
/// environment variable), so the discovery files probed are the same ones a
/// bridge started through this crate would have written. A missing or dead
/// bridge is not an error: the function simply reports that nothing was
/// stopped.
///
/// This is synchronous (file probes plus bounded process waits); async
/// callers should wrap it in `tokio::task::spawn_blocking`.
///
/// # Arguments
///
/// * `projects_dir` - Optional override for the configured projects directory
/// * `project` - The project name (or absolute project path) whose bridge to stop
///
/// # Examples
///
/// ```no_run
/// # fn demo() -> anyhow::Result<()> {
/// let stopped = ghidra_cli::client::stop_bridge_if_running(None, "myproj")?;
/// println!("stopped a running bridge: {stopped}");
/// # Ok(()) }
/// ```
#[instrument(skip_all, err(Debug))]
pub fn stop_bridge_if_running(projects_dir: Option<&Path>, project: &str) -> Result<bool> {
    // resolve the project path through the same config/env logic the
    // connect/import paths use, so we probe the discovery files a live
    // bridge actually wrote
    let config = load_config(projects_dir)?;
    let project_path = resolve_project_path(Some(project), &config)?;
    // a bridge counts as running only when its port/pid files name a live,
    // connectable process; anything else means there is nothing to stop
    if bridge::is_bridge_running(&project_path).is_none() {
        return Ok(false);
    }
    // stop the live bridge: graceful TCP shutdown first, then escalating
    // signals, then discovery-file cleanup
    bridge::stop_bridge(&project_path)?;
    Ok(true)
}

/// The bridge `import` command's JSON arguments.
///
/// Only the options that are set are sent, so a best-guess import sends the
/// same arguments as a bridge that predates the options.
///
/// # Arguments
///
/// * `binary` - Path to the binary file on disk
/// * `program` - Optional explicit program name
/// * `options` - The loader, language and base address to import with
fn import_args(binary: &Path, program: Option<&str>, options: &ImportOptions) -> Value {
    // the path and requested name are always sent
    let mut args = json!({
        "binary_path": binary.to_string_lossy(),
        "program": program,
    });
    // add each set option under the key the bridge's handleImport reads
    let map = args
        .as_object_mut()
        .expect("import args are built as an object");
    if let Some(loader) = &options.loader {
        map.insert("loader".to_string(), json!(loader));
    }
    if let Some(language) = &options.language {
        map.insert("language".to_string(), json!(language));
    }
    if let Some(compiler) = &options.compiler {
        map.insert("compiler".to_string(), json!(compiler));
    }
    if let Some(base) = options.base_hex() {
        map.insert("base".to_string(), json!(base));
    }
    args
}

/// Whether a Ghidra project already exists on disk for the given path.
///
/// analyzeHeadless materializes a project as sibling `<name>.gpr`/`<name>.rep`
/// artifacts (not a `<name>` directory); either marks an existing project.
///
/// # Arguments
///
/// * `project_path` - The `<parent>/<name>` project path
fn project_exists(project_path: &Path) -> bool {
    // check for either sibling artifact next to the project path
    match (project_path.file_name(), project_path.parent()) {
        (Some(name), Some(parent)) => {
            let name = name.to_string_lossy();
            parent.join(format!("{}.gpr", name)).exists()
                || parent.join(format!("{}.rep", name)).exists()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;

    /// A best-guess import sends only the path and program name.
    #[test]
    fn import_args_best_guess_sends_no_options() {
        // default options add no keys to the bridge arguments
        let args = import_args(Path::new("/tmp/a.bin"), None, &ImportOptions::default());
        assert_eq!(args, json!({"binary_path": "/tmp/a.bin", "program": null}));
    }

    /// A raw import sends the loader, language and hex base the bridge reads.
    #[test]
    fn import_args_raw_sends_loader_language_and_base() {
        // every set option lands under its handleImport key
        let opts = ImportOptions {
            compiler: Some("windows".to_string()),
            ..ImportOptions::raw("x86:LE:64:default", 0x1_8000_0000)
        };
        let args = import_args(Path::new("/tmp/s.bin"), Some("stage"), &opts);
        assert_eq!(
            args,
            json!({
                "binary_path": "/tmp/s.bin",
                "program": "stage",
                "loader": "BinaryLoader",
                "language": "x86:LE:64:default",
                "compiler": "windows",
                "base": "0x180000000",
            })
        );
    }

    /// The builder carries its import options, defaulting to a best guess.
    #[test]
    fn builder_records_import_options() {
        // an untouched builder imports by best guess
        assert!(GhidraBuilder::default().import_options.is_best_guess());
        // a set option is kept for every import case
        let opts = ImportOptions::raw("MIPS:BE:32:default", 0x8000_0000);
        let builder = GhidraBuilder::default().import_options(opts.clone());
        assert_eq!(builder.import_options, opts);
    }

    /// RAII guard that fakes a bridge's discovery files for a scratch project
    /// and removes them on drop (even when the test panics).
    struct FakeBridgeFiles {
        /// The scratch project path the files are keyed to
        project: PathBuf,
    }

    impl FakeBridgeFiles {
        /// Write port/PID discovery files for a scratch project.
        ///
        /// # Arguments
        ///
        /// * `project` - The scratch project path (unique per test)
        /// * `port` - The port to record
        /// * `pid` - The pid to record (the test process's own pid = alive)
        fn new(project: &Path, port: u16, pid: u32) -> Self {
            // write the discovery files exactly where the bridge would
            let port_file = bridge::port_file_path(project).expect("port file path");
            let pid_file = bridge::pid_file_path(project).expect("pid file path");
            std::fs::write(&port_file, port.to_string()).expect("write port file");
            std::fs::write(&pid_file, pid.to_string()).expect("write pid file");
            Self {
                project: project.to_path_buf(),
            }
        }

        /// Remove the discovery files without waiting for drop.
        fn remove(&self) {
            // best-effort removal of both files
            if let Ok(path) = bridge::port_file_path(&self.project) {
                let _ = std::fs::remove_file(path);
            }
            if let Ok(path) = bridge::pid_file_path(&self.project) {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    impl Drop for FakeBridgeFiles {
        /// Clean the fake discovery files up on scope exit.
        fn drop(&mut self) {
            self.remove();
        }
    }

    /// Spawn a fake bridge server whose per-connection behavior is scripted by
    /// connection index; returns its port.
    ///
    /// # Arguments
    ///
    /// * `handler` - Called with (connection index, stream) for each accept
    fn fake_bridge(handler: impl Fn(usize, std::net::TcpStream) + Send + 'static) -> u16 {
        // bind an ephemeral listener and serve connections forever (the
        // thread dies with the test process)
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let count = AtomicUsize::new(0);
            for stream in listener.incoming().flatten() {
                let idx = count.fetch_add(1, Ordering::SeqCst);
                handler(idx, stream);
            }
        });
        port
    }

    /// Read one request line and answer it with a success envelope.
    ///
    /// # Arguments
    ///
    /// * `stream` - The accepted connection
    fn answer_success(stream: std::net::TcpStream) {
        // read the single request line
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        // answer with a generic success payload
        let mut stream = stream;
        let _ =
            stream.write_all(b"{\"status\":\"success\",\"data\":{\"programs\":[],\"count\":0}}\n");
    }

    /// A unique scratch project path for a test (never created on disk; only
    /// its hash matters for the discovery-file names).
    ///
    /// # Arguments
    ///
    /// * `tag` - A per-test tag to keep hashes distinct
    fn scratch_project(tag: &str) -> PathBuf {
        // include the pid so concurrent test processes never collide
        PathBuf::from(format!(
            "/tmp/ghidra-cli-recovery-unit-{}-{}",
            std::process::id(),
            tag
        ))
    }

    /// Build a recovery-enabled inner context for the fake-bridge tests.
    ///
    /// # Arguments
    ///
    /// * `port` - The port the first attempt should target
    /// * `project` - The scratch project path
    fn recovery_inner(port: u16, project: &Path) -> GhidraInner {
        // a bogus install dir is fine for tests that never reach a restart
        GhidraInner::new(
            port,
            Some(project.to_path_buf()),
            Some(PathBuf::from("/nonexistent-ghidra-install")),
            true,
            None,
        )
    }

    /// The allowlist admits read-only queries and idempotent mutations.
    #[test]
    fn retry_safe_admits_reads_and_idempotent_mutations() {
        // read-only queries
        assert!(retry_safe("list_functions"));
        assert!(retry_safe("decompile"));
        assert!(retry_safe("stats"));
        assert!(retry_safe("program_info"));
        // idempotent mutations
        assert!(retry_safe("rename_function"));
        assert!(retry_safe("comment_set"));
        assert!(retry_safe("function_set_signature"));
        assert!(retry_safe("type_apply"));
        assert!(retry_safe("open_program"));
    }

    /// A batch reply decodes one row per item and refuses short or reordered replies.
    #[test]
    fn extract_batch_checks_rows_cover_the_request() {
        use crate::models::BatchStatus;
        // a full, ordered reply decodes every row
        let reply = serde_json::json!({"results": [
            {"index": 0, "status": "renamed", "address": "00401000"},
            {"index": 1, "status": "unchanged", "address": "00401010"},
            {"index": 2, "status": "failed", "error": "no function starts at 00401020"}
        ]});
        let rows = extract_batch(reply, 3).expect("full reply");
        assert_eq!(rows[0].status, BatchStatus::Renamed);
        assert_eq!(rows[1].status, BatchStatus::Unchanged);
        assert_eq!(rows[2].status, BatchStatus::Failed);
        assert_eq!(rows[2].address, None);
        assert!(rows[2]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("no function"));
        // a reply missing a row is refused
        let short = serde_json::json!({"results": [{"index": 0, "status": "set"}]});
        assert!(extract_batch(short, 2).is_err());
        // a reply out of order is refused
        let swapped = serde_json::json!({"results": [
            {"index": 1, "status": "set"},
            {"index": 0, "status": "set"}
        ]});
        assert!(extract_batch(swapped, 2).is_err());
        // an unknown status is refused
        let odd = serde_json::json!({"results": [{"index": 0, "status": "maybe"}]});
        assert!(extract_batch(odd, 1).is_err());
    }

    /// The allowlist excludes everything expensive or non-idempotent.
    #[test]
    fn retry_safe_excludes_unsafe_commands() {
        // expensive / arbitrary side effects
        assert!(!retry_safe("import"));
        assert!(!retry_safe("analyze"));
        assert!(!retry_safe("script_run"));
        assert!(!retry_safe("script_java"));
        assert!(!retry_safe("script_python"));
        assert!(!retry_safe("batch"));
        assert!(!retry_safe("rename_function_batch"));
        assert!(!retry_safe("symbol_rename_batch"));
        assert!(!retry_safe("comment_set_batch"));
        // byte-level writes
        assert!(!retry_safe("patch_bytes"));
        assert!(!retry_safe("patch_nop"));
        assert!(!retry_safe("write_memory"));
        // creates/deletes
        assert!(!retry_safe("create_function"));
        assert!(!retry_safe("delete_function"));
        assert!(!retry_safe("symbol_create"));
        assert!(!retry_safe("type_add_field"));
        assert!(!retry_safe("program_delete"));
        // lifecycle
        assert!(!retry_safe("shutdown"));
        // unknown commands never retry
        assert!(!retry_safe("made_up_command"));
    }

    /// A fresh handle reports zero recoveries.
    #[test]
    fn recovery_count_starts_at_zero() {
        // the dummy context has performed no recoveries
        let ghidra = Ghidra::from_inner(GhidraInner::dummy());
        assert_eq!(ghidra.recovery_count(), 0);
    }

    /// A busy (alive but unresponsive) bridge is never respawned: the command
    /// fails with the busy context and no restart is attempted.
    #[tokio::test]
    async fn busy_bridge_is_not_respawned() {
        // the fake bridge accepts and closes every connection without a
        // response: the command sees EOF, and the status ping fails too, so
        // with a live pid the status is Unresponsive
        let port = fake_bridge(|_, stream| drop(stream));
        let project = scratch_project("busy");
        let _files = FakeBridgeFiles::new(&project, port, std::process::id());
        let inner = recovery_inner(port, &project);

        // the command must fail, flagged as busy, with no restart attempted
        let err = inner
            .send("list_programs", None)
            .await
            .expect_err("busy bridge should fail the command");
        let text = format!("{:#}", err);
        assert!(
            text.contains("alive but not responding (busy); not restarting"),
            "unexpected error: {text}"
        );
        // no recovery was performed or counted
        assert_eq!(inner.recovered.load(Ordering::Relaxed), 0);
        // the port was not changed
        assert_eq!(inner.port(), port);
    }

    /// A transient same-port fault (first connection dropped, bridge healthy
    /// after) is retried once for a retry-safe command, without counting a
    /// recovery or changing ports.
    #[tokio::test]
    async fn transient_same_port_fault_retries_safe_command() {
        // connection 0 (the command) is dropped; connections 1+ (the status
        // ping and the retry) are answered
        let port = fake_bridge(|idx, stream| {
            if idx == 0 {
                drop(stream);
            } else {
                answer_success(stream);
            }
        });
        let project = scratch_project("transient");
        let _files = FakeBridgeFiles::new(&project, port, std::process::id());
        let inner = recovery_inner(port, &project);

        // the retry-safe command must transparently succeed on the retry
        let value = inner
            .send("list_programs", None)
            .await
            .expect("transient fault should be retried");
        assert_eq!(value["count"], json!(0));
        // nothing was restarted: same port, no recovery counted
        assert_eq!(inner.port(), port);
        assert_eq!(inner.recovered.load(Ordering::Relaxed), 0);
    }

    /// When the bridge reappears on a different port (someone else restarted
    /// it), the handle adopts the new port and retries a safe command there.
    #[tokio::test]
    async fn externally_restarted_bridge_is_adopted() {
        // the "new" bridge answers everything; the handle still points at a
        // dead port from the old incarnation
        let new_port = fake_bridge(|_, stream| answer_success(stream));
        let dead = TcpListener::bind("127.0.0.1:0").expect("bind");
        let dead_port = dead.local_addr().expect("addr").port();
        drop(dead);

        let project = scratch_project("adopt");
        let _files = FakeBridgeFiles::new(&project, new_port, std::process::id());
        let inner = recovery_inner(dead_port, &project);

        // the safe command must succeed against the adopted port
        let value = inner
            .send("list_programs", None)
            .await
            .expect("adopted bridge should serve the retry");
        assert_eq!(value["count"], json!(0));
        // the port was adopted; adoption is not OUR recovery, so the counter
        // stays at zero
        assert_eq!(inner.port(), new_port);
        assert_eq!(inner.recovered.load(Ordering::Relaxed), 0);
    }

    /// A non-retry-safe command is NOT replayed after a restart was adopted;
    /// it fails with the downcastable `BridgeRestarted` marker instead.
    #[tokio::test]
    async fn unsafe_command_returns_bridge_restarted_marker() {
        // same adoption setup, but the in-flight command is `analyze`
        let new_port = fake_bridge(|_, stream| answer_success(stream));
        let dead = TcpListener::bind("127.0.0.1:0").expect("bind");
        let dead_port = dead.local_addr().expect("addr").port();
        drop(dead);

        let project = scratch_project("unsafe");
        let _files = FakeBridgeFiles::new(&project, new_port, std::process::id());
        let inner = recovery_inner(dead_port, &project);

        // the long op must fail with the typed restart marker, not a retry
        let err = inner
            .send_long("analyze", None)
            .await
            .expect_err("analyze must not be blind-retried");
        let typed = err
            .downcast_ref::<BridgeIpcError>()
            .expect("should downcast to BridgeIpcError");
        assert!(
            matches!(typed, BridgeIpcError::BridgeRestarted { command } if command == "analyze"),
            "unexpected typed error: {typed:?}"
        );
        // the new port was still adopted so a re-issue goes to the live bridge
        assert_eq!(inner.port(), new_port);
    }

    /// Contention is exempt only within the grace streak; a never-freeing
    /// lock still counts, and real failures count immediately.
    #[test]
    fn contention_grace_is_bounded() {
        let inner = GhidraInner::dummy();
        let contended =
            || anyhow::Error::new(bridge::StartupLockContended).context("while restarting");
        // the first two consecutive timeouts are exempt
        inner.note_restart_failure(&contended());
        inner.note_restart_failure(&contended());
        assert_eq!(inner.failed_recoveries.load(Ordering::Relaxed), 0);
        // the third and every further timeout count: the lock is not healing
        inner.note_restart_failure(&contended());
        inner.note_restart_failure(&contended());
        assert_eq!(inner.failed_recoveries.load(Ordering::Relaxed), 2);
        // a non-contention failure counts immediately and resets the streak,
        // so a later lone timeout is exempt again
        inner.lock_contended_streak.store(0, Ordering::Relaxed);
        inner.failed_recoveries.store(0, Ordering::Relaxed);
        inner.note_restart_failure(&anyhow::anyhow!("install dir missing"));
        assert_eq!(inner.failed_recoveries.load(Ordering::Relaxed), 1);
        inner.note_restart_failure(&contended());
        assert_eq!(inner.failed_recoveries.load(Ordering::Relaxed), 1);
    }

    /// Startup-lock contention keeps its typed marker through context chains,
    /// so the failed-recovery counter can exempt it.
    #[test]
    fn lock_contention_classifies_through_context() {
        // the exact shape acquire_startup_lock surfaces, plus caller context
        let contended =
            anyhow::Error::new(bridge::StartupLockContended).context("while restarting");
        assert!(contended
            .downcast_ref::<bridge::StartupLockContended>()
            .is_some());
        // a genuine relaunch failure carries no marker and must still count
        let broken = anyhow::anyhow!("Ghidra install dir missing");
        assert!(broken
            .downcast_ref::<bridge::StartupLockContended>()
            .is_none());
    }

    /// A dead bridge whose restart fails surfaces the restart failure (with
    /// the original fault chained) rather than hanging or panicking.
    #[tokio::test]
    async fn failed_restart_reports_both_errors() {
        // no discovery files at all: the status probe reports Stopped, and the
        // bogus install dir makes the relaunch fail fast
        let dead = TcpListener::bind("127.0.0.1:0").expect("bind");
        let dead_port = dead.local_addr().expect("addr").port();
        drop(dead);
        let project = scratch_project("deadrestart");
        let inner = recovery_inner(dead_port, &project);

        // the command must fail with the restart-failure context
        let err = inner
            .send("list_programs", None)
            .await
            .expect_err("restart against a bogus install must fail");
        let text = format!("{:#}", err);
        assert!(
            text.contains("automatic restart failed"),
            "unexpected error: {text}"
        );
        // a failed restart is not a recovery, but it IS counted as a failed
        // one so callers can stop paying for relaunches that keep failing
        assert_eq!(inner.recovered.load(Ordering::Relaxed), 0);
        assert_eq!(inner.failed_recoveries.load(Ordering::Relaxed), 1);
        // every further command against the dead bridge pays and counts again
        inner
            .send("list_programs", None)
            .await
            .expect_err("the bridge is still dead");
        assert_eq!(inner.failed_recoveries.load(Ordering::Relaxed), 2);
    }

    /// The current-program tracker follows open/close/delete/info traffic.
    #[tokio::test]
    async fn program_tracker_follows_commands() {
        // a context that never performs I/O in this test
        let inner = GhidraInner::dummy();

        // open_program records its argument
        inner
            .track_program(
                "open_program",
                Some(&json!({"program": "a.bin"})),
                &json!({}),
            )
            .await;
        assert_eq!(inner.current_program.lock().await.as_deref(), Some("a.bin"));

        // program_info self-corrects the tracker from the payload
        inner
            .track_program("program_info", None, &json!({"name": "b.bin"}))
            .await;
        assert_eq!(inner.current_program.lock().await.as_deref(), Some("b.bin"));

        // deleting a different program leaves the tracker alone
        inner
            .track_program(
                "program_delete",
                Some(&json!({"program": "a.bin"})),
                &json!({}),
            )
            .await;
        assert_eq!(inner.current_program.lock().await.as_deref(), Some("b.bin"));

        // deleting the tracked program empties it
        inner
            .track_program(
                "program_delete",
                Some(&json!({"program": "b.bin"})),
                &json!({}),
            )
            .await;
        assert!(inner.current_program.lock().await.is_none());

        // close empties it too
        inner
            .track_program(
                "open_program",
                Some(&json!({"program": "c.bin"})),
                &json!({}),
            )
            .await;
        inner.track_program("program_close", None, &json!({})).await;
        assert!(inner.current_program.lock().await.is_none());
    }

    /// With no discovery files at all, stop-if-running stops nothing.
    #[test]
    fn stop_bridge_if_running_reports_nothing_to_stop() {
        // an absolute project path is used verbatim by the resolver, so this
        // test is immune to the GHIDRA_PROJECT_DIR environment variable
        let project = scratch_project("stopif-none");
        // no port/pid files exist for this project, so nothing is running
        let stopped = stop_bridge_if_running(None, project.to_str().expect("utf8 path"))
            .expect("probing a bridge-less project should succeed");
        assert!(!stopped, "no bridge existed, so none should be stopped");
    }

    /// A live bridge found through its discovery files is stopped and reported.
    #[cfg(unix)]
    #[test]
    fn stop_bridge_if_running_stops_a_live_bridge() {
        use std::os::unix::process::CommandExt;
        // stand in for the JVM with a sleeper in its OWN process group, so
        // even the force-kill fallback can never signal the test runner
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .expect("spawn sleeper");
        let pid = child.id();
        // the fake bridge answers requests and "exits" (kills the sleeper) on
        // the shutdown command, like a real bridge honoring a graceful stop
        let victim = std::sync::Arc::new(std::sync::Mutex::new(Some(pid)));
        let killer = std::sync::Arc::clone(&victim);
        let port = fake_bridge(move |_, stream| {
            // read the request line; the liveness probe sends nothing
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            if !line.is_empty() {
                // a real command arrived: die like a shut-down bridge would
                if let Some(pid) = killer.lock().expect("victim lock").take() {
                    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
                }
                let mut stream = stream;
                let _ = stream.write_all(b"{\"status\":\"success\",\"data\":{}}\n");
            }
        });
        // publish the fake bridge through real discovery files (absolute
        // project path keeps the resolver off the config/env entirely)
        let project = scratch_project("stopif-live");
        let files = FakeBridgeFiles::new(&project, port, pid);
        // the live bridge must be found and stopped
        let stopped = stop_bridge_if_running(None, project.to_str().expect("utf8 path"))
            .expect("stopping a live bridge should succeed");
        assert!(stopped, "a running bridge should be reported as stopped");
        // the stop also cleaned the discovery files, so a re-probe is a no-op
        assert!(bridge::is_bridge_running(&project).is_none());
        let stopped_again = stop_bridge_if_running(None, project.to_str().expect("utf8 path"))
            .expect("re-probing after the stop should succeed");
        assert!(
            !stopped_again,
            "the second stop should find nothing running"
        );
        // reap the sleeper (already killed) and drop the file guard
        let _ = child.wait();
        drop(files);
    }
}
