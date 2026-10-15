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
use std::sync::Arc;

use anyhow::Result;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::task::spawn_blocking;
use tracing::instrument;

use crate::config::Config;
use crate::ghidra::bridge::{self, BridgeStartMode};
use crate::ipc::async_client::AsyncBridgeClient;
use crate::models::{AnalyzeResult, ImportResult, ProgramInfo, Stats};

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

/// Shared, reference-counted context behind every [`Ghidra`] sub-struct.
///
/// Holds the async wire client, the command serialization lock, and the project
/// identity needed to shut the bridge down cleanly.
pub(crate) struct GhidraInner {
    /// The async TCP client bound to the bridge's port.
    client: AsyncBridgeClient,
    /// Serializes commands so only one is in flight (the bridge is serial).
    cmd_lock: Mutex<()>,
    /// The on-disk project path, when known (enables full `shutdown` cleanup).
    project_path: Option<PathBuf>,
    /// The Ghidra install dir, when known (retained for parity/diagnostics).
    #[allow(dead_code)]
    install_dir: Option<PathBuf>,
}

impl GhidraInner {
    /// Build a new shared context.
    ///
    /// # Arguments
    ///
    /// * `client` - The async wire client bound to the bridge port
    /// * `project_path` - The on-disk project path, when known
    /// * `install_dir` - The Ghidra install directory, when known
    fn new(
        client: AsyncBridgeClient,
        project_path: Option<PathBuf>,
        install_dir: Option<PathBuf>,
    ) -> Self {
        // initialize with an unlocked command mutex
        Self {
            client,
            cmd_lock: Mutex::new(()),
            project_path,
            install_dir,
        }
    }

    /// Send a short command, serialized behind the command lock.
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name
    /// * `args` - Optional JSON arguments object
    pub(crate) async fn send(&self, command: &str, args: Option<Value>) -> Result<Value> {
        // hold the lock for the whole round-trip so commands never interleave
        let _guard = self.cmd_lock.lock().await;
        // issue the request over the async client
        self.client.send_command(command, args).await
    }

    /// Send a long-running command (import/analyze) with the unbounded op
    /// timeout, serialized behind the command lock.
    ///
    /// # Arguments
    ///
    /// * `command` - The bridge command name
    /// * `args` - Optional JSON arguments object
    pub(crate) async fn send_long(&self, command: &str, args: Option<Value>) -> Result<Value> {
        // hold the lock across the (potentially very long) operation
        let _guard = self.cmd_lock.lock().await;
        // use the env-configurable long-op timeout (default unbounded)
        self.client
            .send_command_with_timeout(command, args, crate::ipc::async_client::long_op_timeout())
            .await
    }

    /// Build a dummy shared context for the group unit tests.
    ///
    /// Targets an unused port; the tests that use it only construct/clone the
    /// group handles and never perform I/O.
    #[cfg(test)]
    pub(crate) fn dummy() -> Arc<Self> {
        // an unconnected client is enough to instantiate a group handle
        Arc::new(Self::new(AsyncBridgeClient::new(0), None, None))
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

    /// Assemble a `Ghidra` handle around a known port and optional identity.
    ///
    /// # Arguments
    ///
    /// * `port` - The bridge port
    /// * `project_path` - The on-disk project path, when known
    /// * `install_dir` - The Ghidra install directory, when known
    fn from_port(port: u16, project_path: Option<PathBuf>, install_dir: Option<PathBuf>) -> Self {
        // wrap the wire client and shared context in an Arc
        let inner = Arc::new(GhidraInner::new(
            AsyncBridgeClient::new(port),
            project_path,
            install_dir,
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

    /// The bridge port this handle is connected to.
    pub fn port(&self) -> u16 {
        // delegate to the underlying wire client
        self.inner.client.port()
    }

    /// Probe whether the bridge is responding (bypasses the command lock so a
    /// liveness check isn't blocked behind a long-running operation).
    #[instrument(name = "Ghidra::ping", skip_all, err(Debug))]
    pub async fn ping(&self) -> Result<bool> {
        // send the ping directly on the client
        self.inner.client.ping().await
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
        // resolve the path and send the (long-running) import command
        let binary = binary.as_ref();
        let value = self
            .inner
            .send_long(
                "import",
                Some(json!({
                    "binary_path": binary.to_string_lossy(),
                    "program": program,
                })),
            )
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
#[derive(Debug, Default, Clone)]
pub struct GhidraBuilder {
    /// The project name or absolute path.
    project: Option<String>,
    /// The initial program to open, when starting in process mode.
    program: Option<String>,
    /// An explicit Ghidra install directory override.
    ghidra_install: Option<PathBuf>,
    /// An explicit projects directory override (mirrors `--projects-dir`).
    projects_dir: Option<PathBuf>,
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

        // build the handle and verify the bridge answers
        let ghidra = Ghidra::from_port(port, Some(project_path), Some(install));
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
    /// persistent bridge in process mode.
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

        // CASE 1: a bridge is already running -> TCP import into it
        if let Some(port) = bridge::is_bridge_running(&project_path) {
            let ghidra = Ghidra::from_port(port, Some(project_path), Some(install));
            let result = ghidra
                .import(&binary, requested.as_deref(), analyze)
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
            let ghidra = Ghidra::from_port(port, Some(project_path), Some(install));
            let result = ghidra
                .import(&binary, requested.as_deref(), analyze)
                .await?;
            return Ok((ghidra, result));
        }

        // CASE 3: brand-new project -> one-shot import creates+commits it, then
        // start the persistent bridge in process mode against that program
        let pp = project_path.clone();
        let idir = install.clone();
        let bin = binary.clone();
        let program_name =
            spawn_blocking(move || bridge::import_oneshot(&pp, &bin, &idir)).await??;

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
        let ghidra = Ghidra::from_port(port, Some(project_path), Some(install));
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
