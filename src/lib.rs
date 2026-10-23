//! Public library API for ghidra-cli.
//!
//! Besides the async [`Ghidra`] facade (the primary programmatic entry point),
//! this crate also exposes lower-level internals used by the CLI binary and the
//! integration tests (`config`, `ipc`, `ghidra::bridge`, ...).
//!
//! # Examples
//!
//! ```no_run
//! use ghidra_cli::{Ghidra, models::ListOptions};
//!
//! # async fn demo() -> anyhow::Result<()> {
//! let ghidra = Ghidra::builder().project("myproj").connect().await?;
//! let funcs = ghidra.function.list(ListOptions::default()).await?;
//! println!("{} functions", funcs.len());
//! # Ok(()) }
//! ```

#[path = "error.rs"]
pub mod error;

#[path = "config.rs"]
pub mod config;

#[path = "ipc/mod.rs"]
pub mod ipc;

/// Typed data models returned by the [`Ghidra`] async API.
#[path = "models.rs"]
pub mod models;

/// The async [`Ghidra`] library facade and its grouped sub-structs.
#[path = "client/mod.rs"]
pub mod client;

/// Re-export bridge module for the async facade and integration tests.
#[path = "ghidra"]
pub mod ghidra {
    pub mod bridge;
    pub mod java;
    pub mod setup;
}

pub use client::stop_bridge_if_running;
pub use client::Ghidra;
