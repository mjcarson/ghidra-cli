//! IPC module for CLI-to-bridge communication.
//!
//! Provides direct TCP communication to the Java GhidraCliBridge.
//! No intermediate daemon process is needed.

pub mod async_client;
pub mod client;
pub mod diff;
pub mod error;
pub mod protocol;
