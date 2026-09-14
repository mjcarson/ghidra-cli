//! Memory operations for the [`crate::Ghidra`] facade (`ghidra.memory`).
//!
//! [`Memory`] returns the program's memory map and reads raw bytes at an
//! address. `write`/`search` are provided for parity with the CLI but currently
//! have no bridge handler, so they return an "Unknown command" error until one
//! is added. `map`/`read` return typed [`crate::models`] values.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{json, Value};
use tracing::instrument;

use super::{extract_list, extract_obj, GhidraInner};
use crate::models::{MemoryBlock, MemoryRead, MutationResult};

/// Memory operations, reached via `ghidra.memory`.
#[derive(Clone)]
pub struct Memory {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Memory {
    /// Wrap a shared context in a memory-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// Get the program's memory map (blocks/sections).
    #[instrument(name = "Memory::map", skip_all, err(Debug))]
    pub async fn map(&self) -> Result<Vec<MemoryBlock>> {
        // request the memory map and decode the "blocks" envelope
        let value = self.inner.send("memory_map", None).await?;
        extract_list(value, "blocks")
    }

    /// Read raw bytes at an address.
    ///
    /// # Arguments
    ///
    /// * `address` - The base address to read from
    /// * `size` - The number of bytes to read
    #[instrument(name = "Memory::read", skip_all, err(Debug))]
    pub async fn read(&self, address: &str, size: usize) -> Result<MemoryRead> {
        // request the read and decode the typed result
        let value = self
            .inner
            .send(
                "read_memory",
                Some(json!({"address": address, "size": size})),
            )
            .await?;
        extract_obj(value)
    }

    /// Write bytes at an address.
    ///
    /// Note: the current bridge has no `write_memory` handler, so this returns an
    /// "Unknown command" error until one is added (parity with the CLI).
    ///
    /// # Arguments
    ///
    /// * `address` - The address to write to
    /// * `bytes` - The bytes to write, as a hex string
    #[instrument(name = "Memory::write", skip_all, err(Debug))]
    pub async fn write(&self, address: &str, bytes: &str) -> Result<MutationResult> {
        // forward to the (currently unimplemented) write_memory handler
        let value = self
            .inner
            .send(
                "write_memory",
                Some(json!({"address": address, "bytes": bytes})),
            )
            .await?;
        extract_obj(value)
    }

    /// Search memory for a pattern (raw payload).
    ///
    /// Note: the current bridge has no `search_memory` handler, so this returns
    /// an "Unknown command" error until one is added (parity with the CLI).
    ///
    /// # Arguments
    ///
    /// * `pattern` - The search pattern
    #[instrument(name = "Memory::search", skip_all, err(Debug))]
    pub async fn search(&self, pattern: &str) -> Result<Value> {
        // forward to the (currently unimplemented) search_memory handler
        self.inner
            .send("search_memory", Some(json!({"pattern": pattern})))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `memory_map` envelope decodes into typed [`MemoryBlock`] rows.
    #[test]
    fn decodes_memory_map_envelope() {
        // a representative bridge `memory_map` payload
        let payload = json!({
            "count": 1,
            "blocks": [{
                "name": ".text",
                "start": "00401000",
                "end": "00402000",
                "size": 4096,
                "permissions": "r-x",
                "is_initialized": true,
                "is_loaded": true
            }]
        });
        // decode via the exact path the `map` method uses
        let blocks: Vec<MemoryBlock> = extract_list(payload, "blocks").unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].name, ".text");
        assert_eq!(blocks[0].permissions, "r-x");
    }

    /// A `read_memory` payload decodes into a [`MemoryRead`].
    #[test]
    fn decodes_memory_read() {
        // a representative bridge `read_memory` payload
        let payload = json!({
            "address": "0x00401000",
            "size": 4,
            "hex": "90909090",
            "pointers": []
        });
        // decode via the exact path the `read` method uses
        let read: MemoryRead = extract_obj(payload).unwrap();
        assert_eq!(read.size, 4);
        assert_eq!(read.hex, "90909090");
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let memory = Memory::new(GhidraInner::dummy());
        let _clone = memory.clone();
    }
}
