//! Patch operations for the [`crate::Ghidra`] facade (`ghidra.patch`).
//!
//! [`Patch`] writes raw bytes, NOPs out instructions, and exports the patched
//! program. Byte/NOP patches return a typed [`crate::models::PatchResult`];
//! export returns a [`crate::models::ExportResult`].

use std::sync::Arc;

use anyhow::Result;
use serde_json::json;
use tracing::instrument;

use super::{extract_obj, GhidraInner};
use crate::models::{ExportResult, PatchResult};

/// Patch operations, reached via `ghidra.patch`.
#[derive(Clone)]
pub struct Patch {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Patch {
    /// Wrap a shared context in a patch-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// Patch raw bytes at an address.
    ///
    /// # Arguments
    ///
    /// * `address` - The address to patch
    /// * `hex` - The replacement bytes, as a hex string
    #[instrument(name = "Patch::bytes", skip_all, err(Debug))]
    pub async fn bytes(&self, address: &str, hex: &str) -> Result<PatchResult> {
        // apply the byte patch and decode the result
        let value = self
            .inner
            .send("patch_bytes", Some(json!({"address": address, "hex": hex})))
            .await?;
        extract_obj(value)
    }

    /// NOP out the instruction(s) at an address.
    ///
    /// # Arguments
    ///
    /// * `address` - The address to NOP
    /// * `count` - Number of consecutive instructions to NOP (a range).
    ///   `None` NOPs the single instruction at `address`.
    #[instrument(name = "Patch::nop", skip_all, err(Debug))]
    pub async fn nop(&self, address: &str, count: Option<usize>) -> Result<PatchResult> {
        // apply the NOP patch and decode the result
        let args = match count {
            Some(n) => json!({"address": address, "count": n}),
            None => json!({"address": address}),
        };
        let value = self.inner.send("patch_nop", Some(args)).await?;
        extract_obj(value)
    }

    /// Export the patched program to a file.
    ///
    /// # Arguments
    ///
    /// * `output` - The output file path
    #[instrument(name = "Patch::export", skip_all, err(Debug))]
    pub async fn export(&self, output: &str) -> Result<ExportResult> {
        // export the patched binary and decode the result
        let value = self
            .inner
            .send("patch_export", Some(json!({"output": output})))
            .await?;
        extract_obj(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `patch_bytes` payload decodes into a [`PatchResult`].
    #[test]
    fn decodes_patch_result() {
        // a representative bridge `patch_bytes` payload: the bridge emits the
        // byte count under the `bytes` key, which PatchResult aliases.
        let payload = json!({
            "status": "patched",
            "address": "00401000",
            "bytes": 2
        });
        // decode via the exact path the `bytes`/`nop` methods use
        let patch: PatchResult = extract_obj(payload).unwrap();
        assert_eq!(patch.status, "patched");
        assert_eq!(patch.bytes_written, Some(2));
    }

    /// A `patch_export` payload decodes into an [`ExportResult`].
    #[test]
    fn decodes_export_result() {
        // a representative bridge `patch_export` payload
        let payload = json!({"status": "success", "path": "/tmp/out.bin", "size": 1024});
        // decode via the exact path the `export` method uses
        let export: ExportResult = extract_obj(payload).unwrap();
        assert_eq!(export.status.as_deref(), Some("success"));
        assert_eq!(export.size, Some(1024));
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let patch = Patch::new(GhidraInner::dummy());
        let _clone = patch.clone();
    }
}
