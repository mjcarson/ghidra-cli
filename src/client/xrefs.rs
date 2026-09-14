//! Cross-reference operations for the [`crate::Ghidra`] facade (`ghidra.xref`).
//!
//! [`XRefs`] resolves references *to* an address/target, references *from* it,
//! and the full set touching it. All three return typed [`crate::models::XRef`]
//! rows.

use std::sync::Arc;

use anyhow::Result;
use serde_json::json;
use tracing::instrument;

use super::{extract_list, GhidraInner};
use crate::models::XRef;

/// Cross-reference operations, reached via `ghidra.xref`.
#[derive(Clone)]
pub struct XRefs {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl XRefs {
    /// Wrap a shared context in an xref-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// Get cross-references *to* an address/target.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    #[instrument(name = "XRefs::to", skip_all, err(Debug))]
    pub async fn to(&self, target: &str) -> Result<Vec<XRef>> {
        // decode the "xrefs" envelope from xrefs_to
        let value = self
            .inner
            .send("xrefs_to", Some(json!({"address": target})))
            .await?;
        extract_list(value, "xrefs")
    }

    /// Get cross-references *from* an address/target.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    #[instrument(name = "XRefs::from", skip_all, err(Debug))]
    pub async fn from(&self, target: &str) -> Result<Vec<XRef>> {
        // decode the "xrefs" envelope from xrefs_from
        let value = self
            .inner
            .send("xrefs_from", Some(json!({"address": target})))
            .await?;
        extract_list(value, "xrefs")
    }

    /// List all cross-references touching an address/target.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    #[instrument(name = "XRefs::list", skip_all, err(Debug))]
    pub async fn list(&self, target: &str) -> Result<Vec<XRef>> {
        // decode the "xrefs" envelope from xrefs_list
        let value = self
            .inner
            .send("xrefs_list", Some(json!({"address": target})))
            .await?;
        extract_list(value, "xrefs")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An `xrefs_*` envelope decodes into typed [`XRef`] rows.
    #[test]
    fn decodes_xrefs_envelope() {
        // a representative bridge `xrefs_to` payload
        let payload = json!({
            "count": 1,
            "xrefs": [{
                "from": "00401010",
                "to": "00401000",
                "ref_type": "CALL"
            }]
        });
        // decode via the exact path the `to`/`from`/`list` methods use
        let xrefs: Vec<XRef> = extract_list(payload, "xrefs").unwrap();
        assert_eq!(xrefs.len(), 1);
        assert_eq!(xrefs[0].ref_type, "CALL");
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let xrefs = XRefs::new(GhidraInner::dummy());
        let _clone = xrefs.clone();
    }
}
