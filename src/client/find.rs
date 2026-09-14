//! Search operations for the [`crate::Ghidra`] facade (`ghidra.find`).
//!
//! [`Find`] searches for strings, byte patterns, functions, calls, crypto
//! constants, and "interesting"/notable functions. Every method returns a raw
//! [`serde_json::Value`]: search results vary in shape by kind and are surfaced
//! faithfully rather than force-fit to one model.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{json, Value};
use tracing::instrument;

use super::GhidraInner;

/// Search operations, reached via `ghidra.find`.
#[derive(Clone)]
pub struct Find {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Find {
    /// Wrap a shared context in a search-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// Search for strings matching a pattern.
    ///
    /// # Arguments
    ///
    /// * `pattern` - The substring/pattern to search for
    #[instrument(name = "Find::string", skip_all, err(Debug))]
    pub async fn string(&self, pattern: &str) -> Result<Value> {
        // return the raw find_string payload
        self.inner
            .send("find_string", Some(json!({"pattern": pattern})))
            .await
    }

    /// Search for a byte pattern (hex).
    ///
    /// # Arguments
    ///
    /// * `hex` - The hex byte pattern to search for
    #[instrument(name = "Find::bytes", skip_all, err(Debug))]
    pub async fn bytes(&self, hex: &str) -> Result<Value> {
        // return the raw find_bytes payload
        self.inner
            .send("find_bytes", Some(json!({"hex": hex})))
            .await
    }

    /// Search for functions matching a pattern.
    ///
    /// # Arguments
    ///
    /// * `pattern` - The substring/pattern to search for
    #[instrument(name = "Find::function", skip_all, err(Debug))]
    pub async fn function(&self, pattern: &str) -> Result<Value> {
        // return the raw find_function payload
        self.inner
            .send("find_function", Some(json!({"pattern": pattern})))
            .await
    }

    /// Search for calls to a function.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    #[instrument(name = "Find::calls", skip_all, err(Debug))]
    pub async fn calls(&self, target: &str) -> Result<Value> {
        // return the raw find_calls payload
        self.inner
            .send("find_calls", Some(json!({"function": target})))
            .await
    }

    /// Search for cryptographic constants.
    #[instrument(name = "Find::crypto", skip_all, err(Debug))]
    pub async fn crypto(&self) -> Result<Value> {
        // return the raw find_crypto payload
        self.inner.send("find_crypto", None).await
    }

    /// Search for "interesting"/notable functions.
    #[instrument(name = "Find::interesting", skip_all, err(Debug))]
    pub async fn interesting(&self) -> Result<Value> {
        // return the raw find_interesting payload
        self.inner.send("find_interesting", None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `find_*` handlers wrap their hits under a `results` array; confirm the
    /// documented wire shape parses as expected.
    #[test]
    fn find_results_wire_shape() {
        // a representative bridge `find_*` payload
        let payload = json!({"results": [{"address": "00402000", "value": "key"}]});
        assert!(payload["results"].is_array());
        assert_eq!(payload["results"].as_array().unwrap().len(), 1);
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let find = Find::new(GhidraInner::dummy());
        let _clone = find.clone();
    }
}
