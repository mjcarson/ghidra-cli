//! Symbol operations for the [`crate::Ghidra`] facade (`ghidra.symbol`).
//!
//! [`Symbols`] lists and fetches symbols and creates/deletes/renames them.
//! Reads return typed [`crate::models::Symbol`] values; mutations return
//! [`crate::models::MutationResult`].

use std::sync::Arc;

use anyhow::Result;
use serde_json::json;
use tracing::instrument;

use super::{extract_list, extract_obj, GhidraInner};
use crate::models::{ListOptions, MutationResult, Symbol};

/// Symbol operations, reached via `ghidra.symbol`.
#[derive(Clone)]
pub struct Symbols {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Symbols {
    /// Wrap a shared context in a symbol-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// List the symbols in the current program.
    ///
    /// # Arguments
    ///
    /// * `opts` - Result limit and server-side name filter
    #[instrument(name = "Symbols::list", skip_all, err(Debug))]
    pub async fn list(&self, opts: ListOptions) -> Result<Vec<Symbol>> {
        // request the symbol list with optional limit + filter
        let value = self
            .inner
            .send(
                "symbol_list",
                Some(json!({"limit": opts.limit, "filter": opts.filter})),
            )
            .await?;
        // decode the "symbols" envelope
        extract_list(value, "symbols")
    }

    /// Get a symbol by name.
    ///
    /// # Arguments
    ///
    /// * `name` - The symbol name
    #[instrument(name = "Symbols::get", skip_all, err(Debug))]
    pub async fn get(&self, name: &str) -> Result<Symbol> {
        // fetch and decode the single symbol object
        let value = self
            .inner
            .send("symbol_get", Some(json!({"name": name})))
            .await?;
        extract_obj(value)
    }

    /// Create a label symbol at an address.
    ///
    /// # Arguments
    ///
    /// * `address` - The address to label
    /// * `name` - The symbol name to create
    #[instrument(name = "Symbols::create", skip_all, err(Debug))]
    pub async fn create(&self, address: &str, name: &str) -> Result<MutationResult> {
        // create the label and decode the echoed result
        let value = self
            .inner
            .send(
                "symbol_create",
                Some(json!({"address": address, "name": name})),
            )
            .await?;
        extract_obj(value)
    }

    /// Delete a symbol by name.
    ///
    /// # Arguments
    ///
    /// * `name` - The symbol name to delete
    #[instrument(name = "Symbols::delete", skip_all, err(Debug))]
    pub async fn delete(&self, name: &str) -> Result<MutationResult> {
        // delete the named symbol
        let value = self
            .inner
            .send("symbol_delete", Some(json!({"name": name})))
            .await?;
        extract_obj(value)
    }

    /// Rename a symbol.
    ///
    /// # Arguments
    ///
    /// * `old` - The current symbol name
    /// * `new` - The new symbol name
    #[instrument(name = "Symbols::rename", skip_all, err(Debug))]
    pub async fn rename(&self, old: &str, new: &str) -> Result<MutationResult> {
        // rename the symbol and decode the echoed result
        let value = self
            .inner
            .send(
                "symbol_rename",
                Some(json!({"old_name": old, "new_name": new})),
            )
            .await?;
        extract_obj(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `symbol_list` envelope decodes into typed [`Symbol`] rows, mapping the
    /// bridge's `type` key onto `symbol_type`.
    #[test]
    fn decodes_symbol_list_envelope() {
        // a representative bridge `symbol_list` payload (note the `type` key)
        let payload = json!({
            "count": 1,
            "symbols": [{
                "name": "main",
                "address": "00401000",
                "type": "Function",
                "source": "USER_DEFINED"
            }]
        });
        // decode via the exact path the `list` method uses
        let symbols: Vec<Symbol> = extract_list(payload, "symbols").unwrap();
        assert_eq!(symbols.len(), 1);
        // the `type` wire key must land on `symbol_type`
        assert_eq!(symbols[0].symbol_type, "Function");
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let symbols = Symbols::new(GhidraInner::dummy());
        let _clone = symbols.clone();
    }
}
