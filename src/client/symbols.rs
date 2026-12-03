//! Symbol operations for the [`crate::Ghidra`] facade (`ghidra.symbol`).
//!
//! [`Symbols`] lists and fetches symbols (including the program's imports and
//! exports) and creates/deletes/renames them. Reads return typed
//! [`crate::models`] values; mutations return
//! [`crate::models::MutationResult`].

use std::sync::Arc;

use anyhow::{anyhow, Result};
use serde_json::json;
use tracing::instrument;

use super::{extract_batch, extract_list, extract_obj, GhidraInner};
use crate::models::{
    BatchItemResult, Export, Import, ListOptions, MutationResult, RenameItem, Symbol,
};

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
        // The bridge always wraps matches in a "symbols" envelope; unwrap the first.
        extract_list::<Symbol>(value, "symbols")?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("Symbol not found: {name}"))
    }

    /// List the binary's imported (external) symbols.
    #[instrument(name = "Symbols::imports", skip_all, err(Debug))]
    pub async fn imports(&self) -> Result<Vec<Import>> {
        // request the full import list (the bridge takes no args)
        let value = self.inner.send("list_imports", None).await?;
        // decode the "imports" envelope
        extract_list(value, "imports")
    }

    /// List the binary's exported symbols (external entry points).
    #[instrument(name = "Symbols::exports", skip_all, err(Debug))]
    pub async fn exports(&self) -> Result<Vec<Export>> {
        // request the full export list (the bridge takes no args)
        let value = self.inner.send("list_exports", None).await?;
        // decode the "exports" envelope
        extract_list(value, "exports")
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

    /// Rename many symbols in one bridge call, one transaction, and one save.
    ///
    /// Like [`Symbols::rename`], each item renames every symbol named its
    /// `old_name`; an address no symbol is named after targets the primary
    /// symbol there. Items apply in order, a failed item reports why in its
    /// row, and the rest still apply.
    ///
    /// # Arguments
    ///
    /// * `items` - The renames to make, in order
    #[instrument(name = "Symbols::rename_batch", skip_all, fields(items = items.len()), err(Debug))]
    pub async fn rename_batch(&self, items: &[RenameItem]) -> Result<Vec<BatchItemResult>> {
        // a large batch runs as a long op so it never hits the short read timeout
        let value = self
            .inner
            .send_long("symbol_rename_batch", Some(json!({"items": items})))
            .await?;
        // one row per item, in request order
        extract_batch(value, items.len())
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

    /// A `list_imports` envelope decodes into typed [`Import`] rows.
    #[test]
    fn decodes_import_list_envelope() {
        // a representative bridge `list_imports` payload
        let payload = json!({
            "count": 1,
            "imports": [{
                "name": "VirtualAlloc",
                "address": "EXTERNAL:00000001",
                "library": "KERNEL32.DLL"
            }]
        });
        // decode via the exact path the `imports` method uses
        let imports: Vec<Import> = extract_list(payload, "imports").unwrap();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].name, "VirtualAlloc");
        assert_eq!(imports[0].library.as_deref(), Some("KERNEL32.DLL"));
    }

    /// A `list_exports` envelope decodes into typed [`Export`] rows.
    #[test]
    fn decodes_export_list_envelope() {
        // a representative bridge `list_exports` payload
        let payload = json!({
            "count": 1,
            "exports": [{
                "name": "entry",
                "address": "00401000"
            }]
        });
        // decode via the exact path the `exports` method uses
        let exports: Vec<Export> = extract_list(payload, "exports").unwrap();
        assert_eq!(exports.len(), 1);
        assert_eq!(exports[0].name, "entry");
        assert_eq!(exports[0].address, "00401000");
    }

    /// `get` unwraps the first entry of the `symbols` envelope the bridge
    /// always returns (it never emits a bare Symbol object).
    #[test]
    fn get_unwraps_symbols_envelope() {
        let payload = json!({
            "symbols": [{
                "name": "main",
                "address": "00401000",
                "type": "Function",
                "source": "USER_DEFINED"
            }]
        });
        // mirror the decode path in `get`
        let first = extract_list::<Symbol>(payload, "symbols")
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(first.name, "main");
        assert_eq!(first.symbol_type, "Function");
    }

    /// An empty `symbols` envelope yields no symbol to unwrap.
    #[test]
    fn get_empty_envelope_is_none() {
        let payload = json!({"symbols": []});
        let first = extract_list::<Symbol>(payload, "symbols")
            .unwrap()
            .into_iter()
            .next();
        assert!(first.is_none());
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let symbols = Symbols::new(GhidraInner::dummy());
        let _clone = symbols.clone();
    }
}
