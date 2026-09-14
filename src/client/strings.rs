//! String operations for the [`crate::Ghidra`] facade (`ghidra.string`).
//!
//! [`Strings`] lists the defined strings in the current program and resolves the
//! cross-references to a given string. Both return typed [`crate::models`]
//! values.

use std::sync::Arc;

use anyhow::Result;
use serde_json::json;
use tracing::instrument;

use super::{extract_list, GhidraInner};
use crate::models::{ListOptions, StringData, XRef};

/// String operations, reached via `ghidra.string`.
#[derive(Clone)]
pub struct Strings {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Strings {
    /// Wrap a shared context in a string-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// List the defined strings in the current program.
    ///
    /// # Arguments
    ///
    /// * `opts` - Result limit and server-side value filter
    #[instrument(name = "Strings::list", skip_all, err(Debug))]
    pub async fn list(&self, opts: ListOptions) -> Result<Vec<StringData>> {
        // request the string list with optional limit + filter
        let value = self
            .inner
            .send(
                "list_strings",
                Some(json!({"limit": opts.limit, "filter": opts.filter})),
            )
            .await?;
        // decode the "strings" envelope
        extract_list(value, "strings")
    }

    /// Get cross-references to a string (by its value or address).
    ///
    /// # Arguments
    ///
    /// * `value` - The string value or its address
    #[instrument(name = "Strings::refs", skip_all, err(Debug))]
    pub async fn refs(&self, value: &str) -> Result<Vec<XRef>> {
        // reuse xrefs_to against the string target
        let data = self
            .inner
            .send("xrefs_to", Some(json!({"address": value})))
            .await?;
        extract_list(data, "xrefs")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `list_strings` envelope decodes into typed [`StringData`] rows.
    #[test]
    fn decodes_string_list_envelope() {
        // a representative bridge `list_strings` payload
        let payload = json!({
            "count": 1,
            "strings": [{
                "address": "00402000",
                "value": "hello",
                "length": 5,
                "encoding": "ascii"
            }]
        });
        // decode via the exact path the `list` method uses
        let strings: Vec<StringData> = extract_list(payload, "strings").unwrap();
        assert_eq!(strings.len(), 1);
        assert_eq!(strings[0].value, "hello");
        assert_eq!(strings[0].length, 5);
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let strings = Strings::new(GhidraInner::dummy());
        let _clone = strings.clone();
    }
}
