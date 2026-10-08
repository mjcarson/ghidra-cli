//! String operations for the [`crate::Ghidra`] facade (`ghidra.string`).
//!
//! [`Strings`] lists the defined strings in the current program and finds the
//! defined strings matching a value along with the cross-references to each
//! match. Both return typed [`crate::models`] values.

use std::sync::Arc;

use anyhow::Result;
use serde_json::json;
use tracing::instrument;

use super::{extract_list, GhidraInner};
use crate::models::{ListOptions, StringData, StringRefMatch};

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

    /// Get the defined strings matching a value, with the xrefs to each match.
    ///
    /// # Arguments
    ///
    /// * `value` - The string value to match against the defined strings
    /// * `exact` - Match the whole string value exactly instead of a
    ///   case-insensitive substring
    /// * `limit` - The max matched strings to return (`None` = bridge default)
    #[instrument(name = "Strings::refs", skip_all, err(Debug))]
    pub async fn refs(
        &self,
        value: &str,
        exact: bool,
        limit: Option<usize>,
    ) -> Result<Vec<StringRefMatch>> {
        // match the value against the defined strings and pull each match's xrefs
        let data = self
            .inner
            .send(
                "string_refs",
                Some(json!({"value": value, "exact": exact, "limit": limit})),
            )
            .await?;
        // decode the "matches" envelope
        extract_list(data, "matches")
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

    /// A `string_refs` envelope decodes into typed [`StringRefMatch`] rows.
    #[test]
    fn decodes_string_refs_envelope() {
        // a representative bridge `string_refs` payload
        let payload = json!({
            "count": 1,
            "total": 3,
            "truncated": true,
            "matches": [{
                "address": "00402000",
                "value": "https://evil.example",
                "xrefs": [{
                    "from": "00401a2c",
                    "to": "00402000",
                    "ref_type": "DATA",
                    "from_function": "decrypt_config",
                    "to_function": null
                }],
                "xref_count": 1
            }]
        });
        // decode via the exact path the `refs` method uses
        let matches: Vec<StringRefMatch> = extract_list(payload, "matches").unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].value, "https://evil.example");
        assert_eq!(matches[0].xref_count, 1);
        assert_eq!(matches[0].xrefs[0].from, "00401a2c");
        assert_eq!(
            matches[0].xrefs[0].from_function.as_deref(),
            Some("decrypt_config")
        );
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let strings = Strings::new(GhidraInner::dummy());
        let _clone = strings.clone();
    }
}
