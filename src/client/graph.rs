//! Call graph operations for the [`crate::Ghidra`] facade (`ghidra.graph`).
//!
//! [`Graph`] builds the whole-program call graph (typed
//! [`crate::models::GraphResult`]) and returns callers/callees/export payloads
//! as raw [`serde_json::Value`] (their shapes vary by request).

use std::sync::Arc;

use anyhow::Result;
use serde_json::{json, Value};
use tracing::instrument;

use super::{extract_obj, GhidraInner};
use crate::models::GraphResult;

/// Call graph operations, reached via `ghidra.graph`.
#[derive(Clone)]
pub struct Graph {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Graph {
    /// Wrap a shared context in a graph-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// Build the whole-program call graph.
    ///
    /// # Arguments
    ///
    /// * `limit` - Optional cap on the number of source functions to expand
    /// * `after` - Optional opaque keyset cursor (a function entry address, as
    ///   returned in a previous page's `next_cursor`) to resume the next page
    #[instrument(name = "Graph::calls", skip_all, err(Debug))]
    pub async fn calls(&self, limit: Option<usize>, after: Option<&str>) -> Result<GraphResult> {
        // request the call graph and decode the nodes/edges result
        let value = self
            .inner
            .send("graph_calls", Some(json!({"limit": limit, "after": after})))
            .await?;
        extract_obj(value)
    }

    /// Get the callers of a function (raw payload).
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    /// * `depth` - Optional traversal depth
    #[instrument(name = "Graph::callers", skip_all, err(Debug))]
    pub async fn callers(&self, target: &str, depth: Option<usize>) -> Result<Value> {
        // return the raw graph_callers payload
        self.inner
            .send(
                "graph_callers",
                Some(json!({"function": target, "depth": depth})),
            )
            .await
    }

    /// Get the callees of a function (raw payload).
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    /// * `depth` - Optional traversal depth
    #[instrument(name = "Graph::callees", skip_all, err(Debug))]
    pub async fn callees(&self, target: &str, depth: Option<usize>) -> Result<Value> {
        // return the raw graph_callees payload
        self.inner
            .send(
                "graph_callees",
                Some(json!({"function": target, "depth": depth})),
            )
            .await
    }

    /// Export the call graph in a given format (raw payload).
    ///
    /// # Arguments
    ///
    /// * `format` - The export format (e.g. `dot`, `json`)
    #[instrument(name = "Graph::export", skip_all, err(Debug))]
    pub async fn export(&self, format: &str) -> Result<Value> {
        // return the raw graph_export payload
        self.inner
            .send("graph_export", Some(json!({"format": format})))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `graph_calls` payload decodes into a [`GraphResult`], mapping each
    /// edge's `type` key onto `edge_type`.
    #[test]
    fn decodes_graph_calls() {
        // a representative bridge `graph_calls` payload
        let payload = json!({
            "nodes": [{"id": "00401000", "name": "main", "address": "00401000"}],
            "edges": [{"from": "00401000", "to": "00401010", "type": "call"}],
            "node_count": 1,
            "edge_count": 1
        });
        // decode via the exact path the `calls` method uses
        let graph: GraphResult = extract_obj(payload).unwrap();
        assert_eq!(graph.nodes.len(), 1);
        assert_eq!(graph.edges.len(), 1);
        // the `type` wire key must land on `edge_type`
        assert_eq!(graph.edges[0].edge_type.as_deref(), Some("call"));
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let graph = Graph::new(GhidraInner::dummy());
        let _clone = graph.clone();
    }
}
