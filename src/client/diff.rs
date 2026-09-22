//! Diff operations for the [`crate::Ghidra`] facade (`ghidra.diff`).
//!
//! [`Diff`] compares two programs or two functions. Both return a raw
//! [`serde_json::Value`], since the diff payload shape depends on what differs.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{json, Value};
use tracing::instrument;

use super::GhidraInner;

/// Diff operations, reached via `ghidra.diff`.
#[derive(Clone)]
pub struct Diff {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Diff {
    /// Wrap a shared context in a diff-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// Compare two programs (raw payload).
    ///
    /// # Arguments
    ///
    /// * `program1` - The first program name
    /// * `program2` - The second program name
    #[instrument(name = "Diff::programs", skip_all, err(Debug))]
    pub async fn programs(&self, program1: &str, program2: &str) -> Result<Value> {
        // return the raw diff_programs payload
        self.inner
            .send(
                "diff_programs",
                Some(json!({"program1": program1, "program2": program2})),
            )
            .await
    }

    /// Compare two functions (raw payload).
    ///
    /// # Arguments
    ///
    /// * `func1` - The first function name/address
    /// * `func2` - The second function name/address
    #[instrument(name = "Diff::functions", skip_all, err(Debug))]
    pub async fn functions(&self, func1: &str, func2: &str) -> Result<Value> {
        // The bridge returns both decompilations verbatim; compute the
        // line-level diff hunks here (shared with the CLI) so both agree.
        let payload = self
            .inner
            .send(
                "diff_functions",
                Some(json!({"func1": func1, "func2": func2})),
            )
            .await?;
        Ok(crate::ipc::diff::augment_with_hunks(payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let diff = Diff::new(GhidraInner::dummy());
        let _clone = diff.clone();
    }
}
