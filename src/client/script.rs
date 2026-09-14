//! Script operations for the [`crate::Ghidra`] facade (`ghidra.script`).
//!
//! [`Script`] runs a Ghidra script file, executes inline Python/Java, and lists
//! the available scripts. Every method returns a raw [`serde_json::Value`]
//! because script output shape is arbitrary. Script execution uses the
//! unbounded long-op timeout since scripts can run for a while.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{json, Value};
use tracing::instrument;

use super::GhidraInner;

/// Script operations, reached via `ghidra.script`.
#[derive(Clone)]
pub struct Script {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Script {
    /// Wrap a shared context in a script-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// Run a Ghidra script file.
    ///
    /// # Arguments
    ///
    /// * `path` - The path to the script file
    /// * `args` - Arguments passed to the script
    #[instrument(name = "Script::run", skip_all, err(Debug))]
    pub async fn run(&self, path: &str, args: &[String]) -> Result<Value> {
        // run the script (a long op: scripts can take a while) with its args
        self.inner
            .send_long("script_run", Some(json!({"path": path, "args": args})))
            .await
    }

    /// Execute an inline Python (Jython/PyGhidra) snippet.
    ///
    /// # Arguments
    ///
    /// * `code` - The Python source to execute
    #[instrument(name = "Script::python", skip_all, err(Debug))]
    pub async fn python(&self, code: &str) -> Result<Value> {
        // execute the inline Python as a long op
        self.inner
            .send_long("script_python", Some(json!({"code": code})))
            .await
    }

    /// Execute an inline Java snippet.
    ///
    /// # Arguments
    ///
    /// * `code` - The Java source to execute
    #[instrument(name = "Script::java", skip_all, err(Debug))]
    pub async fn java(&self, code: &str) -> Result<Value> {
        // execute the inline Java as a long op
        self.inner
            .send_long("script_java", Some(json!({"code": code})))
            .await
    }

    /// List the available scripts.
    #[instrument(name = "Script::list", skip_all, err(Debug))]
    pub async fn list(&self) -> Result<Value> {
        // return the raw script_list payload
        self.inner.send("script_list", None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let script = Script::new(GhidraInner::dummy());
        let _clone = script.clone();
    }
}
