//! Program / project-file operations for the [`crate::Ghidra`] facade
//! (`ghidra.program`).
//!
//! [`Programs`] lists the programs in the project, opens/saves/closes/deletes
//! them, reports metadata for the current program, and exports it.
//! `list`/`info` return typed [`crate::models::ProgramInfo`]; `save` returns a
//! [`crate::models::SaveResult`]; `export` returns an
//! [`crate::models::ExportResult`]; other mutations return
//! [`crate::models::MutationResult`].

use std::sync::Arc;

use anyhow::Result;
use serde_json::json;
use tracing::instrument;

use super::{extract_list, extract_obj, GhidraInner};
use crate::models::{ExportResult, MutationResult, ProgramInfo, SaveResult};

/// Program / project-file operations, reached via `ghidra.program`.
#[derive(Clone)]
pub struct Programs {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Programs {
    /// Wrap a shared context in a program-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// List the programs in the project.
    #[instrument(name = "Programs::list", skip_all, err(Debug))]
    pub async fn list(&self) -> Result<Vec<ProgramInfo>> {
        // request the program list and decode the "programs" envelope
        let value = self.inner.send("list_programs", None).await?;
        extract_list(value, "programs")
    }

    /// Open/switch to a program.
    ///
    /// # Arguments
    ///
    /// * `name` - The program (domain file) name to open
    #[instrument(name = "Programs::open", skip_all, err(Debug))]
    pub async fn open(&self, name: &str) -> Result<MutationResult> {
        // switch the bridge to the named program
        let value = self
            .inner
            .send("open_program", Some(json!({"program": name})))
            .await?;
        extract_obj(value)
    }

    /// Save the current program to the project database.
    ///
    /// The bridge auto-saves after every mutating command, so this is only
    /// needed for an explicit durability point (e.g. before an operation that
    /// might crash the process). An unchanged program is not rewritten; the
    /// returned [`SaveResult::saved`] reports whether a write happened.
    #[instrument(name = "Programs::save", skip_all, err(Debug))]
    pub async fn save(&self) -> Result<SaveResult> {
        // ask the bridge to persist whatever program is currently open
        let value = self.inner.send("program_save", None).await?;
        extract_obj(value)
    }

    /// Close the current program.
    #[instrument(name = "Programs::close", skip_all, err(Debug))]
    pub async fn close(&self) -> Result<MutationResult> {
        // close whatever program is currently open
        let value = self.inner.send("program_close", None).await?;
        extract_obj(value)
    }

    /// Delete a program from the project.
    ///
    /// # Arguments
    ///
    /// * `name` - The program (domain file) name to delete
    #[instrument(name = "Programs::delete", skip_all, err(Debug))]
    pub async fn delete(&self, name: &str) -> Result<MutationResult> {
        // delete the named program from the project
        let value = self
            .inner
            .send("program_delete", Some(json!({"program": name})))
            .await?;
        extract_obj(value)
    }

    /// Get metadata for the current program.
    #[instrument(name = "Programs::info", skip_all, err(Debug))]
    pub async fn info(&self) -> Result<ProgramInfo> {
        // fetch and decode the current program's metadata
        let value = self.inner.send("program_info", None).await?;
        extract_obj(value)
    }

    /// Export the current program to a file/format.
    ///
    /// # Arguments
    ///
    /// * `format` - The export format (e.g. `xml`, `json`, `asm`, `c`)
    /// * `output` - Optional output file path
    #[instrument(name = "Programs::export", skip_all, err(Debug))]
    pub async fn export(&self, format: &str, output: Option<&str>) -> Result<ExportResult> {
        // export the program and decode the result
        let value = self
            .inner
            .send(
                "program_export",
                Some(json!({"format": format, "output": output})),
            )
            .await?;
        extract_obj(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `list_programs` envelope decodes into typed [`ProgramInfo`] rows,
    /// mapping the bridge's `type` key onto `content_type`.
    #[test]
    fn decodes_program_list_envelope() {
        // a representative bridge `list_programs` payload (note the `type` key)
        let payload = json!({
            "count": 1,
            "programs": [{
                "name": "sample_binary",
                "path": "/sample_binary",
                "type": "Program",
                "version": 1,
                "current": true,
                "analyzed": true,
                "function_count": 12
            }]
        });
        // decode via the exact path the `list` method uses
        let programs: Vec<ProgramInfo> = extract_list(payload, "programs").unwrap();
        assert_eq!(programs.len(), 1);
        assert_eq!(programs[0].name, "sample_binary");
        // the `type` wire key must land on `content_type`
        assert_eq!(programs[0].content_type.as_deref(), Some("Program"));
    }

    /// A `program_info` payload decodes into a [`ProgramInfo`].
    #[test]
    fn decodes_program_info() {
        // a representative bridge `program_info` payload
        let payload = json!({
            "name": "sample_binary",
            "executable_format": "ELF",
            "function_count": 12
        });
        // decode via the exact path the `info` method uses
        let info: ProgramInfo = extract_obj(payload).unwrap();
        assert_eq!(info.name, "sample_binary");
        assert_eq!(info.function_count, Some(12));
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let programs = Programs::new(GhidraInner::dummy());
        let _clone = programs.clone();
    }
}
