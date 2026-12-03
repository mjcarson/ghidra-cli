//! Function operations for the [`crate::Ghidra`] facade (`ghidra.function`).
//!
//! [`Functions`] wraps the shared connection context and exposes async methods to
//! list, inspect, decompile, and disassemble functions, and to edit them —
//! rename/create/delete plus signature, return type, calling convention, and
//! variable-type changes. Read/list ops return typed [`crate::models`] values;
//! mutations return [`crate::models::MutationResult`]; `calls` returns a raw
//! [`serde_json::Value`] because its shape varies by result kind.

use std::sync::Arc;

use anyhow::Result;
use serde_json::{json, Value};
use tracing::instrument;

use super::{extract_batch, extract_list, extract_obj, GhidraInner};
use crate::models::{
    BatchItemResult, DecompileResult, Function, Instruction, ListOptions, MutationResult,
    RenameItem, XRef,
};

/// Function operations, reached via `ghidra.function`.
#[derive(Clone)]
pub struct Functions {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Functions {
    /// Wrap a shared context in a function-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// List the functions in the current program.
    ///
    /// # Arguments
    ///
    /// * `opts` - Result limit and server-side name filter
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use ghidra_cli::{Ghidra, models::ListOptions};
    /// # async fn demo(ghidra: Ghidra) -> anyhow::Result<()> {
    /// let funcs = ghidra.function.list(ListOptions::default()).await?;
    /// # Ok(()) }
    /// ```
    #[instrument(name = "Functions::list", skip_all, err(Debug))]
    pub async fn list(&self, opts: ListOptions) -> Result<Vec<Function>> {
        // request the list with optional limit + name filter
        let value = self
            .inner
            .send(
                "list_functions",
                Some(json!({"limit": opts.limit, "filter": opts.filter})),
            )
            .await?;
        // pull the typed rows from the "functions" envelope
        extract_list(value, "functions")
    }

    /// Get a single function containing the given target.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    #[instrument(name = "Functions::get", skip_all, err(Debug))]
    pub async fn get(&self, target: &str) -> Result<Function> {
        // ask the bridge for the function at/containing the target
        let value = self
            .inner
            .send("get_function", Some(json!({"address": target})))
            .await?;
        // decode the function object directly
        extract_obj(value)
    }

    /// Decompile the function containing the given target.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    /// * `with_vars` - Include recovered local variable details
    /// * `with_params` - Include parameter details
    // decompilation can legitimately fail (e.g. timeouts on obfuscated functions);
    // callers are expected to handle this, so log at WARN rather than ERROR
    #[instrument(name = "Functions::decompile", skip_all, err(level = "warn", Debug))]
    pub async fn decompile(
        &self,
        target: &str,
        with_vars: bool,
        with_params: bool,
    ) -> Result<DecompileResult> {
        // request decompilation with the requested detail flags
        let value = self
            .inner
            .send(
                "decompile",
                Some(json!({
                    "address": target,
                    "with_vars": with_vars,
                    "with_params": with_params,
                })),
            )
            .await?;
        // decode the decompile payload
        extract_obj(value)
    }

    /// Disassemble instructions starting at the given target.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    /// * `count` - Optional number of instructions (defaults bridge-side)
    // disassembly can fail on unresolved targets; callers handle this, so log at WARN
    #[instrument(name = "Functions::disasm", skip_all, err(level = "warn", Debug))]
    pub async fn disasm(&self, target: &str, count: Option<usize>) -> Result<Vec<Instruction>> {
        // request disassembly with the optional instruction count
        let value = self
            .inner
            .send("disasm", Some(json!({"address": target, "count": count})))
            .await?;
        // pull the typed instructions from the "instructions" envelope
        extract_list(value, "instructions")
    }

    /// Find the call sites that call the given function (its callers) — raw payload.
    ///
    /// The `find_calls` handler iterates the references *to* the function's
    /// entry point filtered by `isCall()`, so this returns the callers of the
    /// target, not the calls the target makes outward.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    #[instrument(name = "Functions::calls", skip_all, err(Debug))]
    pub async fn calls(&self, target: &str) -> Result<Value> {
        // return the raw find_calls payload (shape varies by result kind)
        self.inner
            .send("find_calls", Some(json!({"function": target})))
            .await
    }

    /// Get cross-references *to* the given function.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    #[instrument(name = "Functions::xrefs", skip_all, err(Debug))]
    pub async fn xrefs(&self, target: &str) -> Result<Vec<XRef>> {
        // reuse the xrefs_to handler and decode the "xrefs" envelope
        let value = self
            .inner
            .send("xrefs_to", Some(json!({"address": target})))
            .await?;
        extract_list(value, "xrefs")
    }

    /// Rename a function.
    ///
    /// # Arguments
    ///
    /// * `old` - The current name/address of the function
    /// * `new` - The new name to assign
    #[instrument(name = "Functions::rename", skip_all, err(Debug))]
    pub async fn rename(&self, old: &str, new: &str) -> Result<MutationResult> {
        // issue the rename and decode the echoed result
        let value = self
            .inner
            .send(
                "rename_function",
                Some(json!({"old_name": old, "new_name": new})),
            )
            .await?;
        extract_obj(value)
    }

    /// Rename many functions in one bridge call, one transaction, and one save.
    ///
    /// Each item's `old_name` (an address, `FUN_<hex>` locator, or name) must
    /// resolve to a function's entry point. Items apply in order, so a later
    /// item sees an earlier item's rename. A failed item reports why in its
    /// row and the rest still apply; only a refused request (no program, too
    /// many items) fails the whole call.
    ///
    /// # Arguments
    ///
    /// * `items` - The renames to make, in order
    #[instrument(name = "Functions::rename_batch", skip_all, fields(items = items.len()), err(Debug))]
    pub async fn rename_batch(&self, items: &[RenameItem]) -> Result<Vec<BatchItemResult>> {
        // a large batch runs as a long op so it never hits the short read timeout
        let value = self
            .inner
            .send_long("rename_function_batch", Some(json!({"items": items})))
            .await?;
        // one row per item, in request order
        extract_batch(value, items.len())
    }

    /// Create a function at the given address.
    ///
    /// # Arguments
    ///
    /// * `address` - The entry-point address for the new function
    /// * `name` - Optional name (a `FUN_<addr>` name is generated if omitted)
    #[instrument(name = "Functions::create", skip_all, err(Debug))]
    pub async fn create(&self, address: &str, name: Option<&str>) -> Result<MutationResult> {
        // create the function, optionally with an explicit name
        let value = self
            .inner
            .send(
                "create_function",
                Some(json!({"address": address, "name": name})),
            )
            .await?;
        extract_obj(value)
    }

    /// Delete the function at/containing the given target.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    #[instrument(name = "Functions::delete", skip_all, err(Debug))]
    pub async fn delete(&self, target: &str) -> Result<MutationResult> {
        // remove the function and decode the echoed result
        let value = self
            .inner
            .send("delete_function", Some(json!({"address": target})))
            .await?;
        extract_obj(value)
    }

    /// Set a function's full signature from a C-style declaration.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    /// * `signature` - A C-style signature (e.g. `int main(int argc, char** argv)`)
    #[instrument(name = "Functions::set_signature", skip_all, err(Debug))]
    pub async fn set_signature(&self, target: &str, signature: &str) -> Result<MutationResult> {
        // apply the parsed signature to the target function
        let value = self
            .inner
            .send(
                "function_set_signature",
                Some(json!({"target": target, "signature": signature})),
            )
            .await?;
        extract_obj(value)
    }

    /// Set a function's return type.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    /// * `return_type` - The return type name (e.g. `int`, `void *`)
    #[instrument(name = "Functions::set_return_type", skip_all, err(Debug))]
    pub async fn set_return_type(&self, target: &str, return_type: &str) -> Result<MutationResult> {
        // apply the new return type
        let value = self
            .inner
            .send(
                "function_set_return_type",
                Some(json!({"target": target, "return_type": return_type})),
            )
            .await?;
        extract_obj(value)
    }

    /// Set a function's calling convention.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    /// * `convention` - The convention name (e.g. `__cdecl`, `__stdcall`)
    #[instrument(name = "Functions::set_calling_convention", skip_all, err(Debug))]
    pub async fn set_calling_convention(
        &self,
        target: &str,
        convention: &str,
    ) -> Result<MutationResult> {
        // apply the new calling convention
        let value = self
            .inner
            .send(
                "function_set_calling_convention",
                Some(json!({"target": target, "convention": convention})),
            )
            .await?;
        extract_obj(value)
    }

    /// Retype a variable within a function.
    ///
    /// # Arguments
    ///
    /// * `target` - A name, `0x`-address, or `FUN_<hex>` locator
    /// * `var_name` - The variable to retype
    /// * `type_name` - The new type name (e.g. `int`, `char *`, `MyStruct`)
    #[instrument(name = "Functions::set_var_type", skip_all, err(Debug))]
    pub async fn set_var_type(
        &self,
        target: &str,
        var_name: &str,
        type_name: &str,
    ) -> Result<MutationResult> {
        // apply the new type to the named variable
        let value = self
            .inner
            .send(
                "set_var_type",
                Some(json!({
                    "function": target,
                    "var_name": var_name,
                    "type_name": type_name,
                })),
            )
            .await?;
        extract_obj(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `list_functions` envelope decodes into typed [`Function`] rows.
    #[test]
    fn decodes_function_list_envelope() {
        // a representative bridge `list_functions` payload
        let payload = json!({
            "count": 1,
            "functions": [{
                "name": "main",
                "address": "00401000",
                "size": 42,
                "entry_point": "00401000",
                "signature": "int main(void)",
                "calling_convention": "__cdecl"
            }]
        });
        // decode via the exact path the `list` method uses
        let funcs: Vec<Function> = extract_list(payload, "functions").unwrap();
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].name, "main");
        assert_eq!(funcs[0].size, 42);
    }

    /// A `decompile` payload decodes into a [`DecompileResult`].
    #[test]
    fn decodes_decompile_result() {
        // a representative bridge `decompile` payload
        let payload = json!({
            "name": "main",
            "address": "00401000",
            "signature": "int main(void)",
            "code": "int main(void) { return 0; }"
        });
        // decode via the exact path the `decompile` method uses
        let dec: DecompileResult = extract_obj(payload).unwrap();
        assert_eq!(dec.name, "main");
        assert!(dec.code.contains("return"));
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let functions = Functions::new(GhidraInner::dummy());
        let _clone = functions.clone();
    }
}
