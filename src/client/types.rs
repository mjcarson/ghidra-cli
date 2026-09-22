//! Data type operations for the [`crate::Ghidra`] facade (`ghidra.types`).
//!
//! [`Types`] lists and fetches data types and mutates the type manager: create
//! an empty named struct, apply to an address, delete/rename, create enums and
//! typedefs, and add/remove struct fields. Reads return typed
//! [`crate::models::DataType`]; mutations return [`crate::models::MutationResult`].
//!
//! (The field is named `types` on the facade because `type` is a reserved word.)

use std::sync::Arc;

use anyhow::Result;
use serde_json::json;
use tracing::instrument;

use super::{extract_list, extract_obj, GhidraInner};
use crate::models::{DataType, ListOptions, MutationResult};

/// Data type operations, reached via `ghidra.types`.
#[derive(Clone)]
pub struct Types {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Types {
    /// Wrap a shared context in a type-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// List the data types in the current program.
    ///
    /// # Arguments
    ///
    /// * `opts` - Result limit and server-side name filter
    #[instrument(name = "Types::list", skip_all, err(Debug))]
    pub async fn list(&self, opts: ListOptions) -> Result<Vec<DataType>> {
        // request the type list with optional limit + filter
        let value = self
            .inner
            .send(
                "type_list",
                Some(json!({"limit": opts.limit, "filter": opts.filter})),
            )
            .await?;
        // decode the "types" envelope
        extract_list(value, "types")
    }

    /// Get a data type by name.
    ///
    /// # Arguments
    ///
    /// * `name` - The data type name or path
    #[instrument(name = "Types::get", skip_all, err(Debug))]
    pub async fn get(&self, name: &str) -> Result<DataType> {
        // fetch and decode the single type object
        let value = self
            .inner
            .send("type_get", Some(json!({"name": name})))
            .await?;
        extract_obj(value)
    }

    /// Create a new empty struct type with the given name.
    ///
    /// This registers an empty structure; populate its members with
    /// [`Types::add_field`]. The argument is a type *name*, not a C
    /// `struct { ... }` body.
    ///
    /// # Arguments
    ///
    /// * `name` - The name of the new struct type
    #[instrument(name = "Types::create", skip_all, err(Debug))]
    pub async fn create(&self, name: &str) -> Result<MutationResult> {
        // create the type and decode the echoed result
        let value = self
            .inner
            .send("type_create", Some(json!({"name": name})))
            .await?;
        extract_obj(value)
    }

    /// Apply a data type to an address.
    ///
    /// # Arguments
    ///
    /// * `address` - The address to apply the type at
    /// * `type_name` - The type name to apply
    #[instrument(name = "Types::apply", skip_all, err(Debug))]
    pub async fn apply(&self, address: &str, type_name: &str) -> Result<MutationResult> {
        // apply the type at the address
        let value = self
            .inner
            .send(
                "type_apply",
                Some(json!({"address": address, "type_name": type_name})),
            )
            .await?;
        extract_obj(value)
    }

    /// Delete a data type by name.
    ///
    /// # Arguments
    ///
    /// * `name` - The data type name or path to delete
    #[instrument(name = "Types::delete", skip_all, err(Debug))]
    pub async fn delete(&self, name: &str) -> Result<MutationResult> {
        // delete the named type
        let value = self
            .inner
            .send("type_delete", Some(json!({"name": name})))
            .await?;
        extract_obj(value)
    }

    /// Rename a data type.
    ///
    /// # Arguments
    ///
    /// * `old` - The current type name
    /// * `new` - The new type name
    #[instrument(name = "Types::rename", skip_all, err(Debug))]
    pub async fn rename(&self, old: &str, new: &str) -> Result<MutationResult> {
        // rename the type and decode the echoed result
        let value = self
            .inner
            .send(
                "type_rename",
                Some(json!({"old_name": old, "new_name": new})),
            )
            .await?;
        extract_obj(value)
    }

    /// Create an enum type from `KEY=VALUE` members.
    ///
    /// # Arguments
    ///
    /// * `name` - The enum type name
    /// * `values` - Comma-separated `KEY=VALUE` pairs (e.g. `RED=0,GREEN=1`)
    /// * `size` - The enum size in bytes (1, 2, 4, or 8)
    #[instrument(name = "Types::create_enum", skip_all, err(Debug))]
    pub async fn create_enum(&self, name: &str, values: &str, size: i32) -> Result<MutationResult> {
        // create the enum with the given members and width
        let value = self
            .inner
            .send(
                "type_create_enum",
                Some(json!({"name": name, "values": values, "size": size})),
            )
            .await?;
        extract_obj(value)
    }

    /// Create a typedef (type alias).
    ///
    /// # Arguments
    ///
    /// * `name` - The new typedef name
    /// * `base_type` - The base type being aliased
    #[instrument(name = "Types::typedef", skip_all, err(Debug))]
    pub async fn typedef(&self, name: &str, base_type: &str) -> Result<MutationResult> {
        // create the alias and decode the echoed result
        let value = self
            .inner
            .send(
                "type_typedef",
                Some(json!({"name": name, "base_type": base_type})),
            )
            .await?;
        extract_obj(value)
    }

    /// Add a field to a struct type.
    ///
    /// # Arguments
    ///
    /// * `type_name` - The struct type to modify
    /// * `field_name` - The new field's name
    /// * `field_type` - The new field's type
    /// * `offset` - Optional offset within the struct (appends if omitted)
    /// * `size` - Optional explicit field size
    #[instrument(name = "Types::add_field", skip_all, err(Debug))]
    pub async fn add_field(
        &self,
        type_name: &str,
        field_name: &str,
        field_type: &str,
        offset: Option<i32>,
        size: Option<i32>,
    ) -> Result<MutationResult> {
        // add the field with optional offset/size overrides
        let value = self
            .inner
            .send(
                "type_add_field",
                Some(json!({
                    "type_name": type_name,
                    "field_name": field_name,
                    "field_type": field_type,
                    "offset": offset,
                    "size": size,
                })),
            )
            .await?;
        extract_obj(value)
    }

    /// Remove a field from a struct type.
    ///
    /// # Arguments
    ///
    /// * `type_name` - The struct type to modify
    /// * `field_name` - The field to remove
    #[instrument(name = "Types::del_field", skip_all, err(Debug))]
    pub async fn del_field(&self, type_name: &str, field_name: &str) -> Result<MutationResult> {
        // remove the named field from the struct
        let value = self
            .inner
            .send(
                "type_del_field",
                Some(json!({"type_name": type_name, "field_name": field_name})),
            )
            .await?;
        extract_obj(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `type_list` envelope decodes into typed [`DataType`] rows, tolerating
    /// the `-1` size Ghidra reports for variable-length types.
    #[test]
    fn decodes_type_list_envelope() {
        // a representative bridge `type_list` payload (note the -1 size)
        let payload = json!({
            "count": 2,
            "types": [
                {"name": "int", "category": "/", "size": 4},
                {"name": "flex_array", "category": "/", "size": -1}
            ]
        });
        // decode via the exact path the `list` method uses
        let types: Vec<DataType> = extract_list(payload, "types").unwrap();
        assert_eq!(types.len(), 2);
        assert_eq!(types[0].size, Some(4));
        // Ghidra reports -1 for types without a fixed length
        assert_eq!(types[1].size, Some(-1));
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let types = Types::new(GhidraInner::dummy());
        let _clone = types.clone();
    }
}
