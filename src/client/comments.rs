//! Comment operations for the [`crate::Ghidra`] facade (`ghidra.comment`).
//!
//! [`Comments`] lists comments, fetches all comments at an address (grouped by
//! kind), and sets/deletes them. `list` yields flat [`crate::models::Comment`]
//! rows; `get` yields a [`crate::models::CommentSet`]; mutations return
//! [`crate::models::MutationResult`].

use std::sync::Arc;

use anyhow::Result;
use serde_json::json;
use tracing::instrument;

use super::{extract_batch, extract_list, extract_obj, GhidraInner};
use crate::models::{
    BatchItemResult, Comment, CommentItem, CommentSet, ListOptions, MutationResult,
};

/// Comment operations, reached via `ghidra.comment`.
#[derive(Clone)]
pub struct Comments {
    /// Shared connection + bridge context.
    inner: Arc<GhidraInner>,
}

impl Comments {
    /// Wrap a shared context in a comment-operations handle.
    ///
    /// # Arguments
    ///
    /// * `inner` - The shared connection/bridge context
    pub(crate) fn new(inner: Arc<GhidraInner>) -> Self {
        Self { inner }
    }

    /// List the comments in the current program.
    ///
    /// # Arguments
    ///
    /// * `opts` - Result limit and server-side text filter
    #[instrument(name = "Comments::list", skip_all, err(Debug))]
    pub async fn list(&self, opts: ListOptions) -> Result<Vec<Comment>> {
        // request the comment list with optional limit + filter
        let value = self
            .inner
            .send(
                "comment_list",
                Some(json!({"limit": opts.limit, "filter": opts.filter})),
            )
            .await?;
        // decode the "comments" envelope
        extract_list(value, "comments")
    }

    /// Get all comments at an address (grouped by kind).
    ///
    /// # Arguments
    ///
    /// * `address` - The address to read comments from
    #[instrument(name = "Comments::get", skip_all, err(Debug))]
    pub async fn get(&self, address: &str) -> Result<CommentSet> {
        // fetch and decode the {address, comments:[...]} container
        let value = self
            .inner
            .send("comment_get", Some(json!({"address": address})))
            .await?;
        extract_obj(value)
    }

    /// Set the comment at an address.
    ///
    /// # Arguments
    ///
    /// * `address` - The address to comment
    /// * `text` - The comment text
    /// * `comment_type` - Optional kind (`EOL`, `PRE`, `POST`, `PLATE`)
    #[instrument(name = "Comments::set", skip_all, err(Debug))]
    pub async fn set(
        &self,
        address: &str,
        text: &str,
        comment_type: Option<&str>,
    ) -> Result<MutationResult> {
        // set the comment (optionally specifying its type)
        let value = self
            .inner
            .send(
                "comment_set",
                Some(json!({"address": address, "text": text, "type": comment_type})),
            )
            .await?;
        extract_obj(value)
    }

    /// Set many comments in one bridge call, one transaction, and one save.
    ///
    /// Each item's address may be an address, `FUN_<hex>` locator, or name.
    /// An item whose comment already reads the same text is `unchanged`; a
    /// failed item reports why in its row and the rest still apply.
    ///
    /// # Arguments
    ///
    /// * `items` - The comments to set, in order
    #[instrument(name = "Comments::set_batch", skip_all, fields(items = items.len()), err(Debug))]
    pub async fn set_batch(&self, items: &[CommentItem]) -> Result<Vec<BatchItemResult>> {
        // a large batch runs as a long op so it never hits the short read timeout
        let value = self
            .inner
            .send_long("comment_set_batch", Some(json!({"items": items})))
            .await?;
        // one row per item, in request order
        extract_batch(value, items.len())
    }

    /// Delete the comment at an address.
    ///
    /// # Arguments
    ///
    /// * `address` - The address whose comment to delete
    #[instrument(name = "Comments::delete", skip_all, err(Debug))]
    pub async fn delete(&self, address: &str) -> Result<MutationResult> {
        // delete the comment at the address
        let value = self
            .inner
            .send("comment_delete", Some(json!({"address": address})))
            .await?;
        extract_obj(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `comment_list` envelope decodes into flat [`Comment`] rows, mapping the
    /// bridge's `type` key onto `comment_type`.
    #[test]
    fn decodes_comment_list_envelope() {
        // a representative bridge `comment_list` payload (note the `type` key)
        let payload = json!({
            "count": 1,
            "comments": [{
                "address": "00401000",
                "type": "EOL",
                "text": "entry point"
            }]
        });
        // decode via the exact path the `list` method uses
        let comments: Vec<Comment> = extract_list(payload, "comments").unwrap();
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].comment_type, "EOL");
    }

    /// A `comment_get` payload decodes into a grouped [`CommentSet`].
    #[test]
    fn decodes_comment_get_container() {
        // a representative bridge `comment_get` payload
        let payload = json!({
            "address": "00401000",
            "comments": [
                {"type": "EOL", "text": "hello"},
                {"type": "PRE", "text": "prologue"}
            ]
        });
        // decode via the exact path the `get` method uses
        let set: CommentSet = extract_obj(payload).unwrap();
        assert_eq!(set.address, "00401000");
        assert_eq!(set.comments.len(), 2);
        assert!(set.comments.iter().any(|c| c.comment_type == "PRE"));
    }

    /// The handle constructs and clones cheaply.
    #[test]
    fn constructs_and_clones() {
        // build a handle over a dummy context and clone it
        let comments = Comments::new(GhidraInner::dummy());
        let _clone = comments.clone();
    }
}
