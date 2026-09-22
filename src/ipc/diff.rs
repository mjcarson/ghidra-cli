//! Line-level diff post-processing for the `diff_functions` command.
//!
//! The bridge returns both functions' full decompiled C text (`func1.code` /
//! `func2.code`) and computes no diff itself. This module runs a Myers/LCS
//! line diff (via the `similar` crate) over those two texts and augments the
//! payload with a `hunks` array plus an insert/delete summary. Keeping the diff
//! here means it is identical for the sync CLI and the async library, and it is
//! unit-testable without a running Ghidra.

use serde_json::{json, Value};
use similar::{ChangeTag, TextDiff};

/// Augment a raw `diff_functions` payload with a line-level `hunks` array.
///
/// If both `func1.code` and `func2.code` are present as strings, this computes
/// grouped diff hunks and attaches:
/// - `hunks`: an array of `{old_start, old_len, new_start, new_len, lines}`
///   where each line is `{tag: "insert"|"delete"|"equal", content, old_lineno,
///   new_lineno}`.
/// - `summary`: `{insertions, deletions}` line counts.
///
/// When either code field is missing (e.g. a decompile-failure payload passed
/// through), the payload is returned unchanged so error paths are preserved.
pub fn augment_with_hunks(mut payload: Value) -> Value {
    let code1 = payload
        .get("func1")
        .and_then(|f| f.get("code"))
        .and_then(|c| c.as_str());
    let code2 = payload
        .get("func2")
        .and_then(|f| f.get("code"))
        .and_then(|c| c.as_str());

    let (code1, code2) = match (code1, code2) {
        (Some(a), Some(b)) => (a, b),
        _ => return payload,
    };

    let (hunks, insertions, deletions) = compute_hunks(code1, code2);

    if let Value::Object(map) = &mut payload {
        map.insert("hunks".to_string(), hunks);
        map.insert(
            "summary".to_string(),
            json!({"insertions": insertions, "deletions": deletions}),
        );
    }
    payload
}

/// Compute grouped diff hunks between two texts.
///
/// Returns the `hunks` JSON array plus total insertion/deletion line counts.
fn compute_hunks(old: &str, new: &str) -> (Value, usize, usize) {
    let diff = TextDiff::from_lines(old, new);
    let mut hunks = Vec::new();
    let mut insertions = 0usize;
    let mut deletions = 0usize;

    // Group ops with 3 lines of surrounding context, the unified-diff default.
    for group in diff.grouped_ops(3) {
        let mut lines = Vec::new();
        // Hunk header ranges (0-based op indices -> 1-based display line nums).
        let first = group.first().expect("group is non-empty");
        let last = group.last().expect("group is non-empty");
        let old_start = first.old_range().start;
        let old_end = last.old_range().end;
        let new_start = first.new_range().start;
        let new_end = last.new_range().end;

        for op in &group {
            for change in diff.iter_changes(op) {
                let tag = match change.tag() {
                    ChangeTag::Insert => {
                        insertions += 1;
                        "insert"
                    }
                    ChangeTag::Delete => {
                        deletions += 1;
                        "delete"
                    }
                    ChangeTag::Equal => "equal",
                };
                lines.push(json!({
                    "tag": tag,
                    "content": change.value().trim_end_matches('\n'),
                    "old_lineno": change.old_index().map(|i| i + 1),
                    "new_lineno": change.new_index().map(|i| i + 1),
                }));
            }
        }

        hunks.push(json!({
            "old_start": old_start + 1,
            "old_len": old_end - old_start,
            "new_start": new_start + 1,
            "new_len": new_end - new_start,
            "lines": lines,
        }));
    }

    (Value::Array(hunks), insertions, deletions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_code_has_no_hunks() {
        let (hunks, ins, del) = compute_hunks("a\nb\nc\n", "a\nb\nc\n");
        assert_eq!(hunks.as_array().unwrap().len(), 0);
        assert_eq!(ins, 0);
        assert_eq!(del, 0);
    }

    #[test]
    fn single_line_change_is_one_insert_one_delete() {
        // one line differs in the middle
        let (hunks, ins, del) = compute_hunks("a\nb\nc\n", "a\nB\nc\n");
        assert_eq!(hunks.as_array().unwrap().len(), 1);
        assert_eq!(ins, 1);
        assert_eq!(del, 1);
    }

    #[test]
    fn insertion_does_not_flag_whole_tail_as_changed() {
        // Inserting one line must NOT report every following line as changed
        // (the bug in the old positional compare).
        let (_hunks, ins, del) = compute_hunks("a\nb\nc\nd\n", "a\nX\nb\nc\nd\n");
        assert_eq!(ins, 1);
        assert_eq!(del, 0);
    }

    #[test]
    fn augment_attaches_hunks_and_summary() {
        let payload = json!({
            "func1": {"name": "f", "code": "a\nb\n"},
            "func2": {"name": "g", "code": "a\nc\n"},
        });
        let out = augment_with_hunks(payload);
        assert!(out["hunks"].is_array());
        assert_eq!(out["summary"]["insertions"], json!(1));
        assert_eq!(out["summary"]["deletions"], json!(1));
    }

    #[test]
    fn augment_passes_through_when_code_missing() {
        // a decompile-failure-style payload without code fields is untouched
        let payload = json!({"error": "Decompilation failed"});
        let out = augment_with_hunks(payload.clone());
        assert_eq!(out, payload);
        assert!(out.get("hunks").is_none());
    }
}
