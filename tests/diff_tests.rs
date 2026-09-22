//! Non-Ghidra unit tests for the line-level function-diff augmenter.
//!
//! `diff functions` now returns both decompilations verbatim from the bridge
//! and computes the diff Rust-side (Myers/LCS via the `similar` crate) so the
//! sync CLI and the async library agree. That algorithm lives in the public
//! [`ghidra_cli::ipc::diff::augment_with_hunks`], so these tests exercise it
//! directly against synthetic payloads — no Ghidra install or bridge required.
//!
//! (This is the deliberate exception to the "Ghidra-gated" rule in AGENTS.md:
//! the diff algorithm is a pure Rust function with no Ghidra dependency, so a
//! plain unit test is the right coverage and must run everywhere.)

use ghidra_cli::ipc::diff::augment_with_hunks;
use serde_json::json;

/// Build a `diff_functions`-style payload with the two code bodies.
fn payload(code1: &str, code2: &str) -> serde_json::Value {
    json!({
        "func1": {"name": "a", "code": code1},
        "func2": {"name": "b", "code": code2},
    })
}

/// Identical decompilations produce no hunks and a zero-change summary.
#[test]
fn identical_functions_have_no_hunks() {
    let out = augment_with_hunks(payload(
        "int f() {\n  return 0;\n}\n",
        "int f() {\n  return 0;\n}\n",
    ));
    assert_eq!(out["hunks"].as_array().expect("hunks array").len(), 0);
    assert_eq!(out["summary"]["insertions"], json!(0));
    assert_eq!(out["summary"]["deletions"], json!(0));
}

/// A single changed line reports exactly one insertion and one deletion.
#[test]
fn single_line_change_is_one_insert_one_delete() {
    let out = augment_with_hunks(payload("a\nb\nc\n", "a\nB\nc\n"));
    assert_eq!(out["summary"]["insertions"], json!(1));
    assert_eq!(out["summary"]["deletions"], json!(1));
    assert_eq!(out["hunks"].as_array().expect("hunks array").len(), 1);
}

/// Inserting one line must NOT flag the whole following tail as changed — this
/// is precisely the bug in the old positional (index-by-index) compare that the
/// LCS diff replaced.
#[test]
fn insertion_does_not_cascade_into_the_tail() {
    let out = augment_with_hunks(payload("a\nb\nc\nd\ne\n", "a\nX\nb\nc\nd\ne\n"));
    assert_eq!(
        out["summary"]["insertions"],
        json!(1),
        "one inserted line should be one insertion, got {}",
        out["summary"]
    );
    assert_eq!(
        out["summary"]["deletions"],
        json!(0),
        "a pure insertion must report zero deletions (no positional cascade)"
    );
}

/// The hunk line tags and 1-based line numbers are emitted for downstream
/// unified-diff rendering.
#[test]
fn hunk_lines_carry_tags_and_line_numbers() {
    let out = augment_with_hunks(payload("keep\nold\n", "keep\nnew\n"));
    let hunks = out["hunks"].as_array().expect("hunks array");
    assert_eq!(hunks.len(), 1);
    let lines = hunks[0]["lines"].as_array().expect("lines array");

    // Every change carries a tag from the fixed vocabulary.
    for line in lines {
        let tag = line["tag"].as_str().expect("tag string");
        assert!(
            matches!(tag, "equal" | "insert" | "delete"),
            "unexpected tag: {}",
            tag
        );
    }

    // At least one delete (the "old" line) and one insert (the "new" line).
    assert!(lines.iter().any(|l| l["tag"] == json!("delete")));
    assert!(lines.iter().any(|l| l["tag"] == json!("insert")));
}

/// A decompile-failure-style payload (no `code` fields) passes through
/// untouched, so the error path is preserved rather than crashing the diff.
#[test]
fn payload_without_code_passes_through_unchanged() {
    let original = json!({"error": "Decompilation failed for a @ 0x1000: timeout"});
    let out = augment_with_hunks(original.clone());
    assert_eq!(out, original);
    assert!(out.get("hunks").is_none(), "no hunks should be attached");
    assert!(
        out.get("summary").is_none(),
        "no summary should be attached"
    );
}

/// If only one side has code (e.g. one function decompiled, the other failed),
/// the augmenter must not fabricate a diff — it passes the payload through.
#[test]
fn payload_with_one_sided_code_passes_through_unchanged() {
    let original = json!({
        "func1": {"name": "a", "code": "int f() { return 0; }"},
        "func2": {"name": "b", "error": "decompile failed"},
    });
    let out = augment_with_hunks(original.clone());
    assert_eq!(out, original);
    assert!(out.get("hunks").is_none());
}
