//! Integration tests for the batch mutation commands of the async facade.
//!
//! `rename_function_batch`, `symbol_rename_batch`, and `comment_set_batch`
//! apply a whole list of items in one bridge call. These tests run them
//! against a real bridge over the shared `sample_binary` fixture, in a project
//! of their own so the renames never leak into other suites. Per `AGENTS.md`
//! they fail (not skip) when Ghidra is not installed.

use serial_test::serial;
use std::sync::OnceLock;

#[macro_use]
mod common;
use common::{ensure_test_project, DaemonTestHarness};

use ghidra_cli::models::{BatchStatus, CommentItem, RenameItem};
use ghidra_cli::Ghidra;

/// The project only the batch tests mutate.
const TEST_PROJECT: &str = "batch-test";
/// The shared program (the analyzed `sample_binary` fixture).
const TEST_PROGRAM: &str = "sample_binary";

/// Process-wide bridge harness, started once for the whole test binary.
static HARNESS: OnceLock<DaemonTestHarness> = OnceLock::new();

/// Get (starting on first use) the shared bridge harness.
fn harness() -> &'static DaemonTestHarness {
    // seed the project once, then start a persistent bridge against it
    HARNESS.get_or_init(|| {
        ensure_test_project(TEST_PROJECT, TEST_PROGRAM);
        DaemonTestHarness::new(TEST_PROJECT, TEST_PROGRAM).expect("Failed to start bridge")
    })
}

/// Connect a library handle to the shared harness bridge by port.
async fn connect_lib() -> Ghidra {
    // attach the async facade to the already-running harness bridge
    Ghidra::connect_to_port(harness().port())
        .await
        .expect("Failed to connect library to bridge")
}

/// The entry address of a fixture function, found by name.
///
/// # Arguments
///
/// * `ghidra` - The connected facade
/// * `name` - A name the fixture's function carries (macOS may prefix `_`)
async fn entry_of(ghidra: &Ghidra, name: &str) -> String {
    // try the plain name, then the underscore-prefixed one
    match ghidra.function.get(name).await {
        Ok(found) => found.address,
        Err(_) => {
            ghidra
                .function
                .get(&format!("_{name}"))
                .await
                .expect("fixture function")
                .address
        }
    }
}

/// An address one byte past another, as `0x<hex>`.
///
/// # Arguments
///
/// * `address` - A hex address, with or without `0x` or a space prefix
fn one_past(address: &str) -> String {
    // drop any `space:` and `0x` prefix before parsing the hex digits
    let digits = address.rsplit(':').next().unwrap_or(address);
    let digits = digits.trim_start_matches("0x");
    let value = u64::from_str_radix(digits, 16).expect("hex address");
    format!("0x{:x}", value + 1)
}

/// One function batch renames, reports in-place and failed items, and sees earlier items.
#[tokio::test]
#[serial]
async fn rename_function_batch_reports_each_item() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();
    let ghidra = connect_lib().await;
    let tag = std::process::id();
    let add = entry_of(&ghidra, "add_numbers").await;
    let fact = entry_of(&ghidra, "factorial").await;
    let fib = entry_of(&ghidra, "fibonacci").await;
    let fact_name = ghidra.function.get(&fact).await.expect("factorial").name;
    let first = format!("batch_add_{tag}");
    let second = format!("batch_add2_{tag}");
    // a mix of renames, an in-place name, a conflict, and unresolvable targets
    let items = vec![
        RenameItem::new(add.clone(), first.clone()),
        RenameItem::new(first.clone(), second.clone()),
        RenameItem::new(fact.clone(), fact_name.clone()),
        RenameItem::new(fib.clone(), second.clone()),
        RenameItem::new(one_past(&fib), format!("batch_inside_{tag}")),
        RenameItem::new(format!("no_such_function_{tag}"), "unused"),
        RenameItem::new("", "unused"),
        RenameItem::new(fact.clone(), format!("batch fact {tag}")),
    ];
    let rows = ghidra
        .function
        .rename_batch(&items)
        .await
        .expect("batch call");
    // each row reports its own item
    let statuses: Vec<BatchStatus> = rows.iter().map(|row| row.status).collect();
    assert_eq!(
        statuses,
        vec![
            BatchStatus::Renamed,
            BatchStatus::Renamed,
            BatchStatus::Unchanged,
            BatchStatus::Failed,
            BatchStatus::Failed,
            BatchStatus::Failed,
            BatchStatus::Failed,
            BatchStatus::Renamed,
        ],
        "rows: {rows:?}"
    );
    // a name with spaces is applied with underscores, and the row says so
    let spaced = format!("batch_fact_{tag}");
    assert_eq!(rows[7].name.as_deref(), Some(spaced.as_str()));
    assert_eq!(rows[0].name, None);
    assert_eq!(
        ghidra.function.get(&fact).await.expect("factorial").name,
        spaced
    );
    assert!(rows[3]
        .error
        .as_deref()
        .unwrap_or("")
        .contains("already names"));
    assert!(rows[4].error.as_deref().unwrap_or("").contains("inside"));
    assert!(rows[5]
        .error
        .as_deref()
        .unwrap_or("")
        .contains("no function"));
    // the later item's rename landed on the same function
    let renamed = ghidra.function.get(&add).await.expect("renamed function");
    assert_eq!(renamed.name, second);
    // the failed items left their functions alone
    let untouched = ghidra.function.get(&fib).await.expect("fibonacci");
    assert_ne!(untouched.name, second);
    // the same spaced name again is already in place
    let again = ghidra
        .function
        .rename_batch(&[RenameItem::new(fact.clone(), format!("batch fact {tag}"))])
        .await
        .expect("again");
    assert_eq!(again[0].status, BatchStatus::Unchanged);
    // restore the fixture's names for later runs
    let restore = ghidra
        .function
        .rename_batch(&[
            RenameItem::new(add.clone(), "add_numbers"),
            RenameItem::new(fact.clone(), fact_name.clone()),
        ])
        .await
        .expect("restore");
    assert_eq!(restore[0].status, BatchStatus::Renamed);
    assert_eq!(restore[1].status, BatchStatus::Renamed);
}

/// One symbol batch renames labels and refuses conflicts and missing symbols.
#[tokio::test]
#[serial]
async fn symbol_rename_batch_reports_each_item() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();
    let ghidra = connect_lib().await;
    let tag = std::process::id();
    let main = entry_of(&ghidra, "main").await;
    let label = format!("batch_label_{tag}");
    let renamed = format!("batch_label_renamed_{tag}");
    // a fresh label to rename
    ghidra
        .symbol
        .create(&one_past(&main), &label)
        .await
        .expect("create label");
    let items = vec![
        RenameItem::new(label.clone(), renamed.clone()),
        RenameItem::new(renamed.clone(), renamed.clone()),
        RenameItem::new(renamed.clone(), "main"),
        RenameItem::new(format!("no_such_symbol_{tag}"), "unused"),
    ];
    let rows = ghidra
        .symbol
        .rename_batch(&items)
        .await
        .expect("batch call");
    let statuses: Vec<BatchStatus> = rows.iter().map(|row| row.status).collect();
    assert_eq!(
        statuses,
        vec![
            BatchStatus::Renamed,
            BatchStatus::Unchanged,
            BatchStatus::Failed,
            BatchStatus::Failed,
        ],
        "rows: {rows:?}"
    );
    assert!(rows[2]
        .error
        .as_deref()
        .unwrap_or("")
        .contains("already names"));
    // the label carries its new name
    let found = ghidra.symbol.get(&renamed).await.expect("renamed label");
    assert_eq!(found.name, renamed);
    // remove the label so the project stays as seeded
    ghidra.symbol.delete(&renamed).await.expect("delete label");
}

/// One comment batch sets comments, reports unchanged text, and refuses bad items.
#[tokio::test]
#[serial]
async fn comment_set_batch_reports_each_item() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();
    let ghidra = connect_lib().await;
    let tag = std::process::id();
    let add = entry_of(&ghidra, "add_numbers").await;
    let fact = entry_of(&ghidra, "factorial").await;
    let eol = format!("batch eol {tag}");
    let pre = format!("batch pre {tag}");
    let item = |address: &str, text: &str, kind: Option<&str>| CommentItem {
        address: address.to_owned(),
        text: text.to_owned(),
        comment_type: kind.map(str::to_owned),
    };
    // two new comments, then the first again, a bad kind, and a bad address
    let items = vec![
        item(&add, &eol, None),
        item(&fact, &pre, Some("PRE")),
        item(&add, &eol, Some("EOL")),
        item(&add, "x", Some("SIDEWAYS")),
        item(&format!("no_such_place_{tag}"), "x", None),
    ];
    let rows = ghidra.comment.set_batch(&items).await.expect("batch call");
    let statuses: Vec<BatchStatus> = rows.iter().map(|row| row.status).collect();
    assert_eq!(
        statuses,
        vec![
            BatchStatus::Set,
            BatchStatus::Set,
            BatchStatus::Unchanged,
            BatchStatus::Failed,
            BatchStatus::Failed,
        ],
        "rows: {rows:?}"
    );
    // both comments read back
    let at_add = ghidra.comment.get(&add).await.expect("comments at add");
    assert!(at_add.comments.iter().any(|c| c.text == eol));
    let at_fact = ghidra
        .comment
        .get(&fact)
        .await
        .expect("comments at factorial");
    assert!(at_fact.comments.iter().any(|c| c.text == pre));
    // remove them so the project stays as seeded
    ghidra.comment.delete(&add).await.expect("delete");
    ghidra.comment.delete(&fact).await.expect("delete");
}

/// A function whose name reads as hex is still found by name.
#[tokio::test]
#[serial]
async fn rename_function_batch_finds_hex_looking_names() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();
    let ghidra = connect_lib().await;
    let fib = entry_of(&ghidra, "fibonacci").await;
    let fib_name = ghidra.function.get(&fib).await.expect("fibonacci").name;
    // name the function something Ghidra would also parse as an address
    let first = ghidra
        .function
        .rename_batch(&[RenameItem::new(fib.clone(), "fade")])
        .await
        .expect("first batch");
    assert_eq!(first[0].status, BatchStatus::Renamed, "{first:?}");
    // the name still finds it, and renames it back
    let back = ghidra
        .function
        .rename_batch(&[RenameItem::new("fade", fib_name.clone())])
        .await
        .expect("second batch");
    assert_eq!(back[0].status, BatchStatus::Renamed, "{back:?}");
    assert_eq!(
        ghidra.function.get(&fib).await.expect("fibonacci").name,
        fib_name
    );
}

/// A malformed item fails alone instead of rolling back the whole batch.
#[tokio::test]
#[serial]
async fn malformed_batch_items_fail_alone() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();
    let ghidra = connect_lib().await;
    let tag = std::process::id();
    let add = entry_of(&ghidra, "add_numbers").await;
    let renamed = format!("batch_malformed_{tag}");
    // a raw request whose second item carries an object where a name belongs
    let reply = ghidra
        .command(
            "rename_function_batch",
            Some(serde_json::json!({"items": [
                {"old_name": add, "new_name": renamed},
                {"old_name": {"nested": true}, "new_name": "unused"},
            ]})),
        )
        .await
        .expect("the batch call");
    let rows = reply["results"].as_array().cloned().expect("result rows");
    assert_eq!(rows.len(), 2, "{reply}");
    assert_eq!(rows[0]["status"], "renamed", "{reply}");
    assert_eq!(rows[1]["status"], "failed", "{reply}");
    // the good item stayed applied
    assert_eq!(ghidra.function.get(&add).await.expect("add").name, renamed);
    // restore the fixture's name for later runs
    ghidra
        .function
        .rename_batch(&[RenameItem::new(add.clone(), "add_numbers")])
        .await
        .expect("restore");
}

/// An empty batch is a valid no-op that answers no rows.
#[tokio::test]
#[serial]
async fn empty_batch_is_a_no_op() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();
    let ghidra = connect_lib().await;
    // the bridge accepts the empty list and answers an empty result list
    let rows = ghidra
        .function
        .rename_batch(&[])
        .await
        .expect("empty batch");
    assert!(rows.is_empty());
}
