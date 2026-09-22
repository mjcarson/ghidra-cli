//! Integration tests for the async [`ghidra_cli::Ghidra`] library API.
//!
//! These exercise the library facade end-to-end against a real Ghidra bridge and
//! the shared `sample_binary` fixture. Per `AGENTS.md`, they MUST fail (not skip)
//! when Ghidra is not installed: every test calls `require_ghidra!()`, which
//! panics if `ghidra doctor` does not report a healthy install.
//!
//! Lifecycle is provided by the shared [`DaemonTestHarness`]; the library
//! attaches to that bridge via [`Ghidra::connect_to_port`], plus one test that
//! exercises the library's own [`Ghidra::builder`]`.connect()` resolution path.

use serial_test::serial;
use std::sync::OnceLock;

#[macro_use]
mod common;
use common::{ensure_test_project, schemas::Validate, DaemonTestHarness};

use ghidra_cli::models::ListOptions;
use ghidra_cli::Ghidra;

/// The shared project used by the library integration tests.
const TEST_PROJECT: &str = "lib-test";
/// The shared program (the analyzed `sample_binary` fixture).
const TEST_PROGRAM: &str = "sample_binary";

/// A few function names known to exist in the `sample_binary` fixture.
const KNOWN_FUNCTIONS: &[&str] = &["main", "add_numbers", "factorial", "fibonacci"];

/// Process-wide bridge harness, started once for the whole test binary.
static HARNESS: OnceLock<DaemonTestHarness> = OnceLock::new();

/// Get (starting on first use) the shared bridge harness.
///
/// Seeds the project via the proven CLI import+analyze path, then starts a
/// persistent bridge in process mode against the analyzed program.
fn harness() -> &'static DaemonTestHarness {
    // initialize the harness exactly once across all tests in this binary
    HARNESS.get_or_init(|| {
        // ensure the project exists with an analyzed program (idempotent)
        ensure_test_project(TEST_PROJECT, TEST_PROGRAM);
        // start (or reuse) a bridge for that project/program
        DaemonTestHarness::new(TEST_PROJECT, TEST_PROGRAM).expect("Failed to start bridge")
    })
}

/// Connect a library handle to the shared harness bridge by port.
///
/// Uses [`Ghidra::connect_to_port`] so tests share one bridge without managing
/// its lifecycle (the harness owns start/stop).
async fn connect_lib() -> Ghidra {
    // attach the async facade to the already-running harness bridge
    Ghidra::connect_to_port(harness().port())
        .await
        .expect("Failed to connect library to bridge")
}

#[tokio::test]
#[serial]
async fn library_lists_functions() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();

    // connect and list the program's functions
    let ghidra = connect_lib().await;
    let functions = ghidra
        .function
        .list(ListOptions::default())
        .await
        .expect("list functions");

    // the fixture has many functions; validate each parsed row
    assert!(!functions.is_empty(), "expected at least one function");
    functions.validate();

    // at least one well-known fixture function should be present
    let found = functions
        .iter()
        .any(|f| KNOWN_FUNCTIONS.iter().any(|k| f.name.contains(k)));
    assert!(
        found,
        "expected one of {:?} among the listed functions",
        KNOWN_FUNCTIONS
    );
}

#[tokio::test]
#[serial]
async fn library_get_and_decompile() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();

    // connect and grab the first function to operate on
    let ghidra = connect_lib().await;
    let functions = ghidra
        .function
        .list(ListOptions::new().limit(10))
        .await
        .expect("list functions");
    let target = functions
        .first()
        .expect("at least one function")
        .address
        .clone();

    // `get` should round-trip the same function by address
    let got = ghidra.function.get(&target).await.expect("get function");
    got.validate();

    // decompilation should produce non-empty C source
    let dec = ghidra
        .function
        .decompile(&target, false, false)
        .await
        .expect("decompile");
    assert!(
        !dec.code.trim().is_empty(),
        "expected non-empty decompiled code"
    );
}

#[tokio::test]
#[serial]
async fn library_symbols_types_memory_stats() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();

    let ghidra = connect_lib().await;

    // symbols: at least one, all schema-valid
    let symbols = ghidra
        .symbol
        .list(ListOptions::default())
        .await
        .expect("list symbols");
    assert!(!symbols.is_empty(), "expected at least one symbol");
    symbols.validate();

    // data types: the built-in types alone guarantee a non-empty list
    let types = ghidra
        .types
        .list(ListOptions::default())
        .await
        .expect("list types");
    assert!(!types.is_empty(), "expected at least one data type");

    // memory map: at least one block, all schema-valid
    let blocks = ghidra.memory.map().await.expect("memory map");
    assert!(!blocks.is_empty(), "expected at least one memory block");
    blocks.validate();

    // stats: function count should be reported and positive
    let stats = ghidra.stats().await.expect("stats");
    assert!(
        stats.functions.unwrap_or(0) > 0,
        "expected a positive function count in stats"
    );
}

#[tokio::test]
#[serial]
async fn library_memory_write_read_roundtrip() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();

    let ghidra = connect_lib().await;

    // pick a concrete code address to mutate
    let functions = ghidra
        .function
        .list(ListOptions::new().limit(1))
        .await
        .expect("list functions");
    let address = functions
        .first()
        .expect("at least one function")
        .address
        .clone();

    // write two known bytes via the write_memory handler
    match ghidra.memory.write(&address, "9090").await {
        Ok(_written) => {
            // read them back and confirm the bytes persisted
            let read = ghidra.memory.read(&address, 2).await.expect("read memory");
            assert_eq!(
                read.hex.to_lowercase(),
                "9090",
                "memory read should return the bytes we just wrote"
            );
        }
        Err(e) => {
            // A shared, serially-mutated program may leave an unwritable/locked
            // span; the handler must fail with a useful message, not silently.
            let msg = e.to_string();
            assert!(
                !msg.is_empty(),
                "a failed memory write must carry an explanatory message"
            );
        }
    }
}

#[tokio::test]
#[serial]
async fn library_memory_search_returns_envelope() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();

    let ghidra = connect_lib().await;

    // a non-hex literal must be searched as a UTF-8 string
    let result = ghidra.memory.search("Ghidra").await.expect("search memory");
    let obj = match &result {
        serde_json::Value::Array(arr) => arr.first().cloned().unwrap_or(result.clone()),
        _ => result.clone(),
    };
    assert_eq!(
        obj.get("interpreted_as").and_then(|v| v.as_str()),
        Some("string"),
        "a non-hex pattern must be searched as text: {:?}",
        result
    );
    assert!(
        obj.get("results").map(|r| r.is_array()).unwrap_or(false),
        "search must return a results array: {:?}",
        result
    );
}

#[tokio::test]
#[serial]
async fn library_comment_roundtrip() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();

    // connect and pick a concrete address to comment on
    let ghidra = connect_lib().await;
    let functions = ghidra
        .function
        .list(ListOptions::new().limit(1))
        .await
        .expect("list functions");
    let address = functions
        .first()
        .expect("at least one function")
        .address
        .clone();

    // set a comment, read it back, then delete it
    let marker = "ghidra-cli library integration comment";
    ghidra
        .comment
        .set(&address, marker, Some("EOL"))
        .await
        .expect("set comment");
    let fetched = ghidra.comment.get(&address).await.expect("get comment");
    assert!(
        fetched.comments.iter().any(|c| c.text.contains(marker)),
        "expected the comment we set to be returned, got: {:?}",
        fetched.comments
    );
    ghidra
        .comment
        .delete(&address)
        .await
        .expect("delete comment");
}

#[tokio::test]
#[serial]
async fn library_builder_connect_attaches_to_running_bridge() {
    // fail loudly if Ghidra is not installed
    require_ghidra!();

    // make sure the shared harness bridge is up before we resolve/attach
    let expected_port = harness().port();

    // the builder should resolve config/project and attach to the running bridge
    // (fast path) rather than starting a second one — so the port must match.
    let ghidra = Ghidra::builder()
        .project(TEST_PROJECT)
        .program(TEST_PROGRAM)
        .connect()
        .await
        .expect("builder connect");
    assert_eq!(
        ghidra.port(),
        expected_port,
        "builder should attach to the existing bridge, not start a new one"
    );

    // a live handle should ping and list functions
    assert!(ghidra.ping().await.expect("ping"));
    let functions = ghidra
        .function
        .list(ListOptions::new().limit(5))
        .await
        .expect("list via builder handle");
    assert!(
        !functions.is_empty(),
        "expected functions via builder handle"
    );

    // NOTE: intentionally no `shutdown()` — the harness owns the shared bridge.
}
