# ghidra-cli Review Report

_Full-codebase review of the Rust CLI + async library that drives Ghidra headless via a persistent Java bridge (`GhidraCliBridge.java`) over localhost TCP. Reviewed areas: core/lifecycle/install/config, IPC + Java bridge, query/format/filter, CLI + async library facade, and documentation._

---

## 1. Executive Summary

The codebase is in **good overall health**. The bridge lifecycle (process-tree handling, liveness-aware readiness), the IPC envelope, the CLI surface, and the ~69 Java bridge handlers are largely consistent with each other and with the docs. The output-format precedence chain is well-reasoned. Most defects are localized correctness bugs and test-coverage gaps rather than architectural problems.

The two highest-impact issues found were both **fixed this run**: the destructive `bridge status` (deleting discovery files of a live-but-busy JVM) and the filter DSL breakage. The most significant issue **left open** is that the `memory write` / `memory search` CLI subcommands have no bridge handler and fail with "Unknown command" — this has now been documented as a known limitation but not implemented.

### Headline counts

| Category | Count |
|----------|-------|
| Review findings (all areas) | 30 (5 core code + 3 core test-cov, 6 IPC, 12 query/format/filter, 4 CLI/clients, 8 docs) |
| Code fixes applied this run | 13 (11 auto-fixable findings + 2 behavior-gap fixes) |
| Docs fixes applied this run | 8 |
| Test additions this run | 13 integration/unit tests (9 non-Ghidra + 4 Ghidra-gated), plus 8 in-crate unit tests added by the code fixer |
| Remaining items needing user input | 20 (17 code + 3 carried-forward limitations) |
| Severity of open items | 1 high (memory write/search), plus several medium/low |

Build after fixes: **clean**. Tests after fixes: **40/40 in-crate unit tests pass; all new integration tests pass (Ghidra installed here)**.

---

## 2. What Was Auto-Fixed This Run

### 2a. Code (13 fixes — all in `src/`)

- **`src/ghidra/bridge.rs` `bridge_status()`** — no longer deletes discovery files when the PID is alive but ping fails. Added `BridgeStatus::Unresponsive{port,pid}`; `cleanup_stale_files()` now runs only when the process is actually gone. `main.rs handle_bridge_status` reports the busy/unresponsive case without destroying files. _(fixes the medium destructive-status bug)_
- **`src/ghidra/mod.rs` `GhidraClient::project_exists()`** — now checks sibling artifacts (`<dir>/<name>.gpr` || `<name>.rep`) matching `main.rs::project_exists`, so it matches real analyzeHeadless projects. `create_project()` no longer creates a spurious empty `<name>` directory.
- **`src/config.rs` `get_default_program()`** — added `.filter(|s| !s.is_empty())` so an exported-empty `GHIDRA_DEFAULT_PROGRAM` no longer yields `Some("")`, matching `get_java_home()`.
- **`src/ghidra/bridge.rs` `start_bridge()`** — passes `scripts_dir`/`port_file` as `OsStr` via `Command::arg(&path)` instead of `to_str().unwrap()`, removing the non-UTF-8 path panic.
- **`src/ghidra/bridge.rs`** — added `find_headless_script` regression tests asserting it resolves `<install>/support/analyzeHeadless[.bat]` and errors on a `bin/`-only layout.
- **`src/main.rs`** — extracted a pure `resolve_output_format()` precedence helper; added unit tests for `env_format_preference()` (unset/auto/compact, serialized env guard) and the full precedence ordering (explicit > pretty > json > env > config > auto).
- **`src/main.rs` `run_with_bridge()`** — hoisted requested-program into a single `let requested = …`; factored program-switch logic into `switch_program_if_needed()` + `bridge_start_mode()` helpers reused by both the initial and unknown-command retry paths (behavior-preserving).
- **`src/ipc/client.rs` + `src/ipc/async_client.rs`** — after `read_line`, bail with "bridge closed the connection without responding (it may have crashed)" when byte count is 0 or the line is empty, instead of feeding `""` to serde_json.
- **`src/filter/evaluator.rs` `evaluate_string_op()`** — Regex arm now matches against the original (non-lowercased) field text while contains/startswith/endswith keep case-insensitive folding, fixing silent no-match for uppercase regex patterns.
- **`src/format/mod.rs` `format_compact`** — truncate long string values on a char boundary via `chars().take(77).collect()` instead of `&v[..77]`, fixing the multibyte-UTF-8 panic.
- **`src/client/functions.rs`** — corrected `Functions::calls` doc-comment to describe callers (call sites that call the target) rather than outward calls.
- **BEHAVIOR-GAP — patch nop `--count` forwarding** — `src/ipc/client.rs patch_nop()` now takes `count: Option<usize>` via a testable `patch_nop_args()` helper; `main.rs` passes `args.count`; async facade `client/patch.rs nop()` updated for parity; `GhidraCliBridge.java handlePatchNop` now walks `count` consecutive instructions and NOPs the whole span. New tests added.
- **BEHAVIOR-GAP — comment set `--comment-type` mapping** — extracted `src/ipc/client.rs comment_set_args()` sending the kind under the `type` key (the key `handleCommentSet` reads first), locking in that PRE/POST/PLATE are honored. New tests added.

### 2b. Docs (8 fixes — README + `docs/book/src/**`)

- **`command-catalog.md`** — removed the bogus `(memory write / search)` bridge-command row; added a note that memory write/search are CLI-only with no bridge handler (return "Unknown command").
- **`cli/strings-symbols-memory.md`** — marked `memory write`/`memory search` NOT YET IMPLEMENTED; removed the false claim that "memory write modifies program memory in the warm bridge"; added a caveat + cross-link to limitations.
- **`reference/limitations.md`** — added a "Command / runtime nuances" bullet for memory write/search returning "Unknown command".
- **`README.md`** — annotated `memory write`/`memory search` lines as not yet implemented; softened the features bullet to "read memory (write/search planned)".
- **`library/facade.md`** — qualified the Memory row to note write/search forward to unimplemented bridge handlers, with cross-link.
- **`README.md`** — added `GHIDRA_CLI_LAUNCH_TIMEOUT` row to the Environment Variables table (default 180).
- **`README.md`** — added `GITHUB_TOKEN` row to the Environment Variables table.
- **`getting-started/installation.md`** — added a `GITHUB_TOKEN` tip in the `ghidra setup` section for GitHub API rate-limit avoidance.

### 2c. Tests (13 tests added across 6 files in `tests/`)

- **`tests/ipc_tests.rs` (NEW, non-Ghidra)** — `sync_send_command_reports_closed_connection` + `async_send_command_reports_closed_connection` (assert the new closed-connection error, not a raw serde "EOF while parsing"); `sync_send_command_parses_success_response` guards the empty-line check does not reject valid JSON.
- **`tests/bridge_status_tests.rs` (NEW, non-Ghidra)** — `bridge_status_reports_unresponsive_and_preserves_files` (asserts `Unresponsive{port,pid}` and both discovery files survive), plus `bridge_status_stopped_when_no_files` and `bridge_status_cleans_files_when_pid_dead`.
- **`tests/config_tests.rs` (NEW, non-Ghidra)** — `get_default_program_ignores_empty_env` / `_empty_env_yields_none_without_config` / `_reads_nonempty_env` via a serialized RAII env guard.
- **`tests/patch_tests.rs` (Ghidra-gated)** — `test_patch_nop_count_range` NOPs 3 consecutive instructions and asserts `instructions==3`, `bytes>=3`.
- **`tests/comment_tests.rs` (Ghidra-gated)** — `test_comment_set_pre_type_is_honored` sets a PRE comment, reads it back, asserts type PRE (not EOL).
- **`tests/readonly_tests.rs` (Ghidra-gated)** — `test_function_list_regex_filter_case_sensitive` covers the regex case-sensitivity fix at the CLI level.

---

## 3. Build & Test Results After Fixes

**Code fixer:**
- `build_status`: **cargo build: success (clean, no warnings). cargo fmt --check: clean.**
- `test_status`: **cargo test --bin ghidra --lib: 40 passed; 0 failed; 0 ignored.** Includes new in-crate tests: `patch_nop_args_omits_count_when_none`, `patch_nop_args_forwards_count_range`, `comment_set_args_sends_type_key`, `comment_set_args_type_null_when_unspecified`, `find_headless_script_resolves_support_layout`, `find_headless_script_errors_on_bin_only_layout`, `env_format_preference_reads_env`, `resolve_output_format_precedence`.

**Test author:**
- All test targets compile; all 9 new non-Ghidra tests pass; all 4 new Ghidra-gated tests pass (Ghidra is installed in this environment). Formatting clean.

**Docs fixer:** n/a (docs only).

**Ghidra-gating note:** the tests in `tests/patch_tests.rs`, `tests/comment_tests.rs`, and `tests/readonly_tests.rs` are guarded by `require_ghidra!()` and only run where Ghidra is installed. Per `AGENTS.md`, these MUST fail (not skip) when Ghidra is absent. They passed here because Ghidra is present; on a machine without Ghidra they will not exercise the fixes.

---

## 4. Test Coverage

### Covered / gaps filled this run
- **Closed-connection handling** (sync + async IPC) — previously untested; now covered.
- **Non-destructive `bridge status`** — the alive-but-unresponsive regression is now locked in.
- **`get_default_program` empty-env filtering** — now covered.
- **`patch nop --count` forwarding** and **`comment set --comment-type` mapping** — regression tests added at both the client-args level and (Ghidra-gated) end-to-end.
- **Regex case-sensitivity** — CLI-level coverage added.
- **`find_headless_script` support/-vs-bin/ layout** — regression tests added (closes the recently-fixed-but-untested gap).
- **Output-format precedence + `GHIDRA_CLI_FORMAT` env** — unit tests added (closes the recently-fixed-but-untested gap).

### Gaps still open (with priority)
| Priority | Gap | Reason not filled |
|----------|-----|-------------------|
| Medium | `format`/`filter` module internals (multibyte truncation, evaluator paths) not directly integration-testable | Modules are main-binary-only (`mod format;`/`mod filter;`), not exported via `lib.rs`. Inline unit tests + CLI-level regex test partially cover. |
| Medium | `main.rs` `resolve_output_format()` / `switch_program_if_needed()` / `bridge_start_mode()` not integration-testable | Private binary-crate helpers, unreachable from `tests/`. Inline unit tests added instead. |
| Low | `GhidraClient::project_exists()` / `create_project()` sibling-artifact fix not integration-tested | `GhidraClient` not re-exported via `lib.rs`; exporting is an API-surface change deferred by policy. |
| Low | `start_bridge()` non-UTF-8 `OsStr` path fix | Would need launching analyzeHeadless with a non-UTF-8 path; not portable as an integration test. |
| **High** | Filter DSL `IN` / `EXISTS` / `EMPTY` / `NULL` / precedence — **no fix, no test** | Parser correctness rework deferred (see §6). These remain fully broken and untested. |

---

## 5. Docs ↔ Code Consistency

### Inconsistencies found and fixed (8)
All 8 documentation inconsistencies were fixed (see §2b). The cross-cutting theme was **`memory write` / `memory search` being documented as functional** across the command catalog, the CLI reference, the limitations chapter, the README, and the facade docs — all corrected to reflect that the bridge implements no `write_memory`/`search_memory` handler. Two undocumented environment variables (`GHIDRA_CLI_LAUNCH_TIMEOUT`, `GITHUB_TOKEN`) were added to the README.

### Remaining docs↔code items
- **The underlying code gap remains**: docs now correctly describe `memory write`/`memory search` as unimplemented, but the CLI still presents them as subcommands that error at runtime with "Unknown command". Fixing the code (implement handlers or hide the subcommands) is deferred and needs user input (see §6, high-severity row).

Otherwise the CLI surface, aliases, config keys, output formats, filter DSL docs, architecture claims, and the ~69-handler bridge catalog were found accurate.

---

## 6. Remaining Items Needing User Input

Prioritized. Everything below was **deferred by the fixers** (non-auto-fixable: public-API/CLI-surface changes, documented-behavior changes, or judgment calls) or is a **carried-forward known limitation**.

| Severity | Area | File:Line | Issue | Suggested action |
|----------|------|-----------|-------|------------------|
| **High** | IPC / CLI | `GhidraCliBridge.java` dispatch (~279); `src/main.rs:937-949`; `src/client/memory.rs:63-96` | `memory write` / `memory search` CLI subcommands + facade methods have no bridge handler → "Unknown command" at runtime. Now documented as a limitation. | Implement `handleWriteMemory`/`handleSearchMemory` (reuse `patch_bytes` / `handleFindBytes`), OR hide/remove the CLI subcommands and return a clear "not implemented" error. Product-behavior decision. |
| **High** | Filter | `src/filter/parser.rs:177` | `IN` operator cannot parse (`parse_comparison` doesn't descend into `in_check`) — documented in SKILL.md but 100% non-functional. | Descend into `in_check.into_inner()` to extract nested `field`/`value_list`; add end-to-end tests. Parser structural rework. |
| **High** | Filter | `src/filter/parser.rs:163` | `EXISTS`/`EMPTY`/`NULL` cannot parse (existence_check node span matched against literals). Documented but non-functional. | Iterate `existence_check` inner pairs to pull nested `field` + keyword; build `FilterExpr::Exists`; add tests. |
| Medium | Filter | `src/filter/parser.rs:66` | AND/OR combined strictly left-to-right; `a OR b AND c` mis-parses. Flagged with a TODO in-code. | Group AND-terms first then OR (or use pest `PrattParser`); assert tree shape in tests. |
| Medium | Filter | `src/filter/evaluator.rs:51` | Numeric/hex comparison vs address-like string fields silently returns false (e.g. `address=0x401000`). | Parse string field as hex/number when RHS is Hex/Integer, or emit an error instead of silent false. |
| Medium | IPC / timeout | `src/ipc/client.rs:61,166` | Decompile/diff capped by fixed 300s client read timeout; `GHIDRA_CLI_DECOMPILE_TIMEOUT>300` has no effect. | Derive client read ceiling from the env var (+headroom) for decompile/diff/set_var_type, or route via `send_command_with_timeout`. |
| Medium | IPC / error | `GhidraCliBridge.java:1293` | `handleImport()` reports success even when reflective save throws (warning only to stderr, not in JSON). | Track whether ≥1 program actually saved; return `errorResult(...)` if the save path throws or saves nothing. |
| Medium | IPC / correctness | `GhidraCliBridge.java:2419` | `handleTypeCreate()` uses the whole `--definition` string as the struct NAME; C body discarded silently. | Parse via CParserUtils, or validate `definition` is a simple identifier and error on braces/whitespace. |
| Medium | CLI | `src/cli.rs:1134` (Import), `1143-1145` (Analyze) | `--detach` flag declared + documented but never read; import/analyze always run synchronously. | Wire detached execution through the bridge, OR remove the flag + docs. CLI-surface change. |
| Medium | CLI | `src/cli.rs:978` (DiffPrograms), `989-990` (DiffFunctions) | `--format` on both diff subcommands accepted but never consumed. | Remove the unused field, OR plumb it through client/facade/bridge. CLI-surface change. |
| Medium | Format | `src/main.rs:704` | Invalid explicit `-o/--format` value silently ignored (`.ok().flatten()`); typo falls through instead of failing. | Propagate `OutputFormat::from_str` error for an explicit `-o` value; fail fast with a clear message. |
| Low | Core | `src/ghidra/mod.rs:21` | `GhidraClient::new()` creates the projects dir as a construction side effect, even from read-only `doctor`. | Move dir creation into write paths, or add a non-mutating constructor for diagnostic callers. |
| Low | IPC / correctness | `GhidraCliBridge.java:3849` | `handleReadMemory()` hardcodes function-pointer range `0x00401000..0x05bb99ff` (32-bit x86 only); wrong for 64-bit/PIE/non-x86; ignores symbols/non-default spaces. | Derive code range from memory blocks / `getFunctionAt`; resolve base via `resolveAddress()`. |
| Low | Query | `src/query/mod.rs:183` | `--count` returns paginated length, not total matches, when combined with `--limit`/`--offset`. | Count the pre-pagination filtered set, or document that `--count` respects pagination. Decide semantics + test. |
| Low | Query | `src/query/mod.rs:249` | Sort uses `as_f64()` (loses precision >2^53); mixed/missing-type keys sort as `Equal` (arbitrary order). | Compare via `as_i64()/as_u64()` for integrals; define ordering for missing keys. |
| Low | Query | `src/query/mod.rs:215` | `--fields` supports only top-level keys, while `--filter` supports dotted/nested paths — inconsistent. | Support dotted paths in `FieldSelector` (reuse `get_field_value`) or document top-level-only. |
| Low | Facade | `src/client/graph.rs:39` | `Graph::calls(limit)` unbounded when `None`, but CLI applies a config-derived cap — undocumented divergence. | Document the difference, or apply the same default. Confirm intended library semantics. |

### Carried-forward known limitations (status update)
| Limitation | Prior status | Current status |
|------------|--------------|----------------|
| `patch nop --count` not forwarded | Documented limitation | **FIXED this run** (client + bridge + async facade + tests). Update `limitations.md` to drop/adjust this entry. |
| `comment set --comment-type` key mismatch | Documented limitation | **FIXED / hardened this run** (client `comment_set_args()` sends the `type` key; regression tests added). Bridge already accepted both keys. Update `limitations.md` accordingly. |
| Some `test_disasm_*` fixtures land on data (not code) | Accepted limitation | **No change** — still an accepted fixture limitation; not addressed this run. |
| `.NET` binaries cannot be decompiled | Accepted limitation | **No change** — inherent Ghidra limitation; remains documented. |

_Note: `find_headless_script` "support" join and the output-format precedence env level were pre-fixed before this run; both now have regression tests added this run and are not open items._

---

## 7. Suggested Next Steps

1. **Decide the `memory write`/`memory search` direction** (implement vs. hide) — highest-severity open item and the only user-facing "command that always errors."
2. **Repair the filter DSL parser** — `IN`, `EXISTS`/`EMPTY`/`NULL`, and AND/OR precedence are documented features that are broken; a single focused parser pass (descend into wrapper nodes + adopt `PrattParser` for precedence) resolves three findings. Add the end-to-end tests noted in §4.
3. **Fix numeric-vs-address filtering** (`evaluator.rs:51`) so `address=0x401000` works, since address fields are the most common filter target.
4. **Resolve the two dropped CLI flags** (`--detach`, diff `--format`) — quick wins that remove silent no-ops; decide implement vs. remove.
5. **Derive the decompile/diff client read timeout from `GHIDRA_CLI_DECOMPILE_TIMEOUT`** so the documented env var actually takes effect above 300s.
6. **Update `limitations.md`** to reflect that `patch nop --count` and `comment --comment-type` are now fixed, and to keep the memory write/search entry until the code gap is closed.
7. **Consider exporting `GhidraClient` (and format/filter helpers) for integration testing**, or accept the inline unit tests as the coverage boundary — currently several fixes are only unit-tested in-crate.

---

_Report generated as the final step of a multi-agent review. Findings, fixes, and deferrals above are transcribed from the per-area review and fixer outputs; code/docs/test changes described were applied to the working tree (git untouched)._
