# ghidra-cli Review Report

_Full-codebase review of the Rust CLI + async library that drives Ghidra headless via a persistent Java bridge (`GhidraCliBridge.java`) over localhost TCP. Reviewed areas: core/lifecycle/install/config, IPC + Java bridge, query/format/filter, CLI + async library facade, and documentation._

---

## 1. Executive Summary

The codebase is in **good overall health**. The bridge lifecycle (process-tree handling, liveness-aware readiness), the IPC envelope, the CLI surface, and the ~69 Java bridge handlers are largely consistent with each other and with the docs. The output-format precedence chain is well-reasoned. Most defects are localized correctness bugs and test-coverage gaps rather than architectural problems.

The destructive `bridge status` (deleting discovery files of a live-but-busy JVM) was fixed in the review pass. A subsequent **pass-through purification pass** (see §0 below) then removed the heuristic analysis wrappers and closed several of the items this review had left open — including implementing `memory write` / `memory search`, replacing the `diff programs` stub with Ghidra's native engine, giving `diff functions` a real line-level diff, and fixing `patch nop` to emit architecture-correct NOPs. A follow-up **filter-DSL pass** then repaired the parser so `IN`, `EXISTS`/`EMPTY`/`NULL`, and `AND`/`OR` precedence all work (see §0.1). The remaining open items are lower-severity polish (numeric-vs-address comparison, the unused `--detach`/diff `--format` flags, the decompile-timeout ceiling) — see §6.

A subsequent **interface-fidelity pass** (see §0.2) then audited the full three-hop command contract against the real Ghidra 12.1.3 source, auto-fixing 20+ behavior-preserving mismatches (null-body `create_function`, JSON-key drops in `decompile`/`patch`/`disasm`/`symbol get`, the x86-only pointer heuristic, the lowercase-NOP assembler failure, and the export `save()` lock bug) and recording the remaining product/semantics decisions in §6a. A final **high-item resolution pass** (see §0.3) then cleared the three High items it left open — `import --program` rename, the `ExportResult` decode contract, and the `type create` arg — so the remaining open items are all Medium/Low polish. A **pass-through expansion** (see §0.4) then added high-value wrappers the tool lacked (equates, function flags, variable rename, reference create/delete, listing clear/disassemble, entry points, repeatable comments), taking the bridge to ~85 handlers.

> **Reading order:** §0 (Purification), §0.1 (Filter-DSL), §0.2 (Interface Fidelity), §0.3 (High-Item Resolution), and §0.4 (Pass-Through Expansion) reflect the *current* state and supersede any item below them that they mark resolved. §1–§7 are the original review findings, preserved for traceability.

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

## 0. Purification Pass (pass-through refactor)

_A follow-up pass made the tool a thinner pass-through over real Ghidra APIs: it removed the home-grown "analysis" heuristics, replaced a stub and a naive algorithm with real implementations, implemented two missing handlers, and hardened one silent cap. Verified: `cargo build` clean, `cargo fmt --check` clean, **45/45 lib+bin unit tests pass** (incl. 5 new `ipc::diff` hunk tests), all test targets compile, and the Java bridge compiles against the Ghidra 12.1.3 runtime jars. Documentation (README, mdbook, SKILL) was reconciled to present tense with no references to the removed features._

> **Provenance note.** The purification workflow's final reporting step failed on
> an output-schema error; the code and test changes had already landed. This
> section was reconstructed by (a) verifying the working tree directly and (b)
> reading the workflow journal's completed agent results. Operational caveats the
> investigation agents surfaced — `diff programs` cost/peak-memory on large
> binaries, and the `graph` cursor being a point-in-time snapshot — are recorded
> in `docs/book/src/reference/limitations.md`.

### Changes

- **Removed `find crypto` and `find interesting` entirely** — these were our own heuristics (hardcoded thresholds / a 9-word name list / a 3-entry crypto-constant table whose SHA and MD5 constants were wrong), not Ghidra analysis. Deleted from `cli.rs`, `main.rs`, `ipc/client.rs`, `client/find.rs`, and the Java bridge (`handleFindCrypto`/`handleFindInteresting` + dispatch). `find` now exposes `string`, `bytes`, `function`, `calls`.
- **`diff programs` → native Ghidra `ProgramDiff`** — `handleDiffPrograms` (formerly a stub that ignored the second program) now opens `program2` read-only from the project and diffs it against the loaded program via `ProgramDiff`/`ProgramDiffFilter`, returning differences grouped by type with counts and sample addresses. (`program1` must be the currently-loaded program; the bridge errors clearly otherwise, keeping peak memory to two programs.)
- **`diff functions` → line-level LCS diff** — replaced the naive positional line-by-line compare with a Myers/LCS diff (`similar` crate) in the new `src/ipc/diff.rs` module, shared by the sync CLI and async library. Emits unified-diff-style `hunks` (`insert`/`delete`/`equal` lines with old/new line numbers) plus an insertions/deletions summary; passes payloads through unchanged when decompilation failed.
- **`patch nop` → architecture-correct NOPs** — synthesizes NOP bytes via Ghidra's `Assembler` for the program's own language instead of the old `0x90`-else-`0x00` guess (0x00 is not a NOP on ARM/AArch64/MIPS). Returns a clear error if the assembler cannot produce a NOP, rather than writing invalid bytes. Retains the `--count N` range support.
- **`memory write` / `memory search` implemented** — new `write_memory` (clear code units + `Memory.setBytes`) and `search_memory` (`Memory.findBytes`, hex-or-UTF-8 pattern) bridge handlers, matching the wire args the client already sent. `search_memory` reports `total` and `truncated` alongside a capped `results` list (no silent truncation).
- **`graph_calls` cursor pagination** — added a stateless keyset cursor (resume-after entry-point address) with `truncated` / `total_functions` / `next_cursor` in the response, eliminating the previous silent edge-dropping when a `limit` was applied. `graph_export` inherits it.
- **`find string` verified** — confirmed working and left as a thin wrapper (case-insensitive substring over defined strings, with a raw memory-scan fallback); no change needed.

### Tests added this pass

- `tests/diff_tests.rs` (NEW, non-Ghidra) — 6 tests over `ipc::diff::augment_with_hunks` (identical/changed/inserted cases, tag+line-number shape, pass-through when code absent).
- `tests/patch_tests.rs` (Ghidra-gated) — `test_patch_nop_count_range`, `test_memory_write_roundtrip`, `test_memory_write_invalid_hex_fails`, `test_patch_nop_encoding_is_not_zero_bytes`.
- Removed the now-invalid `test_find_crypto` / `test_find_interesting` from `tests/readonly_tests.rs`.

### Deferred from this pass (reported, not done)

| Item | Reason |
|------|--------|
| **Filter DSL parser rework** (`IN`, `EXISTS`/`EMPTY`/`NULL`, `AND`/`OR` precedence) | **RESOLVED in the follow-up filter-DSL pass — see §0.1.** |
| **`graph_callers` / `graph_callees` cursor pagination** | Big lift: these are recursive DAG traversals carrying a visited-set + frontier that cannot be encoded in a stateless keyset token without session state. They already bound by depth + visited-set (no silent truncation), so left as-is for a future stage. Only `graph_calls`/`graph_export` received the cursor. |
| **`diff functions` semantic (non-textual) diff** | A line-level textual diff flags decompiler-renamed variables (`iVar1` vs `iVar2`) as changes. True semantic matching needs CodeCompare's data-flow pinning — a large effort that would reimplement analysis. Left as textual LCS; noted for a possible future higher-fidelity path. |
| **diff `--format` flag** | The `--format` flag on `diff programs`/`diff functions` is still accepted but not applied to the diff output (carried over from the review; unchanged this pass). |

---

## 0.1 Filter-DSL Pass (parser repair)

_A focused pass repaired the filter-expression parser (`src/filter/parser.rs`). The grammar and the evaluator already supported these forms; only the parser failed to populate the AST. `cargo build` + `cargo fmt` clean; **55/55 lib+bin unit tests pass** (+10 over the purification pass)._

- **`IN` lists now parse** — `parse_comparison` descends into the `in_check`
  wrapper node to extract the nested `field` and each `value_list` value, so
  `name IN ["main","init"]` and `size IN [10, 0x30]` build a `FilterExpr::In`
  (previously errored `"Missing field"`).
- **`EXISTS`/`EMPTY`/`NULL` now parse** — the `existence_check` arm descends for
  the nested `field` and reads the keyword from the node's trailing token, so
  `signature EXISTS` / `comment EMPTY` / `ns NULL` build a `FilterExpr::Exists`
  (previously errored `"Unknown existence check"`).
- **`AND`/`OR` precedence fixed** — `parse_logical_expr` now folds each run of
  `AND`-connected terms into an `And` group and combines groups with `OR`, so
  `AND` binds tighter than `OR`: `a OR b AND c` → `a OR (b AND c)` and
  `a AND b OR c AND d` → `(a AND b) OR (c AND d)` (previously a left-to-right
  fold that mis-grouped as `(a OR b) AND c`).
- **Tests:** 7 parser tests (IN with strings/numbers, the three existence
  checks, `AND`-binds-tighter, both-sides grouping, flat AND chain) and 4
  end-to-end `Filter::parse` + `evaluate` tests (including one that fails under
  the old left-to-right grouping). The stale `IN`/`EXISTS`/`NULL` entry was
  removed from `docs/book/src/reference/limitations.md`.

---

## 0.2 Interface Fidelity Pass (three-hop contract audit) — 2026-09-22

_This pass audits the **three-hop interface contract** of every command — (1) the Rust client's arg keys/types → (2) the Java handler's Ghidra-API calls and JSON payload → (3) the Rust consumer (`unwrap_bridge_response`, the formatters, and the typed `models.rs`). Each finding was verified against the **real Ghidra 12.1.3 source** at `/home/ubuntu/ghidra` (actual method signatures, nullability, and semantics), not just against our own docs, then live-validated against ground-truth fixtures. `cargo build` clean; `cargo fmt` clean; **111 lib+bin unit tests pass** (56 lib + 55 bin, including the new `models.rs` decode tests); the Java bridge compiles against the Ghidra runtime jars (verified via `doctor`'s real `javac` check)._

### Audit summary

**34 interface findings** were verified against the Ghidra source across five command groups:

| Group | Findings | Highlights (severity) |
|-------|----------|-----------------------|
| functions | 5 | `create_function` null-body throw (high); `decompile` `variables`→`vars` key drop (medium); `disasm` `operands` array-vs-scalar decode failure (medium) |
| types-symbols-comments | 6 | `Symbols::get` cannot decode the `symbols` envelope (high); `type create` discards C body (high); lossy `DataType` model (medium) |
| xrefs-graph | 5 | DOT label not escaped (medium); `total_functions` counts externals but pages exclude them (medium); `depth 0` magic value, cursor string-mismatch, `caller:"unknown"` sentinel (low) |
| memory-strings-search-patch | 9 | `bytes`→`bytes_written` key drop (high); x86-only pointer range + fixed 8-byte window + hand-rolled address parse + missing null-guard in `read_memory` (high/medium/low); `find_bytes`/`find_string` silent 100-cap and length/hex inconsistencies (medium/low) |
| program-analysis-diff-script | 9 | `import --program` rename never applied (high); `program export json` returns no `status` so `ExportResult` fails to decode (high); `program_export` unconditional `save()` breaks every non-json format (high, live-validated); `patch_export`/`script_run args`/`script_run` path/`program_info` NPE (medium/low) |

Each finding names the exact hop, the Ghidra source line that governs the correct behavior, and whether it is behavior-preserving (auto-fixable) or a product/semantics decision.

### Auto-fixed this pass (code + tests + docs)

**Java handler (`src/ghidra/scripts/GhidraCliBridge.java`):**
- `create_function` (~761) — replaced `fm.createFunction(name, addr, null, …)` (which throws `IllegalArgumentException("Function body must contain the entrypoint")` per `FunctionManagerDB`) with `CreateFunctionCmd(name, addr, null, source).applyTo(currentProgram, monitor)` + `getListing().getFunctionAt(addr)`, surfacing `cmd.getStatusMsg()` on failure. Added `import ghidra.app.cmd.function.CreateFunctionCmd;`.
- `decompile` with_vars (~909) — renamed the emitted JSON key `variables` → `vars` to match `models.rs DecompileResult.vars`; the CLI full-format reader (`format/mod.rs:355`) now reads `vars` in the same change.
- `find_calls` (~1975) — emit `JsonNull` for a missing caller instead of the sentinel string `"unknown"`, matching the xrefs handlers.
- `xrefs_from` / `xrefs_list` (~1121, ~1222) — replaced `body.getAddresses(true)` + per-address `getReferencesFrom` with `getReferenceSourceIterator(func.getBody(), true)` (same references, only visits addresses with outgoing refs).
- `find_string` (~1799) — phase-1 length now uses `val.length()` (char count) to match `list_strings` and the documented meaning; phase-2 now tracks past the 100-cap and emits `truncated`.
- `find_bytes` (~1928) — reject odd-length hex; track `total` past the 100-cap and emit `truncated`.
- `program_info` (~490) — null-guard `image_base` / `min_address` / `max_address` (emit `JsonNull` instead of NPE-ing on `.toString()` for a program with no memory blocks).
- `graph export` DOT (~318, ~3288) — added `escapeDotString()` (escapes `\`, `"`, `\n`) and applied it to the node label so demangled names with quotes/backslashes cannot corrupt the DOT.
- `graph_calls` cursor (~3089) — compare the resume function against the normalized `startAddr` instead of raw string-equality with the `after` arg, so hand-formed cursors (`0x401000` vs `00401000`) do not duplicate the boundary function.
- `read_memory` (~3960+) — added the missing `currentProgram == null` guard; resolve the address via `resolveAddress()`; decode pointer windows using `getDefaultPointerSize()` and language endianness instead of the hardcoded x86-only `0x00401000..0x05bb99ff` 8-byte-LE assumption, gated by `memory.contains(funcAddr)`.
- `patch_bytes` / `patch_nop` (~3524, ~3573) — resolve addresses via `resolveAddress()` (accept symbols / `FUN_<hex>` / named-hex); `patch_bytes` rejects odd-length hex.
- `patch_nop` assembler (~3606) — try uppercase `"NOP"` first, then `"nop"`; the x86 SLEIGH assembler is case-sensitive and rejected lowercase (live-validation HIGH: `patch nop` was fully broken on x86-64).
- `patch_export` (~3697) — capture and check the boolean return of `Exporter.export()`; return `errorResult` (with `getMessageLog()`) on `false` instead of reporting phantom success.
- `program_export` generic branch (~1729) — removed the unconditional `currentProgram.save()` that broke every non-json export (`c/cpp/xml/asm/binary/hex/html`) with "Unable to lock due to active transaction" (a freshly analyzed program is always `isChanged()==true`, and the bridge's long-lived headless transaction holds the exclusive DB lock). These exporters serialize the live in-memory program, so no save is needed.

**Typed models (`src/models.rs`):**
- `Instruction.operands` changed `Option<String>` → `Vec<String>` (`#[serde(default)]`) to match the JSON array the bridge sends, fixing the `Functions::disasm` deserialize error.
- `PatchResult.bytes_written` got `#[serde(alias = "bytes")]` so the bridge's `bytes` key populates the field for `patch bytes` / `patch nop` / `memory write`.
- `MemoryPointer`/`MemoryRead` doc comments corrected to the variable-width, endianness-aware decoding.

**Typed client (`src/client/symbols.rs`):**
- `Symbols::get` now unwraps the `symbols` envelope the bridge always returns (`extract_list::<Symbol>(value, "symbols")?.into_iter().next()`), so the method works instead of erroring "missing field name".

**Tests (`tests/`):**
- `tests/model_decode_tests.rs` (NEW, non-Ghidra) — 10 tests pinning the bridge→Rust decode contract (hop 3): `Instruction.operands` array decode (+ default-empty), `PatchResult.bytes_written` via the `bytes` alias (+ canonical key), `DecompileResult.vars` from the renamed key (+ guard that legacy `variables` is ignored), `MemoryRead` variable-width pointer windows + missing-`function` `None`, and an optional caller field accepting an explicit `null`.
- `tests/interface_fix_tests.rs` (NEW, Ghidra-gated, `require_ghidra!()`, `#[serial]`) — 5 end-to-end tests for the runtime HIGHs with no prior coverage: `program export c` must not hit the lock error and must write the file; `program export` with no output fails clearly; `disasm --json` decodes typed `Instruction`s with populated `operands`; `decompile --with-vars` populates `DecompileResult.vars`; `patch bytes` rejects odd-length hex.
- In-crate unit tests added to `src/models.rs` and `src/client/symbols.rs` for the alias/envelope/array decodes.

**Docs (`docs/book/src/**`):**
- `cli/functions.md` — corrected `function calls` to "call sites that call this function (its callers)" to match the `find_calls` handler (references TO the entry filtered by `isCall()`).
- `cli/search-patch.md` — documented that `find calls` returns callers; `find bytes` requires even-length hex; both `find bytes`/`find string` cap at 100 with a `truncated` flag (`find bytes` also reports `total`); `find string` length is a character count; and `patch bytes`/`patch nop` now resolve addresses via `resolveAddress()` and reject odd-length hex.
- `cli/strings-symbols-memory.md` — rewrote `memory read`: address resolves through `resolveAddress()` and the `pointers` array uses the program's real pointer size and endianness with function annotation guarded by the memory map (no longer x86-only 8-byte LE).
- `cli/types-comments.md` — `type create` documented as creating a new empty struct named by its argument (no C-body parsing; populate with `add-field`); `--comment-type` corrected to the actually-accepted `EOL/pre/post/plate` (dropped the unsupported `repeatable`) and removed the stale limitations pointer.
- `cli/scripts-diff-batch.md` — removed `script python`/`script java` from the runnable list and documented them as always-error in bridge mode; documented that `script run` forwards `-- args...`.

### Live-validation outcomes (ground-truth fixtures)

Validated against two compiled, non-stripped Rust fixtures (`/tmp/ghidra-cli-iface-fixtures/{fixture_a,fixture_b}.rs`, 698 / 692 functions; projects at `/tmp/ghidra-cli-iface-projects/{iface1,iface2}`).

**Confirmed working against ground truth** (do not re-flag): `doctor` (Ghidra 12.1.3 / JDK 25, bridge compiles); import (both fixtures); `function list/get/decompile/disasm` (`decompile secret_check` reproduced source exactly, `disasm` returns the `operands` array); `find string/bytes/function/calls`; `x-ref to/from` (call/data/indirection refs with from/to function + ref_type); `graph callers/callees` (accurate call graph); `memory read/write/search` roundtrip; `symbol list` (default-1000 / `--count` 11029 / `--limit` honored, name filter); `type list/get`, `type add-field`; `comment set/get` (EOL + PRE); `diff functions` (LCS hunks accurate); `stats`; `program info`; `program export json`; `dump strings/functions`; `strings list`; `query`; the filter DSL `~` operator.

**HIGH/MEDIUM issues confirmed live and now fixed:** `program export c/cpp/xml/asm/binary/hex/html` failing "Unable to lock due to active transaction" (reproduced on a pristine project — root-caused to the unconditional `save()`, now removed) and `patch nop` failing on x86-64 (lowercase-mnemonic SLEIGH rejection, now tries uppercase first). Both refuted earlier optimistic claims and are resolved.

### Remaining interface issues (deferred — see the open-items tables in §6)

The behavior-preserving fixes above are done; the following need a product/semantics decision and are recorded with severity + suggested action in §6.

- ~~`type create` C-body parsing (high)~~ **RESOLVED (§0.3)** — contract clarified (empty-struct create), CLI arg renamed `definition`→`name`, docs corrected. Optional `CParser` support remains a future enhancement.
- ~~`import --program <name>` rename (high)~~ **RESOLVED (§0.3)** — existing-project imports now rename the `DomainFile` to `<name>`; brand-new-project naming documented.
- ~~`program export json` / `ExportResult` shape (high)~~ **RESOLVED (§0.3)** — model made tolerant (`status` optional, `output`→`path` alias, `data` payload); library decodes every path.
- **`DataType` model is lossy** (medium) — drops `kind`/`path`/`components`/`members`/`base_type`. Additive model change.
- **`graph calls total_functions`** (medium) — denominator includes externals while pages exclude them, so it is never reached. Report a non-external count or document the gap.
- **`write_memory` byte count** (low) — `MutationResult` has no `bytes` field, so the reported count is dropped by the typed API. Return `PatchResult` or add a field.
- **`list_strings` `encoding`/`references`** (low) — never emitted; model fields are permanently empty. Populate or document.
- **`symbol_get` hex-like-name precedence** (low) — an all-hex name is treated as an address and can return "No symbol at address" before the name lookup. Fall through on empty result.
- **`Symbol` model asymmetry** (low) — `is_primary` emitted only by `symbol_list` and absent from the model; `namespace` declared but never emitted. Pick a canonical shape.
- **`script run` behavior** (medium) — the two-arg `runScript(path, args)` fix forwards `-- args`, but the path is still resolved only inside Ghidra's script dirs, so an arbitrary absolute path fails despite the existence pre-check. Register the parent dir or document the name-resolution contract.
- **`script python` / `script java`** (low) — always error in bridge mode; dead CLI surface (now documented as such). Implement or hide.
- **`list_programs analyzed` heuristic** (low) — derived from `funcCount > 1`, so a small analyzed program reports `analyzed=false`. Use a real analysis marker.
- **`graph depth 0` magic value** (low) — means unbounded traversal; undocumented. Document or normalize.
- Environment nuance: `import` aborts with Ghidra's raw "Directory not found: `<projects-dir>`" (exit 1) when `--projects-dir` does not pre-exist, instead of creating it or emitting a friendly message.

---

## 0.3 High-Item Resolution Pass — 2026-09-22

_Resolves the three High interface items from §0.2 before the PR. Verified: `cargo build` + `cargo fmt` clean, 58 lib + 55 bin unit tests pass (3 new ExportResult decode tests), the Java bridge compiles against the installed Ghidra, and all three behaviors were confirmed end-to-end against a fixture binary._

- **`type create` (#1)** — the CLI arg `definition` is renamed to `name` (it was always used as a struct name, never a C body). Help text, the sync client, and the `Types::create` facade doc now state the empty-struct + `add-field` contract. Wire-compatible (the handler already read `name`).
- **`import --program NAME` (#2)** — `handleImport` renames the saved `DomainFile` to the requested name after `save()`/`release()` (renaming before release fails with a file-in-use lock). Confirmed: a second import into an existing project with `--program renamed2` produces `renamed2` in `program list`, and `open_program(renamed2)` succeeds. On a brand-new project the one-shot importer still names by binary basename (the imported program is opened immediately, so a file rename would contend with that lock); this is documented as a limitation rather than an error. **Collision analysis:** concurrency is isolated per *project* (bridge keyed by `md5(project_path)` + Ghidra's exclusive project lock), so program naming has no bearing on multi-agent safety; making `--program` work gives agents a clean way to avoid same-basename collisions when importing multiple binaries into one project.
- **`program export` / `ExportResult` (#3)** — `ExportResult.status` is now `Option<String>`, `path` carries `#[serde(alias = "output")]`, a `format` field is added, and the json/stdout export returns a `{status, format, data}` envelope (payload under `data`) so the typed `Programs::export` decodes every path without discarding content. Three decode tests added.

---

## 0.4 High-Value Pass-Through Expansion — 2026-09-22

_A gap analysis against the real Ghidra API (FlatProgramAPI + program model at `/home/ubuntu/ghidra`) identified reverse-engineering capabilities the tool did not expose. This pass adds the high-value thin wrappers (bookmarks intentionally excluded). Verified: `cargo build` + `cargo fmt` clean, 58 lib + 5 CLI-parse unit tests pass, the Java bridge compiles against the installed Ghidra (`doctor`), and every new command was exercised end-to-end against a fixture binary. The bridge now implements ~85 handlers (was ~69)._

New commands (bridge handler + CLI + dispatch + docs):

- **Equates** — `equate set|get|list|delete` (`EquateTable`). Name a scalar operand value so it renders as a symbol.
- **Function flags** — `function set-flag <t> --flag noreturn|inline|varargs [--enabled]` (`Function.setNoReturn/setInline/setVarArgs`). No-return in particular improves decompilation across callers.
- **Variable rename** — `function set-var-name <t> --var V --new-name N` (`HighFunctionDBUtil.updateDBVariable`, keeping the existing type).
- **References (write side)** — `ref add|delete FROM TO [--type ...] [--operand N]` (`ReferenceManager.addMemoryReference`/`delete`). Fixes missed computed calls/jumps; the read side stays `x-ref`.
- **Listing edits** — `clear <addr> [--length N]` (undefine via `Listing.clearCodeUnits`) and `disassemble-at <addr>` (`DisassembleCommand`, following flow).
- **Entry points** — `entry-point add|remove|list` (`SymbolTable` external entry-point API).
- **Repeatable comments** — `comment set --comment-type repeatable` (`CodeUnit.REPEATABLE_COMMENT`); previously only EOL/PRE/POST/PLATE.

Excluded by request: **bookmarks**.

**C-export finding (no change needed).** `program export c`/`cpp` already dispatches to Ghidra's `ghidra.app.util.exporter.CppExporter` — the same whole-program decompiled-C exporter the GUI uses — via the generic exporter path (requires `--output`). Our `json` format is a separate lightweight ghidra-cli summary, not a Ghidra exporter. Documented the distinction in `docs/book/src/cli/import-analyze.md`; no code change.

Tests: `tests/wrapper_commands_tests.rs` (Ghidra-gated: equate round-trip, entry-point list, set-flag, ref add/delete, repeatable comment) and CLI-parse unit tests in `src/cli.rs`.

Deferred (documented in the gap analysis, not built this pass): bookmarks (excluded), memory-block create/permissions, namespaces/classes, incremental parameter/local editing, PCode/basic-block/CFG dumps, per-analyzer control, relocation table, register/program context, GDT archive import, and Function ID (FID) — the last is not a thin wrapper.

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
| ~~High~~ **RESOLVED (§0.1)** | Filter DSL `IN` / `EXISTS` / `EMPTY` / `NULL` / precedence — parser repaired and covered by parser + end-to-end tests. |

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
| ~~High~~ **RESOLVED (§0)** | IPC / CLI | `GhidraCliBridge.java` | `memory write` / `memory search` had no bridge handler → "Unknown command". | **Done in the purification pass:** `handleWriteMemory` (`Memory.setBytes`) and `handleSearchMemory` (`Memory.findBytes`, with `total`/`truncated`) implemented; both are now working pass-throughs. |
| ~~High~~ **RESOLVED (§0.1)** | Filter | `src/filter/parser.rs` | `IN` operator now parses — `parse_comparison` descends into `in_check` for the nested field + value_list; end-to-end tests added. | Done. |
| ~~High~~ **RESOLVED (§0.1)** | Filter | `src/filter/parser.rs` | `EXISTS`/`EMPTY`/`NULL` now parse — the `existence_check` arm pulls the nested field + keyword; tests added. | Done. |
| ~~Medium~~ **RESOLVED (§0.1)** | Filter | `src/filter/parser.rs` | AND/OR precedence fixed — AND now binds tighter than OR (`a OR b AND c` → `a OR (b AND c)`); tree-shape + evaluation tests added. | Done. |
| Medium | Filter | `src/filter/evaluator.rs:51` | Numeric/hex comparison vs address-like string fields silently returns false (e.g. `address=0x401000`). | Parse string field as hex/number when RHS is Hex/Integer, or emit an error instead of silent false. |
| Medium | IPC / timeout | `src/ipc/client.rs:61,166` | Decompile/diff capped by fixed 300s client read timeout; `GHIDRA_CLI_DECOMPILE_TIMEOUT>300` has no effect. | Derive client read ceiling from the env var (+headroom) for decompile/diff/set_var_type, or route via `send_command_with_timeout`. |
| Medium | IPC / error | `GhidraCliBridge.java:1293` | `handleImport()` reports success even when reflective save throws (warning only to stderr, not in JSON). | Track whether ≥1 program actually saved; return `errorResult(...)` if the save path throws or saves nothing. |
| Medium | IPC / correctness | `GhidraCliBridge.java:2419` | `handleTypeCreate()` uses the whole `--definition` string as the struct NAME; C body discarded silently. | Parse via CParserUtils, or validate `definition` is a simple identifier and error on braces/whitespace. |
| Medium | CLI | `src/cli.rs:1134` (Import), `1143-1145` (Analyze) | `--detach` flag declared + documented but never read; import/analyze always run synchronously. | Wire detached execution through the bridge, OR remove the flag + docs. CLI-surface change. |
| Medium | CLI | `src/cli.rs:978` (DiffPrograms), `989-990` (DiffFunctions) | `--format` on both diff subcommands accepted but never consumed. | Remove the unused field, OR plumb it through client/facade/bridge. CLI-surface change. |
| Medium | Format | `src/main.rs:704` | Invalid explicit `-o/--format` value silently ignored (`.ok().flatten()`); typo falls through instead of failing. | Propagate `OutputFormat::from_str` error for an explicit `-o` value; fail fast with a clear message. |
| Low | Core | `src/ghidra/mod.rs:21` | `GhidraClient::new()` creates the projects dir as a construction side effect, even from read-only `doctor`. | Move dir creation into write paths, or add a non-mutating constructor for diagnostic callers. |

### 6a. Interface-fidelity open items (§0.2) — deferred product/semantics decisions

_The behavior-preserving interface fixes landed in §0.2. The items below change a public model, a CLI contract, or documented semantics and were deferred._

| Severity | Area | File:Line | Issue | Suggested action |
|----------|------|-----------|-------|------------------|
| ~~High~~ **RESOLVED (§0.3)** | Types | `handleTypeCreate` / `cli.rs` | `type create` creates an empty struct named by its argument (never parsed a C body). The CLI arg is renamed `definition`→`name` and docs describe the real contract; populate members with `add-field`. C-body parsing via `CParser` remains an optional future enhancement, not a bug. |
| ~~High~~ **RESOLVED (§0.3)** | Import | `GhidraCliBridge.java` `handleImport`; `src/main.rs` | `import --program NAME` now renames the imported `DomainFile` to `NAME` (after save/release) for imports into an existing project, so `open_program(NAME)` succeeds. On a brand-new project the program is named from the binary basename (documented). |
| ~~High~~ **RESOLVED (§0.3)** | Programs | `handleProgramExport`; `src/models.rs` `ExportResult` | `ExportResult.status` is now `Option`, `path` has `#[serde(alias="output")]`, and the json/stdout path returns an envelope carrying the payload under `data`. `Programs::export` decodes every path. |
| Medium | Types | `src/models.rs` `DataType`; `GhidraCliBridge.java` type_get/type_list | Typed `DataType` drops `kind`/`path`/`components`/`members`/`base_type` the bridge already emits — the richest payload is unreachable. | Extend `DataType` with optional `kind`/`path` and component/member/base_type sub-structs. Additive API change. |
| Medium | Graph | `GhidraCliBridge.java:3072` | `graph calls total_functions` = `getFunctionCount()` includes externals, but paging iterates non-external functions only, so the denominator is never reached. | Report a non-external count as the denominator, or document that `total_functions` includes externals while pages exclude them. |
| Medium | Scripts | `GhidraCliBridge.java` `handleScriptRun` | `script run` resolves the path only inside Ghidra's registered script dirs, so an arbitrary absolute path fails despite the existence pre-check (the `-- args` forwarding itself is fixed in §0.2). | Register the script's parent dir via `GhidraScriptUtil` before `runScript`, or document the name-resolution contract. |
| Low | Memory | `src/client/memory.rs`; `src/models.rs` `MutationResult` | `memory write` byte count is dropped: `MutationResult` has no `bytes` field. | Return `PatchResult` (with `bytes_written`) from `memory.write`, or add a `bytes` field. Public return-type change. |
| Low | Strings | `GhidraCliBridge.java` list_strings; `src/models.rs` `StringData` | `list_strings` never emits `encoding` or `references`, so those model fields are permanently empty. | Populate from `StringDataInstance.getCharsetName()` / `ReferenceManager.getReferencesTo`, or document as unsupported. |
| Low | Symbols | `GhidraCliBridge.java:2024-2054` | `symbol_get` treats an all-hex-digit name as an address and can return "No symbol at address" before the name lookup. | On an empty address result, fall through to the name lookup instead of returning early. |
| Low | Symbols | `GhidraCliBridge.java` symbol handlers; `src/models.rs` `Symbol` | `is_primary` emitted only by `symbol_list` and absent from the model; `namespace` declared but never emitted — asymmetric surface. | Emit `is_primary`+`namespace` consistently and add `is_primary` to the model, or drop the unused `namespace` field. |
| Low | Scripts | `GhidraCliBridge.java:3810-3816`; `src/cli.rs` | `script python` / `script java` always error in bridge mode — dead CLI surface (now documented). | Implement inline execution (PyGhidra / GhidraScriptProvider), or hide/deprecate the subcommands. |
| Low | Programs | `GhidraCliBridge.java:1392,1406` | `program list` derives `analyzed` from `funcCount > 1`, so a small analyzed program reports `analyzed=false`. | Use the program's ANALYZED option/property rather than a function-count heuristic. |
| Low | Graph | `GhidraCliBridge.java:3131,3148` | `graph callers/callees --depth 0` is an undocumented magic value meaning unbounded traversal. | Document the `depth=0 = unlimited` convention, or reject/normalize `0`. |
| Low | Functions | `src/models.rs:80-94`; `GhidraCliBridge.java` functionToJson | `Function.parameters`/`local_variables`/`calls`/`called_by`/`decompiled` are declared but no functions-group handler emits them (safe defaults, but expectation drift). | Populate in `functionToJson`, or amend the model doc comments to state no current handler emits them. |
| Low/Env | Import | analyzeHeadless launch | `import` aborts with Ghidra's raw "Directory not found: `<projects-dir>`" (exit 1) when `--projects-dir` does not pre-exist. | Create the directory first, or emit a friendly message. |
| Low | IPC / correctness | `GhidraCliBridge.java:3849` | `handleReadMemory()` hardcodes function-pointer range `0x00401000..0x05bb99ff` (32-bit x86 only); wrong for 64-bit/PIE/non-x86; ignores symbols/non-default spaces. | Derive code range from memory blocks / `getFunctionAt`; resolve base via `resolveAddress()`. |
| Low | Query | `src/query/mod.rs:183` | `--count` returns paginated length, not total matches, when combined with `--limit`/`--offset`. | Count the pre-pagination filtered set, or document that `--count` respects pagination. Decide semantics + test. |
| Low | Query | `src/query/mod.rs:249` | Sort uses `as_f64()` (loses precision >2^53); mixed/missing-type keys sort as `Equal` (arbitrary order). | Compare via `as_i64()/as_u64()` for integrals; define ordering for missing keys. |
| Low | Query | `src/query/mod.rs:215` | `--fields` supports only top-level keys, while `--filter` supports dotted/nested paths — inconsistent. | Support dotted paths in `FieldSelector` (reuse `get_field_value`) or document top-level-only. |
| Low | Facade | `src/client/graph.rs:39` | `Graph::calls(limit)` unbounded when `None`, but CLI applies a config-derived cap — undocumented divergence. | Document the difference, or apply the same default. Confirm intended library semantics. |

### Carried-forward known limitations (status update)
| Limitation | Prior status | Current status |
|------------|--------------|----------------|
| `patch nop --count` not forwarded | Documented limitation | **FIXED** (review pass: client + bridge + async facade + tests). Dropped from `limitations.md`. |
| `comment set --comment-type` key mismatch | Documented limitation | **FIXED / hardened** (review pass: client sends the `type` key; regression tests added). Dropped from `limitations.md`. |
| `find crypto` / `find interesting` heuristics (oversold, broken crypto constants) | Open finding | **RESOLVED (§0)** — commands removed entirely; no longer exist. |
| `memory write` / `memory search` "Unknown command" | High open item | **RESOLVED (§0)** — bridge handlers implemented. |
| `patch nop` non-x86 NOP fallback (`0x00`) | Open finding | **RESOLVED (§0)** — NOP bytes now assembled per architecture via Ghidra's assembler. |
| `diff programs` stub / `diff functions` positional compare | Open findings | **RESOLVED (§0)** — native `ProgramDiff` / line-level LCS diff. |
| Some `test_disasm_*` fixtures land on data (not code) | Accepted limitation | **No change** — still an accepted fixture limitation. |
| `.NET` binaries cannot be decompiled | Accepted limitation | **No change** — inherent Ghidra limitation; remains documented. |

_Note: `find_headless_script` "support" join and the output-format precedence env level were pre-fixed earlier; both have regression tests and are not open items._

---

## 7. Suggested Next Steps

1. **Fix numeric-vs-address filtering** (`evaluator.rs:51`) so `address=0x401000` works, since address fields are the most common filter target. (The filter DSL parser itself — `IN`, `EXISTS`/`EMPTY`/`NULL`, precedence — was repaired in §0.1.)
2. **Resolve the two dropped CLI flags** (`--detach`, diff `--format`) — quick wins that remove silent no-ops; decide implement vs. remove.
3. **Derive the decompile/diff client read timeout from `GHIDRA_CLI_DECOMPILE_TIMEOUT`** so the documented env var actually takes effect above 300s.
4. **Consider `graph_callers`/`graph_callees` pagination** (see §0 deferred) for a future stage, and a higher-fidelity semantic `diff functions` if textual-LCS noise proves limiting.
5. **Consider exporting `GhidraClient` (and format/filter helpers) for integration testing**, or accept the inline unit tests as the coverage boundary — currently several fixes are only unit-tested in-crate.

_The purification pass (§0) already resolved the previously-highest item (`memory write`/`memory search`) and dropped the `patch nop --count`, `comment --comment-type`, and heuristic-command entries from `limitations.md`._

---

_Report generated as the final step of a multi-agent review. Findings, fixes, and deferrals above are transcribed from the per-area review and fixer outputs; code/docs/test changes described were applied to the working tree (git untouched)._
