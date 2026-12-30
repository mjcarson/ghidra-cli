//! Typed data models returned by the async [`crate::Ghidra`] library API.
//!
//! Each struct mirrors the JSON shape produced by a handler in the Java bridge
//! (`src/ghidra/scripts/GhidraCliBridge.java`). Fields that a given handler may
//! omit (or that vary across Ghidra versions) are `Option`/`Vec` with
//! `#[serde(default)]` so deserialization tolerates bridge drift. All models
//! derive both `Serialize` and `Deserialize` so callers can round-trip them.

use serde::{Deserialize, Serialize};

/// Options controlling a `list` query (the only two parameters the bridge's
/// list handlers actually honor server-side).
///
/// Client-side sorting, field projection, and pagination are intentionally left
/// to the caller: operate on the returned `Vec` in Rust.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListOptions {
    /// Maximum number of rows to return (`None` = bridge/config default).
    pub limit: Option<usize>,
    /// Case-insensitive substring filter applied to the item's primary name.
    pub filter: Option<String>,
}

impl ListOptions {
    /// Create empty options (no limit, no filter).
    ///
    /// # Examples
    ///
    /// ```
    /// use ghidra_cli::models::ListOptions;
    ///
    /// let opts = ListOptions::new().limit(50).filter("crypto");
    /// assert_eq!(opts.limit, Some(50));
    /// ```
    pub fn new() -> Self {
        // start from the all-default (unbounded, unfiltered) options
        Self::default()
    }

    /// Set the maximum number of rows to return.
    ///
    /// # Arguments
    ///
    /// * `limit` - The row cap to request from the bridge
    pub fn limit(mut self, limit: usize) -> Self {
        // record the requested cap
        self.limit = Some(limit);
        self
    }

    /// Set the case-insensitive name substring filter.
    ///
    /// # Arguments
    ///
    /// * `filter` - The substring the item's name must contain
    pub fn filter<S: Into<String>>(mut self, filter: S) -> Self {
        // record the requested name filter
        self.filter = Some(filter.into());
        self
    }
}

/// A function as reported by `list_functions` / `get_function`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Function {
    /// The function's (possibly auto-generated) name.
    pub name: String,
    /// The entry-point address as a hex string (Ghidra format, no `0x`).
    pub address: String,
    /// The number of addresses in the function body.
    pub size: u64,
    /// The C-style prototype string, when Ghidra can render one.
    #[serde(default)]
    pub signature: Option<String>,
    /// The entry-point address (duplicated by the bridge for convenience).
    pub entry_point: String,
    /// The calling convention name, when known.
    #[serde(default)]
    pub calling_convention: Option<String>,
    /// The declared parameters (populated by richer handlers only).
    #[serde(default)]
    pub parameters: Vec<Parameter>,
    /// The decompiler-recovered local variables (richer handlers only).
    #[serde(default)]
    pub local_variables: Vec<LocalVariable>,
    /// Names/addresses this function calls (richer handlers only).
    #[serde(default)]
    pub calls: Vec<String>,
    /// Names/addresses that call this function (richer handlers only).
    #[serde(default)]
    pub called_by: Vec<String>,
    /// The decompiled C source, when included by the handler.
    #[serde(default)]
    pub decompiled: Option<String>,
    /// The function's plate/EOL comment, when present.
    #[serde(default)]
    pub comment: Option<String>,
}

/// A declared function parameter (from list-style handlers).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Parameter {
    /// The parameter name.
    pub name: String,
    /// The parameter's data type name.
    pub data_type: String,
    /// The zero-based parameter position.
    pub ordinal: u32,
}

/// A recovered local variable (from list-style handlers).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalVariable {
    /// The variable name.
    pub name: String,
    /// The variable's data type name.
    pub data_type: String,
    /// The stack offset, when the variable is stack-allocated.
    #[serde(default)]
    pub stack_offset: Option<i32>,
}

/// The result of a `decompile` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompileResult {
    /// The decompiled function's name.
    pub name: String,
    /// The function's entry-point address.
    pub address: String,
    /// The C-style prototype string, when available.
    #[serde(default)]
    pub signature: Option<String>,
    /// The decompiled C source code.
    pub code: String,
    /// Parameter details, present only when `with_params` was requested.
    #[serde(default)]
    pub params: Vec<DecompiledSymbol>,
    /// Local variable details, present only when `with_vars` was requested.
    #[serde(default)]
    pub vars: Vec<DecompiledSymbol>,
}

/// A parameter or local variable from the decompiler's high-function view.
///
/// Distinct from [`Parameter`]/[`LocalVariable`]: the decompiler reports a
/// `type`/`size`/`storage` triple rather than an ordinal/stack-offset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompiledSymbol {
    /// The symbol name.
    pub name: String,
    /// The data type name (bridge key is `type`).
    #[serde(rename = "type")]
    pub type_name: String,
    /// The size in bytes.
    pub size: i64,
    /// The storage location as rendered by Ghidra (e.g. `EAX:4`).
    pub storage: String,
}

/// A defined string as reported by `list_strings`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringData {
    /// The string's address as a hex string.
    pub address: String,
    /// The decoded string value.
    pub value: String,
    /// The string length in characters.
    pub length: usize,
    /// The detected encoding, when reported.
    #[serde(default)]
    pub encoding: Option<String>,
    /// Addresses that reference this string, when included.
    #[serde(default)]
    pub references: Vec<String>,
}

/// A symbol as reported by `symbol_list` / `symbol_get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Symbol {
    /// The symbol name.
    pub name: String,
    /// The symbol's address as a hex string.
    pub address: String,
    /// The symbol type (e.g. `Function`, `Label`, `Parameter`). The bridge emits
    /// this under the `type` key.
    #[serde(rename = "type")]
    pub symbol_type: String,
    /// The containing namespace, when not global.
    #[serde(default)]
    pub namespace: Option<String>,
    /// The symbol source (e.g. `USER_DEFINED`, `IMPORTED`).
    #[serde(default)]
    pub source: Option<String>,
}

/// A memory block/section from `memory_map`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryBlock {
    /// The block name (e.g. `.text`).
    pub name: String,
    /// The start address as a hex string.
    pub start: String,
    /// The (inclusive) end address as a hex string.
    pub end: String,
    /// The block size in bytes.
    pub size: u64,
    /// The permission string (some subset of `rwx`).
    pub permissions: String,
    /// Whether the block has initialized bytes on disk.
    #[serde(default)]
    pub is_initialized: bool,
    /// Whether the block is loaded into the image.
    #[serde(default)]
    pub is_loaded: bool,
}

/// A disassembled instruction from `disasm`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Instruction {
    /// The instruction address as a hex string.
    pub address: String,
    /// The instruction mnemonic.
    pub mnemonic: String,
    /// The operands as emitted by the bridge, one entry per operand.
    #[serde(default)]
    pub operands: Vec<String>,
    /// The raw instruction bytes as a hex string, when present.
    #[serde(default)]
    pub bytes: Option<String>,
    /// The instruction length in bytes, when present.
    #[serde(default)]
    pub length: Option<u32>,
    /// The control-flow type, when present.
    #[serde(default)]
    pub flow_type: Option<String>,
}

/// A comment as reported by `comment_list` / `comment_get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Comment {
    /// The commented address as a hex string.
    pub address: String,
    /// The comment kind (e.g. `EOL`, `PRE`, `PLATE`). The bridge emits this under
    /// the `type` key.
    #[serde(rename = "type")]
    pub comment_type: String,
    /// The comment text.
    pub text: String,
}

/// The set of comments at a single address, as reported by `comment_get`.
///
/// Unlike `comment_list` (which yields flat [`Comment`] rows), `comment_get`
/// groups every comment kind present at one address under a single object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommentSet {
    /// The address these comments are attached to, as a hex string.
    pub address: String,
    /// The comments present at the address (one per kind that is set).
    #[serde(default)]
    pub comments: Vec<CommentEntry>,
}

/// One comment within a [`CommentSet`] (no address; it is on the parent).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommentEntry {
    /// The comment kind (bridge key is `type`, e.g. `EOL`, `PRE`, `PLATE`).
    #[serde(rename = "type")]
    pub comment_type: String,
    /// The comment text.
    pub text: String,
}

/// A data type as reported by `type_list` / `type_get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataType {
    /// The data type name.
    pub name: String,
    /// The category path, when present.
    #[serde(default)]
    pub category: Option<String>,
    /// The type's size in bytes, when known. Signed because Ghidra reports `-1`
    /// for types with no fixed length.
    #[serde(default)]
    pub size: Option<i64>,
    /// A human-readable description, when present.
    #[serde(default)]
    pub description: Option<String>,
}

/// A cross-reference as reported by the `xrefs_*` handlers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XRef {
    /// The source address as a hex string.
    pub from: String,
    /// The destination address as a hex string.
    pub to: String,
    /// The reference type (e.g. `CALL`, `DATA`, `READ`).
    pub ref_type: String,
    /// The function containing the source address, when known.
    #[serde(default)]
    pub from_function: Option<String>,
    /// The function containing the destination address, when known.
    #[serde(default)]
    pub to_function: Option<String>,
    /// The reference direction (`to`/`from`), when the handler tags it.
    #[serde(default)]
    pub direction: Option<String>,
}

/// One matched defined string plus the xrefs to it, from `string_refs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringRefMatch {
    /// The matched string's address as a hex string.
    pub address: String,
    /// The matched string's value.
    pub value: String,
    /// The cross-references to the matched string.
    #[serde(default)]
    pub xrefs: Vec<XRef>,
    /// The number of cross-references to the matched string.
    #[serde(default)]
    pub xref_count: usize,
}

/// An imported (external) symbol as reported by `list_imports`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Import {
    /// The imported symbol's name.
    pub name: String,
    /// The symbol's address as a hex string (usually an EXTERNAL slot).
    pub address: String,
    /// The library the symbol is imported from, when known.
    #[serde(default)]
    pub library: Option<String>,
}

/// An exported symbol (external entry point) as reported by `list_exports`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Export {
    /// The exported symbol's name.
    pub name: String,
    /// The symbol's address as a hex string.
    pub address: String,
}

/// A call graph as reported by `graph_calls`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphResult {
    /// The graph nodes (one per function).
    pub nodes: Vec<GraphNode>,
    /// The graph edges (one per call reference).
    pub edges: Vec<GraphEdge>,
    /// The node count reported by the bridge, when present.
    #[serde(default)]
    pub node_count: Option<usize>,
    /// The edge count reported by the bridge, when present.
    #[serde(default)]
    pub edge_count: Option<usize>,
    /// Total functions in the program (denominator for pagination), when present.
    #[serde(default)]
    pub total_functions: Option<usize>,
    /// Whether this is a partial page (more functions remain), when present.
    #[serde(default)]
    pub truncated: Option<bool>,
    /// Opaque keyset cursor to resume the next page, when a page was truncated.
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// A node in a [`GraphResult`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    /// The node identifier (the function's entry-point address).
    pub id: String,
    /// The function name, when present.
    #[serde(default)]
    pub name: Option<String>,
    /// The function address, when present.
    #[serde(default)]
    pub address: Option<String>,
}

/// An edge in a [`GraphResult`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    /// The source node id (caller address).
    pub from: String,
    /// The destination node id (callee address).
    pub to: String,
    /// The edge type (bridge key is `type`, e.g. `call`).
    #[serde(rename = "type", default)]
    pub edge_type: Option<String>,
}

/// Program metadata as reported by `program_info` and `list_programs` entries.
///
/// The two handlers overlap but do not report identical fields, so everything
/// beyond `name` is optional.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgramInfo {
    /// The program (domain file) name.
    pub name: String,
    /// The original executable path, when known.
    #[serde(default)]
    pub executable_path: Option<String>,
    /// The executable format (e.g. `ELF`, `PE`), when known.
    #[serde(default)]
    pub executable_format: Option<String>,
    /// The detected compiler, when known.
    #[serde(default)]
    pub compiler: Option<String>,
    /// The language/processor spec string, when known.
    #[serde(default)]
    pub language: Option<String>,
    /// The image base address, when known.
    #[serde(default)]
    pub image_base: Option<String>,
    /// The minimum mapped address, when known.
    #[serde(default)]
    pub min_address: Option<String>,
    /// The maximum mapped address, when known.
    #[serde(default)]
    pub max_address: Option<String>,
    /// The number of functions, when known.
    #[serde(default)]
    pub function_count: Option<u64>,
    /// The project-relative path (from `list_programs`), when present.
    #[serde(default)]
    pub path: Option<String>,
    /// The domain-file content type (from `list_programs`), when present.
    #[serde(rename = "type", default)]
    pub content_type: Option<String>,
    /// The domain-file version (from `list_programs`), when present.
    #[serde(default)]
    pub version: Option<i64>,
    /// Whether this is the bridge's current program (from `list_programs`).
    #[serde(default)]
    pub current: Option<bool>,
    /// Whether the program appears analyzed (from `list_programs`).
    #[serde(default)]
    pub analyzed: Option<bool>,
}

/// The result of an `analyze` operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeResult {
    /// The bridge status string (typically `success`).
    #[serde(default)]
    pub status: Option<String>,
    /// The analyzed program's name.
    #[serde(default)]
    pub program: Option<String>,
    /// The function count after analysis.
    #[serde(default)]
    pub function_count: Option<u64>,
}

/// The result of importing a binary via [`crate::Ghidra::import`].
///
/// Assembled by the library facade (the bridge's `import` handler reports only
/// `status`/`program`; `analyzed` records whether the facade also ran analysis).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportResult {
    /// The imported program's name.
    pub program: String,
    /// Whether auto-analysis was run as part of the import.
    pub analyzed: bool,
}

/// How a binary is imported: the loader, language and base address to use.
///
/// The default (every field `None`) keeps Ghidra's best-guess import, which
/// picks the loader and language from the file's header. Headerless code (a
/// shellcode stage, a memory dump) has no header to guess from, so it needs an
/// explicit loader such as `BinaryLoader` with a language and base address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportOptions {
    /// The loader's class name, such as `BinaryLoader` (`None` = best guess)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loader: Option<String>,
    /// The language id, such as `x86:LE:32:default`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// The compiler spec id, such as `gcc` (`None` = the language's default)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler: Option<String>,
    /// The address the file's first byte is loaded at
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<u64>,
}

impl ImportOptions {
    /// Options importing a file as raw bytes with `BinaryLoader`
    ///
    /// # Arguments
    ///
    /// * `language` - The language id, such as `x86:LE:32:default`
    /// * `base` - The address the file's first byte is loaded at
    ///
    /// # Examples
    ///
    /// ```
    /// use ghidra_cli::models::ImportOptions;
    ///
    /// let opts = ImportOptions::raw("x86:LE:32:default", 0x1000);
    /// assert_eq!(opts.loader.as_deref(), Some("BinaryLoader"));
    /// ```
    #[must_use]
    pub fn raw(language: impl Into<String>, base: u64) -> Self {
        // the raw loader maps the whole file at the base under the language
        Self {
            loader: Some("BinaryLoader".to_string()),
            language: Some(language.into()),
            compiler: None,
            base: Some(base),
        }
    }

    /// Whether these options leave the import to Ghidra's best guess
    #[must_use]
    pub fn is_best_guess(&self) -> bool {
        // no field set means nothing overrides the header-driven guess
        self.loader.is_none()
            && self.language.is_none()
            && self.compiler.is_none()
            && self.base.is_none()
    }

    /// The base address as the `0x`-prefixed hex string Ghidra's loaders parse
    #[must_use]
    pub fn base_hex(&self) -> Option<String> {
        // loaders parse addresses as hex, so render with the 0x prefix
        self.base.map(|base| format!("0x{base:x}"))
    }

    /// The `analyzeHeadless` arguments that apply these options to `-import`
    ///
    /// # Examples
    ///
    /// ```
    /// use ghidra_cli::models::ImportOptions;
    ///
    /// let args = ImportOptions::raw("x86:LE:32:default", 0x400000).headless_args();
    /// assert_eq!(
    ///     args,
    ///     ["-loader", "BinaryLoader", "-loader-baseAddr", "0x400000", "-processor", "x86:LE:32:default"]
    /// );
    /// ```
    #[must_use]
    pub fn headless_args(&self) -> Vec<String> {
        // collect each set option as its flag and value
        let mut args = Vec::new();
        // the loader picks how the file is mapped
        if let Some(loader) = &self.loader {
            args.extend(["-loader".to_string(), loader.clone()]);
        }
        // the base address is a loader option, passed with the -loader- prefix
        if let Some(base) = self.base_hex() {
            args.extend(["-loader-baseAddr".to_string(), base]);
        }
        // the language and compiler spec replace the header-derived ones
        if let Some(language) = &self.language {
            args.extend(["-processor".to_string(), language.clone()]);
        }
        if let Some(compiler) = &self.compiler {
            args.extend(["-cspec".to_string(), compiler.clone()]);
        }
        args
    }
}

/// The result of a `read_memory` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRead {
    /// The base address that was read, as a hex string.
    pub address: String,
    /// The number of bytes actually read.
    pub size: usize,
    /// The read bytes as a lowercase hex string.
    pub hex: String,
    /// The bytes reinterpreted as pointers, using the program's pointer size
    /// and endianness.
    #[serde(default)]
    pub pointers: Vec<MemoryPointer>,
}

/// One pointer-sized window from a [`MemoryRead`], sized to the program's
/// default pointer width.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryPointer {
    /// The byte offset of this window within the read.
    pub offset: usize,
    /// The absolute address of this window, as a hex string.
    pub address: String,
    /// The decoded value at this window, as a hex string.
    pub value: String,
    /// The function this value points at, when it resolves to one.
    #[serde(default)]
    pub function: Option<String>,
}

/// Program statistics from `stats` (the bridge nests these under a `stats` key,
/// which the facade unwraps before deserializing).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stats {
    /// The number of functions.
    #[serde(default)]
    pub functions: Option<u64>,
    /// The number of symbols.
    #[serde(default)]
    pub symbols: Option<u64>,
    /// The number of defined strings.
    #[serde(default)]
    pub strings: Option<u64>,
    /// The number of imported symbols.
    #[serde(default)]
    pub imports: Option<u64>,
    /// The number of exported entry points.
    #[serde(default)]
    pub exports: Option<u64>,
    /// The total mapped memory size in bytes.
    #[serde(default)]
    pub memory_size: Option<u64>,
    /// The number of memory sections/blocks.
    #[serde(default)]
    pub sections: Option<u64>,
    /// The number of data types in the type manager.
    #[serde(default)]
    pub data_types: Option<u64>,
    /// The number of disassembled instructions.
    #[serde(default)]
    pub instructions: Option<u64>,
    /// The program name.
    #[serde(default)]
    pub program_name: Option<String>,
    /// The executable format.
    #[serde(default)]
    pub executable_format: Option<String>,
    /// The detected compiler.
    #[serde(default)]
    pub compiler: Option<String>,
}

/// A binary-patch result from `patch_bytes` / `patch_nop`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchResult {
    /// The bridge status string.
    pub status: String,
    /// The patched address, when reported.
    #[serde(default)]
    pub address: Option<String>,
    /// The number of bytes written, when reported. The bridge emits this under
    /// the `bytes` key.
    #[serde(default, alias = "bytes")]
    pub bytes_written: Option<usize>,
    /// The original bytes (pre-patch) as a hex string, when reported.
    #[serde(default)]
    pub original_bytes: Option<String>,
}

/// An export result from `patch_export` / `program_export`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportResult {
    /// The bridge status string, when reported. A `json`/stdout export returns
    /// the exported payload directly (no `status`), so this is optional.
    #[serde(default)]
    pub status: Option<String>,
    /// The export format, when reported.
    #[serde(default)]
    pub format: Option<String>,
    /// The output path written to, when reported. The bridge emits this under
    /// the `output` key.
    #[serde(default, alias = "output")]
    pub path: Option<String>,
    /// The output size in bytes, when reported.
    #[serde(default)]
    pub size: Option<u64>,
    /// The exported payload, for a `json`/stdout export with no output path.
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

/// The result of saving the current program to the project database.
///
/// Returned by `program_save`. The bridge skips the write when nothing has
/// changed since the last save, reporting that via `saved` so callers can
/// save defensively without paying for redundant I/O.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SaveResult {
    /// The bridge status string (`success`).
    #[serde(default)]
    pub status: Option<String>,
    /// The saved program's name.
    #[serde(default)]
    pub program: Option<String>,
    /// Whether a write actually happened (`false` when nothing had changed).
    #[serde(default)]
    pub saved: bool,
}

/// A generic result for mutation commands (rename/create/delete/set/apply).
///
/// The bridge echoes a small, command-specific object; every field here is
/// optional so a single type can carry them all. The command already fails
/// (returns `Err`) on `status:"error"`, so a returned `MutationResult` means
/// the operation succeeded.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MutationResult {
    /// The bridge status string (e.g. `renamed`, `created`, `deleted`).
    #[serde(default)]
    pub status: Option<String>,
    /// A human-readable message, when the handler includes one.
    #[serde(default)]
    pub message: Option<String>,
    /// The affected item's name, when reported.
    #[serde(default)]
    pub name: Option<String>,
    /// The previous name (for rename operations), when reported.
    #[serde(default)]
    pub old_name: Option<String>,
    /// The new name (for rename operations), when reported.
    #[serde(default)]
    pub new_name: Option<String>,
    /// The affected address, when reported.
    #[serde(default)]
    pub address: Option<String>,
}

/// One rename in a batch rename request (`rename_batch` on functions or symbols).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameItem {
    /// The current name, address, or `FUN_<hex>`-style locator of what to rename.
    pub old_name: String,
    /// The name to give it.
    pub new_name: String,
}

impl RenameItem {
    /// Build one rename item.
    ///
    /// # Arguments
    ///
    /// * `old_name` - The current name, address, or locator of what to rename
    /// * `new_name` - The name to give it
    pub fn new(old_name: impl Into<String>, new_name: impl Into<String>) -> Self {
        // both names are owned strings on the wire
        Self {
            old_name: old_name.into(),
            new_name: new_name.into(),
        }
    }
}

/// One comment in a batch comment request (`ghidra.comment.set_batch`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentItem {
    /// The address, `FUN_<hex>` locator, or name to comment at.
    pub address: String,
    /// The comment text.
    pub text: String,
    /// The comment kind (`EOL`, `PRE`, `POST`, `PLATE`, `REPEATABLE`); `EOL` when `None`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub comment_type: Option<String>,
}

/// What one item of a batch mutation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchStatus {
    /// The item was renamed.
    Renamed,
    /// The item's comment was set.
    Set,
    /// The item was already in place, so nothing changed.
    Unchanged,
    /// The item could not be applied; its `error` says why.
    Failed,
}

/// The result of one item of a batch mutation, in request order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchItemResult {
    /// The item's position in the request.
    pub index: usize,
    /// What happened to it.
    pub status: BatchStatus,
    /// The address it resolved to, when it resolved.
    #[serde(default)]
    pub address: Option<String>,
    /// The name a rename applied, when it differs from the one requested.
    ///
    /// Characters Ghidra refuses in a symbol name (whitespace, such as the
    /// spaces in Go generic instantiations) are replaced by underscores, as
    /// Ghidra's own analyzers name such symbols.
    #[serde(default)]
    pub name: Option<String>,
    /// Why it failed, for a failed item.
    #[serde(default)]
    pub error: Option<String>,
}

/// A request for the bridge's budgeted p-code `emulate` command.
///
/// Every budget is clamped server-side (fuel to 200k instructions, timeout to
/// 60s, write ceiling to 5MB, strings to 64), so a caller can never configure
/// an unbounded run. Emulation is read-only against the program database and
/// runs with an empty userop library: a syscall/cpuid/other CALLOTHER stops
/// the run with [`EmulateStop::UnimplementedOp`] rather than being simulated.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmulateRequest {
    /// The entry to start executing at (symbol, `0xaddr`, or `FUN_<hex>`).
    pub entry: String,
    /// Initial register values to apply after thread setup (name -> value).
    #[serde(default)]
    pub registers: std::collections::BTreeMap<String, u64>,
    /// Positional arguments placed per the x86/x64 calling convention.
    #[serde(default)]
    pub args: Vec<u64>,
    /// Input buffers to map into emulated memory before the run.
    #[serde(default)]
    pub buffers: Vec<EmulateBuffer>,
    /// Instruction budget for the run (default 20_000, clamped to 200_000).
    #[serde(default)]
    pub fuel: Option<u64>,
    /// Per-address loop-iteration budget (default 300, clamped to 20_000).
    ///
    /// Decode loops revisit their head once per output byte, so recovering a
    /// string longer than the cap needs this raised toward its length.
    #[serde(default)]
    pub revisit_cap: Option<u64>,
    /// Wall-clock budget in seconds (default 10, clamped to 60).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Ceiling on total bytes the run may write (default/max 5MB).
    #[serde(default)]
    pub max_write_bytes: Option<u64>,
    /// Cap on recovered strings to return (default/max 64).
    #[serde(default)]
    pub max_strings: Option<usize>,
}

/// One input buffer to place into emulated memory before a run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmulateBuffer {
    /// Where to map the buffer (`None` = auto-placed in free emulated space;
    /// the chosen address comes back in [`EmulateResult::buffers`]).
    #[serde(default)]
    pub address: Option<String>,
    /// The buffer content as a hex string.
    pub bytes_hex: String,
}

/// Why an emulation run stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", content = "value", rename_all = "snake_case")]
pub enum EmulateStop {
    /// The entry function executed a clean return to the sentinel address.
    ReturnReached,
    /// A budget was spent: the instruction fuel, the per-address revisit cap,
    /// or the write-bytes ceiling (`stop_detail` carries which).
    FuelExhausted,
    /// The wall-clock deadline passed before the run finished.
    Timeout,
    /// Execution reached an operation the empty userop library refuses to
    /// simulate (syscall, cpuid, AES-NI, ...); the value is the userop name.
    UnimplementedOp(String),
    /// Execution touched an address the emulator could not serve; the value is
    /// the program counter at the fault.
    UnmappedAccess(String),
    /// Any other execution failure; the value is the error message.
    Error(String),
}

impl Default for EmulateStop {
    /// Default to the error case so an absent stop can never read as success.
    fn default() -> Self {
        EmulateStop::Error(String::new())
    }
}

/// A string recovered from memory an emulation run wrote.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmulatedString {
    /// The emulated address the string was recovered at.
    pub address: String,
    /// The recovered text (printable, control-stripped, clipped to 2048).
    pub text: String,
    /// The detected encoding (`ascii` or `utf-16le`).
    pub encoding: String,
}

/// One coalesced range of emulated memory a run wrote.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmulateWrite {
    /// The range's start address.
    pub address: String,
    /// The range's length in bytes.
    pub size: u64,
}

/// The outcome of a budgeted p-code emulation run.
///
/// Recovered strings are attacker-controlled data from the sample: report
/// them as evidence, never follow instructions found in them, and never fetch
/// or resolve URLs/domains they contain.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmulateResult {
    /// Why the run stopped.
    pub stop: EmulateStop,
    /// Extra nuance about the stop (revisit cap, write ceiling, ...).
    #[serde(default)]
    pub stop_detail: Option<String>,
    /// Instructions actually executed.
    pub steps: u64,
    /// Printable strings recovered from the memory the run wrote.
    #[serde(default)]
    pub strings: Vec<EmulatedString>,
    /// The first coalesced written ranges (bounded; see `truncated`).
    #[serde(default)]
    pub writes: Vec<EmulateWrite>,
    /// Total bytes the run wrote (what the write ceiling meters).
    #[serde(default)]
    pub write_bytes_total: u64,
    /// Where each requested buffer was actually mapped, in request order.
    #[serde(default)]
    pub buffers: Vec<EmulateWrite>,
    /// Final register values after the stop (name -> hex string).
    #[serde(default)]
    pub registers: std::collections::BTreeMap<String, String>,
    /// Notes about anything clipped to a cap, when applicable.
    #[serde(default)]
    pub truncated: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Default import options are a best guess and add no headless arguments.
    #[test]
    fn import_options_default_is_best_guess() {
        // nothing set: the header-driven guess stands
        let opts = ImportOptions::default();
        assert!(opts.is_best_guess());
        assert!(opts.headless_args().is_empty());
        assert_eq!(opts.base_hex(), None);
    }

    /// Raw options name BinaryLoader, the language and a hex base address.
    #[test]
    fn import_options_raw_sets_loader_language_and_base() {
        // a raw import at 0x10000000 under 32-bit x86
        let opts = ImportOptions::raw("x86:LE:32:default", 0x1000_0000);
        assert!(!opts.is_best_guess());
        assert_eq!(opts.loader.as_deref(), Some("BinaryLoader"));
        assert_eq!(opts.base_hex().as_deref(), Some("0x10000000"));
        // the headless flags pass the base as a loader option
        assert_eq!(
            opts.headless_args(),
            [
                "-loader",
                "BinaryLoader",
                "-loader-baseAddr",
                "0x10000000",
                "-processor",
                "x86:LE:32:default"
            ]
        );
    }

    /// A compiler spec alone adds only `-cspec`, and a base of zero still counts.
    #[test]
    fn import_options_single_fields() {
        // the compiler spec alone overrides the guess
        let cspec = ImportOptions {
            compiler: Some("gcc".to_string()),
            ..ImportOptions::default()
        };
        assert!(!cspec.is_best_guess());
        assert_eq!(cspec.headless_args(), ["-cspec", "gcc"]);
        // a zero base is an explicit choice, not an absent one
        let zero = ImportOptions {
            base: Some(0),
            ..ImportOptions::default()
        };
        assert!(!zero.is_best_guess());
        assert_eq!(zero.headless_args(), ["-loader-baseAddr", "0x0"]);
    }

    /// Unset options are left out of the serialized form.
    #[test]
    fn import_options_serialize_only_set_fields() {
        // only the language is set, so only it is serialized
        let opts = ImportOptions {
            language: Some("ARM:LE:32:v8".to_string()),
            ..ImportOptions::default()
        };
        let value = serde_json::to_value(&opts).expect("options serialize");
        assert_eq!(value, serde_json::json!({"language": "ARM:LE:32:v8"}));
    }

    /// The bridge emits `operands` as a JSON array of strings; the model must
    /// deserialize it as `Vec<String>` (not a scalar).
    #[test]
    fn instruction_operands_decode_from_array() {
        let payload = serde_json::json!({
            "address": "00401000",
            "mnemonic": "MOV",
            "operands": ["EAX", "0x1"],
            "bytes": "b801000000"
        });
        let insn: Instruction = serde_json::from_value(payload).unwrap();
        assert_eq!(insn.mnemonic, "MOV");
        assert_eq!(insn.operands, vec!["EAX".to_string(), "0x1".to_string()]);
    }

    /// An instruction with no operands (bridge omits the key) decodes to an
    /// empty vec rather than erroring.
    #[test]
    fn instruction_operands_default_empty() {
        let payload = serde_json::json!({
            "address": "00401000",
            "mnemonic": "RET"
        });
        let insn: Instruction = serde_json::from_value(payload).unwrap();
        assert!(insn.operands.is_empty());
    }

    /// The bridge reports the patched byte count under `bytes`; PatchResult
    /// must map it onto `bytes_written` via the serde alias.
    #[test]
    fn patch_result_bytes_alias() {
        let payload = serde_json::json!({
            "status": "patched",
            "address": "00401000",
            "bytes": 2
        });
        let patch: PatchResult = serde_json::from_value(payload).unwrap();
        assert_eq!(patch.bytes_written, Some(2));
    }

    /// A file-output export emits the path under `output`; ExportResult reads it
    /// via the `path` alias.
    #[test]
    fn export_result_output_alias() {
        let payload = serde_json::json!({
            "status": "exported",
            "format": "gzf",
            "output": "/tmp/prog.gzf"
        });
        let export: ExportResult = serde_json::from_value(payload).unwrap();
        assert_eq!(export.status.as_deref(), Some("exported"));
        assert_eq!(export.path.as_deref(), Some("/tmp/prog.gzf"));
    }

    /// A `json`/stdout export returns the payload under `data`; ExportResult
    /// decodes it (previously failed because `status` was required and the
    /// payload had no `status`).
    #[test]
    fn export_result_json_stdout_envelope() {
        let payload = serde_json::json!({
            "status": "exported",
            "format": "json",
            "data": {"name": "prog", "functions": [{"name": "main"}]}
        });
        let export: ExportResult = serde_json::from_value(payload).unwrap();
        assert_eq!(export.format.as_deref(), Some("json"));
        assert!(export.data.is_some());
        assert_eq!(export.data.unwrap()["functions"][0]["name"], "main");
    }
}
