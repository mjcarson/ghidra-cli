// Ghidra CLI Bridge - TCP socket server for CLI commands
// @category Bridge
// @keybinding
// @menupath Tools.Start CLI Bridge
// @toolbar
//
// Single-file GhidraScript that runs a persistent TCP server inside Ghidra
// to serve CLI commands. Replaces the Python bridge.py with a pure Java
// implementation using Ghidra's bundled Gson for JSON serialization.

import ghidra.app.script.GhidraScript;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.app.util.importer.AutoImporter;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.DomainObject;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.program.util.ProgramDiff;
import ghidra.program.util.ProgramDiffFilter;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressIterator;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;
import ghidra.pcode.emu.EmulatorUtilities;
import ghidra.pcode.emu.PcodeEmulationCallbacks;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.AccessPcodeExecutionException;
import ghidra.pcode.exec.DecodePcodeExecutionException;
import ghidra.pcode.exec.PcodeExecutionException;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.pcode.exec.PcodeExecutorStatePiece;
import ghidra.pcode.exec.PcodeUseropLibrary;
import ghidra.pcode.exec.SleighLinkException;
import ghidra.pcode.utils.Utils;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.util.DifferenceAddressSetView;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;

import java.io.*;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Iterator;

public class GhidraCliBridge extends GhidraScript {

    private Gson gson = new GsonBuilder().serializeNulls().create();
    private long startTime;
    private static final Pattern NAMED_HEX_ADDRESS_PATTERN =
        Pattern.compile("(?i)^(?:FUN|SUB|LAB|DAT)_([0-9a-f]+)$");

    @Override
    public void run() throws Exception {
        startTime = System.currentTimeMillis();
        // Get port file path from script arguments
        String[] scriptArgs = getScriptArgs();
        if (scriptArgs.length < 1) {
            printerr("Usage: GhidraCliBridge.java <port_file_path>");
            return;
        }
        String portFilePath = scriptArgs[0];

        // Bind to dynamic port on localhost only.
        // Backlog of 50 lets many concurrent agents queue connections while one
        // is being served (the accept loop is intentionally single-threaded to
        // keep Ghidra API access serialized).
        ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        int port = serverSocket.getLocalPort();

        // Write port file
        File portFile = new File(portFilePath);
        portFile.getParentFile().mkdirs();
        try (PrintWriter pw = new PrintWriter(new FileWriter(portFile))) {
            pw.println(port);
        }

        // Write PID file
        String pidFilePath = portFilePath.replaceAll("\\.port$", ".pid");
        File pidFile = new File(pidFilePath);
        try (PrintWriter pw = new PrintWriter(new FileWriter(pidFile))) {
            pw.println(ProcessHandle.current().pid());
        }

        // Signal ready to parent process
        println("---GHIDRA_CLI_START---");
        JsonObject readyMsg = new JsonObject();
        readyMsg.addProperty("status", "ready");
        readyMsg.addProperty("port", port);
        println(gson.toJson(readyMsg));
        println("---GHIDRA_CLI_END---");
        System.out.flush();

        // Accept loop
        boolean running = true;
        while (running) {
            try {
                Socket client = serverSocket.accept();
                try (
                    BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream()));
                    PrintWriter out = new PrintWriter(new OutputStreamWriter(client.getOutputStream()), true)
                ) {
                    String line;
                    while ((line = in.readLine()) != null) {
                        line = line.trim();
                        if (line.isEmpty()) continue;

                        HandleResult result = handleRequest(line);
                        out.println(gson.toJson(result.response));
                        out.flush();

                        if (result.shouldShutdown) {
                            running = false;
                            break;
                        }
                    }
                } catch (IOException e) {
                    printerr("Client error: " + e.getMessage());
                } finally {
                    client.close();
                }
            } catch (IOException e) {
                if (running) {
                    printerr("Accept error: " + e.getMessage());
                }
            }
        }

        // Cleanup: close the server socket but leave port/pid files for the
        // Rust CLI to clean up. Deleting them here creates a race: the JVM is
        // still unwinding (closing the Ghidra project, releasing locks) but
        // stop_bridge() can no longer find the PID to wait on, so it returns
        // early while the project lock is still held.
        serverSocket.close();
    }

    // --- Request Handling ---

    private static class HandleResult {
        JsonObject response;
        boolean shouldShutdown;

        HandleResult(JsonObject response, boolean shouldShutdown) {
            this.response = response;
            this.shouldShutdown = shouldShutdown;
        }
    }

    private HandleResult handleRequest(String line) {
        try {
            JsonObject req = JsonParser.parseString(line).getAsJsonObject();
            String command = req.has("command") ? req.get("command").getAsString() : null;
            JsonObject args = req.has("args") && !req.get("args").isJsonNull()
                ? req.getAsJsonObject("args") : new JsonObject();

            if ("shutdown".equals(command)) {
                JsonObject resp = new JsonObject();
                resp.addProperty("status", "shutdown");
                return new HandleResult(resp, true);
            }

            JsonObject result = dispatchCommand(command, args);
            if (result == null) {
                return new HandleResult(errorResponse("Unknown command: " + command), false);
            }

            // Check if the handler returned an error
            if (result.has("error")) {
                return new HandleResult(errorResponse(result.get("error").getAsString()), false);
            }

            // Persist the program after any successful mutating command so a
            // crashed/killed bridge never loses more than the in-flight change
            // (the save on clean shutdown remains as the backstop).
            if (MUTATING_COMMANDS.contains(command)) {
                autoSaveProgram(command);
            }

            return new HandleResult(successResponse(result), false);

        } catch (Exception e) {
            return new HandleResult(errorResponse(e.getMessage()), false);
        }
    }

    /**
     * The commands that can modify the program database (or run arbitrary
     * code that may, like scripts and batches). After any of these succeeds
     * the current program is auto-saved so the change is durable immediately
     * rather than only on a clean shutdown. Read-only commands are excluded
     * so queries never pay a save. `analyze` saves inside its own handler but
     * is listed anyway: the dispatch-level save is a no-op when the handler's
     * save already cleared the change flag. `open_program` auto-saves before
     * switching inside its own handler, so it is not listed here.
     */
    private static final Set<String> MUTATING_COMMANDS = new HashSet<>(Arrays.asList(
        "rename_function", "create_function", "delete_function",
        "import", "analyze",
        "symbol_create", "symbol_delete", "symbol_rename",
        "type_create", "type_apply", "type_delete", "type_rename",
        "type_create_enum", "type_typedef", "type_add_field", "type_del_field",
        "function_set_signature", "function_set_return_type",
        "function_set_calling_convention", "function_set_flag",
        "set_var_type", "set_var_name",
        "equate_set", "equate_delete",
        "clear_listing", "disassemble",
        "ref_add", "ref_delete",
        "entrypoint_add", "entrypoint_remove",
        "comment_set", "comment_delete",
        "patch_bytes", "patch_nop",
        "write_memory",
        "script_run", "script_java", "script_python",
        "batch",
        "rename_function_batch", "symbol_rename_batch", "comment_set_batch"
    ));

    /**
     * Durably save the current program from inside the long-running bridge.
     *
     * GhidraScript wraps the whole script execution in one open transaction
     * ({@code executeNormal: start(); run(); end(true);}), and this bridge
     * serves requests forever inside {@code run()}, so that outer transaction
     * never commits while the bridge lives. A plain {@code program.save()}
     * here therefore persists only the pre-transaction state (silently losing
     * everything the bridge did). The fix is the same end/save/start dance
     * {@code GhidraScript.openProgram} uses: commit the outer transaction so
     * the changes reach the database, save, then reopen a fresh outer
     * transaction for the rest of the bridge's life.
     */
    private void saveProgramDurably(String reason) throws Exception {
        // commit the script's outer transaction so the changes reach the DB
        end(true);
        try {
            currentProgram.save(reason, new ConsoleTaskMonitor());
        } finally {
            // always reopen the outer transaction the script framework expects
            start();
        }
    }

    /**
     * Best-effort save of the current program after a mutating command.
     *
     * Skips cleanly when no program is open or nothing actually changed (so a
     * mutating command that ended up altering nothing costs no I/O). A failed
     * save is logged and swallowed: durability then falls back to the save on
     * clean shutdown, and the command that triggered it still succeeds.
     */
    private void autoSaveProgram(String command) {
        // nothing to save without a program, and an unchanged one is a no-op
        if (currentProgram == null || !currentProgram.isChanged()) {
            return;
        }
        try {
            saveProgramDurably("ghidra-cli auto-save after " + command);
        } catch (Exception e) {
            println("Auto-save after '" + command + "' failed: " + e.getMessage());
        }
    }

    private JsonObject dispatchCommand(String command, JsonObject args) {
        if (command == null) return null;
        switch (command) {
            case "ping":            return handlePing();
            case "program_info":    return handleProgramInfo();
            case "list_functions":  return handleListFunctions(args);
            case "get_function":    return handleGetFunction(args);
            case "rename_function": return handleRenameFunction(args);
            case "create_function": return handleCreateFunction(args);
            case "delete_function": return handleDeleteFunction(args);
            case "decompile":       return handleDecompile(args);
            case "list_strings":    return handleListStrings(args);
            case "list_imports":    return handleListImports();
            case "list_exports":    return handleListExports();
            case "memory_map":      return handleMemoryMap();
            case "xrefs_to":        return handleXrefsTo(args);
            case "xrefs_from":      return handleXrefsFrom(args);
            case "xrefs_list":      return handleXrefsList(args);
            case "string_refs":     return handleStringRefs(args);
            case "import":          return handleImport(args);
            case "analyze":         return handleAnalyze(args);
            case "list_programs":   return handleListPrograms();
            case "open_program":    return handleOpenProgram(args);
            case "program_save":    return handleProgramSave();
            case "program_close":   return handleProgramClose();
            case "program_delete":  return handleProgramDelete(args);
            case "program_export":  return handleProgramExport(args);
            // Find commands
            case "find_string":     return handleFindString(args);
            case "find_bytes":      return handleFindBytes(args);
            case "find_function":   return handleFindFunction(args);
            case "find_calls":      return handleFindCalls(args);
            // Symbol commands
            case "symbol_list":     return handleSymbolList(args);
            case "symbol_get":      return handleSymbolGet(args);
            case "symbol_create":   return handleSymbolCreate(args);
            case "symbol_delete":   return handleSymbolDelete(args);
            case "symbol_rename":   return handleSymbolRename(args);
            // Type commands
            case "type_list":       return handleTypeList(args);
            case "type_get":        return handleTypeGet(args);
            case "type_create":     return handleTypeCreate(args);
            case "type_apply":      return handleTypeApply(args);
            case "type_delete":     return handleTypeDelete(args);
            case "type_rename":     return handleTypeRename(args);
            case "type_create_enum": return handleTypeCreateEnum(args);
            case "type_typedef":    return handleTypeTypedef(args);
            case "type_add_field":  return handleTypeAddField(args);
            case "type_del_field":  return handleTypeDelField(args);
            // Function signature commands
            case "function_set_signature": return handleFunctionSetSignature(args);
            case "function_set_return_type": return handleFunctionSetReturnType(args);
            case "function_set_calling_convention": return handleFunctionSetCallingConvention(args);
            case "set_var_type":    return handleSetVarType(args);
            case "set_var_name":    return handleSetVarName(args);
            case "function_set_flag": return handleFunctionSetFlag(args);
            // Equate commands
            case "equate_set":      return handleEquateSet(args);
            case "equate_get":      return handleEquateGet(args);
            case "equate_list":     return handleEquateList(args);
            case "equate_delete":   return handleEquateDelete(args);
            // Listing edits
            case "clear_listing":   return handleClearListing(args);
            case "disassemble":     return handleDisassembleAt(args);
            // References (write side)
            case "ref_add":         return handleRefAdd(args);
            case "ref_delete":      return handleRefDelete(args);
            // Entry points
            case "entrypoint_add":     return handleEntryPointAdd(args);
            case "entrypoint_remove":  return handleEntryPointRemove(args);
            case "entrypoint_list":    return handleEntryPointList(args);
            // Comment commands
            case "comment_list":    return handleCommentList(args);
            case "comment_get":     return handleCommentGet(args);
            case "comment_set":     return handleCommentSet(args);
            case "comment_delete":  return handleCommentDelete(args);
            // Graph commands
            case "graph_calls":     return handleGraphCalls(args);
            case "graph_callers":   return handleGraphCallers(args);
            case "graph_callees":   return handleGraphCallees(args);
            case "graph_export":    return handleGraphExport(args);
            // Diff commands
            case "diff_programs":   return handleDiffPrograms(args);
            case "diff_functions":  return handleDiffFunctions(args);
            // Patch commands
            case "patch_bytes":     return handlePatchBytes(args);
            case "patch_nop":       return handlePatchNop(args);
            case "patch_export":    return handlePatchExport(args);
            // Other commands
            case "disasm":          return handleDisasm(args);
            case "stats":           return handleStats();
            // Script commands
            case "script_run":      return handleScriptRun(args);
            case "script_java":     return handleScriptJava(args);
            case "script_python":   return handleScriptPython(args);
            case "script_list":     return handleScriptList();
            // Batch
            case "batch":           return handleBatch(args);
            case "rename_function_batch": return handleRenameFunctionBatch(args);
            case "symbol_rename_batch":   return handleSymbolRenameBatch(args);
            case "comment_set_batch":     return handleCommentSetBatch(args);
            // Bridge info
            case "bridge_info":     return handleBridgeInfo();
            // Memory read/write/search
            case "read_memory":     return handleReadMemory(args);
            case "write_memory":    return handleWriteMemory(args);
            case "search_memory":   return handleSearchMemory(args);
            // Emulation (read-only; deliberately NOT in MUTATING_COMMANDS)
            case "emulate":         return handleEmulate(args);
            default:                return null;
        }
    }

    // --- Response Helpers ---

    private JsonObject successResponse(JsonObject data) {
        JsonObject resp = new JsonObject();
        resp.addProperty("status", "success");
        resp.add("data", data);
        return resp;
    }

    private JsonObject errorResponse(String message) {
        JsonObject resp = new JsonObject();
        resp.addProperty("status", "error");
        resp.addProperty("message", message);
        return resp;
    }

    private JsonObject errorResult(String message) {
        JsonObject result = new JsonObject();
        result.addProperty("error", message);
        return result;
    }

    /**
     * Escape a string for use inside a double-quoted DOT (Graphviz) label.
     * Backslashes and double-quotes are escaped, and newlines become "\n" so
     * demangled/renamed function names with quotes or slashes do not corrupt
     * the emitted DOT.
     */
    private static String escapeDotString(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n");
    }

    // --- Decompilation Helpers ---

    /**
     * Resolve the per-function decompiler timeout in seconds.
     *
     * Reads the optional GHIDRA_CLI_DECOMPILE_TIMEOUT environment variable and
     * falls back to 30s (Ghidra's usual default) when it is unset or garbage.
     * This lets callers raise the ceiling for large/obfuscated functions that
     * legitimately exceed 30s, mirroring the GHIDRA_CLI_OP_TIMEOUT convention on
     * the Rust side.
     */
    private int decompileTimeoutSecs() {
        // read the optional override, tolerating unset or non-numeric values
        String raw = System.getenv("GHIDRA_CLI_DECOMPILE_TIMEOUT");
        if (raw != null) {
            try {
                int secs = Integer.parseInt(raw.trim());
                // ignore non-positive values and use the default instead
                if (secs > 0) {
                    return secs;
                }
            } catch (NumberFormatException e) {
                // fall through to the default on unparseable input
            }
        }
        return 30;
    }

    /**
     * Build a descriptive failure message for a decompilation that did not
     * complete, surfacing Ghidra's own reason instead of a bare string.
     *
     * @param func    the function whose decompilation failed
     * @param results the incomplete decompile results (may carry an error message)
     */
    private String decompileFailureMessage(Function func, DecompileResults results) {
        // prefer Ghidra's own error message; it is usually the real cause
        String reason = results != null ? results.getErrorMessage() : null;
        if (reason == null || reason.isEmpty()) {
            // an empty reason almost always means the decompiler hit the timeout
            reason = "no error message (likely timed out after " + decompileTimeoutSecs() + "s)";
        }
        // include the function name and entry point for analyst context
        return "Decompilation failed for " + func.getName()
                + " @ " + func.getEntryPoint() + ": " + reason;
    }

    // --- Address Resolution ---

    private Address resolveAddress(String addrStr) {
        if (currentProgram == null || addrStr == null || addrStr.isEmpty()) {
            return null;
        }

        String target = addrStr.trim();
        AddressFactory af = currentProgram.getAddressFactory();

        // Try as hex address first (with and without 0x prefix)
        Address addr = af.getAddress(target);
        if (addr != null) {
            return addr;
        }
        if (target.startsWith("0x") || target.startsWith("0X")) {
            addr = af.getAddress(target.substring(2));
            if (addr != null) {
                return addr;
            }
        }

        // Parse common Ghidra auto names like FUN_00401234 as raw addresses.
        Matcher namedHex = NAMED_HEX_ADDRESS_PATTERN.matcher(target);
        if (namedHex.matches()) {
            String hexPart = namedHex.group(1);
            addr = af.getAddress(hexPart);
            if (addr == null) {
                addr = af.getAddress("0x" + hexPart);
            }
            if (addr != null) {
                return addr;
            }
        }

        // Try as symbol/function name via SymbolTable
        SymbolTable st = currentProgram.getSymbolTable();
        SymbolIterator syms = st.getSymbols(target);
        while (syms.hasNext()) {
            Symbol sym = syms.next();
            Address symAddr = sym.getAddress();
            // Skip external/fake addresses - prefer real addresses
            if (symAddr != null && !symAddr.isExternalAddress()) {
                return symAddr;
            }
        }

        // Try global symbols (may include exports)
        List<Symbol> globalSyms = st.getGlobalSymbols(target);
        for (Symbol sym : globalSyms) {
            Address symAddr = sym.getAddress();
            if (symAddr != null && !symAddr.isExternalAddress()) {
                return symAddr;
            }
        }

        // Fallback: scan functions by name (O(n) but handles edge cases)
        FunctionManager fm = currentProgram.getFunctionManager();
        FunctionIterator iter = fm.getFunctions(true);
        while (iter.hasNext()) {
            Function func = iter.next();
            if (func.getName().equals(target)) {
                return func.getEntryPoint();
            }
        }

        return null;
    }

    // --- Helper to safely get string from JsonObject ---

    private String getArgString(JsonObject args, String key) {
        if (args == null || !args.has(key) || args.get(key).isJsonNull()) return null;
        return args.get(key).getAsString();
    }

    private int getArgInt(JsonObject args, String key, int defaultVal) {
        if (args == null || !args.has(key) || args.get(key).isJsonNull()) return defaultVal;
        return args.get(key).getAsInt();
    }

    private boolean getArgBool(JsonObject args, String key, boolean defaultVal) {
        if (args == null || !args.has(key) || args.get(key).isJsonNull()) return defaultVal;
        return args.get(key).getAsBoolean();
    }

    // Read a long arg that may arrive as a JSON number or as a decimal/hex
    // ("0x..") string. Returns defaultVal when absent; throws NumberFormatException
    // on an unparseable string so callers can surface a clear error.
    private long getArgLong(JsonObject args, String key, long defaultVal) {
        if (args == null || !args.has(key) || args.get(key).isJsonNull()) return defaultVal;
        com.google.gson.JsonElement el = args.get(key);
        if (el.getAsJsonPrimitive().isNumber()) return el.getAsLong();
        String s = el.getAsString().trim();
        if (s.toLowerCase().startsWith("0x")) return Long.parseLong(s.substring(2), 16);
        return Long.parseLong(s);
    }

    // --- Command Handlers (M1: Core) ---

    private JsonObject handlePing() {
        JsonObject result = new JsonObject();
        result.addProperty("message", "pong");
        return result;
    }

    private JsonObject handleBridgeInfo() {
        JsonObject result = new JsonObject();
        result.addProperty("has_current_program", currentProgram != null);
        if (currentProgram != null) {
            result.addProperty("current_program", currentProgram.getName());
        }
        result.addProperty("uptime_ms", System.currentTimeMillis() - startTime);

        Project project = state.getProject();
        if (project != null) {
            result.addProperty("project_name", project.getName());
            try {
                ProjectData projectData = project.getProjectData();
                DomainFolder rootFolder = projectData.getRootFolder();
                result.addProperty("program_count", rootFolder.getFiles().length);
            } catch (Exception e) {
                result.addProperty("program_count", 0);
            }
        }
        return result;
    }

    private JsonObject handleProgramInfo() {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        JsonObject result = new JsonObject();
        result.addProperty("name", currentProgram.getName());
        result.addProperty("executable_path", currentProgram.getExecutablePath());
        result.addProperty("executable_format", currentProgram.getExecutableFormat());
        String compiler = currentProgram.getCompiler();
        if (compiler != null && !compiler.isEmpty()) {
            result.addProperty("compiler", compiler);
        } else {
            result.add("compiler", JsonNull.INSTANCE);
        }
        result.addProperty("language", currentProgram.getLanguage().toString());
        // min/max address are null for a program with no memory blocks; emit
        // JsonNull instead of NPE-ing on .toString().
        Address imageBase = currentProgram.getImageBase();
        result.add("image_base", imageBase != null
            ? new JsonPrimitive(imageBase.toString()) : JsonNull.INSTANCE);
        Address minAddr = currentProgram.getMinAddress();
        result.add("min_address", minAddr != null
            ? new JsonPrimitive(minAddr.toString()) : JsonNull.INSTANCE);
        Address maxAddr = currentProgram.getMaxAddress();
        result.add("max_address", maxAddr != null
            ? new JsonPrimitive(maxAddr.toString()) : JsonNull.INSTANCE);

        FunctionManager fm = currentProgram.getFunctionManager();
        result.addProperty("function_count", fm.getFunctionCount());

        return result;
    }

    private JsonObject handleListFunctions(JsonObject args) {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        int limit = getArgInt(args, "limit", 0);
        String nameFilter = getArgString(args, "filter");

        JsonArray functions = new JsonArray();
        FunctionManager fm = currentProgram.getFunctionManager();
        int count = 0;

        FunctionIterator iter = fm.getFunctions(true);
        while (iter.hasNext()) {
            if (limit > 0 && count >= limit) break;

            Function func = iter.next();
            String name = func.getName();

            if (nameFilter != null && !name.toLowerCase().contains(nameFilter.toLowerCase())) {
                continue;
            }

            JsonObject funcData = new JsonObject();
            funcData.addProperty("name", name);
            funcData.addProperty("address", func.getEntryPoint().toString());
            funcData.addProperty("size", func.getBody().getNumAddresses());
            funcData.addProperty("entry_point", func.getEntryPoint().toString());

            String sig = null;
            try {
                sig = func.getPrototypeString(false, false);
            } catch (Exception e) {
                // ignore
            }
            if (sig != null) {
                funcData.addProperty("signature", sig);
            } else {
                funcData.add("signature", JsonNull.INSTANCE);
            }

            funcData.addProperty("calling_convention", func.getCallingConventionName());

            String comment = func.getComment();
            if (comment != null) {
                funcData.addProperty("comment", comment);
            } else {
                funcData.add("comment", JsonNull.INSTANCE);
            }

            functions.add(funcData);
            count++;
        }

        JsonObject result = new JsonObject();
        result.add("functions", functions);
        result.addProperty("count", functions.size());
        return result;
    }

    private JsonObject functionToJson(Function func) {
        JsonObject funcData = new JsonObject();
        funcData.addProperty("name", func.getName());
        funcData.addProperty("address", func.getEntryPoint().toString());
        funcData.addProperty("size", func.getBody().getNumAddresses());
        funcData.addProperty("entry_point", func.getEntryPoint().toString());

        String sig = null;
        try {
            sig = func.getPrototypeString(false, false);
        } catch (Exception e) {
            // ignore
        }
        if (sig != null) {
            funcData.addProperty("signature", sig);
        } else {
            funcData.add("signature", JsonNull.INSTANCE);
        }

        funcData.addProperty("calling_convention", func.getCallingConventionName());

        String comment = func.getComment();
        if (comment != null) {
            funcData.addProperty("comment", comment);
        } else {
            funcData.add("comment", JsonNull.INSTANCE);
        }

        return funcData;
    }

    private String buildFunctionTargetHint(String target) {
        if (currentProgram == null || target == null || target.isEmpty()) {
            return "Function not found";
        }

        String query = target.toLowerCase();
        List<String> containsMatches = new ArrayList<>();
        List<String> fuzzyMatches = new ArrayList<>();
        FunctionIterator iter = currentProgram.getFunctionManager().getFunctions(true);

        while (iter.hasNext()) {
            Function func = iter.next();
            String name = func.getName();
            String lname = name.toLowerCase();

            if (lname.contains(query)) {
                containsMatches.add(name);
            } else if (query.length() >= 3 && levenshteinDistance(lname, query) <= 3) {
                fuzzyMatches.add(name);
            }
        }

        Collections.sort(containsMatches);
        Collections.sort(fuzzyMatches);

        List<String> suggestions = new ArrayList<>();
        for (String name : containsMatches) {
            suggestions.add(name);
            if (suggestions.size() >= 5) break;
        }
        if (suggestions.size() < 5) {
            for (String name : fuzzyMatches) {
                if (!suggestions.contains(name)) suggestions.add(name);
                if (suggestions.size() >= 5) break;
            }
        }

        StringBuilder hint = new StringBuilder();
        hint.append("Cannot resolve function target: ").append(target)
            .append(". Try: ghidra function list --filter ").append(target);
        if (!suggestions.isEmpty()) {
            hint.append(". Closest matches: ").append(String.join(", ", suggestions));
        }
        return hint.toString();
    }

    private int levenshteinDistance(String a, String b) {
        int n = a.length();
        int m = b.length();
        int[][] dp = new int[n + 1][m + 1];

        for (int i = 0; i <= n; i++) dp[i][0] = i;
        for (int j = 0; j <= m; j++) dp[0][j] = j;

        for (int i = 1; i <= n; i++) {
            for (int j = 1; j <= m; j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                dp[i][j] = Math.min(
                    Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1),
                    dp[i - 1][j - 1] + cost
                );
            }
        }
        return dp[n][m];
    }

    private JsonObject handleGetFunction(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String target = getArgString(args, "address");
        if (target == null || target.isEmpty()) {
            return errorResult("Function target required");
        }

        Address addr = resolveAddress(target);
        if (addr == null) {
            return errorResult(buildFunctionTargetHint(target));
        }

        Function func = currentProgram.getFunctionManager().getFunctionContaining(addr);
        if (func == null) {
            return errorResult("No function at target " + target + ". Try: ghidra function list --filter " + target);
        }
        return functionToJson(func);
    }

    private JsonObject handleRenameFunction(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String oldTarget = getArgString(args, "old_name");
        String newName = getArgString(args, "new_name");
        if (oldTarget == null || newName == null || oldTarget.isEmpty() || newName.isEmpty()) {
            return errorResult("old_name and new_name required");
        }

        try {
            Function func = findFunctionByNameOrAddress(oldTarget);
            if (func == null) {
                return errorResult(buildFunctionTargetHint(oldTarget));
            }

            int txId = currentProgram.startTransaction("Rename function");
            try {
                String oldName = func.getName();
                func.setName(newName, SourceType.USER_DEFINED);
                currentProgram.endTransaction(txId, true);

                JsonObject result = new JsonObject();
                result.addProperty("status", "renamed");
                result.addProperty("old_name", oldName);
                result.addProperty("new_name", newName);
                result.addProperty("address", func.getEntryPoint().toString());
                return result;
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }
        } catch (Exception e) {
            return errorResult("Failed to rename function: " + e.getMessage());
        }
    }

    private JsonObject handleCreateFunction(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String target = getArgString(args, "address");
        String requestedName = getArgString(args, "name");
        if (target == null || target.isEmpty()) {
            return errorResult("Function target required");
        }

        try {
            Address addr = resolveAddress(target);
            if (addr == null) {
                return errorResult("Invalid function target: " + target + ". Expected address/symbol/FUN_<hex>.");
            }

            FunctionManager fm = currentProgram.getFunctionManager();
            if (fm.getFunctionContaining(addr) != null) {
                return errorResult("Function already exists at " + addr.toString());
            }

            String functionName = (requestedName == null || requestedName.isEmpty())
                ? ("FUN_" + addr.toString().replace(":", ""))
                : requestedName;

            int txId = currentProgram.startTransaction("Create function");
            try {
                // Code no analysis reached (a thread start, a dispatch target,
                // a raw stage's entry) has no instructions, and CreateFunctionCmd
                // can't build a body from undefined bytes. Disassemble them
                // first, following flow; defined data is left alone.
                Listing listing = currentProgram.getListing();
                boolean disassembled = false;
                if (listing.getInstructionAt(addr) == null
                        && listing.getDefinedDataContaining(addr) == null) {
                    ghidra.app.cmd.disassemble.DisassembleCommand dis =
                        new ghidra.app.cmd.disassemble.DisassembleCommand(addr, null, true);
                    dis.applyTo(currentProgram, monitor);
                    disassembled = listing.getInstructionAt(addr) != null;
                }
                CreateFunctionCmd cmd = new CreateFunctionCmd(functionName, addr, null, SourceType.USER_DEFINED);
                boolean ok = cmd.applyTo(currentProgram, monitor);
                Function created = currentProgram.getListing().getFunctionAt(addr);
                if (!ok || created == null) {
                    currentProgram.endTransaction(txId, false);
                    return errorResult("Failed to create function at " + addr.toString()
                        + (cmd.getStatusMsg() != null ? ": " + cmd.getStatusMsg() : ""));
                }
                currentProgram.endTransaction(txId, true);

                JsonObject result = new JsonObject();
                result.addProperty("status", "created");
                result.addProperty("name", created.getName());
                result.addProperty("address", created.getEntryPoint().toString());
                result.addProperty("disassembled", disassembled);
                return result;
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }
        } catch (Exception e) {
            return errorResult("Failed to create function: " + e.getMessage());
        }
    }

    private JsonObject handleDeleteFunction(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String target = getArgString(args, "address");
        if (target == null || target.isEmpty()) {
            return errorResult("Function target required");
        }

        try {
            FunctionManager fm = currentProgram.getFunctionManager();
            Function func = findFunctionByNameOrAddress(target);
            if (func == null) {
                return errorResult(buildFunctionTargetHint(target));
            }

            Address entry = func.getEntryPoint();
            String name = func.getName();
            int txId = currentProgram.startTransaction("Delete function");
            try {
                fm.removeFunction(entry);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "deleted");
            result.addProperty("name", name);
            result.addProperty("address", entry.toString());
            return result;
        } catch (Exception e) {
            return errorResult("Failed to delete function: " + e.getMessage());
        }
    }

    private JsonObject handleDecompile(JsonObject args) {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        String addrStr = getArgString(args, "address");
        if (addrStr == null || addrStr.isEmpty()) {
            return errorResult("No address provided");
        }

        Address addr = resolveAddress(addrStr);
        if (addr == null) {
            return errorResult(buildFunctionTargetHint(addrStr));
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        Function func = fm.getFunctionContaining(addr);
        if (func == null) {
            return errorResult("No function at address " + addrStr);
        }

        DecompInterface decompiler = new DecompInterface();
        try {
            // bail out early if the decompiler cannot open the program
            if (!decompiler.openProgram(currentProgram)) {
                return errorResult("Could not open program in decompiler for " + func.getName());
            }

            TaskMonitor mon = new ConsoleTaskMonitor();
            DecompileResults results = decompiler.decompileFunction(func, decompileTimeoutSecs(), mon);

            if (results.decompileCompleted()) {
                String code = results.getDecompiledFunction().getC();
                JsonObject result = new JsonObject();
                result.addProperty("name", func.getName());
                result.addProperty("address", func.getEntryPoint().toString());
                String sig = null;
                try {
                    sig = func.getPrototypeString(false, false);
                } catch (Exception e) {
                    // ignore
                }
                if (sig != null) {
                    result.addProperty("signature", sig);
                } else {
                    result.add("signature", JsonNull.INSTANCE);
                }
                result.addProperty("code", code);

                boolean withVars = getArgBool(args, "with_vars", false);
                boolean withParams = getArgBool(args, "with_params", false);

                if (withVars || withParams) {
                    ghidra.program.model.pcode.HighFunction highFunc = results.getHighFunction();
                    if (highFunc != null) {
                        ghidra.program.model.pcode.LocalSymbolMap lsm = highFunc.getLocalSymbolMap();

                        if (withParams) {
                            JsonArray params = new JsonArray();
                            Iterator<ghidra.program.model.pcode.HighSymbol> symIter = lsm.getSymbols();
                            while (symIter.hasNext()) {
                                ghidra.program.model.pcode.HighSymbol sym = symIter.next();
                                if (sym.isParameter()) {
                                    JsonObject paramObj = new JsonObject();
                                    paramObj.addProperty("name", sym.getName());
                                    paramObj.addProperty("type", sym.getDataType().getName());
                                    paramObj.addProperty("size", sym.getSize());
                                    paramObj.addProperty("storage", sym.getStorage().toString());
                                    params.add(paramObj);
                                }
                            }
                            result.add("params", params);
                        }

                        if (withVars) {
                            JsonArray vars = new JsonArray();
                            Iterator<ghidra.program.model.pcode.HighSymbol> symIter2 = lsm.getSymbols();
                            while (symIter2.hasNext()) {
                                ghidra.program.model.pcode.HighSymbol sym = symIter2.next();
                                if (!sym.isParameter()) {
                                    JsonObject varObj = new JsonObject();
                                    varObj.addProperty("name", sym.getName());
                                    varObj.addProperty("type", sym.getDataType().getName());
                                    varObj.addProperty("size", sym.getSize());
                                    varObj.addProperty("storage", sym.getStorage().toString());
                                    vars.add(varObj);
                                }
                            }
                            result.add("vars", vars);
                        }
                    }
                }

                return result;
            } else {
                return errorResult(decompileFailureMessage(func, results));
            }
        } finally {
            decompiler.dispose();
        }
    }

    private JsonObject handleListStrings(JsonObject args) {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        int limit = getArgInt(args, "limit", 0);
        String nameFilter = getArgString(args, "filter");

        JsonArray strings = new JsonArray();
        Listing listing = currentProgram.getListing();
        DataIterator dataIter = listing.getDefinedData(true);
        int count = 0;

        while (dataIter.hasNext()) {
            if (limit > 0 && count >= limit) break;

            Data data = dataIter.next();
            if (data.hasStringValue()) {
                try {
                    String val = data.getValue().toString();

                    if (nameFilter != null && !val.toLowerCase().contains(nameFilter.toLowerCase())) {
                        continue;
                    }

                    JsonObject strData = new JsonObject();
                    strData.addProperty("address", data.getAddress().toString());
                    strData.addProperty("value", val);
                    strData.addProperty("length", val.length());
                    strings.add(strData);
                    count++;
                } catch (Exception e) {
                    // skip
                }
            }
        }

        JsonObject result = new JsonObject();
        result.add("strings", strings);
        result.addProperty("count", strings.size());
        return result;
    }

    private JsonObject handleListImports() {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        JsonArray imports = new JsonArray();
        SymbolTable symbolTable = currentProgram.getSymbolTable();
        ExternalManager extMgr = currentProgram.getExternalManager();

        SymbolIterator extSymbols = symbolTable.getExternalSymbols();
        while (extSymbols.hasNext()) {
            Symbol symbol = extSymbols.next();
            ExternalLocation extLoc = extMgr.getExternalLocation(symbol);
            if (extLoc != null) {
                JsonObject importData = new JsonObject();
                importData.addProperty("name", symbol.getName());
                importData.addProperty("address", symbol.getAddress().toString());
                importData.addProperty("library", extLoc.getLibraryName());
                imports.add(importData);
            }
        }

        JsonObject result = new JsonObject();
        result.add("imports", imports);
        result.addProperty("count", imports.size());
        return result;
    }

    private JsonObject handleListExports() {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        JsonArray exports = new JsonArray();
        SymbolTable symbolTable = currentProgram.getSymbolTable();

        SymbolIterator symIter = symbolTable.getSymbolIterator();
        while (symIter.hasNext()) {
            Symbol symbol = symIter.next();
            if (symbol.isExternalEntryPoint()) {
                JsonObject exportData = new JsonObject();
                exportData.addProperty("name", symbol.getName());
                exportData.addProperty("address", symbol.getAddress().toString());
                exports.add(exportData);
            }
        }

        JsonObject result = new JsonObject();
        result.add("exports", exports);
        result.addProperty("count", exports.size());
        return result;
    }

    private JsonObject handleMemoryMap() {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        JsonArray blocks = new JsonArray();
        Memory memory = currentProgram.getMemory();

        for (MemoryBlock block : memory.getBlocks()) {
            StringBuilder perms = new StringBuilder();
            if (block.isRead()) perms.append("r");
            if (block.isWrite()) perms.append("w");
            if (block.isExecute()) perms.append("x");

            JsonObject blockData = new JsonObject();
            blockData.addProperty("name", block.getName());
            blockData.addProperty("start", block.getStart().toString());
            blockData.addProperty("end", block.getEnd().toString());
            blockData.addProperty("size", block.getSize());
            blockData.addProperty("permissions", perms.toString());
            blockData.addProperty("is_initialized", block.isInitialized());
            blockData.addProperty("is_loaded", block.isLoaded());
            blocks.add(blockData);
        }

        JsonObject result = new JsonObject();
        result.add("blocks", blocks);
        result.addProperty("count", blocks.size());
        return result;
    }

    private JsonObject handleXrefsTo(JsonObject args) {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        String addrStr = getArgString(args, "address");
        if (addrStr == null || addrStr.isEmpty()) {
            return errorResult("No address provided");
        }

        // Resolve the plain target first (hex address, defined symbol, function)
        Address addr = resolveAddress(addrStr);

        // Aggregate the full target surface: the resolved address plus, when the
        // name matches an import, its external linkage surface (external location,
        // thunk entries, IAT pointer slots). A thunk hit still gains the IAT and
        // external rows this way, and an IAT-only import resolves at all.
        LinkedHashSet<Address> targets = new LinkedHashSet<>();
        if (addr != null) {
            targets.add(addr);
        }
        List<Address> linkage = collectImportLinkageTargets(addrStr.trim());
        targets.addAll(linkage);

        if (targets.isEmpty()) {
            return errorResult(buildFunctionTargetHint(addrStr)
                    + ". If this is an import, the name must match the external"
                    + " symbol exactly (see the imports list)");
        }

        JsonArray xrefs = new JsonArray();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();
        // dedupe rows across targets: the same reference row can be reached
        // through more than one surface when thunk and slot addresses coincide
        HashSet<String> seen = new HashSet<>();

        for (Address target : targets) {
            Function toFunc = fm.getFunctionContaining(target);
            for (Reference ref : refMgr.getReferencesTo(target)) {
                Address fromAddr = ref.getFromAddress();
                String key = fromAddr + "|" + target + "|" + ref.getReferenceType();
                if (!seen.add(key)) {
                    continue;
                }
                Function fromFunc = fm.getFunctionContaining(fromAddr);

                JsonObject xrefData = new JsonObject();
                xrefData.addProperty("from", fromAddr.toString());
                xrefData.addProperty("to", target.toString());
                xrefData.addProperty("ref_type", ref.getReferenceType().toString());
                if (fromFunc != null) {
                    xrefData.addProperty("from_function", fromFunc.getName());
                } else {
                    xrefData.add("from_function", JsonNull.INSTANCE);
                }
                if (toFunc != null) {
                    xrefData.addProperty("to_function", toFunc.getName());
                } else if (linkage.contains(target)) {
                    // external locations and IAT slots have no containing
                    // function; name the queried import so rows self-describe
                    xrefData.addProperty("to_function", addrStr.trim());
                } else {
                    xrefData.add("to_function", JsonNull.INSTANCE);
                }
                xrefs.add(xrefData);
            }
        }

        JsonObject result = new JsonObject();
        result.add("xrefs", xrefs);
        result.addProperty("count", xrefs.size());
        return result;
    }

    // Collect an import name's full linkage surface: the external location
    // addresses matching the name, every thunk function that forwards to it,
    // and the IAT pointer slots holding it. resolveAddress deliberately skips
    // external addresses for every other command; xrefs semantics are the one
    // place the linkage surface IS the answer, so the lookup lives here.
    private List<Address> collectImportLinkageTargets(String name) {
        List<Address> targets = new ArrayList<>();
        if (currentProgram == null || name == null || name.isEmpty()) {
            return targets;
        }

        SymbolTable symbolTable = currentProgram.getSymbolTable();
        ExternalManager extMgr = currentProgram.getExternalManager();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        Listing listing = currentProgram.getListing();

        // accept the qualified library::name form the imports list renders
        String bareName = name;
        String libFilter = null;
        int sep = name.lastIndexOf("::");
        if (sep > 0) {
            libFilter = name.substring(0, sep);
            bareName = name.substring(sep + 2);
        }

        SymbolIterator extSymbols = symbolTable.getExternalSymbols();
        while (extSymbols.hasNext()) {
            Symbol symbol = extSymbols.next();
            if (!symbol.getName().equals(bareName)) {
                continue;
            }
            ExternalLocation extLoc = extMgr.getExternalLocation(symbol);
            if (extLoc == null) {
                continue;
            }
            if (libFilter != null && !libFilter.equalsIgnoreCase(extLoc.getLibraryName())) {
                continue;
            }

            // the external location itself: direct external references land here
            Address extAddr = symbol.getAddress();
            if (extAddr != null) {
                targets.add(extAddr);

                // IAT/GOT pointer slots: data locations referencing the external
                for (Reference ref : refMgr.getReferencesTo(extAddr)) {
                    Address from = ref.getFromAddress();
                    // a pointer slot is data, not code — instructions are call sites
                    if (from != null && from.isMemoryAddress()
                            && listing.getInstructionAt(from) == null) {
                        targets.add(from);
                    }
                }
            }

            // thunk functions: call sites usually reference the thunk entry
            Function extFunc = extLoc.getFunction();
            if (extFunc != null) {
                Address[] thunks = extFunc.getFunctionThunkAddresses(true);
                if (thunks != null) {
                    for (Address thunk : thunks) {
                        targets.add(thunk);
                    }
                }
            }
        }
        return targets;
    }

    private JsonObject handleXrefsFrom(JsonObject args) {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        String addrStr = getArgString(args, "address");
        if (addrStr == null || addrStr.isEmpty()) {
            return errorResult("No address provided");
        }

        Address addr = resolveAddress(addrStr);
        if (addr == null) {
            return errorResult(buildFunctionTargetHint(addrStr));
        }

        JsonArray xrefs = new JsonArray();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();

        // If address is a function entry point, scan the entire function body
        Function func = fm.getFunctionAt(addr);
        if (func != null) {
            // Visit only addresses that actually have outgoing references.
            ghidra.program.model.address.AddressIterator addrIter =
                refMgr.getReferenceSourceIterator(func.getBody(), true);
            while (addrIter.hasNext()) {
                Address instrAddr = addrIter.next();
                Reference[] refs = refMgr.getReferencesFrom(instrAddr);
                for (Reference ref : refs) {
                    Address toAddr = ref.getToAddress();
                    Function toFunc = fm.getFunctionContaining(toAddr);

                    JsonObject xrefData = new JsonObject();
                    xrefData.addProperty("from", instrAddr.toString());
                    xrefData.addProperty("to", toAddr.toString());
                    xrefData.addProperty("ref_type", ref.getReferenceType().toString());
                    xrefData.addProperty("from_function", func.getName());
                    if (toFunc != null) {
                        xrefData.addProperty("to_function", toFunc.getName());
                    } else {
                        xrefData.add("to_function", JsonNull.INSTANCE);
                    }
                    xrefs.add(xrefData);
                }
            }
        } else {
            // Not a function entry point — just get refs from this single address
            Reference[] refs = refMgr.getReferencesFrom(addr);
            for (Reference ref : refs) {
                Address toAddr = ref.getToAddress();
                Function fromFunc = fm.getFunctionContaining(addr);
                Function toFunc = fm.getFunctionContaining(toAddr);

                JsonObject xrefData = new JsonObject();
                xrefData.addProperty("from", addr.toString());
                xrefData.addProperty("to", toAddr.toString());
                xrefData.addProperty("ref_type", ref.getReferenceType().toString());
                if (fromFunc != null) {
                    xrefData.addProperty("from_function", fromFunc.getName());
                } else {
                    xrefData.add("from_function", JsonNull.INSTANCE);
                }
                if (toFunc != null) {
                    xrefData.addProperty("to_function", toFunc.getName());
                } else {
                    xrefData.add("to_function", JsonNull.INSTANCE);
                }
                xrefs.add(xrefData);
            }
        }

        JsonObject result = new JsonObject();
        result.add("xrefs", xrefs);
        result.addProperty("count", xrefs.size());
        return result;
    }

    // Match a string value against the program's defined strings and return the
    // xrefs to each match in one call. This is the value-based lookup xrefs_to
    // cannot do (resolveAddress only understands addresses and symbol names).
    // Each xref row matches handleXrefsTo's shape exactly, and the envelope
    // reports the full match "total" alongside the capped "matches" list like
    // handleSearchMemory. Read-only: intentionally NOT in MUTATING_COMMANDS.
    private JsonObject handleStringRefs(JsonObject args) {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        String value = getArgString(args, "value");
        if (value == null || value.isEmpty()) {
            return errorResult("No value provided");
        }
        boolean exact = getArgBool(args, "exact", false);
        int limit = getArgInt(args, "limit", 20);

        JsonArray matches = new JsonArray();
        int total = 0;
        Listing listing = currentProgram.getListing();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();

        DataIterator dataIter = listing.getDefinedData(true);
        while (dataIter.hasNext()) {
            Data data = dataIter.next();
            if (!data.hasStringValue()) continue;

            String val;
            try {
                val = data.getValue().toString();
            } catch (Exception e) {
                continue;
            }

            boolean matched = exact
                ? val.equals(value)
                : val.toLowerCase().contains(value.toLowerCase());
            if (!matched) continue;

            // count every match but only emit rows up to the limit so the
            // caller can tell a truncated result from a complete one
            total++;
            if (limit > 0 && matches.size() >= limit) continue;

            Address strAddr = data.getAddress();
            Function toFunc = fm.getFunctionContaining(strAddr);

            JsonObject match = new JsonObject();
            match.addProperty("address", strAddr.toString());
            match.addProperty("value", val);

            JsonArray xrefs = new JsonArray();
            for (Reference ref : refMgr.getReferencesTo(strAddr)) {
                Address fromAddr = ref.getFromAddress();
                Function fromFunc = fm.getFunctionContaining(fromAddr);

                JsonObject xrefData = new JsonObject();
                xrefData.addProperty("from", fromAddr.toString());
                xrefData.addProperty("to", strAddr.toString());
                xrefData.addProperty("ref_type", ref.getReferenceType().toString());
                if (fromFunc != null) {
                    xrefData.addProperty("from_function", fromFunc.getName());
                } else {
                    xrefData.add("from_function", JsonNull.INSTANCE);
                }
                if (toFunc != null) {
                    xrefData.addProperty("to_function", toFunc.getName());
                } else {
                    xrefData.add("to_function", JsonNull.INSTANCE);
                }
                xrefs.add(xrefData);
            }
            match.add("xrefs", xrefs);
            match.addProperty("xref_count", xrefs.size());
            matches.add(match);
        }

        JsonObject result = new JsonObject();
        result.add("matches", matches);
        result.addProperty("count", matches.size());
        result.addProperty("total", total);
        if (total > matches.size()) result.addProperty("truncated", true);
        return result;
    }

    private JsonObject handleXrefsList(JsonObject args) {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        String addrStr = getArgString(args, "address");
        if (addrStr == null || addrStr.isEmpty()) {
            return errorResult("No address provided");
        }

        Address addr = resolveAddress(addrStr);
        if (addr == null) {
            return errorResult(buildFunctionTargetHint(addrStr));
        }

        JsonArray xrefs = new JsonArray();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();

        // References TO the target address
        for (Reference ref : refMgr.getReferencesTo(addr)) {
            Address fromAddr = ref.getFromAddress();
            Function fromFunc = fm.getFunctionContaining(fromAddr);
            Function toFunc = fm.getFunctionContaining(addr);

            JsonObject xrefData = new JsonObject();
            xrefData.addProperty("from", fromAddr.toString());
            xrefData.addProperty("to", addr.toString());
            xrefData.addProperty("ref_type", ref.getReferenceType().toString());
            xrefData.addProperty("direction", "to");
            if (fromFunc != null) {
                xrefData.addProperty("from_function", fromFunc.getName());
            } else {
                xrefData.add("from_function", JsonNull.INSTANCE);
            }
            if (toFunc != null) {
                xrefData.addProperty("to_function", toFunc.getName());
            } else {
                xrefData.add("to_function", JsonNull.INSTANCE);
            }
            xrefs.add(xrefData);
        }

        // References FROM the target — if it's a function, scan the entire body
        Function func = fm.getFunctionAt(addr);
        if (func != null) {
            // Visit only addresses that actually have outgoing references.
            ghidra.program.model.address.AddressIterator addrIter =
                refMgr.getReferenceSourceIterator(func.getBody(), true);
            while (addrIter.hasNext()) {
                Address instrAddr = addrIter.next();
                Reference[] refs = refMgr.getReferencesFrom(instrAddr);
                for (Reference ref : refs) {
                    Address toAddr = ref.getToAddress();
                    Function toFunc = fm.getFunctionContaining(toAddr);

                    JsonObject xrefData = new JsonObject();
                    xrefData.addProperty("from", instrAddr.toString());
                    xrefData.addProperty("to", toAddr.toString());
                    xrefData.addProperty("ref_type", ref.getReferenceType().toString());
                    xrefData.addProperty("direction", "from");
                    xrefData.addProperty("from_function", func.getName());
                    if (toFunc != null) {
                        xrefData.addProperty("to_function", toFunc.getName());
                    } else {
                        xrefData.add("to_function", JsonNull.INSTANCE);
                    }
                    xrefs.add(xrefData);
                }
            }
        } else {
            // Not a function entry — just get refs from this single address
            Reference[] refs = refMgr.getReferencesFrom(addr);
            for (Reference ref : refs) {
                Address toAddr = ref.getToAddress();
                Function fromFunc = fm.getFunctionContaining(addr);
                Function toFunc = fm.getFunctionContaining(toAddr);

                JsonObject xrefData = new JsonObject();
                xrefData.addProperty("from", addr.toString());
                xrefData.addProperty("to", toAddr.toString());
                xrefData.addProperty("ref_type", ref.getReferenceType().toString());
                xrefData.addProperty("direction", "from");
                if (fromFunc != null) {
                    xrefData.addProperty("from_function", fromFunc.getName());
                } else {
                    xrefData.add("from_function", JsonNull.INSTANCE);
                }
                if (toFunc != null) {
                    xrefData.addProperty("to_function", toFunc.getName());
                } else {
                    xrefData.add("to_function", JsonNull.INSTANCE);
                }
                xrefs.add(xrefData);
            }
        }

        JsonObject result = new JsonObject();
        result.add("xrefs", xrefs);
        result.addProperty("count", xrefs.size());
        return result;
    }

    private JsonObject handleImport(JsonObject args) {
        String binaryPath = getArgString(args, "binary_path");
        if (binaryPath == null || binaryPath.isEmpty()) {
            return errorResult("No binary_path provided");
        }

        // A caller may request an explicit program name via `program`. Ghidra's
        // AutoImporter names the DomainFile after the source file, so when an
        // explicit name is given we rename the imported file to match (below);
        // otherwise the program is named from the binary's basename.
        String requestedName = getArgString(args, "program");
        File binaryFile = new File(binaryPath);
        String programName = (requestedName == null || requestedName.isEmpty())
            ? binaryFile.getName()
            : requestedName;

        Project project = state.getProject();
        if (project == null) {
            return errorResult("No project open");
        }

        if (!binaryFile.exists()) {
            return errorResult("Binary file not found: " + binaryPath);
        }

        try {
            TaskMonitor mon = new ConsoleTaskMonitor();
            MessageLog log = new MessageLog();
            Object consumer = project;

            // An explicit loader, language, compiler spec or base address
            // replaces the best guess. Headerless code (shellcode, memory
            // dumps) has no header for the best guess to read, so callers
            // import it with BinaryLoader at a chosen language and base.
            String loaderName = getArgString(args, "loader");
            String languageId = getArgString(args, "language");
            String compilerId = getArgString(args, "compiler");
            String baseAddr = getArgString(args, "base");
            boolean explicitLoad = notEmpty(loaderName) || notEmpty(languageId)
                || notEmpty(compilerId) || notEmpty(baseAddr);

            Object loadResults;
            if (explicitLoad) {
                // Ghidra 12.x ProgramLoader builder: the loader by class name,
                // the language/compiler-spec pair, and the base address as the
                // loader's -loader-baseAddr option. load() releases through
                // close(), so the results are closed below rather than released.
                ProgramLoader.Builder builder = ProgramLoader.builder()
                    .source(binaryFile)
                    .project(project)
                    .projectFolderPath("/")
                    .log(log)
                    .monitor(mon);
                if (notEmpty(loaderName)) builder.loaders(loaderName);
                if (notEmpty(languageId)) builder.language(languageId);
                if (notEmpty(compilerId)) builder.compiler(compilerId);
                if (notEmpty(baseAddr)) builder.addLoaderArg("-loader-baseAddr", baseAddr);
                loadResults = builder.load();
            } else {
                // Ghidra 12+ API: importByUsingBestGuess(File, Project, String, Object, MessageLog, TaskMonitor)
                loadResults = AutoImporter.importByUsingBestGuess(
                    binaryFile, project, "/", consumer, log, mon
                );
            }

            if (loadResults == null) {
                return errorResult("Failed to import binary");
            }

            // Save and release - loadResults is a LoadResults<Program>
            // Use reflection to handle API differences across Ghidra versions.
            //
            // AutoImporter names the DomainFile after the binary. When an
            // explicit name was requested, rename the SAVED DomainFile to it so a
            // later open_program(name) finds it. The rename must happen AFTER
            // save() — Loaded.save() creates the DomainFile from its own internal
            // name (there is no pre-save name setter), so we rename the file it
            // returns via getSavedDomainFile().setName(...).
            boolean explicitName = requestedName != null && !requestedName.isEmpty();
            String savedPathname = null; // pathname of the primary saved DomainFile
            String savedName = null;     // its file-derived name (rename source)
            try {
                // LoadResults implements Iterable<Loaded<DomainObject>>
                if (loadResults instanceof Iterable) {
                    for (Object loaded : (Iterable<?>) loadResults) {
                        java.lang.reflect.Method saveMeth = loaded.getClass().getMethod("save", TaskMonitor.class);
                        Object savedFileObj = saveMeth.invoke(loaded, mon);
                        if (savedPathname == null && savedFileObj instanceof ghidra.framework.model.DomainFile) {
                            ghidra.framework.model.DomainFile df =
                                (ghidra.framework.model.DomainFile) savedFileObj;
                            savedPathname = df.getPathname();
                            savedName = df.getName();
                        }
                    }
                }
                if (explicitLoad && loadResults instanceof AutoCloseable) {
                    // the builder's results are released by closing them
                    ((AutoCloseable) loadResults).close();
                } else {
                    java.lang.reflect.Method releaseMethod = loadResults.getClass().getMethod("release", Object.class);
                    releaseMethod.invoke(loadResults, consumer);
                }
            } catch (Exception reflectEx) {
                // Fallback: try direct cast for older APIs
                printerr("Import save warning: " + reflectEx.getMessage());
            }

            // Rename AFTER release so the DomainFile isn't held open (setName on
            // an in-use file fails). Look the freshly-saved file up by pathname
            // and rename it to the requested program name. On any failure (name
            // clash, invalid name) keep the imported file-derived name and report
            // it back so open_program(programName) below still matches.
            if (explicitName && savedPathname != null
                    && !programName.equals(savedName)) {
                try {
                    ghidra.framework.model.DomainFile df =
                        project.getProjectData().getFile(savedPathname);
                    if (df != null) {
                        df.setName(programName);
                    } else {
                        programName = savedName;
                    }
                } catch (Exception renameEx) {
                    printerr("Import rename warning: " + renameEx.getMessage());
                    programName = savedName;
                }
            } else if (savedName != null) {
                // No explicit name (or already matches): report the actual name.
                programName = savedName;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "success");
            result.addProperty("program", programName);
            if (notEmpty(loaderName)) result.addProperty("loader", loaderName);
            if (notEmpty(languageId)) result.addProperty("language", languageId);
            if (notEmpty(baseAddr)) result.addProperty("base", baseAddr);
            return result;

        } catch (Exception e) {
            return errorResult("Import failed: " + e.getMessage());
        }
    }

    // Whether an optional string argument was given.
    private static boolean notEmpty(String value) {
        return value != null && !value.isEmpty();
    }

    private JsonObject handleAnalyze(JsonObject args) {
        String programName = getArgString(args, "program");
        if (programName == null || programName.isEmpty()) {
            if (currentProgram == null) {
                return errorResult("No program loaded. Use 'open_program' or 'import' first.");
            }
            programName = currentProgram.getName();
        }

        if (currentProgram == null) {
            return errorResult("No program currently loaded");
        }

        // If requested program differs from current, switch to it
        if (!currentProgram.getName().equals(programName)) {
            JsonObject switchArgs = new JsonObject();
            switchArgs.addProperty("program", programName);
            JsonObject switchResult = handleOpenProgram(switchArgs);
            if (switchResult.has("error")) {
                return switchResult;
            }
        }

        try {
            TaskMonitor mon = new ConsoleTaskMonitor();

            // Use GhidraScript's built-in analyzeAll which works across Ghidra versions
            analyzeAll(currentProgram);

            // Save the analyzed program durably (committing the script's outer
            // transaction first -- see saveProgramDurably) so a killed bridge
            // never loses the analysis.
            try {
                saveProgramDurably("Analysis complete");
            } catch (Exception saveErr) {
                // Best effort - durable persistence also happens on clean
                // shutdown; log so a failing save is no longer invisible.
                println("Post-analysis save failed: " + saveErr.getMessage());
            }

            FunctionManager fm = currentProgram.getFunctionManager();
            JsonObject result = new JsonObject();
            result.addProperty("status", "success");
            result.addProperty("program", programName);
            result.addProperty("function_count", fm.getFunctionCount());
            return result;

        } catch (Exception e) {
            return errorResult("Analysis failed: " + e.getMessage());
        }
    }

    private JsonObject handleListPrograms() {
        Project project = state.getProject();
        if (project == null) {
            return errorResult("No project open");
        }

        try {
            ProjectData projectData = project.getProjectData();
            DomainFolder rootFolder = projectData.getRootFolder();
            JsonArray programs = new JsonArray();

            for (DomainFile domainFile : rootFolder.getFiles()) {
                boolean isCurrent = (currentProgram != null &&
                    domainFile.getName().equals(currentProgram.getName()));

                JsonObject prog = new JsonObject();
                prog.addProperty("name", domainFile.getName());
                prog.addProperty("path", domainFile.getPathname());
                prog.addProperty("type", domainFile.getContentType());
                prog.addProperty("version", domainFile.getVersion());
                prog.addProperty("current", isCurrent);

                // Add analysis metadata
                if (isCurrent && currentProgram != null) {
                    // For current program, use live data
                    FunctionManager fm = currentProgram.getFunctionManager();
                    int funcCount = fm.getFunctionCount();
                    prog.addProperty("function_count", funcCount);
                    prog.addProperty("analyzed", funcCount > 1);
                    prog.addProperty("executable_format", currentProgram.getExecutableFormat());
                } else {
                    // For other programs, use DomainFile metadata
                    try {
                        java.util.Map<String, String> metadata = domainFile.getMetadata();
                        if (metadata != null) {
                            String funcCountStr = metadata.get("# of Functions");
                            int funcCount = 0;
                            if (funcCountStr != null) {
                                try { funcCount = Integer.parseInt(funcCountStr.trim()); }
                                catch (NumberFormatException ignored) {}
                            }
                            prog.addProperty("function_count", funcCount);
                            prog.addProperty("analyzed", funcCount > 1);
                            String exeFmt = metadata.get("Executable Format");
                            if (exeFmt != null) {
                                prog.addProperty("executable_format", exeFmt);
                            }
                        }
                    } catch (Exception ignored) {
                        // metadata not available for this file
                    }
                }

                programs.add(prog);
            }

            JsonObject result = new JsonObject();
            result.add("programs", programs);
            result.addProperty("count", programs.size());
            result.addProperty("has_current_program", currentProgram != null);
            if (currentProgram != null) {
                result.addProperty("current_program_name", currentProgram.getName());
            }
            return result;

        } catch (Exception e) {
            return errorResult("Failed to list programs: " + e.getMessage());
        }
    }

    private JsonObject handleOpenProgram(JsonObject args) {
        String programName = getArgString(args, "program");
        if (programName == null || programName.isEmpty()) {
            return errorResult("Program name required");
        }

        // Already the current program? No-op.
        if (currentProgram != null && currentProgram.getName().equals(programName)) {
            JsonObject result = new JsonObject();
            result.addProperty("status", "success");
            result.addProperty("program", programName);
            return result;
        }

        Project project = state.getProject();
        if (project == null) {
            return errorResult("No project open");
        }

        try {
            ProjectData projectData = project.getProjectData();
            DomainFolder rootFolder = projectData.getRootFolder();

            // Find the domain file by name
            DomainFile domainFile = null;
            for (DomainFile f : rootFolder.getFiles()) {
                if (f.getName().equals(programName)) {
                    domainFile = f;
                    break;
                }
            }

            if (domainFile == null) {
                // Try as a path
                String path = programName.startsWith("/") ? programName : "/" + programName;
                domainFile = projectData.getFile(path);
            }

            if (domainFile == null) {
                // Build list of available programs for error message
                StringBuilder available = new StringBuilder();
                for (DomainFile f : rootFolder.getFiles()) {
                    if (available.length() > 0) available.append(", ");
                    available.append(f.getName());
                }
                return errorResult("Program not found: " + programName +
                    ". Available: " + available.toString());
            }

            Object consumer = project;
            TaskMonitor mon = new ConsoleTaskMonitor();

            // Release current program if one is open
            if (currentProgram != null) {
                try {
                    // commit the script's outer transaction so the old program's
                    // changes reach the database, then save them durably (a plain
                    // save during the open transaction would persist nothing)
                    end(true);
                    if (currentProgram.isChanged()) {
                        currentProgram.save("Auto-save before switch", mon);
                    }
                } catch (Exception e) {
                    // Best effort save
                    println("Auto-save before switch failed: " + e.getMessage());
                }
                try {
                    currentProgram.release(consumer);
                } catch (Exception e) {
                    // Best effort release
                }
            }

            // Open the requested program
            DomainObject domObj = domainFile.getDomainObject(consumer, true, false, mon);
            if (domObj instanceof ghidra.program.model.listing.Program) {
                currentProgram = (ghidra.program.model.listing.Program) domObj;
            }
            // reopen the script's outer transaction on the newly current program
            // (the same end/start dance GhidraScript.openProgram performs)
            start();

            JsonObject result = new JsonObject();
            result.addProperty("status", "success");
            result.addProperty("program", currentProgram.getName());
            return result;

        } catch (Exception e) {
            return errorResult("Failed to open program: " + e.getMessage());
        }
    }

    /**
     * Explicitly save the current program to the project database.
     *
     * Reports whether a save actually happened: an unchanged program is left
     * untouched (and reported as {@code saved: false}) so callers can save
     * defensively without paying for redundant writes.
     */
    private JsonObject handleProgramSave() {
        if (currentProgram == null) {
            return errorResult("No program currently loaded");
        }

        try {
            // only write when something actually changed since the last save
            boolean changed = currentProgram.isChanged();
            if (changed) {
                // durable save (commits the script's outer transaction first)
                saveProgramDurably("ghidra-cli explicit save");
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "success");
            result.addProperty("program", currentProgram.getName());
            result.addProperty("saved", changed);
            return result;
        } catch (Exception e) {
            return errorResult("Save failed: " + e.getMessage());
        }
    }

    private JsonObject handleProgramClose() {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        String programName = currentProgram.getName();

        // In headless mode, we release the program
        try {
            Project project = state.getProject();
            if (project != null) {
                currentProgram.release(project);
            }
        } catch (Exception e) {
            // Best effort
        }

        currentProgram = null;

        JsonObject result = new JsonObject();
        result.addProperty("status", "closed");
        result.addProperty("program", programName);
        return result;
    }

    private JsonObject handleProgramDelete(JsonObject args) {
        String programName = getArgString(args, "program");
        if (programName == null || programName.isEmpty()) {
            return errorResult("Program name required");
        }

        Project project = state.getProject();
        if (project == null) {
            return errorResult("No project open");
        }

        try {
            ProjectData projectData = project.getProjectData();
            String path = programName.startsWith("/") ? programName : "/" + programName;
            DomainFile programFile = projectData.getFile(path);

            if (programFile == null) {
                return errorResult("Program not found: " + programName);
            }

            programFile.delete();

            JsonObject result = new JsonObject();
            result.addProperty("status", "deleted");
            result.addProperty("program", programName);
            return result;

        } catch (Exception e) {
            return errorResult("Failed to delete program: " + e.getMessage());
        }
    }

    private JsonObject handleProgramExport(JsonObject args) {
        if (currentProgram == null) {
            return errorResult("No program loaded");
        }

        String exportFormat = getArgString(args, "format");
        if (exportFormat == null) exportFormat = "json";
        String outputPath = getArgString(args, "output");

        if ("json".equals(exportFormat)) {
            // Get program info as base
            JsonObject data = handleProgramInfo();
            if (data.has("error")) {
                return data;
            }

            // Add function list
            FunctionManager fm = currentProgram.getFunctionManager();
            JsonArray functions = new JsonArray();
            FunctionIterator iter = fm.getFunctions(true);
            while (iter.hasNext()) {
                Function func = iter.next();
                JsonObject funcObj = new JsonObject();
                funcObj.addProperty("name", func.getName());
                funcObj.addProperty("address", func.getEntryPoint().toString());
                funcObj.addProperty("size", func.getBody().getNumAddresses());
                functions.add(funcObj);
            }
            data.add("functions", functions);

            if (outputPath != null && !outputPath.isEmpty()) {
                try (PrintWriter pw = new PrintWriter(new FileWriter(outputPath))) {
                    Gson prettyGson = new GsonBuilder().setPrettyPrinting().create();
                    pw.println(prettyGson.toJson(data));

                    JsonObject result = new JsonObject();
                    result.addProperty("status", "exported");
                    result.addProperty("format", "json");
                    result.addProperty("output", outputPath);
                    return result;
                } catch (IOException e) {
                    return errorResult("Failed to write file: " + e.getMessage());
                }
            } else {
                // No output path: return a consistent envelope carrying the
                // exported payload under `data`, so the typed library client can
                // decode an ExportResult while the CLI still renders the content.
                JsonObject result = new JsonObject();
                result.addProperty("status", "exported");
                result.addProperty("format", "json");
                result.add("data", data);
                return result;
            }
        } else if ("gzf".equals(exportFormat.toLowerCase())) {
            // GZF is a packed copy of the program's database. The bridge script
            // itself runs inside a long-lived headless transaction, so the
            // in-memory Exporter path (GzfExporter -> saveToPackedFile) cannot get
            // the exclusive DB lock ("Unable to lock due to active transaction").
            // Instead, flush changes with save() and pack the *saved* project
            // storage via DomainFile.packFile, which does not need that lock.
            if (outputPath == null || outputPath.isEmpty()) {
                return errorResult("Output path required for format: gzf");
            }
            try {
                TaskMonitor mon = new ConsoleTaskMonitor();
                // flush any unsaved changes (e.g. the comments we just added) so the
                // packed database reflects the current markup; the save must commit
                // the script's outer transaction first or it persists nothing
                if (currentProgram.isChanged()) {
                    saveProgramDurably("ghidra-cli export");
                }
                // pack the saved database into a portable .gzf file
                currentProgram.getDomainFile().packFile(new File(outputPath), mon);

                JsonObject result = new JsonObject();
                result.addProperty("status", "exported");
                result.addProperty("format", "gzf");
                result.addProperty("output", outputPath);
                return result;
            } catch (Exception e) {
                return errorResult("Failed to export (gzf): " + e.getMessage());
            }
        } else {
            // Generic path: dispatch to a built-in Ghidra Exporter resolved by name.
            // Resolving via the exporter registry (rather than a hardcoded class +
            // signature) keeps this working across Ghidra versions.
            if (outputPath == null || outputPath.isEmpty()) {
                return errorResult("Output path required for format: " + exportFormat);
            }
            try {
                // Map short format codes to the concrete Ghidra Exporter classes.
                // Instantiating the class directly avoids depending on a registry
                // lookup API whose name has changed across Ghidra versions.
                java.util.Map<String, String> classMap = new java.util.HashMap<>();
                classMap.put("xml", "ghidra.app.util.exporter.XmlExporter");
                classMap.put("c", "ghidra.app.util.exporter.CppExporter");
                classMap.put("cpp", "ghidra.app.util.exporter.CppExporter");
                classMap.put("binary", "ghidra.app.util.exporter.BinaryExporter");
                classMap.put("bin", "ghidra.app.util.exporter.BinaryExporter");
                classMap.put("asm", "ghidra.app.util.exporter.AsciiExporter");
                classMap.put("ascii", "ghidra.app.util.exporter.AsciiExporter");
                classMap.put("hex", "ghidra.app.util.exporter.IntelHexExporter");
                classMap.put("html", "ghidra.app.util.exporter.HtmlExporter");

                String className = classMap.get(exportFormat.toLowerCase());
                if (className == null) {
                    return errorResult("Unsupported export format: " + exportFormat
                        + " (supported: json, xml, c, binary, gzf, ascii/asm, hex, html)");
                }

                Class<?> exporterClass = Class.forName(className);
                Object exporter = exporterClass.getDeclaredConstructor().newInstance();

                // Resolve export(File, DomainObject, AddressSetView, TaskMonitor) by
                // name + arity to tolerate signature drift across Ghidra versions.
                java.lang.reflect.Method exportMethod = null;
                for (java.lang.reflect.Method m : exporterClass.getMethods()) {
                    if (m.getName().equals("export") && m.getParameterCount() == 4) {
                        exportMethod = m;
                        break;
                    }
                }
                if (exportMethod == null) {
                    return errorResult("Exporter has no 4-arg export method: " + exportFormat);
                }

                TaskMonitor mon = new ConsoleTaskMonitor();
                // These exporters (XML/C/binary/ascii/hex/html) serialize the live
                // in-memory program object passed to export(), so no save() is
                // needed. Calling save() here would fail anyway: the bridge runs
                // inside a long-lived headless transaction and cannot acquire the
                // exclusive DB lock ("Unable to lock due to active transaction"),
                // and a freshly analyzed program is always isChanged()==true.

                // Exporter.export returns a boolean success flag; capture it so a
                // failed export surfaces as an error instead of a silent "success"
                // with no file written.
                Object exportRet = exportMethod.invoke(exporter, new File(outputPath), currentProgram, null, mon);
                if (exportRet instanceof Boolean && !((Boolean) exportRet)) {
                    String detail = "";
                    try {
                        java.lang.reflect.Method logMethod = exporterClass.getMethod("getMessageLog");
                        Object log = logMethod.invoke(exporter);
                        if (log != null) detail = " (" + log.toString().trim() + ")";
                    } catch (Exception ignore) { /* diagnostics only */ }
                    return errorResult("Exporter reported failure for format " + exportFormat + detail);
                }

                JsonObject result = new JsonObject();
                result.addProperty("status", "exported");
                result.addProperty("format", exportFormat);
                result.addProperty("output", outputPath);
                return result;
            } catch (Exception e) {
                return errorResult("Failed to export (" + exportFormat + "): " + e.getMessage());
            }
        }
    }

    // ================================================================
    // M2: Extended Command Handlers
    // ================================================================

    // --- Find Handlers ---

    private JsonObject handleFindString(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String pattern = getArgString(args, "pattern");
        if (pattern == null) pattern = "";

        try {
            JsonArray results = new JsonArray();

            // Phase 1: Search pre-analyzed string data types from the listing.
            // This is fast and returns strings Ghidra's analyzer has already classified.
            Listing listing = currentProgram.getListing();
            DataIterator dataIter = listing.getDefinedData(true);

            while (dataIter.hasNext()) {
                Data data = dataIter.next();
                if (data.hasStringValue()) {
                    try {
                        String val = data.getValue().toString();
                        if (pattern.isEmpty() || val.toLowerCase().contains(pattern.toLowerCase())) {
                            JsonObject item = new JsonObject();
                            item.addProperty("address", data.getAddress().toString());
                            item.addProperty("value", val);
                            // Character count, matching list_strings and the
                            // documented meaning of the length field.
                            item.addProperty("length", val.length());
                            results.add(item);
                        }
                    } catch (Exception e) { /* skip */ }
                }
            }

            // Phase 2: If listing search found nothing and we have a pattern,
            // fall back to raw memory scanning. This catches strings that Ghidra's
            // analyzer didn't classify as string data types (common on PE binaries,
            // and on macOS arm64 Rust binaries where literals stay undefined).
            //
            // This is a heuristic: it walks back to the start of the surrounding
            // printable run and reads forward, capped at MEM_SCAN_MAX_LEN. Strings
            // without a NUL/non-printable separator (e.g. packed Rust &str literals)
            // can't have their exact boundaries recovered from raw bytes alone, so
            // these results are marked with "source":"memory-scan".
            boolean truncated = false;
            if (results.size() == 0 && !pattern.isEmpty()) {
                final int MEM_SCAN_MAX_LEN = 256;
                final int CAP = 100;
                Memory memory = currentProgram.getMemory();
                byte[] searchBytes = pattern.getBytes(java.nio.charset.StandardCharsets.UTF_8);

                Address addr = memory.getMinAddress();
                while (addr != null) {
                    Address found = memory.findBytes(addr, searchBytes, null, true, monitor);
                    if (found == null) break;

                    if (results.size() < CAP) {
                        // Walk back to the start of the printable run so the result
                        // isn't truncated to the match offset (e.g. losing "Hello, ").
                        Address start = backScanToStringStart(memory, found, MEM_SCAN_MAX_LEN);
                        String extracted = extractStringAt(memory, start, MEM_SCAN_MAX_LEN);
                        if (extracted != null && !extracted.isEmpty()) {
                            JsonObject item = new JsonObject();
                            item.addProperty("address", start.toString());
                            item.addProperty("value", extracted);
                            item.addProperty("length", extracted.length());
                            item.addProperty("source", "memory-scan");
                            results.add(item);
                        }
                    } else {
                        truncated = true;
                    }

                    // Advance past this match (use the matched pattern length so we
                    // don't loop forever if extraction came back empty).
                    addr = found.add(Math.max(1, searchBytes.length));
                }
            }

            JsonObject result = new JsonObject();
            result.add("results", results);
            result.addProperty("count", results.size());
            if (truncated) result.addProperty("truncated", true);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to find strings: " + e.getMessage());
        }
    }

    /**
     * Walk backward from a match address to the start of the surrounding
     * printable-ASCII run (stopping at a null/non-printable byte, the memory
     * block start, or after maxBack bytes). Returns the start address.
     *
     * For NUL-terminated strings this recovers the true start. For packed
     * non-terminated strings (Rust &str literals) there is no separator, so
     * the run may include preceding literals — bounded by maxBack.
     */
    private Address backScanToStringStart(Memory memory, Address matchAddr, int maxBack) {
        Address start = matchAddr;
        try {
            for (int i = 0; i < maxBack; i++) {
                Address prev = start.subtract(1);
                if (prev == null || !memory.contains(prev)) break;
                byte b = memory.getByte(prev);
                if (b == 0 || b < 0x20 || b > 0x7e) break;
                start = prev;
            }
        } catch (Exception e) {
            // Hit a block boundary or unreadable byte; current start is fine.
        }
        return start;
    }

    /**
     * Extract a printable string starting at the given address.
     * Reads until a null byte, non-printable character, or maxLen is reached.
     */
    private String extractStringAt(Memory memory, Address addr, int maxLen) {
        try {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < maxLen; i++) {
                byte b = memory.getByte(addr.add(i));
                if (b == 0) break;
                if (b < 0x20 || b > 0x7e) break; // non-printable ASCII
                sb.append((char) b);
            }
            return sb.length() > 0 ? sb.toString() : null;
        } catch (Exception e) {
            return null;
        }
    }

    private JsonObject handleFindBytes(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String hexPattern = getArgString(args, "hex");
        if (hexPattern == null || hexPattern.isEmpty()) {
            return errorResult("No hex pattern provided");
        }

        try {
            String hexClean = hexPattern.replace("0x", "").replace(" ", "");
            if (hexClean.isEmpty() || hexClean.length() % 2 != 0) {
                return errorResult("Invalid hex pattern (need even-length hex): " + hexPattern);
            }
            byte[] searchBytes = new byte[hexClean.length() / 2];
            for (int i = 0; i < searchBytes.length; i++) {
                searchBytes[i] = (byte) Integer.parseInt(hexClean.substring(i * 2, i * 2 + 2), 16);
            }

            final int CAP = 100;
            Memory memory = currentProgram.getMemory();
            JsonArray results = new JsonArray();
            int total = 0;

            Address addr = memory.getMinAddress();
            while (addr != null) {
                Address found = memory.findBytes(addr, searchBytes, null, true, monitor);
                if (found == null) break;
                total++;
                if (results.size() < CAP) {
                    JsonObject item = new JsonObject();
                    item.addProperty("address", found.toString());
                    results.add(item);
                }
                addr = found.add(1);
            }

            JsonObject result = new JsonObject();
            result.add("results", results);
            result.addProperty("count", results.size());
            result.addProperty("total", total);
            if (total > results.size()) result.addProperty("truncated", true);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to find bytes: " + e.getMessage());
        }
    }

    private JsonObject handleFindFunction(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String pattern = getArgString(args, "pattern");
        if (pattern == null) pattern = "";

        try {
            FunctionManager fm = currentProgram.getFunctionManager();
            JsonArray results = new JsonArray();
            boolean isWildcard = pattern.contains("*");

            FunctionIterator iter = fm.getFunctions(true);
            while (iter.hasNext()) {
                Function func = iter.next();
                String name = func.getName();
                boolean matches;

                if (isWildcard) {
                    // Simple wildcard matching: convert * to regex .*
                    String regex = pattern.replace(".", "\\.").replace("*", ".*");
                    matches = name.matches(regex);
                } else {
                    matches = name.toLowerCase().contains(pattern.toLowerCase());
                }

                if (matches) {
                    JsonObject item = new JsonObject();
                    item.addProperty("name", name);
                    item.addProperty("address", func.getEntryPoint().toString());
                    item.addProperty("size", func.getBody().getNumAddresses());
                    results.add(item);
                }
            }

            JsonObject result = new JsonObject();
            result.add("results", results);
            result.addProperty("count", results.size());
            return result;
        } catch (Exception e) {
            return errorResult("Failed to find functions: " + e.getMessage());
        }
    }

    private JsonObject handleFindCalls(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String functionTarget = getArgString(args, "function");
        if (functionTarget == null || functionTarget.isEmpty()) {
            return errorResult("No function target provided");
        }

        try {
            FunctionManager fm = currentProgram.getFunctionManager();
            Function targetFunc = findFunctionByNameOrAddress(functionTarget);

            if (targetFunc == null) {
                return errorResult(buildFunctionTargetHint(functionTarget));
            }

            ReferenceManager refMgr = currentProgram.getReferenceManager();
            Address targetAddr = targetFunc.getEntryPoint();
            JsonArray results = new JsonArray();

            for (Reference ref : refMgr.getReferencesTo(targetAddr)) {
                if (ref.getReferenceType().isCall()) {
                    Address fromAddr = ref.getFromAddress();
                    Function callerFunc = fm.getFunctionContaining(fromAddr);
                    JsonObject item = new JsonObject();
                    item.addProperty("address", fromAddr.toString());
                    if (callerFunc != null) {
                        item.addProperty("caller", callerFunc.getName());
                    } else {
                        item.add("caller", JsonNull.INSTANCE);
                    }
                    item.addProperty("type", ref.getReferenceType().toString());
                    results.add(item);
                }
            }

            JsonObject result = new JsonObject();
            result.add("results", results);
            result.addProperty("count", results.size());
            result.addProperty("target", functionTarget);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to find calls: " + e.getMessage());
        }
    }

    // --- Symbol Handlers ---

    private JsonObject handleSymbolList(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        int limit = getArgInt(args, "limit", 0);
        String nameFilter = getArgString(args, "filter");

        SymbolTable symbolTable = currentProgram.getSymbolTable();
        JsonArray symbols = new JsonArray();
        int count = 0;

        SymbolIterator symIter = symbolTable.getAllSymbols(true);
        while (symIter.hasNext()) {
            if (limit > 0 && count >= limit) break;

            Symbol symbol = symIter.next();
            String name = symbol.getName();

            if (nameFilter != null && !name.toLowerCase().contains(nameFilter.toLowerCase())) {
                continue;
            }

            JsonObject symData = new JsonObject();
            symData.addProperty("name", name);
            symData.addProperty("address", symbol.getAddress().toString());
            symData.addProperty("type", symbol.getSymbolType().toString());
            symData.addProperty("source", symbol.getSource().toString());
            symData.addProperty("is_primary", symbol.isPrimary());
            symbols.add(symData);
            count++;
        }

        JsonObject result = new JsonObject();
        result.add("symbols", symbols);
        result.addProperty("count", symbols.size());
        return result;
    }

    private JsonObject handleSymbolGet(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String addressOrName = getArgString(args, "name");
        if (addressOrName == null || addressOrName.isEmpty()) {
            return errorResult("No symbol name or address provided");
        }

        SymbolTable symbolTable = currentProgram.getSymbolTable();

        // Try as address first
        boolean looksLikeAddress = addressOrName.startsWith("0x") ||
            addressOrName.chars().allMatch(c -> "0123456789abcdefABCDEF".indexOf(c) >= 0);

        if (looksLikeAddress) {
            try {
                Address addr = currentProgram.getAddressFactory().getAddress(addressOrName);
                if (addr != null) {
                    Symbol[] symbolsAtAddr = symbolTable.getSymbols(addr);
                    if (symbolsAtAddr.length == 0) {
                        return errorResult("No symbol at address: " + addressOrName);
                    }
                    JsonArray syms = new JsonArray();
                    for (Symbol s : symbolsAtAddr) {
                        JsonObject symData = new JsonObject();
                        symData.addProperty("name", s.getName());
                        symData.addProperty("address", s.getAddress().toString());
                        symData.addProperty("type", s.getSymbolType().toString());
                        symData.addProperty("source", s.getSource().toString());
                        syms.add(symData);
                    }
                    JsonObject result = new JsonObject();
                    result.add("symbols", syms);
                    return result;
                }
            } catch (Exception e) {
                // fall through to name lookup
            }
        }

        // Try as name
        SymbolIterator symsByName = symbolTable.getSymbols(addressOrName);
        JsonArray syms = new JsonArray();
        while (symsByName.hasNext()) {
            Symbol s = symsByName.next();
            JsonObject symData = new JsonObject();
            symData.addProperty("name", s.getName());
            symData.addProperty("address", s.getAddress().toString());
            symData.addProperty("type", s.getSymbolType().toString());
            symData.addProperty("source", s.getSource().toString());
            syms.add(symData);
        }

        if (syms.size() == 0) {
            return errorResult("Symbol not found: " + addressOrName);
        }

        JsonObject result = new JsonObject();
        result.add("symbols", syms);
        return result;
    }

    private JsonObject handleSymbolCreate(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String addressStr = getArgString(args, "address");
        String name = getArgString(args, "name");
        if (addressStr == null || name == null) {
            return errorResult("Address and name required");
        }

        try {
            Address addr = currentProgram.getAddressFactory().getAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);

            int txId = currentProgram.startTransaction("Create symbol");
            try {
                SymbolTable symbolTable = currentProgram.getSymbolTable();
                symbolTable.createLabel(addr, name, SourceType.USER_DEFINED);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "created");
            result.addProperty("address", addressStr);
            result.addProperty("name", name);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to create symbol: " + e.getMessage());
        }
    }

    private JsonObject handleSymbolDelete(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String name = getArgString(args, "name");
        if (name == null) return errorResult("Symbol name required");

        try {
            SymbolTable symbolTable = currentProgram.getSymbolTable();
            SymbolIterator syms = symbolTable.getSymbols(name);
            List<Symbol> toDelete = new ArrayList<>();
            while (syms.hasNext()) {
                toDelete.add(syms.next());
            }

            if (toDelete.isEmpty()) {
                return errorResult("Symbol not found: " + name);
            }

            int txId = currentProgram.startTransaction("Delete symbol");
            try {
                for (Symbol s : toDelete) {
                    s.delete();
                }
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "deleted");
            result.addProperty("name", name);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to delete symbol: " + e.getMessage());
        }
    }

    private JsonObject handleSymbolRename(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String oldName = getArgString(args, "old_name");
        String newName = getArgString(args, "new_name");
        if (oldName == null || newName == null) {
            return errorResult("old_name and new_name required");
        }

        try {
            SymbolTable symbolTable = currentProgram.getSymbolTable();
            SymbolIterator syms = symbolTable.getSymbols(oldName);
            List<Symbol> toRename = new ArrayList<>();
            while (syms.hasNext()) {
                toRename.add(syms.next());
            }

            if (toRename.isEmpty()) {
                return errorResult("Symbol not found: " + oldName);
            }

            int txId = currentProgram.startTransaction("Rename symbol");
            try {
                for (Symbol s : toRename) {
                    s.setName(newName, SourceType.USER_DEFINED);
                }
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "renamed");
            result.addProperty("old_name", oldName);
            result.addProperty("new_name", newName);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to rename symbol: " + e.getMessage());
        }
    }

    // --- Type Handlers ---

    private JsonObject handleTypeList(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        int limit = getArgInt(args, "limit", 0);
        String nameFilter = getArgString(args, "filter");
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        JsonArray types = new JsonArray();

        Iterator<DataType> dtIter = dtm.getAllDataTypes();
        int count = 0;
        while (dtIter.hasNext()) {
            DataType dt = dtIter.next();
            if (limit > 0 && count >= limit) break;

            if (nameFilter != null && !dt.getName().toLowerCase().contains(nameFilter.toLowerCase())) {
                continue;
            }

            JsonObject typeData = new JsonObject();
            typeData.addProperty("name", dt.getName());
            typeData.addProperty("path", dt.getPathName());
            typeData.addProperty("category", dt.getCategoryPath().toString());
            typeData.addProperty("size", dt.getLength());
            String kind;
            if (dt instanceof Structure) kind = "struct";
            else if (dt instanceof Union) kind = "union";
            else if (dt instanceof ghidra.program.model.data.Enum) kind = "enum";
            else if (dt instanceof TypeDef) kind = "typedef";
            else if (dt instanceof FunctionDefinition) kind = "functiondef";
            else if (dt instanceof Pointer) kind = "pointer";
            else if (dt instanceof Array) kind = "array";
            else kind = "other";
            typeData.addProperty("kind", kind);
            types.add(typeData);
            count++;
        }

        JsonObject result = new JsonObject();
        result.add("types", types);
        result.addProperty("count", types.size());
        return result;
    }

    private JsonObject handleTypeGet(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String typeName = getArgString(args, "name");
        if (typeName == null) return errorResult("Type name required");

        DataType dataType = resolveDataType(typeName);
        if (dataType == null) {
            return errorResult("Type not found: " + typeName);
        }

        JsonObject typeInfo = new JsonObject();
        typeInfo.addProperty("name", dataType.getName());
        typeInfo.addProperty("path", dataType.getPathName());
        typeInfo.addProperty("category", dataType.getCategoryPath().toString());
        typeInfo.addProperty("size", dataType.getLength());
        typeInfo.addProperty("description", dataType.getDescription());

        if (dataType instanceof Structure) {
            typeInfo.addProperty("kind", "struct");
            Structure struct = (Structure) dataType;
            JsonArray components = new JsonArray();
            for (DataTypeComponent comp : struct.getComponents()) {
                JsonObject compObj = new JsonObject();
                compObj.addProperty("name", comp.getFieldName());
                compObj.addProperty("type", comp.getDataType().getName());
                compObj.addProperty("offset", comp.getOffset());
                compObj.addProperty("size", comp.getLength());
                components.add(compObj);
            }
            typeInfo.add("components", components);
        } else if (dataType instanceof Union) {
            typeInfo.addProperty("kind", "union");
            Union union = (Union) dataType;
            JsonArray components = new JsonArray();
            for (DataTypeComponent comp : union.getComponents()) {
                JsonObject compObj = new JsonObject();
                compObj.addProperty("name", comp.getFieldName());
                compObj.addProperty("type", comp.getDataType().getName());
                compObj.addProperty("offset", comp.getOffset());
                compObj.addProperty("size", comp.getLength());
                components.add(compObj);
            }
            typeInfo.add("components", components);
        } else if (dataType instanceof ghidra.program.model.data.Enum) {
            typeInfo.addProperty("kind", "enum");
            ghidra.program.model.data.Enum enumType = (ghidra.program.model.data.Enum) dataType;
            JsonArray members = new JsonArray();
            for (String name : enumType.getNames()) {
                JsonObject member = new JsonObject();
                member.addProperty("name", name);
                member.addProperty("value", enumType.getValue(name));
                members.add(member);
            }
            typeInfo.add("members", members);
        } else if (dataType instanceof TypeDef) {
            typeInfo.addProperty("kind", "typedef");
            TypeDef td = (TypeDef) dataType;
            typeInfo.addProperty("base_type", td.getDataType().getName());
            typeInfo.addProperty("base_type_path", td.getDataType().getPathName());
        } else if (dataType instanceof FunctionDefinition) {
            typeInfo.addProperty("kind", "functiondef");
        } else if (dataType instanceof Pointer) {
            typeInfo.addProperty("kind", "pointer");
        } else if (dataType instanceof Array) {
            typeInfo.addProperty("kind", "array");
        } else {
            typeInfo.addProperty("kind", "other");
        }

        return typeInfo;
    }

    private JsonObject handleTypeCreate(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String typeName = getArgString(args, "definition");
        if (typeName == null) typeName = getArgString(args, "name");
        if (typeName == null) return errorResult("Type name required");

        try {
            DataTypeManager dtm = currentProgram.getDataTypeManager();
            int txId = currentProgram.startTransaction("Create type");
            try {
                StructureDataType newStruct = new StructureDataType(typeName, 0);
                dtm.addDataType(newStruct, null);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "created");
            result.addProperty("name", typeName);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to create type: " + e.getMessage());
        }
    }

    private JsonObject handleTypeApply(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String addressStr = getArgString(args, "address");
        String typeName = getArgString(args, "type_name");
        if (addressStr == null || typeName == null) {
            return errorResult("Address and type_name required");
        }

        try {
            Address addr = currentProgram.getAddressFactory().getAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);

            DataType dataType = resolveDataType(typeName);
            if (dataType == null) {
                return errorResult("Type not found: " + typeName);
            }

            int txId = currentProgram.startTransaction("Apply type");
            try {
                Listing listing = currentProgram.getListing();
                listing.createData(addr, dataType);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "applied");
            result.addProperty("address", addressStr);
            result.addProperty("type", typeName);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to apply type: " + e.getMessage());
        }
    }

    private DataType resolveDataType(String name) {
        if (name == null || name.isEmpty()) return null;
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        // Try by path first (e.g., "/int" or "/myCategory/myStruct")
        DataType dt = dtm.getDataType(name);
        if (dt != null) return dt;
        // Scan by simple name
        Iterator<DataType> iter = dtm.getAllDataTypes();
        while (iter.hasNext()) {
            DataType c = iter.next();
            if (c.getName().equals(name)) return c;
        }
        // Handle pointer syntax: "int *" or "char **"
        if (name.endsWith("*")) {
            String base = name.substring(0, name.lastIndexOf('*')).trim();
            DataType baseType = resolveDataType(base);
            if (baseType != null) return new PointerDataType(baseType);
        }
        return null;
    }

    /**
     * Remove a datatype using the installed Ghidra version's single-type API.
     *
     * @param manager the manager owning the datatype
     * @param dataType the datatype to remove
     * @return whether the datatype existed and was removed
     * @throws Exception when API discovery or the removal fails
     */
    private boolean removeDataTypeCompat(DataTypeManager manager, DataType dataType) throws Exception {
        // Ghidra 12.2 uses remove(DataType); earlier releases also require a monitor.
        java.lang.reflect.Method remove;
        Object[] arguments;
        try {
            remove = DataTypeManager.class.getMethod("remove", DataType.class);
            arguments = new Object[] { dataType };
        } catch (NoSuchMethodException e) {
            remove = DataTypeManager.class.getMethod("remove", DataType.class, TaskMonitor.class);
            arguments = new Object[] { dataType, new ConsoleTaskMonitor() };
        }
        // Keep the API's boolean result and original failure, rather than retrying a failed removal.
        try {
            return (Boolean) remove.invoke(manager, arguments);
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            if (cause instanceof Error) throw (Error) cause;
            throw e;
        }
    }

    private JsonObject handleTypeDelete(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String typeName = getArgString(args, "name");
        if (typeName == null || typeName.isEmpty()) return errorResult("Type name required");

        try {
            DataType dataType = resolveDataType(typeName);
            if (dataType == null) return errorResult("Type not found: " + typeName);

            String fullPath = dataType.getPathName();
            DataTypeManager dtm = currentProgram.getDataTypeManager();
            int txId = currentProgram.startTransaction("Delete type");
            try {
                boolean removed = removeDataTypeCompat(dtm, dataType);
                currentProgram.endTransaction(txId, true);
                if (!removed) {
                    return errorResult("Failed to remove type: " + typeName + " (may be in use or built-in)");
                }
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "deleted");
            result.addProperty("name", typeName);
            result.addProperty("path", fullPath);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to delete type: " + e.getMessage());
        }
    }

    private JsonObject handleTypeRename(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String oldName = getArgString(args, "old_name");
        String newName = getArgString(args, "new_name");
        if (oldName == null || oldName.isEmpty()) return errorResult("Old type name required");
        if (newName == null || newName.isEmpty()) return errorResult("New type name required");

        try {
            DataType dataType = resolveDataType(oldName);
            if (dataType == null) return errorResult("Type not found: " + oldName);

            int txId = currentProgram.startTransaction("Rename type");
            try {
                dataType.setName(newName);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "renamed");
            result.addProperty("old_name", oldName);
            result.addProperty("new_name", newName);
            result.addProperty("path", dataType.getPathName());
            return result;
        } catch (Exception e) {
            return errorResult("Failed to rename type: " + e.getMessage());
        }
    }

    private JsonObject handleTypeCreateEnum(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String name = getArgString(args, "name");
        String valuesStr = getArgString(args, "values");
        int size = getArgInt(args, "size", 4);
        if (name == null || valuesStr == null) return errorResult("name and values required");

        if (size != 1 && size != 2 && size != 4 && size != 8)
            return errorResult("Enum size must be 1, 2, 4, or 8");

        try {
            DataTypeManager dtm = currentProgram.getDataTypeManager();
            int txId = currentProgram.startTransaction("Create enum");
            try {
                EnumDataType enumDt = new EnumDataType(name, size);
                String[] pairs = valuesStr.split(",");
                for (String pair : pairs) {
                    String[] kv = pair.trim().split("=", 2);
                    if (kv.length != 2)
                        throw new IllegalArgumentException("Invalid KEY=VALUE pair: " + pair.trim());
                    String key = kv[0].trim();
                    long value = Long.decode(kv[1].trim());
                    enumDt.add(key, value);
                }
                dtm.addDataType(enumDt, null);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "created");
            result.addProperty("name", name);
            result.addProperty("kind", "enum");
            result.addProperty("size", size);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to create enum: " + e.getMessage());
        }
    }

    private JsonObject handleTypeTypedef(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String name = getArgString(args, "name");
        String baseTypeName = getArgString(args, "base_type");
        if (name == null || baseTypeName == null) return errorResult("name and base_type required");

        try {
            DataType baseType = resolveDataType(baseTypeName);
            if (baseType == null) return errorResult("Base type not found: " + baseTypeName);

            DataTypeManager dtm = currentProgram.getDataTypeManager();
            int txId = currentProgram.startTransaction("Create typedef");
            try {
                TypedefDataType td = new TypedefDataType(name, baseType);
                dtm.addDataType(td, null);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "created");
            result.addProperty("name", name);
            result.addProperty("kind", "typedef");
            result.addProperty("base_type", baseTypeName);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to create typedef: " + e.getMessage());
        }
    }

    private JsonObject handleTypeAddField(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String typeName = getArgString(args, "type_name");
        String fieldName = getArgString(args, "field_name");
        String fieldTypeName = getArgString(args, "field_type");
        if (typeName == null || fieldName == null || fieldTypeName == null)
            return errorResult("type_name, field_name, and field_type required");

        try {
            DataType structType = resolveDataType(typeName);
            if (structType == null) return errorResult("Type not found: " + typeName);
            if (!(structType instanceof Structure))
                return errorResult("Type is not a struct: " + typeName);

            DataType fieldDataType = resolveDataType(fieldTypeName);
            if (fieldDataType == null) return errorResult("Field type not found: " + fieldTypeName);

            Structure struct = (Structure) structType;
            int txId = currentProgram.startTransaction("Add field to struct");
            try {
                int offset = getArgInt(args, "offset", -1);
                if (offset >= 0) {
                    int fieldSize = getArgInt(args, "size", fieldDataType.getLength());
                    struct.insertAtOffset(offset, fieldDataType, fieldSize, fieldName, null);
                } else {
                    struct.add(fieldDataType, fieldName, null);
                }
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "field_added");
            result.addProperty("struct", typeName);
            result.addProperty("field", fieldName);
            result.addProperty("field_type", fieldTypeName);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to add field: " + e.getMessage());
        }
    }

    private JsonObject handleTypeDelField(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String typeName = getArgString(args, "type_name");
        String fieldName = getArgString(args, "field_name");
        if (typeName == null || fieldName == null)
            return errorResult("type_name and field_name required");

        try {
            DataType structType = resolveDataType(typeName);
            if (structType == null) return errorResult("Type not found: " + typeName);
            if (!(structType instanceof Structure))
                return errorResult("Type is not a struct: " + typeName);

            Structure struct = (Structure) structType;
            int ordinal = -1;
            for (DataTypeComponent comp : struct.getComponents()) {
                if (fieldName.equals(comp.getFieldName())) {
                    ordinal = comp.getOrdinal();
                    break;
                }
            }
            if (ordinal < 0)
                return errorResult("Field not found: " + fieldName + " in " + typeName);

            int txId = currentProgram.startTransaction("Delete field from struct");
            try {
                struct.delete(ordinal);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "field_deleted");
            result.addProperty("struct", typeName);
            result.addProperty("field", fieldName);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to delete field: " + e.getMessage());
        }
    }

    private JsonObject handleFunctionSetSignature(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String target = getArgString(args, "target");
        String sigStr = getArgString(args, "signature");
        if (target == null || sigStr == null) return errorResult("target and signature required");

        try {
            Function func = findFunctionByNameOrAddress(target);
            if (func == null) return errorResult(buildFunctionTargetHint(target));

            // Parse the signature using Ghidra's headless-friendly signature parser.
            // FunctionSignatureParser works without a PluginTool/ServiceProvider
            // (the DataTypeQueryService arg may be null), so it is safe in headless.
            ghidra.app.util.parser.FunctionSignatureParser sigParser =
                new ghidra.app.util.parser.FunctionSignatureParser(
                    currentProgram.getDataTypeManager(), null);
            ghidra.program.model.data.FunctionDefinitionDataType funcDef =
                sigParser.parse(func.getSignature(), sigStr);

            if (funcDef == null) {
                return errorResult("Failed to parse signature: " + sigStr);
            }

            int txId = currentProgram.startTransaction("Set function signature");
            try {
                ApplyFunctionSignatureCmd cmd = new ApplyFunctionSignatureCmd(
                    func.getEntryPoint(), funcDef, SourceType.USER_DEFINED);
                cmd.applyTo(currentProgram);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            String newSig = null;
            try { newSig = func.getPrototypeString(false, false); } catch (Exception e) {}

            JsonObject result = new JsonObject();
            result.addProperty("status", "signature_set");
            result.addProperty("function", func.getName());
            result.addProperty("address", func.getEntryPoint().toString());
            if (newSig != null) {
                result.addProperty("signature", newSig);
            }
            return result;
        } catch (Exception e) {
            return errorResult("Failed to set signature: " + e.getMessage());
        }
    }

    private JsonObject handleFunctionSetReturnType(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String target = getArgString(args, "target");
        String returnTypeName = getArgString(args, "return_type");
        if (target == null || returnTypeName == null)
            return errorResult("target and return_type required");

        try {
            Function func = findFunctionByNameOrAddress(target);
            if (func == null) return errorResult(buildFunctionTargetHint(target));

            DataType returnType = resolveDataType(returnTypeName);
            if (returnType == null)
                return errorResult("Return type not found: " + returnTypeName);

            int txId = currentProgram.startTransaction("Set return type");
            try {
                func.setReturnType(returnType, SourceType.USER_DEFINED);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            String sig = null;
            try { sig = func.getPrototypeString(false, false); } catch (Exception e) {}

            JsonObject result = new JsonObject();
            result.addProperty("status", "return_type_set");
            result.addProperty("function", func.getName());
            result.addProperty("return_type", returnTypeName);
            if (sig != null) result.addProperty("signature", sig);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to set return type: " + e.getMessage());
        }
    }

    private JsonObject handleFunctionSetCallingConvention(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String target = getArgString(args, "target");
        String convention = getArgString(args, "convention");
        if (target == null || convention == null)
            return errorResult("target and convention required");

        try {
            Function func = findFunctionByNameOrAddress(target);
            if (func == null) return errorResult(buildFunctionTargetHint(target));

            int txId = currentProgram.startTransaction("Set calling convention");
            try {
                func.setCallingConvention(convention);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            String sig = null;
            try { sig = func.getPrototypeString(false, false); } catch (Exception e) {}

            JsonObject result = new JsonObject();
            result.addProperty("status", "calling_convention_set");
            result.addProperty("function", func.getName());
            result.addProperty("calling_convention", convention);
            if (sig != null) result.addProperty("signature", sig);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to set calling convention: " + e.getMessage());
        }
    }

    private JsonObject handleSetVarType(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String funcTarget = getArgString(args, "function");
        String varName = getArgString(args, "var_name");
        String typeName = getArgString(args, "type_name");
        if (funcTarget == null || funcTarget.isEmpty()) return errorResult("Function target required");
        if (varName == null || varName.isEmpty()) return errorResult("Variable name required (--var)");
        if (typeName == null || typeName.isEmpty()) return errorResult("Type name required (--type)");

        try {
            Function func = findFunctionByNameOrAddress(funcTarget);
            if (func == null) return errorResult(buildFunctionTargetHint(funcTarget));

            DataType newType = resolveDataType(typeName);
            if (newType == null) return errorResult("Type not found: " + typeName);

            DecompInterface decompiler = new DecompInterface();
            try {
                if (!decompiler.openProgram(currentProgram))
                    return errorResult("Could not open program in decompiler for " + func.getName());
                TaskMonitor mon = new ConsoleTaskMonitor();
                DecompileResults results = decompiler.decompileFunction(func, decompileTimeoutSecs(), mon);
                if (!results.decompileCompleted())
                    return errorResult(decompileFailureMessage(func, results));

                ghidra.program.model.pcode.HighFunction highFunc = results.getHighFunction();
                if (highFunc == null)
                    return errorResult("Could not get high-level function representation");

                ghidra.program.model.pcode.LocalSymbolMap lsm = highFunc.getLocalSymbolMap();
                ghidra.program.model.pcode.HighSymbol targetSym = null;
                Iterator<ghidra.program.model.pcode.HighSymbol> symIter = lsm.getSymbols();
                while (symIter.hasNext()) {
                    ghidra.program.model.pcode.HighSymbol sym = symIter.next();
                    if (sym.getName().equals(varName)) {
                        targetSym = sym;
                        break;
                    }
                }

                if (targetSym == null)
                    return errorResult("Variable not found: " + varName + " in function " + func.getName());

                int txId = currentProgram.startTransaction("Set variable type");
                try {
                    HighFunctionDBUtil.updateDBVariable(targetSym, targetSym.getName(), newType, SourceType.USER_DEFINED);
                    currentProgram.endTransaction(txId, true);
                } catch (Exception e) {
                    currentProgram.endTransaction(txId, false);
                    throw e;
                }

                JsonObject result = new JsonObject();
                result.addProperty("status", "updated");
                result.addProperty("function", func.getName());
                result.addProperty("variable", varName);
                result.addProperty("new_type", newType.getName());
                result.addProperty("address", func.getEntryPoint().toString());
                return result;
            } finally {
                decompiler.dispose();
            }
        } catch (Exception e) {
            return errorResult("Failed to set variable type: " + e.getMessage());
        }
    }

    // Rename a decompiler variable (local or parameter) by name, preserving its
    // current data type. Mirrors handleSetVarType but calls updateDBVariable with
    // the new name and the existing type.
    private JsonObject handleSetVarName(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String funcTarget = getArgString(args, "function");
        String varName = getArgString(args, "var_name");
        String newName = getArgString(args, "new_name");
        if (funcTarget == null || funcTarget.isEmpty()) return errorResult("Function target required");
        if (varName == null || varName.isEmpty()) return errorResult("Variable name required (--var)");
        if (newName == null || newName.isEmpty()) return errorResult("New name required (--new-name)");

        try {
            Function func = findFunctionByNameOrAddress(funcTarget);
            if (func == null) return errorResult(buildFunctionTargetHint(funcTarget));

            DecompInterface decompiler = new DecompInterface();
            try {
                if (!decompiler.openProgram(currentProgram))
                    return errorResult("Could not open program in decompiler for " + func.getName());
                TaskMonitor mon = new ConsoleTaskMonitor();
                DecompileResults results = decompiler.decompileFunction(func, decompileTimeoutSecs(), mon);
                if (!results.decompileCompleted())
                    return errorResult(decompileFailureMessage(func, results));

                ghidra.program.model.pcode.HighFunction highFunc = results.getHighFunction();
                if (highFunc == null)
                    return errorResult("Could not get high-level function representation");

                ghidra.program.model.pcode.LocalSymbolMap lsm = highFunc.getLocalSymbolMap();
                ghidra.program.model.pcode.HighSymbol targetSym = null;
                Iterator<ghidra.program.model.pcode.HighSymbol> symIter = lsm.getSymbols();
                while (symIter.hasNext()) {
                    ghidra.program.model.pcode.HighSymbol sym = symIter.next();
                    if (sym.getName().equals(varName)) { targetSym = sym; break; }
                }
                if (targetSym == null)
                    return errorResult("Variable not found: " + varName + " in function " + func.getName());

                int txId = currentProgram.startTransaction("Rename variable");
                try {
                    // Passing the existing DataType keeps the type; only the name changes.
                    HighFunctionDBUtil.updateDBVariable(targetSym, newName,
                        targetSym.getDataType(), SourceType.USER_DEFINED);
                    currentProgram.endTransaction(txId, true);
                } catch (Exception e) {
                    currentProgram.endTransaction(txId, false);
                    throw e;
                }

                JsonObject result = new JsonObject();
                result.addProperty("status", "renamed");
                result.addProperty("function", func.getName());
                result.addProperty("old_name", varName);
                result.addProperty("new_name", newName);
                return result;
            } finally {
                decompiler.dispose();
            }
        } catch (Exception e) {
            return errorResult("Failed to rename variable: " + e.getMessage());
        }
    }

    // --- Equate Handlers ---
    // Equates name a scalar value at an instruction operand, so the value renders
    // as a symbol in disassembly/decompilation (e.g. O_RDONLY for 0). Backed by
    // the program's EquateTable.

    private JsonObject handleEquateSet(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String name = getArgString(args, "name");
        if (name == null || name.isEmpty()) return errorResult("Equate name required");
        long value;
        try {
            value = getArgLong(args, "value", Long.MIN_VALUE);
        } catch (NumberFormatException nfe) {
            return errorResult("Invalid equate value: " + getArgString(args, "value"));
        }
        if (value == Long.MIN_VALUE && !args.has("value"))
            return errorResult("Equate value required");

        // Optional binding to a specific operand so the equate shows there.
        String addressStr = getArgString(args, "address");
        int opIndex = getArgInt(args, "operand", 0);

        try {
            ghidra.program.model.symbol.EquateTable et = currentProgram.getEquateTable();
            int txId = currentProgram.startTransaction("Set equate");
            try {
                ghidra.program.model.symbol.Equate eq = et.getEquate(name);
                if (eq == null) eq = et.createEquate(name, value);
                if (addressStr != null && !addressStr.isEmpty()) {
                    Address addr = resolveAddress(addressStr);
                    if (addr == null) {
                        currentProgram.endTransaction(txId, false);
                        return errorResult("Invalid address: " + addressStr);
                    }
                    eq.addReference(addr, opIndex);
                }
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "set");
            result.addProperty("name", name);
            result.addProperty("value", value);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to set equate: " + e.getMessage());
        }
    }

    private JsonObject handleEquateGet(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String name = getArgString(args, "name");
        if (name == null || name.isEmpty()) return errorResult("Equate name required");
        ghidra.program.model.symbol.Equate eq = currentProgram.getEquateTable().getEquate(name);
        if (eq == null) return errorResult("Equate not found: " + name);
        return equateToJson(eq);
    }

    private JsonObject handleEquateList(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        int limit = getArgInt(args, "limit", 0);
        String nameFilter = getArgString(args, "filter");

        JsonArray equates = new JsonArray();
        int count = 0;
        Iterator<ghidra.program.model.symbol.Equate> it =
            currentProgram.getEquateTable().getEquates();
        while (it.hasNext()) {
            if (limit > 0 && count >= limit) break;
            ghidra.program.model.symbol.Equate eq = it.next();
            if (nameFilter != null && !eq.getName().toLowerCase().contains(nameFilter.toLowerCase()))
                continue;
            equates.add(equateToJson(eq));
            count++;
        }
        JsonObject result = new JsonObject();
        result.add("equates", equates);
        result.addProperty("count", equates.size());
        return result;
    }

    private JsonObject handleEquateDelete(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String name = getArgString(args, "name");
        if (name == null || name.isEmpty()) return errorResult("Equate name required");
        try {
            ghidra.program.model.symbol.EquateTable et = currentProgram.getEquateTable();
            if (et.getEquate(name) == null) return errorResult("Equate not found: " + name);
            int txId = currentProgram.startTransaction("Delete equate");
            try {
                et.removeEquate(name);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }
            JsonObject result = new JsonObject();
            result.addProperty("status", "deleted");
            result.addProperty("name", name);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to delete equate: " + e.getMessage());
        }
    }

    private JsonObject equateToJson(ghidra.program.model.symbol.Equate eq) {
        JsonObject o = new JsonObject();
        o.addProperty("name", eq.getName());
        o.addProperty("value", eq.getValue());
        o.addProperty("references", eq.getReferenceCount());
        return o;
    }

    // --- Listing edit handlers: clear (undefine) + disassemble ---

    // Undefine code units over [address, address+length-1] (default 1 unit) so
    // the bytes can be re-typed or re-disassembled. Wraps Listing.clearCodeUnits.
    private JsonObject handleClearListing(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String addressStr = getArgString(args, "address");
        if (addressStr == null || addressStr.isEmpty()) return errorResult("Address required");
        long length = getArgLong(args, "length", 1);
        if (length < 1) length = 1;
        try {
            Address addr = resolveAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);
            Address end = addr.add(length - 1);
            int txId = currentProgram.startTransaction("Clear listing");
            try {
                currentProgram.getListing().clearCodeUnits(addr, end, false);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }
            JsonObject result = new JsonObject();
            result.addProperty("status", "cleared");
            result.addProperty("address", addr.toString());
            result.addProperty("length", length);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to clear listing: " + e.getMessage());
        }
    }

    // Disassemble starting at an address, following flow. Wraps DisassembleCommand.
    private JsonObject handleDisassembleAt(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String addressStr = getArgString(args, "address");
        if (addressStr == null || addressStr.isEmpty()) return errorResult("Address required");
        try {
            Address addr = resolveAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);
            int txId = currentProgram.startTransaction("Disassemble");
            boolean ok;
            try {
                ghidra.app.cmd.disassemble.DisassembleCommand cmd =
                    new ghidra.app.cmd.disassemble.DisassembleCommand(addr, null, true);
                ok = cmd.applyTo(currentProgram, monitor);
                currentProgram.endTransaction(txId, ok);
                if (!ok) return errorResult("Disassembly failed at " + addressStr
                    + ": " + cmd.getStatusMsg());
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }
            JsonObject result = new JsonObject();
            result.addProperty("status", "disassembled");
            result.addProperty("address", addr.toString());
            return result;
        } catch (Exception e) {
            return errorResult("Failed to disassemble: " + e.getMessage());
        }
    }

    // --- Function flag handlers (no-return / inline / varargs / thunk) ---

    private JsonObject handleFunctionSetFlag(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String target = getArgString(args, "target");
        String flag = getArgString(args, "flag");
        boolean enabled = getArgBool(args, "enabled", true);
        if (target == null || target.isEmpty()) return errorResult("Function target required");
        if (flag == null || flag.isEmpty()) return errorResult("Flag required");

        Function func = findFunctionByNameOrAddress(target);
        if (func == null) return errorResult(buildFunctionTargetHint(target));

        try {
            int txId = currentProgram.startTransaction("Set function flag");
            try {
                switch (flag.toLowerCase()) {
                    case "noreturn": func.setNoReturn(enabled); break;
                    case "inline":   func.setInline(enabled); break;
                    case "varargs":  func.setVarArgs(enabled); break;
                    default:
                        currentProgram.endTransaction(txId, false);
                        return errorResult("Unknown flag: " + flag
                            + " (supported: noreturn, inline, varargs)");
                }
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }
            JsonObject result = new JsonObject();
            result.addProperty("status", "updated");
            result.addProperty("function", func.getName());
            result.addProperty("flag", flag.toLowerCase());
            result.addProperty("enabled", enabled);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to set function flag: " + e.getMessage());
        }
    }

    // --- Reference handlers (create / delete) ---

    private ghidra.program.model.symbol.RefType resolveRefType(String s) {
        if (s == null) return ghidra.program.model.symbol.RefType.DATA;
        switch (s.toUpperCase()) {
            case "CALL":              return ghidra.program.model.symbol.RefType.UNCONDITIONAL_CALL;
            case "JUMP":              return ghidra.program.model.symbol.RefType.UNCONDITIONAL_JUMP;
            case "READ":              return ghidra.program.model.symbol.RefType.READ;
            case "WRITE":             return ghidra.program.model.symbol.RefType.WRITE;
            case "DATA":              return ghidra.program.model.symbol.RefType.DATA;
            default:                  return null;
        }
    }

    private JsonObject handleRefAdd(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String fromStr = getArgString(args, "from");
        String toStr = getArgString(args, "to");
        if (fromStr == null || toStr == null) return errorResult("from and to addresses required");
        int opIndex = getArgInt(args, "operand", 0);
        ghidra.program.model.symbol.RefType refType = resolveRefType(getArgString(args, "type"));
        if (refType == null)
            return errorResult("Unknown reference type (supported: CALL, JUMP, READ, WRITE, DATA)");
        try {
            Address from = resolveAddress(fromStr);
            Address to = resolveAddress(toStr);
            if (from == null) return errorResult("Invalid from address: " + fromStr);
            if (to == null) return errorResult("Invalid to address: " + toStr);
            int txId = currentProgram.startTransaction("Add reference");
            try {
                currentProgram.getReferenceManager().addMemoryReference(
                    from, to, refType, SourceType.USER_DEFINED, opIndex);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }
            JsonObject result = new JsonObject();
            result.addProperty("status", "added");
            result.addProperty("from", from.toString());
            result.addProperty("to", to.toString());
            return result;
        } catch (Exception e) {
            return errorResult("Failed to add reference: " + e.getMessage());
        }
    }

    private JsonObject handleRefDelete(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String fromStr = getArgString(args, "from");
        String toStr = getArgString(args, "to");
        if (fromStr == null || toStr == null) return errorResult("from and to addresses required");
        int opIndex = getArgInt(args, "operand", -1);
        try {
            Address from = resolveAddress(fromStr);
            Address to = resolveAddress(toStr);
            if (from == null) return errorResult("Invalid from address: " + fromStr);
            if (to == null) return errorResult("Invalid to address: " + toStr);
            ghidra.program.model.symbol.ReferenceManager rm = currentProgram.getReferenceManager();
            int removed = 0;
            int txId = currentProgram.startTransaction("Delete reference");
            try {
                for (ghidra.program.model.symbol.Reference ref : rm.getReferencesFrom(from)) {
                    if (!ref.getToAddress().equals(to)) continue;
                    if (opIndex >= 0 && ref.getOperandIndex() != opIndex) continue;
                    rm.delete(ref);
                    removed++;
                }
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }
            JsonObject result = new JsonObject();
            result.addProperty("status", removed > 0 ? "deleted" : "not_found");
            result.addProperty("from", from.toString());
            result.addProperty("to", to.toString());
            result.addProperty("removed", removed);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to delete reference: " + e.getMessage());
        }
    }

    // --- Entry point handlers (add / remove / list) ---

    private JsonObject handleEntryPointAdd(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String addressStr = getArgString(args, "address");
        if (addressStr == null || addressStr.isEmpty()) return errorResult("Address required");
        try {
            Address addr = resolveAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);
            int txId = currentProgram.startTransaction("Add entry point");
            try {
                currentProgram.getSymbolTable().addExternalEntryPoint(addr);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }
            JsonObject result = new JsonObject();
            result.addProperty("status", "added");
            result.addProperty("address", addr.toString());
            return result;
        } catch (Exception e) {
            return errorResult("Failed to add entry point: " + e.getMessage());
        }
    }

    private JsonObject handleEntryPointRemove(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        String addressStr = getArgString(args, "address");
        if (addressStr == null || addressStr.isEmpty()) return errorResult("Address required");
        try {
            Address addr = resolveAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);
            int txId = currentProgram.startTransaction("Remove entry point");
            try {
                currentProgram.getSymbolTable().removeExternalEntryPoint(addr);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }
            JsonObject result = new JsonObject();
            result.addProperty("status", "removed");
            result.addProperty("address", addr.toString());
            return result;
        } catch (Exception e) {
            return errorResult("Failed to remove entry point: " + e.getMessage());
        }
    }

    private JsonObject handleEntryPointList(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        JsonArray entries = new JsonArray();
        ghidra.program.model.address.AddressIterator it =
            currentProgram.getSymbolTable().getExternalEntryPointIterator();
        while (it.hasNext()) {
            Address addr = it.next();
            JsonObject o = new JsonObject();
            o.addProperty("address", addr.toString());
            Function f = currentProgram.getFunctionManager().getFunctionAt(addr);
            if (f != null) o.addProperty("name", f.getName());
            entries.add(o);
        }
        JsonObject result = new JsonObject();
        result.add("entry_points", entries);
        result.addProperty("count", entries.size());
        return result;
    }

    // --- Comment Handlers ---

    private int resolveCommentType(String typeStr) {
        if (typeStr == null) return CodeUnit.EOL_COMMENT;
        switch (typeStr.toUpperCase()) {
            case "PRE":        return CodeUnit.PRE_COMMENT;
            case "POST":       return CodeUnit.POST_COMMENT;
            case "PLATE":      return CodeUnit.PLATE_COMMENT;
            case "REPEATABLE": return CodeUnit.REPEATABLE_COMMENT;
            default:           return CodeUnit.EOL_COMMENT;
        }
    }

    private JsonObject handleCommentList(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        int limit = getArgInt(args, "limit", 0);
        String nameFilter = getArgString(args, "filter");

        Listing listing = currentProgram.getListing();
        Memory memory = currentProgram.getMemory();
        JsonArray comments = new JsonArray();
        int count = 0;

        int[][] commentTypes = {
            {CodeUnit.EOL_COMMENT},
            {CodeUnit.PRE_COMMENT},
            {CodeUnit.POST_COMMENT},
            {CodeUnit.PLATE_COMMENT},
            {CodeUnit.REPEATABLE_COMMENT}
        };
        String[] commentNames = {"EOL", "PRE", "POST", "PLATE", "REPEATABLE"};

        for (MemoryBlock block : memory.getBlocks()) {
            if (limit > 0 && count >= limit) break;

            ghidra.program.model.address.AddressSet addrSet =
                new ghidra.program.model.address.AddressSet(block.getStart(), block.getEnd());

            ghidra.program.model.address.AddressIterator addrIter =
                listing.getCommentAddressIterator(addrSet, true);

            while (addrIter.hasNext()) {
                if (limit > 0 && count >= limit) break;

                Address addr = addrIter.next();
                CodeUnit cu = listing.getCodeUnitAt(addr);
                if (cu == null) continue;

                for (int i = 0; i < commentNames.length; i++) {
                    if (limit > 0 && count >= limit) break;

                    String text = cu.getComment(commentTypes[i][0]);
                    if (text != null) {
                        if (nameFilter != null && !text.toLowerCase().contains(nameFilter.toLowerCase())) {
                            continue;
                        }

                        JsonObject commentObj = new JsonObject();
                        commentObj.addProperty("address", addr.toString());
                        commentObj.addProperty("type", commentNames[i]);
                        commentObj.addProperty("text", text);
                        comments.add(commentObj);
                        count++;
                    }
                }
            }
        }

        JsonObject result = new JsonObject();
        result.add("comments", comments);
        result.addProperty("count", comments.size());
        return result;
    }

    private JsonObject handleCommentGet(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String addressStr = getArgString(args, "address");
        if (addressStr == null) return errorResult("Address required");

        try {
            Address addr = currentProgram.getAddressFactory().getAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);

            Listing listing = currentProgram.getListing();
            CodeUnit cu = listing.getCodeUnitAt(addr);
            if (cu == null) return errorResult("No code unit at address: " + addressStr);

            int[] types = {CodeUnit.EOL_COMMENT, CodeUnit.PRE_COMMENT, CodeUnit.POST_COMMENT, CodeUnit.PLATE_COMMENT};
            String[] names = {"EOL", "PRE", "POST", "PLATE"};

            JsonArray comments = new JsonArray();
            for (int i = 0; i < types.length; i++) {
                String text = cu.getComment(types[i]);
                if (text != null) {
                    JsonObject commentObj = new JsonObject();
                    commentObj.addProperty("type", names[i]);
                    commentObj.addProperty("text", text);
                    comments.add(commentObj);
                }
            }

            JsonObject result = new JsonObject();
            result.addProperty("address", addressStr);
            result.add("comments", comments);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to get comments: " + e.getMessage());
        }
    }

    private JsonObject handleCommentSet(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String addressStr = getArgString(args, "address");
        String text = getArgString(args, "text");
        // the Rust client sends the kind under "type"; accept "comment_type" too
        // for backward compatibility, then default to EOL when neither is present
        String commentTypeStr = getArgString(args, "type");
        if (commentTypeStr == null) commentTypeStr = getArgString(args, "comment_type");
        if (commentTypeStr == null) commentTypeStr = "EOL";

        if (addressStr == null) return errorResult("Address required");

        try {
            Address addr = currentProgram.getAddressFactory().getAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);

            Set<String> validTypes = new HashSet<>(Arrays.asList("EOL", "PRE", "POST", "PLATE", "REPEATABLE"));
            if (!validTypes.contains(commentTypeStr.toUpperCase())) {
                return errorResult("Invalid comment type: " + commentTypeStr + ". Must be one of: EOL, PRE, POST, PLATE, REPEATABLE");
            }

            int commentType = resolveCommentType(commentTypeStr);
            Listing listing = currentProgram.getListing();

            int txId = currentProgram.startTransaction("Set comment");
            try {
                listing.setComment(addr, commentType, text);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "set");
            result.addProperty("address", addressStr);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to set comment: " + e.getMessage());
        }
    }

    private JsonObject handleCommentDelete(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String addressStr = getArgString(args, "address");
        if (addressStr == null) return errorResult("Address required");

        try {
            Address addr = currentProgram.getAddressFactory().getAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);

            Listing listing = currentProgram.getListing();

            int txId = currentProgram.startTransaction("Delete comments");
            try {
                listing.setComment(addr, CodeUnit.EOL_COMMENT, null);
                listing.setComment(addr, CodeUnit.PRE_COMMENT, null);
                listing.setComment(addr, CodeUnit.POST_COMMENT, null);
                listing.setComment(addr, CodeUnit.PLATE_COMMENT, null);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "deleted");
            result.addProperty("address", addressStr);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to delete comment: " + e.getMessage());
        }
    }

    // --- Graph Handlers ---

    private JsonObject handleGraphCalls(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        int limit = getArgInt(args, "limit", 0);
        // Opaque keyset cursor: the entry-point address (hex) to resume from.
        // Chunking on the source-function boundary means every emitted function
        // contributes ALL its outgoing edges, so a capped page never silently
        // drops edges the way the old source-scan cap did.
        String after = getArgString(args, "after");

        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        JsonArray nodes = new JsonArray();
        JsonArray edges = new JsonArray();
        int count = 0;

        FunctionIterator iter;
        Address startAddr = null;
        if (after != null && !after.isEmpty()) {
            startAddr = resolveAddress(after);
            if (startAddr == null) return errorResult("Invalid cursor address: " + after);
            // getFunctions(start, true) starts AT start; the resume function is
            // skipped inside the loop so the cursor is exclusive.
            iter = fm.getFunctions(startAddr, true);
        } else {
            iter = fm.getFunctions(true);
        }

        String nextCursor = null;
        boolean truncated = false;
        while (iter.hasNext()) {
            Function func = iter.next();
            Address funcEntry = func.getEntryPoint();
            String funcAddr = funcEntry.toString();

            // Exclusive cursor: skip the resume function itself. Compare against
            // the normalized start address so a differently-formatted cursor
            // (e.g. "0x401000" vs "00401000") still matches.
            if (startAddr != null && funcEntry.equals(startAddr)) {
                continue;
            }

            // Reached the page limit: record where the next page resumes.
            if (limit > 0 && count >= limit) {
                truncated = true;
                nextCursor = funcAddr;
                break;
            }

            JsonObject node = new JsonObject();
            node.addProperty("id", funcAddr);
            node.addProperty("name", func.getName());
            node.addProperty("address", funcAddr);
            nodes.add(node);

            ghidra.program.model.address.AddressIterator refSrcIter =
                refMgr.getReferenceSourceIterator(func.getBody(), true);
            while (refSrcIter.hasNext()) {
                Address fromAddr = refSrcIter.next();
                for (Reference ref : refMgr.getReferencesFrom(fromAddr)) {
                if (ref.getReferenceType().isCall()) {
                    Address targetAddr = ref.getToAddress();
                    Function targetFunc = fm.getFunctionAt(targetAddr);
                    if (targetFunc != null) {
                        JsonObject edge = new JsonObject();
                        edge.addProperty("from", funcAddr);
                        edge.addProperty("to", targetAddr.toString());
                        edge.addProperty("type", "call");
                        edges.add(edge);
                    }
                }
                }
            }
            count++;
        }

        JsonObject result = new JsonObject();
        result.add("nodes", nodes);
        result.add("edges", edges);
        result.addProperty("node_count", nodes.size());
        result.addProperty("edge_count", edges.size());
        result.addProperty("total_functions", fm.getFunctionCount());
        result.addProperty("truncated", truncated);
        if (nextCursor != null) {
            result.addProperty("next_cursor", nextCursor);
        }
        return result;
    }

    private Function findFunctionByNameOrAddress(String nameOrAddr) {
        if (currentProgram == null || nameOrAddr == null || nameOrAddr.isEmpty()) {
            return null;
        }

        FunctionManager fm = currentProgram.getFunctionManager();

        // Resolve addresses, symbols, and auto names like FUN_00401234.
        Address addr = resolveAddress(nameOrAddr);
        if (addr != null) {
            Function f = fm.getFunctionContaining(addr);
            if (f != null) {
                return f;
            }
        }

        // Try as name
        FunctionIterator iter = fm.getFunctions(true);
        while (iter.hasNext()) {
            Function func = iter.next();
            if (func.getName().equals(nameOrAddr)) return func;
        }
        return null;
    }

    private JsonObject handleGraphCallers(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String funcName = getArgString(args, "function");
        if (funcName == null) return errorResult("Function name required");
        int depth = getArgInt(args, "depth", 1);

        Function targetFunc = findFunctionByNameOrAddress(funcName);
        if (targetFunc == null) return errorResult(buildFunctionTargetHint(funcName));

        ReferenceManager refMgr = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();
        JsonArray callers = new JsonArray();
        Set<String> visited = new HashSet<>();

        findCallersRecursive(targetFunc, 0, depth, callers, visited, refMgr, fm);

        JsonObject result = new JsonObject();
        result.addProperty("function", funcName);
        result.add("callers", callers);
        result.addProperty("count", callers.size());
        return result;
    }

    private void findCallersRecursive(Function func, int currentDepth, int maxDepth,
            JsonArray callers, Set<String> visited, ReferenceManager refMgr, FunctionManager fm) {
        if (maxDepth > 0 && currentDepth >= maxDepth) return;
        String funcAddrStr = func.getEntryPoint().toString();
        if (visited.contains(funcAddrStr)) return;
        visited.add(funcAddrStr);

        for (Reference ref : refMgr.getReferencesTo(func.getEntryPoint())) {
            if (ref.getReferenceType().isCall()) {
                Address fromAddr = ref.getFromAddress();
                Function callerFunc = fm.getFunctionContaining(fromAddr);
                if (callerFunc != null) {
                    JsonObject callerInfo = new JsonObject();
                    callerInfo.addProperty("name", callerFunc.getName());
                    callerInfo.addProperty("address", callerFunc.getEntryPoint().toString());
                    callerInfo.addProperty("call_site", fromAddr.toString());
                    callerInfo.addProperty("depth", currentDepth);
                    callers.add(callerInfo);

                    if (maxDepth == 0 || currentDepth + 1 < maxDepth) {
                        findCallersRecursive(callerFunc, currentDepth + 1, maxDepth, callers, visited, refMgr, fm);
                    }
                }
            }
        }
    }

    private JsonObject handleGraphCallees(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String funcName = getArgString(args, "function");
        if (funcName == null) return errorResult("Function name required");
        int depth = getArgInt(args, "depth", 1);

        Function targetFunc = findFunctionByNameOrAddress(funcName);
        if (targetFunc == null) return errorResult(buildFunctionTargetHint(funcName));

        ReferenceManager refMgr = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();
        JsonArray callees = new JsonArray();
        Set<String> visited = new HashSet<>();

        findCalleesRecursive(targetFunc, 0, depth, callees, visited, refMgr, fm);

        JsonObject result = new JsonObject();
        result.addProperty("function", funcName);
        result.add("callees", callees);
        result.addProperty("count", callees.size());
        return result;
    }

    private void findCalleesRecursive(Function func, int currentDepth, int maxDepth,
            JsonArray callees, Set<String> visited, ReferenceManager refMgr, FunctionManager fm) {
        if (maxDepth > 0 && currentDepth >= maxDepth) return;
        String funcAddrStr = func.getEntryPoint().toString();
        if (visited.contains(funcAddrStr)) return;
        visited.add(funcAddrStr);

        ghidra.program.model.address.AddressIterator refSrcIter =
            refMgr.getReferenceSourceIterator(func.getBody(), true);
        while (refSrcIter.hasNext()) {
            Address fromAddr = refSrcIter.next();
            for (Reference ref : refMgr.getReferencesFrom(fromAddr)) {
                if (ref.getReferenceType().isCall()) {
                    Address toAddr = ref.getToAddress();
                    Function calleeFunc = fm.getFunctionAt(toAddr);
                    if (calleeFunc != null) {
                        JsonObject calleeInfo = new JsonObject();
                        calleeInfo.addProperty("name", calleeFunc.getName());
                        calleeInfo.addProperty("address", calleeFunc.getEntryPoint().toString());
                        calleeInfo.addProperty("call_site", ref.getFromAddress().toString());
                        calleeInfo.addProperty("depth", currentDepth);
                        callees.add(calleeInfo);

                        if (maxDepth == 0 || currentDepth + 1 < maxDepth) {
                            findCalleesRecursive(calleeFunc, currentDepth + 1, maxDepth, callees, visited, refMgr, fm);
                        }
                    }
                }
            }
        }
    }

    private JsonObject handleGraphExport(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String format = getArgString(args, "format");
        if (format == null) format = "json";

        // Build graph first
        JsonObject graphData = handleGraphCalls(new JsonObject());
        if (graphData.has("error")) return graphData;

        if ("json".equals(format)) {
            return graphData;
        } else if ("dot".equals(format)) {
            StringBuilder sb = new StringBuilder();
            sb.append("digraph CallGraph {\n");
            sb.append("  rankdir=LR;\n");
            sb.append("  node [shape=box];\n");

            JsonArray nodes = graphData.getAsJsonArray("nodes");
            for (int i = 0; i < nodes.size(); i++) {
                JsonObject node = nodes.get(i).getAsJsonObject();
                String nodeId = node.get("id").getAsString().replace(":", "_");
                String label = escapeDotString(node.get("name").getAsString());
                sb.append("  \"").append(nodeId).append("\" [label=\"").append(label).append("\"];\n");
            }

            JsonArray edges = graphData.getAsJsonArray("edges");
            for (int i = 0; i < edges.size(); i++) {
                JsonObject edge = edges.get(i).getAsJsonObject();
                String fromId = edge.get("from").getAsString().replace(":", "_");
                String toId = edge.get("to").getAsString().replace(":", "_");
                sb.append("  \"").append(fromId).append("\" -> \"").append(toId).append("\";\n");
            }

            sb.append("}");

            JsonObject result = new JsonObject();
            result.addProperty("format", "dot");
            result.addProperty("output", sb.toString());
            return result;
        } else {
            return errorResult("Unsupported format: " + format);
        }
    }

    // --- Diff Handlers ---

    // Compute a real two-program diff via Ghidra's native ProgramDiff engine.
    // program1 is the currently-loaded program (or the named "program1" arg if
    // it matches the loaded program's name); program2 is resolved from the
    // project by name and opened read-only. All result addresses are expressed
    // in program1's address space. This is a thin pass-through: Ghidra computes
    // the diff; we only reformat AddressSetView into JSON and turn
    // ProgramConflictException/CancelledException into stable error strings.
    private JsonObject handleDiffPrograms(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String prog1 = getArgString(args, "program1");
        String prog2 = getArgString(args, "program2");
        if (prog2 == null || prog2.isEmpty()) {
            return errorResult("program2 required");
        }

        Project project = state.getProject();
        if (project == null) return errorResult("No project open");

        Program program1 = currentProgram;
        // If program1 was named and differs from the loaded program, the caller
        // must open it first — the diff always uses the loaded program as p1.
        if (prog1 != null && !prog1.isEmpty() && !prog1.equals(program1.getName())) {
            return errorResult("program1 must be the currently-loaded program ("
                + program1.getName() + "); open it first, then diff against program2");
        }

        // Sample cap for representative addresses per diff category.
        final int SAMPLE_CAP = 20;

        Object consumer = project;
        Program program2 = null;
        try {
            ProjectData projectData = project.getProjectData();
            DomainFolder rootFolder = projectData.getRootFolder();

            DomainFile df2 = null;
            for (DomainFile f : rootFolder.getFiles()) {
                if (f.getName().equals(prog2)) {
                    df2 = f;
                    break;
                }
            }
            if (df2 == null) {
                String path = prog2.startsWith("/") ? prog2 : "/" + prog2;
                df2 = projectData.getFile(path);
            }
            if (df2 == null) {
                StringBuilder available = new StringBuilder();
                for (DomainFile f : rootFolder.getFiles()) {
                    if (available.length() > 0) available.append(", ");
                    available.append(f.getName());
                }
                return errorResult("Program not found: " + prog2
                    + ". Available: " + available.toString());
            }

            TaskMonitor mon = new ConsoleTaskMonitor();
            DomainObject domObj = df2.getReadOnlyDomainObject(consumer,
                DomainFile.DEFAULT_VERSION, mon);
            if (!(domObj instanceof Program)) {
                if (domObj != null) domObj.release(consumer);
                return errorResult("Not a program: " + prog2);
            }
            program2 = (Program) domObj;

            ProgramDiff pd;
            try {
                pd = new ProgramDiff(program1, program2);
            } catch (ghidra.program.util.ProgramConflictException pce) {
                return errorResult("Cannot diff programs (incompatible): " + pce.getMessage());
            }

            AddressSetView all;
            try {
                all = pd.getDifferences(new ProgramDiffFilter(ProgramDiffFilter.ALL_DIFFS), mon);
            } catch (ghidra.util.exception.CancelledException ce) {
                return errorResult("Diff cancelled");
            }

            JsonObject byType = new JsonObject();
            for (int type : ProgramDiffFilter.getPrimaryTypes()) {
                String typeName = ProgramDiffFilter.typeToName(type);
                if (typeName == null || typeName.isEmpty()) continue;
                AddressSetView typeDiffs;
                try {
                    typeDiffs = pd.getTypeDiffs(type, null, mon);
                } catch (Exception e) {
                    continue; // skip categories the engine can't compute
                }
                long numAddrs = typeDiffs.getNumAddresses();
                if (numAddrs == 0) continue;

                JsonArray sample = new JsonArray();
                AddressIterator ai = typeDiffs.getAddresses(true);
                int emitted = 0;
                while (ai.hasNext() && emitted < SAMPLE_CAP) {
                    sample.add(new JsonPrimitive(ai.next().toString()));
                    emitted++;
                }
                JsonObject cat = new JsonObject();
                cat.addProperty("count", numAddrs);
                cat.add("sample", sample);
                byType.add(typeName, cat);
            }

            JsonObject result = new JsonObject();
            result.addProperty("program1", program1.getName());
            result.addProperty("program2", program2.getName());
            result.addProperty("total_diff_addresses", all.getNumAddresses());
            result.add("differences_by_type", byType);
            result.addProperty("memory_matches", pd.memoryMatches());
            try {
                result.addProperty("only_in_program1",
                    pd.getAddressesOnlyInOne().getNumAddresses());
                result.addProperty("only_in_program2",
                    pd.getAddressesOnlyInTwo().getNumAddresses());
            } catch (Exception e) {
                // memory-only helpers; ignore if unavailable
            }
            String warnings = pd.getWarnings();
            if (warnings != null && !warnings.isEmpty()) {
                result.addProperty("warnings", warnings);
            }
            result.addProperty("note", "Addresses are relative to program1's address space");
            return result;
        } catch (Exception e) {
            return errorResult("Failed to diff programs: " + e.getMessage());
        } finally {
            if (program2 != null) {
                try {
                    program2.release(consumer);
                } catch (Exception e) {
                    // best-effort release
                }
            }
        }
    }

    private JsonObject handleDiffFunctions(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String func1Target = getArgString(args, "func1");
        String func2Target = getArgString(args, "func2");
        if (func1Target == null || func2Target == null) {
            return errorResult("func1 and func2 required");
        }

        try {
            Function func1 = findFunctionByNameOrAddress(func1Target);
            Function func2 = findFunctionByNameOrAddress(func2Target);

            if (func1 == null) return errorResult(buildFunctionTargetHint(func1Target));
            if (func2 == null) return errorResult(buildFunctionTargetHint(func2Target));

            DecompInterface decompiler = new DecompInterface();
            try {
                if (!decompiler.openProgram(currentProgram))
                    return errorResult("Could not open program in decompiler");
                TaskMonitor mon = new ConsoleTaskMonitor();

                int timeoutSecs = decompileTimeoutSecs();
                DecompileResults res1 = decompiler.decompileFunction(func1, timeoutSecs, mon);
                DecompileResults res2 = decompiler.decompileFunction(func2, timeoutSecs, mon);

                if (!res1.decompileCompleted()) return errorResult(decompileFailureMessage(func1, res1));
                if (!res2.decompileCompleted()) return errorResult(decompileFailureMessage(func2, res2));

                // Return both decompilations verbatim; the line-level diff is
                // computed on the Rust side (Myers/LCS via the `similar` crate)
                // so this handler stays a thin "decompile both" pass-through.
                String code1 = res1.getDecompiledFunction().getC();
                String code2 = res2.getDecompiledFunction().getC();

                String[] lines1 = code1.split("\n");
                String[] lines2 = code2.split("\n");

                JsonObject f1Info = new JsonObject();
                f1Info.addProperty("name", func1.getName());
                f1Info.addProperty("lines", lines1.length);
                f1Info.addProperty("code", code1);

                JsonObject f2Info = new JsonObject();
                f2Info.addProperty("name", func2.getName());
                f2Info.addProperty("lines", lines2.length);
                f2Info.addProperty("code", code2);

                JsonObject result = new JsonObject();
                result.add("func1", f1Info);
                result.add("func2", f2Info);
                return result;
            } finally {
                decompiler.dispose();
            }
        } catch (Exception e) {
            return errorResult("Failed to diff functions: " + e.getMessage());
        }
    }

    // --- Patch Handlers ---

    private JsonObject handlePatchBytes(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String addressStr = getArgString(args, "address");
        String hexData = getArgString(args, "hex");
        if (addressStr == null || hexData == null) {
            return errorResult("Address and hex data required");
        }

        try {
            Address addr = resolveAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);

            String hexClean = hexData.replace("0x", "").replace(" ", "");
            if (hexClean.length() % 2 != 0) {
                return errorResult("Invalid hex data: odd number of hex digits");
            }
            byte[] patchData = new byte[hexClean.length() / 2];
            for (int i = 0; i < patchData.length; i++) {
                patchData[i] = (byte) Integer.parseInt(hexClean.substring(i * 2, i * 2 + 2), 16);
            }

            Memory memory = currentProgram.getMemory();
            Listing listing = currentProgram.getListing();
            int txId = currentProgram.startTransaction("Patch bytes");
            try {
                // Clear any existing instructions/data at the target range
                // so memory.setBytes doesn't conflict
                Address endAddr = addr.add(patchData.length - 1);
                listing.clearCodeUnits(addr, endAddr, false);
                memory.setBytes(addr, patchData);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "patched");
            result.addProperty("address", addr.toString());
            result.addProperty("bytes", patchData.length);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to patch bytes: " + e.getMessage());
        }
    }

    private JsonObject handlePatchNop(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String addressStr = getArgString(args, "address");
        if (addressStr == null) return errorResult("Address required");

        // `count` (optional) NOPs a range of that many consecutive instructions
        // starting at `address`. Absent/<=0 means a single instruction.
        int count = getArgInt(args, "count", 1);
        if (count <= 0) count = 1;

        try {
            Address addr = resolveAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);

            Listing listing = currentProgram.getListing();

            // Walk `count` consecutive instructions to compute the total byte
            // span to NOP. Bail if any address in the range is not an instruction.
            int totalLength = 0;
            Address cursor = addr;
            for (int i = 0; i < count; i++) {
                Instruction instruction = listing.getInstructionAt(cursor);
                if (instruction == null) {
                    return errorResult("No instruction at address: " + cursor.toString());
                }
                int len = instruction.getLength();
                totalLength += len;
                cursor = cursor.add(len);
            }

            // Synthesize the NOP encoding via Ghidra's assembler so we get the
            // correct, language- and endianness-specific bytes (0x00 is NOT a
            // valid NOP on ARM/AARCH64/etc.). assembleLine derives disassembly
            // context from the program, so ARM-vs-THUMB mode is resolved for us.
            Assembler asm;
            try {
                asm = Assemblers.getAssembler(currentProgram);
            } catch (Exception e) {
                return errorResult("Cannot synthesize a NOP for processor "
                    + currentProgram.getLanguage().getProcessor()
                    + ": no assembler available (" + e.getMessage() + ")");
            }

            // SLEIGH assembler grammars are case-sensitive; some (e.g. x86)
            // expect the uppercase mnemonic. Try "NOP" first, then "nop".
            byte[] nop;
            try {
                nop = asm.assembleLine(addr, "NOP");
            } catch (Exception upper) {
                try {
                    nop = asm.assembleLine(addr, "nop");
                } catch (Exception lower) {
                    return errorResult("Cannot synthesize a NOP for processor "
                        + currentProgram.getLanguage().getProcessor()
                        + ": assembler produced no 'nop' encoding (" + lower.getMessage() + ")");
                }
            }
            if (nop == null || nop.length == 0) {
                return errorResult("Cannot synthesize a NOP for processor "
                    + currentProgram.getLanguage().getProcessor()
                    + ": assembler produced an empty 'nop' encoding");
            }

            int nopLen = nop.length;
            // The NOP must tile the cleared span exactly; a leftover partial slot
            // would leave an overlapping/invalid instruction behind.
            if (totalLength % nopLen != 0) {
                return errorResult("Cannot NOP " + totalLength + " bytes with a "
                    + nopLen + "-byte NOP: span is not a whole multiple of the NOP length");
            }

            byte[] nopBytes = new byte[totalLength];
            for (int i = 0; i < totalLength; i += nopLen) {
                System.arraycopy(nop, 0, nopBytes, i, nopLen);
            }

            Memory memory = currentProgram.getMemory();
            int txId = currentProgram.startTransaction("NOP instruction");
            try {
                // Clear the existing instructions, write the NOP bytes, then
                // re-disassemble the span so the listing reflects the NOPs.
                Address endAddr = addr.add(totalLength - 1);
                listing.clearCodeUnits(addr, endAddr, false);
                memory.setBytes(addr, nopBytes);
                ghidra.app.cmd.disassemble.DisassembleCommand disCmd =
                    new ghidra.app.cmd.disassemble.DisassembleCommand(addr, null, true);
                disCmd.applyTo(currentProgram, monitor);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "nopped");
            result.addProperty("address", addr.toString());
            result.addProperty("bytes", totalLength);
            result.addProperty("instructions", count);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to NOP instruction: " + e.getMessage());
        }
    }

    private JsonObject handlePatchExport(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String outputPath = getArgString(args, "output");
        if (outputPath == null || outputPath.isEmpty()) {
            return errorResult("Output path required");
        }

        try {
            // Use reflection to access BinaryExporter which may not always be available.
            // The base Exporter.export() declares its second parameter as DomainObject
            // (not Program), and the exact signature has drifted across Ghidra versions,
            // so resolve the method by name + 4-arg arity rather than exact param types
            // (a hardcoded Program.class lookup throws NoSuchMethodException on Ghidra 12).
            Class<?> exporterClass = Class.forName("ghidra.app.util.exporter.BinaryExporter");
            Object exporter = exporterClass.getDeclaredConstructor().newInstance();

            java.lang.reflect.Method exportMethod = null;
            for (java.lang.reflect.Method m : exporterClass.getMethods()) {
                if (m.getName().equals("export") && m.getParameterCount() == 4) {
                    exportMethod = m;
                    break;
                }
            }
            if (exportMethod == null) {
                return errorResult(
                    "BinaryExporter.export(File, DomainObject, AddressSetView, TaskMonitor) not found");
            }

            File outputFile = new File(outputPath);
            TaskMonitor mon = new ConsoleTaskMonitor();
            Object ret = exportMethod.invoke(exporter, outputFile, currentProgram, null, mon);
            // Exporter.export returns a boolean; false means the export failed
            // and no usable file was written.
            if (ret instanceof Boolean && !((Boolean) ret)) {
                return errorResult("Failed to export binary to " + outputPath);
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "exported");
            result.addProperty("output", outputPath);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to export binary: " + e.getMessage());
        }
    }

    // --- Disasm Handler ---

    private JsonObject handleDisasm(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String addressStr = getArgString(args, "address");
        int count = getArgInt(args, "count", 10);

        if (addressStr == null || addressStr.isEmpty()) {
            return errorResult("Address required");
        }

        try {
            // Use resolveAddress which handles 0x prefix and symbol lookup
            Address addr = resolveAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);

            Listing listing = currentProgram.getListing();
            Instruction instruction = listing.getInstructionAt(addr);

            // If no instruction at exact address, try containing instruction (mid-instruction)
            if (instruction == null) {
                instruction = listing.getInstructionContaining(addr);
            }

            // If still null, try starting from containing function's entry point
            if (instruction == null) {
                Function func = currentProgram.getFunctionManager().getFunctionContaining(addr);
                if (func != null) {
                    instruction = listing.getInstructionAt(func.getEntryPoint());
                }
            }

            if (instruction == null) {
                return errorResult("No instruction at address " + addressStr +
                    ". Address may be data or unanalyzed code.");
            }

            JsonArray results = new JsonArray();
            Instruction current = instruction;

            for (int i = 0; i < count && current != null; i++) {
                Address instrAddr = current.getAddress();
                byte[] byteArray = current.getBytes();
                StringBuilder bytesHex = new StringBuilder();
                for (byte b : byteArray) {
                    bytesHex.append(String.format("%02x", b & 0xff));
                }

                String mnemonic = current.getMnemonicString();
                JsonArray operands = new JsonArray();
                int numOperands = current.getNumOperands();
                for (int j = 0; j < numOperands; j++) {
                    operands.add(new JsonPrimitive(current.getDefaultOperandRepresentation(j)));
                }

                JsonObject instrData = new JsonObject();
                instrData.addProperty("address", instrAddr.toString());
                instrData.addProperty("bytes", bytesHex.toString());
                instrData.addProperty("mnemonic", mnemonic);
                instrData.add("operands", operands);
                results.add(instrData);

                current = current.getNext();
            }

            JsonObject result = new JsonObject();
            result.add("instructions", results);
            result.addProperty("count", results.size());
            return result;
        } catch (Exception e) {
            return errorResult("Failed to disassemble: " + e.getMessage());
        }
    }

    // --- Stats Handler ---

    private JsonObject handleStats() {
        if (currentProgram == null) return errorResult("No program loaded");

        try {
            FunctionManager fm = currentProgram.getFunctionManager();
            SymbolTable symbolTable = currentProgram.getSymbolTable();
            Memory memory = currentProgram.getMemory();
            DataTypeManager dtm = currentProgram.getDataTypeManager();
            Listing listing = currentProgram.getListing();

            int functionCount = fm.getFunctionCount();

            int symbolCount = 0;
            SymbolIterator symIter = symbolTable.getAllSymbols(true);
            while (symIter.hasNext()) { symIter.next(); symbolCount++; }

            int stringCount = 0;
            DataIterator dataIter = listing.getDefinedData(true);
            while (dataIter.hasNext()) {
                if (dataIter.next().hasStringValue()) stringCount++;
            }

            long memorySize = 0;
            int sectionCount = 0;
            for (MemoryBlock block : memory.getBlocks()) {
                memorySize += block.getSize();
                sectionCount++;
            }

            int importCount = 0;
            SymbolIterator extSyms = symbolTable.getExternalSymbols();
            while (extSyms.hasNext()) { extSyms.next(); importCount++; }

            int exportCount = 0;
            ghidra.program.model.address.AddressIterator epIter = symbolTable.getExternalEntryPointIterator();
            while (epIter.hasNext()) { epIter.next(); exportCount++; }

            int dataTypeCount = dtm.getDataTypeCount(false);

            int instructionCount = 0;
            InstructionIterator instrIter = listing.getInstructions(true);
            while (instrIter.hasNext()) { instrIter.next(); instructionCount++; }

            JsonObject stats = new JsonObject();
            stats.addProperty("functions", functionCount);
            stats.addProperty("symbols", symbolCount);
            stats.addProperty("strings", stringCount);
            stats.addProperty("imports", importCount);
            stats.addProperty("exports", exportCount);
            stats.addProperty("memory_size", memorySize);
            stats.addProperty("sections", sectionCount);
            stats.addProperty("data_types", dataTypeCount);
            stats.addProperty("instructions", instructionCount);
            stats.addProperty("program_name", currentProgram.getName());
            stats.addProperty("executable_format", currentProgram.getExecutableFormat());
            String compiler = currentProgram.getCompiler();
            stats.addProperty("compiler", (compiler != null && !compiler.isEmpty()) ? compiler : "Unknown");

            JsonObject result = new JsonObject();
            result.add("stats", stats);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to gather statistics: " + e.getMessage());
        }
    }

    // --- Script Handlers ---

    private JsonObject handleScriptRun(JsonObject args) {
        String scriptPath = getArgString(args, "path");
        if (scriptPath == null) return errorResult("Script path required");

        try {
            File scriptFile = new File(scriptPath);
            if (!scriptFile.exists()) return errorResult("Script not found: " + scriptPath);

            // Forward any script arguments from the `args` wire key so they
            // reach the script via GhidraScript.getScriptArgs().
            String[] scriptArgs = new String[0];
            if (args != null && args.has("args") && args.get("args").isJsonArray()) {
                JsonArray argsArr = args.getAsJsonArray("args");
                scriptArgs = new String[argsArr.size()];
                for (int i = 0; i < argsArr.size(); i++) {
                    scriptArgs[i] = argsArr.get(i).getAsString();
                }
            }

            // Use GhidraScript's runScript method, honoring script arguments.
            runScript(scriptPath, scriptArgs);

            JsonObject result = new JsonObject();
            result.addProperty("status", "executed");
            result.addProperty("script", scriptPath);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to run script: " + e.getMessage());
        }
    }

    private JsonObject handleScriptJava(JsonObject args) {
        return errorResult("Inline Java execution not supported in bridge mode");
    }

    private JsonObject handleScriptPython(JsonObject args) {
        return errorResult("Python execution not available (Java bridge replaces Python bridge)");
    }

    private JsonObject handleScriptList() {
        try {
            JsonArray scripts = new JsonArray();

            // List scripts from Ghidra's script directories
            Class<?> utilClass = Class.forName("ghidra.app.script.GhidraScriptUtil");
            java.lang.reflect.Method getDirs = utilClass.getMethod("getScriptSourceDirectories");
            Object dirs = getDirs.invoke(null);

            if (dirs instanceof Iterable) {
                for (Object dirObj : (Iterable<?>) dirs) {
                    File dir = new File(dirObj.toString());
                    if (dir.exists() && dir.isDirectory()) {
                        for (File f : dir.listFiles()) {
                            if (f.getName().endsWith(".py") || f.getName().endsWith(".java")) {
                                JsonObject scriptObj = new JsonObject();
                                scriptObj.addProperty("name", f.getName());
                                scriptObj.addProperty("path", f.getAbsolutePath());
                                scriptObj.addProperty("type", f.getName().endsWith(".py") ? "python" : "java");
                                scripts.add(scriptObj);
                            }
                        }
                    }
                }
            }

            JsonObject result = new JsonObject();
            result.add("scripts", scripts);
            result.addProperty("count", scripts.size());
            return result;
        } catch (Exception e) {
            return errorResult("Failed to list scripts: " + e.getMessage());
        }
    }

    // --- Batch Handler ---

    private JsonObject handleBatch(JsonObject args) {
        // Batch operations are handled by the Rust side, not the bridge directly
        return errorResult("Batch operations are handled by the CLI, not via bridge script");
    }

    // --- Batch Mutation Handlers ---

    /** The most items one batch mutation command accepts. */
    private static final int MAX_BATCH_ITEMS = 100000;

    /**
     * Read the {@code items} array of a batch mutation request.
     *
     * @throws IllegalArgumentException when it is missing, not an array, or
     *         longer than {@link #MAX_BATCH_ITEMS}
     */
    private JsonArray batchItems(JsonObject args) {
        // the items must be present and an array
        if (args == null || !args.has("items") || !args.get("items").isJsonArray()) {
            throw new IllegalArgumentException("items (an array) required");
        }
        JsonArray items = args.getAsJsonArray("items");
        // a bounded batch keeps one transaction and one reply a sane size
        if (items.size() > MAX_BATCH_ITEMS) {
            throw new IllegalArgumentException("a batch takes at most " + MAX_BATCH_ITEMS
                + " items, not " + items.size());
        }
        return items;
    }

    /** Read one string field of a batch item, or null when it is absent. */
    private String batchItemString(JsonElement item, String key) {
        // only object items carry fields
        if (item == null || !item.isJsonObject()) return null;
        return getArgString(item.getAsJsonObject(), key);
    }

    /** Build the result row of one batch item. */
    private JsonObject batchItemResult(int index, String status, String address, String error) {
        // every row names its item and what happened to it
        JsonObject row = new JsonObject();
        row.addProperty("index", index);
        row.addProperty("status", status);
        if (address != null) row.addProperty("address", address);
        if (error != null) row.addProperty("error", error);
        return row;
    }

    /**
     * Build the result row of a batch rename, noting the applied name when it
     * differs from the requested one.
     */
    private JsonObject batchRenameResult(int index, String status, String address,
            String requested, String applied) {
        // a name with characters Ghidra refuses was applied in its replaced form
        JsonObject row = batchItemResult(index, status, address, null);
        if (!applied.equals(requested)) row.addProperty("name", applied);
        return row;
    }

    /** Applies one item of a batch mutation and returns its result row. */
    private interface BatchItemHandler {
        JsonObject apply(int index, JsonElement item);
    }

    /**
     * Apply one batch's items inside a single transaction and gather their rows.
     *
     * Each item is applied in order, so a later item sees an earlier item's
     * change. An item that fails reports why and leaves the rest of the batch
     * applying; the transaction commits whatever the items changed. The
     * dispatcher's auto-save then saves the program once for the whole batch.
     */
    private JsonObject applyBatch(String label, JsonArray items, BatchItemHandler handler) {
        JsonArray results = new JsonArray();
        int txId = currentProgram.startTransaction(label);
        boolean commit = false;
        try {
            // each handler catches its own item's failures
            for (int i = 0; i < items.size(); i++) {
                results.add(handler.apply(i, items.get(i)));
            }
            commit = true;
        } finally {
            currentProgram.endTransaction(txId, commit);
        }
        JsonObject result = new JsonObject();
        result.add("results", results);
        return result;
    }

    /**
     * The function whose entry point a symbol named {@code name} marks, or
     * null when no function is named that.
     *
     * Looks names up through the symbol table's name index rather than
     * scanning every function.
     */
    private Function batchFunctionNamed(FunctionManager fm, SymbolTable symbolTable, String name) {
        // the first function symbol carrying the name
        SymbolIterator named = symbolTable.getSymbols(name);
        while (named.hasNext()) {
            Symbol symbol = named.next();
            if (symbol.getSymbolType() == SymbolType.FUNCTION) {
                Function func = fm.getFunctionAt(symbol.getAddress());
                if (func != null) return func;
            }
        }
        return null;
    }

    /**
     * Rename many functions in one call.
     *
     * Each item is {@code {old_name, new_name}}. {@code old_name} is an
     * address, {@code FUN_<hex>} locator, or name, and must resolve to a
     * function's entry point: an address inside a function body fails rather
     * than renaming the function around it, and a name that also reads as hex
     * still finds the function it names. An item whose function already
     * has the new name is {@code unchanged}; one whose new name another
     * function in its namespace holds fails. A new name with characters Ghidra refuses (such
     * as the spaces in Go generic instantiations) is applied with each one
     * replaced by an underscore, as Ghidra's own analyzers name them, and the
     * row reports the applied name.
     */
    private JsonObject handleRenameFunctionBatch(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        JsonArray items;
        try {
            items = batchItems(args);
        } catch (IllegalArgumentException e) {
            return errorResult(e.getMessage());
        }
        FunctionManager fm = currentProgram.getFunctionManager();
        SymbolTable symbolTable = currentProgram.getSymbolTable();
        return applyBatch("Batch rename functions", items, (index, item) -> {
            try {
                String oldTarget = batchItemString(item, "old_name");
                String newName = batchItemString(item, "new_name");
                if (oldTarget == null || newName == null || oldTarget.isEmpty() || newName.isEmpty()) {
                    return batchItemResult(index, "failed", null, "old_name and new_name required");
                }
                // the target must name a function's entry point, by address or by name
                Address addr = resolveAddress(oldTarget);
                Function func = addr == null ? null : fm.getFunctionAt(addr);
                // a name that also reads as hex (such as "fade") still finds its function
                if (func == null) {
                    func = batchFunctionNamed(fm, symbolTable, oldTarget);
                }
                if (func == null && addr == null) {
                    return batchItemResult(index, "failed", null,
                        "no function is named '" + oldTarget + "'");
                }
                if (func == null) {
                    Function around = fm.getFunctionContaining(addr);
                    String reason = around == null
                        ? "no function starts at " + addr
                        : "no function starts at " + addr + "; it is inside " + around.getName()
                            + " (at " + around.getEntryPoint() + ")";
                    return batchItemResult(index, "failed", addr.toString(), reason);
                }
                String address = func.getEntryPoint().toString();
                // characters Ghidra refuses become underscores, as its analyzers name them
                String applied = SymbolUtilities.replaceInvalidChars(newName, true);
                // a function already carrying the new name needs nothing
                if (func.getName().equals(applied)) {
                    return batchRenameResult(index, "unchanged", address, newName, applied);
                }
                // a new name another function in the same namespace holds is refused
                for (Symbol other : symbolTable.getSymbols(applied, func.getParentNamespace())) {
                    if (other.getSymbolType() == SymbolType.FUNCTION
                            && !other.getAddress().equals(func.getEntryPoint())) {
                        return batchItemResult(index, "failed", address, "'" + applied
                            + "' already names a different function (at " + other.getAddress()
                            + ") than '" + oldTarget + "' (at " + address + ")");
                    }
                }
                func.setName(applied, SourceType.USER_DEFINED);
                return batchRenameResult(index, "renamed", address, newName, applied);
            } catch (Exception e) {
                return batchItemResult(index, "failed", null, "Failed to rename function: " + e.getMessage());
            }
        });
    }

    /**
     * Rename many symbols in one call.
     *
     * Each item is {@code {old_name, new_name}}. Like {@code symbol_rename},
     * every symbol named {@code old_name} is renamed; an address (or
     * {@code FUN_<hex>}-style locator) that no symbol is named after targets
     * the primary symbol there. An item whose symbols already have the new
     * name is {@code unchanged}; one whose new name another symbol holds fails.
     * Characters Ghidra refuses in the new name become underscores, and the
     * row reports the applied name.
     */
    private JsonObject handleSymbolRenameBatch(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        JsonArray items;
        try {
            items = batchItems(args);
        } catch (IllegalArgumentException e) {
            return errorResult(e.getMessage());
        }
        SymbolTable symbolTable = currentProgram.getSymbolTable();
        return applyBatch("Batch rename symbols", items, (index, item) -> {
            try {
                String oldName = batchItemString(item, "old_name");
                String newName = batchItemString(item, "new_name");
                if (oldName == null || newName == null || oldName.isEmpty() || newName.isEmpty()) {
                    return batchItemResult(index, "failed", null, "old_name and new_name required");
                }
                // the symbols named old_name, else the primary symbol at its address
                List<Symbol> targets = new ArrayList<>();
                SymbolIterator named = symbolTable.getSymbols(oldName);
                while (named.hasNext()) {
                    targets.add(named.next());
                }
                if (targets.isEmpty()) {
                    Address addr = resolveAddress(oldName);
                    Symbol primary = addr == null ? null : symbolTable.getPrimarySymbol(addr);
                    if (primary != null) targets.add(primary);
                }
                if (targets.isEmpty()) {
                    return batchItemResult(index, "failed", null, "no symbol is named '" + oldName + "'");
                }
                String address = targets.get(0).getAddress().toString();
                // characters Ghidra refuses become underscores, as its analyzers name them
                String applied = SymbolUtilities.replaceInvalidChars(newName, true);
                // symbols already carrying the new name need nothing
                boolean inPlace = true;
                for (Symbol s : targets) {
                    inPlace &= s.getName().equals(applied);
                }
                if (inPlace) {
                    return batchRenameResult(index, "unchanged", address, newName, applied);
                }
                // a new name another symbol holds is refused
                SymbolIterator holders = symbolTable.getSymbols(applied);
                while (holders.hasNext()) {
                    Symbol other = holders.next();
                    if (!targets.contains(other)) {
                        return batchItemResult(index, "failed", address, "'" + applied
                            + "' already names a different symbol (at " + other.getAddress()
                            + ") than '" + oldName + "' (at " + address + ")");
                    }
                }
                for (Symbol s : targets) {
                    s.setName(applied, SourceType.USER_DEFINED);
                }
                return batchRenameResult(index, "renamed", address, newName, applied);
            } catch (Exception e) {
                return batchItemResult(index, "failed", null, "Failed to rename symbol: " + e.getMessage());
            }
        });
    }

    /**
     * Set many comments in one call.
     *
     * Each item is {@code {address, text, type?}} with {@code type} one of
     * EOL (the default), PRE, POST, PLATE, or REPEATABLE. The address may be
     * an address, {@code FUN_<hex>} locator, or name. An item whose comment
     * already reads the same text is {@code unchanged}.
     */
    private JsonObject handleCommentSetBatch(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");
        JsonArray items;
        try {
            items = batchItems(args);
        } catch (IllegalArgumentException e) {
            return errorResult(e.getMessage());
        }
        Listing listing = currentProgram.getListing();
        Set<String> validTypes = new HashSet<>(Arrays.asList("EOL", "PRE", "POST", "PLATE", "REPEATABLE"));
        return applyBatch("Batch set comments", items, (index, item) -> {
            try {
                String addressStr = batchItemString(item, "address");
                String text = batchItemString(item, "text");
                String typeStr = batchItemString(item, "type");
                if (typeStr == null) typeStr = batchItemString(item, "comment_type");
                if (typeStr == null) typeStr = "EOL";
                if (addressStr == null || addressStr.isEmpty() || text == null) {
                    return batchItemResult(index, "failed", null, "address and text required");
                }
                if (!validTypes.contains(typeStr.toUpperCase())) {
                    return batchItemResult(index, "failed", null, "Invalid comment type: " + typeStr
                        + ". Must be one of: EOL, PRE, POST, PLATE, REPEATABLE");
                }
                Address addr = resolveAddress(addressStr);
                if (addr == null) {
                    return batchItemResult(index, "failed", null, "Invalid address: " + addressStr);
                }
                int commentType = resolveCommentType(typeStr);
                // a comment already reading the same text needs nothing
                if (text.equals(listing.getComment(commentType, addr))) {
                    return batchItemResult(index, "unchanged", addr.toString(), null);
                }
                listing.setComment(addr, commentType, text);
                return batchItemResult(index, "set", addr.toString(), null);
            } catch (Exception e) {
                return batchItemResult(index, "failed", null, "Failed to set comment: " + e.getMessage());
            }
        });
    }

    // --- Memory Read Handler ---

    private JsonObject handleReadMemory(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String addrStr = getArgString(args, "address");
        if (addrStr == null) return errorResult("Address required");

        int size = 200;
        if (args != null && args.has("size")) {
            size = args.get("size").getAsInt();
        }

        try {
            ghidra.program.model.mem.Memory mem = currentProgram.getMemory();

            // Resolve the base with the canonical parser so symbol names,
            // FUN_<hex>, named-hex, and non-default address spaces all work.
            Address baseAddr = resolveAddress(addrStr);
            if (baseAddr == null) {
                return errorResult("Invalid address: " + addrStr);
            }

            // Read bytes
            byte[] bytes = new byte[size];
            int bytesRead = mem.getBytes(baseAddr, bytes);

            // Build hex string
            StringBuilder hexStr = new StringBuilder();
            for (int i = 0; i < bytesRead; i++) {
                hexStr.append(String.format("%02x", bytes[i] & 0xFF));
            }

            // Interpret as an array of pointers using the program's real pointer
            // size and endianness, so 32-bit and big-endian programs decode
            // correctly rather than assuming 8-byte little-endian.
            int ptrSize = currentProgram.getDefaultPointerSize();
            if (ptrSize <= 0 || ptrSize > 8) ptrSize = 8;
            boolean bigEndian = currentProgram.getLanguage().isBigEndian();

            JsonArray pointers = new JsonArray();
            for (int i = 0; i + ptrSize <= bytesRead; i += ptrSize) {
                long val = 0;
                for (int j = 0; j < ptrSize; j++) {
                    int shift = bigEndian ? (8 * (ptrSize - 1 - j)) : (8 * j);
                    val |= ((long)(bytes[i + j] & 0xFF)) << shift;
                }
                Address ptrAddr = baseAddr.add(i);
                JsonObject ptrObj = new JsonObject();
                ptrObj.addProperty("offset", i);
                ptrObj.addProperty("address", ptrAddr.toString());
                ptrObj.addProperty("value", String.format("0x%0" + (ptrSize * 2) + "x", val));

                // Annotate the value with a function name when it points at a
                // real function entry, guarded by memory.contains so it works
                // for any architecture and image base.
                try {
                    Address funcAddr = baseAddr.getNewAddress(val);
                    if (mem.contains(funcAddr)) {
                        ghidra.program.model.listing.Function func =
                            currentProgram.getFunctionManager().getFunctionAt(funcAddr);
                        if (func != null) {
                            ptrObj.addProperty("function", func.getName());
                        }
                    }
                } catch (Exception ignore) {
                    // value is not a representable address in this space
                }

                pointers.add(ptrObj);
            }

            JsonObject result = new JsonObject();
            result.addProperty("address", baseAddr.toString());
            result.addProperty("size", bytesRead);
            result.addProperty("hex", hexStr.toString());
            result.add("pointers", pointers);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to read memory: " + e.getMessage());
        }
    }

    // Write raw bytes at an address. Mirrors handlePatchBytes but reads the hex
    // from the "bytes" key (the key the `memory write` CLI/facade sends).
    private JsonObject handleWriteMemory(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String addressStr = getArgString(args, "address");
        String hexData = getArgString(args, "bytes");
        if (addressStr == null || hexData == null) {
            return errorResult("address and bytes required");
        }

        try {
            Address addr = currentProgram.getAddressFactory().getAddress(addressStr);
            if (addr == null) return errorResult("Invalid address: " + addressStr);

            String hexClean = hexData.replace("0x", "").replace(" ", "");
            if (hexClean.isEmpty() || hexClean.length() % 2 != 0) {
                return errorResult("Invalid hex bytes (need even-length hex): " + hexData);
            }
            byte[] data = new byte[hexClean.length() / 2];
            for (int i = 0; i < data.length; i++) {
                try {
                    data[i] = (byte) Integer.parseInt(hexClean.substring(i * 2, i * 2 + 2), 16);
                } catch (NumberFormatException nfe) {
                    return errorResult("Invalid hex byte at offset " + i + ": "
                        + hexClean.substring(i * 2, i * 2 + 2));
                }
            }

            Memory memory = currentProgram.getMemory();
            Listing listing = currentProgram.getListing();
            int txId = currentProgram.startTransaction("Write memory");
            try {
                // Clear existing instructions/data so setBytes doesn't conflict
                Address endAddr = addr.add(data.length - 1);
                listing.clearCodeUnits(addr, endAddr, false);
                memory.setBytes(addr, data);
                currentProgram.endTransaction(txId, true);
            } catch (Exception e) {
                currentProgram.endTransaction(txId, false);
                throw e;
            }

            JsonObject result = new JsonObject();
            result.addProperty("status", "written");
            result.addProperty("address", addr.toString());
            result.addProperty("bytes", data.length);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to write memory: " + e.getMessage());
        }
    }

    // Search memory for a byte pattern or literal string. A pattern that is
    // even-length and all-hex is interpreted as raw bytes; otherwise it is
    // searched as UTF-8 text. Reports the full match "total" alongside a capped
    // "results" list so callers can tell a partial result from a complete one.
    private JsonObject handleSearchMemory(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        String pattern = getArgString(args, "pattern");
        if (pattern == null || pattern.isEmpty()) return errorResult("pattern required");

        final int CAP = 100;
        try {
            byte[] searchBytes;
            String stripped = pattern.replace("0x", "").replace(" ", "");
            boolean looksHex = stripped.length() >= 2 && stripped.length() % 2 == 0
                               && stripped.matches("[0-9a-fA-F]+");
            if (looksHex) {
                searchBytes = new byte[stripped.length() / 2];
                for (int i = 0; i < searchBytes.length; i++) {
                    searchBytes[i] = (byte) Integer.parseInt(stripped.substring(i * 2, i * 2 + 2), 16);
                }
            } else {
                searchBytes = pattern.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            }

            Memory memory = currentProgram.getMemory();
            JsonArray results = new JsonArray();
            int total = 0;
            Address addr = memory.getMinAddress();
            while (addr != null) {
                Address found = memory.findBytes(addr, searchBytes, null, true, monitor);
                if (found == null) break;
                total++;
                if (results.size() < CAP) {
                    JsonObject item = new JsonObject();
                    item.addProperty("address", found.toString());
                    results.add(item);
                }
                addr = found.add(1);
            }

            JsonObject result = new JsonObject();
            result.add("results", results);
            result.addProperty("count", results.size());
            result.addProperty("total", total);
            result.addProperty("interpreted_as", looksHex ? "hex" : "string");
            if (total > results.size()) result.addProperty("truncated", true);
            return result;
        } catch (Exception e) {
            return errorResult("Failed to search memory: " + e.getMessage());
        }
    }

    // --- Emulation (p-code) ---

    /**
     * Emulate a function (or raw entry address) in Ghidra's p-code emulator
     * and report the strings the emulated code wrote.
     *
     * Read-only by design: the emulator keeps its own byte state so the
     * program database is never touched (the command is deliberately NOT in
     * MUTATING_COMMANDS), and the userop library is explicitly empty so any
     * CALLOTHER (syscall, cpuid, AES-NI, ...) faults the run with
     * unimplemented_op instead of being simulated (fail-closed).
     */
    private JsonObject handleEmulate(JsonObject args) {
        if (currentProgram == null) return errorResult("No program loaded");

        // resolve the entry through the canonical parser (symbol, 0xaddr, FUN_<hex>)
        String entryStr = getArgString(args, "entry");
        if (entryStr == null || entryStr.isEmpty()) return errorResult("entry required");
        Address entry = resolveAddress(entryStr);
        if (entry == null) return errorResult("Could not resolve entry: " + entryStr);

        try {
            // the driver owns every budget and safety control for the run
            EmulationDriver driver = new EmulationDriver(currentProgram, entry, args);
            return driver.run();
        } catch (IllegalArgumentException e) {
            // request-shape problems (bad register name, oversized buffer, ...)
            return errorResult(e.getMessage());
        } catch (Exception e) {
            return errorResult("Emulation failed: " + e.getMessage());
        }
    }

    /**
     * One budgeted p-code emulation run over a program.
     *
     * Static (no GhidraScript state): everything comes in via the constructor.
     * Safety controls, all enforced here in the driver:
     * instruction fuel, per-address revisit cap, wall-clock deadline, a
     * total-written-bytes ceiling, bounded/sanitized string extraction, and an
     * explicitly empty userop library (unimplemented ops fault the run).
     */
    private static class EmulationDriver {
        // budget defaults and hard caps (requests clamp to these)
        private static final long FUEL_DEFAULT = 20_000L;
        private static final long FUEL_MAX = 200_000L;
        private static final long TIMEOUT_SECS_DEFAULT = 10L;
        private static final long TIMEOUT_SECS_MAX = 60L;
        private static final int REVISIT_CAP = 300;
        private static final long REVISIT_CAP_MAX = 20_000L;
        private static final int MAX_ARGS = 32;
        private static final long WRITE_BYTES_MAX = 5L * 1024 * 1024;
        private static final int MAX_STRINGS = 64;
        private static final int MIN_STRING_LEN = 4;
        private static final int MAX_STRING_LEN = 2048;
        private static final long IMAGE_BYTES_MAX = 100L * 1024 * 1024;
        private static final int STACK_SIZE = 0x10000;
        private static final int MAX_BUFFERS = 8;
        private static final long BUFFER_BYTES_MAX = 5L * 1024 * 1024;
        private static final int MAX_WRITE_RANGES = 4096;
        private static final int MAX_REPORTED_WRITES = 256;
        private static final long MAX_SCAN_BYTES = 1L * 1024 * 1024;

        /** The program whose image is emulated (never written). */
        private final Program program;
        /** The resolved entry address execution starts at. */
        private final Address entry;
        /** The program's language (SLEIGH spec driving the emulator). */
        private final Language lang;
        /** The space written strings are tracked and scanned in. */
        private final AddressSpace space;
        /** True when the language is big-endian (byte conversion flag). */
        private final boolean bigEndian;

        // clamped budgets for this run
        private final long fuel;
        private final long timeoutSecs;
        private final long maxWriteBytes;
        private final int maxStrings;
        /** Per-address loop-iteration budget for this run. */
        private final long revisitCap;

        // request inputs
        private final JsonObject registersArg;
        private final JsonArray argsArg;
        private final JsonArray buffersArg;

        // write tracking state (armed only after setup writes are done)
        private boolean armed = false;
        private final TreeMap<Long, Long> writes = new TreeMap<>();
        private long writeBytesTotal = 0;
        private boolean ceilingHit = false;
        private boolean rangesOverflowed = false;
        /** True when the string cap silently dropped a recovered run. */
        private boolean stringsDropped = false;
        /** True when the scan budget clipped a written range mid-read. */
        private boolean scanClipped = false;

        // output accumulators
        private final JsonArray strings = new JsonArray();
        private final Set<String> seenStrings = new LinkedHashSet<>();
        private final List<String> truncationNotes = new ArrayList<>();

        /**
         * Parse and clamp the request against the hard caps.
         *
         * @param program the current program
         * @param entry the resolved entry address
         * @param args the raw request arguments
         */
        EmulationDriver(Program program, Address entry, JsonObject args) {
            this.program = program;
            this.entry = entry;
            this.lang = program.getLanguage();
            this.space = lang.getDefaultSpace();
            this.bigEndian = lang.isBigEndian();
            // clamp every budget into its allowed window
            this.fuel = clamp(getLong(args, "fuel", FUEL_DEFAULT), 1, FUEL_MAX);
            this.timeoutSecs = clamp(getLong(args, "timeout_secs", TIMEOUT_SECS_DEFAULT), 1, TIMEOUT_SECS_MAX);
            this.maxWriteBytes = clamp(getLong(args, "max_write_bytes", WRITE_BYTES_MAX), 1, WRITE_BYTES_MAX);
            this.maxStrings = (int) clamp(getLong(args, "max_strings", MAX_STRINGS), 1, MAX_STRINGS);
            this.revisitCap = clamp(getLong(args, "revisit_cap", REVISIT_CAP), 1, REVISIT_CAP_MAX);
            this.registersArg = args.has("registers") && args.get("registers").isJsonObject()
                ? args.getAsJsonObject("registers") : new JsonObject();
            this.argsArg = args.has("args") && args.get("args").isJsonArray()
                ? args.getAsJsonArray("args") : new JsonArray();
            this.buffersArg = args.has("buffers") && args.get("buffers").isJsonArray()
                ? args.getAsJsonArray("buffers") : new JsonArray();
        }

        /** Clamp a value into an inclusive window. */
        private static long clamp(long value, long min, long max) {
            return Math.max(min, Math.min(max, value));
        }

        /** Read a long argument that may be a number or a decimal/hex string. */
        private static long getLong(JsonObject args, String key, long defaultVal) {
            if (args == null || !args.has(key) || args.get(key).isJsonNull()) return defaultVal;
            JsonElement el = args.get(key);
            if (el.getAsJsonPrimitive().isNumber()) return el.getAsLong();
            String s = el.getAsString().trim();
            if (s.toLowerCase().startsWith("0x")) return Long.parseUnsignedLong(s.substring(2), 16);
            return Long.parseLong(s);
        }

        /** Parse an address string as hex, with or without a 0x prefix. */
        private static long parseHexAddress(String text) {
            String s = text.trim().toLowerCase();
            if (s.startsWith("0x")) s = s.substring(2);
            return Long.parseUnsignedLong(s, 16);
        }

        /** Decode a hex string (optionally 0x-prefixed) into bytes. */
        private static byte[] decodeHex(String hex) {
            String stripped = hex.replace("0x", "").replace(" ", "");
            if (stripped.length() % 2 != 0 || !stripped.matches("[0-9a-fA-F]*")) {
                throw new IllegalArgumentException("buffer bytes_hex is not valid hex");
            }
            byte[] out = new byte[stripped.length() / 2];
            for (int i = 0; i < out.length; i++) {
                out[i] = (byte) Integer.parseInt(stripped.substring(i * 2, i * 2 + 2), 16);
            }
            return out;
        }

        /**
         * Record one concrete memory write from the emulator.
         *
         * Only fires once armed (so image/stack/arg setup is not counted) and
         * only for loaded-memory writes in the tracked space (registers and
         * unique space are the thread's own scratch, never string output).
         */
        private void recordWrite(Address address, int size) {
            // ignore setup writes and non-memory (register/unique/const) writes
            if (!armed || size <= 0 || !address.getAddressSpace().equals(space)) {
                return;
            }
            // count every byte toward the write ceiling
            writeBytesTotal += size;
            if (writeBytesTotal > maxWriteBytes) {
                ceilingHit = true;
            }
            // coalesce into the sorted interval map unless the range cap is hit
            if (writes.size() >= MAX_WRITE_RANGES) {
                rangesOverflowed = true;
                return;
            }
            long start = address.getOffset();
            long end = start + size;
            if (end < start) {
                // offset wrap at the top of the space; skip rather than corrupt the map
                return;
            }
            // merge with a predecessor range that reaches this write
            Map.Entry<Long, Long> prev = writes.floorEntry(start);
            if (prev != null && prev.getValue() >= start) {
                start = prev.getKey();
                end = Math.max(prev.getValue(), end);
            }
            // swallow every successor range the merged interval now covers
            Map.Entry<Long, Long> next = writes.ceilingEntry(start);
            while (next != null && next.getKey() <= end) {
                end = Math.max(end, next.getValue());
                writes.remove(next.getKey());
                next = writes.ceilingEntry(start);
            }
            writes.put(start, end);
        }

        /** Run the emulation and build the response object. */
        JsonObject run() throws Exception {
            // refuse pathological images instead of ballooning the JVM heap
            long imageBytes = 0;
            for (MemoryBlock block : program.getMemory().getBlocks()) {
                if (block.isInitialized()) imageBytes += block.getSize();
            }
            if (imageBytes > IMAGE_BYTES_MAX) {
                return errorObj("program memory map too large to emulate ("
                    + imageBytes + " initialized bytes > " + IMAGE_BYTES_MAX + ")");
            }

            // the write tracker receives every state write; the delegating
            // defaults route abstract-offset writes into this concrete overload,
            // so overriding only it avoids double counting
            PcodeEmulationCallbacks<byte[]> tracker = new PcodeEmulationCallbacks<byte[]>() {
                @Override
                public <A, U> void dataWritten(PcodeThread<byte[]> thread,
                        PcodeExecutorStatePiece<A, U> piece, Address address, int size, U value) {
                    recordWrite(address, size);
                }
            };

            // fail-closed: force the userop library empty. The 12.x default is
            // a factory lookup, not nil, so this override is what guarantees
            // every CALLOTHER (syscall/cpuid/...) faults instead of running.
            PcodeEmulator emu = new PcodeEmulator(lang, tracker) {
                @Override
                protected PcodeUseropLibrary<byte[]> createUseropLibrary() {
                    return PcodeUseropLibrary.nil();
                }
            };

            // copy the program image into the emulator's own byte state
            EmulatorUtilities.loadProgram(emu, program);
            PcodeExecutorState<byte[]> state = emu.getSharedState();

            // reserve a synthetic stack outside the image and derive the layout
            AddressRange stackRange = EmulatorUtilities.chooseStackRange(program, entry, STACK_SIZE);
            long spOffset = (stackRange.getMaxAddress().getOffset() - 0xFFFL) & ~0xFL;
            long sentinelOffset = stackRange.getMinAddress().getOffset();
            Address sentinel = space.getAddress(sentinelOffset);
            int ptrSize = program.getDefaultPointerSize();
            if (ptrSize <= 0 || ptrSize > 8) ptrSize = 8;

            // place caller buffers (explicit address, or auto in free space)
            AddressSet occupied = new AddressSet(program.getMemory());
            occupied.add(stackRange);
            JsonArray placedBuffers = new JsonArray();
            List<long[]> bufferRanges = new ArrayList<>();
            if (buffersArg.size() > MAX_BUFFERS) {
                return errorObj("too many buffers (max " + MAX_BUFFERS + ")");
            }
            for (JsonElement el : buffersArg) {
                JsonObject buf = el.getAsJsonObject();
                byte[] data = decodeHex(buf.get("bytes_hex").getAsString());
                if (data.length == 0 || data.length > BUFFER_BYTES_MAX) {
                    return errorObj("buffer size must be 1.." + BUFFER_BYTES_MAX + " bytes");
                }
                // explicit placement when given, else first free gap
                Address at;
                if (buf.has("address") && !buf.get("address").isJsonNull()) {
                    // buffer addresses are addresses, never immediates: a bare
                    // string parses as hex, matching the response's own format
                    JsonElement addrEl = buf.get("address");
                    long addrOff = addrEl.getAsJsonPrimitive().isNumber()
                        ? addrEl.getAsLong()
                        : parseHexAddress(addrEl.getAsString());
                    at = space.getAddress(addrOff);
                } else {
                    at = findFree(occupied, data.length);
                }
                state.setConcrete(at, data);
                occupied.add(at, at.add(data.length - 1));
                bufferRanges.add(new long[] { at.getOffset(), data.length });
                JsonObject placed = new JsonObject();
                placed.addProperty("address", at.toString());
                placed.addProperty("size", data.length);
                placedBuffers.add(placed);
            }

            // write the sentinel return address at [SP]
            state.setConcrete(space.getAddress(spOffset),
                Utils.longToBytes(sentinelOffset, ptrSize, bigEndian));

            // boot a thread at the entry with default disassembly context
            PcodeThread<byte[]> thread = emu.newThread();
            thread.overrideCounter(entry);
            thread.overrideContextWithDefault();
            thread.reInitialize();
            PcodeExecutorState<byte[]> tstate = thread.getState();

            // point the stack pointer into the synthetic stack
            Register spReg = program.getCompilerSpec().getStackPointer();
            if (spReg == null) {
                return errorObj("language defines no stack pointer; cannot emulate");
            }
            int spSize = (spReg.getBitLength() + 7) / 8;
            tstate.setVar(spReg, Utils.longToBytes(spOffset, spSize, bigEndian));

            // place positional args per calling convention (x86/x64 only)
            if (argsArg.size() > 0) {
                String error = placeArgs(state, tstate, spOffset, ptrSize);
                if (error != null) return errorObj(error);
            }

            // apply caller register overrides last so they always win
            for (String name : registersArg.keySet()) {
                Register reg = resolveRegister(name);
                if (reg == null) return errorObj("unknown register: " + name);
                int size = (reg.getBitLength() + 7) / 8;
                tstate.setVar(reg, Utils.longToBytes(getLong(registersArg, name, 0), size, bigEndian));
            }

            // setup is done: start charging writes to the run
            armed = true;

            // the budgeted step loop; the deadline here is the primary wall
            // clock (the bridge is single-threaded, so a hung run must stop
            // itself -- the Rust read timeout is only the backstop)
            String reason = null;
            String reasonValue = null;
            String stopDetail = null;
            long steps = 0;
            HashMap<Long, Integer> visits = new HashMap<>();
            long deadline = System.nanoTime() + timeoutSecs * 1_000_000_000L;
            while (true) {
                // a popped sentinel means the entry function returned cleanly
                Address pc = thread.getCounter();
                if (pc.equals(sentinel)) {
                    reason = "return_reached";
                    break;
                }
                // budget gates, checked before every instruction
                if (steps >= fuel) {
                    reason = "fuel_exhausted";
                    break;
                }
                if (ceilingHit) {
                    reason = "fuel_exhausted";
                    stopDetail = "write ceiling (" + maxWriteBytes + " bytes) hit";
                    break;
                }
                int seen = visits.merge(pc.getOffset(), 1, Integer::sum);
                if (seen > revisitCap) {
                    reason = "fuel_exhausted";
                    stopDetail = "address revisit cap (" + revisitCap + ") at " + pc;
                    break;
                }
                if (System.nanoTime() > deadline) {
                    reason = "timeout";
                    break;
                }
                // one instruction, with every failure mapped to a stop reason;
                // the executor wraps link/access faults inside a generic
                // PcodeExecutionException, so classify by the cause chain
                try {
                    thread.stepInstruction();
                } catch (PcodeExecutionException e) {
                    Throwable walk = e;
                    reason = "error";
                    reasonValue = e.getMessage();
                    while (walk != null) {
                        if (walk instanceof SleighLinkException) {
                            // fail-closed userop refusal (syscall/cpuid/...)
                            reason = "unimplemented_op";
                            reasonValue = useropName(walk.getMessage());
                            break;
                        }
                        if (walk instanceof AccessPcodeExecutionException) {
                            reason = "unmapped_access";
                            reasonValue = String.valueOf(thread.getCounter());
                            stopDetail = walk.getMessage();
                            break;
                        }
                        if (walk instanceof DecodePcodeExecutionException) {
                            reason = "unmapped_access";
                            reasonValue = String.valueOf(thread.getCounter());
                            stopDetail = "instruction decode failed: " + walk.getMessage();
                            break;
                        }
                        walk = walk.getCause();
                    }
                    break;
                } catch (Exception e) {
                    reason = "error";
                    reasonValue = e.getClass().getSimpleName() + ": " + e.getMessage();
                    break;
                }
                steps++;
            }

            // harvest printable runs from everything the run actually wrote
            extractStrings(state);

            // assemble the response
            JsonObject result = new JsonObject();
            JsonObject stop = new JsonObject();
            // the payload-carrying Rust stop variants require a value member
            if (reasonValue == null && !"return_reached".equals(reason)
                    && !"fuel_exhausted".equals(reason) && !"timeout".equals(reason)) {
                reasonValue = "unknown";
            }
            stop.addProperty("reason", reason);
            if (reasonValue != null) stop.addProperty("value", reasonValue);
            result.add("stop", stop);
            if (stopDetail != null) result.addProperty("stop_detail", stopDetail);
            result.addProperty("steps", steps);
            result.add("strings", strings);
            // report the first coalesced write ranges (bounded)
            JsonArray writesOut = new JsonArray();
            for (Map.Entry<Long, Long> range : writes.entrySet()) {
                if (writesOut.size() >= MAX_REPORTED_WRITES) {
                    truncationNotes.add("write ranges capped at " + MAX_REPORTED_WRITES);
                    break;
                }
                JsonObject w = new JsonObject();
                w.addProperty("address", space.getAddress(range.getKey()).toString());
                w.addProperty("size", range.getValue() - range.getKey());
                writesOut.add(w);
            }
            if (rangesOverflowed) {
                truncationNotes.add("write-range tracking capped at " + MAX_WRITE_RANGES + " ranges");
            }
            result.add("writes", writesOut);
            result.addProperty("write_bytes_total", writeBytesTotal);
            result.add("buffers", placedBuffers);
            result.add("registers", finalRegisters(tstate, thread));
            if (!truncationNotes.isEmpty()) {
                result.addProperty("truncated", String.join("; ", truncationNotes));
            }
            return result;
        }

        /** Build an error result in the handler's envelope shape. */
        private static JsonObject errorObj(String message) {
            JsonObject result = new JsonObject();
            result.addProperty("error", message);
            return result;
        }

        /** Pull the userop name out of a SleighLinkException message. */
        private static String useropName(String message) {
            if (message == null) return "unknown";
            Matcher m = Pattern.compile("userop '([^']+)'").matcher(message);
            return m.find() ? m.group(1) : message;
        }

        /** Resolve a register by name, tolerating lowercase input. */
        private Register resolveRegister(String name) {
            Register reg = lang.getRegister(name);
            if (reg == null) reg = lang.getRegister(name.toUpperCase());
            return reg;
        }

        /** Find a free, 16-aligned range of the given size outside `occupied`. */
        private Address findFree(AddressSet occupied, long size) {
            // search above the null page, like EmulatorUtilities' stack chooser
            AddressSet eligible = new AddressSet(space.getAddress(0x1000), space.getMaxAddress());
            for (AddressRange candidate : new DifferenceAddressSetView(eligible, occupied)) {
                long base = (candidate.getMinAddress().getOffset() + 0xFL) & ~0xFL;
                long room = candidate.getMaxAddress().getOffset() - base + 1;
                if (room >= size + 16) {
                    return space.getAddress(base);
                }
            }
            throw new IllegalArgumentException("no free emulated memory for an auto-placed buffer");
        }

        /**
         * Write positional args per the platform calling convention.
         *
         * x86-32: everything on the stack right of the sentinel. x64: the
         * leading args in registers (Microsoft or System V order by executable
         * format), the rest spilled after the shadow space / return slot.
         * Returns an error message for unsupported setups, null on success.
         */
        private String placeArgs(PcodeExecutorState<byte[]> state,
                PcodeExecutorState<byte[]> tstate, long spOffset, int ptrSize) {
            // v1 only knows the x86/x64 conventions; other args need `registers`
            String processor = lang.getProcessor().toString();
            if (!"x86".equalsIgnoreCase(processor)) {
                return "positional args are implemented for x86/x64 only; "
                    + "set registers explicitly for " + processor;
            }
            // bound the stack spill so args can never walk off the stack top
            if (argsArg.size() > MAX_ARGS) {
                return "too many positional args (max " + MAX_ARGS + ")";
            }
            // collect the raw argument values
            List<Long> values = new ArrayList<>();
            for (JsonElement el : argsArg) {
                if (el.isJsonPrimitive() && el.getAsJsonPrimitive().isNumber()) {
                    values.add(el.getAsLong());
                } else {
                    String s = el.getAsString().trim();
                    values.add(s.toLowerCase().startsWith("0x")
                        ? Long.parseUnsignedLong(s.substring(2), 16) : Long.parseLong(s));
                }
            }
            if (ptrSize == 4) {
                // cdecl/stdcall: args at [ESP+4], [ESP+8], ... (sentinel at [ESP])
                for (int i = 0; i < values.size(); i++) {
                    state.setConcrete(space.getAddress(spOffset + 4L * (i + 1)),
                        Utils.longToBytes(values.get(i), 4, bigEndian));
                }
                return null;
            }
            // only the 64-bit flavor remains; 16-bit x86 has no convention here
            if (ptrSize != 8) {
                return "positional args need 32- or 64-bit x86 (pointer size "
                    + ptrSize + "); set registers explicitly";
            }
            // x64: register args by platform flavor, spills on the stack
            String fmt = program.getExecutableFormat();
            boolean windows = fmt != null && fmt.contains("Portable Executable");
            String[] regNames = windows
                ? new String[] { "RCX", "RDX", "R8", "R9" }
                : new String[] { "RDI", "RSI", "RDX", "RCX", "R8", "R9" };
            long spillBase = windows ? spOffset + 8 + 32 : spOffset + 8;
            for (int i = 0; i < values.size(); i++) {
                if (i < regNames.length) {
                    Register reg = resolveRegister(regNames[i]);
                    tstate.setVar(reg, Utils.longToBytes(values.get(i), 8, bigEndian));
                } else {
                    long slot = spillBase + 8L * (i - regNames.length);
                    state.setConcrete(space.getAddress(slot),
                        Utils.longToBytes(values.get(i), 8, bigEndian));
                }
            }
            return null;
        }

        /** Read back the architecture's interesting registers after the run. */
        private JsonObject finalRegisters(PcodeExecutorState<byte[]> tstate,
                PcodeThread<byte[]> thread) {
            JsonObject out = new JsonObject();
            // always report where execution stopped
            out.addProperty("PC", thread.getCounter().toString());
            // report the common integer registers plus any the caller set
            List<String> names = new ArrayList<>();
            int ptrSize = program.getDefaultPointerSize();
            if ("x86".equalsIgnoreCase(lang.getProcessor().toString())) {
                names.addAll(Arrays.asList(ptrSize == 8
                    ? new String[] { "RAX", "RCX", "RDX", "RBX", "RSP", "RSI", "RDI", "R8", "R9" }
                    : new String[] { "EAX", "ECX", "EDX", "EBX", "ESP", "ESI", "EDI" }));
            } else {
                Register sp = program.getCompilerSpec().getStackPointer();
                if (sp != null) names.add(sp.getName());
            }
            for (String name : registersArg.keySet()) {
                if (!names.contains(name)) names.add(name);
            }
            for (String name : names) {
                Register reg = resolveRegister(name);
                if (reg == null) continue;
                byte[] raw = tstate.getVar(reg, PcodeExecutorStatePiece.Reason.INSPECT);
                out.addProperty(reg.getName(),
                    "0x" + Long.toHexString(Utils.bytesToLong(raw, raw.length, bigEndian)));
            }
            return out;
        }

        /** Scan every tracked written range for printable runs (bounded). */
        private void extractStrings(PcodeExecutorState<byte[]> state) {
            long scanned = 0;
            for (Map.Entry<Long, Long> range : writes.entrySet()) {
                // stop scanning once either output or scan budget is spent
                if (strings.size() >= maxStrings) {
                    truncationNotes.add("string extraction capped at " + maxStrings);
                    break;
                }
                if (scanned >= MAX_SCAN_BYTES) {
                    truncationNotes.add("scan budget (" + MAX_SCAN_BYTES + " bytes) spent");
                    break;
                }
                long start = range.getKey();
                long len = Math.min(range.getValue() - start, MAX_SCAN_BYTES - scanned);
                if (len <= 0) continue;
                // read the written bytes back out of the emulator state
                byte[] data = new byte[(int) len];
                int filled = 0;
                while (filled < data.length) {
                    int chunk = Math.min(64 * 1024, data.length - filled);
                    byte[] part = state.getVar(space, start + filled, chunk, true,
                        PcodeExecutorStatePiece.Reason.INSPECT);
                    System.arraycopy(part, 0, data, filled, chunk);
                    filled += chunk;
                }
                // a clipped read means the budget ran out inside this range
                if (range.getValue() - start > len) {
                    scanClipped = true;
                }
                scanned += len;
                scanAscii(data, start);
                scanUtf16(data, start);
            }
            // the loop only reports caps when another range follows; note
            // budget exhaustion inside the final range here
            if (stringsDropped && truncationNotes.stream()
                    .noneMatch(n -> n.startsWith("string extraction capped"))) {
                truncationNotes.add("string extraction capped at " + maxStrings);
            }
            if (scanClipped && truncationNotes.stream()
                    .noneMatch(n -> n.startsWith("scan budget"))) {
                truncationNotes.add("scan budget (" + MAX_SCAN_BYTES + " bytes) spent");
            }
        }

        /** Emit printable-ASCII runs of at least the minimum length. */
        private void scanAscii(byte[] data, long base) {
            int runStart = -1;
            for (int i = 0; i <= data.length; i++) {
                boolean printable = i < data.length && data[i] >= 0x20 && data[i] <= 0x7e;
                if (printable && runStart < 0) {
                    runStart = i;
                } else if (!printable && runStart >= 0) {
                    addString(data, base + runStart, runStart, i - runStart, "ascii");
                    runStart = -1;
                }
            }
        }

        /** Emit printable UTF-16LE runs of at least the minimum length. */
        private void scanUtf16(byte[] data, long base) {
            int runStart = -1;
            for (int i = 0; i + 1 <= data.length; i += 2) {
                boolean pair = i + 1 < data.length
                    && data[i] >= 0x20 && data[i] <= 0x7e && data[i + 1] == 0;
                if (pair && runStart < 0) {
                    runStart = i;
                } else if (!pair && runStart >= 0) {
                    addUtf16(data, base, runStart, i);
                    runStart = -1;
                }
            }
            if (runStart >= 0) addUtf16(data, base, runStart, data.length & ~1);
        }

        /** Build and add one UTF-16LE run from its byte window. */
        private void addUtf16(byte[] data, long base, int from, int to) {
            int chars = (to - from) / 2;
            if (chars < MIN_STRING_LEN) return;
            StringBuilder sb = new StringBuilder(Math.min(chars, MAX_STRING_LEN));
            for (int i = from; i < to && sb.length() < MAX_STRING_LEN; i += 2) {
                sb.append((char) data[i]);
            }
            if (chars > MAX_STRING_LEN) truncationNotes.add("a string was clipped at " + MAX_STRING_LEN);
            emit(base + from, sb.toString(), "utf-16le");
        }

        /** Clip, dedup, and emit one ASCII run. */
        private void addString(byte[] data, long addr, int from, int len, String encoding) {
            if (len < MIN_STRING_LEN) return;
            int clipped = Math.min(len, MAX_STRING_LEN);
            if (len > MAX_STRING_LEN) truncationNotes.add("a string was clipped at " + MAX_STRING_LEN);
            emit(addr, new String(data, from, clipped, java.nio.charset.StandardCharsets.US_ASCII), encoding);
        }

        /** Append a recovered string row unless it is a duplicate or over cap. */
        private void emit(long offset, String text, String encoding) {
            if (strings.size() >= maxStrings) {
                // remember the drop so the final-range cap note can fire
                stringsDropped = true;
                return;
            }
            // dedup identical text at the same address across scan passes
            if (!seenStrings.add(offset + ":" + encoding + ":" + text)) return;
            JsonObject row = new JsonObject();
            row.addProperty("address", space.getAddress(offset).toString());
            row.addProperty("text", text);
            row.addProperty("encoding", encoding);
            strings.add(row);
        }
    }
}
