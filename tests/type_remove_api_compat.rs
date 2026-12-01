//! Checks the bridge's datatype-removal adapter against both supported Java API shapes.

use std::process::Command;

/// Compiles and runs the actual adapter against a selected mock datatype-manager API.
///
/// # Arguments
///
/// * `signature` - The datatype-manager method declarations exposed by this API version
/// * `implementation` - The corresponding mock manager methods
fn check_api_shape(signature: &str, implementation: &str) {
    // extract the production adapter so these compatibility checks cannot drift into a copy
    let bridge = include_str!("../src/ghidra/scripts/GhidraCliBridge.java");
    let adapter = bridge
        .split_once("    private boolean removeDataTypeCompat(")
        .expect("bridge removal adapter")
        .1
        .split_once("    private JsonObject handleTypeDelete(")
        .expect("following deletion handler")
        .0;
    let adapter = format!("    private boolean removeDataTypeCompat({adapter}");
    // provide only the chosen API signature while preserving its result and exception behavior
    let source = [
        "public class TypeRemoveApiProbe {\n",
        "public static class DataType {}\n",
        "public interface TaskMonitor {}\n",
        "public static class ConsoleTaskMonitor implements TaskMonitor {}\n",
        "public interface DataTypeManager {\n",
        signature,
        "}\npublic static class Manager implements DataTypeManager {\n",
        "int calls; boolean result; boolean fail;\n",
        "boolean apply() { calls++; if (fail) throw new IllegalStateException(\"removal failed\"); return result; }\n",
        implementation,
        "}\n",
        &adapter,
        "public static void main(String[] args) throws Exception {\n",
        "TypeRemoveApiProbe probe = new TypeRemoveApiProbe();\n",
        "Manager manager = new Manager(); DataType type = new DataType();\n",
        "manager.result = true;\n",
        "if (!probe.removeDataTypeCompat(manager, type) || manager.calls != 1) throw new AssertionError(\"successful removal\");\n",
        "manager.calls = 0; manager.result = false;\n",
        "if (probe.removeDataTypeCompat(manager, type) || manager.calls != 1) throw new AssertionError(\"refused removal\");\n",
        "manager.calls = 0; manager.fail = true;\n",
        "try { probe.removeDataTypeCompat(manager, type); throw new AssertionError(\"missing failure\"); }\n",
        "catch (IllegalStateException expected) { if (!\"removal failed\".equals(expected.getMessage()) || manager.calls != 1) throw new AssertionError(\"failure retried or hidden\"); }\n",
        "}\n}\n",
    ]
    .concat();
    // keep every generated source and class inside this test's temporary directory
    let scratch = tempfile::tempdir().expect("Java compatibility scratch directory");
    let source_path = scratch.path().join("TypeRemoveApiProbe.java");
    std::fs::write(&source_path, source).expect("write Java compatibility source");
    // a JDK is required by the bridge itself, so a missing compiler is a failure, not a skip
    let compile = Command::new("javac")
        .args(["-proc:none", "-d"])
        .arg(scratch.path())
        .arg(&source_path)
        .output()
        .expect("run javac for compatibility probe");
    assert!(
        compile.status.success(),
        "Java compatibility compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    // verify true, false and thrown failures are preserved without a fallback retry
    let run = Command::new("java")
        .arg("-cp")
        .arg(scratch.path())
        .arg("TypeRemoveApiProbe")
        .output()
        .expect("run Java compatibility probe");
    assert!(
        run.status.success(),
        "Java compatibility probe failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// Verifies legacy monitored removals preserve true, false and thrown results.
#[test]
fn legacy_monitored_remove() {
    // expose only the legacy signature, requiring the adapter's compatibility fallback
    check_api_shape(
        "boolean remove(DataType type, TaskMonitor monitor);\n",
        "public boolean remove(DataType type, TaskMonitor monitor) { if (monitor == null) throw new AssertionError(\"missing monitor\"); return apply(); }\n",
    );
}

/// Verifies single-argument removals preserve true, false and thrown results.
#[test]
fn single_argument_remove() {
    // expose only the single-type API provided by current Ghidra versions
    check_api_shape(
        "boolean remove(DataType type);\n",
        "public boolean remove(DataType type) { return apply(); }\n",
    );
}

/// Verifies a failed single-argument removal is never retried through another overload.
#[test]
fn both_overloads_do_not_retry_removal() {
    // a present legacy overload must not mask a refusal or exception from the preferred API
    check_api_shape(
        "boolean remove(DataType type); boolean remove(DataType type, TaskMonitor monitor);\n",
        "public boolean remove(DataType type) { return apply(); } public boolean remove(DataType type, TaskMonitor monitor) { throw new AssertionError(\"legacy overload retried\"); }\n",
    );
}
