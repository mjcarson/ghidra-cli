//! Config tests that do NOT require a Ghidra installation.
//!
//! Locks in the regression fix where `get_default_program()` filters out an
//! empty `GHIDRA_DEFAULT_PROGRAM` env var. Without the `.filter(|s|
//! !s.is_empty())`, an exported-but-empty variable (common in CI shells that
//! `export GHIDRA_DEFAULT_PROGRAM=`) yielded `Some("")` and drove an empty
//! program name into the bridge, mirroring the same guard already applied to
//! `get_java_home`.
//!
//! These mutate a process-global env var, so they are serialized.

use serial_test::serial;

use ghidra_cli::config::Config;

const ENV_KEY: &str = "GHIDRA_DEFAULT_PROGRAM";

/// RAII guard that restores the env var to its prior value on drop, so these
/// tests do not leak state into other tests in the same process.
struct EnvGuard {
    prev: Option<String>,
}

impl EnvGuard {
    fn capture() -> Self {
        Self {
            prev: std::env::var(ENV_KEY).ok(),
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var(ENV_KEY, v),
            None => std::env::remove_var(ENV_KEY),
        }
    }
}

#[test]
#[serial]
fn get_default_program_ignores_empty_env() {
    let _guard = EnvGuard::capture();
    std::env::set_var(ENV_KEY, "");

    // Config carries a configured default; an empty env var must NOT shadow it
    // with Some("") — the empty env value should be filtered out entirely.
    let mut config = Config::default();
    config.default_program = Some("configured_prog".to_string());

    assert_eq!(
        config.get_default_program(),
        Some("configured_prog".to_string()),
        "empty env var must be ignored so the configured default wins"
    );
}

#[test]
#[serial]
fn get_default_program_empty_env_yields_none_without_config() {
    let _guard = EnvGuard::capture();
    std::env::set_var(ENV_KEY, "");

    let config = Config::default(); // no default_program configured
    assert_eq!(
        config.get_default_program(),
        None,
        "empty env with no configured default must yield None, not Some(\"\")"
    );
}

#[test]
#[serial]
fn get_default_program_reads_nonempty_env() {
    let _guard = EnvGuard::capture();
    std::env::set_var(ENV_KEY, "env_prog");

    // A non-empty env var takes precedence over the configured default.
    let mut config = Config::default();
    config.default_program = Some("configured_prog".to_string());

    assert_eq!(
        config.get_default_program(),
        Some("env_prog".to_string()),
        "non-empty env var should take precedence over the configured default"
    );
}
