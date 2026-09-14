#!/usr/bin/env bash
#
# Run the async library integration tests against the Ghidra 12 container image.
#
# Strategy: the image (thorium-registry.sandia.gov/.../ghidra-base:12.0) ships
# Ghidra 12.0.3 + JDK 21 but no Rust toolchain, and its network egress is forced
# through a corporate proxy that is not always reachable. So instead of compiling
# inside the container, we build a FULLY STATIC (musl) test binary + `ghidra`
# binary on the host, bind them into the image, and run the test binary directly
# — no cargo, no rustup, and no network needed at test time.
#
# Static musl is required because the host glibc (Ubuntu 24.04, 2.39) is newer
# than the image glibc (Ubuntu 22.04, 2.35): a dynamically-linked host binary
# would fail with `GLIBC_2.39 not found`. A static binary depends on no libc.
#
# The repo is mounted at its own host path inside the container so the paths
# baked into the test binary at compile time (`CARGO_MANIFEST_DIR` for the
# fixture, `CARGO_BIN_EXE_ghidra` for assert_cmd) resolve identically.
#
# Usage:
#   scripts/test-docker.sh [test-target]     # default target: library_tests
#
# Environment overrides:
#   GHIDRA_IMAGE   - container image to use
#   RUST_LOG       - log level passed into the tests (default: info)
set -euo pipefail

# Resolve the repo root regardless of where the script is invoked from.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# The integration test target (a file under tests/, minus the .rs) to run.
TEST_TARGET="${1:-library_tests}"

# The container image, in-image Ghidra install, and the static build triple.
IMAGE="${GHIDRA_IMAGE:-thorium-registry.sandia.gov/ragnarokkr/thorium/analysis-tools/ghidra-base:12.0}"
GHIDRA_DIR="/opt/ghidra"
TRIPLE="x86_64-unknown-linux-musl"

# --- 1. Ensure the static (musl) toolchain is available on the host ----------

# add the musl std target (no-op if already installed)
rustup target add "${TRIPLE}" >/dev/null 2>&1 || true
# musl-gcc is required to compile C dependencies for the musl target
if ! command -v musl-gcc >/dev/null 2>&1; then
    echo "error: musl-gcc not found. Install it with: sudo apt-get install -y musl-tools" >&2
    exit 1
fi

# --- 2. Build the static test binary + static `ghidra` binary on the host -----

echo ">> Building static (${TRIPLE}) ghidra bin + '${TEST_TARGET}' test binary..."
# build the bin and the test together so CARGO_BIN_EXE_ghidra is baked into the
# test binary (assert_cmd resolves the `ghidra` binary via that path)
BUILD_JSON="$(cargo test --no-run --target "${TRIPLE}" \
    --bin ghidra --test "${TEST_TARGET}" --message-format=json)"

# the static `ghidra` binary lands at a deterministic path
GHIDRA_BIN="${REPO_ROOT}/target/${TRIPLE}/debug/ghidra"

# locate the compiled test executable from cargo's JSON artifact stream
TEST_BIN="$(printf '%s\n' "${BUILD_JSON}" | jq -r \
    'select(.reason=="compiler-artifact" and .target.name=="'"${TEST_TARGET}"'" and (.target.kind[]?=="test")) | .executable' \
    | grep -v '^null$' | tail -1)"

if [ -z "${TEST_BIN}" ] || [ ! -x "${TEST_BIN}" ]; then
    echo "error: could not locate the compiled test binary for '${TEST_TARGET}'" >&2
    exit 1
fi
echo ">> test binary: ${TEST_BIN}"
echo ">> ghidra binary: ${GHIDRA_BIN}"

# --- 3. Run the static test binary inside the Ghidra image -------------------

echo ">> Running '${TEST_TARGET}' inside ${IMAGE}"
# Mount the repo at its own path so the compile-time-baked absolute paths
# resolve. Clear proxy vars so nothing in the image tries the (unreachable)
# corporate proxy. Point ghidra-cli at the in-image Ghidra install.
#
# Note: we deliberately do NOT set GHIDRA_PROJECT_DIR. The CLI honors that env
# var but the test harness resolves the project via Config::default_project_dir()
# (~/ghidra-cli-projects), so setting it would make the two disagree and the
# harness would not find the imported project. Leaving it unset makes both use
# the same default (/root/ghidra-cli-projects, writable in the container).
docker run --rm \
    --entrypoint "${TEST_BIN}" \
    -v "${REPO_ROOT}":"${REPO_ROOT}" \
    -w "${REPO_ROOT}" \
    -e GHIDRA_INSTALL_DIR="${GHIDRA_DIR}" \
    -e GHIDRA_CLI_CONFIG=/tmp/ghidra-cli-config.yaml \
    -e RUST_LOG="${RUST_LOG:-info}" \
    -e http_proxy= -e https_proxy= -e HTTP_PROXY= -e HTTPS_PROXY= \
    "${IMAGE}" \
    --test-threads=1 --nocapture
