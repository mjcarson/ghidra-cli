# Installation & Setup

ghidra-cli has two prerequisites: the Rust toolchain (to build the CLI) and a
working Ghidra installation with a full JDK. The tool can install Ghidra for
you.

## 1. Build the CLI

```bash
git clone https://github.com/akiselev/ghidra-cli
cd ghidra-cli
cargo build --release
# binary: target/release/ghidra
```

The built binary is named **`ghidra`** (not `ghidra-cli`). Put it on your
`PATH`, or invoke it by path.

## 2. Java requirement

Ghidra compiles GhidraScripts at runtime, so it needs a **full JDK**, not a JRE.
ghidra-cli enforces this: `ghidra doctor` fails a JRE with a clear message. The
minimum JDK version is derived from the installed Ghidra release (see
`ghidra::java::ghidra_min_java`); recent Ghidra needs **JDK 17+**.

Point ghidra-cli at a specific JDK, in precedence order:

1. `--java-home <path>` global flag
2. `GHIDRA_CLI_JAVA_HOME` environment variable
3. `java_home` in the config file
4. auto-detection

## 3. Install Ghidra

Let ghidra-cli download and install a Ghidra release for you:

```bash
ghidra setup                 # latest known version, default location
ghidra setup --version 11.1  # a specific version
ghidra setup --dir /opt/ghidra
ghidra setup --force         # skip the Java prerequisite check
```

`ghidra setup`:

1. Verifies a suitable JDK is present (unless `--force`).
2. Downloads and extracts the Ghidra release into the install directory
   (default: the platform data-local dir under `ghidra-cli/ghidra`).
3. Records the resolved install path in the config file.
4. Verifies the install by locating `analyzeHeadless`.

> **Tip:** `ghidra setup` resolves the release via the GitHub API. If you hit
> the 60 requests/hour unauthenticated rate limit, set the `GITHUB_TOKEN`
> environment variable; when present it is used to authenticate the GitHub
> release lookups.

### Ghidra's on-disk layout

A stock Ghidra release ships the headless launcher under **`support/`**, *not*
`bin/`:

```text
<ghidra_install>/
├── ghidraRun              # GUI launcher
├── support/
│   ├── analyzeHeadless        # ← the headless launcher (Unix)
│   └── analyzeHeadless.bat     # ← Windows
├── Ghidra/                # framework + features
└── GPL/
```

ghidra-cli resolves `analyzeHeadless` from `support/` on every platform
(`find_headless_script` in `src/ghidra/bridge.rs`). The install layout in
`setup.rs`, the Unix discovery, and the Windows auto-detection in
`Config::detect_ghidra_windows` all agree on `support/` — you do **not** need to
create any `bin/` directory or symlink on your `PATH`.

### Using an existing Ghidra

If Ghidra is already installed, skip `ghidra setup` and point the tool at it:

```bash
export GHIDRA_INSTALL_DIR=/opt/ghidra_11.1_PUBLIC
# or
ghidra config set ghidra_install_dir /opt/ghidra_11.1_PUBLIC
```

On Windows, common locations (`C:\Program Files\Ghidra`, `C:\ghidra`,
`~/ghidra`, and `ghidra_*` subdirectories thereof) are auto-detected.

## 4. Initialize and verify

```bash
ghidra init      # create config + choose a project directory
ghidra doctor    # health check
```

`ghidra doctor` reports on, in order:

- **Ghidra installation** — located, and `analyzeHeadless` found.
- **Java** — a full JDK of the required version, and whether the embedded
  bridge script actually *compiles* against the installed Ghidra (a real
  end-to-end check, not just a version probe).
- **Project directory** — location and existence.
- **Config file** — location and existence.

If `doctor` is green, you are ready to import a binary.

> **Note on project directories (Ghidra 12.1+):** newer Ghidra rejects any
> project *location* whose path contains a dot-prefixed component (e.g.
> `~/.local/share/...`). On Linux, ghidra-cli therefore defaults the project
> directory to `~/ghidra-cli-projects` instead of an XDG hidden dir. See
> [Configuration](./configuration.md).
