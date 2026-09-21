# Introduction

**ghidra-cli** is a Rust command-line tool and library that drives
[Ghidra](https://ghidra-sre.org/) headless for reverse engineering — binary
import and analysis, decompilation, disassembly, cross-reference and call-graph
exploration, string/pattern search, binary patching, and full type-system and
function-signature management — from the terminal or from another program.

It is designed to be pleasant for **humans** at an interactive prompt and
efficient for **AI agents** and scripts driving it programmatically.

## Why it exists

Ghidra's headless analyzer (`analyzeHeadless`) is powerful but slow to spin up:
each invocation boots a JVM, opens the project, and loads the program before it
can answer a single question. Running one query per process makes iterative
analysis painful.

ghidra-cli solves this with a **persistent, warm bridge**. The first command for
a project starts a long-lived Java server *inside* Ghidra's JVM; every
subsequent command connects to that already-warm process over a local TCP
socket and returns in milliseconds. The program stays loaded and analyzed
between commands.

## What this book is

This book is the **living specification** for ghidra-cli. It documents the
project's architecture, on-disk and in-repo layout, the complete command and
library surface, the wire protocol, and — importantly — the **known
limitations**. New features and fixes are planned against this document; see
[Roadmap & Spec Process](./reference/roadmap.md).

If you only want to *use* the tool, start with
[Installation & Setup](./getting-started/installation.md) and the
[Quickstart](./getting-started/quickstart.md). The top-level `README.md` in the
repository is a condensed version of that same material.

## High-level shape

```text
        you / an agent / a script
                  │
                  ▼
        ┌───────────────────────┐
        │   ghidra-cli (Rust)   │   CLI binary `ghidra`  +  async library `Ghidra`
        │  parse → format → I/O │
        └───────────┬───────────┘
                    │  JSON lines over localhost TCP
                    ▼
        ┌───────────────────────┐
        │  GhidraCliBridge.java │   a GhidraScript running inside Ghidra's JVM
        │  ServerSocket + Ghidra│   one bridge per project, stays warm
        │       Program API     │
        └───────────────────────┘
```

The Rust side owns argument parsing, output formatting, and bridge lifecycle.
The Java side owns everything that touches Ghidra's `Program` API. The two
communicate with a single, stable line-delimited JSON protocol described in
[IPC & Wire Protocol](./architecture/ipc.md).
