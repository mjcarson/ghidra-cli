//! Minimal async example of the `ghidra-cli` library API.
//!
//! Connects to (or starts) a bridge for a project and prints the first functions
//! in the current program.
//!
//! Run with:
//!
//! ```text
//! cargo run --example list_functions -- <project> [program]
//! ```

use ghidra_cli::models::ListOptions;
use ghidra_cli::Ghidra;

/// Connect to a project's bridge and print its functions.
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // read the project (required) and optional program from the CLI args
    let mut args = std::env::args().skip(1);
    let project = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: list_functions <project> [program]"))?;
    let program = args.next();

    // build a connection, opening the program if one was given
    let mut builder = Ghidra::builder().project(project);
    if let Some(program) = program {
        builder = builder.program(program);
    }
    let ghidra = builder.connect().await?;

    // fetch up to 20 functions and print address + name for each
    let functions = ghidra.function.list(ListOptions::new().limit(20)).await?;
    for func in &functions {
        println!("{:>18}  {}", func.address, func.name);
    }

    // report the total we printed
    println!("{} functions", functions.len());
    Ok(())
}
