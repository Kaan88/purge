//! `purge-mcp`: the MCP server AI agents talk to (ENGINE_PLAN.md §8).
//!
//! Five tools over stdio, backed exclusively by the medium window's assistant pipe.

mod bridge;
mod mcp;

fn main() -> std::process::ExitCode {
    match mcp::serve(
        std::io::BufReader::new(std::io::stdin()),
        std::io::stdout().lock(),
        bridge::Client::default(),
    ) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("purge-mcp: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
