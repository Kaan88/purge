//! `purge-mcp`: the MCP server AI agents talk to (ENGINE_PLAN.md §8).
//!
//! Five tools over stdio, backed exclusively by the medium window's assistant pipe.

fn main() -> std::process::ExitCode {
    let local_app_data = std::env::var_os("LOCALAPPDATA").filter(|path| !path.is_empty());
    match purge_mcp::serve(
        std::io::BufReader::new(std::io::stdin()),
        std::io::stdout().lock(),
        local_app_data.as_deref().map(std::path::Path::new),
    ) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("purge-mcp: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
