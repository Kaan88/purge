//! Purge's MCP stdio endpoint and its local Windows bridge client.

use std::io::{BufRead, Write};
use std::path::Path;

use purge_rpc::frame::FrameError;

mod bridge;
mod mcp;

/// Serve the five Outside client tools over stdio using the user's local application data.
pub fn serve(
    input: impl BufRead + Send + 'static,
    output: impl Write,
    local_app_data: Option<&Path>,
) -> Result<(), FrameError> {
    mcp::serve(input, output, bridge::Client::new(local_app_data))
}
