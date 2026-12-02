//! Embeds the same workspace version resource as the other installer payloads.

include!("../versioninfo.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    embed_version_resource("purge-mcp.exe", "Purge MCP server");
}
