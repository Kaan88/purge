//! MCP 2026-07-28 stdio, with the 2025-11-25 initialization path for legacy clients.

use std::io::{BufRead, Write};

use purge_rpc::assist::{BRIDGE_REQUEST_BYTES, BRIDGE_RESPONSE_BYTES};
use purge_rpc::error::{
    INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR,
};
use purge_rpc::frame::{FrameError, FrameReader, FrameWriter, JSONRPC};
use purge_rpc::methods::{BridgeCall, Dto};
use purge_rpc::table::Method;
use serde_json::{Map, Value, json};

const MODERN: &str = "2026-07-28";
const LEGACY: &str = "2025-11-25";
const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

const TOOLS: [(&str, Method, &str); 5] = [
    (
        "list_scans",
        Method::BridgeScans,
        "List scans available in Purge.",
    ),
    (
        "get_leftovers",
        Method::BridgeView,
        "Read a redacted leftover list after the user allows access.",
    ),
    (
        "annotate_items",
        Method::BridgeAnnotate,
        "Offer opinions about items in the current leftover list.",
    ),
    (
        "suggest_places",
        Method::BridgeProbesSubmit,
        "Suggest places for Purge to check for leftovers.",
    ),
    (
        "flag_items",
        Method::BridgeFlag,
        "Warn about items that should be left unticked.",
    ),
];

pub fn serve(
    input: impl BufRead,
    output: impl Write,
    mut bridge: crate::bridge::Client,
) -> Result<(), FrameError> {
    exchange(input, output, |method, args| bridge.call(method, args))
}

fn exchange(
    input: impl BufRead,
    output: impl Write,
    mut bridge: impl FnMut(Method, Value) -> Result<Value, String>,
) -> Result<(), FrameError> {
    let mut server = Server::new();
    let mut reader = FrameReader::new(input, BRIDGE_REQUEST_BYTES);
    // The text fallback is a JSON string containing the already serialized redacted view.
    let mut writer = FrameWriter::new(output, BRIDGE_RESPONSE_BYTES * 3);
    loop {
        match reader.read_line() {
            Ok(Some(line)) => {
                if let Some(reply) = server.message(line, &mut bridge) {
                    writer.send(&reply)?;
                }
            }
            Ok(None) => return Ok(()),
            Err(error @ (FrameError::Oversize { .. } | FrameError::Truncated)) => {
                writer.send(&error_response(
                    Value::Null,
                    json!({
                        "code": PARSE_ERROR, "message": error.to_string()
                    }),
                ))?;
                return Ok(());
            }
            Err(error) => return Err(error),
        }
    }
}

#[derive(PartialEq, Eq)]
enum Legacy {
    New,
    Initializing,
    Ready,
}

struct Tool {
    name: &'static str,
    method: Method,
    description: &'static str,
    params: Dto,
}

struct Server {
    legacy: Legacy,
    tools: Vec<Tool>,
}

type Reply = Result<Value, Value>;

fn rpc_error(code: i32, message: &str) -> Value {
    json!({"code": code, "message": message})
}

fn error_response(id: Value, error: Value) -> Value {
    json!({"jsonrpc": JSONRPC, "id": id, "error": error})
}

fn server_info() -> Value {
    json!({"name": "purge", "version": env!("CARGO_PKG_VERSION")})
}

fn empty_params(params: &Map<String, Value>) -> bool {
    params.keys().all(|key| key == "_meta")
}

fn invalid_params() -> Value {
    rpc_error(INVALID_PARAMS, "Invalid params")
}

impl Server {
    fn new() -> Self {
        let dtos = BridgeCall::dtos();
        let tools = TOOLS
            .into_iter()
            .filter_map(|(name, method, description)| {
                let stem = format!("bridge.{}.params", method.name());
                let params = dtos.iter().find(|dto| dto.stem == stem)?.clone();
                Some(Tool {
                    name,
                    method,
                    description,
                    params,
                })
            })
            .collect();
        Self {
            legacy: Legacy::New,
            tools,
        }
    }

    fn message(
        &mut self,
        line: &[u8],
        bridge: &mut impl FnMut(Method, Value) -> Result<Value, String>,
    ) -> Option<Value> {
        let Ok(value) = serde_json::from_slice::<Value>(line) else {
            return Some(error_response(
                Value::Null,
                rpc_error(PARSE_ERROR, "Parse error"),
            ));
        };
        let id = value.get("id");
        let valid_id = id.filter(|id| id.is_string() || id.is_i64() || id.is_u64());
        let method = value.get("method").and_then(Value::as_str);
        let valid = value.get("jsonrpc").and_then(Value::as_str) == Some(JSONRPC)
            && value.get("result").is_none()
            && value.get("error").is_none()
            && method.is_some()
            && (id.is_none() || valid_id.is_some());
        if !valid {
            return Some(error_response(
                valid_id.cloned().unwrap_or(Value::Null),
                rpc_error(INVALID_REQUEST, "Invalid request"),
            ));
        }
        let method = method?;
        let empty = Map::new();
        let params = match value.get("params") {
            None => Some(&empty),
            Some(value) => value.as_object(),
        };
        let Some(id) = valid_id else {
            if method == "notifications/initialized"
                && self.legacy == Legacy::Initializing
                && params.is_some_and(empty_params)
            {
                self.legacy = Legacy::Ready;
            }
            return None;
        };
        Some(
            match params
                .ok_or_else(invalid_params)
                .and_then(|p| self.request(method, p, bridge))
            {
                Ok(result) => json!({"jsonrpc": JSONRPC, "id": id, "result": result}),
                Err(error) => error_response(id.clone(), error),
            },
        )
    }

    fn request(
        &mut self,
        method: &str,
        params: &Map<String, Value>,
        bridge: &mut impl FnMut(Method, Value) -> Result<Value, String>,
    ) -> Reply {
        let meta = params.get("_meta").and_then(Value::as_object);
        let modern = meta.is_some_and(|m| m.contains_key(VERSION))
            || method == "server/discover"
            || (self.legacy == Legacy::New && !matches!(method, "initialize" | "ping"));
        if modern {
            let meta = meta.ok_or_else(invalid_params)?;
            let version = meta
                .get(VERSION)
                .and_then(Value::as_str)
                .ok_or_else(invalid_params)?;
            if !meta.get(CAPABILITIES).is_some_and(Value::is_object) {
                return Err(invalid_params());
            }
            if version != MODERN {
                return Err(json!({
                    "code": -32022, "message": "Unsupported protocol version",
                    "data": {"supported": [MODERN, LEGACY], "requested": version}
                }));
            }
        } else if method == "initialize" {
            return self.initialize(params);
        } else if self.legacy != Legacy::Ready && method != "ping" {
            return Err(rpc_error(
                INVALID_REQUEST,
                "Waiting for notifications/initialized",
            ));
        }

        let mut result = match method {
            "server/discover" if empty_params(params) => json!({
                "supportedVersions": [MODERN, LEGACY], "capabilities": {"tools": {}}
            }),
            "ping" if !modern && empty_params(params) => json!({}),
            "tools/list" if empty_params(params) => self.list(),
            "tools/call" => self.call(params, bridge)?,
            "server/discover" | "tools/list" => return Err(invalid_params()),
            "ping" if !modern => return Err(invalid_params()),
            _ => return Err(rpc_error(METHOD_NOT_FOUND, "Method not found")),
        };
        if modern {
            result["resultType"] = json!("complete");
            result["_meta"] = json!({SERVER_INFO: server_info()});
            if matches!(method, "server/discover" | "tools/list") {
                result["ttlMs"] = json!(3_600_000);
                result["cacheScope"] = json!("public");
            }
        }
        Ok(result)
    }

    fn initialize(&mut self, params: &Map<String, Value>) -> Reply {
        if self.legacy != Legacy::New {
            return Err(rpc_error(INVALID_REQUEST, "Already initialized"));
        }
        let Some(version) = params.get("protocolVersion").and_then(Value::as_str) else {
            return Err(invalid_params());
        };
        let info = params.get("clientInfo");
        if !params.get("capabilities").is_some_and(Value::is_object)
            || info
                .and_then(|i| i.get("name"))
                .and_then(Value::as_str)
                .is_none()
            || info
                .and_then(|i| i.get("version"))
                .and_then(Value::as_str)
                .is_none()
        {
            return Err(invalid_params());
        }
        // Keep the legacy handshake in its own era, including when the requested revision is
        // unknown. A modern client can use discovery even after a legacy initialize.
        if version == MODERN {
            return Err(rpc_error(
                INVALID_PARAMS,
                "Use server/discover for MCP 2026-07-28",
            ));
        }
        self.legacy = Legacy::Initializing;
        Ok(json!({
            "protocolVersion": LEGACY, "capabilities": {"tools": {}}, "serverInfo": server_info()
        }))
    }

    fn list(&self) -> Value {
        let tools: Vec<_> = self.tools.iter().map(|tool| json!({
            "name": tool.name,
            "description": tool.description,
            "inputSchema": (tool.params.schema)(),
            "annotations": {
                "readOnlyHint": matches!(tool.method, Method::BridgeScans | Method::BridgeView),
                "destructiveHint": false,
                "openWorldHint": false
            }
        })).collect();
        json!({"tools": tools})
    }

    fn call(
        &self,
        params: &Map<String, Value>,
        bridge: &mut impl FnMut(Method, Value) -> Result<Value, String>,
    ) -> Reply {
        if params
            .keys()
            .any(|key| !matches!(key.as_str(), "name" | "arguments" | "_meta"))
        {
            return Err(invalid_params());
        }
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(invalid_params)?;
        let tool = self
            .tools
            .iter()
            .find(|tool| tool.name == name)
            .ok_or_else(|| rpc_error(INVALID_PARAMS, "Unknown tool"))?;
        let arguments = match params.get("arguments") {
            None => json!({}),
            Some(args) if args.is_object() => args.clone(),
            Some(_) => return Err(invalid_params()),
        };
        let Ok(arguments) = (tool.params.round_trip)(&arguments.to_string()) else {
            return Ok(tool_error("Arguments do not match the tool's input schema"));
        };
        Ok(match bridge(tool.method, arguments) {
            Ok(result) => {
                let text = serde_json::to_string(&result)
                    .map_err(|_| rpc_error(INTERNAL_ERROR, "Could not encode the tool result"))?;
                json!({"content": [{"type": "text", "text": text}], "structuredContent": result})
            }
            Err(message) => tool_error(&message),
        })
    }
}

fn tool_error(message: &str) -> Value {
    json!({"isError": true, "content": [{"type": "text", "text": message}]})
}

#[cfg(test)]
mod tests {
    use super::*;
    use purge_rpc::assist::BRIDGE_OFF;

    fn modern(version: &str) -> Value {
        json!({"_meta": {VERSION: version, CAPABILITIES: {}}})
    }

    fn request(id: Value, method: &str, params: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
    }

    fn initialize(version: &str) -> Value {
        request(
            json!(-1),
            "initialize",
            json!({
                "protocolVersion": version,
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"}
            }),
        )
    }

    fn tool(id: u32, name: &str, arguments: Value) -> Value {
        let mut params = modern(MODERN);
        params["name"] = json!(name);
        params["arguments"] = arguments;
        request(json!(id), "tools/call", params)
    }

    fn send(
        requests: impl IntoIterator<Item = Value>,
        bridge: impl FnMut(Method, Value) -> Result<Value, String> + Send,
    ) -> Vec<Value> {
        let input: String = requests
            .into_iter()
            .map(|value| format!("{value}\n"))
            .collect();
        raw(input.as_bytes(), bridge)
    }

    fn raw(
        input: &[u8],
        bridge: impl FnMut(Method, Value) -> Result<Value, String> + Send,
    ) -> Vec<Value> {
        use std::io::{BufReader, Read};
        let (from_client, mut to_server) = std::io::pipe().unwrap();
        let (mut from_server, to_client) = std::io::pipe().unwrap();
        let output = std::thread::scope(|scope| {
            scope.spawn(move || to_server.write_all(input).unwrap());
            scope.spawn(move || exchange(BufReader::new(from_client), to_client, bridge).unwrap());
            let mut output = String::new();
            from_server.read_to_string(&mut output).unwrap();
            output
        });
        output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn no_bridge(_: Method, _: Value) -> Result<Value, String> {
        panic!("the MCP server must not call the bridge for this input")
    }

    #[test]
    fn discovery_and_per_request_version_negotiation() {
        let responses = send(
            [
                request(json!("first"), "tools/list", modern(MODERN)),
                request(json!(2), "server/discover", modern("1900-01-01")),
                request(json!(3), "server/discover", modern(MODERN)),
                request(json!(4), "tools/list", json!({"_meta": {VERSION: MODERN}})),
                request(json!(5), "ping", modern(MODERN)),
            ],
            no_bridge,
        );
        assert_eq!(responses[0]["id"], "first");
        assert_eq!(responses[0]["result"]["resultType"], "complete");
        assert_eq!(responses[0]["result"]["cacheScope"], "public");
        assert!(responses[0]["result"]["ttlMs"].is_u64());
        assert_eq!(responses[1]["error"]["code"], -32022);
        assert_eq!(
            responses[1]["error"]["data"]["supported"],
            json!([MODERN, LEGACY])
        );
        assert_eq!(responses[1]["error"]["data"]["requested"], "1900-01-01");
        assert_eq!(
            responses[2]["result"]["supportedVersions"],
            json!([MODERN, LEGACY])
        );
        assert_eq!(responses[2]["result"]["capabilities"], json!({"tools": {}}));
        assert_eq!(
            responses[2]["result"]["_meta"][SERVER_INFO]["name"],
            "purge"
        );
        assert_eq!(responses[3]["error"]["code"], INVALID_PARAMS);
        assert_eq!(responses[4]["error"]["code"], METHOD_NOT_FOUND);
    }

    #[test]
    fn legacy_negotiates_its_own_revision_and_waits_for_initialized() {
        for version in [LEGACY, "2025-06-18"] {
            let responses = send(
                [
                    initialize(version),
                    request(json!(2), "tools/list", json!({})),
                    json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                    request(json!(3), "ping", json!({})),
                    request(json!(4), "tools/list", json!({})),
                ],
                no_bridge,
            );
            assert_eq!(responses.len(), 4);
            assert_eq!(responses[0]["id"], -1);
            assert_eq!(responses[0]["result"]["protocolVersion"], LEGACY);
            assert_eq!(responses[1]["error"]["code"], INVALID_REQUEST);
            assert_eq!(responses[2]["result"], json!({}));
            assert_eq!(responses[3]["result"]["tools"].as_array().unwrap().len(), 5);
            assert!(responses[3]["result"].get("resultType").is_none());
        }
        assert_eq!(
            send([initialize(MODERN)], no_bridge)[0]["error"]["code"],
            INVALID_PARAMS
        );
    }

    #[test]
    fn exactly_five_tools_have_closed_input_schemas() {
        let responses = send([request(json!(1), "tools/list", modern(MODERN))], no_bridge);
        let tools = responses[0]["result"]["tools"].as_array().unwrap();
        assert_eq!(
            tools
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "list_scans",
                "get_leftovers",
                "annotate_items",
                "suggest_places",
                "flag_items"
            ]
        );
        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object");
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        }
        let schema = &tools[3]["inputSchema"];
        let probes = &schema["properties"]["probes"];
        let probes = probes
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|reference| schema.pointer(reference.strip_prefix('#')?))
            .unwrap_or(probes);
        assert_eq!(probes["maxItems"], 16);
    }

    #[test]
    fn bad_arguments_unknown_tools_and_unknown_methods_do_not_reach_bridge() {
        let responses = send(
            [
                tool(1, "list_scans", json!({"extra": true})),
                tool(2, "get_leftovers", json!({})),
                tool(3, "get_leftovers", json!({"scan_id": "a".repeat(33)})),
                tool(
                    4,
                    "suggest_places",
                    json!({"scan_id": "s-0123456789abcdef", "rev": 0, "probes": []}),
                ),
                tool(5, "delete_items", json!({})),
                tool(6, "list_scans", json!(["not an object"])),
                request(json!(7), "plan.execute", modern(MODERN)),
                request(json!(8), "resources/list", modern(MODERN)),
            ],
            no_bridge,
        );
        for reply in &responses[..4] {
            assert_eq!(reply["result"]["isError"], true);
        }
        assert_eq!(responses[4]["error"]["code"], INVALID_PARAMS);
        assert_eq!(responses[5]["error"]["code"], INVALID_PARAMS);
        assert_eq!(responses[6]["error"]["code"], METHOD_NOT_FOUND);
        assert_eq!(responses[7]["error"]["code"], METHOD_NOT_FOUND);
    }

    #[test]
    fn malformed_json_recovers_and_oversized_frames_close() {
        let mut lines = b"{oops\n[]\n".to_vec();
        lines.extend(format!("{}\n", request(json!(1), "tools/list", modern(MODERN))).bytes());
        lines.extend(std::iter::repeat_n(b' ', BRIDGE_REQUEST_BYTES + 1));
        let responses = raw(&lines, no_bridge);
        assert_eq!(responses[0]["error"]["code"], PARSE_ERROR);
        assert_eq!(responses[1]["error"]["code"], INVALID_REQUEST);
        assert_eq!(responses[2]["result"]["tools"].as_array().unwrap().len(), 5);
        assert_eq!(responses[3]["error"]["code"], PARSE_ERROR);
    }

    #[test]
    fn bridge_refusals_are_tool_errors() {
        let replies = send(
            [
                tool(1, "list_scans", json!({})),
                tool(2, "get_leftovers", json!({"scan_id": "s-0123456789abcdef"})),
            ],
            |method, _| match method {
                Method::BridgeScans => Err(BRIDGE_OFF.into()),
                Method::BridgeView => Err("The user declined to share the leftover list.".into()),
                _ => panic!("unexpected method"),
            },
        );
        assert_eq!(replies[0]["result"]["isError"], true);
        assert_eq!(replies[0]["result"]["content"][0]["text"], BRIDGE_OFF);
        assert_eq!(replies[1]["result"]["isError"], true);
        assert_eq!(
            replies[1]["result"]["content"][0]["text"],
            "The user declined to share the leftover list."
        );
    }
}
