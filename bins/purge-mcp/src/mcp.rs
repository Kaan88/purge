//! MCP 2026-07-28 stdio, with the 2025-11-25 initialization path for legacy clients.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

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
const JUNE: &str = "2025-06-18";
const SUPPORTED: [&str; 3] = [MODERN, LEGACY, JUNE];
const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

const TOOLS: [(&str, Method, &str); 5] = [
    (
        "list_scans",
        Method::BridgeScans,
        "List scans available in Purge. Approval required is a placeholder for the current scan. Pass its scan_id to get_leftovers to ask for access.",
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
    input: impl BufRead + Send + 'static,
    output: impl Write,
    mut bridge: crate::bridge::Client,
) -> Result<(), FrameError> {
    exchange(input, output, |method, args, cancelled| {
        bridge.call(method, args, cancelled)
    })
}

type Active = Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>;

struct InputLine {
    bytes: Vec<u8>,
    id: Option<String>,
    cancelled: Arc<AtomicBool>,
}

fn id_key(id: &Value) -> Option<String> {
    (id.is_string() || id.is_i64() || id.is_u64()).then(|| id.to_string())
}

fn read_input(
    input: impl BufRead,
    active: Active,
    tx: mpsc::SyncSender<Result<InputLine, FrameError>>,
) {
    let mut reader = FrameReader::new(input, BRIDGE_REQUEST_BYTES);
    loop {
        let bytes = match reader.read_line() {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(error) => {
                let _ = tx.send(Err(error));
                break;
            }
        };
        let value = serde_json::from_slice::<Value>(bytes).ok();
        if let Some(message) = &value
            && message.get("jsonrpc").and_then(Value::as_str) == Some(JSONRPC)
            && message.get("method").and_then(Value::as_str) == Some("notifications/cancelled")
            && message.get("id").is_none()
            && message.get("result").is_none()
            && message.get("error").is_none()
        {
            if let Some(id) = message.pointer("/params/requestId").and_then(id_key)
                && let Ok(active) = active.lock()
                && let Some(cancelled) = active.get(&id)
            {
                cancelled.store(true, Ordering::Release);
            }
            continue;
        }
        let id = value
            .as_ref()
            .and_then(|message| message.get("id"))
            .and_then(id_key);
        let cancelled = Arc::new(AtomicBool::new(false));
        if let Some(id) = &id
            && let Ok(mut active) = active.lock()
        {
            active.insert(id.clone(), cancelled.clone());
        }
        if tx
            .send(Ok(InputLine {
                bytes: bytes.to_vec(),
                id,
                cancelled,
            }))
            .is_err()
        {
            break;
        }
    }
}

fn exchange(
    input: impl BufRead + Send + 'static,
    output: impl Write,
    mut bridge: impl FnMut(Method, Value, &Arc<AtomicBool>) -> Result<Value, String>,
) -> Result<(), FrameError> {
    let mut server = Server::new();
    let (tx, rx) = mpsc::sync_channel(16);
    let active = Active::default();
    let reading = active.clone();
    std::thread::Builder::new()
        .name("purge-mcp-stdio".into())
        .spawn(move || read_input(input, reading, tx))?;
    // The text fallback is a JSON string containing the already serialized redacted view.
    let mut writer = FrameWriter::new(output, BRIDGE_RESPONSE_BYTES * 3);
    for message in rx {
        match message {
            Ok(line) => {
                let mut call = |method, args| bridge(method, args, &line.cancelled);
                let reply = if line.cancelled.load(Ordering::Acquire) {
                    None
                } else {
                    server.message(&line.bytes, &mut call)
                };
                if let Some(id) = line.id
                    && let Ok(mut active) = active.lock()
                    && active
                        .get(&id)
                        .is_some_and(|current| Arc::ptr_eq(current, &line.cancelled))
                {
                    active.remove(&id);
                }
                if let Some(reply) = reply
                    && !line.cancelled.load(Ordering::Acquire)
                {
                    writer.send(&reply)?;
                }
            }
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
    Ok(())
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
        if value.is_array() {
            return Some(error_response(
                Value::Null,
                rpc_error(INVALID_REQUEST, "Invalid request"),
            ));
        }
        let id = value.get("id");
        let valid_id = id.filter(|id| id.is_string() || id.is_i64() || id.is_u64());
        let method = value.get("method").and_then(Value::as_str);
        let valid = value.get("jsonrpc").and_then(Value::as_str) == Some(JSONRPC)
            && value.get("result").is_none()
            && value.get("error").is_none()
            && method.is_some()
            && (id.is_none() || valid_id.is_some());
        if !valid {
            id?;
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
            if version != MODERN {
                return Err(json!({
                    "code": -32022, "message": "Unsupported protocol version",
                    "data": {"supported": SUPPORTED, "requested": version}
                }));
            }
            if !meta.get(CAPABILITIES).is_some_and(Value::is_object) {
                return Err(invalid_params());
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
                "supportedVersions": SUPPORTED, "capabilities": {"tools": {}}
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
        let negotiated = if version == JUNE { JUNE } else { LEGACY };
        Ok(json!({
            "protocolVersion": negotiated, "capabilities": {"tools": {}}, "serverInfo": server_info()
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
        mut bridge: impl FnMut(Method, Value) -> Result<Value, String> + Send,
    ) -> Vec<Value> {
        use std::io::{BufReader, Read};
        let (from_client, mut to_server) = std::io::pipe().unwrap();
        let (mut from_server, to_client) = std::io::pipe().unwrap();
        let output = std::thread::scope(|scope| {
            scope.spawn(move || to_server.write_all(input).unwrap());
            scope.spawn(move || {
                exchange(BufReader::new(from_client), to_client, |method, args, _| {
                    bridge(method, args)
                })
                .unwrap()
            });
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
                request(
                    json!(2),
                    "server/discover",
                    json!({"_meta": {VERSION: "1900-01-01"}}),
                ),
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
        assert_eq!(responses[1]["error"]["data"]["supported"], json!(SUPPORTED));
        assert_eq!(responses[1]["error"]["data"]["requested"], "1900-01-01");
        assert_eq!(
            responses[2]["result"]["supportedVersions"],
            json!(SUPPORTED)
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
        for (version, expected) in [
            (LEGACY, LEGACY),
            (JUNE, JUNE),
            ("2025-03-26", LEGACY),
            ("1900-01-01", LEGACY),
        ] {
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
            assert_eq!(responses[0]["result"]["protocolVersion"], expected);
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
        fn resolve<'a>(root: &'a Value, schema: &'a Value) -> &'a Value {
            schema
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|reference| root.pointer(reference.strip_prefix('#')?))
                .unwrap_or(schema)
        }
        let schema = &tools[3]["inputSchema"];
        let probes = resolve(schema, &schema["properties"]["probes"]);
        assert_eq!(probes["maxItems"], 16);
        let probe = resolve(schema, &probes["items"]);
        assert_eq!(probe["additionalProperties"], false);
        let rest = resolve(schema, &probe["properties"]["rest"]);
        assert_eq!(rest["maxItems"], 6);
        assert_eq!(resolve(schema, &rest["items"])["maxLength"], 128);
        for (tool, array) in [(2, "advice"), (4, "flags")] {
            let schema = &tools[tool]["inputSchema"];
            let array = resolve(schema, &schema["properties"][array]);
            assert_eq!(array["maxItems"], 500);
            let item = resolve(schema, &array["items"]);
            assert_eq!(item["additionalProperties"], false);
            let id = resolve(schema, &item["properties"]["id"]);
            assert_eq!(id["pattern"], "^i[1-9][0-9]{0,3}$");
        }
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
        let mut lines = b"{oops\n{\"method\":\"notifications/initialized\"}\n{\"id\":3}\n".to_vec();
        lines.extend(format!("{}\n", request(json!(1), "tools/list", modern(MODERN))).bytes());
        lines.extend(std::iter::repeat_n(b' ', BRIDGE_REQUEST_BYTES + 1));
        let responses = raw(&lines, no_bridge);
        assert_eq!(responses[0]["error"]["code"], PARSE_ERROR);
        assert_eq!(responses[1]["error"]["code"], INVALID_REQUEST);
        assert_eq!(responses[1]["id"], 3);
        assert_eq!(responses[2]["result"]["tools"].as_array().unwrap().len(), 5);
        assert_eq!(responses[3]["error"]["code"], PARSE_ERROR);
    }

    #[test]
    fn empty_and_nonempty_batches_get_one_invalid_request_each() {
        let replies = send(
            [
                json!([]),
                json!([request(json!(4), "tools/list", modern(MODERN)), {}]),
            ],
            no_bridge,
        );
        assert_eq!(
            replies,
            vec![error_response(Value::Null, rpc_error(INVALID_REQUEST, "Invalid request")); 2]
        );
    }

    #[test]
    fn cancellation_reaches_an_in_flight_tool_without_a_reply() {
        use std::io::{BufReader, Read};
        use std::time::{Duration, Instant};
        let (input, mut sender) = std::io::pipe().unwrap();
        let (mut output, replies) = std::io::pipe().unwrap();
        let (started, running) = mpsc::channel();
        let server = std::thread::spawn(move || {
            exchange(BufReader::new(input), replies, |_, _, cancelled| {
                started.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(2);
                while !cancelled.load(Ordering::Acquire) {
                    assert!(
                        Instant::now() < deadline,
                        "in-flight call was not cancelled"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(json!({"scans": []}))
            })
            .unwrap();
        });
        writeln!(sender, "{}", tool(7, "list_scans", json!({}))).unwrap();
        running.recv_timeout(Duration::from_secs(2)).unwrap();
        writeln!(sender, "{}", json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}})).unwrap();
        writeln!(
            sender,
            "{}",
            request(json!(8), "server/discover", modern(MODERN))
        )
        .unwrap();
        drop(sender);
        let mut text = String::new();
        output.read_to_string(&mut text).unwrap();
        server.join().unwrap();
        assert_eq!(text.lines().count(), 1);
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["id"], 8);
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
