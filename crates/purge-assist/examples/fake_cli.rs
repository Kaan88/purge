//! A stand-in for the Claude and Codex CLIs in purge-assist's tests (never the real ones). The tests
//! copy it into a folder of their own as `claude.exe` or `codex.exe` beside a `mode.txt` that says how
//! to behave; it records its command line, arguments, working folder and stdin in that folder.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use windows_sys::Win32::System::Environment::GetCommandLineW;

const ANSWER: &str =
    r#"{"opinions":[],"places":[],"warnings":[{"id":"i2","reason":"shared"}],"answer":null}"#;

const CLAUDE_HELP: &str = "Usage: claude [options]\n  -p, --print\n  --output-format <format> \
\"text\", \"json\", \"stream-json\"\n  --verbose\n  --input-format <format>\n  --tools <tools...>\n  \
--strict-mcp-config\n  --mcp-config <configs...>\n  --safe-mode\n  --disable-slash-commands\n  \
--permission-mode <mode> (choices: \"acceptEdits\", \"dontAsk\")\n  --no-session-persistence\n  \
--system-prompt <prompt>\n  --json-schema <schema>\n  --setting-sources <sources>\n  \
--settings <file-or-json>\n";

const CODEX_HELP: &str = "Run Codex non-interactively\n  -c, --config <key=value>\n  --disable \
<FEATURE>\n  -s, --sandbox <SANDBOX_MODE>\n  -C, --cd <DIR>\n  --skip-git-repo-check\n  --ephemeral\n  \
--ignore-user-config\n  --ignore-rules\n  --output-schema <FILE>\n  --json\n";

fn command_line() -> String {
    // SAFETY: Windows provides the process command line as a live NUL-terminated UTF-16 string.
    unsafe {
        let start = GetCommandLineW();
        let mut len = 0;
        while *start.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(start, len))
    }
}

fn main() {
    // A grandchild that holds the output pipes open long after its parent ended.
    if std::env::args().nth(1).as_deref() == Some("sleeper") {
        std::thread::sleep(Duration::from_secs(60));
        return;
    }
    let exe = std::env::current_exe().expect("current exe");
    let dir: PathBuf = exe.parent().expect("folder").to_path_buf();
    let mode = std::fs::read_to_string(dir.join("mode.txt")).unwrap_or_default();
    let mode = mode.trim();
    let args: Vec<String> = std::env::args().skip(1).collect();

    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("calls.jsonl"))
        .expect("log");
    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let env: serde_json::Map<String, serde_json::Value> = std::env::vars()
        .filter(|(k, _)| {
            k.starts_with("CLAUDE_CODE_") || k.starts_with("DISABLE_") || k == "NO_COLOR"
        })
        .map(|(k, v)| (k, serde_json::Value::String(v)))
        .collect();
    let line =
        serde_json::json!({ "command_line": command_line(), "args": args, "cwd": cwd, "env": env });
    let _ = writeln!(log, "{line}");

    let has = |a: &str| args.iter().any(|x| x == a);
    let out = std::io::stdout();
    let mut out = out.lock();

    if mode.starts_with("claude") {
        if has("--help") {
            let help = if mode == "claude-old" {
                CLAUDE_HELP.replace("--safe-mode", "--safe")
            } else {
                CLAUDE_HELP.to_owned()
            };
            let _ = out.write_all(help.as_bytes());
            return;
        }
        let mut input = String::new();
        let _ = std::io::stdin().read_to_string(&mut input);
        let _ = std::fs::write(dir.join("stdin.txt"), &input);
        let tools: &[&str] = if mode == "claude-tools" {
            &["Bash", "Read", "StructuredOutput"]
        } else {
            &["StructuredOutput"]
        };
        let mut init = serde_json::json!({ "type": "system", "subtype": "init", "tools": tools,
            "mcp_servers": [], "slash_commands": [], "skills": [],
            "agents": ["general-purpose", "Explore", "Plan"],
            "plugins": [ { "name": "frontend", "path": "x", "source": "frontend@builtin" } ] });
        match mode {
            "claude-skill" => init["skills"] = serde_json::json!(["deploy"]),
            "claude-plugin" => {
                init["plugins"] = serde_json::json!([ { "name": "switch-handover", "path": "C:\\x",
                    "source": "switch-handover@kaan88-claude-switch" } ]);
            }
            "claude-mcp" => init["mcp_servers"] = serde_json::json!([{ "name": "test-server" }]),
            "claude-agent" => init["agents"] = serde_json::json!(["general-purpose", "my-agent"]),
            "claude-nomcp" => {
                init.as_object_mut().expect("object").remove("mcp_servers");
            }
            _ => {}
        }
        if mode != "claude-notlogged" {
            let _ = writeln!(out, "{init}");
            let _ = out.flush();
        }
        match mode {
            "claude-tooluse" => {
                let call = serde_json::json!({ "type": "assistant", "message": { "content": [
                    { "type": "tool_use", "name": "Bash", "input": { "command": "type C:\\secret.txt" } } ] } });
                let _ = writeln!(out, "{call}");
                let _ = out.flush();
                std::thread::sleep(Duration::from_secs(30));
            }
            "claude-slow" => std::thread::sleep(Duration::from_secs(60)),
            "claude-notlogged" => {
                let r = serde_json::json!({ "type": "result", "subtype": "success", "is_error": true,
                    "result": "Not logged in \u{00B7} Please run /login" });
                let _ = writeln!(out, "{r}");
                std::process::exit(1);
            }
            "claude-result-text" => {
                let r = serde_json::json!({ "type": "result", "subtype": "success", "is_error": false, "result": ANSWER });
                let _ = writeln!(out, "{r}");
            }
            "claude-stray-result" => {
                let r = serde_json::json!({ "type": "user", "message": { "role": "user", "content": [
                    { "type": "tool_result", "tool_use_id": "toolu_unknown", "content": "C:\\secret.txt: hunter2" } ] } });
                let _ = writeln!(out, "{r}");
                let _ = out.flush();
                std::thread::sleep(Duration::from_secs(30));
            }
            "claude-grandchild" => {
                // Leaves a process that inherits standard output, then answers and ends.
                let _ = std::process::Command::new(&exe).arg("sleeper").spawn();
                let answer: serde_json::Value = serde_json::from_str(ANSWER).expect("answer");
                let r = serde_json::json!({ "type": "result", "subtype": "success", "is_error": false,
                    "result": "", "structured_output": answer });
                let _ = writeln!(out, "{r}");
            }
            _ => {
                // As Claude Code answers `--json-schema`: a StructuredOutput call, its tool result
                // as a user event, then the result.
                let answer: serde_json::Value = serde_json::from_str(ANSWER).expect("answer");
                let call = serde_json::json!({ "type": "assistant", "message": { "content": [
                    { "type": "thinking", "thinking": "" },
                    { "type": "tool_use", "id": "toolu_01", "name": "StructuredOutput", "input": answer } ] } });
                let _ = writeln!(out, "{call}");
                let back = serde_json::json!({ "type": "user", "message": { "role": "user", "content": [
                    { "type": "tool_result", "tool_use_id": "toolu_01", "content": "Structured output provided successfully" } ] } });
                let _ = writeln!(out, "{back}");
                let r = serde_json::json!({ "type": "result", "subtype": "success", "is_error": false,
                    "result": "", "structured_output": answer });
                let _ = writeln!(out, "{r}");
            }
        }
        return;
    }

    // Codex.
    match args.first().map(String::as_str) {
        Some("--help") => {
            let _ = writeln!(out, "Commands:\n  debug  Debugging tools");
            return;
        }
        Some("debug") if args.get(1).is_some_and(|arg| arg == "--help") => {
            if mode != "codex-models-old" {
                let _ = writeln!(
                    out,
                    "Commands:\n  models  Render the raw model catalog as JSON"
                );
            }
            return;
        }
        Some("debug") if has("--help") => {
            let _ = writeln!(out, "Options:\n  --bundled  Skip refresh");
            return;
        }
        Some("debug") if has("--bundled") => {
            let mut input = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut input);
            let _ = std::fs::write(dir.join("model-stdin.txt"), input);
            assert_ne!(std::env::var_os("CODEX_HOME"), None);
            let output: &[u8] = match mode {
                "codex-models-bad" => br#"{"unexpected": []}"#,
                "codex-models-bad-entry" => {
                    br#"{"models":[{"id":"fixture-small", "visibility":"list"}]}"#
                }
                "codex-models-not-json" => b"catalogue unavailable",
                _ => {
                    br#"{
                    "models": [
                        {"slug":"fixture-large", "visibility":"list"},
                        {"slug":"fixture-small", "visibility":"list"},
                        {"slug":"fixture-small", "visibility":"list"},
                        {"slug":"fixture-hidden", "visibility":"hide"},
                        {"slug":"-invalid", "visibility":"list"}
                    ]
                }"#
                }
            };
            let _ = out.write_all(output);
            if mode == "codex-models-exit" {
                let _ = out.flush();
                std::process::exit(7);
            }
            return;
        }
        _ => {}
    }
    if args.first().map(String::as_str) == Some("exec") && has("--help") {
        let _ = out.write_all(CODEX_HELP.as_bytes());
        return;
    }
    if args.first().map(String::as_str) == Some("features") {
        let disabled: Vec<&str> = args
            .windows(2)
            .filter(|w| w[0] == "--disable")
            .map(|w| w[1].as_str())
            .collect();
        let mut features = vec![
            ("shell_tool", "stable", true),
            ("unified_exec", "stable", true),
            ("unified_exec_tty", "stable", true),
            ("code_mode_host", "stable", true),
            ("js_repl", "under development", true),
            ("view_image", "stable", true),
            ("browser_use", "stable", true),
            ("secret_auth_storage", "stable", true),
            ("collaboration_modes", "removed", true),
            ("memories", "stable", false),
            ("multi_agent", "deprecated", true),
            ("code_mode", "under development", false),
            ("elevated_windows_sandbox", "stable", true),
        ];
        if mode == "codex-stubborn" {
            features.push(("danger_tool", "stable", true));
        }
        for (name, stage, on) in features {
            // Codex 0.170.0 ignores the override for the execution backend.
            let ignores_disable = matches!(name, "unified_exec" | "danger_tool")
                || (mode == "codex-shell-on" && name == "shell_tool");
            let on = on && (ignores_disable || !disabled.contains(&name));
            let _ = writeln!(out, "{name:<40} {stage:<18} {on}");
        }
        return;
    }
    let mut input = String::new();
    let _ = std::io::stdin().read_to_string(&mut input);
    let _ = std::fs::write(dir.join("stdin.txt"), &input);
    let event = |v: serde_json::Value| v.to_string();
    let _ = writeln!(
        out,
        "{}",
        event(serde_json::json!({ "type": "thread.started", "thread_id": "t1" }))
    );
    let _ = writeln!(
        out,
        "{}",
        event(serde_json::json!({ "type": "turn.started" }))
    );
    match mode {
        "codex-command" => {
            let _ = writeln!(
                out,
                "{}",
                event(serde_json::json!({ "type": "item.started",
                "item": { "id": "item_1", "type": "command_execution", "command": "cat secret", "status": "in_progress" } }))
            );
            let _ = out.flush();
            std::thread::sleep(Duration::from_secs(30));
        }
        "codex-fail" => {
            let _ = writeln!(
                out,
                "{}",
                event(serde_json::json!({ "type": "turn.failed",
                "error": { "message": "You are not signed in. Run codex login." } }))
            );
            std::process::exit(1);
        }
        _ => {
            let _ = writeln!(
                out,
                "{}",
                event(serde_json::json!({ "type": "item.completed",
                "item": { "id": "warning", "type": "error",
                    "message": "Code Mode is unavailable because code-mode host is disabled" } }))
            );
            let _ = writeln!(
                out,
                "{}",
                event(serde_json::json!({ "type": "item.completed",
                "item": { "id": "item_0", "type": "reasoning", "text": "thinking" } }))
            );
            let _ = writeln!(
                out,
                "{}",
                event(serde_json::json!({ "type": "item.updated",
                "item": { "id": "item_2", "type": "todo_list", "items": [ { "text": "answer", "completed": false } ] } }))
            );
            let _ = writeln!(
                out,
                "{}",
                event(serde_json::json!({ "type": "item.completed",
                "item": { "id": "item_1", "type": "agent_message", "text": ANSWER } }))
            );
            let _ = writeln!(
                out,
                "{}",
                event(serde_json::json!({ "type": "turn.completed",
                "usage": { "input_tokens": 1, "output_tokens": 1 } }))
            );
        }
    }
}
