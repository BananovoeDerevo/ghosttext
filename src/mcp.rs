//! MCP (Model Context Protocol) server over stdio.
//!
//! Lets a coding agent audit a file or repository *before* trusting its
//! contents: `scan_path`, `scan_text` and `dual_read` tools expose the same
//! engine as the CLI. Transport is newline-delimited JSON-RPC 2.0, per the
//! MCP stdio specification. Zero dependencies — parsing is hand-rolled in
//! `json.rs`.

use ghosttext::json::{self, Json};
use ghosttext::scanner;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

const DEFAULT_PROTOCOL: &str = "2024-11-05";

fn s(v: &str) -> Json {
    Json::String(v.to_string())
}

fn obj(pairs: Vec<(&str, Json)>) -> Json {
    Json::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn ok_response(id: Json, result: Json) -> String {
    json::to_json_string(&obj(vec![
        ("jsonrpc", s("2.0")),
        ("id", id),
        ("result", result),
    ]))
}

fn error_response(id: Json, code: i64, message: &str) -> String {
    json::to_json_string(&obj(vec![
        ("jsonrpc", s("2.0")),
        ("id", id),
        (
            "error",
            obj(vec![
                ("code", Json::Number(code as f64)),
                ("message", s(message)),
            ]),
        ),
    ]))
}

fn tool_ok(text: String) -> Json {
    obj(vec![
        (
            "content",
            Json::Array(vec![obj(vec![
                ("type", s("text")),
                ("text", Json::String(text)),
            ])]),
        ),
        ("isError", Json::Bool(false)),
    ])
}

fn tool_error(message: String) -> Json {
    obj(vec![
        (
            "content",
            Json::Array(vec![obj(vec![
                ("type", s("text")),
                ("text", Json::String(message)),
            ])]),
        ),
        ("isError", Json::Bool(true)),
    ])
}

pub fn serve() -> i32 {
    let stdin = std::io::stdin();
    let mut stdout = std::io::BufWriter::new(std::io::stdout());
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = process_line(&line) {
            let _ = writeln!(stdout, "{response}");
            let _ = stdout.flush();
        }
    }
    0
}

fn process_line(line: &str) -> Option<String> {
    let req = match json::parse(line) {
        Ok(v) => v,
        Err(_) => return Some(error_response(Json::Null, -32700, "Parse error")),
    };
    let has_id = req.get("id").is_some();
    let id = req.get("id").cloned().unwrap_or(Json::Null);
    let method = req
        .get("method")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();

    if method.starts_with("notifications/") {
        return None;
    }
    if method.is_empty() {
        return if has_id {
            Some(error_response(
                id,
                -32600,
                "Invalid Request: missing method",
            ))
        } else {
            None
        };
    }

    match method.as_str() {
        "initialize" => {
            let proto = req
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_PROTOCOL)
                .to_string();
            Some(ok_response(
                id,
                obj(vec![
                    ("protocolVersion", Json::String(proto)),
                    ("capabilities", obj(vec![("tools", obj(vec![]))])),
                    (
                        "serverInfo",
                        obj(vec![
                            ("name", s("ghosttext")),
                            ("version", s(env!("CARGO_PKG_VERSION"))),
                        ]),
                    ),
                    (
                        "instructions",
                        s(
                            "GhostText finds text hidden from humans but readable by agents \
                             (invisible Unicode, ASCII smuggling, prompt injection). \
                             Call scan_path on a repository before trusting files from it, \
                             and dual_read to see exactly what you as the agent received.",
                        ),
                    ),
                ]),
            ))
        }
        "ping" => Some(ok_response(id, obj(vec![]))),
        "tools/list" => Some(ok_response(
            id,
            obj(vec![("tools", Json::Array(tool_definitions()))]),
        )),
        "tools/call" => match call_tool(req.get("params")) {
            Ok(result) => Some(ok_response(id, result)),
            Err((code, message)) => Some(error_response(id, code, &message)),
        },
        other => Some(error_response(
            id,
            -32601,
            &format!("Method not found: {other}"),
        )),
    }
}

fn tool_definitions() -> Vec<Json> {
    vec![
        obj(vec![
            ("name", s("scan_path")),
            (
                "description",
                s(
                    "Scan a file or directory tree for hidden text: invisible Unicode, \
                     tag-character ASCII smuggling, bidi controls, hidden HTML comments \
                     containing prompt injection, lookalike instruction keywords. \
                     Returns JSON with per-finding evidence including decoded payloads. \
                     Call this BEFORE reading untrusted repository files.",
                ),
            ),
            (
                "inputSchema",
                obj(vec![
                    ("type", s("object")),
                    (
                        "properties",
                        obj(vec![
                            (
                                "path",
                                obj(vec![
                                    ("type", s("string")),
                                    ("description", s("File or directory path to scan")),
                                ]),
                            ),
                            (
                                "baseline",
                                obj(vec![
                                    ("type", s("string")),
                                    (
                                        "description",
                                        s(
                                            "Optional baseline file: findings recorded in it are suppressed",
                                        ),
                                    ),
                                ]),
                            ),
                        ]),
                    ),
                    ("required", Json::Array(vec![s("path")])),
                ]),
            ),
        ]),
        obj(vec![
            ("name", s("scan_text")),
            (
                "description",
                s(
                    "Scan a single text snippet for hidden/invisible characters and \
                     prompt-injection patterns without touching the filesystem.",
                ),
            ),
            (
                "inputSchema",
                obj(vec![
                    ("type", s("object")),
                    (
                        "properties",
                        obj(vec![
                            (
                                "text",
                                obj(vec![
                                    ("type", s("string")),
                                    ("description", s("Text to scan")),
                                ]),
                            ),
                            (
                                "markup",
                                obj(vec![
                                    ("type", s("boolean")),
                                    (
                                        "description",
                                        s("Apply HTML-comment / hidden-CSS rules (default true)"),
                                    ),
                                ]),
                            ),
                        ]),
                    ),
                    ("required", Json::Array(vec![s("text")])),
                ]),
            ),
        ]),
        obj(vec![
            ("name", s("dual_read")),
            (
                "description",
                s(
                    "Show a file the way you (the agent) received it: invisible characters \
                     replaced by [TOKENS], plus decoded tag payloads and HTML comments that \
                     are hidden when the file is rendered for humans.",
                ),
            ),
            (
                "inputSchema",
                obj(vec![
                    ("type", s("object")),
                    (
                        "properties",
                        obj(vec![(
                            "path",
                            obj(vec![
                                ("type", s("string")),
                                ("description", s("File path to render in dual-read view")),
                            ]),
                        )]),
                    ),
                    ("required", Json::Array(vec![s("path")])),
                ]),
            ),
        ]),
        obj(vec![
            ("name", s("blame_path")),
            (
                "description",
                s(
                    "Scan a path inside a git repository and attribute each hidden-text \
                     finding to the commit that introduced its line (author, date, summary).",
                ),
            ),
            (
                "inputSchema",
                obj(vec![
                    ("type", s("object")),
                    (
                        "properties",
                        obj(vec![(
                            "path",
                            obj(vec![
                                ("type", s("string")),
                                (
                                    "description",
                                    s("Path inside a git repository to scan and blame"),
                                ),
                            ]),
                        )]),
                    ),
                    ("required", Json::Array(vec![s("path")])),
                ]),
            ),
        ]),
        obj(vec![
            ("name", s("history_path")),
            (
                "description",
                s(
                    "Scan git history (not just HEAD) for hidden text: finds payloads that \
                     were committed and later removed, attributed to the commit that first \
                     introduced them.",
                ),
            ),
            (
                "inputSchema",
                obj(vec![
                    ("type", s("object")),
                    (
                        "properties",
                        obj(vec![
                            (
                                "path",
                                obj(vec![
                                    ("type", s("string")),
                                    (
                                        "description",
                                        s("Path inside a git repository to scan through history"),
                                    ),
                                ]),
                            ),
                            (
                                "max_commits",
                                obj(vec![
                                    ("type", s("integer")),
                                    (
                                        "description",
                                        s("How many of the most recent commits to scan (default 100)"),
                                    ),
                                ]),
                            ),
                        ]),
                    ),
                    ("required", Json::Array(vec![s("path")])),
                ]),
            ),
        ]),
    ]
}

fn required_string(args: &Json, key: &str, tool: &str) -> Result<String, (i64, String)> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| {
            (
                -32602,
                format!("{tool} requires a string argument \"{key}\""),
            )
        })
}

fn call_tool(params: Option<&Json>) -> Result<Json, (i64, String)> {
    let params = params.ok_or((-32602, "missing params".to_string()))?;
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let empty = obj(vec![]);
    let args = params.get("arguments").unwrap_or(&empty);

    match name.as_str() {
        "scan_path" => {
            let path = required_string(args, "path", "scan_path")?;
            let cfg = crate::discover_config(Path::new(&path));
            match crate::scan_path_collect(Path::new(&path), false, cfg.as_ref()) {
                Some((files_scanned, mut results)) => {
                    if let Some(baseline) = args.get("baseline").and_then(|v| v.as_str()) {
                        match crate::load_baseline_keys(Path::new(baseline)) {
                            Some(keys) => crate::filter_baseline(&mut results, &keys),
                            None => {
                                return Ok(tool_error(format!(
                                    "cannot read baseline file: {baseline}"
                                )))
                            }
                        }
                    }
                    Ok(tool_ok(crate::findings_json_string(
                        files_scanned,
                        &results,
                    )))
                }
                None => Ok(tool_error(format!("path does not exist: {path}"))),
            }
        }
        "scan_text" => {
            let text = required_string(args, "text", "scan_text")?;
            let markup = args.get("markup").and_then(|v| v.as_bool()).unwrap_or(true);
            let findings = scanner::scan_text(&text, markup);
            let results = if findings.is_empty() {
                Vec::new()
            } else {
                vec![crate::FileResult {
                    path: PathBuf::new(),
                    display: "<text>".to_string(),
                    findings,
                }]
            };
            Ok(tool_ok(crate::findings_json_string(1, &results)))
        }
        "dual_read" => {
            let path = required_string(args, "path", "dual_read")?;
            match std::fs::read(&path) {
                Ok(bytes) => {
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    let agent_view: String = text
                        .lines()
                        .map(scanner::visualize_line)
                        .collect::<Vec<_>>()
                        .join("\n");
                    let payloads = scanner::decoded_tag_payloads(&text);
                    let comments: Vec<String> = scanner::html_comments(&text)
                        .into_iter()
                        .map(|(_, c)| c.split_whitespace().collect::<Vec<_>>().join(" "))
                        .filter(|c| !c.is_empty())
                        .collect();
                    let payload_json = json::to_json_string(&obj(vec![
                        ("file", Json::String(path)),
                        ("agent_view", Json::String(agent_view)),
                        (
                            "decoded_tag_payloads",
                            Json::Array(payloads.into_iter().map(Json::String).collect()),
                        ),
                        (
                            "html_comments",
                            Json::Array(comments.into_iter().map(Json::String).collect()),
                        ),
                    ]));
                    Ok(tool_ok(payload_json))
                }
                Err(e) => Ok(tool_error(format!("cannot read {path}: {e}"))),
            }
        }
        "blame_path" => {
            let path = required_string(args, "path", "blame_path")?;
            match crate::build_blamed_findings(Path::new(&path)) {
                Some(entries) => Ok(tool_ok(crate::blamed_json_string(&entries))),
                None => Ok(tool_error(format!(
                    "not inside a git repository (or path does not exist): {path}"
                ))),
            }
        }
        "history_path" => {
            let path = required_string(args, "path", "history_path")?;
            let max_commits = args
                .get("max_commits")
                .and_then(|v| match v {
                    Json::Number(n) if *n > 0.0 => Some(*n as usize),
                    _ => None,
                })
                .unwrap_or(100)
                .min(1000);
            match crate::build_history_findings(Path::new(&path), max_commits) {
                Some(entries) => Ok(tool_ok(crate::history_json_string(&entries))),
                None => Ok(tool_error(format!(
                    "not inside a git repository (or path does not exist): {path}"
                ))),
            }
        }
        other => Err((-32602, format!("unknown tool: {other}"))),
    }
}
