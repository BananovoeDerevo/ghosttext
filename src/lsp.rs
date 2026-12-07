//! LSP (Language Server Protocol) server over stdio.
//!
//! Editors with a built-in LSP client get live diagnostics for hidden text:
//! on open/edit the document is scanned and findings are published as
//! diagnostics. Framing follows the base LSP protocol (Content-Length
//! headers); payloads use the hand-rolled JSON parser in `json.rs`.

use ghosttext::json::{self, Json};
use ghosttext::scanner;
use std::io::{BufRead, Write};

fn s(v: &str) -> Json {
    Json::String(v.to_string())
}

fn obj(pairs: Vec<(&str, Json)>) -> Json {
    Json::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn read_message(reader: &mut impl BufRead) -> Option<String> {
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 {
            return None; // EOF
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(rest) = trimmed.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = rest.trim().parse().ok();
        }
    }
    let len = content_length?;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn write_message(out: &mut impl Write, value: &Json) {
    let body = json::to_json_string(value);
    let _ = write!(out, "Content-Length: {}\r\n\r\n{}", body.len(), body);
    let _ = out.flush();
}

fn uri_to_path(uri: &str) -> Option<std::path::PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    // Percent-decode (%20 etc.) at the byte level.
    let bytes = rest.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            let byte = u8::from_str_radix(hex, 16).ok()?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8_lossy(&out).into_owned();
    // file:///D:/code/x.rs -> D:/code/x.rs ; file:///home/u/x.rs stays absolute.
    let drive_form =
        decoded.len() >= 3 && decoded.starts_with('/') && decoded.as_bytes()[2] == b':';
    let path_str = if drive_form { &decoded[1..] } else { &decoded };
    Some(std::path::PathBuf::from(path_str))
}

fn validate(uri: &str, text: &str) -> Json {
    // Mirrors the CLI's 5 MB file cap: never stall the editor on huge buffers.
    if text.len() > 5 * 1024 * 1024 {
        return obj(vec![("uri", s(uri)), ("diagnostics", Json::Array(vec![]))]);
    }
    let ext = uri.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let markup = crate::MARKUP_EXTS.contains(&ext.as_str());
    let mut findings = scanner::scan_text(text, markup);

    if let Some(path) = uri_to_path(uri) {
        if let Some((config_dir, cfg)) = crate::discover_config_at(&path) {
            let display = path
                .strip_prefix(&config_dir)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| {
                    path.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                });
            findings.retain(|f| !crate::is_ignored_finding(&cfg, &display, &f.rule, &f.evidence));
        }
    }

    let diagnostics: Vec<Json> = findings
        .iter()
        .map(|f| {
            let severity = match f.severity {
                scanner::Severity::Critical | scanner::Severity::High => 1,
                scanner::Severity::Medium => 2,
                scanner::Severity::Low => 3,
            };
            // Prioritize decoded payloads in the hover message: the raw
            // visualized token run alone can exhaust the length budget.
            let decoded_lines: Vec<&str> = f
                .evidence
                .lines()
                .filter(|l| l.contains("decodes"))
                .collect();
            let evidence_source = if decoded_lines.is_empty() {
                f.evidence.split_whitespace().collect::<Vec<_>>().join(" ")
            } else {
                decoded_lines
                    .iter()
                    .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let shown: String = evidence_source.chars().take(200).collect();
            let message = if shown.is_empty() {
                f.message.clone()
            } else {
                format!("{} | evidence: {}", f.message, shown)
            };
            let line = f.line.saturating_sub(1);
            let character = f.column.saturating_sub(1);
            obj(vec![
                (
                    "range",
                    obj(vec![
                        (
                            "start",
                            obj(vec![
                                ("line", Json::Number(line as f64)),
                                ("character", Json::Number(character as f64)),
                            ]),
                        ),
                        (
                            "end",
                            obj(vec![
                                ("line", Json::Number(line as f64)),
                                ("character", Json::Number(character as f64)),
                            ]),
                        ),
                    ]),
                ),
                ("severity", Json::Number(severity as f64)),
                ("code", Json::String(f.rule.clone())),
                ("source", s("ghosttext")),
                ("message", Json::String(message)),
            ])
        })
        .collect();

    obj(vec![
        ("uri", s(uri)),
        ("diagnostics", Json::Array(diagnostics)),
    ])
}

fn publish_diagnostics(out: &mut impl Write, uri: &str, text: &str) {
    let params = validate(uri, text);
    write_message(
        out,
        &obj(vec![
            ("jsonrpc", s("2.0")),
            ("method", s("textDocument/publishDiagnostics")),
            ("params", params),
        ]),
    );
}

pub fn serve() -> i32 {
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::BufWriter::new(std::io::stdout());
    let mut shutdown = false;

    while let Some(body) = read_message(&mut stdin) {
        let Ok(req) = json::parse(&body) else {
            continue;
        };
        let method = req
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string();
        let id = req.get("id").cloned();
        let params = req.get("params").cloned();

        match method.as_str() {
            "initialize" => {
                let result = obj(vec![
                    (
                        "capabilities",
                        obj(vec![("textDocumentSync", Json::Number(1.0))]),
                    ),
                    (
                        "serverInfo",
                        obj(vec![
                            ("name", s("ghosttext")),
                            ("version", s(env!("CARGO_PKG_VERSION"))),
                        ]),
                    ),
                ]);
                if let Some(id) = id {
                    write_message(
                        &mut stdout,
                        &obj(vec![("jsonrpc", s("2.0")), ("id", id), ("result", result)]),
                    );
                }
            }
            "initialized" => {}
            "shutdown" => {
                shutdown = true;
                if let Some(id) = id {
                    write_message(
                        &mut stdout,
                        &obj(vec![
                            ("jsonrpc", s("2.0")),
                            ("id", id),
                            ("result", Json::Null),
                        ]),
                    );
                }
            }
            "exit" => {
                let _ = stdout.flush();
                return if shutdown { 0 } else { 1 };
            }
            "textDocument/didOpen" => {
                if let Some(p) = &params {
                    let uri = p
                        .get("textDocument")
                        .and_then(|t| t.get("uri"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let text = p
                        .get("textDocument")
                        .and_then(|t| t.get("text"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    publish_diagnostics(&mut stdout, uri, text);
                }
            }
            "textDocument/didChange" => {
                if let Some(p) = &params {
                    let uri = p
                        .get("textDocument")
                        .and_then(|t| t.get("uri"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    // Full-sync: last content change carries the whole document.
                    let text = p
                        .get("contentChanges")
                        .and_then(|c| match c {
                            Json::Array(items) => items.last(),
                            _ => None,
                        })
                        .and_then(|c| c.get("text"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    publish_diagnostics(&mut stdout, uri, text);
                }
            }
            "textDocument/didClose" => {
                if let Some(p) = &params {
                    let uri = p
                        .get("textDocument")
                        .and_then(|t| t.get("uri"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    write_message(
                        &mut stdout,
                        &obj(vec![
                            ("jsonrpc", s("2.0")),
                            ("method", s("textDocument/publishDiagnostics")),
                            (
                                "params",
                                obj(vec![("uri", s(uri)), ("diagnostics", Json::Array(vec![]))]),
                            ),
                        ]),
                    );
                }
            }
            _ => {
                if let Some(id) = id {
                    write_message(
                        &mut stdout,
                        &obj(vec![
                            ("jsonrpc", s("2.0")),
                            ("id", id),
                            (
                                "error",
                                obj(vec![
                                    ("code", Json::Number(-32601.0)),
                                    (
                                        "message",
                                        Json::String(format!("method not found: {method}")),
                                    ),
                                ]),
                            ),
                        ]),
                    );
                }
            }
        }
    }
    let _ = stdout.flush();
    if shutdown {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_paths_decode() {
        assert_eq!(
            uri_to_path("file:///tmp/a%20b.rs"),
            Some(std::path::PathBuf::from("/tmp/a b.rs"))
        );
        assert_eq!(
            uri_to_path("file:///D:/code/x.md"),
            Some(std::path::PathBuf::from("D:/code/x.md"))
        );
        assert_eq!(uri_to_path("untitled:Untitled-1"), None);
    }
}
