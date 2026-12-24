//! Bounded static script analysis. No script engines, processes or network access.
//!
//! The lexer scans bytes rather than lines, including multi-megabyte literals.
//! Only literal source string operations are folded. Embedded attachments remain
//! opaque: this crate cannot decode, extract, inspect or execute them.

use omnisec_json::ToJson;
use std::collections::HashSet;

mod lexer;

/// Resource limits apply to untrusted input and derived data independently.
#[derive(Debug, Clone)]
pub struct Limits {
    pub max_input_bytes: usize,
    pub max_tokens: usize,
    pub max_strings: usize,
    pub max_string_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024 * 1024,
            max_tokens: 500_000,
            max_strings: 4096,
            max_string_bytes: 512,
        }
    }
}

#[derive(Debug, Clone, ToJson)]
pub struct Signal {
    pub id: String,
    pub offset: usize,
    pub line: usize,
    pub detail: String,
}

#[derive(Debug, Clone, ToJson)]
pub struct ScriptString {
    pub offset: usize,
    pub line: usize,
    pub value: String,
    pub transforms: Vec<String>,
}

#[derive(Debug, Clone, Default, ToJson)]
pub struct Stats {
    pub lines: usize,
    pub max_line_bytes: usize,
    pub comment_bytes: usize,
    pub junk_identifiers: usize,
    pub longest_literal_bytes: usize,
}

#[derive(Debug, Clone, ToJson)]
pub struct Report {
    pub schema_version: u32,
    pub analysis_scope: String,
    pub kind: String,
    pub status: String,
    pub source_bytes: usize,
    pub scanned_bytes: usize,
    pub source_sha256: String,
    pub strings_total: usize,
    pub strings_scanned: usize,
    pub stats: Stats,
    pub signals: Vec<Signal>,
    /// Always empty: embedded attachments are outside the analysis scope.
    pub artifacts: Vec<omnisec_json::JsonValue>,
    pub strings: Vec<ScriptString>,
    pub limitations: Vec<String>,
}

impl Report {
    fn partial(&mut self, reason: &str) {
        self.status = "partial".into();
        if !self.limitations.iter().any(|x| x == reason) {
            self.limitations.push(reason.into());
        }
    }

    fn signal(&mut self, id: &str, token: &lexer::Token, detail: &str) {
        // Bound repeated call-site signals without hiding the coverage limit.
        if self.signals.len() >= 4096 {
            self.partial("signal_export_limit");
            return;
        }
        self.signals.push(Signal {
            id: id.into(),
            offset: token.offset,
            line: token.line,
            detail: detail.into(),
        });
    }
}

/// Analyze UTF-8/ASCII JScript bytes without evaluating code or accessing files.
/// Oversized input is refused rather than analyzed as a misleading complete prefix.
pub fn analyze(data: &[u8], limits: &Limits) -> Report {
    let mut report = Report {
        schema_version: 1,
        analysis_scope: "source_only".into(),
        kind: "javascript".into(),
        status: "complete".into(),
        source_bytes: data.len(),
        scanned_bytes: 0,
        source_sha256: String::new(),
        strings_total: 0,
        strings_scanned: 0,
        stats: Stats::default(),
        signals: vec![],
        artifacts: vec![],
        strings: vec![],
        limitations: vec![],
    };
    if data.len() > limits.max_input_bytes {
        report.partial("input_byte_limit");
        return report;
    }
    report.source_sha256 = omnisec_crypto::hex_sha256(data);
    let lexed = lexer::lex(data, limits.max_tokens);
    report.scanned_bytes = lexed.scanned;
    report.stats = lexed.stats;
    for reason in &lexed.limitations {
        report.partial(reason);
    }
    let tokens = lexed.tokens;
    let mut values_seen = HashSet::new();
    for (index, token) in tokens.iter().enumerate() {
        if let lexer::Kind::Ident(name) = &token.kind {
            let call = tokens.get(index + 1).is_some_and(|t| t.punct(b'('));
            let member = index > 0 && tokens[index - 1].punct(b'.');
            match name.as_str() {
                "ActiveXObject" if call => {
                    report.kind = "jscript".into();
                    report.signal("wsh.activex", token, "ActiveXObject constructor/call");
                }
                "WScript" if tokens.get(index + 1).is_some_and(|t| t.punct(b'.')) => {
                    report.kind = "jscript".into();
                    report.signal("wsh.host", token, "WScript host member access");
                }
                "CreateObject" if call => {
                    report.signal("wsh.create_object", token, "COM object creation candidate")
                }
                "SaveToFile" if call && member => {
                    report.signal("wsh.save_file", token, "Stream SaveToFile call")
                }
                "nodeTypedValue" if member => {
                    report.signal("wsh.base64_value", token, "XML node binary value access")
                }
                "ExpandEnvironmentStrings" if call && member => {
                    report.signal("wsh.environment", token, "Environment expansion call")
                }
                "Run" if call && member => report.signal(
                    "wsh.run",
                    token,
                    "Run method call; receiver semantics unverified",
                ),
                _ => {}
            }
        }
        let lexer::Kind::String(raw) = &token.kind else {
            continue;
        };
        report.strings_total += 1;
        report.strings_scanned += 1;
        let (value, transforms) = lexer::fold(&tokens, index, raw);
        for (which, text) in [raw.as_slice(), value.as_slice()].into_iter().enumerate() {
            if which == 1 && raw == &value {
                continue;
            }
            // COM class names are short. Avoid allocating lowercase copies of
            // multi-megabyte payload literals merely to compare four names.
            if text.len() > 64 {
                continue;
            }
            if let Ok(text) = std::str::from_utf8(text) {
                let lower = text.to_ascii_lowercase();
                if [
                    "wscript.shell",
                    "scripting.filesystemobject",
                    "microsoft.xmldom",
                    "adodb.stream",
                ]
                .contains(&lower.as_str())
                {
                    report.signal("wsh.com_class", token, text);
                }
            }
        }
        if value.len() <= limits.max_string_bytes && values_seen.insert(value.clone()) {
            if report.strings.len() < limits.max_strings {
                report.strings.push(ScriptString {
                    offset: token.offset,
                    line: token.line,
                    value: String::from_utf8_lossy(&value).into_owned(),
                    transforms: transforms.clone(),
                });
            } else {
                report.partial("string_export_limit");
            }
        }
    }
    if report.stats.max_line_bytes > 1024 * 1024 {
        let token = lexer::Token {
            offset: 0,
            line: 1,
            kind: lexer::Kind::Punct(0),
        };
        report.signal(
            "script.long_line",
            &token,
            "Source contains a line exceeding 1 MiB",
        );
    }
    if report.stats.junk_identifiers >= 100 || report.stats.comment_bytes > data.len() / 2 {
        let token = lexer::Token {
            offset: 0,
            line: 1,
            kind: lexer::Kind::Punct(0),
        };
        report.signal(
            "script.bloating",
            &token,
            "High comment ratio or repeated junk-style identifiers; heuristic only",
        );
    }
    report
}
