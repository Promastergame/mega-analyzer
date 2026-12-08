use omnisec_script::{Limits, analyze};

#[test]
fn long_encoded_literal_is_scanned_only_as_source() {
    // Base64-shaped opaque data: the analyzer must never decode its contents.
    let encoded = "TVqQAAMAAAAEAAAA".repeat(330_000);
    let source = format!(
        "var p='{encoded}'; new ActiveXObject('A-D-O-D-B.Stream'.split('-').join('')).SaveToFile('test');"
    );
    let report = analyze(source.as_bytes(), &Limits::default());
    assert_eq!(report.analysis_scope, "source_only");
    assert_eq!(report.status, "complete");
    assert_eq!(report.scanned_bytes, source.len());
    assert_eq!(report.kind, "jscript");
    assert!(report.stats.max_line_bytes > 5_000_000);
    assert!(report.artifacts.is_empty());
    assert!(report.strings.iter().any(|s| s.value == "ADODB.Stream"));
    assert!(report.signals.iter().any(|s| s.id == "wsh.save_file"));
}

#[test]
fn ignores_comments_and_handles_source_escapes_and_literal_folds() {
    let report = analyze(
        br#"// new ActiveXObject('WScript.Shell')
/* a.SaveToFile('ignored') */
var a = 'W\x53cript.\u0053hell';
var b = 'maertS.BDODA'.split('').reverse().join('');
var c = 'Microsoft--.XMLDOM'.split('--').join('');
var d = '\'quoted\'';
"#,
        &Limits::default(),
    );
    assert_eq!(report.kind, "javascript");
    assert!(
        !report
            .signals
            .iter()
            .any(|s| s.id == "wsh.activex" || s.id == "wsh.save_file")
    );
    for expected in [
        "WScript.Shell",
        "ADODB.Stream",
        "Microsoft.XMLDOM",
        "'quoted'",
    ] {
        assert!(
            report.strings.iter().any(|s| s.value == expected),
            "missing {expected}"
        );
    }
    assert!(report.artifacts.is_empty());
}

#[test]
fn regex_literals_are_not_calls_or_string_literals() {
    let report = analyze(
        br#"var rx=/["']ActiveXObject('WScript.Shell')\/x/g; var n=10/2; var x='visible';"#,
        &Limits::default(),
    );
    assert_eq!(report.status, "complete");
    assert!(report.signals.is_empty());
    assert_eq!(report.strings_total, 1);
    assert_eq!(report.strings[0].value, "visible");
}

#[test]
fn reports_limits_and_malformed_input() {
    let mut limits = Limits::default();
    limits.max_tokens = 5;
    let report = analyze(b"var a=1;var b=2;", &limits);
    assert_eq!(report.status, "partial");
    assert!(report.scanned_bytes < report.source_bytes);
    assert!(report.limitations.iter().any(|s| s == "token_limit"));
    for input in [
        b"var a='truncated".as_slice(),
        b"/* unterminated",
        b"var a='\\xZZ';",
        b"var a=`${unknown}`;",
    ] {
        let report = analyze(input, &Limits::default());
        assert_eq!(report.status, "partial");
        assert!(report.artifacts.is_empty());
    }
    limits.max_input_bytes = 3;
    let report = analyze(b"too long", &limits);
    assert_eq!(report.scanned_bytes, 0);
    assert_eq!(report.status, "partial");
}

#[test]
fn benign_js_does_not_claim_wsh() {
    let report = analyze(
        b"const data='TVqQAAMAAAAEAAAA'; console.log('hello');",
        &Limits::default(),
    );
    assert_eq!(report.status, "complete");
    assert_eq!(report.kind, "javascript");
    assert!(report.artifacts.is_empty());
    assert!(report.signals.is_empty());
}

#[test]
fn source_json_declares_empty_attachments() {
    use omnisec_json::ToJson;
    let report = analyze(b"var p='TVqQAAMAAAAEAAAA';", &Limits::default());
    let json = omnisec_json::to_string(&report.to_json());
    assert!(json.contains("\"analysis_scope\":\"source_only\""));
    assert!(json.contains("\"artifacts\":[]"));
    assert!(!json.contains("\"data\""));
}

#[test]
fn long_separator_has_bounded_proof_and_repetitive_search() {
    let separator = format!("{}B", "A".repeat(200_000));
    let source = format!(
        "var a='unchanged'.split('{separator}').join(''); var b='{}'.split('{separator}').join('');",
        "A".repeat(400_000)
    );
    let report = analyze(source.as_bytes(), &Limits::default());
    assert_eq!(report.status, "complete");
    let value = report
        .strings
        .iter()
        .find(|s| s.value == "unchanged")
        .unwrap();
    assert!(value.transforms.iter().all(|t| t.len() < 128));
    assert!(report.artifacts.is_empty());
}

#[test]
fn cli_source_only_creates_no_attachment_directory() {
    let root =
        std::env::temp_dir().join(format!("omnisec-source-only-test-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let source = root.join("fixture.js.txt");
    let output = root.join("must-not-exist");
    std::fs::write(
        &source,
        "var p='TVqQAAMAAAAEAAAA'; new ActiveXObject('WScript.Shell');",
    )
    .unwrap();
    for explicit in [false, true] {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_omnisec-script"));
        command
            .arg("--input")
            .arg(&source)
            .arg("--output")
            .arg(&output);
        if explicit {
            command.arg("--source-only");
        }
        let result = command.output().unwrap();
        assert!(result.status.success());
        let json = String::from_utf8(result.stdout).unwrap();
        assert!(json.contains("\"analysis_scope\":\"source_only\""));
        assert!(json.contains("\"artifacts\":[]"));
        assert!(!output.exists());
    }
    std::fs::remove_file(source).unwrap();
    std::fs::remove_dir(root).unwrap();
}
